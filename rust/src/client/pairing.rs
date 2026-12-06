//! Pairing (SPEC.md § 5.2): the device asks scopes, shows a code, polls.

use super::{
    Call, Client, DeviceKey, Error, Pairing, PairingCode, PairingToken, Result, SCHEMA, Transport,
    Value, check_pairing_code, document, json, set,
};

impl<T: Transport> Client<T> {
    /// Starts a pairing: the device asks `scopes`, with a key that binds the
    /// token to it when `key` is given. Show the code, then poll.
    ///
    /// # Errors
    ///
    /// When the request is not one the specification allows, or the server's
    /// code fails the checks of § 5.2, or any error of the exchange.
    pub fn pair(
        &mut self,
        device: &str,
        scopes: &[&str],
        key: Option<DeviceKey>,
        invitation: Option<&str>,
    ) -> Result<Pairing> {
        if self.hello.is_none() {
            self.handshake()?;
        }
        if device.trim().is_empty() || device.len() > 512 {
            return Err(Error::field(
                "device is the device's name, 512 bytes at most",
                "device",
            ));
        }
        if scopes.is_empty() {
            return Err(Error::field("ask for one scope at least", "scopes"));
        }
        let mut unique: Vec<&str> = Vec::new();
        for s in scopes {
            if !unique.contains(s) {
                unique.push(s);
            }
        }
        let mut body = json!({ "schema": SCHEMA, "device": device, "scopes": unique });
        if let Some(k) = &key {
            set(&mut body, "key", k.document());
        }
        if let Some(i) = invitation {
            set(&mut body, "invitation", Value::String(i.to_owned()));
        }
        let mut call = Call::get("pairing", "/pairing");
        call.method = "POST";
        call.anonymous = true;
        call.body = Some(serde_json::to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        call.statuses = &[200, 201];
        let reply = self.send(&call)?;
        let code: PairingCode = document(&reply.body, "pairing")?;
        check_pairing_code(&code, &self.root)?;
        let spki = self.last_spki.clone();
        if let Some(s) = &spki {
            self.transport.pin_seen(s);
        }
        let poll_url = self.on_origin_url(&code.poll, "pairing poll")?;
        Ok(Pairing {
            document: code,
            key,
            spki,
            poll_url,
            started: (self.options.clock)(),
        })
    }

    /// One poll: the token once approved (the client then uses it), `None`
    /// while waiting; `Gone` when refused, expired or collected.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn poll_pairing(&mut self, pairing: &Pairing) -> Result<Option<PairingToken>> {
        let mut call = Call::get("pairing poll", "");
        call.url = Some(self.on_origin_url(&pairing.poll_url, "pairing poll")?);
        call.anonymous = true;
        call.signer = pairing.key.as_ref();
        call.statuses = &[200];
        call.empty_statuses = &[202];
        let reply = self.send(&call)?;
        if reply.status == 202 {
            return Ok(None);
        }
        let token: PairingToken = document(&reply.body, "pairing poll")?;
        let key = if token.bound == Some(false) {
            None
        } else {
            pairing.key.clone()
        };
        self.set_token(Some(&token.token), key)?;
        Ok(Some(token))
    }
}
