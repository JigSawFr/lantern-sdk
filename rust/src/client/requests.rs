//! Requests (SPEC.md § 11): the account's own requests for titles.

use super::{
    Call, Client, Error, Result, SCHEMA, TitleRequest, TitleRequests, Transport, check_id,
    document, json, quote, set,
};

impl<T: Transport> Client<T> {
    /// The account's own requests of the platform, newest first.
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn requests(&mut self, platform: Option<&str>) -> Result<TitleRequests> {
        let mut call = Call::get("requests", "/requests");
        call.query = Self::platform_query(platform);
        let reply = self.send(&call)?;
        document(&reply.body, "requests")
    }

    /// Asks for a game the server does not have: `201` with the new request,
    /// or `200` with the open one for the same title.
    ///
    /// # Errors
    ///
    /// When `title_id` is not an id, or any error of the exchange.
    pub fn request_title(
        &mut self,
        title_id: &str,
        platform: Option<&str>,
    ) -> Result<TitleRequest> {
        check_id(title_id, "title_id")?;
        let mut body = json!({ "schema": SCHEMA, "title_id": title_id });
        if let Some(p) = platform {
            set(&mut body, "platform", json!(p));
        }
        let mut call = Call::get("request", "/requests");
        call.method = "POST";
        call.statuses = &[200, 201];
        call.body = Some(serde_json::to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "request")
    }

    /// Withdraws the account's own request, whatever its status.
    ///
    /// # Errors
    ///
    /// Any error of the exchange; `404` for another account's request.
    pub fn request_withdraw(&mut self, id: &str) -> Result<()> {
        check_id(id, "id")?;
        let path = format!("/requests/{}", quote(id));
        let mut call = Call::get("request withdraw", &path);
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.send(&call).map(|_| ())
    }
}
