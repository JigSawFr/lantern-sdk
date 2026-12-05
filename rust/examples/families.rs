//! Prints, as JSON, the families the demo server offers (the handshake of a
//! caller with no token, the only caller it has): what the SDK's table of
//! families (README.md) is checked against (`tools/check_matrix.py`). Run it
//! from rust/: `cargo run --example families --features server`.

#![allow(clippy::assigning_clones, clippy::too_many_lines)]

#[path = "../tests/common/demo.rs"]
mod demo;

use std::sync::Arc;

use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::Handshake;
use lantern_protocol::server::{
    AccountInfo, Auth, EventOptions, MemoryAccounts, MemoryRequests, MemorySaves, MemorySync,
    MemoryTokens, Options, PeersOptions, Request, SaveOptions, Server,
};
use lantern_protocol::signatures::{DeviceKey, new_nonce};
use lantern_protocol::transport::Headers;
use lantern_protocol::vocabulary::FAMILIES;

/// Bytes that differ from one call to the next, for ids that do not repeat.
struct Counter(std::sync::atomic::AtomicU8);
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.wrapping_add(u8::try_from(i % 251).unwrap_or(0));
        }
    }
}

fn call(
    server: &Server,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let mut set = Headers::new();
    set.set("Host", "127.0.0.1:8080");
    for (name, value) in headers {
        set.set(name, value.as_str());
    }
    let reply = server.handle(&Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: String::new(),
        headers: set,
        body: body.to_vec(),
        secure: false,
        remote: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    });
    let status = reply.status;
    let bytes = reply.into_bytes().map_err(|e| e.to_string())?;
    if status >= 400 {
        return Err(format!(
            "{method} {path}: {status} {}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    Ok(bytes)
}

fn main() -> Result<(), String> {
    let entropy = Arc::new(Counter(std::sync::atomic::AtomicU8::new(1)));
    let library = demo::library_with(entropy.clone(), true)?;
    let mut options = Options::new(demo::UID, "Demo shelf", entropy.as_ref());
    options.base = demo::BASE.to_owned();
    // A private library with an account that holds every scope, and a paired device:
    // what the families of the demo's conformance run are offered to.
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new(
        "lea",
        &[
            "library",
            "saves",
            "requests",
            "admin",
            "sync.read",
            "sync.write",
        ],
    ));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        entropy.clone(),
    )
    .with_admin(accounts);
    auth.public = false;
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(entropy.as_ref()));
    options.sync = Some(Arc::new(MemorySync::new()));
    let mut grant_seed = [0u8; 32];
    entropy.fill(&mut grant_seed);
    options.peers = Some(PeersOptions::new(DeviceKey::from_seed(grant_seed)));
    let server = Server::new(Arc::new(library), options).map_err(|e| e.to_string())?;

    let mut seed = [0u8; 32];
    entropy.fill(&mut seed);
    let key = DeviceKey::from_seed(seed);
    let body = serde_json::to_vec(&serde_json::json!({
        "schema": 1, "device": "Families", "scopes": ["library", "saves", "requests", "admin", "sync.read", "sync.write"],
        "key": key.document()
    }))
    .map_err(|e| e.to_string())?;
    let code: serde_json::Value = serde_json::from_slice(&call(
        &server,
        "POST",
        "/api/lantern/v1/pairing",
        &[("Content-Type", "application/json".to_owned())],
        &body,
    )?)
    .map_err(|e| e.to_string())?;
    let waiting = server.pairings();
    let first = waiting.first().ok_or("no pairing is waiting")?;
    server
        .approve_pairing(&first.id, "lea", None, None)
        .map_err(|e| e.to_string())?;
    let sign = |method: &str,
                path: &str,
                authorization: Option<&str>|
     -> Result<Vec<(&'static str, String)>, String> {
        let mut nonce = [0u8; 16];
        entropy.fill(&mut nonce);
        let signed = key
            .sign_request(
                method,
                &format!("http://127.0.0.1:8080{path}"),
                authorization,
                &[],
                server_time(),
                &new_nonce(nonce),
            )
            .map_err(|e| e.to_string())?;
        let mut headers = vec![
            ("Signature-Input", signed.signature_input),
            ("Signature", signed.signature),
        ];
        if let Some(token) = authorization {
            headers.push(("Authorization", token.to_owned()));
        }
        Ok(headers)
    };
    let poll = code
        .get("poll")
        .and_then(serde_json::Value::as_str)
        .ok_or("no poll address")?;
    let collected: serde_json::Value =
        serde_json::from_slice(&call(&server, "GET", poll, &sign("GET", poll, None)?, &[])?)
            .map_err(|e| e.to_string())?;
    let token = collected
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token")?;
    let bearer = format!("Bearer {token}");
    let path = "/.well-known/lantern";
    let hello: Handshake = serde_json::from_slice(&call(
        &server,
        "GET",
        path,
        &sign("GET", path, Some(&bearer))?,
        &[],
    )?)
    .map_err(|e| e.to_string())?;
    let offered: Vec<&str> = FAMILIES
        .iter()
        .copied()
        .filter(|f| hello.features.get(*f).copied().unwrap_or(0) > 0)
        .collect();
    println!(
        "{}",
        serde_json::json!({ "families": FAMILIES, "server": offered })
    );
    Ok(())
}

fn server_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
