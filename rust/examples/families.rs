//! Prints, as JSON, the families the demo server offers (the handshake of a
//! caller with no token, the only caller it has): what the SDK's table of
//! families (README.md) is checked against (`tools/check_matrix.py`). Run it
//! from rust/: `cargo run --example families --features server`.

#![allow(clippy::assigning_clones)]

#[path = "../tests/common/demo.rs"]
mod demo;

use std::sync::Arc;

use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::Handshake;
use lantern_protocol::server::{
    Auth, MemoryAccounts, MemoryTokens, Options, Request, Server,
};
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

fn main() -> Result<(), String> {
    let entropy = Arc::new(Counter(std::sync::atomic::AtomicU8::new(1)));
    let library = demo::library(entropy.clone())?;
    let mut options = Options::new(demo::UID, "Demo shelf", entropy.as_ref());
    options.base = demo::BASE.to_owned();
    // A public library that pairs: what the one caller with no token is offered.
    let mut auth = Auth::new(
        Arc::new(MemoryAccounts::new()),
        Arc::new(MemoryTokens::new()),
        entropy.clone(),
    );
    auth.public = true;
    options.auth = Some(auth);
    let server = Server::new(Arc::new(library), options).map_err(|e| e.to_string())?;
    let reply = server.handle(&Request {
        method: "GET".to_owned(),
        path: "/.well-known/lantern".to_owned(),
        query: String::new(),
        headers: Headers::new(),
        body: Vec::new(),
        secure: false,
        remote: None,
    });
    let hello: Handshake = serde_json::from_slice(&reply.into_bytes().map_err(|e| e.to_string())?)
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
