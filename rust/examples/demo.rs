//! Serves a small fictional library with the Rust server, for the conformance
//! suite and for trying a client:
//!
//! ```text
//! cargo run --example demo --features axum,os-entropy -- --addr 127.0.0.1:8090
//! python3 spec/conformance/run.py http://127.0.0.1:8090/
//! ```
//!
//! It speaks plain HTTP on a loopback address only (SPEC.md § 2): TLS is the
//! application's, and this demo has none. `--discovery 127.0.0.1:47115` also
//! answers LAN discovery on that UDP address.
//!
//! `--pairing public` (or `private`, which asks for a token) also pairs
//! devices (SPEC.md § 5.2) and takes tokens bound to a key (§ 5.4). A demo has
//! no sign-in, so it approves nothing: an application's own page calls
//! `Server::approve_pairing`, as the tests do.

#![allow(clippy::assigning_clones)]

#[path = "../tests/common/demo.rs"]
mod demo;

use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::sync::Arc;

use lantern_protocol::client::{Entropy, OsEntropy};
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::{
    AccountInfo, Auth, Discovery, MemoryAccounts, MemoryTokens, Options, PeersOptions, Server,
};
use lantern_protocol::signatures::DeviceKey;

fn argument(name: &str) -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("demo: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let addr: SocketAddr = argument("--addr")
        .unwrap_or_else(|| "127.0.0.1:8090".to_owned())
        .parse()
        .map_err(|e| format!("--addr: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "plain HTTP is for a loopback address only (SPEC.md § 2); {addr} is not one"
        ));
    }
    let entropy = Arc::new(OsEntropy);
    let library = demo::library_with(entropy.clone(), true)?;
    let mut options = Options::new(demo::UID, "Demo shelf", entropy.as_ref());
    options.base = demo::BASE.to_owned();
    options.software_name = "lantern-demo-rust".to_owned();
    options.software_version = env!("CARGO_PKG_VERSION").to_owned();
    options.motd = "A fictional library, for tests.".to_owned();
    options.cors_origins = vec![demo::ORIGIN.to_owned()];
    // Grants are signed by a key of their own, drawn at each start (SPEC.md § 19.3).
    let mut seed = [0u8; 32];
    entropy.fill(&mut seed);
    options.peers = Some(PeersOptions::new(DeviceKey::from_seed(seed)));
    if let Some(mode) = argument("--pairing") {
        let accounts = Arc::new(MemoryAccounts::new());
        accounts.insert(AccountInfo::new("demo", &["library"]));
        let mut auth = Auth::new(accounts, Arc::new(MemoryTokens::new()), entropy.clone());
        auth.public = match mode.as_str() {
            "public" => true,
            "private" => false,
            other => return Err(format!("--pairing: public or private, not {other}")),
        };
        options.auth = Some(auth);
    }
    let server = Arc::new(Server::new(Arc::new(library), options).map_err(|e| e.to_string())?);
    if let Some(udp) = argument("--discovery") {
        let socket = UdpSocket::bind(&udp).map_err(|e| format!("--discovery {udp}: {e}"))?;
        let discovery = Discovery::new(Arc::clone(&server), addr.port());
        std::thread::spawn(move || {
            let _ = discovery.serve(&socket);
        });
    }
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("{addr}: {e}"))?;
    eprintln!("demo: serving on http://{addr}{}/v1", demo::BASE);
    // With the callers' addresses, for the limits on pairing.
    axum::serve(
        listener,
        router(server, false).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| e.to_string())
}
