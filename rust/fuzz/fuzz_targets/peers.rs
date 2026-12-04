//! Any bytes as a peer's reply, a grant or a mirror's address: read within their
//! bounds or left out, never a panic.
#![no_main]

use std::collections::HashMap;
use std::net::IpAddr;

use lantern_protocol::discovery::read_peer_reply;
use lantern_protocol::peers::{grant_contents, mirror_allowed, verify_grant};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let lan: IpAddr = IpAddr::from([192, 168, 1, 1]);
    if let Some(peer) = read_peer_reply(data, lan) {
        assert!((1..=8).contains(&peer.slots));
        assert!(peer.port >= 1);
        assert!(peer.url.starts_with("http"));
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = mirror_allowed(text);
        if let Some(grant) = grant_contents(text) {
            assert_eq!(grant.purpose, "lantern-grant-1");
        }
        let keys: HashMap<String, String> = HashMap::new();
        assert!(verify_grant(text, &keys, 0).is_none());
    }
});
