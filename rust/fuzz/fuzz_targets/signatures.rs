//! Any bytes as a key, a message or a signature: refused, never a panic.
#![no_main]

use lantern_protocol::signatures::{DeviceKey, ed25519_verify, keyid};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (key, rest) = data.split_at(data.len().min(32));
    let (signature, message) = rest.split_at(rest.len().min(64));
    let _ = ed25519_verify(key, message, signature);
    let _ = keyid(key);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = DeviceKey::from_base64(text);
    }
});
