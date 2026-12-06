//! Any bytes as an encrypted save, a header or a recovery phrase: read within their
//! bounds or refused, never a panic.
#![no_main]

use lantern_protocol::e2e::{SaveKey, decrypt, open_header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = SaveKey::from_bytes(&[7u8; 32]).expect("32 bytes");
    let _ = decrypt(&key, data);
    let _ = open_header(&key, data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = SaveKey::from_phrase(text);
        let _ = SaveKey::from_qr(text);
    }
});
