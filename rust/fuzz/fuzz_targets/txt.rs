//! Any text as a DNS-SD advertisement: read within its bounds or left out, never a
//! panic.
#![no_main]

use std::collections::HashMap;
use std::net::IpAddr;

use lantern_protocol::discovery::from_txt;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut txt: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            txt.insert(k.to_owned(), v.to_owned());
        }
    }
    let lan = IpAddr::from([192, 168, 1, 1]);
    if let Some(found) = from_txt(lan, 8443, &txt, "fuzz") {
        assert!(found.uid.len() <= 64);
    }
});
