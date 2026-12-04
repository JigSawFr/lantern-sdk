//! Any bytes of an event stream, cut anywhere: the parser keeps its bounds and
//! a reader skips or reads what it gives, never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&[u8], u8)| {
    let (bytes, cut) = data;
    let mut parser = lantern_protocol::events::SseParser::new();
    for chunk in bytes.chunks(usize::from(cut).max(1)) {
        if let Ok(events) = parser.feed(chunk) {
            for raw in events {
                let _ = lantern_protocol::events::read_event(&raw);
            }
        }
    }
});
