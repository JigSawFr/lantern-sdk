//! Any bytes as a document of a static library: read within their bounds or left
//! out, never a panic.
#![no_main]

use lantern_protocol::Result;
use lantern_protocol::static_library::{StaticSource, read_document};
use libfuzzer_sys::fuzz_target;

struct Held<'a>(&'a [u8]);

impl StaticSource for Held<'_> {
    fn describe(&self) -> String {
        "fuzz".to_owned()
    }

    fn read(&self, _rel: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        Ok((self.0.len() <= limit).then(|| self.0.to_vec()))
    }

    fn open(&self, _rel: &str) -> Result<Option<Box<dyn std::io::Read + Send>>> {
        Ok(None)
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = read_document::<serde_json::Value>(&Held(data), "library.json");
});
