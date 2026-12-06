//! A file's source is read for what the file says it is, no more: one that
//! gives more than its declared size is refused without being read to the end.
#![allow(clippy::unwrap_used, clippy::field_reassign_with_default)]

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lantern_protocol::client::Entropy;
use lantern_protocol::generated::App;
use lantern_protocol::server::{File, MemoryLibrary};

struct Zeros;
impl Entropy for Zeros {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(7);
    }
}

/// Endless bytes, counted.
struct Endless(Arc<AtomicU64>);
impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        buf.fill(1);
        self.0.fetch_add(buf.len() as u64, Ordering::SeqCst);
        Ok(buf.len())
    }
}
impl Seek for Endless {
    fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
        Ok(0)
    }
}

#[test]
fn a_source_longer_than_its_size_is_not_read_to_the_end() {
    let read = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&read);
    let size = 131_072u64;
    let file = File {
        size,
        sha256: "0".repeat(64),
        content_type: String::new(),
        open: Arc::new(move || Ok(Box::new(Endless(Arc::clone(&counted))))),
    };
    let library = MemoryLibrary::new("/api/lantern/v1", Arc::new(Zeros))
        .with_deltas(Some(65_536))
        .unwrap();
    let mut app = App::default();
    app.platform = "switch".to_owned();
    app.title_id = "0100000000010000".to_owned();
    app.app_id = "0100000000010000".to_owned();
    app.r#type = "base".to_owned();
    app.version_code = 0;
    app.format = "nsp".to_owned();
    let result = library.add_app(app, file);
    assert!(result.is_err());
    assert!(
        read.load(Ordering::SeqCst) <= size + 1,
        "read {}",
        read.load(Ordering::SeqCst)
    );
}
