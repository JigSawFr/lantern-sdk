//! A small cache of compressed documents: a document that a library serves
//! again and again (the apps list, a catalog page) is compressed once, not once
//! per request (SPEC.md § 2.1). The key is the SHA-256 of the uncompressed
//! document and the coding, so a changed document is a new entry and an old one
//! can never be served in its place.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// The most entries kept.
const MAX_ENTRIES: usize = 64;
/// The most bytes kept, all entries together.
const MAX_BYTES: usize = 8 * 1024 * 1024;
/// A document whose compressed form is larger than this is not kept: it would
/// push the others out for one request's gain.
const MAX_ENTRY: usize = 2 * 1024 * 1024;

type Key = ([u8; 32], &'static str);

struct Inner {
    /// Made at the first insert: `HashMap::new` is not `const`.
    entries: Option<HashMap<Key, Vec<u8>>>,
    order: VecDeque<Key>,
    bytes: usize,
}

/// A bounded cache of compressed documents, oldest entry out first.
pub(crate) struct CodingCache {
    inner: Mutex<Inner>,
}

impl CodingCache {
    pub(crate) const fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: None,
                order: VecDeque::new(),
                bytes: 0,
            }),
        }
    }

    /// The compressed form of the document with digest `digest` in `coding`:
    /// the one kept, else `compress`'s, which is then kept. `None` when
    /// `compress` fails (nothing is kept).
    pub(crate) fn get_or_compress(
        &self,
        digest: [u8; 32],
        coding: &'static str,
        compress: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        let key = (digest, coding);
        if let Some(hit) = self.lock().entries.as_ref().and_then(|e| e.get(&key)) {
            return Some(hit.clone());
        }
        // Compressing happens outside the lock: two requests for the same new
        // document may both compress it, and the second insert is a no-op.
        let packed = compress()?;
        if packed.len() <= MAX_ENTRY {
            let mut inner = self.lock();
            let inner = &mut *inner;
            let entries = inner.entries.get_or_insert_with(HashMap::new);
            if let std::collections::hash_map::Entry::Vacant(slot) = entries.entry(key) {
                inner.bytes += packed.len();
                slot.insert(packed.clone());
                inner.order.push_back(key);
                while entries.len() > MAX_ENTRIES || inner.bytes > MAX_BYTES {
                    let Some(oldest) = inner.order.pop_front() else {
                        break;
                    };
                    if let Some(gone) = entries.remove(&oldest) {
                        inner.bytes -= gone.len();
                    }
                }
            }
        }
        Some(packed)
    }

    /// The number of entries kept (tests).
    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.as_ref().map_or(0, HashMap::len)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while the lock was held leaves a consistent map: go on.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn digest(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn compresses_once_per_document_and_coding() {
        let cache = CodingCache::new();
        let calls = Cell::new(0);
        let make = |bytes: &'static [u8]| {
            let calls = &calls;
            move || {
                calls.set(calls.get() + 1);
                Some(bytes.to_vec())
            }
        };
        assert_eq!(
            cache.get_or_compress(digest(1), "gzip", make(b"a")),
            Some(b"a".to_vec())
        );
        assert_eq!(
            cache.get_or_compress(digest(1), "gzip", make(b"b")),
            Some(b"a".to_vec())
        );
        assert_eq!(calls.get(), 1);
        // another coding, another document: new entries
        assert_eq!(
            cache.get_or_compress(digest(1), "br", make(b"c")),
            Some(b"c".to_vec())
        );
        assert_eq!(
            cache.get_or_compress(digest(2), "gzip", make(b"d")),
            Some(b"d".to_vec())
        );
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn a_failed_compression_is_not_kept() {
        let cache = CodingCache::new();
        assert_eq!(cache.get_or_compress(digest(1), "gzip", || None), None);
        assert_eq!(cache.len(), 0);
        assert_eq!(
            cache.get_or_compress(digest(1), "gzip", || Some(vec![1])),
            Some(vec![1])
        );
    }

    #[test]
    fn keeps_a_bounded_number_of_entries_oldest_out() {
        let cache = CodingCache::new();
        for n in 0..=u8::try_from(MAX_ENTRIES).unwrap() {
            cache.get_or_compress(digest(n), "gzip", || Some(vec![n]));
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        let calls = Cell::new(0);
        cache.get_or_compress(digest(0), "gzip", || {
            calls.set(1);
            Some(vec![0])
        });
        assert_eq!(calls.get(), 1, "the oldest entry went out");
    }

    #[test]
    fn keeps_a_bounded_number_of_bytes() {
        let cache = CodingCache::new();
        for n in 0..8u8 {
            cache.get_or_compress(digest(n), "gzip", || Some(vec![0; MAX_ENTRY]));
        }
        assert!(cache.lock().bytes <= MAX_BYTES);
    }

    #[test]
    fn a_large_document_is_not_kept() {
        let cache = CodingCache::new();
        cache.get_or_compress(digest(1), "gzip", || Some(vec![0; MAX_ENTRY + 1]));
        assert_eq!(cache.len(), 0);
    }
}
