//! Differential updates (SPEC.md § 22): a file put together from the bytes the
//! client holds of an older version and the ranges of the new one it lacks,
//! each chunk and then the whole file checked before anything is kept.

use crate::chunks::{Piece, assemble, delta_plan, read_chunk_index};
use crate::download::{DownloadSink, Expected};
use crate::error::{Error, Result};
use crate::generated::models::{App, ChunksRef, Homebrew, Package};
use crate::homebrew::check_package;
use crate::limits::CHUNK_INDEX;
use crate::transport::{Transport, read_body};

use super::{Call, Client, ERROR_BODY};

/// What a differential download saved (SPEC.md § 22.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaReport {
    /// The bytes taken from the seeds.
    pub reused: u64,
    /// The bytes read from the server, in `ranges` requests.
    pub read: u64,
    /// The range requests made.
    pub ranges: usize,
    /// The file's size.
    pub size: u64,
}

/// `bytes S-E/T` of a `Content-Range`.
fn content_range(value: &str) -> Option<(u64, u64, u64)> {
    let rest = value.strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?, total.parse().ok()?))
}

impl<T: Transport> Client<T> {
    /// The bytes of the index `chunks` names (SPEC.md § 22.1), which
    /// [`read_chunk_index`] then checks. The index is on the server's origin.
    fn chunk_index_bytes(&mut self, chunks: &ChunksRef) -> Result<Vec<u8>> {
        let target = self.on_origin_url(&chunks.url, "a chunk index")?;
        let mut call = Call::get("chunk index", "");
        call.url = Some(target);
        let reply = self.send(&call)?;
        if reply.body.len() > CHUNK_INDEX {
            return Err(Error::field(
                format!("more than {CHUNK_INDEX} bytes"),
                "chunk index",
            ));
        }
        Ok(reply.body)
    }

    /// The file's bytes `start` to `end`, inclusive, and exactly those: a
    /// `Content-Range` that is not the one asked for, an encoding, or more or
    /// fewer bytes, is refused (L-22.3-3).
    fn read_range(&mut self, target: &str, size: u64, start: u64, end: u64) -> Result<Vec<u8>> {
        let want = end - start + 1;
        let mut call = Call::get("file", "");
        call.url = Some(target.to_owned());
        call.statuses = &[];
        call.headers.push(("Range", format!("bytes={start}-{end}")));
        call.headers.push(("Accept", "*/*".to_owned()));
        let request = self.prepare(&call, target)?;
        let timeout = self.options.timeout;
        let mut response = self.transport.send(&request, timeout)?;
        self.last_spki.clone_from(&response.spki);
        let bad = |why: String| Error::Integrity(format!("a range of {target}: {why}"));
        if response.status != 206 {
            if response.status >= 300 {
                let body = read_body(&mut response.body, ERROR_BODY, "file").unwrap_or_default();
                return Err(Self::error(
                    "file",
                    response.status,
                    &response.headers,
                    &body,
                ));
            }
            return Err(bad(format!("status {}, not 206", response.status)));
        }
        if let Some(encoding) = response.headers.get("Content-Encoding")
            && !encoding.eq_ignore_ascii_case("identity")
        {
            return Err(bad(format!("served with Content-Encoding {encoding:?}")));
        }
        let given = response.headers.get("Content-Range").unwrap_or("");
        if content_range(given) != Some((start, end, size)) {
            return Err(bad(format!(
                "Content-Range {given:?} is not bytes {start}-{end}/{size}"
            )));
        }
        let limit = usize::try_from(want).unwrap_or(usize::MAX);
        let data = read_body(&mut response.body, limit, "file")
            .map_err(|_| bad(format!("more than the {want} bytes asked for")))?;
        if data.len() != limit {
            return Err(bad(format!("{} bytes for a range of {want}", data.len())));
        }
        Ok(data)
    }

    /// Saves the file at `url` into `sink` as [`download`](Self::download)
    /// does, taking from `seeds`, the bytes the caller holds of older
    /// versions, each chunk of the file's index (`chunks`, SPEC.md § 22.3) it
    /// finds there, and reading the others as ranges of the file. Each chunk,
    /// and then the file, is checked before the sink commits.
    ///
    /// The whole file is read instead (L-22.3-4), and `None` is given, when
    /// the client cannot use an index: the file has none, the server withdrew
    /// the family, the index is not usable, no chunk was found in the seeds,
    /// or a range or a chunk failed. Nothing of a failed attempt stays in the
    /// sink.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download), when the whole file is read;
    /// [`Error::PinMismatch`] at once.
    pub fn download_with_seeds(
        &mut self,
        url: &str,
        chunks: Option<&ChunksRef>,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let Some(chunks) = chunks.filter(|_| !seeds.is_empty()) else {
            return self.download(url, sink, expected, true).map(|()| None);
        };
        let withdrawn = self
            .hello()
            .is_some_and(|h| h.features.get("deltas") == Some(&0));
        if withdrawn {
            return self.download(url, sink, expected, true).map(|()| None);
        }
        match self.delta_attempt(url, chunks, expected, sink, seeds) {
            Ok(Some(report)) => Ok(Some(report)),
            Ok(None) => self.whole(url, sink, expected),
            Err(e @ (Error::PinMismatch { .. } | Error::InsecureTransport(_))) => Err(e),
            Err(_) => {
                // A source or a chunk failed: what was written is dropped, and
                // the file is read whole (L-22.3-4).
                sink.reset()?;
                self.whole(url, sink, expected)
            }
        }
    }

    fn whole(
        &mut self,
        url: &str,
        sink: &mut dyn DownloadSink,
        expected: Expected<'_>,
    ) -> Result<Option<DeltaReport>> {
        sink.reset()?;
        self.download(url, sink, expected, true).map(|()| None)
    }

    /// One attempt: `Ok(None)` when it finds nothing to reuse.
    fn delta_attempt(
        &mut self,
        url: &str,
        chunks: &ChunksRef,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let raw = self.chunk_index_bytes(chunks)?;
        let index = read_chunk_index(&raw, chunks, expected.sha256, expected.size)?;
        let plan = delta_plan(&index, seeds)?;
        let reused: u64 = plan
            .iter()
            .filter(|p| matches!(p.piece, Piece::Seed { .. }))
            .map(|p| p.length)
            .sum();
        if reused == 0 {
            return Ok(None);
        }
        let target = self.on_origin_or_absolute(url)?;
        sink.reset()?;
        let mut report = DeltaReport {
            reused,
            read: 0,
            ranges: 0,
            size: expected.size,
        };
        assemble(
            &index,
            seeds,
            Some(&plan),
            &mut |start, end| {
                let data = self.read_range(&target, expected.size, start, end)?;
                report.ranges += 1;
                report.read += data.len() as u64;
                Ok(data)
            },
            &mut |piece| sink.append(piece),
            expected.sha256,
            expected.size,
        )?;
        sink.commit()?;
        Ok(Some(report))
    }

    /// An app's file saved with the chunks `seeds` hold of an older version
    /// (see [`download_with_seeds`](Self::download_with_seeds)).
    ///
    /// # Errors
    ///
    /// As [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_app_with_seeds(
        &mut self,
        app: &App,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &app.file,
            app.chunks.as_ref(),
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
            seeds,
        )
    }

    /// A homebrew package's file saved with the chunks `seeds` hold of an
    /// older version, after the checks of
    /// [`check_package`] (manifest, signature) and before a byte is written.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::Integrity`] from the package's checks,
    /// then as [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_package_with_seeds(
        &mut self,
        entry: &Homebrew,
        package: &Package,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        check_package(entry, package)?;
        let size =
            u64::try_from(package.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &package.file,
            package.chunks.as_ref(),
            Expected {
                sha256: &package.sha256,
                size,
            },
            sink,
            seeds,
        )
    }
}
