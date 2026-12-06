//! Downloads: a file read into a sink, resumed with a `Range` from what the
//! sink already holds, hashed as it arrives, and committed only once its size
//! and SHA-256 are right (SPEC.md § 6.6).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::bytes::{from_hex, to_hex};
use crate::error::{Error, Result};
use crate::transport::{Headers, Response, read_body};

/// The most of an error's body a download reads.
const ERROR_BODY: usize = 1 << 16;

/// Where a download goes. A sink holds what arrived so far, so that a cut
/// connection resumes; it keeps nothing as the file until [`commit`](Self::commit).
pub trait DownloadSink {
    /// How many bytes it holds.
    ///
    /// # Errors
    ///
    /// When the sink cannot be read.
    fn held_size(&mut self) -> Result<u64>;
    /// The bytes it holds, from the start.
    ///
    /// # Errors
    ///
    /// When the sink cannot be read.
    fn held(&mut self) -> Result<Box<dyn Read + '_>>;
    /// Adds bytes.
    ///
    /// # Errors
    ///
    /// When the sink cannot be written.
    fn append(&mut self, chunk: &[u8]) -> Result<()>;
    /// Drops what it holds.
    ///
    /// # Errors
    ///
    /// When the sink cannot be cleared.
    fn reset(&mut self) -> Result<()>;
    /// Keeps what it holds as the file.
    ///
    /// # Errors
    ///
    /// When the sink cannot commit.
    fn commit(&mut self) -> Result<()>;
}

/// A sink in memory.
#[derive(Debug, Default)]
pub struct MemorySink {
    data: Vec<u8>,
    done: bool,
}

impl MemorySink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// What it holds.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    /// Whether the download was committed.
    #[must_use]
    pub fn committed(&self) -> bool {
        self.done
    }
}

impl DownloadSink for MemorySink {
    fn held_size(&mut self) -> Result<u64> {
        Ok(self.data.len() as u64)
    }
    fn held(&mut self) -> Result<Box<dyn Read + '_>> {
        Ok(Box::new(self.data.as_slice()))
    }
    fn append(&mut self, chunk: &[u8]) -> Result<()> {
        self.data.extend_from_slice(chunk);
        Ok(())
    }
    fn reset(&mut self) -> Result<()> {
        self.data.clear();
        self.done = false;
        Ok(())
    }
    fn commit(&mut self) -> Result<()> {
        self.done = true;
        Ok(())
    }
}

/// A sink in a file: the download goes to `<path>.part`, which a cut
/// connection leaves for the next try, and is renamed to `path` on commit.
#[derive(Debug)]
pub struct FileSink {
    path: PathBuf,
    part: PathBuf,
}

impl FileSink {
    /// A sink for the file at `path`.
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref().to_path_buf();
        let mut part = path.clone().into_os_string();
        part.push(".part");
        Self {
            path,
            part: PathBuf::from(part),
        }
    }
}

fn io(error: &std::io::Error) -> Error {
    Error::Transport(format!("file: {error}"))
}

impl DownloadSink for FileSink {
    fn held_size(&mut self) -> Result<u64> {
        match std::fs::metadata(&self.part) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(io(&e)),
        }
    }
    fn held(&mut self) -> Result<Box<dyn Read + '_>> {
        // Once committed, what it holds is the file itself.
        let file = match File::open(&self.part) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::open(&self.path),
            other => other,
        };
        Ok(Box::new(file.map_err(|e| io(&e))?))
    }
    fn append(&mut self, chunk: &[u8]) -> Result<()> {
        let mut file = crate::fsafe::open_part(&self.part, 0o600).map_err(|e| io(&e))?;
        file.seek(SeekFrom::End(0)).map_err(|e| io(&e))?;
        file.write_all(chunk).map_err(|e| io(&e))
    }
    fn reset(&mut self) -> Result<()> {
        match std::fs::remove_file(&self.part) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(&e)),
        }
    }
    fn commit(&mut self) -> Result<()> {
        crate::fsafe::commit(&self.part, &self.path).map_err(|e| io(&e))
    }
}

/// What a file must be.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// Its SHA-256, hex.
    pub sha256: &'a str,
    /// Its size.
    pub size: u64,
}

/// Checks a download as it arrives and when it ends.
pub(crate) struct Verifier<'a> {
    expected: Expected<'a>,
    what: &'a str,
}

impl<'a> Verifier<'a> {
    pub(crate) fn new(expected: Expected<'a>, what: &'a str) -> Self {
        Self { expected, what }
    }

    /// Where an answer starts (`200` from the start, `206` at `Content-Range`'s first byte).
    pub(crate) fn start(
        &self,
        status: u16,
        content_range: Option<&str>,
        offset: u64,
    ) -> Result<u64> {
        if status == 200 {
            return Ok(0);
        }
        let first = content_range
            .and_then(|r| r.strip_prefix("bytes "))
            .and_then(|r| r.split('-').next())
            .and_then(|n| n.trim().parse::<u64>().ok());
        if first == Some(offset) {
            Ok(offset)
        } else {
            Err(Error::UnexpectedResponse {
                message: format!("{}: a 206 that does not start at byte {offset}", self.what),
                status: Some(206),
            })
        }
    }

    /// The answer's `Repr-Digest`, when it has one (a mirror's or a peer's may not), is the
    /// whole file's SHA-256 the document names: a digest that says otherwise is a file that is
    /// not this one (SPEC.md § 6.6), and none of it is read.
    pub(crate) fn check_digest(&self, header: Option<&str>) -> Result<()> {
        let Some(value) = header else {
            return Ok(());
        };
        let wanted = from_hex(self.expected.sha256);
        let said = crate::digest::parse_digest(value)
            .into_iter()
            .find(|(algorithm, _)| algorithm == "sha-256")
            .map(|(_, digest)| digest);
        if said.is_some() && said == wanted {
            return Ok(());
        }
        Err(Error::Integrity(format!(
            "{}: its Repr-Digest is not the SHA-256 its document says",
            self.what
        )))
    }

    pub(crate) fn feed(&self, hasher: &mut Sha256, size: &mut u64, chunk: &[u8]) -> Result<()> {
        *size += chunk.len() as u64;
        if *size > self.expected.size {
            return Err(Error::Integrity(format!(
                "{}: more than the {} bytes its document says",
                self.what, self.expected.size
            )));
        }
        hasher.update(chunk);
        Ok(())
    }

    pub(crate) fn finish(&self, hasher: Sha256, size: u64) -> Result<()> {
        if size != self.expected.size {
            return Err(Error::Integrity(format!(
                "{}: {size} bytes, its document says {}",
                self.what, self.expected.size
            )));
        }
        let got = to_hex(&hasher.finalize());
        if !got.eq_ignore_ascii_case(self.expected.sha256) {
            return Err(Error::Integrity(format!(
                "{}: SHA-256 {got}, its document says {}",
                self.what, self.expected.sha256
            )));
        }
        Ok(())
    }
}

/// A file read into `sink` from whatever `fetch` opens (given the byte offset to
/// resume from; `0` for the whole file): resumed with a `Range` from what the
/// sink holds when `resume`, hashed as it arrives, and committed only once its
/// size and SHA-256 are right (SPEC.md § 6.6). `failure` makes the error of a
/// status that is neither `200` nor `206`.
pub(crate) type Failure<'a> = dyn Fn(&str, u16, &Headers, &[u8]) -> Error + 'a;

pub(crate) fn run_download(
    what: &str,
    sink: &mut dyn DownloadSink,
    expected: Expected<'_>,
    resume: bool,
    fetch: &mut dyn FnMut(u64) -> Result<Response>,
    failure: &Failure<'_>,
) -> Result<()> {
    let verifier = Verifier::new(expected, what);
    for _ in 0..3 {
        let mut offset = if resume { sink.held_size()? } else { 0 };
        if !resume || offset > expected.size {
            sink.reset()?;
            offset = 0;
        }
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        if offset > 0 {
            let mut held = sink.held()?;
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let n = held
                    .read(&mut buffer)
                    .map_err(|e| Error::Transport(format!("{what}: {e}")))?;
                if n == 0 {
                    break;
                }
                verifier.feed(&mut hasher, &mut size, buffer.get(..n).unwrap_or(&[]))?;
            }
        }
        if offset == expected.size {
            if verifier.finish(hasher, size).is_err() {
                sink.reset()?;
                continue;
            }
            return sink.commit();
        }
        let mut response = fetch(offset)?;
        if response.status == 416 && offset > 0 {
            sink.reset()?;
            continue;
        }
        if response.status != 200 && response.status != 206 {
            let body = read_body(&mut response.body, ERROR_BODY, what).unwrap_or_default();
            return Err(failure(what, response.status, &response.headers, &body));
        }
        if let Err(e) = verifier.check_digest(response.headers.get("Repr-Digest")) {
            sink.reset()?;
            return Err(e);
        }
        let start = match verifier.start(
            response.status,
            response.headers.get("Content-Range"),
            offset,
        ) {
            Ok(s) => s,
            Err(e) => {
                sink.reset()?;
                return Err(e);
            }
        };
        if start == 0 && offset > 0 {
            sink.reset()?;
            hasher = Sha256::new();
            size = 0;
        }
        let outcome = (|| -> Result<()> {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let n = response
                    .body
                    .read(&mut buffer)
                    .map_err(|e| Error::Transport(format!("{what}: the connection failed: {e}")))?;
                if n == 0 {
                    break;
                }
                let chunk = buffer.get(..n).unwrap_or(&[]);
                verifier.feed(&mut hasher, &mut size, chunk)?;
                sink.append(chunk)?;
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => {}
            Err(e @ Error::Transport(_)) => return Err(e),
            Err(e) => {
                sink.reset()?;
                return Err(e);
            }
        }
        if let Err(e) = verifier.finish(hasher, size) {
            sink.reset()?;
            return Err(e);
        }
        return sink.commit();
    }
    Err(Error::document(format!(
        "{what}: the download could not be resumed"
    )))
}
