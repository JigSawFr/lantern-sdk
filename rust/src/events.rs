//! Events (SPEC.md § 18): what a server pushes as it happens, read from its
//! Server-Sent Events stream or from a long poll, without any input or output
//! here.
//!
//! [`SseParser`] reads a stream's bytes as they arrive (the WHATWG HTML
//! standard's rules: lines ending in CR, LF or CRLF, the fields `id`, `event`,
//! `data` and `retry`, comments), within bounds: a line, and an event's data,
//! of a few KiB at most (§ 13: an event's `data` is 4 KiB at most), so that a
//! server cannot make a client hold more. [`read_event`] then applies the
//! rules of § 18.1: `data` is one JSON document with its `schema`; an event a
//! reader does not know, or of a newer schema, is skipped (L-18.1-5).
//!
//! The client's stream ([`Client::events`](crate::client::Client::events))
//! resumes with `Last-Event-ID`, waits the server's `retry` before connecting
//! again, backs off while connecting fails (L-18.1-9, Annex B.2) and connects
//! again after twice `limits.heartbeat` of silence.

use serde_json::{Map, Value};

use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::limits::load_json;

/// The events of this version (SPEC.md § 18.2); a later one may add others,
/// which a reader skips.
pub const KNOWN_EVENTS: [&str; 7] = [
    "ready", "library", "request", "pairing", "save", "sync", "shutdown",
];
/// An event's `data` (SPEC.md § 13), in bytes.
pub const DATA_LIMIT: usize = 4096;
/// A line of the stream, in bytes.
pub const LINE_LIMIT: usize = DATA_LIMIT + 64;
/// The wait before connecting again when the server gave no `retry`, in
/// milliseconds.
pub const DEFAULT_RETRY: u64 = 5000;
/// The longest wait between two attempts to connect (Annex B.2), in seconds.
pub const BACKOFF_LIMIT: f64 = 300.0;

/// An event as the stream gave it: its type (`message` when none), its data's
/// text, and the last event id the stream set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    /// The type.
    pub event: String,
    /// The data, its lines joined with a line feed.
    pub data: String,
    /// The last event id the stream set (`None` when it set none).
    pub id: Option<String>,
}

/// An event of SPEC.md § 18.2.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerEvent {
    /// A token of `/v1/changes` to resume from.
    pub id: Option<String>,
    /// `ready`, `library`, `request`, `pairing`, `save`, `sync` or `shutdown`.
    pub event: String,
    /// The document, with its `schema`; the fields this version does not know
    /// are kept.
    pub data: Map<String, Value>,
}

/// A Server-Sent Events stream, read as its bytes arrive.
#[derive(Debug)]
pub struct SseParser {
    line_limit: usize,
    data_limit: usize,
    retry: Option<u64>,
    last_id: Option<String>,
    seen: u64,
    error: Option<Error>,
    buffer: Vec<u8>,
    cr: bool,
    first: bool,
    event: String,
    data: Vec<String>,
    size: usize,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// A parser with the bounds of § 13.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(LINE_LIMIT, DATA_LIMIT)
    }

    /// A parser with other bounds, in bytes.
    #[must_use]
    pub fn with_limits(line_limit: usize, data_limit: usize) -> Self {
        Self {
            line_limit,
            data_limit,
            retry: None,
            last_id: None,
            seen: 0,
            error: None,
            buffer: Vec::new(),
            cr: false,
            first: true,
            event: String::new(),
            data: Vec::new(),
            size: 0,
        }
    }

    /// The last reconnection time the stream gave, in milliseconds.
    #[must_use]
    pub fn retry(&self) -> Option<u64> {
        self.retry
    }

    /// The last event id the stream set.
    #[must_use]
    pub fn last_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// The lines read, comments, heartbeats and blank lines included, so that
    /// a reader knows the stream is alive.
    #[must_use]
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Whether a bound was broken: the stream is then refused.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.error.is_some()
    }

    /// The error a bound broke, once: kept until taken.
    pub fn take_error(&mut self) -> Option<Error> {
        self.error.take()
    }

    /// The events `chunk` completes.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] beyond the bounds, or for a line that is not
    /// UTF-8. The events completed before such a line are given first: the
    /// error is then returned by the next call.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<RawEvent>> {
        if let Some(error) = self.error.take() {
            // Kept for every later call: a refused stream stays refused.
            let again = clone_error(&error);
            self.error = Some(error);
            return Err(again);
        }
        let mut out = Vec::new();
        for &byte in chunk {
            if self.cr {
                self.cr = false;
                if byte == 0x0A {
                    continue; // CRLF: the CR ended the line already
                }
            }
            if byte == 0x0A || byte == 0x0D {
                self.cr = byte == 0x0D;
                let line = std::mem::take(&mut self.buffer);
                match self.line(&line) {
                    Ok(Some(event)) => out.push(event),
                    Ok(None) => {}
                    Err(e) => return self.broken(e, out),
                }
                continue;
            }
            self.buffer.push(byte);
            if self.buffer.len() > self.line_limit {
                let e = Error::field(
                    format!("a line of the event stream above {} bytes", self.line_limit),
                    "events",
                );
                return self.broken(e, out);
            }
        }
        Ok(out)
    }

    fn broken(&mut self, error: Error, out: Vec<RawEvent>) -> Result<Vec<RawEvent>> {
        self.buffer.clear();
        if out.is_empty() {
            self.error = Some(clone_error(&error));
            return Err(error);
        }
        self.error = Some(error);
        Ok(out)
    }

    fn line(&mut self, raw: &[u8]) -> Result<Option<RawEvent>> {
        self.seen += 1;
        let mut raw = raw;
        if self.first {
            self.first = false;
            raw = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw);
        }
        let line = std::str::from_utf8(raw)
            .map_err(|_| Error::field("a line of the event stream that is not UTF-8", "events"))?;
        if line.is_empty() {
            return Ok(self.dispatch());
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (name, value) = match line.split_once(':') {
            Some((name, value)) => (name, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match name {
            "event" => value.clone_into(&mut self.event),
            "data" => {
                self.size += value.len() + 1;
                if self.size > self.data_limit + 1 {
                    return Err(Error::field(
                        format!("an event's data above {} bytes", self.data_limit),
                        "events",
                    ));
                }
                self.data.push(value.to_owned());
            }
            "id" if !value.contains('\0') => {
                self.last_id = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(ms) = value.parse() {
                    self.retry = Some(ms);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    fn dispatch(&mut self) -> Option<RawEvent> {
        let data = std::mem::take(&mut self.data);
        let name = std::mem::take(&mut self.event);
        self.size = 0;
        if data.is_empty() {
            return None;
        }
        Some(RawEvent {
            event: if name.is_empty() {
                "message".to_owned()
            } else {
                name
            },
            data: data.join("\n"),
            id: self.last_id.clone(),
        })
    }
}

/// An error kept to be given again: only a document's error is ever kept.
fn clone_error(error: &Error) -> Error {
    match error {
        Error::Document { message, field } => Error::Document {
            message: message.clone(),
            field: field.clone(),
        },
        other => Error::document(other.to_string()),
    }
}

/// An event of SPEC.md § 18 from what the stream gave, or `None` when a reader
/// skips it: a type it does not know, data that is not a JSON document with
/// an integer `schema`, or of a newer schema (L-18.1-5).
#[must_use]
pub fn read_event(raw: &RawEvent) -> Option<ServerEvent> {
    if !KNOWN_EVENTS.contains(&raw.event.as_str()) {
        return None;
    }
    event_from_bytes(raw.id.clone(), &raw.event, raw.data.as_bytes())
}

/// An event read from its id, type and data's bytes.
#[must_use]
pub fn event_from_bytes(id: Option<String>, event: &str, data: &[u8]) -> Option<ServerEvent> {
    if !KNOWN_EVENTS.contains(&event) {
        return None;
    }
    let document = load_json(data, DATA_LIMIT, &format!("event {event}")).ok()?;
    event_of(id, event, document)
}

/// An event read from its parts (a stream's, or a long poll's item); `None`
/// when a reader skips it.
#[must_use]
pub fn event_of(id: Option<String>, event: &str, data: Value) -> Option<ServerEvent> {
    if !KNOWN_EVENTS.contains(&event) {
        return None;
    }
    let Value::Object(document) = data else {
        return None;
    };
    let schema = document.get("schema")?.as_i64()?;
    if !(1..=SCHEMA).contains(&schema) {
        return None;
    }
    Some(ServerEvent {
        id,
        event: event.to_owned(),
        data: document,
    })
}

/// The waits between attempts to connect (SPEC.md § 18.1, Annex B.2): the
/// server's `retry` at least, doubled while connecting fails, up to five
/// minutes, with some jitter; back to `retry` once a stream began.
#[derive(Debug, Clone)]
pub struct Backoff {
    limit: f64,
    failures: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(BACKOFF_LIMIT)
    }
}

impl Backoff {
    /// A backoff that waits `limit` seconds at most.
    #[must_use]
    pub fn new(limit: f64) -> Self {
        Self { limit, failures: 0 }
    }

    /// The wait before the next attempt, in seconds. `jitter` is a number
    /// from 0 to 1 the caller draws (the library draws none itself): it adds
    /// up to a quarter, from the second failure on.
    pub fn next(&mut self, retry_ms: u64, jitter: f64) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let base = retry_ms as f64 / 1000.0;
        let factor = f64::from(2u32.saturating_pow(self.failures.min(16)));
        let mut wait = self.limit.min(base.max(base * factor));
        self.failures = self.failures.saturating_add(1);
        if self.failures > 1 {
            wait = self.limit.min(wait * (1.0 + jitter.clamp(0.0, 1.0) / 4.0));
        }
        wait.max(base)
    }

    /// A stream began: the next wait is `retry` again.
    pub fn reset(&mut self) {
        self.failures = 0;
    }
}

/// How long a stream may stay silent before the client connects again, in
/// seconds: twice `limits.heartbeat` (60 s when the handshake gives none),
/// and a few seconds more for the network.
#[must_use]
pub fn read_timeout(heartbeat: Option<i64>) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let seconds = heartbeat.filter(|h| *h > 0).unwrap_or(60) as f64;
    2.0 * seconds + 5.0
}
