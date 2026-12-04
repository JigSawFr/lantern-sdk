//! Events (SPEC.md § 18): the stream a client keeps open, and the long poll
//! of `changes` for one that cannot.
//!
//! [`Client::events`] opens a stream that connects again by itself after a
//! cut (waiting the server's `retry`, resuming with `Last-Event-ID`); hold one
//! per server at most (L-18.4-3). [`Client::poll_events`] is the long poll,
//! read by the same rules.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::Value;

use super::{Call, Client, ERROR_BODY, document};
use crate::error::{Error, Result};
use crate::events::{
    Backoff, DEFAULT_RETRY, ServerEvent, SseParser, event_of, read_event, read_timeout,
};
use crate::generated::models::Changes;
use crate::http::media_type;
use crate::problem::ProblemKind;
use crate::transport::{Transport, read_body};

const EVENT_STREAM: &str = "text/event-stream";
const CHUNK: usize = 4096;

/// How a stream is opened.
#[derive(Clone)]
pub struct EventsOptions {
    /// Where to resume: an event id, or a token of `changes` (what was missed
    /// in between comes first); the present when absent.
    pub since: Option<String>,
    /// The platform whose events are wanted (`?platform=`).
    pub platform: Option<String>,
    /// Whether to connect again after a cut (and wait out a `429` or a
    /// server's failure). On by default.
    pub reconnect: bool,
    /// How to wait before connecting again; [`std::thread::sleep`] by default.
    pub sleep: Arc<dyn Fn(Duration) + Send + Sync>,
}

impl Default for EventsOptions {
    fn default() -> Self {
        Self {
            since: None,
            platform: None,
            reconnect: true,
            sleep: Arc::new(std::thread::sleep),
        }
    }
}

impl std::fmt::Debug for EventsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsOptions")
            .field("since", &self.since)
            .field("platform", &self.platform)
            .field("reconnect", &self.reconnect)
            .finish_non_exhaustive()
    }
}

/// Ends a stream from another thread: the stream stops at its next read, which
/// is at the latest after the silence a stream tolerates (twice
/// `limits.heartbeat`).
#[derive(Debug, Clone, Default)]
pub struct StopHandle(Arc<AtomicBool>);

impl StopHandle {
    /// Asks the stream to end.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// What a stream keeps across its connections.
struct State {
    last_id: Option<String>,
    retry: u64,
    backoff: Backoff,
    pending: VecDeque<ServerEvent>,
    parser: SseParser,
    /// Seconds to wait before the next connection.
    wait: f64,
    closed: bool,
    /// A bound the stream broke (§ 13), given once the events before it were.
    error: Option<Error>,
}

/// The events of a server, as [`Client::events`] opens them: an iterator that
/// ends only when it is closed, or at a cut with `reconnect` off. An error is
/// given once; the next call connects again, except after a document that
/// breaks the bounds of § 13, which ends the stream.
pub struct EventStream<'a, T: Transport> {
    client: &'a mut Client<T>,
    options: EventsOptions,
    state: State,
    body: Option<Box<dyn Read + Send>>,
    stop: StopHandle,
}

impl<T: Transport> std::fmt::Debug for EventStream<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStream")
            .field("last_id", &self.state.last_id)
            .field("retry", &self.state.retry)
            .field("closed", &self.state.closed)
            .finish_non_exhaustive()
    }
}

impl<T: Transport> Client<T> {
    /// The server's event stream (SPEC.md § 18.1), from `options.since` or
    /// from now. Nothing is sent until the first event is asked for.
    pub fn events(&mut self, options: EventsOptions) -> EventStream<'_, T> {
        let since = options.since.clone();
        EventStream {
            client: self,
            options,
            state: State {
                last_id: since,
                retry: DEFAULT_RETRY,
                backoff: Backoff::default(),
                pending: VecDeque::new(),
                parser: SseParser::new(),
                wait: 0.0,
                closed: false,
                error: None,
            },
            body: None,
            stop: StopHandle::default(),
        }
    }

    /// A long poll (SPEC.md § 18.3): the changes and events after `since`,
    /// answered as soon as one comes or after `wait` seconds (lowered to the
    /// server's `limits.wait`).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a `since` that is not a token; any error of
    /// the exchange.
    pub fn wait_changes(
        &mut self,
        since: &str,
        wait: u32,
        platform: Option<&str>,
    ) -> Result<Changes> {
        check_token(since)?;
        if self.hello.is_none() {
            self.handshake()?;
        }
        let cap = self
            .hello
            .as_ref()
            .and_then(|h| h.limits.as_ref())
            .and_then(|l| l.wait)
            .and_then(|w| u32::try_from(w).ok());
        let wait = cap.map_or(wait, |cap| wait.min(cap));
        let mut call = Call::get("long poll", "/changes");
        call.query = Self::platform_query(platform);
        call.query.push(("since".to_owned(), since.to_owned()));
        call.query.push(("wait".to_owned(), wait.to_string()));
        call.timeout = Some(self.options.timeout + Duration::from_secs(u64::from(wait)));
        let reply = self.send(&call)?;
        document(&reply.body, "changes")
    }

    /// The events of a long poll, read by the rules of § 18.1 (one of a type
    /// this library does not know, or of a newer schema, is skipped), and the
    /// token to ask again with, at once.
    ///
    /// # Errors
    ///
    /// As [`wait_changes`](Self::wait_changes).
    pub fn poll_events(
        &mut self,
        since: &str,
        wait: u32,
        platform: Option<&str>,
    ) -> Result<(Vec<ServerEvent>, String)> {
        let changes = self.wait_changes(since, wait, platform)?;
        Ok((events_of(&changes), changes.since))
    }
}

/// The events of a long poll's document, read by the rules of SPEC.md § 18.1:
/// one of a type this library does not know, or of a newer schema, skipped;
/// `ready` and `shutdown` are a stream's alone.
#[must_use]
pub fn events_of(changes: &Changes) -> Vec<ServerEvent> {
    changes
        .events
        .iter()
        .flatten()
        .filter_map(|e| {
            let data = serde_json::to_value(&e.data).ok()?;
            event_of(Some(e.id.clone()), &e.event, data)
        })
        .filter(|e| e.event != "ready" && e.event != "shutdown")
        .collect()
}

fn check_token(since: &str) -> Result<()> {
    if since.is_empty() || since.len() > 1024 || since.chars().any(char::is_control) {
        return Err(Error::field("not a token of /v1/changes", "since"));
    }
    Ok(())
}

impl State {
    /// Reads a chunk: the events it completes are pending; whether the stream
    /// asked to be left (`shutdown`).
    fn take(&mut self, chunk: &[u8]) -> Result<bool> {
        let mut leave = false;
        let raws = self.parser.feed(chunk)?;
        for raw in raws {
            if let Some(ms) = self.parser.retry() {
                self.retry = ms;
            }
            if let Some(id) = self.parser.last_id() {
                self.last_id = Some(id.to_owned());
            }
            let Some(event) = read_event(&raw) else {
                continue;
            };
            if event.event == "ready" {
                self.backoff.reset();
            }
            if event.event == "shutdown" {
                let seconds = event
                    .data
                    .get("retry")
                    .and_then(Value::as_u64)
                    .filter(|s| *s > 0)
                    .unwrap_or(0);
                #[allow(clippy::cast_precision_loss)]
                let base = self.retry as f64 / 1000.0;
                #[allow(clippy::cast_precision_loss)]
                let after = seconds as f64;
                self.wait = base.max(after);
                leave = true;
            }
            self.pending.push_back(event);
        }
        if let Some(ms) = self.parser.retry() {
            self.retry = ms;
        }
        if self.parser.failed() {
            self.error = self.parser.take_error();
        }
        Ok(leave)
    }

    /// The connection ended: wait before the next, the server's retry at
    /// least, more while it fails.
    fn dropped(&mut self, jitter: f64) {
        self.parser = SseParser::new();
        self.wait = self.wait.max(self.backoff.next(self.retry, jitter));
    }

    fn refused(&mut self, kind: ProblemKind, retry_after: Option<u64>, jitter: f64) {
        if kind == ProblemKind::Gone {
            self.last_id = None; // the next connection starts from now (§ 18.1)
        }
        #[allow(clippy::cast_precision_loss)]
        let after = retry_after.unwrap_or(0) as f64;
        self.wait = self.backoff.next(self.retry, jitter).max(after);
    }
}

fn waits_on(error: &Error) -> bool {
    match error {
        Error::Problem(p) => p.kind == ProblemKind::SlowDown || p.status >= 500,
        _ => false,
    }
}

impl<T: Transport> EventStream<'_, T> {
    /// Where the stream would resume: the last event id it read.
    #[must_use]
    pub fn last_id(&self) -> Option<&str> {
        self.state.last_id.as_deref()
    }

    /// The milliseconds the server asks a client to wait before it connects
    /// again.
    #[must_use]
    pub fn retry(&self) -> u64 {
        self.state.retry
    }

    /// A handle that ends the stream from another thread.
    #[must_use]
    pub fn stop_handle(&self) -> StopHandle {
        self.stop.clone()
    }

    /// Ends the stream: iterating stops.
    pub fn close(&mut self) {
        self.state.closed = true;
        self.body = None;
    }

    fn jitter(&self) -> f64 {
        let mut byte = [0u8; 1];
        self.client.options.entropy.fill(&mut byte);
        f64::from(byte.first().copied().unwrap_or(0)) / 255.0
    }

    fn stopped(&mut self) -> bool {
        if self.stop.0.load(Ordering::SeqCst) {
            self.close();
        }
        self.state.closed
    }

    fn drop_connection(&mut self) {
        self.body = None;
        if !self.state.closed {
            let jitter = self.jitter();
            self.state.dropped(jitter);
        }
    }

    fn connect(&mut self) -> Result<()> {
        if self.client.hello.is_none() {
            self.client.handshake()?;
        }
        let heartbeat = self
            .client
            .hello
            .as_ref()
            .and_then(|h| h.limits.as_ref())
            .and_then(|l| l.heartbeat);
        let timeout = Duration::from_secs_f64(read_timeout(heartbeat));
        let mut call = Call::get("events", "/events");
        call.query = Client::<T>::platform_query(self.options.platform.as_deref());
        call.headers.push(("Accept", EVENT_STREAM.to_owned()));
        call.headers.push(("Cache-Control", "no-store".to_owned()));
        if let Some(since) = &self.state.last_id {
            check_token(since)?;
            call.headers.push(("Last-Event-ID", since.clone()));
        }
        let url = self.client.call_url(&call)?;
        for attempt in 0..2 {
            let request = self.client.prepare(&call, &url)?;
            let response = match self.client.transport.send(&request, timeout) {
                Ok(response) => response,
                Err(error @ Error::Transport(_)) => {
                    self.drop_connection();
                    if !self.options.reconnect {
                        return Err(error);
                    }
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            self.client.last_spki.clone_from(&response.spki);
            let signed = request.headers.contains("Signature");
            let mut response = response;
            if response.status == 200 {
                let found = response.headers.get("Content-Type");
                if media_type(found) != EVENT_STREAM {
                    return Err(Error::UnexpectedResponse {
                        message: format!(
                            "events: Content-Type {:?}, not {EVENT_STREAM}",
                            found.unwrap_or("")
                        ),
                        status: Some(200),
                    });
                }
                self.client.note("events", &response.headers);
                self.body = Some(response.body);
                return Ok(());
            }
            let body = read_body(&mut response.body, ERROR_BODY, "events").unwrap_or_default();
            let error = Client::<T>::error("events", response.status, &response.headers, &body);
            if attempt == 0 && signed {
                let retry = match &error {
                    Error::Problem(p) if p.kind == ProblemKind::SignatureExpired => {
                        self.client.adjust_clock(&response.headers)
                    }
                    Error::Problem(p) => p.kind == ProblemKind::SignatureReplayed,
                    _ => false,
                };
                if retry {
                    continue;
                }
            }
            if let Error::Problem(p) = &error {
                let (kind, after) = (p.kind, p.retry_after);
                if kind == ProblemKind::Gone || (self.options.reconnect && waits_on(&error)) {
                    let jitter = self.jitter();
                    self.state.refused(kind, after, jitter);
                    if kind != ProblemKind::Gone {
                        return Ok(());
                    }
                }
            }
            return Err(error);
        }
        Err(Error::document("events: the request could not be signed"))
    }

    fn next_event(&mut self) -> Option<Result<ServerEvent>> {
        loop {
            if self.stopped() && self.state.pending.is_empty() {
                return None;
            }
            if let Some(event) = self.state.pending.pop_front() {
                return Some(Ok(event));
            }
            if let Some(error) = self.state.error.take() {
                self.close();
                return Some(Err(error));
            }
            if self.state.closed {
                return None;
            }
            if self.body.is_none() {
                if self.state.wait > 0.0 {
                    (self.options.sleep)(Duration::from_secs_f64(self.state.wait));
                    self.state.wait = 0.0;
                }
                if self.stopped() {
                    return None;
                }
                if let Err(error) = self.connect() {
                    return Some(Err(error));
                }
                continue;
            }
            let mut chunk = [0u8; CHUNK];
            let read = match self.body.as_mut() {
                Some(body) => body.read(&mut chunk),
                None => continue,
            };
            let n = match read {
                Ok(n) => n,
                Err(e) => {
                    if self.stopped() {
                        return None;
                    }
                    self.drop_connection();
                    if !self.options.reconnect {
                        self.close();
                        return Some(Err(Error::Transport(format!(
                            "events: the connection failed: {e}"
                        ))));
                    }
                    continue;
                }
            };
            if n == 0 {
                self.drop_connection();
                if !self.options.reconnect {
                    self.state.closed = true;
                }
                continue;
            }
            match self.state.take(chunk.get(..n).unwrap_or(&[])) {
                Ok(true) => {
                    self.drop_connection();
                    if !self.options.reconnect {
                        self.state.closed = true;
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    self.close();
                    return Some(Err(error));
                }
            }
        }
    }
}

impl<T: Transport> Iterator for EventStream<'_, T> {
    type Item = Result<ServerEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_event()
    }
}
