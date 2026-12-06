//! Events (SPEC.md § 18): what changed, pushed on a stream (Server-Sent
//! Events) or read by long polling, to the callers that may see it.
//!
//! The server keeps the last [`EventOptions::keep`] events in memory. A
//! stream is a [`Body::Stream`] that blocks, on the thread that reads it, until
//! there is something to write; an adapter reads it on a thread of its own
//! (the [`axum_adapter`](super::axum_adapter) does).

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use super::auth::{Accounts, Caller, State as AccountState, Tokens, token_hash};
use super::caps::Hider;
use super::library::Library;
use super::paging::Since;
use super::pairing::slow_down;
use super::respond::{json_reply, platform_of, query};
use super::{Body, Problem, Reply, Request, Server};
use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::generated::models::{App, Changes, Event, Rating, RatingCap};
use crate::ratings::hidden_by_cap;
use crate::transport::Headers;

/// How long a stream stays open before the server ends it, by default.
const LIFETIME: Duration = Duration::from_secs(3600);

/// The limits of the events a server offers ([`Options::events`](super::Options::events)):
/// [`EventOptions::new`] gives the defaults.
#[derive(Clone)]
#[non_exhaustive]
pub struct EventOptions {
    /// The seconds between two lines on a stream at most (`limits.heartbeat`: 5 to 60, 15 by default).
    pub heartbeat: u32,
    /// How many streams a token holds at once (`limits.event_streams`, 1 or more, 2 by default);
    /// an anonymous caller, an address.
    pub streams: usize,
    /// The longest wait of a long poll, in seconds (`limits.wait`: 30 to 300, 60 by default).
    pub wait: u32,
    /// How many events are kept: an id older than the last `keep` is gone, 410 (10000 by default).
    pub keep: usize,
    /// How long a stream stays open before the server ends it (one hour by default);
    /// a client then connects again with the last id it read.
    pub lifetime: Duration,
    /// The seconds a client waits before it connects again, which the stream and `shutdown`
    /// say (5 by default, 1 to 3600).
    pub retry: u32,
    epoch: String,
}

impl EventOptions {
    /// The defaults, with an epoch drawn from `entropy`: the ids of events kept by
    /// another process are then too old (410), never mistaken for these.
    #[must_use]
    pub fn new(entropy: &dyn Entropy) -> Self {
        let mut raw = [0u8; 4];
        entropy.fill(&mut raw);
        Self {
            heartbeat: 15,
            streams: 2,
            wait: 60,
            keep: 10_000,
            lifetime: LIFETIME,
            retry: 5,
            epoch: crate::bytes::to_hex(&raw),
        }
    }

    pub(super) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if !(5..=60).contains(&self.heartbeat) {
            return Err(("events.heartbeat", "5 to 60 seconds (SPEC.md § 18.4)"));
        }
        if self.streams < 1 {
            return Err(("events.streams", "1 or more (SPEC.md § 18.4)"));
        }
        if !(30..=300).contains(&self.wait) {
            return Err(("events.wait", "30 to 300 seconds (SPEC.md § 18.4)"));
        }
        if self.keep < 1 {
            return Err(("events.keep", "1 or more"));
        }
        if !(1..=3600).contains(&self.retry) {
            return Err(("events.retry", "1 to 3600 seconds"));
        }
        Ok(())
    }
}

impl std::fmt::Debug for EventOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventOptions")
            .field("heartbeat", &self.heartbeat)
            .field("streams", &self.streams)
            .field("wait", &self.wait)
            .field("keep", &self.keep)
            .field("lifetime", &self.lifetime)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

/// Something of a library that changed, for the event `library` (SPEC.md § 18.2): its
/// family (`apps`, `titles`, `homebrew` or `cheats`), its platform, and what a rating cap
/// reads it by: the title it is about, or its own ratings (a homebrew entry's).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct LibraryChange {
    /// `apps`, `titles`, `homebrew` or `cheats`.
    pub family: String,
    /// The platform's name.
    pub platform: String,
    /// The title it is about, when it is about one.
    pub title_id: Option<String>,
    /// Its own ratings, when it has them (a homebrew entry).
    pub ratings: Option<Vec<Rating>>,
}

impl LibraryChange {
    /// A change of `family` on `platform`.
    #[must_use]
    pub fn new(family: &str, platform: &str) -> Self {
        Self {
            family: family.to_owned(),
            platform: platform.to_owned(),
            title_id: None,
            ratings: None,
        }
    }

    /// The change is about the title `title_id`.
    #[must_use]
    pub fn title(mut self, title_id: &str) -> Self {
        self.title_id = Some(title_id.to_owned());
        self
    }

    /// The change has its own `ratings`.
    #[must_use]
    pub fn rated(mut self, ratings: Option<Vec<Rating>>) -> Self {
        self.ratings = ratings;
        self
    }
}

/// What a library calls at each of its changes, with the position of its journal after
/// it (0 without a journal): see [`Library::on_change`].
pub type ChangeListener = Arc<dyn Fn(u64, Vec<LibraryChange>) + Send + Sync>;

/// The scope each event asks for (SPEC.md § 18.2); `ready` and `shutdown` go to every stream.
fn event_scope(event: &str) -> &'static str {
    match event {
        "library" => "library",
        "request" => "requests",
        "save" => "saves",
        "pairing" => "admin",
        "sync" => "sync.read",
        _ => "",
    }
}

/// An event as kept: its sequence number and id, its type and data, and who may see it.
pub(super) struct Recorded {
    seq: u64,
    id: String,
    event: &'static str,
    data: Map<String, Value>,
    user: Option<String>,
    platform: Option<String>,
    title_id: Option<String>,
    changes: Vec<LibraryChange>,
}

impl Recorded {
    /// An event of the server's own.
    pub(super) fn new(event: &'static str, data: Map<String, Value>) -> Self {
        Self {
            seq: 0,
            id: String::new(),
            event,
            data,
            user: None,
            platform: None,
            title_id: None,
            changes: Vec::new(),
        }
    }

    /// The account it is about, its platform and its title.
    pub(super) fn about(
        mut self,
        user: Option<&str>,
        platform: Option<&str>,
        title_id: Option<&str>,
    ) -> Self {
        self.user = user.map(str::to_owned);
        self.platform = platform.map(str::to_owned);
        self.title_id = title_id.map(str::to_owned);
        self
    }
}

#[derive(Default)]
struct HubState {
    seq: u64,
    /// The sequence numbers at or below it are gone.
    floor: u64,
    events: VecDeque<Arc<Recorded>>,
    streams: HashMap<String, usize>,
    stopping: bool,
}

/// A long poll's slot, free again however the poll ends.
struct PollSlot<'a> {
    hub: &'a Hub,
    key: String,
}

impl Drop for PollSlot<'_> {
    fn drop(&mut self) {
        self.hub.release(&self.key);
    }
}

/// What `wait_for` found.
enum Wait {
    Events(Vec<Arc<Recorded>>),
    Closed,
    Stopping,
    Timeout,
}

/// Keeps the events and wakes the streams and the long polls.
pub(super) struct Hub {
    pub(super) opts: EventOptions,
    since: Since,
    state: Mutex<HubState>,
    changed: Condvar,
}

impl Hub {
    pub(super) fn new(opts: EventOptions, since: Since) -> Self {
        Self {
            opts,
            since,
            state: Mutex::new(HubState::default()),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The token that is the id of the event `seq` (L-18.1-1): the journal's epoch and
    /// position, and the events' epoch and sequence number.
    fn id(&self, epoch: &str, position: u64, seq: u64) -> String {
        self.since
            .give_event(epoch, position, &self.opts.epoch, seq)
    }

    /// Keeps `event`, with the journal at `position` of `epoch`, and wakes whoever waits.
    pub(super) fn emit(&self, epoch: &str, position: u64, mut event: Recorded) {
        let mut state = self.lock();
        state.seq += 1;
        event.seq = state.seq;
        event.id = self.id(epoch, position, state.seq);
        state.events.push_back(Arc::new(event));
        while state.events.len() > self.opts.keep {
            if let Some(dropped) = state.events.pop_front() {
                state.floor = dropped.seq;
            }
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The last sequence number and the floor.
    fn state(&self) -> (u64, u64) {
        let state = self.lock();
        (state.seq, state.floor)
    }

    fn after(state: &HubState, seq: u64) -> Vec<Arc<Recorded>> {
        let from = state.events.partition_point(|e| e.seq <= seq);
        state.events.iter().skip(from).cloned().collect()
    }

    /// The events after `seq`, once there are some, or what ends the wait first: the
    /// server stopping, `closed` (nobody reads any more), or `until`.
    fn wait_for(&self, seq: u64, until: Instant, closed: &AtomicBool) -> Wait {
        let mut state = self.lock();
        loop {
            if closed.load(Ordering::SeqCst) {
                return Wait::Closed;
            }
            // What happened before the server stopped is told first.
            let found = Self::after(&state, seq);
            if !found.is_empty() {
                return Wait::Events(found);
            }
            if state.stopping {
                return Wait::Stopping;
            }
            let now = Instant::now();
            if now >= until {
                return Wait::Timeout;
            }
            state = self
                .changed
                .wait_timeout(state, until - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Reserves a stream's slot for `key`; false beyond the limit.
    fn take(&self, key: &str) -> bool {
        let mut state = self.lock();
        let held = state.streams.entry(key.to_owned()).or_insert(0);
        if *held >= self.opts.streams {
            return false;
        }
        *held += 1;
        true
    }

    fn release(&self, key: &str) {
        let mut state = self.lock();
        if let Some(held) = state.streams.get_mut(key) {
            if *held <= 1 {
                state.streams.remove(key);
            } else {
                *held -= 1;
            }
        }
    }

    /// A slot held for the length of a long poll, as many as a stream's.
    fn hold<'a>(&'a self, key: &str) -> Option<PollSlot<'a>> {
        self.take(key).then(|| PollSlot {
            hub: self,
            key: key.to_owned(),
        })
    }

    pub(super) fn stop(&self) {
        self.lock().stopping = true;
        self.changed.notify_all();
    }
}

/// The journal's epoch and position now; empty and 0 for a library without one.
fn journal_point(lib: &dyn Library) -> (String, u64) {
    lib.journal()
        .map_or_else(|| (String::new(), 0), |j| (j.epoch(), j.position()))
}

/// What a caller is, for what it may see (SPEC.md § 18.2).
struct Seer {
    name: Option<String>,
    scopes: Vec<String>,
    cap: Option<RatingCap>,
}

impl Seer {
    fn of(caller: &Caller) -> Self {
        Self {
            name: caller.name.clone(),
            scopes: caller.scopes.clone(),
            cap: caller.rating_cap.clone(),
        }
    }

    fn holds(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// What a caller's rating cap hides, read from the library's titles when an event needs it.
struct Hiding {
    lib: Arc<dyn Library>,
    cap: Option<RatingCap>,
    hider: Option<Hider>,
    loaded: bool,
}

impl Hiding {
    fn new(lib: &Arc<dyn Library>, cap: Option<RatingCap>) -> Self {
        Self {
            lib: Arc::clone(lib),
            cap,
            hider: None,
            loaded: false,
        }
    }

    /// Whether the title is hidden: what is not known to be shown is hidden.
    fn hides(&mut self, platform: &str, title_id: &str) -> bool {
        if !self.loaded {
            self.loaded = true;
            self.hider = Hider::read(self.lib.as_ref(), self.cap.clone()).ok();
        }
        self.hider
            .as_ref()
            .is_none_or(|hider| hider.hides(platform, title_id))
    }
}

/// An event's data for this caller, or `None` when it may not see it (SPEC.md § 18.2):
/// of its scopes and its account, of its platform when it named one, within its rating cap.
fn can_see(
    seer: &Seer,
    platform: Option<&str>,
    hiding: &mut Hiding,
    rec: &Recorded,
) -> Option<Map<String, Value>> {
    if rec.event == "ready" || rec.event == "shutdown" {
        return Some(rec.data.clone());
    }
    let scope = event_scope(rec.event);
    // An administrator sees every account's requests (SPEC.md § 11, L-11-6).
    let admin_sees = rec.event == "request" && seer.holds("admin");
    if scope.is_empty() || !(seer.holds(scope) || admin_sees) {
        return None;
    }
    if rec.event == "library" {
        let mut families = std::collections::BTreeSet::new();
        let mut platforms = std::collections::BTreeSet::new();
        for change in &rec.changes {
            if platform.is_some_and(|p| p != change.platform) {
                continue;
            }
            let hidden = seer.cap.is_some()
                && match (&change.ratings, &change.title_id) {
                    (Some(ratings), _) => hidden_by_cap(ratings, seer.cap.as_ref()),
                    (None, Some(title_id)) => hiding.hides(&change.platform, title_id),
                    (None, None) => false,
                };
            if !hidden {
                families.insert(change.family.clone());
                platforms.insert(change.platform.clone());
            }
        }
        if families.is_empty() {
            return None;
        }
        let mut data = Map::new();
        data.insert("schema".to_owned(), json!(SCHEMA));
        data.insert("families".to_owned(), json!(families));
        data.insert("platforms".to_owned(), json!(platforms));
        return Some(data);
    }
    if rec
        .user
        .as_deref()
        .is_some_and(|user| seer.name.as_deref() != Some(user) && !admin_sees)
    {
        return None;
    }
    if let (Some(wanted), Some(own)) = (platform, rec.platform.as_deref())
        && wanted != own
    {
        return None;
    }
    if seer.cap.is_some()
        && let (Some(title_id), Some(own)) = (rec.title_id.as_deref(), rec.platform.as_deref())
        && hiding.hides(own, title_id)
    {
        return None;
    }
    let mut data = rec.data.clone();
    if admin_sees && let Some(user) = &rec.user {
        // An administrator is told whose request it is.
        data.insert("user".to_owned(), json!(user));
    }
    Some(data)
}

/// An event as the stream writes it: its id, type, and its data on one line of JSON.
fn sse(id: &str, event: &str, data: &Map<String, Value>) -> Vec<u8> {
    let line = serde_json::to_string(data).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::new();
    if !id.is_empty() {
        out.push_str("id: ");
        out.push_str(id);
        out.push('\n');
    }
    out.push_str("event: ");
    out.push_str(event);
    out.push_str("\ndata: ");
    out.push_str(&line);
    out.push_str("\n\n");
    out.into_bytes()
}

fn document(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut data = Map::new();
    data.insert("schema".to_owned(), json!(SCHEMA));
    for (key, value) in pairs {
        data.insert((*key).to_owned(), value.clone());
    }
    data
}

/// Whether the token a stream was opened with still holds (SPEC.md § 18.1, L-18.1-8): it is
/// not revoked nor expired, its account is neither frozen nor deleted.
struct Alive {
    tokens: Arc<dyn Tokens>,
    accounts: Arc<dyn Accounts>,
    hash: String,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Alive {
    fn holds(&self) -> bool {
        self.tokens
            .find(&self.hash)
            .filter(|r| r.expires.is_none_or(|expires| (self.clock)() < expires))
            .and_then(|r| self.accounts.account(&r.account))
            .is_some_and(|account| !account.frozen)
    }
}

/// The body of a stream: it writes what the hub holds after the last event it wrote, a
/// heartbeat when it has none for a while, and ends when the server stops, the caller's
/// token stops holding, or its lifetime is over.
pub(super) struct EventStream {
    hub: Arc<Hub>,
    lib: Arc<dyn Library>,
    slot: Arc<Slot>,
    seer: Seer,
    platform: Option<String>,
    alive: Option<Alive>,
    last: u64,
    ready: String,
    started: bool,
    done: bool,
    pending: Vec<u8>,
    beat: Duration,
    beat_at: Instant,
    ends_at: Instant,
}

/// A stream's place among those its token or its address holds (SPEC.md § 18.4): freed
/// when the stream is dropped, or when nobody reads it any more, whichever comes first.
struct Slot {
    hub: Arc<Hub>,
    key: String,
    held: AtomicBool,
    closed: AtomicBool,
}

impl Slot {
    fn free(&self) {
        if self.held.swap(false, Ordering::SeqCst) {
            self.hub.release(&self.key);
        }
    }

    /// Nobody reads the stream any more: its slot is free at once, and a read that waits ends.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.free();
        // Taking the lock, so that a reader about to wait sees the flag or is woken.
        drop(self.hub.lock());
        self.hub.changed.notify_all();
    }
}

impl EventStream {
    fn holds(&self) -> bool {
        self.alive.as_ref().is_none_or(Alive::holds)
    }

    fn advance(&mut self) {
        if !self.started {
            self.started = true;
            let mut out =
                format!("retry: {}\n\n", u64::from(self.hub.opts.retry) * 1000).into_bytes();
            out.extend(sse(&self.ready, "ready", &document(&[])));
            self.pending = out;
            return;
        }
        let until = self.beat_at.min(self.ends_at);
        match self.hub.wait_for(self.last, until, &self.slot.closed) {
            Wait::Closed => self.done = true,
            Wait::Stopping => {
                let (epoch, position) = journal_point(self.lib.as_ref());
                let (seq, _) = self.hub.state();
                let id = self.hub.id(&epoch, position, seq);
                self.pending = sse(
                    &id,
                    "shutdown",
                    &document(&[("retry", json!(self.hub.opts.retry))]),
                );
                self.done = true;
            }
            Wait::Timeout => {
                if Instant::now() >= self.ends_at || !self.holds() {
                    self.done = true;
                    return;
                }
                self.pending = b": heartbeat\n\n".to_vec();
                self.beat_at = Instant::now() + self.beat;
            }
            Wait::Events(found) => {
                if !self.holds() {
                    self.done = true;
                    return;
                }
                let mut hiding = Hiding::new(&self.lib, self.seer.cap.clone());
                let mut out = Vec::new();
                for event in found {
                    self.last = event.seq;
                    if let Some(data) =
                        can_see(&self.seer, self.platform.as_deref(), &mut hiding, &event)
                    {
                        out.extend(sse(&event.id, event.event, &data));
                    }
                }
                if !out.is_empty() {
                    self.pending = out;
                    self.beat_at = Instant::now() + self.beat;
                }
            }
        }
    }
}

impl Read for EventStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pending.is_empty() {
            if self.done {
                return Ok(0);
            }
            self.advance();
        }
        let count = buf.len().min(self.pending.len());
        for (slot, byte) in buf.iter_mut().zip(self.pending.drain(..count)) {
            *slot = byte;
        }
        Ok(count)
    }
}

impl Drop for EventStream {
    fn drop(&mut self) {
        self.slot.free();
    }
}

impl Server {
    fn hub(&self) -> Result<&Arc<Hub>, Problem> {
        self.events
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    /// The journal's epoch and position now; empty and 0 for a library without one.
    pub(super) fn journal_point(&self) -> (String, u64) {
        journal_point(self.lib.as_ref())
    }

    /// Keeps an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) for
    /// the streams that may see it. It does nothing without events.
    pub(super) fn emit(&self, event: Recorded) {
        if let Some(hub) = &self.events {
            let (epoch, position) = self.journal_point();
            hub.emit(&epoch, position, event);
        }
    }

    /// Tells the streams that the library changed, for the event `library` (SPEC.md § 18.2),
    /// each caller being told only of the families and platforms of which it sees a change. A
    /// [`MemoryLibrary`](super::MemoryLibrary) does it by itself; a library that does not tell
    /// the server of its changes ([`Library::on_change`]) calls this.
    pub fn library_changed(&self, changes: Vec<LibraryChange>) {
        if changes.is_empty() {
            return;
        }
        if let Some(hub) = &self.events {
            let (epoch, position) = self.journal_point();
            publish_library(hub, &epoch, position, changes);
        }
    }

    /// Tells every stream that the server stops (`shutdown`, L-18.2-2) and ends them: call it
    /// before the application stops on purpose. A stream opened after it ends at once.
    pub fn shutdown(&self) {
        if let Some(hub) = &self.events {
            hub.stop();
        }
    }

    /// Whether the request is a long poll (SPEC.md § 18.3): `changes` with a `wait`, of a
    /// server with events.
    pub(super) fn long_poll(&self, request: &Request) -> bool {
        self.events.is_some()
            && url::form_urlencoded::parse(request.query.as_bytes()).any(|(key, _)| key == "wait")
    }

    /// What `caller` may open a stream with (SPEC.md § 18): any account that is not
    /// frozen and holds a scope; an anonymous caller of a public server holds `library`.
    pub(super) fn allow_events(caller: &Caller) -> Result<(), Problem> {
        match caller.state {
            AccountState::Anonymous if caller.scopes.is_empty() => Err(Problem::unauthorized(
                "This server asks for a token: pair this device first.",
                false,
            )),
            AccountState::Frozen => Err(Problem::new(
                403,
                "account_frozen",
                "This account may do nothing for now.",
            )),
            _ if caller.scopes.is_empty() => Err(Problem::new(
                403,
                "forbidden",
                "This token holds no scope that events are about.",
            )),
            _ => Ok(()),
        }
    }

    /// The sequence number a stream or a long poll starts after: the token's, or now's
    /// without one; and the id to answer `ready` with, made again from what the token holds,
    /// never the text the client sent. A token the server never gave is a 400, one too old
    /// (another process, events dropped) a 410 (L-18.1-4).
    fn event_start(&self, since: Option<&str>) -> Result<(u64, String), Problem> {
        let hub = self.hub()?;
        let (seq, floor) = hub.state();
        let Some(since) = since else {
            let (epoch, position) = self.journal_point();
            return Ok((seq, hub.id(&epoch, position, seq)));
        };
        let token = hub.since.open_event(since)?;
        let Some(last) = token
            .events
            .as_deref()
            .zip(token.last)
            .filter(|(epoch, last)| *epoch == hub.opts.epoch && *last >= floor)
            .map(|(_, last)| last)
        else {
            return Err(Problem::gone(
                "This event id is too old for this server: read again, then connect without one.",
            ));
        };
        if last > seq {
            return Err(Problem::bad_request(
                "Unknown event id: one this server never gave.",
            ));
        }
        Ok((last, hub.id(&token.epoch, token.position, last)))
    }

    /// What a stream's slot is counted against: the token, or an anonymous caller's address.
    fn stream_key(request: &Request) -> String {
        match request.headers.get("Authorization") {
            Some(header) if !header.trim().is_empty() => {
                // The token alone: `Bearer T`, `bearer T` and `Bearer  T` are one caller (the
                // authentication reads them alike), so they share their slots.
                let header = header.trim();
                let token = header
                    .split_once(char::is_whitespace)
                    .map_or(header, |(_, t)| t.trim());
                format!("t:{}", token_hash(token))
            }
            _ => format!(
                "a:{}",
                request.remote.map(|ip| ip.to_string()).unwrap_or_default()
            ),
        }
    }

    /// `GET <base>/v1/events` (SPEC.md § 18.1): a stream of Server-Sent Events.
    pub(super) fn handle_events(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let hub = self.hub()?;
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let since = q.get("since").cloned().or_else(|| {
            request
                .headers
                .get("Last-Event-ID")
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
        });
        let (last, ready) = self.event_start(since.as_deref())?;
        let key = Self::stream_key(request);
        if !hub.take(&key) {
            return Err(slow_down(
                i64::from(hub.opts.heartbeat),
                &format!(
                    "At most {} event streams at once (SPEC.md § 18.4).",
                    hub.opts.streams
                ),
            ));
        }
        let alive = match (&self.gate, caller.name.is_some()) {
            (Some(gate), true) => request
                .headers
                .get("Authorization")
                .and_then(|h| h.split_once(' '))
                .map(|(_, token)| Alive {
                    tokens: Arc::clone(&gate.auth.tokens),
                    accounts: Arc::clone(&gate.auth.accounts),
                    hash: token_hash(token.trim()),
                    clock: Arc::clone(&self.clock),
                }),
            _ => None,
        };
        let beat = Duration::from_secs(u64::from(hub.opts.heartbeat));
        let now = Instant::now();
        let slot = Arc::new(Slot {
            hub: Arc::clone(hub),
            key,
            held: AtomicBool::new(true),
            closed: AtomicBool::new(false),
        });
        let close = Arc::clone(&slot);
        let stream = EventStream {
            hub: Arc::clone(hub),
            lib: Arc::clone(&self.lib),
            slot,
            seer: Seer::of(caller),
            platform,
            alive,
            last,
            ready,
            started: false,
            done: false,
            pending: Vec::new(),
            beat,
            beat_at: now + beat,
            ends_at: now + hub.opts.lifetime,
        };
        let mut headers = Headers::new();
        headers.set("Content-Type", "text/event-stream");
        headers.set("Cache-Control", "no-store");
        headers.set("X-Accel-Buffering", "no");
        // The end of a stream is the end of its connection.
        headers.set("Connection", "close");
        headers.set("Vary", "Authorization, Lantern-Platform");
        Ok(Reply {
            status: 200,
            headers,
            body: if request.method == "HEAD" {
                Body::Empty
            } else {
                Body::Stream {
                    reader: Box::new(stream),
                    close: Arc::new(move || close.close()),
                }
            },
        })
    }

    /// `GET <base>/v1/changes?since=&wait=` (SPEC.md § 18.3): the changes, and the events
    /// after `since` that the stream would send this caller, once there is one or `wait`
    /// seconds have passed.
    #[allow(clippy::too_many_lines)]
    pub(super) fn handle_long_poll(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let hub = self.hub()?;
        let q = query(request)?;
        let wait = q.get("wait").map(String::as_str).unwrap_or_default();
        let since = q.get("since").map(String::as_str).unwrap_or_default();
        let seconds = if !wait.is_empty() && wait.bytes().all(|b| b.is_ascii_digit()) {
            wait.parse::<u64>().ok()
        } else {
            None
        };
        let (Some(seconds), false) = (seconds, since.is_empty()) else {
            return Err(Problem::bad_request(
                "wait is a number of seconds, from 0, with since (SPEC.md § 18.3).",
            ));
        };
        let platform = platform_of(request, &q, false)?;
        let (start, _) = self.event_start(Some(since))?;
        // A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4),
        // counted apart.
        let Some(_slot) = hub.hold(&format!("p:{}", Self::stream_key(request))) else {
            return Err(slow_down(
                i64::from(hub.opts.heartbeat),
                &format!(
                    "At most {} event streams at once (SPEC.md § 18.4).",
                    hub.opts.streams
                ),
            ));
        };
        let seer = Seer::of(caller);
        let mut hiding = Hiding::new(&self.lib, caller.rating_cap.clone());
        let until = Instant::now() + Duration::from_secs(seconds.min(u64::from(hub.opts.wait)));
        let mut examined = start;
        let mut found: Vec<Event> = Vec::new();
        let never = AtomicBool::new(false);
        while let Wait::Events(events) = hub.wait_for(examined, until, &never) {
            for event in events {
                examined = event.seq;
                if let Some(data) = can_see(&seer, platform.as_deref(), &mut hiding, &event)
                    && let Ok(event) = serde_json::from_value::<Event>(
                        json!({"id": event.id, "event": event.event, "data": data}),
                    )
                {
                    found.push(event);
                }
            }
            if !found.is_empty() {
                break;
            }
        }
        let (epoch, position) = self.journal_point();
        let mut added: Vec<App> = Vec::new();
        let mut removed: Vec<String> = Vec::new();
        if let Some(journal) = self.lib.journal()
            && Self::allow(caller, "library").is_ok()
        {
            let after = self.since.position(
                "s",
                since,
                &journal.epoch(),
                journal.oldest(),
                journal.position(),
            )?;
            let (apps, gone) = journal
                .app_changes(after, platform.as_deref())
                .map_err(|e| self.fail(request, e))?;
            let hider = self.hider(request, caller)?;
            added = apps
                .into_iter()
                .filter(|a| a.platform != "web" && !hider.hides(&a.platform, &a.title_id))
                .map(|a| self.complete(a))
                .collect();
            removed = gone;
        }
        let document = Changes {
            schema: SCHEMA,
            added,
            removed,
            since: hub.id(&epoch, position, examined),
            events: Some(found),
            ..Changes::default()
        };
        let mut reply = json_reply(request, 200, &document)?;
        reply.headers.set("Cache-Control", "no-store");
        Ok(reply)
    }
}

/// Keeps a `library` event of `changes`.
pub(super) fn publish_library(hub: &Hub, epoch: &str, position: u64, changes: Vec<LibraryChange>) {
    let mut event = Recorded::new("library", document(&[]));
    event.changes = changes;
    hub.emit(epoch, position, event);
}

/// The listener a server gives its library: each change is kept as a `library` event, under
/// the journal's epoch at the position the library gives.
pub(super) fn listener(hub: &Arc<Hub>, epoch: String) -> ChangeListener {
    let hub = Arc::clone(hub);
    Arc::new(move |position, changes| {
        if !changes.is_empty() {
            publish_library(&hub, &epoch, position, changes);
        }
    })
}

/// The data of a request event (SPEC.md § 18.2).
pub(super) fn request_data(id: &str, platform: &str, title_id: &str, status: &str) -> Recorded {
    let mut pairs = vec![
        ("id", json!(id)),
        ("platform", json!(platform)),
        ("title_id", json!(title_id)),
    ];
    if status == "deleted" {
        pairs.push(("deleted", json!(true)));
    } else {
        pairs.push(("status", json!(status)));
    }
    Recorded::new("request", document(&pairs))
}

/// The data of a sync event (SPEC.md § 18.2): a collection changed, at its revision `rev`
/// (0 for one that was erased).
pub(super) fn sync_data(collection: &str, rev: i64) -> Recorded {
    Recorded::new(
        "sync",
        document(&[("collection", json!(collection)), ("rev", json!(rev))]),
    )
}

/// The data of a save event (SPEC.md § 18.2).
pub(super) fn save_data(save: &crate::generated::models::Save, device: Option<&str>) -> Recorded {
    let mut pairs = vec![
        ("platform", json!(save.platform)),
        ("title_id", json!(save.title_id)),
        ("save_id", json!(save.save_id)),
        ("created", json!(save.created)),
    ];
    if let Some(device) = device.or(save.device.as_deref()) {
        pairs.push(("device", json!(device)));
    }
    Recorded::new("save", document(&pairs))
}

/// The data of a pairing event (SPEC.md § 18.2): the pairing as § 5.7 lists it.
pub(super) fn pairing_data(pairing: &super::PendingPairing) -> Recorded {
    let mut pairs = vec![
        ("id", json!(pairing.id)),
        ("code", json!(pairing.code)),
        ("device", json!(pairing.device)),
        ("scopes", json!(pairing.scopes)),
        (
            "created",
            json!(super::time::format_rfc3339(pairing.created)),
        ),
        (
            "expires",
            json!(super::time::format_rfc3339(pairing.expires)),
        ),
    ];
    if let Some(key) = &pairing.key_fingerprint {
        pairs.push(("key", json!(key)));
    }
    Recorded::new("pairing", document(&pairs))
}
