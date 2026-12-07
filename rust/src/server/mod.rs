//! A library served over Lantern (SPEC.md): a [`Server`] that answers a
//! [`Request`] with a [`Reply`], over a [`Library`] the application implements.
//!
//! The server does no input or output of its own: whatever listens (the
//! [`axum_adapter`], or a few lines over any HTTP server) hands it requests.
//! It draws no random bytes and reads no clock but the ones it is given
//! ([`Options`]).
//!
//! ```
//! use std::sync::Arc;
//! use lantern_protocol::client::Entropy;
//! use lantern_protocol::server::{MemoryLibrary, Options, Request, Server};
//! use lantern_protocol::transport::Headers;
//!
//! struct Fixed;
//! impl Entropy for Fixed {
//!     fn fill(&self, buffer: &mut [u8]) {
//!         buffer.fill(4);
//!     }
//! }
//!
//! let options = Options::new("3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f", "Living room shelf", &Fixed);
//! let library = MemoryLibrary::new(&options.base, Arc::new(Fixed));
//! let server = Server::new(Arc::new(library), options)?;
//! let reply = server.handle(&Request {
//!     method: "GET".into(),
//!     path: "/.well-known/lantern".into(),
//!     query: String::new(),
//!     headers: Headers::new(),
//!     body: Vec::new(),
//!     secure: true,
//!     remote: None,
//! });
//! assert_eq!(reply.status, 200);
//! # Ok::<(), lantern_protocol::Error>(())
//! ```
//!
//! This version serves the family `library` (the handshake, the platforms, the
//! apps, what a device is missing, and the files with ranges and their
//! digest), the other families that read it, saves, requests, the
//! administration, events, the grants of `peers` and `sync`, and the way to a token. Given no [`Auth`], it serves the library
//! anonymously, the scope `library` for everyone, and refuses a request that
//! carries a token with 401, as SPEC.md § 4.2 says of a token the server does
//! not know. Given an [`Auth`] (accounts and tokens the application keeps), it
//! pairs devices (SPEC.md § 5.2), takes tokens bound to a device key and checks
//! the signature of each request they carry (§ 5.4), and answers an anonymous
//! call as the library is public or private. TLS is the application's
//! (SPEC.md § 2): the server does not check that a plain request comes from a
//! loopback address, whatever listens does.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::client::Entropy;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    Account, App, AppsPage, Handshake, HandshakeAuth, Limits, MissingRequest, Software,
};
use crate::homebrew::caseless_key;
use crate::limits::{NAME, PAGE_ITEMS, clip, load_json};
use crate::missing::missing;
use crate::transport::Headers;
use crate::variants::{FORMAT_WORD, REQUIRES_TOKEN, WORDS_MAX};
use crate::vocabulary::{CORE_ID, FAMILIES, WORD, is_platform};

mod admin;
mod auth;
#[cfg(feature = "axum")]
pub mod axum_adapter;
mod caps;
mod coding_cache;
mod cors;
mod deltas;
mod discovery;
mod events;
mod families;
mod files;
mod library;
pub mod mdns;
mod paging;
mod pairing;
mod peers;
mod problem;
mod requests;
mod respond;
mod saves;
pub mod static_export;
mod sync;
mod time;

pub use admin::{AccountAdmin, AdminError, Invitation};
pub use auth::{
    AccountInfo, Accounts, Approver, Auth, MemoryAccounts, MemoryTokens, StoreError, TokenRecord,
    Tokens, token_hash,
};
pub use discovery::Discovery;
pub use events::{ChangeListener, EventOptions, LibraryChange};
pub use library::{
    CheatDraft, File, Journal, Library, MemoryLibrary, Source, file_path, media_path,
};
pub use pairing::PendingPairing;
pub use peers::{GRANT_LIFETIME, PeersOptions};
pub use problem::{LibraryError, PROBLEM_LANGUAGE, Problem};
pub use requests::{MemoryRequests, RequestStore, StoredRequest};
pub use saves::{MemorySaves, SAVE_SCHEME, SaveLimits, SaveOptions, SaveStore, UploadSession};
pub use sync::{
    MemorySync, SYNC_ITEMS, SYNC_ITEMS_LIMIT, SyncError, SyncOverview, SyncRead, SyncStore,
    SyncWriteRequest,
};

use auth::{Caller, Gate};
use events::Hub;
use paging::{Cursors, Key, Sealer, Since, SortKey, page_size, scope};
use respond::{json_reply, platform_of, problem_reply, query};

/// A request body above this many bytes is a 413 here, well within SPEC.md
/// § 13's 32 MiB: room for a cheat set of 1 MiB written as JSON, escapes included.
pub const BODY_LIMIT: usize = 3 << 20;

/// The most a document other than a cheat set may be here.
const DOCUMENT_LIMIT: usize = 1 << 20;

/// The path of the handshake at the root of an origin (SPEC.md § 4.2).
pub const WELL_KNOWN: &str = "/.well-known/lantern";

const HSTS_MIN: u32 = 15_552_000;

/// What is told of a failure in the server: the request, and what failed.
pub type ErrorHook = Arc<dyn Fn(&Request, &str) + Send + Sync>;

/// A request, as whatever listens gives it to the server.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// `GET`, `POST`…
    pub method: String,
    /// The path as it came, percent-encoded, without the query.
    pub path: String,
    /// The query as it came, without the `?`.
    pub query: String,
    /// The headers.
    pub headers: Headers,
    /// The body. A body above [`BODY_LIMIT`] may be given as [`BODY_LIMIT`] + 1
    /// bytes: the server answers 413 without reading it.
    pub body: Vec<u8>,
    /// Whether the request came over TLS: an answer then carries `Strict-Transport-Security`.
    pub secure: bool,
    /// The address the request came from, when the listener knows it: the key of
    /// the limits on pairing (SPEC.md § 5.2). `None` puts every caller in one.
    pub remote: Option<IpAddr>,
}

impl std::fmt::Debug for Request {
    /// Without credentials in the headers, and the body as its length.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("headers", &self.headers)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("secure", &self.secure)
            .field("remote", &self.remote)
            .finish()
    }
}

impl Request {
    /// A request of no one, for what the server tells [`Options::on_error`] of a failure outside a request.
    pub(crate) fn internal() -> Self {
        Self {
            method: String::new(),
            path: String::new(),
            query: String::new(),
            headers: Headers::new(),
            body: Vec::new(),
            secure: false,
            remote: None,
        }
    }
}

/// The body of a [`Reply`].
pub enum Body {
    /// No body.
    Empty,
    /// A body in memory.
    Bytes(Vec<u8>),
    /// A body that is not over until the reader says so, and that may wait for its
    /// bytes: a stream of events (SPEC.md § 18.1). It has no length; whatever sends it
    /// reads it on a thread that may wait. When the caller is gone, it calls `close` (and
    /// drops the reader once it can): the stream frees what it held, such as its slot of
    /// [`EventOptions::streams`], and its reader ends.
    Stream {
        /// The bytes, as they come.
        reader: Box<dyn Read + Send>,
        /// Told that nobody reads any more; callable more than once.
        close: Arc<dyn Fn() + Send + Sync>,
    },
    /// A body read as it is sent: a file, or a range of one.
    Reader {
        /// The bytes.
        reader: Box<dyn Read + Send>,
        /// How many there are (the answer's `Content-Length`).
        length: u64,
    },
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
            Self::Stream { .. } => f.write_str("Stream"),
            Self::Reader { length, .. } => write!(f, "Reader({length} bytes)"),
        }
    }
}

/// An answer: its status and headers, and its body.
#[derive(Debug)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The headers.
    pub headers: Headers,
    /// The body.
    pub body: Body,
}

impl Reply {
    /// The body whole, read to the end (for tests and small answers).
    ///
    /// # Errors
    ///
    /// When a reader fails.
    pub fn into_bytes(self) -> std::io::Result<Vec<u8>> {
        match self.body {
            Body::Empty => Ok(Vec::new()),
            Body::Bytes(bytes) => Ok(bytes),
            Body::Stream { mut reader, .. } | Body::Reader { mut reader, .. } => {
                let mut out = Vec::new();
                reader.read_to_end(&mut out)?;
                Ok(out)
            }
        }
    }
}

/// What a [`Server`] is made with.
#[derive(Clone)]
#[non_exhaustive]
pub struct Options {
    /// The server's `uid`, a random UUID of version 4 or 7 that never changes (SPEC.md § 4.2).
    pub uid: String,
    /// The server's name.
    pub name: String,
    /// The path every route lives under (`/api/lantern` by default).
    pub base: String,
    /// The application's name, as the handshake says it; empty is left out.
    pub software_name: String,
    /// Its version; empty is left out.
    pub software_version: String,
    /// A message for people (SPEC.md § 4.2), in `language`; empty is none.
    pub motd: String,
    /// The language of `motd` (`en` by default).
    pub language: String,
    /// The most items on a page, 1 to 1000 (500 by default).
    pub page_limit: usize,
    /// What a request without `page_size` gets (100 by default).
    pub default_page_size: usize,
    /// The secret that seals cursors; the random bytes of [`Options::new`] by
    /// default, so a cursor given before a restart is then refused as one the
    /// server never gave. Keep one for cursors that survive restarts.
    pub secret: Vec<u8>,
    /// How long a cursor is good (one hour by default).
    pub cursor_lifetime: Duration,
    /// Fixes the handshake's list of platforms; by default, those of the library's apps.
    pub platforms: Option<Vec<String>>,
    /// The origins whose pages may read the server (`https://app.example.org`),
    /// or `*`; none until named (SPEC.md § 2.5).
    pub cors_origins: Vec<String>,
    /// Sends `Strict-Transport-Security` on every answer, over TLS or not (behind
    /// a proxy that ends it); an answer over TLS always carries it.
    pub hsts: bool,
    /// Its `max-age` in seconds (31536000 by default, six months at least).
    pub hsts_max_age: u32,
    /// Told of what fails in the server (a library's error), before it answers 500.
    pub on_error: Option<ErrorHook>,
    /// How the server knows who calls and pairs devices (SPEC.md § 5); `None`,
    /// the default, serves the library to everyone and takes no token.
    pub auth: Option<Auth>,
    /// Save backups served (SPEC.md § 9): where they are kept and the limits;
    /// `None`, the default, serves none. They need [`Options::auth`].
    pub saves: Option<SaveOptions>,
    /// Where the requests for games are kept (SPEC.md § 11); `None`, the
    /// default, serves none. They need [`Options::auth`].
    pub requests: Option<Arc<dyn RequestStore>>,
    /// Events (SPEC.md § 18): what changed, pushed on a stream at `<base>/v1/events` and
    /// read by long polling at `changes?wait=`; `None`, the default, serves none. The server
    /// keeps them in memory: [`Server::library_changed`] tells it of changes a library does
    /// not tell by itself ([`Library::on_change`]), [`Server::shutdown`] ends the streams.
    pub events: Option<EventOptions>,
    /// Mirrors and peers (SPEC.md § 19): the grant key, which the handshake's `peers` names,
    /// and how long a grant is good; `None`, the default, gives no grant. The library
    /// names its mirrors itself, in its apps' and packages' `mirrors`.
    pub peers: Option<PeersOptions>,
    /// Where the sync data of the accounts is kept (SPEC.md § 20): the collections `wishes` and
    /// `installed`, with the scopes `sync.read` and `sync.write`; `None`, the default,
    /// serves none. It needs [`Options::auth`]; [`MemorySync`] keeps it in memory.
    pub sync: Option<Arc<dyn SyncStore>>,
    /// The clock, in Unix seconds, for the cursors, the signatures and the
    /// pairings; the system's by default.
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Options {
    /// Options with the given `uid` and `name`, the random bytes of `entropy`
    /// for the cursors' secret, and the defaults for the rest.
    #[must_use]
    pub fn new(uid: &str, name: &str, entropy: &dyn Entropy) -> Self {
        let mut secret = vec![0u8; 32];
        entropy.fill(&mut secret);
        Self {
            uid: uid.to_owned(),
            name: name.to_owned(),
            base: "/api/lantern".to_owned(),
            software_name: String::new(),
            software_version: String::new(),
            motd: String::new(),
            language: "en".to_owned(),
            page_limit: 500,
            default_page_size: 100,
            secret,
            cursor_lifetime: Duration::from_secs(3600),
            platforms: None,
            cors_origins: Vec::new(),
            hsts: false,
            hsts_max_age: 31_536_000,
            on_error: None,
            auth: None,
            saves: None,
            requests: None,
            events: None,
            peers: None,
            sync: None,
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
            }),
        }
    }
}

/// A random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address.
pub(crate) fn valid_uid(uid: &str) -> bool {
    let bytes = uid.as_bytes();
    crate::uid::is_uuid(uid)
        && !uid.bytes().any(|b| b.is_ascii_uppercase())
        && matches!(bytes.get(14), Some(b'4' | b'7'))
        && matches!(bytes.get(19), Some(b'8' | b'9' | b'a' | b'b'))
}

/// The server: an answer for each [`Request`].
pub struct Server {
    lib: Arc<dyn Library>,
    uid: String,
    name: String,
    pub(crate) base: String,
    software: Option<(String, Option<String>)>,
    motd: Option<(String, String)>,
    limit: usize,
    size: usize,
    fixed: Option<Vec<String>>,
    cursors: Cursors,
    since: Since,
    cheats_lock: std::sync::Mutex<()>,
    pub(crate) origins: HashSet<String>,
    pub(crate) hsts: bool,
    pub(crate) hsts_age: u32,
    on_error: Option<ErrorHook>,
    pub(crate) gate: Option<Gate>,
    saves: Option<SaveOptions>,
    saves_lock: std::sync::Mutex<()>,
    requests: Option<requests::Requests>,
    events: Option<Arc<Hub>>,
    peers: Option<PeersOptions>,
    sync: Option<Arc<dyn SyncStore>>,
    pub(crate) clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Server {
    /// A server over `library`.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] when an option is not what SPEC.md allows: a `uid`
    /// that is not a random UUID, a `base` that is not a path, a page limit
    /// beyond 1000, a platform or an origin that is not one.
    #[allow(clippy::too_many_lines)]
    pub fn new(library: Arc<dyn Library>, options: Options) -> Result<Self> {
        if !valid_uid(&options.uid) {
            return Err(Error::field(
                "a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address",
                "uid",
            ));
        }
        if options.name.is_empty() {
            return Err(Error::field("a server needs a name", "name"));
        }
        if !options.base.starts_with('/') || options.base.ends_with('/') {
            return Err(Error::field("a path such as /api/lantern", "base"));
        }
        if options.page_limit < 1 || options.page_limit > PAGE_ITEMS {
            return Err(Error::field(
                format!("1 to {PAGE_ITEMS} (SPEC.md § 13)"),
                "page_limit",
            ));
        }
        if options.default_page_size < 1 {
            return Err(Error::field("a positive integer", "default_page_size"));
        }
        if options.hsts_max_age < HSTS_MIN {
            return Err(Error::field(
                "15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)",
                "hsts_max_age",
            ));
        }
        if options.secret.is_empty() {
            return Err(Error::field("no secret for the cursors", "secret"));
        }
        if let Some(auth) = &options.auth
            && let Err((field, expected)) = auth.valid()
        {
            return Err(Error::field(expected, field));
        }
        if options.auth.is_none()
            && (options.saves.is_some() || options.requests.is_some() || options.sync.is_some())
        {
            return Err(Error::field(
                "backups, requests and sync data belong to accounts: give auth",
                "auth",
            ));
        }
        if let Some(peers) = &options.peers {
            peers.valid()?;
        }
        if let Some(sync) = &options.sync
            && !(1..=SYNC_ITEMS_LIMIT).contains(&sync.limit())
        {
            return Err(Error::field(
                "1 to 100000 items (SPEC.md § 13)",
                "sync.limit",
            ));
        }
        if let Some(saves) = &options.saves {
            if let Err((field, expected)) = saves.limits.valid() {
                return Err(Error::field(expected, field));
            }
            if saves.limits.chunk > BODY_LIMIT.max(saves.limits.body) {
                return Err(Error::field(
                    "a chunk fits in a request body: the save body limit or 3 MiB at most",
                    "saves.limits.chunk",
                ));
            }
        }
        if let Some(events) = &options.events
            && let Err((field, expected)) = events.valid()
        {
            return Err(Error::field(expected, field));
        }
        let mut fixed = None;
        if let Some(platforms) = &options.platforms {
            if let Some(bad) = platforms.iter().find(|p| !is_platform(p)) {
                return Err(Error::field(
                    format!("{bad:?} is not a platform's name"),
                    "platforms",
                ));
            }
            let mut sorted = platforms.clone();
            sorted.sort();
            sorted.dedup();
            fixed = Some(sorted);
        }
        let mut origins = HashSet::new();
        for origin in &options.cors_origins {
            if origin != "*" && !cors::ORIGIN.is_match(origin) {
                return Err(Error::field(
                    format!("{origin:?} is not an origin (https://app.example.org) or *"),
                    "cors_origins",
                ));
            }
            origins.insert(origin.clone());
        }
        let lifetime = i64::try_from(options.cursor_lifetime.as_secs()).unwrap_or(i64::MAX);
        let events = options.events.map(|opts| {
            Arc::new(Hub::new(
                opts,
                Since::new(Sealer::new(options.secret.clone())),
            ))
        });
        if let Some(hub) = &events {
            let epoch = library.journal().map(Journal::epoch).unwrap_or_default();
            library.on_change(events::listener(hub, epoch));
        }
        Ok(Self {
            lib: library,
            uid: options.uid,
            name: clip(&options.name, NAME),
            base: options.base,
            software: (!options.software_name.is_empty()).then(|| {
                (
                    options.software_name.clone(),
                    (!options.software_version.is_empty())
                        .then(|| options.software_version.clone()),
                )
            }),
            motd: (!options.motd.is_empty())
                .then(|| (options.motd.clone(), options.language.clone())),
            limit: options.page_limit,
            size: options.default_page_size,
            fixed,
            since: Since::new(Sealer::new(options.secret.clone())),
            cheats_lock: std::sync::Mutex::new(()),
            cursors: Cursors::new(
                Sealer::new(options.secret),
                lifetime,
                Arc::clone(&options.clock),
            ),
            origins,
            hsts: options.hsts,
            hsts_age: options.hsts_max_age,
            on_error: options.on_error,
            gate: options.auth.map(Gate::new),
            saves: options.saves,
            saves_lock: std::sync::Mutex::new(()),
            requests: options.requests.map(|store| requests::Requests {
                store,
                lock: std::sync::Mutex::new(()),
            }),
            events,
            peers: options.peers,
            sync: options.sync,
            clock: options.clock,
        })
    }

    /// The server's `uid`.
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// The server's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The path the routes live under.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The most a request's body may be (SPEC.md § 13): [`BODY_LIMIT`], or the
    /// largest backup sent in one request when it is larger. A listener reads
    /// no more than this, and hands the server one byte over for a body
    /// that is larger, so that it answers 413 without reading it.
    #[must_use]
    pub fn body_limit(&self) -> usize {
        self.saves
            .as_ref()
            .map_or(BODY_LIMIT, |saves| BODY_LIMIT.max(saves.limits.body))
    }

    /// Whether `path` is one of the server's: the handshake, or below its base.
    #[must_use]
    pub fn owns(&self, path: &str) -> bool {
        path == WELL_KNOWN
            || self.cors_route(path)
            || self.gate.as_ref().is_some_and(|g| g.auth.pair_path == path)
    }

    /// Told of a failure: it answers 500.
    pub(crate) fn failed(&self, request: &Request, message: &str) -> Problem {
        if let Some(on_error) = &self.on_error {
            on_error(request, message);
        }
        Problem::internal()
    }

    fn fail(&self, request: &Request, error: LibraryError) -> Problem {
        match error {
            LibraryError::Problem(problem) => problem,
            LibraryError::Other(other) => self.failed(request, &other.to_string()),
        }
    }

    /// The answer to `request`. It never panics: a failure of the server
    /// answers 500 `internal` (SPEC.md § 12).
    #[must_use]
    pub fn handle(&self, request: &Request) -> Reply {
        let mut reply =
            catch_unwind(AssertUnwindSafe(|| self.dispatch(request))).unwrap_or_else(|_| {
                let problem = self.failed(request, "panic");
                problem_reply(request, &problem)
            });
        self.decorate(request, &mut reply);
        reply
    }

    fn dispatch(&self, request: &Request) -> Reply {
        if request.method == "OPTIONS" && self.cors_route(&request.path) {
            return self.preflight(request);
        }
        match self.route(request) {
            Ok(reply) => reply,
            Err(problem) => problem_reply(request, &problem),
        }
    }

    fn route(&self, request: &Request) -> std::result::Result<Reply, Problem> {
        let path = request.path.as_str();
        let not_found = || Problem::not_found("No such route on this server.");
        if let Some(gate) = &self.gate
            && path == gate.auth.pair_path
        {
            return Ok(self.handle_pair_page(request));
        }
        let v1 = format!("{}/v1", self.base);
        if path == WELL_KNOWN || path == v1 || path == format!("{v1}/") {
            let caller = self.caller(request)?;
            if request.method != "GET" && request.method != "HEAD" {
                return Err(Problem::method_not_allowed(&["GET", "HEAD"]));
            }
            query(request)?;
            return self.handle_handshake(request, &caller);
        }
        let rest = path.strip_prefix(&format!("{v1}/")).ok_or_else(not_found)?;
        let segments: Vec<String> = rest
            .split('/')
            .map(percent_decode)
            .collect::<Option<_>>()
            .ok_or_else(not_found)?;
        let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
        if self.gate.is_some() {
            // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
            match segments.as_slice() {
                ["pairing"] => {
                    if request.method != "POST" {
                        return Err(Problem::method_not_allowed(&["POST"]));
                    }
                    return self.handle_pair_start(request);
                }
                ["pairing", poll] if !poll.is_empty() => {
                    if request.method != "GET" {
                        return Err(Problem::method_not_allowed(&["GET"]));
                    }
                    return self.handle_pair_poll(request, poll);
                }
                _ => {}
            }
        }
        let route = |family, methods, handler: Handler| (family, methods, handler);
        let mut routes = match segments.as_slice() {
            ["apps"] => vec![route("library", &["GET", "HEAD"][..], |s, r, c, _| {
                s.handle_apps(r, c)
            })],
            ["apps", "missing"] => vec![route("library", &["POST"][..], |s, r, c, _| {
                s.handle_missing(r, c)
            })],
            ["files", id] if !id.is_empty() => {
                vec![route("library", &["GET", "HEAD"][..], |s, r, c, a| {
                    s.handle_file(r, c, arg(a, 1))
                })]
            }
            other => Self::family_routes(other),
        };
        // A route of a family the server does not have is not one; so a method
        // of a family it has not (writing cheat sets) is one the route does not take.
        // `changes` with a `wait` is a long poll (SPEC.md § 18.3), a route of the family events.
        let long_poll = segments.as_slice() == ["changes"] && self.long_poll(request);
        routes.retain(|(family, _, _)| {
            self.offers(family)
                && (segments.as_slice() != ["changes"] || (*family == "events") == long_poll)
        });
        if routes.is_empty() {
            return Err(not_found());
        }
        let caller = self.caller(request)?;
        let Some((family, _, handler)) = routes
            .iter()
            .find(|(_, methods, _)| methods.contains(&request.method.as_str()))
        else {
            let mut allowed: Vec<&str> = routes.iter().flat_map(|r| r.1.iter().copied()).collect();
            allowed.dedup();
            return Err(Problem::method_not_allowed(&allowed));
        };
        if *family == "events" {
            Self::allow_events(&caller)?;
        } else {
            Self::allow(&caller, families::scope_of(family))?;
        }
        handler(self, request, &caller, &segments)
    }

    /// The platforms the server has something for (SPEC.md § 4.2): those of its
    /// apps, titles, homebrew and cheat sets that a server may serve (all but
    /// `web`, Annex A.7).
    fn platforms(
        &self,
        request: &Request,
        apps: &[App],
    ) -> std::result::Result<Vec<String>, Problem> {
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        let mut found: Vec<String> = apps.iter().map(|a| a.platform.clone()).collect();
        let fail = |e: LibraryError| self.fail(request, e);
        if self.lib.offers("titles") {
            found.extend(
                self.lib
                    .titles(&[])
                    .map_err(fail)?
                    .into_iter()
                    .map(|t| t.platform),
            );
        }
        if self.lib.offers("homebrew") {
            found.extend(
                self.lib
                    .homebrew(&[])
                    .map_err(fail)?
                    .into_iter()
                    .map(|h| h.platform),
            );
        }
        if self.lib.offers("cheats") {
            found.extend(
                self.lib
                    .cheats()
                    .map_err(fail)?
                    .into_iter()
                    .map(|c| c.platform),
            );
        }
        found.retain(|p| p != "web");
        found.sort();
        found.dedup();
        Ok(found)
    }

    /// An app with its `file` completed with the base when it holds an id alone.
    pub(crate) fn complete(&self, mut app: App) -> App {
        if !app.file.contains('/') {
            app.file = file_path(&self.base, &app.file);
        }
        app
    }

    /// The library's apps, their `file` completed with the base when it holds an id alone.
    fn apps(&self, request: &Request) -> std::result::Result<Vec<App>, Problem> {
        let apps = self.lib.apps().map_err(|e| self.fail(request, e))?;
        Ok(apps
            .into_iter()
            .filter(|a| a.platform != "web") // nothing is of `web` (Annex A.7)
            .map(|a| self.complete(a))
            .collect())
    }

    /// The handshake (SPEC.md § 4.2): the same at `/.well-known/lantern` and at
    /// `<base>/v1/`, for every caller.
    fn handle_handshake(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let apps = self.apps(request)?;
        let mut features: std::collections::BTreeMap<String, i64> =
            FAMILIES.iter().map(|f| ((*f).to_owned(), 0)).collect();
        for family in [
            "library",
            "titles",
            "changes",
            "sections",
            "homebrew",
            "cheats",
            "saves",
            "encrypted_saves",
            "requests",
            "admin",
            "peers",
            "sync",
        ] {
            // A family is offered to the callers that hold its scope (SPEC.md § 4.2).
            if self.offers(family) && Self::allow(caller, families::scope_of(family)).is_ok() {
                features.insert(family.to_owned(), SCHEMA);
            }
        }
        if self.offers("deltas") && Self::allow(caller, families::scope_of("deltas")).is_ok() {
            // `deltas` is the `schema` of the indexes it writes (SPEC.md § 4.2).
            features.insert("deltas".to_owned(), crate::chunks::CHUNK_INDEX_SCHEMA);
        }
        if self.events.is_some() && Self::allow_events(caller).is_ok() {
            features.insert("events".to_owned(), SCHEMA);
        }
        // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
        if self.gate.is_some() {
            features.insert("pairing".to_owned(), SCHEMA);
            features.insert("signatures".to_owned(), SCHEMA);
        }
        let hello = Handshake {
            schema: SCHEMA,
            uid: self.uid.clone(),
            name: self.name.clone(),
            software: self.software.as_ref().map(|(name, version)| Software {
                name: Some(name.clone()),
                version: version.clone(),
                extra: Map::new(),
            }),
            base: self.base.clone(),
            versions: vec![1],
            platforms: self.platforms(request, &apps)?,
            motd: self.motd.as_ref().map(|(motd, _)| motd.clone()),
            account: Account {
                name: caller.name.clone(),
                state: caller.state.word().to_owned(),
                scopes: caller.scopes.clone(),
                bound: caller.name.is_some().then_some(caller.bound),
                rating_cap: caller.rating_cap.clone(),
                ..Account::default()
            },
            auth: self.gate.as_ref().map(|gate| HandshakeAuth {
                bearer_only: gate.auth.bearer_only,
                skew: i64::try_from(gate.auth.skew).unwrap_or(i64::MAX),
                extra: Map::new(),
            }),
            features,
            limits: Some(Limits {
                page_size: Some(i64::try_from(self.limit).unwrap_or(i64::MAX)),
                save_body: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.body).unwrap_or(i64::MAX)),
                save_size: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.size).unwrap_or(i64::MAX)),
                saves_kept_per_title: self
                    .saves
                    .as_ref()
                    .map(|s| i64::try_from(s.limits.kept).unwrap_or(i64::MAX)),
                heartbeat: self.events.as_ref().map(|h| i64::from(h.opts.heartbeat)),
                event_streams: self
                    .events
                    .as_ref()
                    .map(|h| i64::try_from(h.opts.streams).unwrap_or(i64::MAX)),
                wait: self.events.as_ref().map(|h| i64::from(h.opts.wait)),
                sync_items: self
                    .sync
                    .as_ref()
                    .map(|s| i64::try_from(s.limit()).unwrap_or(i64::MAX)),
                ..Limits::default()
            }),
            peers: self.peers_document(),
            language: self.motd.as_ref().map(|(_, language)| language.clone()),
            ..Handshake::default()
        };
        let mut reply = json_reply(request, 200, &hello)?;
        if let Some((_, language)) = &self.motd {
            reply.headers.set("Content-Language", language.as_str());
        }
        Ok(reply)
    }

    fn apps_page(
        &self,
        request: &Request,
        q: &HashMap<String, String>,
        apps: &[App],
        scope_id: &str,
        sort: Sort,
    ) -> std::result::Result<Reply, Problem> {
        let size = page_size(
            q.get("page_size").map(String::as_str),
            self.size,
            self.limit,
        )?;
        let page = self.cursors.paginate(
            apps,
            |app| sort.key(app),
            size,
            q.get("cursor").map(String::as_str),
            scope_id,
        )?;
        let document = AppsPage {
            schema: SCHEMA,
            total: Some(i64::try_from(page.total).unwrap_or(i64::MAX)),
            items: page.items,
            next: page.next,
            extra: Map::new(),
        };
        json_reply(request, 200, &document)
    }

    /// `GET <base>/v1/apps` (SPEC.md § 6.2).
    fn handle_apps(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let q = query(request)?;
        let platform = platform_of(request, &q, false)?;
        let get = |name: &str| q.get(name).map_or("", String::as_str);
        let (kind, title_id, text, format) =
            (get("type"), get("title_id"), get("q"), get("format"));
        if !kind.is_empty() && !WORD.is_match(kind) {
            return Err(Problem::bad_request(
                "type is a lower-case word, such as base, update or dlc.",
            ));
        }
        if !title_id.is_empty() && !CORE_ID.is_match(title_id) {
            return Err(Problem::bad_request(
                "title_id is 1 to 128 letters, digits, '.', '_' and '-'.",
            ));
        }
        if text.len() > 256 {
            return Err(Problem::bad_request("q is 256 bytes at most."));
        }
        let sort = Sort::of(&q)?;
        let needle = caseless_key(text);
        let found: Vec<App> = self
            .visible_apps(request, caller)?
            .into_iter()
            .filter(|a| {
                let name = a.name.as_deref().unwrap_or("");
                platform.as_deref().is_none_or(|p| a.platform == p)
                    && (kind.is_empty() || a.r#type == kind)
                    && (format.is_empty() || a.format == format)
                    && (title_id.is_empty() || a.title_id == title_id)
                    && (text.is_empty() || caseless_key(name).contains(&needle))
            })
            .collect();
        let scope_id = scope(&json!([
            "apps",
            platform.as_deref().unwrap_or(""),
            kind,
            format,
            title_id,
            text,
            sort.name()
        ]));
        self.apps_page(request, &q, &found, &scope_id, sort)
    }

    /// `POST <base>/v1/apps/missing` (SPEC.md § 6.3).
    fn handle_missing(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> std::result::Result<Reply, Problem> {
        let q = query(request)?;
        let raw = document(request)?;
        let formats = words(&raw, "formats", &FORMAT_WORD)?;
        let satisfies = words(&raw, "satisfies", &REQUIRES_TOKEN)?;
        let wanted: MissingRequest = serde_json::from_value(Value::Object(raw)).map_err(|_| {
            Problem::bad_request("installed is a list of {app_id, version_code}, want a list.")
        })?;
        let platform = platform_of(request, &q, true)?.unwrap_or_default();
        for i in &wanted.installed {
            if !CORE_ID.is_match(&i.app_id) || i.version_code < 0 {
                return Err(Problem::bad_request(
                    "installed is a list of {app_id, version_code}.",
                ));
            }
        }
        if wanted.want.is_empty()
            || wanted
                .want
                .iter()
                .any(|w| !matches!(w.as_str(), "base" | "update" | "dlc"))
        {
            return Err(Problem::bad_request("want lists base, update or dlc."));
        }
        let sort = Sort::of(&q)?;
        let all = self.visible_apps(request, caller)?;
        let found = missing(
            &all,
            &platform,
            &wanted.installed,
            &wanted.want,
            formats.as_deref(),
            satisfies.as_deref(),
        );
        let mut installed: Vec<(&str, i64)> = wanted
            .installed
            .iter()
            .map(|i| (i.app_id.as_str(), i.version_code))
            .collect();
        installed.sort_unstable();
        let mut wants = wanted.want.clone();
        wants.sort();
        wants.dedup();
        let scope_id = scope(&json!([
            "missing",
            platform,
            installed,
            wants,
            formats,
            satisfies,
            sort.name()
        ]));
        self.apps_page(request, &q, &found, &scope_id, sort)
    }

    /// `GET <base>/v1/files/{id}` (SPEC.md § 6.6).
    fn handle_file(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> std::result::Result<Reply, Problem> {
        if self.file_hidden(request, caller, id)? {
            return Err(Problem::not_found("No such file."));
        }
        let file = self.lib.file(id).map_err(|e| self.fail(request, e))?;
        self.serve_file(request, &file)
    }
}

/// A route's handler: the server, the request, who calls, and the path's segments after `v1`.
type Handler = fn(&Server, &Request, &Caller, &[&str]) -> std::result::Result<Reply, Problem>;

/// The segment `n` of a route's path; empty when it has none.
fn arg<'a>(args: &[&'a str], n: usize) -> &'a str {
    args.get(n).copied().unwrap_or("")
}

/// How a list of apps is ordered (SPEC.md § 6.2).
#[derive(Debug, Clone, Copy)]
enum Sort {
    Name,
    Added,
    Release,
}

impl Sort {
    fn of(q: &HashMap<String, String>) -> std::result::Result<Self, Problem> {
        match q.get("sort").map(String::as_str) {
            None | Some("name") => Ok(Self::Name),
            Some("added") => Ok(Self::Added),
            Some("release") => Ok(Self::Release),
            Some(_) => Err(Problem::bad_request("sort is name, added, release.")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Added => "added",
            Self::Release => "release",
        }
    }

    fn key(self, app: &App) -> SortKey {
        match self {
            Self::Added => {
                let added = app
                    .added
                    .as_deref()
                    .and_then(time::parse_rfc3339)
                    .unwrap_or(0);
                vec![Key::Int(-added), Key::Text(app.id.clone())]
            }
            // No titles here: no app has a release, so they all come last, by id.
            Self::Release => vec![Key::Int(1), Key::Int(0), Key::Text(app.id.clone())],
            Self::Name => vec![
                Key::Text(caseless_key(app.name.as_deref().unwrap_or(""))),
                Key::Text(app.id.clone()),
            ],
        }
    }
}

/// A request document read as SPEC.md § 3.2 and § 12 say: 413 above the limit,
/// 400 when it is not JSON, beyond SPEC.md § 13 or without an integer
/// `schema`, 422 `unsupported_schema` for a schema this server cannot read.
fn document(request: &Request) -> std::result::Result<Map<String, Value>, Problem> {
    document_within(request, DOCUMENT_LIMIT)
}

/// The JSON object of a request's body, within `limit` bytes: as [`document`], for a route that takes more.
fn document_within(
    request: &Request,
    limit: usize,
) -> std::result::Result<Map<String, Value>, Problem> {
    let content_type = request.headers.get("Content-Type").unwrap_or("");
    let mut parts = content_type.split(';');
    let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let charset_ok = parts.all(|param| match param.trim().split_once('=') {
        Some((key, value)) if key.trim().eq_ignore_ascii_case("charset") => {
            value.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
        }
        _ => true,
    });
    if essence != "application/json" || !charset_ok {
        return Err(Problem::bad_request("The body is application/json."));
    }
    if request.body.len() > limit {
        return Err(Problem::new(
            413,
            "too_large",
            &format!("At most {limit} bytes here."),
        ));
    }
    let value = load_json(&request.body, limit, "the body").map_err(|error| {
        let reason = match &error {
            Error::Document { message, .. } => format!(" {message}"),
            _ => String::new(),
        };
        Problem::bad_request(&format!(
            "The body is not a document this server can read.{reason}"
        ))
    })?;
    let schema = crate::documents::schema_of(&value, "the body")
        .map_err(|_| Problem::bad_request("The body is an object with an integer schema."))?;
    if schema > SCHEMA {
        let mut problem = Problem::new(
            422,
            "unsupported_schema",
            &format!("This server reads schema {SCHEMA} here, not {schema}."),
        );
        problem.title = Some("Unsupported schema".to_owned());
        return Err(problem);
    }
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Problem::bad_request(
            "The body is an object with an integer schema.",
        )),
    }
}

/// An optional array of a missing request (`formats`, `satisfies`: SPEC.md
/// § 6.3): `None` when absent; 400 when it is not an array of at most 16 words
/// of the form. An empty array is a filter, so it is not `None`.
fn words(
    doc: &Map<String, Value>,
    name: &str,
    form: &regex::Regex,
) -> std::result::Result<Option<Vec<String>>, Problem> {
    let Some(raw) = doc.get(name) else {
        return Ok(None);
    };
    let list = raw
        .as_array()
        .filter(|list| list.len() <= WORDS_MAX)
        .ok_or_else(|| Problem::bad_request(&format!("{name} is an array of at most 16 words.")))?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        match item.as_str() {
            Some(word) if form.is_match(word) => out.push(word.to_owned()),
            _ => {
                return Err(Problem::bad_request(&format!(
                    "{name} holds a word that is not of the form {name:?} takes."
                )));
            }
        }
    }
    Ok(Some(out))
}

/// `segment` with its `%XX` escapes read; `None` for a bad escape or bytes that are not UTF-8.
fn percent_decode(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let pair = segment.get(at + 1..at + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}
