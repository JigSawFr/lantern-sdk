//! The server's events (SPEC.md § 18): the stream, the long poll, who is told of what,
//! and how a stream ends, without a network.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::needless_pass_by_value,
    clippy::assigning_clones
)]

mod common;

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{format_digest, sha256_hex};
use lantern_protocol::generated::models::{App, RatingCap};
use lantern_protocol::server::{
    AccountInfo, Auth, Body, EventOptions, MemoryAccounts, MemoryLibrary, MemoryRequests,
    MemorySaves, MemoryTokens, Options, Reply, Request, SaveOptions, Server, Tokens, token_hash,
};
use lantern_protocol::transport::Headers;
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for (i, byte) in buffer.iter_mut().enumerate() {
            let [b0, b1, b2, b3, b4, b5, b6, b7] = n.to_le_bytes();
            let lane = [b0, b1, b2, b3, b4, b5, b6, b7][i % 8];
            *byte = lane.wrapping_add(u8::try_from(i / 8 % 251).unwrap());
        }
    }
}

const NOW: i64 = 1_796_400_000;
const HOST: &str = "shelf.example.org";
const V1: &str = "/api/lantern/v1";
const ALL: &[&str] = &["library", "saves", "requests", "admin"];
const DRIFT: &str = "0100AB1200010000";
const MOTH: &str = "0100CD3400020000";

struct Rig {
    server: Arc<Server>,
    library: Arc<MemoryLibrary>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
    next_address: AtomicU64,
    next_version: AtomicU64,
}

fn rig_with(tune: impl FnOnce(&mut Options)) -> Rig {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("ana", ALL));
    accounts.insert(AccountInfo::new("lea", &["library", "saves", "requests"]));
    accounts.insert(AccountInfo::new("kid", &["library", "saves", "requests"]));
    let tokens = Arc::new(MemoryTokens::new());
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    auth.pair_rate = (100_000, 60);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(auth);
    let mut saves = SaveOptions::new(Arc::new(MemorySaves::new()));
    saves.limits.body = 4096;
    saves.limits.size = 1 << 20;
    saves.limits.chunk = 1024;
    options.saves = Some(saves);
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(&Counter));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    tune(&mut options);
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    Rig {
        server: Arc::new(Server::new(Arc::clone(&library) as _, options).unwrap()),
        library,
        accounts,
        tokens,
        next_address: AtomicU64::new(1),
        next_version: AtomicU64::new(1000),
    }
}

fn rig() -> Rig {
    rig_with(|_| {})
}

struct Answer {
    status: u16,
    headers: Headers,
    body: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or("").to_owned()
    }
}

/// What a stream gave, read by a thread of its own.
struct Feed {
    chunks: Receiver<String>,
    text: String,
    close: Arc<dyn Fn() + Send + Sync>,
}

impl Drop for Feed {
    fn drop(&mut self) {
        (self.close)();
    }
}

impl Feed {
    /// Reads until the text holds `needle`.
    fn until(&mut self, needle: &str) {
        let end = Instant::now() + Duration::from_secs(15);
        while !self.text.contains(needle) {
            let left = end.saturating_duration_since(Instant::now());
            match self.chunks.recv_timeout(left) {
                Ok(chunk) => self.text.push_str(&chunk),
                Err(RecvTimeoutError::Timeout) => panic!("no {needle:?} in {:?}", self.text),
                Err(RecvTimeoutError::Disconnected) => panic!("ended without {needle:?}"),
            }
        }
    }

    /// Reads until the stream ends: its whole text.
    fn rest(mut self) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.chunks.recv_timeout(left) {
                Ok(chunk) => self.text.push_str(&chunk),
                Err(RecvTimeoutError::Timeout) => panic!("not ended: {:?}", self.text),
                Err(RecvTimeoutError::Disconnected) => return std::mem::take(&mut self.text),
            }
        }
    }
}

/// The events of a stream's text: id, type and data of each.
fn events(text: &str) -> Vec<(String, String, Value)> {
    text.split("\n\n")
        .filter_map(|block| {
            let mut id = String::new();
            let mut event = String::new();
            let mut data = Value::Null;
            for line in block.lines() {
                if let Some(rest) = line.strip_prefix("id: ") {
                    rest.clone_into(&mut id);
                } else if let Some(rest) = line.strip_prefix("event: ") {
                    rest.clone_into(&mut event);
                } else if let Some(rest) = line.strip_prefix("data: ") {
                    data = serde_json::from_str(rest).unwrap();
                }
            }
            (!event.is_empty()).then_some((id, event, data))
        })
        .collect()
}

fn kinds(text: &str) -> Vec<String> {
    events(text).into_iter().map(|e| e.1).collect()
}

impl Rig {
    fn request(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", HOST);
        if let Some(token) = token {
            set.set("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            set.set(name, *value);
        }
        let address = u32::try_from(self.next_address.fetch_add(1, Ordering::SeqCst)).unwrap();
        self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + address))),
        })
    }

    fn raw(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let reply = self.request(method, target, token, headers, body);
        let status = reply.status;
        let mut headers = Headers::new();
        for (name, value) in reply.headers.iter() {
            headers.add(name, value);
        }
        Answer {
            status,
            headers,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, target: &str, token: &str) -> Answer {
        self.raw("GET", &format!("{V1}{target}"), Some(token), &[], b"")
    }

    fn post(&self, target: &str, token: Option<&str>, body: &Value) -> Answer {
        self.raw(
            "POST",
            &format!("{V1}{target}"),
            token,
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(body).unwrap(),
        )
    }

    /// A device of `account` paired and approved: its token.
    fn token(&self, account: &str, cap: Option<RatingCap>) -> String {
        let started = self.post(
            "/pairing",
            None,
            &json!({"schema": 1, "device": format!("{account}'s device"), "scopes": ALL}),
        );
        assert_eq!(started.status, 200);
        let poll = started.json()["poll"].as_str().unwrap().to_owned();
        let id = self.server.pairings().pop().unwrap().id;
        self.server
            .approve_pairing(&id, account, None, cap)
            .unwrap();
        let polled = self.raw("GET", &poll, None, &[], b"");
        assert_eq!(polled.status, 200);
        polled.json()["token"].as_str().unwrap().to_owned()
    }

    /// Opens a stream; its first lines are read already.
    fn stream(&self, token: Option<&str>, query: &str, headers: &[(&str, &str)]) -> Feed {
        let target = format!("{V1}/events{query}");
        let reply = self.request("GET", &target, token, headers, b"");
        assert_eq!(reply.status, 200);
        assert_eq!(reply.headers.get("Content-Type"), Some("text/event-stream"));
        assert_eq!(reply.headers.get("Cache-Control"), Some("no-store"));
        assert!(reply.headers.get("Content-Encoding").is_none());
        let Body::Stream { mut reader, close } = reply.body else {
            panic!("a stream is a Body::Stream")
        };
        let (send, chunks) = channel();
        std::thread::spawn(move || {
            let mut block = vec![0u8; 4096];
            while let Ok(count) = reader.read(&mut block) {
                if count == 0
                    || send
                        .send(String::from_utf8_lossy(&block[..count]).into_owned())
                        .is_err()
                {
                    break;
                }
            }
        });
        let mut feed = Feed {
            chunks,
            text: String::new(),
            close,
        };
        feed.until("event: ready");
        feed
    }

    /// An app of `title_id`, new at each call.
    fn add_app(&self, title_id: &str) -> App {
        let mut app = App::default();
        app.platform = "switch".to_owned();
        app.title_id = title_id.to_owned();
        app.app_id = format!("{}800", &title_id[..13]);
        app.r#type = "update".to_owned();
        app.version_code = i64::try_from(self.next_version.fetch_add(1, Ordering::SeqCst)).unwrap();
        app.name = Some("Event test".to_owned());
        app.format = "nsp".to_owned();
        self.library
            .add_app_bytes(app, demo::blob("event", 64))
            .unwrap()
    }
}

fn age(age: i64) -> RatingCap {
    let mut cap = RatingCap::default();
    cap.age = Some(age);
    cap
}

fn ready_id(text: &str) -> String {
    events(text).into_iter().find(|e| e.1 == "ready").unwrap().0
}

#[test]
fn a_server_with_events_says_so_and_a_server_without_does_not() {
    let r = rig();
    let lea = r.token("lea", None);
    let hello = r.get("/", &lea).json();
    assert_eq!(hello["features"]["events"], 1);
    assert_eq!(hello["limits"]["heartbeat"], 15);
    assert_eq!(hello["limits"]["event_streams"], 2);
    assert_eq!(hello["limits"]["wait"], 60);
    let plain = rig_with(|o| o.events = None);
    let lea = plain.token("lea", None);
    let hello = plain.get("/", &lea).json();
    assert_eq!(hello["features"]["events"], 0);
    assert!(hello["limits"].get("heartbeat").is_none());
    assert_eq!(plain.get("/events", &lea).status, 404);
    // A long poll is a `changes` with a wait: without events, the wait is nothing.
    assert_eq!(plain.get("/changes?since=x&wait=1", &lea).status, 400);
}

#[test]
fn a_stream_begins_with_retry_and_ready_and_tells_what_changed() {
    let r = rig();
    let lea = r.token("lea", None);
    let feed = r.stream(Some(&lea), "", &[]);
    assert!(feed.text.starts_with("retry: 5000\n\n"), "{:?}", feed.text);
    r.add_app(DRIFT);
    r.add_app(MOTH);
    r.server.shutdown();
    let text = feed.rest();
    let all = events(&text);
    assert_eq!(
        kinds(&text),
        ["ready", "library", "library", "shutdown"],
        "{text}"
    );
    assert_eq!(
        all[1].2,
        json!({"schema": 1, "families": ["apps"], "platforms": ["switch"]})
    );
    assert_eq!(all[3].2, json!({"schema": 1, "retry": 5}));
    // Each event's id is a token `changes` takes (L-18.1-1), and the stream resumes after it.
    let changes = r.get(&format!("/changes?since={}", all[1].0), &lea).json();
    assert_eq!(changes["added"].as_array().unwrap().len(), 1, "{changes}");
    assert_eq!(changes["added"][0]["title_id"], MOTH);
}

#[test]
fn a_stream_resumes_after_an_id_and_the_query_wins_over_the_header() {
    let r = rig();
    let lea = r.token("lea", None);
    let first = r.stream(Some(&lea), "", &[]);
    let start = ready_id(&first.text);
    r.add_app(DRIFT);
    r.add_app(MOTH);
    r.server.shutdown();
    let text = first.rest();
    let ids: Vec<String> = events(&text)
        .into_iter()
        .filter(|e| e.1 == "library")
        .map(|e| e.0)
        .collect();
    assert_eq!(ids.len(), 2);
    // After the first of them: the second only, before the stream's first heartbeat (L-18.1-10).
    let resumed = r.stream(Some(&lea), "", &[("Last-Event-ID", &ids[0])]);
    assert_eq!(
        ready_id(&resumed.text),
        ids[0],
        "ready says where it starts"
    );
    let text = resumed.rest();
    assert_eq!(kinds(&text), ["ready", "library", "shutdown"], "{text}");
    let by_query = r.stream(
        Some(&lea),
        &format!("?since={}", ids[1]),
        &[("Last-Event-ID", &ids[0])],
    );
    assert_eq!(kinds(&by_query.rest()), ["ready", "shutdown"]);
    let from_start = r.stream(Some(&lea), &format!("?since={start}"), &[]);
    assert_eq!(
        kinds(&from_start.rest()),
        ["ready", "library", "library", "shutdown"]
    );
}

#[test]
fn an_id_that_is_unknown_foreign_or_gone_is_refused_before_the_stream() {
    let r = rig_with(|o| {
        let mut events = EventOptions::new(&Counter);
        events.keep = 2;
        o.events = Some(events);
    });
    let lea = r.token("lea", None);
    let reply = |query: &str| r.raw("GET", &format!("{V1}/events{query}"), Some(&lea), &[], b"");
    let unknown = reply("?since=s_garbage");
    assert_eq!(
        (unknown.status, unknown.code().as_str()),
        (400, "bad_request")
    );
    let start = ready_id(&r.stream(Some(&lea), "", &[]).text);
    // A token of `changes` is no event's id: it is too old for the events.
    let plain = r.get("/changes", &lea).json()["since"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(reply(&format!("?since={plain}")).status, 410);
    // Another server's id, sealed with another secret, is one this server never gave.
    let other = rig();
    let foreign = ready_id(&other.stream(Some(&other.token("lea", None)), "", &[]).text);
    assert_eq!(reply(&format!("?since={foreign}")).status, 400);
    for _ in 0..4 {
        r.add_app(DRIFT);
    }
    let gone = reply(&format!("?since={start}"));
    assert_eq!((gone.status, gone.code().as_str()), (410, "gone"));
}

#[test]
fn a_caller_is_told_only_of_what_it_may_see() {
    let r = rig();
    let kid = r.token("kid", Some(age(12)));
    let lea = r.token("lea", None);
    let switch = r.stream(Some(&lea), "?platform=switch", &[]);
    let ps4 = r.stream(Some(&lea), "?platform=ps4", &[]);
    let capped = r.stream(Some(&kid), "", &[]);
    // Copper Moth is rated T: above a cap of 12, its change is no event for the kid.
    r.add_app(MOTH);
    r.add_app(DRIFT);
    r.server.shutdown();
    assert_eq!(
        kinds(&switch.rest()),
        ["ready", "library", "library", "shutdown"]
    );
    assert_eq!(kinds(&ps4.rest()), ["ready", "shutdown"]);
    let text = capped.rest();
    assert_eq!(kinds(&text), ["ready", "library", "shutdown"], "{text}");
}

#[test]
fn requests_are_told_to_their_owner_and_to_the_administrators() {
    let r = rig();
    let (ana, lea, kid) = (
        r.token("ana", None),
        r.token("lea", None),
        r.token("kid", None),
    );
    let (admin, own, other) = (
        r.stream(Some(&ana), "", &[]),
        r.stream(Some(&lea), "", &[]),
        r.stream(Some(&kid), "", &[]),
    );
    let made = r.post(
        "/requests",
        Some(&lea),
        &json!({"schema": 1, "platform": "switch", "title_id": "0100EE1100030000"}),
    );
    assert_eq!(made.status, 201);
    let id = made.json()["id"].as_str().unwrap().to_owned();
    let decided = r.post(
        &format!("/admin/requests/{id}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "decline", "reason": "no"}),
    );
    assert_eq!(
        decided.status,
        200,
        "{}",
        String::from_utf8_lossy(&decided.body)
    );
    let withdrawn = r.post(
        "/requests",
        Some(&lea),
        &json!({"schema": 1, "platform": "switch", "title_id": "0100EE1100040000"}),
    );
    let second = withdrawn.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        r.raw(
            "DELETE",
            &format!("{V1}/requests/{second}"),
            Some(&lea),
            &[],
            b""
        )
        .status,
        204
    );
    r.server.shutdown();
    let mine = events(&own.rest());
    let status: Vec<Value> = mine
        .iter()
        .filter(|e| e.1 == "request")
        .map(|e| e.2.clone())
        .collect();
    assert_eq!(
        status,
        [
            json!({"schema": 1, "id": id, "platform": "switch", "title_id": "0100EE1100030000", "status": "open"}),
            json!({"schema": 1, "id": id, "platform": "switch", "title_id": "0100EE1100030000", "status": "declined"}),
            json!({"schema": 1, "id": second, "platform": "switch", "title_id": "0100EE1100040000", "status": "open"}),
            json!({"schema": 1, "id": second, "platform": "switch", "title_id": "0100EE1100040000", "deleted": true}),
        ]
    );
    // Not another account's, but an administrator's: every account's, with its user.
    assert_eq!(kinds(&other.rest()), ["ready", "shutdown"]);
    let seen: Vec<Value> = events(&admin.rest())
        .into_iter()
        .filter(|e| e.1 == "request")
        .map(|e| e.2)
        .collect();
    assert_eq!(seen.len(), 4);
    assert!(seen.iter().all(|d| d["user"] == "lea"));
}

fn zip(label: &str) -> Vec<u8> {
    let mut data = b"PK\x03\x04".to_vec();
    data.extend(label.bytes().cycle().take(200));
    data
}

#[test]
fn a_kept_backup_is_told_to_its_account_alone() {
    let r = rig();
    let (lea, kid) = (r.token("lea", None), r.token("kid", None));
    let own = r.stream(Some(&lea), "", &[]);
    let other = r.stream(Some(&kid), "", &[]);
    let body = zip("chapter");
    let sum = format_digest(&sha256_hex(&body)).unwrap();
    let sent = r.raw(
        "POST",
        &format!("{V1}/saves/{DRIFT}"),
        Some(&lea),
        &[
            ("Content-Type", "application/zip"),
            ("Content-Digest", &sum),
            ("Lantern-Platform", "switch"),
        ],
        &body,
    );
    assert_eq!(sent.status, 201, "{}", String::from_utf8_lossy(&sent.body));
    let save = sent.json();
    r.server.shutdown();
    let text = own.rest();
    let told = events(&text);
    let data = &told.iter().find(|e| e.1 == "save").unwrap().2;
    assert_eq!(
        *data,
        json!({"schema": 1, "platform": "switch", "title_id": DRIFT, "save_id": save["save_id"],
            "created": save["created"], "device": "lea's device"})
    );
    assert_eq!(kinds(&other.rest()), ["ready", "shutdown"]);
}

#[test]
fn a_pairing_that_waits_is_told_to_the_administrators() {
    let r = rig();
    let (ana, lea) = (r.token("ana", None), r.token("lea", None));
    let admin = r.stream(Some(&ana), "", &[]);
    let user = r.stream(Some(&lea), "", &[]);
    let started = r.post(
        "/pairing",
        None,
        &json!({"schema": 1, "device": "Living room", "scopes": ["library"]}),
    );
    assert_eq!(started.status, 200);
    let waiting = r.server.pairings().pop().unwrap();
    r.server.shutdown();
    let told = events(&admin.rest());
    let data = &told.iter().find(|e| e.1 == "pairing").unwrap().2;
    assert_eq!(data["id"], waiting.id);
    assert_eq!(data["code"], waiting.code);
    assert_eq!(data["device"], "Living room");
    assert_eq!(data["schema"], 1);
    assert!(data["expires"].is_string());
    assert_eq!(kinds(&user.rest()), ["ready", "shutdown"]);
}

#[test]
fn a_server_without_accounts_tells_the_anonymous_of_its_library() {
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.events = Some(EventOptions::new(&Counter));
    let server = Arc::new(Server::new(Arc::clone(&library) as _, options).unwrap());
    let mut headers = Headers::new();
    headers.set("Host", HOST);
    let reply = server.handle(&Request {
        method: "GET".to_owned(),
        path: format!("{V1}/events"),
        query: String::new(),
        headers,
        body: Vec::new(),
        secure: true,
        remote: None,
    });
    assert_eq!(reply.status, 200);
    let Body::Stream { mut reader, .. } = reply.body else {
        panic!("a stream")
    };
    let mut app = App::default();
    app.platform = "switch".to_owned();
    app.title_id = DRIFT.to_owned();
    app.app_id = "0100AB1200010800".to_owned();
    app.r#type = "update".to_owned();
    app.version_code = 777;
    app.format = "nsp".to_owned();
    library.add_app_bytes(app, vec![1; 8]).unwrap();
    server.shutdown();
    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(kinds(&text), ["ready", "library", "shutdown"], "{text}");
}

#[test]
fn a_token_holds_a_few_streams_and_gets_a_slow_down_beyond() {
    let r = rig();
    let lea = r.token("lea", None);
    let a = r.stream(Some(&lea), "", &[]);
    let b = r.stream(Some(&lea), "", &[]);
    let third = r.raw("GET", &format!("{V1}/events"), Some(&lea), &[], b"");
    assert_eq!((third.status, third.code().as_str()), (429, "slow_down"));
    assert_eq!(third.headers.get("Retry-After"), Some("15"));
    // Another token has its own slots.
    let kid = r.token("kid", None);
    let c = r.stream(Some(&kid), "", &[]);
    // The streams end, and the slots are free again.
    r.server.shutdown();
    for feed in [a, b, c] {
        feed.rest();
    }
    let again = r.raw("GET", &format!("{V1}/events"), Some(&lea), &[], b"");
    assert_eq!(again.status, 200);
}

#[test]
fn a_token_written_another_way_shares_the_same_slots() {
    let r = rig();
    let lea = r.token("lea", None);
    let a = r.stream(Some(&lea), "", &[]);
    let b = r.stream(Some(&lea), "", &[]);
    for spelling in [
        format!("bearer {lea}"),
        format!("Bearer  {lea}"),
        format!("BEARER {lea} "),
    ] {
        let again = r.raw(
            "GET",
            &format!("{V1}/events"),
            None,
            &[("Authorization", &spelling)],
            b"",
        );
        assert_eq!(
            (again.status, again.code().as_str()),
            (429, "slow_down"),
            "{spelling}"
        );
    }
    r.server.shutdown();
    for feed in [a, b] {
        feed.rest();
    }
}

#[test]
fn a_stream_nobody_reads_any_more_frees_its_slot_at_once() {
    let r = rig();
    let lea = r.token("lea", None);
    let first = r.stream(Some(&lea), "", &[]);
    let second = r.stream(Some(&lea), "", &[]);
    let full = r.raw("GET", &format!("{V1}/events"), Some(&lea), &[], b"");
    assert_eq!(full.status, 429);
    // The caller of the first is gone: the stream waits for an event or its heartbeat, and
    // the slot is free before either.
    drop(first);
    let started = Instant::now();
    let third = r.stream(Some(&lea), "", &[]);
    assert!(started.elapsed() < Duration::from_secs(5));
    drop((second, third));
}

#[test]
fn a_stream_ends_when_its_lifetime_is_over() {
    let r = rig_with(|o| {
        let mut events = EventOptions::new(&Counter);
        events.lifetime = Duration::from_millis(300);
        o.events = Some(events);
    });
    let lea = r.token("lea", None);
    let feed = r.stream(Some(&lea), "", &[]);
    let started = Instant::now();
    let text = feed.rest();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(
        kinds(&text),
        ["ready"],
        "the client connects again with its last id"
    );
}

#[test]
fn a_stream_ends_at_its_heartbeat_once_its_token_or_its_account_is_gone() {
    let r = rig_with(|o| {
        let mut events = EventOptions::new(&Counter);
        events.heartbeat = 5;
        o.events = Some(events);
    });
    let (lea, kid) = (r.token("lea", None), r.token("kid", None));
    let revoked = r.stream(Some(&lea), "", &[]);
    let frozen = r.stream(Some(&kid), "", &[]);
    assert!(r.tokens.revoke(&token_hash(&lea)));
    r.accounts.set_frozen("kid", true);
    let started = Instant::now();
    assert_eq!(kinds(&revoked.rest()), ["ready"]);
    assert_eq!(kinds(&frozen.rest()), ["ready"]);
    assert!(started.elapsed() < Duration::from_secs(8));
}

#[test]
fn a_quiet_stream_writes_a_heartbeat() {
    let r = rig_with(|o| {
        let mut events = EventOptions::new(&Counter);
        events.heartbeat = 5;
        events.lifetime = Duration::from_secs(60);
        o.events = Some(events);
    });
    let lea = r.token("lea", None);
    let mut feed = r.stream(Some(&lea), "", &[]);
    feed.until(": heartbeat\n\n");
    r.server.shutdown();
    assert_eq!(kinds(&feed.rest()), ["ready", "shutdown"]);
}

#[test]
fn a_long_poll_answers_at_once_when_it_has_events_and_its_changes_too() {
    let r = rig();
    let lea = r.token("lea", None);
    let start = r.get("/changes", &lea).json()["since"]
        .as_str()
        .unwrap()
        .to_owned();
    // A plain token is no event id.
    assert_eq!(
        r.get(&format!("/changes?since={start}&wait=0"), &lea)
            .status,
        410
    );
    let ready = ready_id(&r.stream(Some(&lea), "", &[]).text);
    let added = r.add_app(MOTH);
    r.add_app(DRIFT);
    let poll = r.get(&format!("/changes?since={ready}&wait=30"), &lea);
    assert_eq!(poll.status, 200);
    assert_eq!(poll.headers.get("Cache-Control"), Some("no-store"));
    let doc = poll.json();
    assert_eq!(doc["added"].as_array().unwrap().len(), 2, "{doc}");
    assert!(
        doc["added"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == added.id)
    );
    let events = doc["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "library");
    assert_eq!(events[0]["data"]["families"], json!(["apps"]));
    // It resumes after the last of them, and then waits for nothing.
    let next = doc["since"].as_str().unwrap();
    let empty = r.get(&format!("/changes?since={next}&wait=0"), &lea).json();
    assert_eq!(empty["events"], json!([]));
    assert_eq!(empty["added"], json!([]));
    assert_eq!(empty["removed"], json!([]));
}

#[test]
fn a_long_poll_waits_for_the_next_event() {
    let r = Arc::new(rig());
    let lea = r.token("lea", None);
    let ready = ready_id(&r.stream(Some(&lea), "", &[]).text);
    let waiting = {
        let (r, lea) = (Arc::clone(&r), lea.clone());
        std::thread::spawn(move || {
            let started = Instant::now();
            let doc = r
                .get(&format!("/changes?since={ready}&wait=30"), &lea)
                .json();
            (doc, started.elapsed())
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    r.add_app(DRIFT);
    let (doc, took) = waiting.join().unwrap();
    assert_eq!(doc["events"].as_array().unwrap().len(), 1, "{doc}");
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(10));
}

#[test]
fn a_waiting_long_poll_holds_a_slot_of_the_streams() {
    let r = Arc::new(rig());
    let lea = r.token("lea", None);
    let ready = ready_id(&r.stream(Some(&lea), "", &[]).text);
    let polls: Vec<_> = (0..2)
        .map(|_| {
            let (r, lea, ready) = (Arc::clone(&r), lea.clone(), ready.clone());
            std::thread::spawn(move || {
                r.get(&format!("/changes?since={ready}&wait=30"), &lea)
                    .json()
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let url = format!("{V1}/changes?since={ready}&wait=0");
    let third = r.raw("GET", &url, Some(&lea), &[], b"");
    assert_eq!((third.status, third.code().as_str()), (429, "slow_down"));
    // The streams are counted apart.
    drop(r.stream(Some(&lea), "", &[]));
    r.add_app(DRIFT);
    for poll in polls {
        assert_eq!(poll.join().unwrap()["events"].as_array().unwrap().len(), 1);
    }
    // The polls answered: their slots are free again.
    assert_eq!(r.raw("GET", &url, Some(&lea), &[], b"").status, 200);
}

#[test]
fn a_long_poll_skips_what_the_caller_may_not_see() {
    let r = rig();
    let kid = r.token("kid", Some(age(12)));
    let ready = ready_id(&r.stream(Some(&kid), "", &[]).text);
    r.add_app(MOTH);
    let doc = r
        .get(&format!("/changes?since={ready}&wait=0"), &kid)
        .json();
    assert_eq!(doc["events"], json!([]));
    assert_eq!(doc["added"], json!([]), "the app is hidden as well");
    let moved = doc["since"].as_str().unwrap();
    assert_ne!(moved, ready, "what was examined is not read again");
}

#[test]
fn a_long_poll_needs_a_since_and_a_whole_wait() {
    let r = rig();
    let lea = r.token("lea", None);
    let ready = ready_id(&r.stream(Some(&lea), "", &[]).text);
    for query in [
        "wait=1".to_owned(),
        format!("since={ready}&wait=abc"),
        format!("since={ready}&wait=-1"),
        format!("since={ready}&wait=1.5"),
        format!("since={ready}&wait="),
        "since=garbage&wait=0".to_owned(),
    ] {
        let answer = r.get(&format!("/changes?{query}"), &lea);
        assert_eq!(answer.status, 400, "{query}: {}", answer.code());
    }
    // Without `wait`, `changes` is what it was.
    let plain = r.get(&format!("/changes?since={ready}"), &lea).json();
    assert!(plain.get("events").is_none());
}

#[test]
fn events_need_a_token_on_a_private_server_and_a_scope() {
    let r = rig();
    let anonymous = r.raw("GET", &format!("{V1}/events"), None, &[], b"");
    assert_eq!(anonymous.status, 401);
    let lea = r.token("lea", None);
    r.accounts.set_frozen("lea", true);
    assert_eq!(r.get("/events", &lea).code(), "account_frozen");
    let long = r.get("/changes?since=x&wait=0", &lea);
    assert_eq!(long.code(), "account_frozen");
}

#[test]
fn a_library_that_does_not_tell_of_its_changes_tells_the_server() {
    use lantern_protocol::server::LibraryChange;
    let r = rig();
    let lea = r.token("lea", None);
    let feed = r.stream(Some(&lea), "", &[]);
    r.server
        .library_changed(vec![LibraryChange::new("homebrew", "switch")]);
    r.server.shutdown();
    let text = feed.rest();
    let told = events(&text);
    assert_eq!(told[1].2["families"], json!(["homebrew"]), "{text}");
}

#[test]
fn options_of_events_that_break_the_specification_are_refused() {
    for tune in [
        |e: &mut EventOptions| e.heartbeat = 4,
        |e: &mut EventOptions| e.heartbeat = 61,
        |e: &mut EventOptions| e.streams = 0,
        |e: &mut EventOptions| e.wait = 29,
        |e: &mut EventOptions| e.wait = 301,
        |e: &mut EventOptions| e.keep = 0,
        |e: &mut EventOptions| e.retry = 0,
    ] {
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        let mut events = EventOptions::new(&Counter);
        tune(&mut events);
        options.events = Some(events);
        let library = demo::library(Arc::new(Counter)).unwrap();
        assert!(Server::new(Arc::new(library), options).is_err());
    }
}
