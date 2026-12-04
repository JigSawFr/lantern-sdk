//! Sync (SPEC.md § 20): the merge rule against the specification's vectors,
//! the times and the state a client keeps, and the calls against a scripted
//! server: what the client sends, what it reads, and what it refuses before
//! sending.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::field_reassign_with_default,
    clippy::needless_pass_by_value
)]

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::canonical::canonical_json;
use lantern_protocol::client::{Client, ClientOptions, Entropy, PushOptions};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::SyncItem;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::sync::{
    SYNC_WRITE_LIMIT, SyncState, format_sync_time, if_match, parse_sync_time, sync_deletion,
    sync_merge, sync_value, wish_key,
};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn vectors(name: &str) -> Value {
    let path = format!("{}/../spec/vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// An item of the vectors: they carry no key.
fn item(value: &Value) -> SyncItem {
    let mut item = SyncItem::default();
    "k".clone_into(&mut item.key);
    item.value = value.get("value").cloned();
    item.deleted = value.get("deleted").and_then(Value::as_bool);
    value["updated"]
        .as_str()
        .unwrap()
        .clone_into(&mut item.updated);
    item
}

fn canonical(item: &SyncItem) -> String {
    canonical_json(item.value.as_ref().unwrap_or(&Value::Null)).unwrap()
}

#[test]
fn the_merge_vectors() {
    let file = vectors("sync-merge");
    let now = parse_sync_time(file["server_time"].as_str().unwrap()).unwrap();
    let skew = file["skew"].as_i64().unwrap();
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let have = (!case["have"].is_null()).then(|| item(&case["have"]));
        let sent = item(&case["sent"]);
        let (kept, replaced) = sync_merge(have.as_ref(), &sent, now, skew).unwrap();
        let want = item(&case["kept"]);
        assert_eq!(replaced, case["replaced"].as_bool().unwrap(), "{name}");
        assert_eq!(kept.updated, want.updated, "{name}");
        assert_eq!(kept.is_deleted(), want.is_deleted(), "{name}");
        assert_eq!(canonical(&kept), canonical(&want), "{name}");
        if let Some(canonicals) = case.get("canonical")
            && !sent.is_deleted()
        {
            assert_eq!(
                canonical(&sent),
                canonicals["sent"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}

/// Two devices that change the same items end with the same result, whatever
/// the order their changes arrive in (SPEC.md § 20.4).
#[test]
fn the_merge_converges() {
    let a = sync_value("switch/0100", json!({"note": "a"}), 1_000);
    let b = sync_value("switch/0100", json!({"note": "b"}), 1_000);
    let gone = sync_deletion("switch/0100", 1_000);
    let later = sync_value("switch/0100", json!({"note": "c"}), 2_000);
    let run = |order: &[&SyncItem]| {
        let mut have: Option<SyncItem> = None;
        for sent in order {
            have = Some(sync_merge(have.as_ref(), sent, 10_000, 300).unwrap().0);
        }
        have.unwrap()
    };
    for order in [
        [&a, &b, &gone, &later],
        [&later, &gone, &b, &a],
        [&gone, &a, &later, &b],
        [&b, &later, &a, &gone],
    ] {
        let kept = run(&order);
        assert_eq!(kept.updated, format_sync_time(2_000));
        assert!(!kept.is_deleted());
    }
    // The same time: a deletion beats both values.
    for order in [[&a, &b, &gone], [&gone, &b, &a], [&b, &gone, &a]] {
        assert!(run(&order).is_deleted());
    }
    // Between two values the greater canonical JSON wins, in either order.
    assert_eq!(canonical(&run(&[&a, &b])), r#"{"note":"b"}"#);
    assert_eq!(canonical(&run(&[&b, &a])), r#"{"note":"b"}"#);
}

#[test]
fn an_updated_ahead_of_the_servers_clock_is_its_own_time() {
    let ahead = sync_value("k", json!(1), 1_000_000_000);
    let (kept, replaced) = sync_merge(None, &ahead, 5_000, 300).unwrap();
    assert!(replaced);
    assert_eq!(kept.updated, format_sync_time(5_000));
}

#[test]
fn the_times() {
    for (text, want) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:01.5Z", 1500),
        ("2026-10-30T09:12:03.250Z", 1_793_351_523_250),
        ("2024-02-29T23:59:59.999Z", 1_709_251_199_999),
        ("1969-12-31T23:59:59.999Z", -1),
    ] {
        assert_eq!(parse_sync_time(text), Some(want), "{text}");
        assert_eq!(
            parse_sync_time(&format_sync_time(want)),
            Some(want),
            "{text}"
        );
    }
    assert_eq!(
        format_sync_time(1_793_351_523_250),
        "2026-10-30T09:12:03.250Z"
    );
    assert_eq!(format_sync_time(-1), "1969-12-31T23:59:59.999Z");
    for bad in [
        "",
        "Z",
        "2026-10-30",
        "2026-10-30T09:12:03",
        "2026-10-30T09:12:03+01:00",
        "2026-10-30T09:12:03.2501Z",
        "2026-10-30T09:12:03.Z",
        "2026-02-30T09:12:03Z",
        "2025-02-29T09:12:03Z",
        "2026-13-01T09:12:03Z",
        "2026-00-10T09:12:03Z",
        "2026-10-30T24:00:00Z",
        "2026-10-30T09:60:00Z",
        "2026-10-30T09:12:60Z",
        "2026-10-30 09:12:03Z",
        "２０２６-10-30T09:12:03Z",
        "+026-10-30T09:12:03Z",
    ] {
        assert_eq!(parse_sync_time(bad), None, "{bad:?} was read");
    }
    let mut bad = SyncItem::default();
    "k".clone_into(&mut bad.key);
    "soon".clone_into(&mut bad.updated);
    assert!(sync_merge(None, &bad, 0, 300).is_err());
}

#[test]
fn the_state_follows_the_schema_rule() {
    let mut state = SyncState::off("6f1c", "lea");
    state.agree("wishes");
    state.agree("wishes");
    assert!(state.allows("wishes") && !state.allows("installed"));
    assert_eq!(state.consent.len(), 1);
    let raw = state.to_bytes().unwrap();
    let back = SyncState::read(&raw).unwrap();
    assert_eq!(back, state);
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["generation"],
        Value::Null,
        "the generation is written, as null"
    );
    // A field it does not know is kept when the state is written back.
    let extra = SyncState::read(
        br#"{"schema":1,"server":"s","profile":"p","consent":[],"revs":{},"x-note":"kept"}"#,
    )
    .unwrap();
    let out = String::from_utf8(extra.to_bytes().unwrap()).unwrap();
    assert!(out.contains(r#""x-note":"kept""#), "{out}");
    // Absent, newer, or not a state: nothing, so the user is asked again.
    for bad in [
        &b""[..],
        br#"{"schema":2,"server":"s","profile":"p","consent":[],"revs":{}}"#,
        br#"{"schema":1}"#,
        b"[]",
        br#"{"schema":1,"server":"s","profile":"p","consent":"all","revs":{}}"#,
    ] {
        assert!(
            SyncState::read(bad).is_none(),
            "{:?} was read",
            String::from_utf8_lossy(bad)
        );
    }
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 3);
    state.turn_off();
    assert!(!state.allows("wishes") && state.revs.is_empty() && state.generation.is_none());
    assert_eq!(if_match("g_4Rz1", 42), "\"g_4Rz1-42\"");
    assert_eq!(
        wish_key("switch", "0100ABCD00010000"),
        "switch/0100ABCD00010000"
    );
}

// The calls, against a scripted server.

type Handler = dyn Fn(&Request) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn new(handler: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static) -> Self {
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            handler: Arc::new(handler),
        }
    }
    /// The requests after the handshake.
    fn calls(&self) -> Vec<Request> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.url.ends_with("/.well-known/lantern"))
            .cloned()
            .collect()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        self.seen.lock().unwrap().push(request.clone());
        (self.handler)(request)
    }
}

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(7);
    }
}

#[allow(clippy::unnecessary_wraps)]
fn reply(status: u16, content_type: &str, body: &[u8]) -> Result<Response> {
    let mut headers = Headers::new();
    headers.set("Content-Type", content_type);
    Ok(Response {
        status,
        headers,
        spki: Some("ab".repeat(32)),
        body: Box::new(Cursor::new(body.to_vec())),
    })
}

fn json_reply(status: u16, value: &Value) -> Result<Response> {
    reply(status, "application/json", value.to_string().as_bytes())
}

fn problem(status: u16, code: &str) -> Result<Response> {
    reply(
        status,
        "application/problem+json",
        json!({"schema": 1, "status": status, "code": code, "title": "x"})
            .to_string()
            .as_bytes(),
    )
}

fn example(name: &str) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

const URL: &str = "https://shelf.example.org";

fn client(fake: &Fake) -> Client<Fake> {
    let mut o = ClientOptions::new(Arc::new(Counter));
    o.clock = Arc::new(|| 0.0);
    o.platform = Some("switch".to_owned());
    let mut client = Client::new(URL, fake.clone(), o).unwrap();
    client.set_token(Some("et_example"), None).unwrap();
    client
}

fn path(r: &Request) -> &str {
    r.url
        .strip_prefix(URL)
        .and_then(|p| p.strip_prefix("/api/lantern/v1"))
        .unwrap_or(&r.url)
}

fn body(r: &Request) -> Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn page(generation: &str, rev: i64, next: Value, items: Vec<Value>) -> Value {
    json!({"schema": 1, "collection": "wishes", "generation": generation, "rev": rev,
           "items": items, "next": next})
}

fn wish(key: &str, rev: i64) -> Value {
    json!({"key": key, "value": {"n": rev}, "updated": "2026-10-30T09:00:00.000Z", "rev": rev})
}

fn deletion(key: &str, rev: i64) -> Value {
    json!({"key": key, "deleted": true, "updated": "2026-10-30T09:00:00.000Z", "rev": rev})
}

/// A server whose sync routes answer `routes`, the handshake the example's.
fn server(
    routes: impl Fn(&Request) -> Result<Response> + Send + Sync + 'static,
) -> (Fake, Client<Fake>) {
    let fake = Fake::new(move |r| {
        if r.url.ends_with("/.well-known/lantern") {
            return json_reply(200, &example("handshake"));
        }
        routes(r)
    });
    let c = client(&fake);
    (fake, c)
}

fn agreed(collections: &[&str]) -> SyncState {
    let mut state = SyncState::off("6f1c", "lea");
    for c in collections {
        state.agree(c);
    }
    state
}

#[test]
fn the_account_is_read_with_its_generation() {
    let (fake, mut c) = server(|_| json_reply(200, &example("sync")));
    let mut state = agreed(&["wishes"]);
    let info = c.syncer(&mut state).info().unwrap();
    assert_eq!(info.generation, "g_4Rz1");
    assert_eq!(state.generation.as_deref(), Some("g_4Rz1"));
    assert_eq!(fake.calls().len(), 1);
    assert!(fake.calls()[0].url.ends_with("/v1/sync"));
    // Nothing is read with sync off.
    let mut off = SyncState::off("6f1c", "lea");
    let e = c.syncer(&mut off).info().unwrap_err();
    assert!(matches!(e, Error::ConsentRequired(_)), "{e}");
    assert_eq!(fake.calls().len(), 1);
}

#[test]
fn a_first_read_is_whole_and_follows_the_pages_without_deletions() {
    let (fake, mut c) = server(|r| match path(r) {
        "/sync/wishes" => json_reply(
            200,
            &page(
                "g_1",
                9,
                json!("2"),
                vec![wish("switch/A", 8), deletion("switch/B", 9)],
            ),
        ),
        "/sync/wishes?cursor=2" => json_reply(
            200,
            &page("g_1", 12, Value::Null, vec![wish("switch/C", 7)]),
        ),
        other => panic!("{other}"),
    });
    let mut state = agreed(&["wishes"]);
    let pull = c.syncer(&mut state).pull("wishes").unwrap();
    assert!(pull.whole);
    assert_eq!((pull.generation.as_str(), pull.rev), ("g_1", 9));
    let keys: Vec<_> = pull.items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(keys, ["switch/A", "switch/C"], "a whole read carries none");
    assert_eq!(state.generation.as_deref(), Some("g_1"));
    assert_eq!(state.revs["wishes"], 9, "the rev of its first page");
    assert_eq!(fake.calls().len(), 2);
}

#[test]
fn a_later_read_asks_for_the_changes_and_keeps_the_deletions() {
    let (fake, mut c) = server(|_| {
        json_reply(
            200,
            &page(
                "g_1",
                11,
                Value::Null,
                vec![deletion("switch/B", 10), wish("switch/D", 11)],
            ),
        )
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 9);
    let pull = c.syncer(&mut state).pull("wishes").unwrap();
    assert!(!pull.whole);
    assert_eq!(pull.items.len(), 2);
    assert!(pull.items[0].is_deleted());
    assert!(fake.calls()[0].url.ends_with("/v1/sync/wishes?since=9"));
    assert_eq!(state.revs["wishes"], 11);
}

#[test]
fn a_revision_without_a_generation_is_read_whole() {
    let (fake, mut c) = server(|_| json_reply(200, &page("g_1", 4, Value::Null, vec![])));
    let mut state = agreed(&["wishes"]);
    state.revs.insert("wishes".to_owned(), 3);
    let pull = c.syncer(&mut state).pull("wishes").unwrap();
    assert!(pull.whole);
    assert!(fake.calls()[0].url.ends_with("/v1/sync/wishes"));
}

#[test]
fn a_gone_since_is_read_again_whole() {
    let (fake, mut c) = server(|r| {
        if r.url.contains("since=") {
            return problem(410, "gone");
        }
        json_reply(
            200,
            &page(
                "g_1",
                9,
                Value::Null,
                vec![wish("switch/A", 8), deletion("switch/B", 9)],
            ),
        )
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 3);
    let pull = c.syncer(&mut state).pull("wishes").unwrap();
    assert!(pull.whole);
    assert_eq!(pull.items.len(), 1);
    assert_eq!(fake.calls().len(), 2);
    assert_eq!(state.revs["wishes"], 9);
}

#[test]
fn another_generation_turns_sync_off() {
    let (_, mut c) = server(|_| json_reply(200, &page("g_2", 1, Value::Null, vec![])));
    let mut state = agreed(&["wishes", "installed"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 4);
    let e = c.syncer(&mut state).pull("wishes").unwrap_err();
    assert!(
        matches!(&e, Error::GenerationChanged { kept, now } if kept == "g_1" && now == "g_2"),
        "{e}"
    );
    assert!(!state.allows("wishes") && !state.allows("installed"));
    assert!(state.generation.is_none() && state.revs.is_empty());
}

#[test]
fn a_read_is_refused_before_it_is_sent() {
    let (fake, mut c) = server(|_| panic!("a request went out"));
    let mut state = agreed(&["wishes"]);
    let mut syncer = c.syncer(&mut state);
    assert!(matches!(
        syncer.pull("installed"),
        Err(Error::ConsentRequired(_))
    ));
    assert!(matches!(
        syncer.pull("wishes/../admin"),
        Err(Error::ConsentRequired(_))
    ));
    let mut state = agreed(&["Wishes!"]);
    assert!(matches!(
        c.syncer(&mut state).pull("Wishes!"),
        Err(Error::Document { .. })
    ));
    assert!(fake.calls().is_empty());
}

#[test]
fn a_page_that_breaks_the_rules_is_refused() {
    for (name, first) in [
        (
            "an empty cursor",
            page("g_1", 1, json!(""), vec![wish("a", 1)]),
        ),
        (
            "an empty page that is not the last",
            page("g_1", 1, json!("2"), vec![]),
        ),
    ] {
        let (_, mut c) = server(move |_| json_reply(200, &first));
        let mut state = agreed(&["wishes"]);
        assert!(c.syncer(&mut state).pull("wishes").is_err(), "{name}");
    }
    // Another collection, another generation midway, a cursor given twice.
    let (_, mut c) = server(|_| {
        let mut other = page("g_1", 1, Value::Null, vec![]);
        other["collection"] = json!("installed");
        json_reply(200, &other)
    });
    let mut state = agreed(&["wishes"]);
    assert!(c.syncer(&mut state).pull("wishes").is_err());

    let (_, mut c) = server(|r| {
        if r.url.contains("cursor=") {
            json_reply(200, &page("g_9", 1, Value::Null, vec![wish("b", 1)]))
        } else {
            json_reply(200, &page("g_1", 1, json!("2"), vec![wish("a", 1)]))
        }
    });
    let mut state = agreed(&["wishes"]);
    assert!(c.syncer(&mut state).pull("wishes").is_err());

    let (_, mut c) = server(|_| json_reply(200, &page("g_1", 1, json!("2"), vec![wish("a", 1)])));
    let mut state = agreed(&["wishes"]);
    let e = c.syncer(&mut state).pull("wishes").unwrap_err();
    assert!(e.to_string().contains("cursor"), "{e}");
}

#[test]
fn a_newer_schema_is_absent_not_an_error_of_the_server() {
    let (_, mut c) = server(|_| {
        let mut newer = page("g_1", 1, Value::Null, vec![]);
        newer["schema"] = json!(2);
        json_reply(200, &newer)
    });
    let mut state = agreed(&["wishes"]);
    let e = c.syncer(&mut state).pull("wishes").unwrap_err();
    assert!(matches!(e, Error::NewerSchema { .. }), "{e}");
}

#[test]
fn a_write_is_checked_before_it_is_sent() {
    let (fake, mut c) = server(|_| panic!("a request went out"));
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 1);
    let good = sync_value("switch/A", json!({"n": 1}), 1_000);
    let mut deleted_with_value = good.clone();
    deleted_with_value.deleted = Some(true);
    let mut late = good.clone();
    late.updated = "tomorrow".to_owned();
    let mut no_key = good.clone();
    no_key.key = String::new();
    let mut nothing = good.clone();
    nothing.value = None;
    let mut syncer = c.syncer(&mut state);
    for (name, items) in [
        ("a deletion with a value", vec![deleted_with_value]),
        ("a time that is none", vec![late]),
        ("no key", vec![no_key]),
        ("neither a value nor a deletion", vec![nothing]),
    ] {
        assert!(
            syncer
                .push("wishes", &items, PushOptions::default())
                .is_err(),
            "{name} was sent"
        );
    }
    assert!(matches!(
        syncer.push(
            "installed",
            std::slice::from_ref(&good),
            PushOptions::default()
        ),
        Err(Error::ConsentRequired(_))
    ));
    let many = vec![good.clone(); SYNC_WRITE_LIMIT + 1];
    assert!(
        syncer
            .push("wishes", &many, PushOptions { whole: true })
            .is_err(),
        "an all-or-nothing write above the limit"
    );
    // Not read yet: no generation, then no revision for a write of the whole.
    let mut unread = agreed(&["wishes"]);
    assert!(
        c.syncer(&mut unread)
            .push(
                "wishes",
                std::slice::from_ref(&good),
                PushOptions::default()
            )
            .is_err()
    );
    unread.generation = Some("g_1".to_owned());
    assert!(
        c.syncer(&mut unread)
            .push("wishes", &[good], PushOptions { whole: true })
            .is_err()
    );
    assert!(fake.calls().is_empty());
}

#[test]
fn a_write_sends_what_the_server_takes_and_gives_back_what_it_kept() {
    let (fake, mut c) = server(|r| {
        assert_eq!(r.method, "PATCH");
        let mut answer = page("g_1", 12, Value::Null, vec![]);
        answer["items"] = json!([{"key": "switch/A", "value": {"n": 1},
            "updated": "2026-10-30T09:00:00.000Z", "rev": 12}]);
        json_reply(200, &answer)
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 9);
    // What a read gave carries a rev, which a write does not send.
    let mut read = sync_value("switch/A", json!({"n": 1}), 1_793_351_523_250);
    read.rev = Some(5);
    let kept = c
        .syncer(&mut state)
        .push(
            "wishes",
            &[read, sync_deletion("switch/B", 2_000)],
            PushOptions::default(),
        )
        .unwrap();
    assert_eq!(kept[0].rev, Some(12));
    let call = &fake.calls()[0];
    assert!(call.url.ends_with("/v1/sync/wishes"));
    assert_eq!(
        body(call),
        json!({"schema": 1, "generation": "g_1", "items": [
            {"key": "switch/A", "value": {"n": 1}, "updated": "2026-10-30T09:12:03.250Z"},
            {"key": "switch/B", "deleted": true, "updated": "1970-01-01T00:00:02.000Z"},
        ]})
    );
    assert!(call.headers.get("If-Match").is_none());
    assert_eq!(
        state.revs["wishes"], 9,
        "a write does not move the revision read"
    );
}

#[test]
fn a_write_of_the_whole_collection_is_all_or_nothing() {
    let (fake, mut c) = server(|r| {
        if r.headers.get("If-Match") == Some("\"g_1-9\"") && !r.url.contains("installed") {
            json_reply(200, &page("g_1", 10, Value::Null, vec![]))
        } else {
            problem(412, "precondition_failed")
        }
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 9);
    let items = [sync_value("switch/A", json!(1), 1_000)];
    c.syncer(&mut state)
        .push("wishes", &items, PushOptions { whole: true })
        .unwrap();
    assert_eq!(fake.calls()[0].headers.get("If-Match"), Some("\"g_1-9\""));
    // The collection changed since: nothing changed, read again.
    state.revs.insert("wishes".to_owned(), 8);
    let e = c
        .syncer(&mut state)
        .push("wishes", &items, PushOptions { whole: true })
        .unwrap_err();
    assert!(
        matches!(&e, Error::Problem(p) if p.kind == ProblemKind::PreconditionFailed),
        "{e}"
    );
}

#[test]
fn a_long_write_goes_in_several() {
    let (fake, mut c) = server(|r| {
        let sent = body(r)["items"].as_array().unwrap().clone();
        let mut answer = page("g_1", 1, Value::Null, vec![]);
        answer["items"] = Value::Array(sent);
        json_reply(200, &answer)
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    let items: Vec<_> = (0..SYNC_WRITE_LIMIT + 5)
        .map(|n| sync_value(&format!("switch/{n}"), json!(n), 1_000))
        .collect();
    let kept = c
        .syncer(&mut state)
        .push("wishes", &items, PushOptions::default())
        .unwrap();
    assert_eq!(kept.len(), items.len());
    let calls = fake.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        body(&calls[0])["items"].as_array().unwrap().len(),
        SYNC_WRITE_LIMIT
    );
    assert_eq!(body(&calls[1])["items"].as_array().unwrap().len(), 5);
}

#[test]
fn a_conflict_is_the_data_deleted_since() {
    // A 409 and another generation: sync is off.
    let (fake, mut c) = server(|r| {
        if r.method == "PATCH" {
            problem(409, "conflict")
        } else {
            let mut info = example("sync");
            info["generation"] = json!("g_2");
            json_reply(200, &info)
        }
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    let items = [sync_value("switch/A", json!(1), 1_000)];
    let e = c
        .syncer(&mut state)
        .push("wishes", &items, PushOptions::default())
        .unwrap_err();
    assert!(matches!(e, Error::GenerationChanged { .. }), "{e}");
    assert!(!state.allows("wishes") && state.generation.is_none());
    assert_eq!(fake.calls().len(), 2);

    // A 409 with the generation unchanged stays the server's conflict.
    let (_, mut c) = server(|r| {
        if r.method == "PATCH" {
            problem(409, "conflict")
        } else {
            let mut info = example("sync");
            info["generation"] = json!("g_1");
            json_reply(200, &info)
        }
    });
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    let e = c
        .syncer(&mut state)
        .push("wishes", &items, PushOptions::default())
        .unwrap_err();
    assert!(
        matches!(&e, Error::Problem(p) if p.kind == ProblemKind::Conflict),
        "{e}"
    );
    assert!(state.allows("wishes"));
}

#[test]
fn a_write_answered_with_another_generation_turns_sync_off() {
    let (_, mut c) = server(|_| json_reply(200, &page("g_2", 1, Value::Null, vec![])));
    let mut state = agreed(&["wishes"]);
    state.generation = Some("g_1".to_owned());
    let items = [sync_value("switch/A", json!(1), 1_000)];
    let e = c
        .syncer(&mut state)
        .push("wishes", &items, PushOptions::default())
        .unwrap_err();
    assert!(matches!(e, Error::GenerationChanged { .. }), "{e}");
    assert!(!state.allows("wishes"));
}

#[test]
fn deleting_needs_no_consent_and_forgets_what_was_read() {
    let (fake, mut c) = server(|_| reply(204, "text/plain", b""));
    let mut state = agreed(&[]);
    state.generation = Some("g_1".to_owned());
    state.revs.insert("wishes".to_owned(), 3);
    c.syncer(&mut state).delete(Some("wishes")).unwrap();
    c.syncer(&mut state).delete(None).unwrap();
    let calls = fake.calls();
    assert_eq!(calls[0].method, "DELETE");
    assert!(calls[0].url.ends_with("/v1/sync/wishes"));
    assert!(calls[1].url.ends_with("/v1/sync"));
    assert!(state.generation.is_none() && state.revs.is_empty());
    assert!(c.syncer(&mut state).delete(Some("../x")).is_err());
    assert_eq!(fake.calls().len(), 2);
}

#[test]
fn a_refusal_of_the_server_is_its_kind() {
    let (_, mut c) = server(|_| problem(403, "forbidden"));
    let mut state = agreed(&["wishes"]);
    let e = c.syncer(&mut state).pull("wishes").unwrap_err();
    assert!(
        matches!(&e, Error::Problem(p) if p.kind == ProblemKind::Forbidden),
        "{e}"
    );
    assert!(state.allows("wishes"), "a refusal does not turn sync off");
}
