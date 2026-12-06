//! Sync (SPEC.md § 20) and grants (§ 19.3) on the server's side, without a network: the
//! merge rule over the routes, the revisions and the deletions, `If-Match`, the
//! generation, the device's own item, the limits, the event `sync`, the data erased with
//! its account, and the grants that peers check.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::assigning_clones
)]

mod common;

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::generated::models::{App, RatingCap};
use lantern_protocol::peers::verify_grant;
use lantern_protocol::server::{
    AccountInfo, Auth, Body, EventOptions, MemoryAccounts, MemoryLibrary, MemorySync, MemoryTokens,
    Options, PeersOptions, Request, Server, SyncStore,
};
use lantern_protocol::signatures::DeviceKey;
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
const V1: &str = "/api/lantern/v1";
const ALL: &[&str] = &["library", "admin", "sync.read", "sync.write"];
const MOTH: &str = "0100CD3400020000";
const WISH: &str = "switch/0100AB1200010000";

struct Rig {
    server: Arc<Server>,
    library: Arc<MemoryLibrary>,
    store: Arc<MemorySync>,
    clock: Arc<AtomicI64>,
    next_address: AtomicU64,
}

fn rig_with(store: MemorySync, tune: impl FnOnce(&mut Options)) -> Rig {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("ana", ALL));
    accounts.insert(AccountInfo::new("lea", ALL));
    accounts.insert(AccountInfo::new("kid", &["library", "sync.read"]));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    auth.pair_rate = (100_000, 60);
    let store = Arc::new(store);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(auth);
    options.events = Some(EventOptions::new(&Counter));
    options.sync = Some(Arc::clone(&store) as _);
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    options.peers = Some(PeersOptions::new(DeviceKey::from_seed(seed)));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    tune(&mut options);
    let library = Arc::new(demo::library(Arc::new(Counter)).unwrap());
    Rig {
        server: Arc::new(Server::new(Arc::clone(&library) as _, options).unwrap()),
        library,
        store,
        clock,
        next_address: AtomicU64::new(1),
    }
}

fn rig() -> Rig {
    rig_with(MemorySync::new(), |_| {})
}

struct Answer {
    status: u16,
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

impl Rig {
    fn raw(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Answer {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", "shelf.example.org");
        if let Some(token) = token {
            set.set("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            set.set(name, *value);
        }
        let address = u32::try_from(self.next_address.fetch_add(1, Ordering::SeqCst)).unwrap();
        let reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + address))),
        });
        let status = reply.status;
        Answer {
            status,
            body: reply.into_bytes().unwrap(),
        }
    }

    fn get(&self, target: &str, token: &str) -> Answer {
        self.raw("GET", &format!("{V1}{target}"), Some(token), &[], b"")
    }

    fn send(&self, method: &str, target: &str, token: &str, body: &Value) -> Answer {
        self.raw(
            method,
            &format!("{V1}{target}"),
            Some(token),
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(body).unwrap(),
        )
    }

    /// A device of `account` paired and approved: its token.
    fn token(&self, account: &str, cap: Option<RatingCap>) -> String {
        let started = self.raw(
            "POST",
            &format!("{V1}/pairing"),
            None,
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({
                "schema": 1, "device": format!("{account}'s device"), "scopes": ALL
            }))
            .unwrap(),
        );
        assert_eq!(
            started.status,
            200,
            "{}",
            String::from_utf8_lossy(&started.body)
        );
        let poll = started.json()["poll"].as_str().unwrap().to_owned();
        let id = self.server.pairings().pop().unwrap().id;
        self.server
            .approve_pairing(&id, account, None, cap)
            .unwrap();
        let polled = self.raw("GET", &poll, None, &[], b"");
        assert_eq!(polled.status, 200);
        polled.json()["token"].as_str().unwrap().to_owned()
    }

    fn generation(&self, token: &str) -> String {
        self.get("/sync", token).json()["generation"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn write(&self, token: &str, collection: &str, items: &Value) -> Answer {
        let generation = self.generation(token);
        self.send(
            "PATCH",
            &format!("/sync/{collection}"),
            token,
            &json!({"schema": 1, "generation": generation, "items": items}),
        )
    }

    /// The token of "now" for a long poll: what a stream says in its `ready`.
    fn since(&self, token: &str) -> String {
        let reply = self.server.handle(&Request {
            method: "GET".to_owned(),
            path: format!("{V1}/events"),
            query: String::new(),
            headers: {
                let mut h = Headers::new();
                h.set("Host", "shelf.example.org");
                h.set("Authorization", format!("Bearer {token}"));
                h
            },
            body: Vec::new(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))),
        });
        let Body::Stream { mut reader, close } = reply.body else {
            panic!("a stream")
        };
        let mut block = vec![0u8; 4096];
        let count = reader.read(&mut block).unwrap();
        close();
        let text = String::from_utf8_lossy(&block[..count]).into_owned();
        let line = text.lines().find(|l| l.starts_with("id: ")).unwrap();
        line.trim_start_matches("id: ").to_owned()
    }

    fn device(&self, token: &str) -> String {
        self.get("/sync", token).json()["device"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

fn wish(note: &str) -> Value {
    json!({"platform": "switch", "title_id": "0100AB1200010000", "note": note})
}

fn at(millis: &str) -> String {
    format!("2026-12-04T10:00:{millis}Z")
}

#[test]
fn the_handshake_names_sync_and_the_grant_key() {
    let r = rig();
    let token = r.token("lea", None);
    let hello = r.get("/", &token).json();
    assert_eq!(hello["features"]["sync"], 1);
    assert_eq!(hello["features"]["peers"], 1);
    assert_eq!(hello["limits"]["sync_items"], 10_000);
    let key = hello["peers"]["key"].as_str().unwrap();
    assert_eq!(hello["peers"]["grant_lifetime"], 300);
    // The same for a caller without a token (L-19.3-3), and not the key of any device.
    let anonymous = r.raw("GET", &format!("{V1}/"), None, &[], b"").json();
    assert_eq!(anonymous["peers"]["key"], key);
    assert_eq!(anonymous["features"]["sync"], 0, "no scope, no sync");
    // A caller with no sync scope is not offered it.
    let kid = r.token("kid", None);
    assert_eq!(r.get("/", &kid).json()["features"]["sync"], 1);
    let writes = r.write(&kid, "wishes", &json!([]));
    assert_eq!(
        writes.status,
        403,
        "{}",
        String::from_utf8_lossy(&writes.body)
    );
}

#[test]
fn a_server_without_sync_or_grants_does_not_have_their_routes() {
    let rig = rig_with(MemorySync::new(), |o| {
        o.sync = None;
        o.peers = None;
    });
    let token = rig.token("lea", None);
    assert_eq!(rig.get("/sync", &token).status, 404);
    assert_eq!(
        rig.get(&format!("/grants/sha256/{}", "0".repeat(64)), &token)
            .status,
        404
    );
    let hello = rig.get("/", &token).json();
    assert_eq!(hello["features"]["sync"], 0);
    assert_eq!(hello["features"]["peers"], 0);
    assert!(hello.get("peers").is_none());
    assert!(hello["limits"].get("sync_items").is_none());
}

#[test]
fn items_are_merged_by_the_rule_and_listed_since_a_revision() {
    let r = rig();
    let token = r.token("lea", None);
    let first = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("one"), "updated": at("00.000")}]),
    );
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    let kept = &first.json()["items"][0];
    assert_eq!(
        (kept["rev"].as_i64(), kept["value"]["note"].as_str()),
        (Some(1), Some("one"))
    );

    // An older item does not replace the one kept, and is answered as the server has it.
    let older = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("old"), "updated": "2026-12-04T09:59:00.000Z"}]),
    );
    let again = &older.json()["items"][0];
    assert_eq!(
        (again["value"]["note"].as_str(), again["rev"].as_i64()),
        (Some("one"), Some(1))
    );
    assert_eq!(older.json()["rev"], 1, "nothing kept, no revision");

    // The same time: between two values, the greater canonical JSON; a deletion wins.
    let greater = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("zzz"), "updated": at("00.000")}]),
    );
    assert_eq!(greater.json()["items"][0]["value"]["note"], "zzz");
    let smaller = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("aaa"), "updated": at("00.000")}]),
    );
    assert_eq!(smaller.json()["items"][0]["value"]["note"], "zzz");
    let gone = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "deleted": true, "updated": at("00.000")}]),
    );
    assert_eq!(gone.json()["items"][0]["deleted"], true);
    let back = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("back"), "updated": at("00.000")}]),
    );
    assert_eq!(
        back.json()["items"][0]["deleted"],
        true,
        "a deletion wins a tie"
    );
    assert_eq!(back.json()["rev"], 3);

    // Read whole: no deletion; since a revision: the deletion, with its rev.
    let whole = r.get("/sync/wishes", &token).json();
    assert_eq!(
        (
            whole["items"].as_array().unwrap().len(),
            whole["rev"].as_i64()
        ),
        (0, Some(3))
    );
    let since = r.get("/sync/wishes?since=2", &token).json();
    let items = since["items"].as_array().unwrap();
    assert_eq!(
        (
            items.len(),
            items[0]["rev"].as_i64(),
            items[0]["deleted"].as_bool()
        ),
        (1, Some(3), Some(true))
    );
    assert_eq!(since["next"], Value::Null);
    let overview = r.get("/sync", &token).json();
    assert_eq!(
        overview["collections"]["wishes"],
        json!({"rev": 3, "items": 0})
    );
    assert_eq!(
        overview["collections"]["installed"],
        json!({"rev": 0, "items": 0})
    );
}

#[test]
fn a_collection_is_read_a_page_at_a_time() {
    let r = rig();
    let token = r.token("lea", None);
    let items: Vec<Value> = (0..5)
        .map(|n| {
            let id = format!("0100AB12000{n}0000");
            json!({"key": format!("switch/{id}"), "value": {"platform": "switch", "title_id": id}, "updated": at("00.000")})
        })
        .collect();
    assert_eq!(r.write(&token, "wishes", &Value::Array(items)).status, 200);
    let page = r.get("/sync/wishes?page_size=2", &token).json();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let next = page["next"].as_str().unwrap().to_owned();
    let second = r
        .get(&format!("/sync/wishes?page_size=2&cursor={next}"), &token)
        .json();
    assert_eq!(second["items"][0]["key"], "switch/0100AB1200020000");
    // A cursor of another reading is refused.
    let other = r.get(
        &format!("/sync/wishes?since=0&page_size=2&cursor={next}"),
        &token,
    );
    assert_eq!(other.status, 400);
}

#[test]
fn a_time_far_ahead_is_the_servers_own() {
    let r = rig();
    let token = r.token("lea", None);
    let sent = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("x"), "updated": "2100-01-01T00:00:00.000Z"}]),
    );
    let kept = sent.json()["items"][0]["updated"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(kept.as_str() < "2027-01-01", "{kept}");
    assert_eq!(kept, "2026-12-04T16:00:00.000Z");
}

#[test]
fn if_match_and_the_generation_guard_a_write() {
    let r = rig();
    let token = r.token("lea", None);
    let generation = r.generation(&token);
    let item = json!([{"key": WISH, "value": wish("x"), "updated": at("00.000")}]);
    let body = json!({"schema": 1, "generation": generation, "items": item});
    let refused = r.raw(
        "PATCH",
        &format!("{V1}/sync/wishes"),
        Some(&token),
        &[
            ("Content-Type", "application/json"),
            ("If-Match", &format!("\"{generation}-7\"")),
        ],
        &serde_json::to_vec(&body).unwrap(),
    );
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (412, "precondition_failed")
    );
    assert_eq!(
        r.get("/sync/wishes", &token).json()["items"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "nothing changed"
    );
    let accepted = r.raw(
        "PATCH",
        &format!("{V1}/sync/wishes"),
        Some(&token),
        &[
            ("Content-Type", "application/json"),
            ("If-Match", &format!("\"{generation}-0\"")),
        ],
        &serde_json::to_vec(&body).unwrap(),
    );
    assert_eq!(accepted.status, 200);
    let other = r.send(
        "PATCH",
        "/sync/wishes",
        &token,
        &json!({"schema": 1, "generation": "g_other", "items": item}),
    );
    assert_eq!((other.status, other.code().as_str()), (409, "conflict"));
}

#[test]
fn a_device_writes_its_own_item_of_installed_only() {
    let r = rig();
    let token = r.token("lea", None);
    let second = r.token("lea", None);
    let (mine, theirs) = (r.device(&token), r.device(&second));
    assert_ne!(mine, theirs);
    assert!(mine.starts_with("d_") && mine.len() == 18, "{mine}");
    let value = json!({"device": "Lea's Switch", "platform": "switch", "apps": [{"app_id": "0100AB1200010800", "version_code": 65536}], "homebrew": [{"id": "dev.pad", "build": 3}]});
    let own = r.write(
        &token,
        "installed",
        &json!([{"key": mine, "value": value, "updated": at("00.000")}]),
    );
    assert_eq!(own.status, 200, "{}", String::from_utf8_lossy(&own.body));
    let other = r.write(
        &token,
        "installed",
        &json!([{"key": theirs, "value": value, "updated": at("00.000")}]),
    );
    assert_eq!((other.status, other.code().as_str()), (403, "forbidden"));
    // The account's other device reads it.
    let read = r.get("/sync/installed", &second).json();
    assert_eq!(read["items"][0]["key"], mine.as_str());
    assert_eq!(read["items"][0]["value"], value);
}

#[test]
fn an_item_of_another_form_is_a_400() {
    let r = rig();
    let token = r.token("lea", None);
    let device = r.device(&token);
    let bad = [
        (
            "wishes",
            json!({"key": "Frostline Tales", "value": {}, "updated": at("00.000")}),
        ),
        (
            "wishes",
            json!({"key": WISH, "deleted": true, "updated": "yesterday"}),
        ),
        (
            "wishes",
            json!({"key": WISH, "value": wish("x"), "deleted": true, "updated": at("00.000")}),
        ),
        ("wishes", json!({"key": WISH, "updated": at("00.000")})),
        (
            "wishes",
            json!({"key": WISH, "value": {"platform": "switch", "title_id": "0100FFFF00010000"}, "updated": at("00.000")}),
        ),
        (
            "wishes",
            json!({"key": WISH, "value": wish("x"), "updated": at("00.000"), "rev": 4}),
        ),
        (
            "wishes",
            json!({"key": WISH, "value": wish(&"n".repeat(500)), "updated": at("00.000")}),
        ),
        (
            "wishes",
            json!({"key": "unknown/0100AB1200010000", "value": wish("x"), "updated": at("00.000")}),
        ),
        (
            "installed",
            json!({"key": "Not a device", "value": {}, "updated": at("00.000")}),
        ),
        (
            "installed",
            json!({"key": device, "value": {"device": "x"}, "updated": at("00.000")}),
        ),
    ];
    for (collection, item) in bad {
        let answer = r.write(&token, collection, &json!([item]));
        assert_eq!(
            answer.status,
            400,
            "{item}: {}",
            String::from_utf8_lossy(&answer.body)
        );
    }
    let twice = json!({"key": WISH, "value": wish("x"), "updated": at("00.000")});
    assert_eq!(
        r.write(&token, "wishes", &json!([twice, twice])).status,
        400
    );
    assert_eq!(r.write(&token, "wishes", &json!([])).status, 400);
    assert_eq!(r.write(&token, "unknown", &json!([twice])).status, 404);
}

#[test]
fn a_collection_holds_its_limit_and_no_more() {
    let r = rig_with(MemorySync::with_limit(2).unwrap(), |_| {});
    let token = r.token("lea", None);
    assert_eq!(r.get("/", &token).json()["limits"]["sync_items"], 2);
    let item = |n: u8| {
        let id = format!("0100AB12000{n}0000");
        json!({"key": format!("switch/{id}"), "value": {"platform": "switch", "title_id": id}, "updated": at("00.000")})
    };
    assert_eq!(
        r.write(&token, "wishes", &json!([item(1), item(2)])).status,
        200
    );
    let beyond = r.write(&token, "wishes", &json!([item(3)]));
    assert_eq!((beyond.status, beyond.code().as_str()), (413, "too_large"));
    // An item already kept is not one more.
    assert_eq!(r.write(&token, "wishes", &json!([item(1)])).status, 200);
}

#[test]
fn deletions_of_new_keys_take_a_slot_until_they_are_dropped() {
    let r = rig_with(MemorySync::with_limit(2).unwrap(), |_| {});
    let token = r.token("lea", None);
    let gone = |n: u8| json!({"key": format!("switch/0100AB12000{n}0000"), "deleted": true, "updated": at("00.000")});
    assert_eq!(
        r.write(&token, "wishes", &json!([gone(1), gone(2)])).status,
        200
    );
    let beyond = r.write(&token, "wishes", &json!([gone(3)]));
    assert_eq!((beyond.status, beyond.code().as_str()), (413, "too_large"));
    // A key already held, deleted or not, is not one more.
    assert_eq!(r.write(&token, "wishes", &json!([gone(1)])).status, 200);
}

#[test]
fn deletions_are_kept_a_while_then_the_client_reads_the_collection_whole() {
    let r = rig();
    let token = r.token("lea", None);
    let item = |t: &str| json!([{"key": WISH, "deleted": true, "updated": t}]);
    assert_eq!(r.write(&token, "wishes", &item(&at("00.000"))).status, 200);
    // 31 days later, a write of another key drops it and raises the floor.
    r.clock.fetch_add(31 * 86_400, Ordering::SeqCst);
    let other = json!([{"key": "switch/0100AB1200030000", "value": {"platform": "switch", "title_id": "0100AB1200030000"}, "updated": "2027-01-04T10:00:00.000Z"}]);
    assert_eq!(r.write(&token, "wishes", &other).status, 200);
    let gone = r.get("/sync/wishes?since=0", &token);
    assert_eq!((gone.status, gone.code().as_str()), (410, "gone"));
    let never = r.get("/sync/wishes?since=99", &token);
    assert_eq!(never.status, 400);
    assert_eq!(r.get("/sync/wishes?since=1", &token).status, 200);
    assert_eq!(r.get("/sync/wishes?since=x", &token).status, 400);
}

#[test]
fn deleting_the_data_gives_a_new_generation_and_is_told_to_the_account() {
    let r = rig();
    let token = r.token("lea", None);
    let other = r.token("lea", None);
    let before = r.generation(&token);
    let sent = r.write(
        &token,
        "wishes",
        &json!([{"key": WISH, "value": wish("x"), "updated": at("00.000")}]),
    );
    assert_eq!(sent.status, 200);
    // The account's other device asks for what changed from the start of its long poll.
    let start = r.since(&other);
    let erased = r.raw(
        "DELETE",
        &format!("{V1}/sync/wishes"),
        Some(&token),
        &[],
        b"",
    );
    assert_eq!(erased.status, 204);
    let after = r.generation(&token);
    assert_ne!(before, after, "L-20.5-1");
    assert_eq!(
        r.get("/sync/wishes", &token).json()["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // A console asleep with the old generation cannot bring its data back.
    let stale = r.send("PATCH", "/sync/wishes", &token, &json!({"schema": 1, "generation": before, "items": [{"key": WISH, "value": wish("x"), "updated": at("00.000")}]}));
    assert_eq!(stale.status, 409);
    let polled = r
        .get(&format!("/changes?since={start}&wait=0"), &other)
        .json();
    assert_eq!(polled["events"][0]["event"], "sync");
    assert_eq!(
        polled["events"][0]["data"],
        json!({"schema": 1, "collection": "wishes", "rev": 0})
    );
    let everything = r.raw("DELETE", &format!("{V1}/sync"), Some(&token), &[], b"");
    assert_eq!(everything.status, 204);
    assert_ne!(r.generation(&token), after);
}

#[test]
fn a_change_is_an_event_for_the_accounts_own_devices_only() {
    let r = rig();
    let (lea, lea_two, ana) = (
        r.token("lea", None),
        r.token("lea", None),
        r.token("ana", None),
    );
    let start = r.since(&lea_two);
    let ana_start = r.since(&ana);
    r.write(
        &lea,
        "wishes",
        &json!([{"key": WISH, "value": wish("x"), "updated": at("00.000")}]),
    );
    // Nothing kept, nothing told.
    r.write(
        &lea,
        "wishes",
        &json!([{"key": WISH, "value": wish("x"), "updated": "2026-12-04T09:00:00.000Z"}]),
    );
    let seen = r
        .get(&format!("/changes?since={start}&wait=0"), &lea_two)
        .json();
    let events = seen["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{seen}");
    assert_eq!(
        events[0]["data"],
        json!({"schema": 1, "collection": "wishes", "rev": 1})
    );
    let theirs = r
        .get(&format!("/changes?since={ana_start}&wait=0"), &ana)
        .json();
    assert!(theirs["events"].as_array().unwrap().is_empty(), "{theirs}");
}

#[test]
fn deleting_an_account_erases_its_sync_data() {
    let r = rig();
    let (ana, lea) = (r.token("ana", None), r.token("lea", None));
    r.write(
        &lea,
        "wishes",
        &json!([{"key": WISH, "value": wish("x"), "updated": at("00.000")}]),
    );
    assert_eq!(
        r.store.overview("lea").unwrap().collections["wishes"],
        (1, 1)
    );
    let deleted = r.raw(
        "DELETE",
        &format!("{V1}/admin/users/lea?confirm=lea"),
        Some(&ana),
        &[],
        b"",
    );
    assert_eq!(
        deleted.status,
        204,
        "{}",
        String::from_utf8_lossy(&deleted.body)
    );
    // L-20.5-3: what the store kept of it is gone, and so is its token.
    assert_eq!(
        r.store.overview("lea").unwrap().collections["wishes"],
        (0, 0)
    );
    assert_eq!(r.get("/sync", &lea).status, 401);
}

fn file_of(r: &Rig, title_id: &str, label: &str) -> (String, usize) {
    let mut app = App::default();
    app.platform = "switch".to_owned();
    app.title_id = title_id.to_owned();
    app.app_id = format!("{}800", &title_id[..13]);
    app.r#type = "update".to_owned();
    app.version_code = 4242;
    app.name = Some("Grant test".to_owned());
    app.format = "nsp".to_owned();
    let data = demo::blob(label, 96);
    r.library.add_app_bytes(app, data.clone()).unwrap();
    (sha256_hex(&data), data.len())
}

#[test]
fn a_grant_is_given_for_a_file_the_caller_may_read_and_a_peer_checks_it() {
    let r = rig();
    let lea = r.token("lea", None);
    let (sha, size) = file_of(&r, MOTH, "grant");
    let answer = r.get(&format!("/grants/sha256/{sha}"), &lea);
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let doc = answer.json();
    assert_eq!(
        (doc["sha256"].as_str(), doc["size"].as_u64()),
        (Some(sha.as_str()), Some(size as u64))
    );
    let hello = r.get("/", &lea).json();
    let keys = HashMap::from([(
        demo::UID.to_owned(),
        hello["peers"]["key"].as_str().unwrap().to_owned(),
    )]);
    let payload = verify_grant(doc["grant"].as_str().unwrap(), &keys, NOW).unwrap();
    assert_eq!(
        (payload.sha256.as_str(), payload.size, payload.exp),
        (sha.as_str(), i64::try_from(size).unwrap(), NOW + 300)
    );
    assert_eq!(doc["expires"], "2026-12-04T16:05:00Z");
    // It is no one's after its time, and no other server's.
    assert!(verify_grant(doc["grant"].as_str().unwrap(), &keys, NOW + 301).is_none());
    assert!(verify_grant(doc["grant"].as_str().unwrap(), &HashMap::new(), NOW).is_none());
}

#[test]
fn a_file_the_caller_may_not_read_has_no_grant() {
    let r = rig();
    let (lea, kid) = (
        r.token("lea", None),
        r.token(
            "kid",
            Some({
                let mut cap = RatingCap::default();
                cap.age = Some(12);
                cap
            }),
        ),
    );
    let (sha, _) = file_of(&r, MOTH, "capped");
    assert_eq!(r.get(&format!("/grants/sha256/{sha}"), &lea).status, 200);
    // Copper Moth is rated T: above a cap of 12 it is a file the server does not have.
    let hidden = r.get(&format!("/grants/sha256/{sha}"), &kid);
    assert_eq!((hidden.status, hidden.code().as_str()), (404, "not_found"));
    assert_eq!(
        r.get(&format!("/grants/sha256/{}", "0".repeat(64)), &lea)
            .status,
        404
    );
    assert_eq!(
        r.get(&format!("/grants/sha256/{}", sha.to_uppercase()), &lea)
            .status,
        404,
        "Annex B.5"
    );
    assert_eq!(r.get("/grants/sha256/abc", &lea).status, 404);
    // Another platform than the file's: not that file for this caller.
    assert_eq!(
        r.get(&format!("/grants/sha256/{sha}?platform=ps4"), &lea)
            .status,
        404
    );
    assert_eq!(
        r.raw(
            "POST",
            &format!("{V1}/grants/sha256/{sha}"),
            Some(&lea),
            &[],
            b""
        )
        .status,
        405
    );
}

#[test]
fn the_options_of_grants_are_checked() {
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    for lifetime in [0, 901] {
        let mut peers = PeersOptions::new(DeviceKey::from_seed(seed));
        peers.lifetime = lifetime;
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.peers = Some(peers);
        let library = demo::library(Arc::new(Counter)).unwrap();
        assert!(
            Server::new(Arc::new(library), options).is_err(),
            "{lifetime}"
        );
    }
    // Sync data belongs to accounts.
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.sync = Some(Arc::new(MemorySync::new()));
    let library = demo::library(Arc::new(Counter)).unwrap();
    assert!(Server::new(Arc::new(library), options).is_err());
    assert!(MemorySync::with_limit(0).is_err());
    assert!(MemorySync::with_limit(100_001).is_err());
}
