//! The server's administration (SPEC.md § 5.5 to § 5.7), rating caps (§ 5.6),
//! save backups (§ 9) and requests (§ 11), without a network: what each
//! request is answered, the clock and the random bytes the test's.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::assigning_clones,
    clippy::cast_possible_wrap
)]

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::digest::{format_digest, sha256_hex};
use lantern_protocol::generated::models::RatingCap;
use lantern_protocol::server::{
    AccountInfo, Auth, MemoryAccounts, MemoryRequests, MemorySaves, MemoryTokens, Options, Reply,
    Request, SaveOptions, Server,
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

struct Rig {
    server: Server,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
    next_address: AtomicU64,
}

fn rig_with(tune: impl FnOnce(&mut Options)) -> Rig {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("ana", ALL));
    accounts.insert(AccountInfo::new("lea", &["library", "saves", "requests"]));
    accounts.insert(AccountInfo::new("kid", &["library", "saves", "requests"]));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(Arc::clone(&accounts) as _);
    auth.pair_rate = (100_000, 60);
    auth.spki = Some("3f9a1c07".repeat(8));
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(auth);
    let mut saves = SaveOptions::new(Arc::new(MemorySaves::new()));
    saves.limits.body = 4096;
    saves.limits.size = 1 << 20;
    saves.limits.kept = 2;
    saves.limits.chunk = 1024;
    options.saves = Some(saves);
    options.requests = Some(Arc::new(MemoryRequests::new()));
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    tune(&mut options);
    let library = demo::library(Arc::new(Counter)).unwrap();
    Rig {
        server: Server::new(Arc::new(library), options).unwrap(),
        clock,
        accounts,
        next_address: AtomicU64::new(1),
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
        set.set("Host", HOST);
        if let Some(token) = token {
            set.set("Authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            set.set(name, *value);
        }
        let address = u32::try_from(self.next_address.fetch_add(1, Ordering::SeqCst)).unwrap();
        let reply: Reply = self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + address))),
        });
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

    fn delete(&self, target: &str, token: &str) -> Answer {
        self.raw("DELETE", &format!("{V1}{target}"), Some(token), &[], b"")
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

    fn patch(&self, target: &str, token: &str, body: &Value) -> Answer {
        self.raw(
            "PATCH",
            &format!("{V1}{target}"),
            Some(token),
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

    fn pair_with(&self, device: &str, scopes: &[&str], code: &str) -> Answer {
        self.post(
            "/pairing",
            None,
            &json!({"schema": 1, "device": device, "scopes": scopes, "invitation": code}),
        )
    }
}

fn expires_in(days: i64) -> String {
    let t = NOW + days * 86_400;
    // A civil date from Unix seconds, for the tests only.
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn age(age: i64) -> RatingCap {
    let mut cap = RatingCap::default();
    cap.age = Some(age);
    cap
}

#[test]
fn the_administration_asks_for_its_scope() {
    let r = rig();
    for target in [
        "/admin/users",
        "/admin/devices",
        "/admin/pairings",
        "/admin/invitations",
        "/admin/requests",
    ] {
        let anonymous = r.raw("GET", &format!("{V1}{target}"), None, &[], b"");
        assert_eq!(anonymous.status, 401, "{target}");
    }
    let lea = r.token("lea", None);
    for target in [
        "/admin/users",
        "/admin/devices",
        "/admin/pairings",
        "/admin/invitations",
        "/admin/requests",
    ] {
        let denied = r.get(target, &lea);
        assert_eq!(
            (denied.status, denied.code().as_str()),
            (403, "forbidden"),
            "{target}"
        );
    }
    // The family is offered to callers that hold it only.
    let hello = r.get("/", &lea).json();
    assert_eq!(hello["features"]["admin"], 0);
    assert_eq!(hello["features"]["saves"], 1);
    assert_eq!(hello["features"]["requests"], 1);
    assert_eq!(hello["features"]["encrypted_saves"], 1);
    assert_eq!(hello["limits"]["save_body"], 4096);
    assert_eq!(hello["limits"]["saves_kept_per_title"], 2);
    let ana = r.token("ana", None);
    assert_eq!(r.get("/", &ana).json()["features"]["admin"], 1);
}

#[test]
fn a_server_without_administration_does_not_have_the_routes() {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("ana", ALL));
    let auth = Auth::new(accounts, Arc::new(MemoryTokens::new()), Arc::new(Counter));
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(auth);
    options.clock = Arc::new(move || clock.load(Ordering::SeqCst));
    let server = Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap();
    for path in ["/admin/users", "/saves", "/requests"] {
        let reply = server.handle(&Request {
            method: "GET".into(),
            path: format!("{V1}{path}"),
            query: String::new(),
            headers: Headers::new(),
            body: Vec::new(),
            secure: true,
            remote: None,
        });
        assert_eq!(reply.status, 404, "{path}");
    }
}

#[test]
fn accounts_are_made_changed_and_deleted() {
    let r = rig();
    let ana = r.token("ana", None);
    let made = r.post(
        "/admin/users",
        Some(&ana),
        &json!({"schema": 1, "name": "sam", "scopes": ["saves", "library"]}),
    );
    assert_eq!(made.status, 201);
    let doc = made.json();
    assert_eq!(
        (
            doc["name"].as_str(),
            doc["state"].as_str(),
            doc["devices"].as_i64()
        ),
        (Some("sam"), Some("active"), Some(0))
    );
    assert_eq!(doc["scopes"], json!(["library", "saves"]));
    assert!(doc["created"].as_str().unwrap().starts_with("2026-"));
    let taken = r.post(
        "/admin/users",
        Some(&ana),
        &json!({"schema": 1, "name": "sam", "scopes": []}),
    );
    assert_eq!((taken.status, taken.code().as_str()), (409, "conflict"));
    for bad in [
        json!({"schema": 1, "name": "bad name", "scopes": []}),
        json!({"schema": 1, "name": "x", "scopes": ["nothing"]}),
        json!({"schema": 1, "name": "y", "scopes": [], "password": "secret"}),
        json!({"schema": 1, "name": "z", "scopes": ["library", "library"]}),
    ] {
        assert_eq!(
            r.post("/admin/users", Some(&ana), &bad).status,
            400,
            "{bad}"
        );
    }
    let listed = r.get("/admin/users", &ana).json();
    assert_eq!(listed["total"], 4);
    assert_eq!(listed["items"][0]["name"], "ana");
    assert_eq!(listed["items"][0]["devices"], 1);
    assert!(listed["next"].is_null());
    // Frozen: the device loses its access at once, on its next request (L-5.7-3).
    let lea = r.token("lea", None);
    assert_eq!(r.get("/apps?platform=switch", &lea).status, 200);
    let frozen = r.patch(
        "/admin/users/lea",
        &ana,
        &json!({"schema": 1, "state": "frozen"}),
    );
    assert_eq!(
        (frozen.status, frozen.json()["state"].as_str()),
        (200, Some("frozen"))
    );
    let blocked = r.get("/apps?platform=switch", &lea);
    assert_eq!(
        (blocked.status, blocked.code().as_str()),
        (403, "account_frozen")
    );
    r.patch(
        "/admin/users/lea",
        &ana,
        &json!({"schema": 1, "state": "active", "scopes": ["library"]}),
    );
    assert_eq!(r.get("/apps?platform=switch", &lea).status, 200);
    assert_eq!(
        r.get("/saves", &lea).status,
        403,
        "a scope the account lost"
    );
    assert_eq!(
        r.patch("/admin/users/lea", &ana, &json!({"schema": 1}))
            .status,
        400
    );
    assert_eq!(
        r.patch(
            "/admin/users/nobody",
            &ana,
            &json!({"schema": 1, "state": "frozen"})
        )
        .status,
        404
    );
    // Deleting: the name is confirmed, the caller's own account is not deleted.
    assert_eq!(r.delete("/admin/users/lea", &ana).status, 400);
    assert_eq!(r.delete("/admin/users/lea?confirm=ana", &ana).status, 400);
    let own = r.delete("/admin/users/ana?confirm=ana", &ana);
    assert_eq!((own.status, own.code().as_str()), (409, "conflict"));
    assert_eq!(
        r.delete("/admin/users/nobody?confirm=nobody", &ana).status,
        404
    );
    assert_eq!(r.delete("/admin/users/lea?confirm=lea", &ana).status, 204);
    assert_eq!(
        r.get("/apps?platform=switch", &lea).status,
        401,
        "its tokens give 401"
    );
    assert_eq!(r.delete("/admin/users/lea?confirm=lea", &ana).status, 404);
    assert_eq!(r.get("/admin/devices?user=lea", &ana).json()["total"], 0);
}

#[test]
fn devices_are_listed_without_secrets_and_revoked() {
    let r = rig();
    let ana = r.token("ana", Some(age(12)));
    let lea = r.token("lea", None);
    let listed = r.get("/admin/devices", &ana);
    let text = String::from_utf8(listed.body.clone()).unwrap();
    assert!(
        !text.contains(&ana) && !text.contains(&lea),
        "no token, no hash (L-5.7-2)"
    );
    let doc = listed.json();
    assert_eq!(doc["total"], 2);
    let device = &doc["items"][0];
    assert_eq!(device["user"], "ana");
    assert_eq!(device["bound"], false);
    assert_eq!(device["rating_cap"], json!({"age": 12}));
    assert!(device["id"].as_str().unwrap().starts_with("d_"));
    assert_eq!(r.get("/admin/devices?user=lea", &ana).json()["total"], 1);
    let id = r.get("/admin/devices?user=lea", &ana).json()["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r.get("/saves", &lea).status, 200);
    assert_eq!(r.delete(&format!("/admin/devices/{id}"), &ana).status, 204);
    assert_eq!(r.get("/saves", &lea).status, 401, "revoked at once");
    assert_eq!(r.delete(&format!("/admin/devices/{id}"), &ana).status, 404);
}

#[test]
fn pairings_waiting_are_approved_or_refused_through_the_api() {
    let r = rig();
    let ana = r.token("ana", None);
    let start = |device: &str| {
        r.post(
            "/pairing",
            None,
            &json!({"schema": 1, "device": device, "scopes": ["library", "saves", "admin"]}),
        )
        .json()["poll"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (first, second) = (start("Kid's Switch"), start("Lost Switch"));
    let listed = r.get("/admin/pairings", &ana).json();
    assert_eq!(listed["total"], 2);
    // The list has no promised order: `a` is the pairing of the first device.
    let items = listed["items"].as_array().unwrap();
    let id_of = |device: &str| {
        items.iter().find(|i| i["device"] == device).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (a, b) = (id_of("Kid's Switch"), id_of("Lost Switch"));
    assert!(listed["items"][0]["code"].as_str().unwrap().contains('-'));
    let approved = r.post(
        &format!("/admin/pairings/{a}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "approve", "user": "kid", "scopes": ["library"], "rating_cap": {"age": 7, "unrated": "hide"}}),
    );
    assert_eq!(approved.status, 204);
    let token = r.raw("GET", &first, None, &[], b"").json();
    // At most what the device asked for and the account holds, and the cap the admin set (L-5.7-4).
    assert_eq!(token["scopes"], json!(["library"]));
    assert_eq!(token["rating_cap"], json!({"age": 7, "unrated": "hide"}));
    let hello = r.get("/", token["token"].as_str().unwrap()).json();
    assert_eq!(hello["account"]["name"], "kid");
    assert_eq!(
        hello["account"]["rating_cap"],
        json!({"age": 7, "unrated": "hide"})
    );
    assert_eq!(
        r.post(
            &format!("/admin/pairings/{a}"),
            Some(&ana),
            &json!({"schema": 1, "decision": "refuse"})
        )
        .status,
        404,
        "it is no longer waiting"
    );
    let bad_cap = r.post(
        &format!("/admin/pairings/{b}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "approve", "rating_cap": {"age": 7, "system": "PEGI"}}),
    );
    assert_eq!(bad_cap.status, 400);
    let nobody = r.post(
        &format!("/admin/pairings/{b}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "approve", "user": "ghost"}),
    );
    assert_eq!(nobody.status, 400);
    assert_eq!(
        r.post(
            &format!("/admin/pairings/{b}"),
            Some(&ana),
            &json!({"schema": 1, "decision": "refuse"})
        )
        .status,
        204
    );
    r.clock.fetch_add(10, Ordering::SeqCst);
    assert_eq!(r.raw("GET", &second, None, &[], b"").status, 410);
}

#[test]
fn an_invitation_pairs_a_device_without_anyone_signing_in() {
    let r = rig();
    let ana = r.token("ana", None);
    let made = r.post(
        "/admin/invitations",
        Some(&ana),
        &json!({"schema": 1, "user": "kid", "scopes": ["library", "saves"], "expires": expires_in(2),
                "devices": 2, "rating_cap": {"age": 12}, "note": "Sam's consoles"}),
    );
    assert_eq!(made.status, 201);
    let doc = made.json();
    let code = doc["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 19, "16 symbols in groups of 4: {code}");
    assert!(doc["id"].as_str().unwrap().starts_with("i_"));
    assert_eq!(
        (doc["devices"].as_i64(), doc["used"].as_i64()),
        (Some(2), Some(0))
    );
    let link = doc["link"].as_str().unwrap();
    assert!(
        link.starts_with(&format!(
            "https://{HOST}/pair?invitation={code}&spki=3f9a1c07"
        )),
        "{link}"
    );
    assert_eq!(r.get("/admin/invitations", &ana).json()["total"], 1);
    // The code is read ignoring case, spaces and dashes (L-5.5-4); the first poll gives the token.
    let typed = code.replace('-', " ").to_lowercase();
    let paired = r.pair_with("Kid's Switch", &["library", "saves", "admin"], &typed);
    assert_eq!(
        paired.status,
        200,
        "{}",
        String::from_utf8_lossy(&paired.body)
    );
    let polled = r.raw(
        "GET",
        paired.json()["poll"].as_str().unwrap(),
        None,
        &[],
        b"",
    );
    assert_eq!(polled.status, 200);
    let token = polled.json();
    assert_eq!(
        token["scopes"],
        json!(["library", "saves"]),
        "what it asked for that the invitation holds"
    );
    assert_eq!(token["rating_cap"], json!({"age": 12}));
    let hello = r.get("/", token["token"].as_str().unwrap()).json();
    assert_eq!(hello["account"]["name"], "kid");
    assert_eq!(hello["account"]["rating_cap"], json!({"age": 12}));
    let device = r.get("/admin/devices?user=kid", &ana).json();
    assert_eq!(device["items"][0]["invitation"], doc["id"]);
    assert_eq!(
        r.get("/admin/invitations", &ana).json()["items"][0]["used"],
        1
    );
    // A second device, then the invitation is used up (L-5.5-1, L-5.5-2).
    assert_eq!(r.pair_with("Second", &["library"], &code).status, 200);
    let third = r.pair_with("Third", &["library"], &code);
    assert_eq!((third.status, third.code().as_str()), (410, "gone"));
    assert_eq!(
        r.get("/admin/invitations", &ana).json()["total"],
        0,
        "only those that can be redeemed"
    );
    assert_eq!(
        r.get("/saves", token["token"].as_str().unwrap()).status,
        200,
        "the device keeps its token"
    );
}

#[test]
fn an_invitation_is_refused_when_it_cannot_be_redeemed() {
    let r = rig();
    let ana = r.token("ana", None);
    let make = |body: Value| r.post("/admin/invitations", Some(&ana), &body);
    let invite = |expires: String| {
        make(json!({"schema": 1, "user": "kid", "scopes": ["library"], "expires": expires, "devices": 1})).json()
    };
    // Unknown, revoked, expired.
    assert_eq!(
        r.pair_with("A", &["library"], "AAAA-BBBB-CCCC-DDDD").status,
        410
    );
    let revoked = invite(expires_in(2));
    assert_eq!(
        r.delete(
            &format!("/admin/invitations/{}", revoked["id"].as_str().unwrap()),
            &ana
        )
        .status,
        204
    );
    assert_eq!(
        r.pair_with("B", &["library"], revoked["code"].as_str().unwrap())
            .status,
        410
    );
    assert_eq!(r.delete("/admin/invitations/i_nothing", &ana).status, 404);
    let soon = invite(expires_in(1));
    r.clock.fetch_add(2 * 86_400, Ordering::SeqCst);
    assert_eq!(
        r.pair_with("C", &["library"], soon["code"].as_str().unwrap())
            .status,
        410
    );
    // What it holds is what a device gets: asking for none of it is a 400, and burns nothing.
    let held = invite(expires_in(5));
    let none = r.pair_with("D", &["admin"], held["code"].as_str().unwrap());
    assert_eq!(none.status, 400);
    assert_eq!(
        r.pair_with("D", &["library"], held["code"].as_str().unwrap())
            .status,
        200
    );
    // The account is deleted: its invitations give 410 (L-5.7-7).
    let doomed = invite(expires_in(1));
    assert_eq!(r.delete("/admin/users/kid?confirm=kid", &ana).status, 204);
    assert_eq!(
        r.pair_with("E", &["library"], doomed["code"].as_str().unwrap())
            .status,
        410
    );
    // Attempts at invitation codes are limited per address (L-5.5-3).
    let flood = rig_with(|options| {
        if let Some(auth) = options.auth.as_mut() {
            auth.pair_attempts = (3, 600);
        }
    });
    let mut last = 0;
    for _ in 0..4 {
        let at = Request {
            method: "POST".into(),
            path: format!("{V1}/pairing"),
            query: String::new(),
            headers: {
                let mut h = Headers::new();
                h.set("Host", HOST);
                h.set("Content-Type", "application/json");
                h
            },
            body: serde_json::to_vec(&json!({"schema": 1, "device": "X", "scopes": ["library"], "invitation": "WRONG-CODE"})).unwrap(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        };
        last = flood.server.handle(&at).status;
    }
    assert_eq!(last, 429);
}

#[test]
fn an_invitation_is_made_with_what_the_spec_allows() {
    let r = rig();
    let ana = r.token("ana", None);
    let bad = |body: Value| r.post("/admin/invitations", Some(&ana), &body).status;
    let ok = json!({"schema": 1, "user": "kid", "scopes": ["library"], "expires": expires_in(3), "devices": 1});
    assert_eq!(bad(ok.clone()), 201);
    for patch in [
        json!({"user": "nobody"}),
        json!({"scopes": []}),
        json!({"scopes": ["admin"]}),
        json!({"expires": expires_in(31)}),
        json!({"expires": expires_in(-1)}),
        json!({"expires": "tomorrow"}),
        json!({"devices": 0}),
        json!({"devices": 101}),
        json!({"note": "two\nlines"}),
        json!({"rating_cap": {"age": 120}}),
        json!({"rating_cap": {"system": "PEGI", "rating": "RP"}}),
        json!({"rating_cap": {"age": 7, "unrated": "never"}}),
    ] {
        let mut body = ok.clone();
        for (key, value) in patch.as_object().unwrap() {
            body[key] = value.clone();
        }
        assert_eq!(bad(body), 400, "{patch}");
    }
}

fn pages_of(r: &Rig, token: &str, target: &str) -> Vec<Value> {
    r.get(target, token).json()["items"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn a_rating_cap_hides_what_is_above_it_everywhere() {
    let r = rig();
    let free = r.token("lea", None);
    let kid = r.token("kid", Some(age(12))); // Copper Moth is ESRB T: 13
    let all_apps = r.get("/apps?platform=switch", &free).json();
    let apps = r.get("/apps?platform=switch", &kid).json();
    let moth_apps = |doc: &Value| {
        doc["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["title_id"] == "0100CD3400020000")
            .count()
    };
    assert!(moth_apps(&all_apps) > 0);
    assert_eq!(moth_apps(&apps), 0, "the apps of a hidden title");
    assert_eq!(
        apps["total"].as_i64().unwrap(),
        all_apps["total"].as_i64().unwrap() - moth_apps(&all_apps) as i64
    );
    // Its file is a 404, as if the server had none; the others are served.
    let hidden = all_apps["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["title_id"] == "0100CD3400020000")
        .unwrap();
    let shown = apps["items"][0]["file"].as_str().unwrap();
    assert_eq!(
        r.raw(
            "GET",
            hidden["file"].as_str().unwrap(),
            Some(&kid),
            &[],
            b""
        )
        .status,
        404
    );
    assert_eq!(
        r.raw(
            "GET",
            hidden["file"].as_str().unwrap(),
            Some(&free),
            &[],
            b""
        )
        .status,
        200
    );
    assert_eq!(r.raw("GET", shown, Some(&kid), &[], b"").status, 200);
    // Titles: the sheet is a 404 and the id is `unknown`.
    assert_eq!(r.get("/titles/0100CD3400020000", &kid).status, 404);
    assert_eq!(r.get("/titles/0100AB1200010000", &kid).status, 200);
    let ids = r
        .get("/titles?ids=0100CD3400020000,0100AB1200010000", &kid)
        .json();
    assert_eq!(ids["unknown"], json!(["0100CD3400020000"]));
    assert_eq!(ids["titles"].as_array().unwrap().len(), 1);
    // What is missing, and the shelves, leave them out.
    let missing = r.post(
        "/apps/missing?platform=switch",
        Some(&kid),
        &json!({"schema": 1, "installed": [], "want": ["base", "update", "dlc"]}),
    );
    assert_eq!(missing.status, 200);
    assert!(
        missing.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["title_id"] != "0100CD3400020000")
    );
    // A cap of an age below Lumen Drift's (PEGI 7) hides its cheat sets too.
    let small = r.token("lea", Some(age(5)));
    assert_eq!(
        r.get("/cheats?platform=switch&title_id=0100AB1200010000", &free)
            .json()["cheats"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        r.get("/cheats?platform=switch&title_id=0100AB1200010000", &small)
            .json()["cheats"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let set_id = r.get("/cheats?platform=switch", &free).json()["cheats"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r.get(&format!("/cheats/{set_id}"), &free).status, 200);
    assert_eq!(r.get(&format!("/cheats/{set_id}"), &small).status, 404);
    // Homebrew has no ratings: unrated, shown unless the cap says `hide`.
    assert!(pages_of(&r, &small, "/homebrew?platform=switch").len() >= 3);
    let mut strict = age(18);
    strict.unrated = Some("hide".to_owned());
    let hiding = r.token("lea", Some(strict));
    assert!(pages_of(&r, &hiding, "/homebrew?platform=switch").is_empty());
    assert_eq!(
        r.get("/homebrew/org.example.lumenpad?platform=switch", &hiding)
            .status,
        404
    );
    assert_eq!(
        r.get("/homebrew/org.example.lumenpad?platform=switch", &free)
            .status,
        200
    );
    let pad = r
        .get("/homebrew/org.example.lumenpad?platform=switch", &free)
        .json();
    let file = pad["package"]["file"].as_str().unwrap();
    assert_eq!(
        r.raw("GET", file, Some(&hiding), &[], b"").status,
        404,
        "a hidden homebrew's file"
    );
    assert_eq!(r.raw("GET", file, Some(&free), &[], b"").status, 200);
    // The cap is shown to its token (L-5.6-2), and the account's holds as well.
    assert_eq!(
        r.get("/", &kid).json()["account"]["rating_cap"],
        json!({"age": 12})
    );
    r.accounts.insert({
        let mut account = AccountInfo::new("lea", &["library", "saves", "requests"]);
        account.rating_cap = Some(age(5));
        account
    });
    assert_eq!(
        r.get("/", &free).json()["account"]["rating_cap"],
        json!({"age": 5})
    );
    assert_eq!(r.get("/titles/0100AB1200010000", &free).status, 404);
}

fn zip(label: &str, size: usize) -> Vec<u8> {
    let mut data = b"PK\x03\x04".to_vec();
    data.extend(label.bytes().cycle().take(size));
    data
}

fn digest(body: &[u8]) -> String {
    format_digest(&sha256_hex(body)).unwrap()
}

impl Rig {
    fn save(&self, token: &str, title: &str, body: &[u8], extra: &[(&str, &str)]) -> Answer {
        let sum = digest(body);
        let mut headers = vec![
            ("Content-Type", "application/zip"),
            ("Content-Digest", sum.as_str()),
            ("Lantern-Platform", "switch"),
        ];
        headers.extend_from_slice(extra);
        self.raw(
            "POST",
            &format!("{V1}/saves/{title}"),
            Some(token),
            &headers,
            body,
        )
    }
}

const TITLE: &str = "0100AB1200010000";

#[test]
fn a_save_is_sent_in_one_request_listed_read_and_deleted() {
    let r = rig();
    let lea = r.token("lea", None);
    let body = zip("chapter", 300);
    let sent = r.save(
        &lea,
        TITLE,
        &body,
        &[
            ("Lantern-Save-Kind", "account"),
            ("Lantern-Save-Slot", "main"),
            ("Lantern-Game-Version", "196608"),
            ("Lantern-Profile", "L%C3%A9a"),
            ("Lantern-Note", "Chapter%204"),
        ],
    );
    assert_eq!(sent.status, 201, "{}", String::from_utf8_lossy(&sent.body));
    let save = sent.json();
    assert_eq!(save["size"], body.len());
    assert_eq!(save["sha256"], sha256_hex(&body));
    assert_eq!(
        (
            save["kind"].as_str(),
            save["slot"].as_str(),
            save["profile"].as_str(),
            save["note"].as_str()
        ),
        (
            Some("account"),
            Some("main"),
            Some("Léa"),
            Some("Chapter 4")
        )
    );
    assert_eq!(save["game_version_code"], 196_608);
    assert_eq!(save["device"], "lea's device");
    let id = save["save_id"].as_str().unwrap().to_owned();
    // Own backups only: another account sees none and is told 404.
    let kid = r.token("kid", None);
    assert!(
        r.get("/saves", &kid).json()["saves"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        r.raw(
            "GET",
            &format!("{V1}/saves/{TITLE}/{id}"),
            Some(&kid),
            &[("Lantern-Platform", "switch")],
            b""
        )
        .status,
        404
    );
    let listed = r.get("/saves?platform=switch", &lea).json();
    assert_eq!(listed["saves"][0]["save_id"], id.as_str());
    let got = r.raw(
        "GET",
        &format!("{V1}/saves/{TITLE}/{id}"),
        Some(&lea),
        &[],
        b"",
    );
    assert_eq!(got.status, 200);
    assert_eq!(got.body, body);
    assert_eq!(got.headers.get("Content-Type"), Some("application/zip"));
    assert!(got.headers.get("Repr-Digest").is_some());
    assert_eq!(r.delete(&format!("/saves/{TITLE}/{id}"), &lea).status, 204);
    assert_eq!(r.delete(&format!("/saves/{TITLE}/{id}"), &lea).status, 404);
    assert_eq!(
        r.raw(
            "GET",
            &format!("{V1}/saves/{TITLE}/{id}"),
            Some(&lea),
            &[],
            b""
        )
        .status,
        404
    );
}

#[test]
fn a_save_that_breaks_the_rules_is_refused() {
    let r = rig();
    let lea = r.token("lea", None);
    let body = zip("x", 100);
    let path = format!("{V1}/saves/{TITLE}");
    let no_digest = r.raw(
        "POST",
        &path,
        Some(&lea),
        &[("Lantern-Platform", "switch")],
        &body,
    );
    assert_eq!(no_digest.status, 400, "no Content-Digest (L-9.2-1)");
    let other = digest(b"another body");
    let wrong = r.raw(
        "POST",
        &path,
        Some(&lea),
        &[("Content-Digest", &other), ("Lantern-Platform", "switch")],
        &body,
    );
    assert_eq!(
        (wrong.status, wrong.code().as_str()),
        (422, "digest_mismatch")
    );
    let no_platform = r.raw(
        "POST",
        &path,
        Some(&lea),
        &[("Content-Digest", &digest(&body))],
        &body,
    );
    assert_eq!(no_platform.status, 400, "a platform is named");
    let plain = b"not an archive".to_vec();
    assert_eq!(r.save(&lea, TITLE, &plain, &[]).status, 400);
    assert_eq!(r.save(&lea, "not-a-switch-id", &body, &[]).status, 400);
    for extra in [
        ("Lantern-Save-Kind", "weird"),
        ("Lantern-Save-Slot", "a b"),
        ("Lantern-Game-Version", "-1"),
        ("Lantern-Game-Version", "x"),
        ("Lantern-Note", "a%0Ab"),
    ] {
        assert_eq!(
            r.save(&lea, TITLE, &body, &[extra]).status,
            400,
            "{extra:?}"
        );
    }
    let big = zip("big", 5000);
    let too_big = r.save(&lea, TITLE, &big, &[]);
    assert_eq!(
        (too_big.status, too_big.code().as_str()),
        (413, "too_large")
    );
    let encrypted = r.save(
        &lea,
        TITLE,
        &body,
        &[(
            "Lantern-Save-Encryption",
            "lantern-save-e2e-1; key_id=0a1b2c3d4e5f6071",
        )],
    );
    assert_eq!(
        encrypted.status, 400,
        "the bytes begin with LTNE2E01 and the key id"
    );
}

#[test]
fn only_the_most_recent_backups_are_kept() {
    let r = rig();
    let lea = r.token("lea", None);
    let mut ids = Vec::new();
    for n in 0..3 {
        r.clock.fetch_add(60, Ordering::SeqCst);
        let sent = r.save(&lea, TITLE, &zip(&format!("v{n}"), 64 + n), &[]);
        assert_eq!(sent.status, 201);
        ids.push(sent.json()["save_id"].as_str().unwrap().to_owned());
    }
    let listed = r
        .get(&format!("/saves?platform=switch&title_id={TITLE}"), &lea)
        .json();
    let kept: Vec<&str> = listed["saves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["save_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        kept,
        [ids[2].as_str(), ids[1].as_str()],
        "newest first, the oldest beyond the limit gone"
    );
}

#[test]
fn an_account_holds_16_uploads_open_at_most() {
    let r = rig();
    let lea = r.token("lea", None);
    let body = zip("long", 2500);
    let open = |token: &str| {
        r.raw(
            "POST",
            &format!("{V1}/saves/{TITLE}/uploads"),
            Some(token),
            &[("Content-Type", "application/json"), ("Lantern-Platform", "switch")],
            &serde_json::to_vec(&json!({"schema": 1, "size": body.len(), "sha256": sha256_hex(&body), "kind": "account"})).unwrap(),
        )
    };
    for _ in 0..16 {
        assert_eq!(open(&lea).status, 201);
    }
    let refused = open(&lea);
    assert_eq!(refused.status, 429);
    assert!(refused.headers.get("Retry-After").is_some());
    // Another account is not limited by it.
    assert_eq!(open(&r.token("ana", None)).status, 201);
}

#[test]
fn a_save_is_sent_in_chunks_that_resume() {
    let r = rig();
    let lea = r.token("lea", None);
    let body = zip("long", 2500);
    let open = |size: usize, sha: &str| {
        r.raw(
            "POST",
            &format!("{V1}/saves/{TITLE}/uploads"),
            Some(&lea),
            &[("Content-Type", "application/json"), ("Lantern-Platform", "switch")],
            &serde_json::to_vec(&json!({"schema": 1, "size": size, "sha256": sha, "kind": "account", "note": "Chapter 4"})).unwrap(),
        )
    };
    assert_eq!(
        open(2 << 20, &sha256_hex(&body)).status,
        413,
        "above limits.save_size (L-9.3-1)"
    );
    let opened = open(body.len(), &sha256_hex(&body));
    assert_eq!(opened.status, 201);
    let doc = opened.json();
    assert_eq!(
        (doc["chunk_size"].as_i64(), doc["offset"].as_i64()),
        (Some(1024), Some(0))
    );
    let upload = doc["upload"].as_str().unwrap().to_owned();
    assert!(upload.starts_with("/api/lantern/v1/uploads/u_"));
    let patch = |offset: u64, chunk: &[u8], token: &str| {
        r.raw(
            "PATCH",
            &upload,
            Some(token),
            &[
                ("Content-Type", "application/offset+octet-stream"),
                ("Upload-Offset", &offset.to_string()),
            ],
            chunk,
        )
    };
    let first = patch(0, &body[..1024], &lea);
    assert_eq!(
        (first.status, first.headers.get("Upload-Offset")),
        (204, Some("1024"))
    );
    let head = r.raw("HEAD", &upload, Some(&lea), &[], b"");
    assert_eq!(head.status, 204);
    assert_eq!(head.headers.get("Upload-Offset"), Some("1024"));
    assert_eq!(
        head.headers.get("Upload-Length"),
        Some(body.len().to_string().as_str())
    );
    assert_eq!(head.headers.get("Lantern-Chunk-Size"), Some("1024"));
    // Only the account that opened it sees it; an offset other than the server's is a 409.
    let kid = r.token("kid", None);
    assert_eq!(patch(1024, &body[1024..2048], &kid).status, 404);
    let wrong = patch(0, &body[..1024], &lea);
    assert_eq!(
        (
            wrong.status,
            wrong.code().as_str(),
            wrong.headers.get("Upload-Offset")
        ),
        (409, "conflict", Some("1024"))
    );
    assert_eq!(
        patch(1024, &zip("x", 2000), &lea).status,
        413,
        "a larger chunk"
    );
    assert_eq!(patch(1024, &body[1024..2048], &lea).status, 204);
    let last = patch(2048, &body[2048..], &lea);
    assert_eq!(last.status, 201, "{}", String::from_utf8_lossy(&last.body));
    let save = last.json();
    assert_eq!(
        (save["size"].as_i64(), save["note"].as_str()),
        (Some(2504), Some("Chapter 4"))
    );
    assert_eq!(
        r.raw("HEAD", &upload, Some(&lea), &[], b"").status,
        404,
        "it is over"
    );
    let got = r.raw(
        "GET",
        &format!("{V1}/saves/{TITLE}/{}", save["save_id"].as_str().unwrap()),
        Some(&lea),
        &[("Lantern-Platform", "switch")],
        b"",
    );
    assert_eq!(got.body, body);
    // A wrong archive is refused when its last chunk comes, and discarded (L-9.3-4).
    let liar = open(body.len(), &sha256_hex(b"something else")).json();
    let upload = liar["upload"].as_str().unwrap().to_owned();
    for (offset, chunk) in [(0, &body[..1024]), (1024, &body[1024..2048])] {
        r.raw(
            "PATCH",
            &upload,
            Some(&lea),
            &[
                ("Content-Type", "application/offset+octet-stream"),
                ("Upload-Offset", &offset.to_string()),
            ],
            chunk,
        );
    }
    let refused = r.raw(
        "PATCH",
        &upload,
        Some(&lea),
        &[
            ("Content-Type", "application/offset+octet-stream"),
            ("Upload-Offset", "2048"),
        ],
        &body[2048..],
    );
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (422, "digest_mismatch")
    );
    assert_eq!(r.raw("HEAD", &upload, Some(&lea), &[], b"").status, 404);
    // Abandoned, or gone by `expires`.
    let again = open(10, &sha256_hex(&zip("a", 6))).json();
    let upload = again["upload"].as_str().unwrap().to_owned();
    assert_eq!(r.raw("DELETE", &upload, Some(&lea), &[], b"").status, 204);
    assert_eq!(r.raw("HEAD", &upload, Some(&lea), &[], b"").status, 404);
    let slow = open(10, &sha256_hex(&zip("a", 6))).json();
    r.clock.fetch_add(25 * 3600, Ordering::SeqCst);
    assert_eq!(
        r.raw(
            "HEAD",
            slow["upload"].as_str().unwrap(),
            Some(&lea),
            &[],
            b""
        )
        .status,
        404
    );
}

#[test]
fn an_encrypted_backup_is_kept_as_it_comes() {
    let r = rig();
    let lea = r.token("lea", None);
    let key_id = "0a1b2c3d4e5f6071";
    let mut body = b"LTNE2E01".to_vec();
    body.extend([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71]);
    body.extend((0..400u16).map(|n| u8::try_from(n % 251).unwrap()));
    let header = format!("lantern-save-e2e-1; key_id={key_id}");
    let sent = r.save(&lea, TITLE, &body, &[("Lantern-Save-Encryption", &header)]);
    assert_eq!(sent.status, 201, "{}", String::from_utf8_lossy(&sent.body));
    let save = sent.json();
    assert_eq!(
        save["encryption"],
        json!({"scheme": "lantern-save-e2e-1", "key_id": key_id})
    );
    assert_eq!(save["size"], body.len());
    let got = r.raw(
        "GET",
        &format!("{V1}/saves/{TITLE}/{}", save["save_id"].as_str().unwrap()),
        Some(&lea),
        &[("Lantern-Platform", "switch")],
        b"",
    );
    assert_eq!(got.body, body, "the bytes as sent");
    // The key id of the header is the one the bytes name.
    let other = "lantern-save-e2e-1; key_id=ffffffffffffffff";
    assert_eq!(
        r.save(&lea, TITLE, &body, &[("Lantern-Save-Encryption", other)])
            .status,
        400
    );
    let scheme = "lantern-save-e2e-2; key_id=0a1b2c3d4e5f6071";
    assert_eq!(
        r.save(&lea, TITLE, &body, &[("Lantern-Save-Encryption", scheme)])
            .status,
        400
    );
    // A server that does not offer the family answers 400 to a backup sent with an encryption (L-9.4-5).
    let plain = rig_with(|options| {
        if let Some(saves) = options.saves.as_mut() {
            saves.encrypted = false;
        }
    });
    let token = plain.token("lea", None);
    assert_eq!(
        plain.get("/", &token).json()["features"]["encrypted_saves"],
        0
    );
    assert_eq!(
        plain
            .save(
                &token,
                TITLE,
                &body,
                &[("Lantern-Save-Encryption", &header)]
            )
            .status,
        400
    );
    assert_eq!(plain.save(&token, TITLE, &zip("p", 50), &[]).status, 201);
}

#[test]
fn deleting_an_account_erases_its_backups_and_requests() {
    let r = rig();
    let ana = r.token("ana", None);
    let kid = r.token("kid", None);
    assert_eq!(r.save(&kid, TITLE, &zip("k", 80), &[]).status, 201);
    let asked = r.post(
        "/requests",
        Some(&kid),
        &json!({"schema": 1, "platform": "switch", "title_id": "0100BB0000010000"}),
    );
    assert_eq!(asked.status, 201);
    assert_eq!(r.delete("/admin/users/kid?confirm=kid", &ana).status, 204);
    // An account made later with the same name inherits nothing (L-5.7-7).
    assert_eq!(
        r.post(
            "/admin/users",
            Some(&ana),
            &json!({"schema": 1, "name": "kid", "scopes": ["library", "saves", "requests"]})
        )
        .status,
        201
    );
    let again = r.token("kid", None);
    assert!(
        r.get("/saves", &again).json()["saves"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        r.get("/requests", &again).json()["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(r.get("/admin/requests", &ana).json()["total"], 0);
}

#[test]
fn a_request_goes_through_the_states_of_the_table() {
    let r = rig();
    let ana = r.token("ana", None);
    let lea = r.token("lea", None);
    let kid = r.token("kid", None);
    let ask = |token: &str, title: &str| {
        r.post(
            "/requests",
            Some(token),
            &json!({"schema": 1, "platform": "switch", "title_id": title}),
        )
    };
    let first = ask(&lea, "0100BB0000010000");
    assert_eq!(first.status, 201);
    let doc = first.json();
    assert_eq!(
        (doc["status"].as_str(), doc["title_id"].as_str()),
        (Some("open"), Some("0100BB0000010000"))
    );
    assert!(doc["id"].as_str().unwrap().starts_with("r_"));
    // The same title, still open: the same request, 200 (L-11-1).
    let again = ask(&lea, "0100BB0000010000");
    assert_eq!(
        (again.status, again.json()["id"].clone()),
        (200, doc["id"].clone())
    );
    let other = ask(&lea, "0100BB0000020000");
    assert_eq!(other.status, 201);
    assert_eq!(
        ask(&kid, "0100BB0000010000").status,
        201,
        "another account asks on its own"
    );
    assert_eq!(
        r.post(
            "/requests",
            Some(&lea),
            &json!({"schema": 1, "title_id": "0100BB0000010000"})
        )
        .status,
        400,
        "a platform"
    );
    assert_eq!(ask(&lea, "not-a-title").status, 400);
    // Newest first, the account's own.
    let listed = r.get("/requests", &lea).json();
    assert_eq!(listed["requests"][0]["id"], other.json()["id"]);
    assert_eq!(listed["requests"].as_array().unwrap().len(), 2);
    // Withdrawn: 204, then 404; another account's request is a 404 (L-11-2).
    let id = doc["id"].as_str().unwrap().to_owned();
    assert_eq!(r.delete(&format!("/requests/{id}"), &kid).status, 404);
    // The admin lists, filters, declines (with a reason) or says it is done (L-11-4).
    let all = r.get("/admin/requests", &ana).json();
    assert_eq!(all["total"], 3);
    assert!(all["items"][0]["user"].is_string());
    assert_eq!(r.get("/admin/requests?user=kid", &ana).json()["total"], 1);
    assert_eq!(
        r.get("/admin/requests?status=done", &ana).json()["total"],
        0
    );
    assert_eq!(r.get("/admin/requests?status=weird", &ana).status, 400);
    let declined = r.post(&format!("/admin/requests/{id}"), Some(&ana), &json!({"schema": 1, "decision": "decline", "reason": "Only the games this household owns."}));
    assert_eq!(declined.status, 200);
    assert_eq!(declined.json()["status"], "declined");
    let seen = r.get("/requests", &lea).json();
    let mine = seen["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|q| q["id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(
        mine["reason"], "Only the games this household owns.",
        "the requester reads the admin's words (L-11-5)"
    );
    assert!(mine["updated"].is_string());
    let final_ = r.post(
        &format!("/admin/requests/{id}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "done"}),
    );
    assert_eq!(
        (final_.status, final_.code().as_str()),
        (409, "conflict"),
        "a final state does not change (L-11-3)"
    );
    let second = other.json()["id"].as_str().unwrap().to_owned();
    for bad in [
        json!({"schema": 1, "decision": "done", "reason": "why"}),
        json!({"schema": 1, "decision": "maybe"}),
        json!({"schema": 1, "decision": "decline", "reason": ""}),
    ] {
        assert_eq!(
            r.post(&format!("/admin/requests/{second}"), Some(&ana), &bad)
                .status,
            400,
            "{bad}"
        );
    }
    assert_eq!(
        r.post(
            "/admin/requests/r_unknown",
            Some(&ana),
            &json!({"schema": 1, "decision": "done"})
        )
        .status,
        404
    );
    let done = r.post(
        &format!("/admin/requests/{second}"),
        Some(&ana),
        &json!({"schema": 1, "decision": "done"}),
    );
    assert_eq!(
        (done.status, done.json()["status"].as_str()),
        (200, Some("done"))
    );
    // Asking again for a title whose request is final makes a new one.
    let renewed = ask(&lea, "0100BB0000010000");
    assert_eq!(renewed.status, 201);
    assert_ne!(renewed.json()["id"], doc["id"]);
    assert_eq!(r.delete(&format!("/requests/{id}"), &lea).status, 204);
    assert_eq!(r.delete(&format!("/requests/{id}"), &lea).status, 404);
}

#[test]
fn a_request_is_done_when_the_title_arrives() {
    let r = rig();
    let lea = r.token("lea", None);
    // Lumen Drift is in the library already; its name is known from its sheet.
    let asked = r.post(
        "/requests",
        Some(&lea),
        &json!({"schema": 1, "platform": "switch", "title_id": TITLE}),
    );
    assert_eq!(asked.status, 201);
    assert_eq!(asked.json()["name"], "Lumen Drift");
    let listed = r.get("/requests?platform=switch", &lea).json();
    assert_eq!(
        listed["requests"][0]["status"], "done",
        "the server sees the title (L-11-3)"
    );
    assert!(
        r.get("/requests?platform=android", &lea).json()["requests"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
