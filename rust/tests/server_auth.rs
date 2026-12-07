//! The server's tokens, pairing and signed requests, without a network
//! (SPEC.md § 5), and its DNS-SD answers (§ 4.1): what each request is
//! answered, the clock and the random bytes the test's.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assigning_clones,
    clippy::panic,
    clippy::too_many_arguments
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::{AppsOptions, Client, ClientOptions, Entropy};
use lantern_protocol::error::Result;
use lantern_protocol::generated::models::{Handshake, PairingCode, PairingToken};
#[cfg(target_os = "linux")]
use lantern_protocol::server::Discovery;
use lantern_protocol::server::mdns::{Destination, Responder};
use lantern_protocol::server::{
    AccountInfo, Auth, MemoryAccounts, MemoryTokens, Options, Reply, Request, Server, Tokens,
    token_hash,
};
use lantern_protocol::signatures::{DeviceKey, new_nonce};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        // A 64-bit count, so that no two calls of a run give the same bytes (a byte counter wrapped
        // after 256 calls, and parallel tests repeated a nonce).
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

/// A server that pairs, its clock, its accounts and its tokens.
struct Rig {
    server: Server,
    clock: Arc<AtomicI64>,
    accounts: Arc<MemoryAccounts>,
    tokens: Arc<MemoryTokens>,
}

fn rig_with(tune: impl FnOnce(&mut Auth)) -> Rig {
    let clock = Arc::new(AtomicI64::new(NOW));
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new("lea", &["library", "saves"]));
    accounts.insert(AccountInfo::new("kid", &["library"]));
    let tokens = Arc::new(MemoryTokens::new());
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::clone(&tokens) as _,
        Arc::new(Counter),
    );
    auth.fingerprint = Some("3F9A 1C07 B2E4 55D0".to_owned());
    tune(&mut auth);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.auth = Some(auth);
    let at = Arc::clone(&clock);
    options.clock = Arc::new(move || at.load(Ordering::SeqCst));
    let server = Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap();
    Rig {
        server,
        clock,
        accounts,
        tokens,
    }
}

fn rig() -> Rig {
    rig_with(|_| {})
}

impl Rig {
    fn advance(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut set = Headers::new();
        set.set("Host", HOST);
        for (name, value) in headers {
            set.set(name, *value);
        }
        self.server.handle(&Request {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers: set,
            body: body.to_vec(),
            secure: true,
            remote: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        })
    }

    fn pair_body(device: &str, key: Option<&DeviceKey>) -> Vec<u8> {
        let mut body =
            json!({"schema": 1, "device": device, "scopes": ["library", "saves", "admin"]});
        if let Some(key) = key {
            body["key"] = key.document();
        }
        serde_json::to_vec(&body).unwrap()
    }

    fn pair(&self, device: &str, key: Option<&DeviceKey>) -> Reply {
        self.send(
            "POST",
            "/api/lantern/v1/pairing",
            &[("Content-Type", "application/json")],
            &Self::pair_body(device, key),
        )
    }

    fn started(&self, device: &str, key: Option<&DeviceKey>) -> PairingCode {
        let reply = expect_ok(self.pair(device, key));
        serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
    }

    /// A signed GET of `target` with `token`, by `key` at the server's clock.
    fn signed(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        key: &DeviceKey,
        body: &[u8],
        created: i64,
        nonce: &str,
    ) -> Reply {
        let authorization = token.map(|t| format!("Bearer {t}"));
        let signed = key
            .sign_request(
                method,
                &format!("https://{HOST}{target}"),
                authorization.as_deref(),
                body,
                u64::try_from(created).unwrap(),
                nonce,
            )
            .unwrap();
        let mut headers = vec![
            ("Signature-Input", signed.signature_input.as_str()),
            ("Signature", signed.signature.as_str()),
        ];
        if let Some(authorization) = &authorization {
            headers.push(("Authorization", authorization));
        }
        if let Some(digest) = &signed.content_digest {
            headers.push(("Content-Digest", digest));
        }
        if !body.is_empty() {
            headers.push(("Content-Type", "application/json"));
        }
        self.send(method, target, &headers, body)
    }

    fn get_signed(&self, target: &str, token: &str, key: &DeviceKey) -> Reply {
        self.signed(
            "GET",
            target,
            Some(token),
            key,
            &[],
            self.clock.load(Ordering::SeqCst),
            &nonce(),
        )
    }

    /// Pairs a device with `key`, approves it for lea, and gives its token.
    fn token_for(&self, key: &DeviceKey) -> String {
        let code = self.started("Lea's Switch", Some(key));
        let pairing = self
            .server
            .pairing_by_code(&code.code, None)
            .unwrap()
            .unwrap();
        self.server
            .approve_pairing(&pairing.id, "lea", None, None)
            .unwrap();
        let poll = poll_path(&code);
        let reply = expect_ok(self.signed(
            "GET",
            &poll,
            None,
            key,
            &[],
            self.clock.load(Ordering::SeqCst),
            &nonce(),
        ));
        let token: PairingToken = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
        token.token
    }
}

fn nonce() -> String {
    let mut bytes = [0u8; 16];
    Counter.fill(&mut bytes);
    new_nonce(bytes)
}

fn key() -> DeviceKey {
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    DeviceKey::from_seed(seed)
}

fn poll_path(code: &PairingCode) -> String {
    code.poll.clone()
}

fn expect_ok(reply: Reply) -> Reply {
    if reply.status != 200 {
        let status = reply.status;
        panic!("{status}: {}", text(reply));
    }
    reply
}

fn text(reply: Reply) -> String {
    String::from_utf8_lossy(&reply.into_bytes().unwrap()).into_owned()
}

fn problem(reply: Reply) -> (u16, String, Option<String>, Option<String>) {
    let status = reply.status;
    let challenge = reply.headers.get("WWW-Authenticate").map(str::to_owned);
    let accept = reply.headers.get("Accept-Signature").map(str::to_owned);
    let doc: Value = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
    (
        status,
        doc["code"].as_str().unwrap().to_owned(),
        challenge,
        accept,
    )
}

fn hello(reply: Reply) -> Handshake {
    assert_eq!(reply.status, 200);
    serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
}

#[test]
fn a_private_server_gives_its_handshake_and_pairing_to_everyone() {
    let r = rig();
    let anonymous = hello(r.send("GET", "/.well-known/lantern", &[], b""));
    assert_eq!(anonymous.account.state, "anonymous");
    assert!(anonymous.account.scopes.is_empty());
    for (family, value) in &anonymous.features {
        let expected = i64::from(family == "pairing" || family == "signatures");
        assert_eq!(*value, expected, "{family}");
    }
    let auth = anonymous.auth.unwrap();
    assert!(auth.bearer_only);
    assert_eq!(auth.skew, 300);
    let same = hello(r.send("GET", "/api/lantern/v1/", &[], b""));
    assert_eq!(same.features, anonymous.features);
    let reply = r.send("GET", "/api/lantern/v1/apps", &[], b"");
    let (status, code, challenge, _) = problem(reply);
    assert_eq!((status, code.as_str()), (401, "unauthorized"));
    assert_eq!(challenge.as_deref(), Some(r#"Bearer realm="lantern""#));
    let reply = r.send(
        "GET",
        "/api/lantern/v1/apps",
        &[("Authorization", "Basic bGVhOnB3")],
        b"",
    );
    let (status, _, challenge, _) = problem(reply);
    assert_eq!(status, 401);
    assert_eq!(challenge.as_deref(), Some(r#"Bearer realm="lantern""#));
}

#[test]
fn a_public_server_gives_the_library_to_the_anonymous() {
    let r = rig_with(|a| a.public = true);
    let anonymous = hello(r.send("GET", "/.well-known/lantern", &[], b""));
    assert_eq!(anonymous.features["library"], 1);
    assert_eq!(anonymous.account.scopes, ["library"]);
    assert_eq!(
        r.send("GET", "/api/lantern/v1/apps?page_size=1", &[], b"")
            .status,
        200
    );
}

#[test]
fn every_answer_carries_date() {
    let r = rig();
    let reply = r.send("GET", "/.well-known/lantern", &[], b"");
    assert_eq!(
        reply.headers.get("Date"),
        Some("Fri, 04 Dec 2026 16:00:00 GMT")
    );
    let reply = r.send("GET", "/api/lantern/v1/nothing", &[], b"");
    assert_eq!(reply.status, 404);
    assert!(reply.headers.get("Date").is_some());
}

#[test]
fn a_pairing_gives_a_code_a_poll_and_a_page_that_approves_nothing() {
    let r = rig();
    let code = r.started("Lea's <b>Switch</b>", None);
    let symbols: String = code.code.chars().filter(|c| *c != '-').collect();
    assert_eq!(symbols.len(), 8);
    assert!(code.code.len() == 9 && code.code.as_bytes()[4] == b'-');
    assert!(
        symbols
            .chars()
            .all(|c| "23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(c))
    );
    assert_eq!(code.verify, "https://shelf.example.org/pair");
    assert_eq!(
        code.verify_complete,
        format!("{}?code={}", code.verify, code.code)
    );
    assert_eq!((code.interval, code.expires), (5, 600));
    assert!(code.poll.starts_with("/api/lantern/v1/pairing/p_"));
    assert!(
        code.poll.len() > "/api/lantern/v1/pairing/p_".len() + 30,
        "a poll address of 128 bits at least"
    );

    let page = r.send(
        "GET",
        &format!("/pair?code={}", code.code.to_lowercase().replace('-', " ")),
        &[],
        b"",
    );
    assert_eq!(page.status, 200);
    assert!(
        page.headers
            .get("Content-Type")
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        page.headers
            .get("Content-Security-Policy")
            .unwrap()
            .contains("default-src 'none'")
    );
    let html = text(page);
    assert!(
        html.contains("3F9A 1C07 B2E4 55D0"),
        "the server's short fingerprint"
    );
    assert!(
        html.contains("Lea&#39;s &lt;b&gt;Switch&lt;/b&gt;"),
        "the device's name, escaped: {html}"
    );
    assert!(!html.contains("<b>"));
    // Opening it approved nothing.
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 202);
    assert_eq!(r.server.pairings().len(), 1);
    assert_eq!(r.send("POST", "/pair", &[], b"").status, 405);
}

#[test]
fn a_poll_waits_then_gives_the_token_once() {
    let r = rig();
    let code = r.started("Lea's Switch", None);
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 202);
    let reply = r.send("GET", &code.poll, &[], b"");
    assert_eq!(reply.status, 429);
    assert_eq!(reply.headers.get("Retry-After"), Some("4"));
    // Interval counts from the last poll answered, never from one refused (L-5.2-15).
    r.advance(1);
    assert_eq!(
        r.send("GET", &code.poll, &[], b"")
            .headers
            .get("Retry-After"),
        Some("3")
    );
    r.advance(3);
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 202);

    let pairing = r.server.pairing_by_code("  ", None).unwrap();
    assert!(pairing.is_none());
    let typed = code.code.to_lowercase().replace('-', " ");
    let pairing = r.server.pairing_by_code(&typed, None).unwrap().unwrap();
    assert_eq!(pairing.device, "Lea's Switch");
    assert_eq!(pairing.code, code.code);
    let granted = r
        .server
        .approve_pairing(
            &pairing.id,
            "kid",
            Some(&["library".to_owned(), "saves".to_owned()]),
            None,
        )
        .unwrap();
    assert_eq!(
        granted,
        ["library"],
        "at most those asked, those approved and those of the account"
    );
    r.advance(5);
    let reply = r.send("GET", &code.poll, &[], b"");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.headers.get("Cache-Control"), Some("no-store"));
    let token: PairingToken = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
    assert!(
        token.token.starts_with("et_") && token.token.len() >= 43 + 3,
        "at least 128 bits"
    );
    assert_eq!(token.scopes, ["library"]);
    assert_eq!(token.bound, Some(false));
    assert_eq!(token.expires, None);
    r.advance(5);
    assert_eq!(problem(r.send("GET", &code.poll, &[], b"")).1, "gone");
    assert!(r.server.pairings().is_empty());

    // The server keeps a hash, not the token (L-5.1-3).
    let kept = r.tokens.find(&token_hash(&token.token)).unwrap();
    assert_eq!(kept.account, "kid");
    assert_eq!(kept.device, "Lea's Switch");
    assert!(
        r.tokens
            .list()
            .iter()
            .all(|(hash, _)| hash.len() == 64 && *hash != token.token)
    );
    // And a bearer-only token works, as the server allows them.
    let auth = format!("Bearer {}", token.token);
    let reply = r.send(
        "GET",
        "/api/lantern/v1/apps?page_size=1",
        &[("Authorization", &auth)],
        b"",
    );
    assert_eq!(reply.status, 200);
    let me = hello(r.send("GET", "/api/lantern/v1/", &[("Authorization", &auth)], b""));
    assert_eq!(
        (me.account.name.as_deref(), me.account.state.as_str()),
        (Some("kid"), "active")
    );
    assert_eq!(me.account.bound, Some(false));
    assert_eq!(me.features["library"], 1);
    assert_eq!(
        me.features["saves"], 0,
        "no family but the library is offered here yet"
    );
}

#[test]
fn a_refused_expired_or_unknown_pairing_is_gone() {
    let r = rig();
    let code = r.started("Lea's Switch", None);
    let pairing = r.server.pairing_by_code(&code.code, None).unwrap().unwrap();
    assert!(r.server.refuse_pairing(&pairing.id));
    assert!(!r.server.refuse_pairing(&pairing.id), "no longer waiting");
    let (status, code_word, ..) = problem(r.send("GET", &code.poll, &[], b""));
    assert_eq!((status, code_word.as_str()), (410, "gone"));
    assert_eq!(problem(r.send("GET", &code.poll, &[], b"")).1, "gone");

    let code = r.started("Lea's Switch", None);
    r.advance(601);
    assert_eq!(r.send("GET", &code.poll, &[], b"").status, 410);
    assert!(r.server.pairings().is_empty());
    assert_eq!(
        r.send("GET", "/api/lantern/v1/pairing/p_nothing", &[], b"")
            .status,
        410
    );
    assert_eq!(
        r.send("GET", "/api/lantern/v1/pairing", &[], b"").status,
        405
    );
}

#[test]
fn a_pairing_is_checked_and_limited() {
    let r = rig();
    let post = |body: &Value| {
        r.send(
            "POST",
            "/api/lantern/v1/pairing",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(body).unwrap(),
        )
    };
    for bad in [
        json!({"schema": 1, "scopes": ["library"]}),
        json!({"schema": 1, "device": "", "scopes": ["library"]}),
        json!({"schema": 1, "device": "x\u{7}", "scopes": ["library"]}),
        json!({"schema": 1, "device": "x", "scopes": "library"}),
        json!({"schema": 1, "device": "x", "scopes": ["nothing"]}),
        json!({"schema": 1, "device": "x", "scopes": ["library"], "key": {"alg": "rsa", "public_key": "AAAA"}}),
    ] {
        assert_eq!(problem(post(&bad)).1, "bad_request", "{bad}");
    }
    // A key that is none, the identity, and a point of order 8 (L-5.4-12).
    for public in [
        "AAAA".to_owned(),
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
        "JuiVj8KyJ7BFw/SJ8u+Y8NXfrAXTxjM5sTgCiG1T/AU=".to_owned(),
    ] {
        let bad = json!({"schema": 1, "device": "x", "scopes": ["library"],
                         "key": {"alg": "ed25519", "public_key": public}});
        assert_eq!(problem(post(&bad)).1, "bad_request", "{public}");
    }
    assert_eq!(
        problem(post(
            &json!({"schema": 2000, "device": "x", "scopes": ["library"]})
        ))
        .1,
        "unsupported_schema"
    );
    // This server keeps no invitations.
    let invited =
        json!({"schema": 1, "device": "x", "scopes": ["library"], "invitation": "ABCD-EFGH"});
    assert_eq!(problem(post(&invited)).0, 410);
    // Thirty requests for pairings a minute from one address (the invitation above was one), then 429 with Retry-After (L-5.2-8).
    let ok = json!({"schema": 1, "device": "x", "scopes": ["library"]});
    for _ in 0..29 {
        assert_eq!(post(&ok).status, 200);
    }
    let reply = post(&ok);
    assert_eq!(reply.status, 429);
    let wait: i64 = reply.headers.get("Retry-After").unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait));
    r.advance(wait);
    assert_eq!(post(&ok).status, 200);
}

#[test]
fn attempts_are_counted_for_a_whole_ipv6_network() {
    let r = rig();
    r.started("Lea's Switch", None);
    let host = |n: u16| {
        Some(IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 1, 2, 0, 0, 0, n,
        )))
    };
    for n in 0..10 {
        assert!(
            r.server
                .pairing_by_code("ZZZZ-ZZZZ", host(n + 1))
                .unwrap()
                .is_none()
        );
    }
    // The same /64, another address: still the same client.
    let limited = r
        .server
        .pairing_by_code("ZZZZ-ZZZZ", host(500))
        .unwrap_err();
    assert_eq!(limited.status, 429);
    // Another /64 is not limited by it.
    let elsewhere = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 1, 3, 0, 0, 0, 1,
    )));
    assert!(
        r.server
            .pairing_by_code("ZZZZ-ZZZZ", elsewhere)
            .unwrap()
            .is_none()
    );
}

#[test]
fn attempts_at_a_code_are_limited() {
    let r = rig();
    let from = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)));
    r.started("Lea's Switch", None);
    for _ in 0..10 {
        assert!(
            r.server
                .pairing_by_code("ZZZZ-ZZZZ", from)
                .unwrap()
                .is_none()
        );
    }
    let limited = r.server.pairing_by_code("ZZZZ-ZZZZ", from).unwrap_err();
    assert_eq!((limited.status, limited.code.as_str()), (429, "slow_down"));
    assert!(
        limited
            .headers
            .iter()
            .any(|(name, _)| name == "Retry-After")
    );
    // Another address is not limited by it.
    assert!(
        r.server
            .pairing_by_code("ZZZZ-ZZZZ", None)
            .unwrap()
            .is_none()
    );
    r.advance(601);
    assert!(
        r.server
            .pairing_by_code("ZZZZ-ZZZZ", from)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_bound_token_takes_signed_requests_alone() {
    let r = rig();
    let device = key();
    let token = r.token_for(&device);
    let target = "/api/lantern/v1/apps?page_size=2&platform=switch";
    let me = hello(r.get_signed("/api/lantern/v1/", &token, &device));
    assert_eq!(me.account.bound, Some(true));
    assert_eq!(r.get_signed(target, &token, &device).status, 200);

    // Unsigned: signature_required, with the Bearer challenge and Accept-Signature (L-5.4-10).
    let auth = format!("Bearer {token}");
    let (status, code, challenge, accept) =
        problem(r.send("GET", target, &[("Authorization", &auth)], b""));
    assert_eq!((status, code.as_str()), (401, "signature_required"));
    assert_eq!(
        challenge.as_deref(),
        Some(r#"Bearer realm="lantern", error="invalid_token""#)
    );
    let accept = accept.unwrap();
    assert!(
        accept.starts_with(r#"lantern=("@method" "@target-uri" "authorization")"#),
        "{accept}"
    );
    assert!(accept.contains(&format!("keyid=\"{}\"", device.keyid())));

    // Another key, another target, another method.
    let other = DeviceKey::from_seed([9; 32]);
    let now = r.clock.load(Ordering::SeqCst);
    assert_eq!(
        problem(r.signed("GET", target, Some(&token), &other, &[], now, &nonce())).1,
        "signature_invalid"
    );
    let signed = device
        .sign_request(
            "GET",
            &format!("https://{HOST}/api/lantern/v1/apps"),
            Some(&auth),
            &[],
            u64::try_from(now).unwrap(),
            &nonce(),
        )
        .unwrap();
    let reply = r.send(
        "GET",
        target,
        &[
            ("Authorization", &auth),
            ("Signature-Input", &signed.signature_input),
            ("Signature", &signed.signature),
        ],
        b"",
    );
    assert_eq!(
        problem(reply).1,
        "signature_invalid",
        "signed for another target"
    );

    // created outside the window, either way (L-5.4-6); skew 300.
    for created in [now - 301, now + 301] {
        let reply = r.signed("GET", target, Some(&token), &device, &[], created, &nonce());
        assert_eq!(problem(reply).1, "signature_expired", "{created}");
    }
    assert_eq!(
        r.signed(
            "GET",
            target,
            Some(&token),
            &device,
            &[],
            now - 299,
            &nonce()
        )
        .status,
        200
    );

    // A nonce taken twice, for a request of the same key (L-5.4-9).
    let again = nonce();
    assert_eq!(
        r.signed("GET", target, Some(&token), &device, &[], now, &again)
            .status,
        200
    );
    assert_eq!(
        problem(r.signed("GET", target, Some(&token), &device, &[], now, &again)).1,
        "signature_replayed"
    );
    r.advance(601);
    let later = r.clock.load(Ordering::SeqCst);
    assert_eq!(
        r.signed("GET", target, Some(&token), &device, &[], later, &nonce())
            .status,
        200
    );

    // A body that does not match its Content-Digest is a 422 (§ 9.2).
    let body =
        serde_json::to_vec(&json!({"schema": 1, "installed": [], "want": ["base"]})).unwrap();
    let path = "/api/lantern/v1/apps/missing?platform=switch";
    expect_ok(r.signed("POST", path, Some(&token), &device, &body, later, &nonce()));
    let signed = device
        .sign_request(
            "POST",
            &format!("https://{HOST}{path}"),
            Some(&auth),
            &body,
            u64::try_from(later).unwrap(),
            &nonce(),
        )
        .unwrap();
    let mut longer = body.clone();
    longer.push(b' ');
    let reply = r.send(
        "POST",
        path,
        &[
            ("Authorization", &auth),
            ("Content-Type", "application/json"),
            ("Signature-Input", &signed.signature_input),
            ("Signature", &signed.signature),
            ("Content-Digest", signed.content_digest.as_deref().unwrap()),
        ],
        &longer,
    );
    assert_eq!(problem(reply).1, "digest_mismatch");
}

#[test]
fn a_keyed_poll_is_signed_and_a_leaked_address_gives_nothing() {
    let r = rig();
    let device = key();
    let code = r.started("Lea's Switch", Some(&device));
    let pairing = r.server.pairing_by_code(&code.code, None).unwrap().unwrap();
    assert_eq!(
        pairing.key_fingerprint.as_deref(),
        Some(device.fingerprint().as_str())
    );
    r.server
        .approve_pairing(&pairing.id, "lea", None, None)
        .unwrap();
    // Unsigned, and signed by another key: 401, and the token stays (L-5.4-11).
    let (status, code_word, ..) = problem(r.send("GET", &code.poll, &[], b""));
    assert_eq!((status, code_word.as_str()), (401, "signature_required"));
    let now = r.clock.load(Ordering::SeqCst);
    let other = DeviceKey::from_seed([3; 32]);
    let reply = r.signed("GET", &code.poll, None, &other, &[], now, &nonce());
    assert_eq!(problem(reply).1, "signature_invalid");
    let reply = r.signed("GET", &code.poll, None, &device, &[], now, &nonce());
    assert_eq!(reply.status, 200);
    let token: PairingToken = serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
    assert_eq!(token.bound, Some(true));
    assert_eq!(token.scopes, ["library", "saves"]);
}

#[test]
fn a_server_that_binds_every_token_asks_for_a_key() {
    let r = rig_with(|a| a.bearer_only = false);
    let (status, code, ..) = problem(r.pair(&"x".repeat(5), None));
    assert_eq!((status, code.as_str()), (400, "key_required"));
    assert!(
        !hello(r.send("GET", "/.well-known/lantern", &[], b""))
            .auth
            .unwrap()
            .bearer_only
    );
    // A token without a key, issued before, is refused with signature_required.
    let loose = rig_with(|_| {});
    let code = loose.started("Lea's Switch", None);
    let pairing = loose
        .server
        .pairing_by_code(&code.code, None)
        .unwrap()
        .unwrap();
    loose
        .server
        .approve_pairing(&pairing.id, "lea", None, None)
        .unwrap();
    let token: PairingToken = serde_json::from_slice(
        &loose
            .send("GET", &code.poll, &[], b"")
            .into_bytes()
            .unwrap(),
    )
    .unwrap();
    let kept = loose.tokens.find(&token_hash(&token.token)).unwrap();
    let strict = rig_with(|a| a.bearer_only = false);
    strict
        .tokens
        .insert(&token_hash(&token.token), kept)
        .unwrap();
    let auth = format!("Bearer {}", token.token);
    let (status, code, ..) = problem(strict.send(
        "GET",
        "/api/lantern/v1/apps",
        &[("Authorization", &auth)],
        b"",
    ));
    assert_eq!((status, code.as_str()), (401, "signature_required"));
}

#[test]
fn a_token_that_is_unknown_revoked_expired_or_of_a_deleted_account_is_a_401() {
    let r = rig_with(|a| a.token_lifetime = Some(Duration::from_secs(3600)));
    let device = key();
    let token = r.token_for(&device);
    assert_eq!(
        r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device)
            .status,
        200
    );
    let invalid = |reply: Reply| {
        let (status, code, challenge, _) = problem(reply);
        assert_eq!((status, code.as_str()), (401, "unauthorized"));
        assert_eq!(
            challenge.as_deref(),
            Some(r#"Bearer realm="lantern", error="invalid_token""#)
        );
    };
    invalid(r.get_signed("/api/lantern/v1/", "et_unknown", &device));
    // The handshake gives 401 for a wrong token, as every route does (L-4.2-6).
    invalid(r.send(
        "GET",
        "/.well-known/lantern",
        &[("Authorization", "Bearer et_unknown")],
        b"",
    ));
    r.advance(3599);
    assert_eq!(
        r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device)
            .status,
        200
    );
    r.advance(1);
    invalid(r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device));
    r.advance(-1);
    assert_eq!(
        r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device)
            .status,
        200
    );
    assert!(r.tokens.revoke(&token_hash(&token)));
    invalid(r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device));

    let other = key();
    let token = r.token_for(&other);
    assert!(r.accounts.remove("lea"));
    invalid(r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &other));
}

#[test]
fn a_frozen_account_may_do_nothing_but_see_the_handshake() {
    let r = rig();
    let device = key();
    let token = r.token_for(&device);
    assert!(r.accounts.set_frozen("lea", true));
    let me = hello(r.get_signed("/api/lantern/v1/", &token, &device));
    assert_eq!(me.account.state, "frozen");
    for (family, value) in &me.features {
        assert_eq!(
            *value,
            i64::from(family == "pairing" || family == "signatures"),
            "{family}"
        );
    }
    let (status, code, ..) = problem(r.get_signed("/api/lantern/v1/apps", &token, &device));
    assert_eq!((status, code.as_str()), (403, "account_frozen"));
    assert!(r.accounts.set_frozen("lea", false));
    assert_eq!(
        r.get_signed("/api/lantern/v1/apps?page_size=1", &token, &device)
            .status,
        200
    );
    // A frozen account cannot approve a pairing.
    let code = r.started("Lea's Switch", None);
    let pairing = r.server.pairing_by_code(&code.code, None).unwrap().unwrap();
    r.accounts.set_frozen("lea", true);
    assert_eq!(
        r.server
            .approve_pairing(&pairing.id, "lea", None, None)
            .unwrap_err()
            .code,
        "account_frozen"
    );
}

#[test]
fn a_token_never_holds_a_scope_its_account_lost() {
    let r = rig();
    let device = key();
    let token = r.token_for(&device);
    let me = hello(r.get_signed("/api/lantern/v1/", &token, &device));
    assert_eq!(me.account.scopes, ["library", "saves"]);
    r.accounts.insert(AccountInfo::new("lea", &["saves"]));
    let (status, code, ..) = problem(r.get_signed("/api/lantern/v1/apps", &token, &device));
    assert_eq!((status, code.as_str()), (403, "forbidden"));
    let me = hello(r.get_signed("/api/lantern/v1/", &token, &device));
    assert_eq!(me.account.scopes, ["saves"]);
    assert_eq!(me.features["library"], 0);
}

#[test]
fn approving_what_cannot_be_approved_is_refused() {
    let r = rig();
    assert_eq!(
        r.server
            .approve_pairing("pr_none", "lea", None, None)
            .unwrap_err()
            .status,
        404
    );
    let code = r.started("Lea's Switch", None);
    let id = r
        .server
        .pairing_by_code(&code.code, None)
        .unwrap()
        .unwrap()
        .id;
    assert_eq!(
        r.server
            .approve_pairing(&id, "nobody", None, None)
            .unwrap_err()
            .status,
        404
    );
    let none = r
        .server
        .approve_pairing(&id, "lea", Some(&["cheats".to_owned()]), None)
        .unwrap_err();
    assert_eq!(none.status, 400);
    r.server.approve_pairing(&id, "lea", None, None).unwrap();
    assert_eq!(
        r.server
            .approve_pairing(&id, "lea", None, None)
            .unwrap_err()
            .status,
        404,
        "once"
    );
}

#[test]
fn a_server_without_auth_does_not_pair() {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    let server = Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap();
    let mut headers = Headers::new();
    headers.set("Host", HOST);
    let reply = server.handle(&Request {
        method: "POST".into(),
        path: "/api/lantern/v1/pairing".into(),
        query: String::new(),
        headers,
        body: Vec::new(),
        secure: true,
        remote: None,
    });
    assert_eq!(reply.status, 404);
    assert!(server.pairings().is_empty());
    assert!(server.pairing_by_code("ABCD", None).is_err());
}

#[test]
fn options_of_auth_that_break_the_specification_are_refused() {
    for tune in [
        (|a: &mut Auth| a.skew = 59) as fn(&mut Auth),
        |a| a.skew = 901,
        |a| a.pair_interval = 0,
        |a| a.pair_interval = 61,
        |a| a.pair_expires = 601,
        |a| a.pair_path = "pair".to_owned(),
        |a| a.token_lifetime = Some(Duration::ZERO),
        |a| a.nonce_limit = 0,
    ] {
        let accounts = Arc::new(MemoryAccounts::new());
        let mut auth = Auth::new(accounts, Arc::new(MemoryTokens::new()), Arc::new(Counter));
        tune(&mut auth);
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        options.auth = Some(auth);
        assert!(Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).is_err());
    }
}

#[test]
fn a_full_nonce_cache_answers_429_and_forgets_none() {
    let r = rig_with(|a| a.nonce_limit = 6);
    let device = key();
    let token = r.token_for(&device);
    let target = "/api/lantern/v1/apps";
    let now = r.clock.load(Ordering::SeqCst);
    let first = nonce();
    assert_eq!(
        r.signed("GET", target, Some(&token), &device, &[], now, &first)
            .status,
        200
    );
    // The cache fills with live nonces; the next one is refused, with a wait
    let mut refused = None;
    for _ in 0..8 {
        let reply = r.get_signed(target, &token, &device);
        if reply.status == 429 {
            refused = Some(reply);
            break;
        }
        assert_eq!(reply.status, 200);
    }
    let refused = refused.expect("a full cache refuses a new nonce");
    assert!(refused.headers.get("Retry-After").is_some());
    assert_eq!(problem(refused).1, "slow_down");
    // None went before its time: the first nonce is still a replay
    assert_eq!(
        problem(r.signed("GET", target, Some(&token), &device, &[], now, &first)).1,
        "signature_replayed"
    );
    // Its window passes, and the cache takes new nonces again
    r.advance(2 * 300 + 1); // twice the default skew
    assert_eq!(r.get_signed(target, &token, &device).status, 200);
}

/// A transport that hands the client's requests to the server, in memory.
struct InMemory(Rig);

impl Transport for InMemory {
    fn send(&self, request: &ClientRequest, _timeout: Duration) -> Result<Response> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = Headers::new();
        for (name, value) in request.headers.iter() {
            headers.add(name, value);
        }
        headers.set("Host", url.host_str().unwrap());
        let reply = self.0.server.handle(&Request {
            method: request.method.clone(),
            path: url.path().to_owned(),
            query: url.query().unwrap_or("").to_owned(),
            headers,
            body: request.body.clone(),
            secure: true,
            remote: None,
        });
        Ok(Response {
            status: reply.status,
            headers: reply.headers,
            spki: Some("ab".repeat(32)),
            body: match reply.body {
                lantern_protocol::server::Body::Empty => Box::new(std::io::empty()),
                lantern_protocol::server::Body::Bytes(bytes) => {
                    Box::new(std::io::Cursor::new(bytes))
                }
                lantern_protocol::server::Body::Reader { reader, .. }
                | lantern_protocol::server::Body::Stream { reader, .. } => reader,
            },
        })
    }
}

#[test]
fn the_client_pairs_with_a_key_and_reads_signed() {
    // The server and the client share the system's clock here.
    let r = rig_with(|a| a.public = false);
    r.clock.store(
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap(),
        Ordering::SeqCst,
    );
    let mut client = Client::new(
        "https://shelf.example.org",
        InMemory(r),
        ClientOptions::new(Arc::new(Counter)),
    )
    .unwrap();
    assert!(!client.offers("library").unwrap());
    assert!(client.offers("pairing").unwrap());
    let pairing = client
        .pair("Lea's Switch", &["library"], Some(key()), None)
        .unwrap();
    assert_eq!(pairing.verify(), "https://shelf.example.org/pair");
    assert!(client.poll_pairing(&pairing).unwrap().is_none());
    // The application approves, with its own sign-in.
    let transport_server = &client_server(&client);
    let waiting = transport_server.pairings();
    assert_eq!(waiting.len(), 1);
    transport_server
        .approve_pairing(&waiting[0].id, "lea", None, None)
        .unwrap();
    // Poll again, after the interval, on the server's clock.
    client_rig(&client).advance(5);
    let token = client.poll_pairing(&pairing).unwrap().unwrap();
    assert_eq!(token.bound, Some(true));
    client.handshake().unwrap();
    assert!(client.offers("library").unwrap());
    let apps = client
        .all_apps(&AppsOptions {
            platform: Some("switch".to_owned()),
            page_size: Some(4),
            ..AppsOptions::default()
        })
        .unwrap();
    assert_eq!(apps.len(), 10);
}

fn client_rig(client: &Client<InMemory>) -> &Rig {
    &client.transport().0
}

fn client_server(client: &Client<InMemory>) -> &Server {
    &client_rig(client).server
}

#[test]
fn dns_sd_answers_the_service_its_instance_and_its_host() {
    let r = rig();
    let responder = Responder::for_server(&r.server, 443);
    let me = Ipv4Addr::new(192, 168, 1, 20);
    let from = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 7), 40_000));
    let reply = |query: &[u8], from: SocketAddr, multicast: bool| {
        responder.reply(query, from, &[IpAddr::V4(me)], multicast)
    };

    // A one-shot query from another port than 5353: unicast, its id and questions echoed (RFC 6762 § 6.7).
    let query = dns_query(0x4C54, "_lantern._tcp.local", 12, false);
    let answer = reply(&query, from, true).unwrap();
    assert_eq!(answer.to, Destination::Unicast(from));
    assert_eq!(&answer.message[..2], &[0x4C, 0x54]);
    let records = dns_records(&answer.message);
    let ptr = records.iter().find(|r| r.kind == 12).unwrap();
    assert_eq!(ptr.name, "_lantern._tcp.local");
    assert_eq!(
        ptr.target.as_deref(),
        Some("Demo shelf._lantern._tcp.local")
    );
    let srv = records.iter().find(|r| r.kind == 33).unwrap();
    assert_eq!(srv.port, 443);
    assert_eq!(srv.target.as_deref(), Some("lantern-3d5c7e1a.local"));
    let txt = records.iter().find(|r| r.kind == 16).unwrap();
    assert_eq!(
        txt.txt,
        [
            format!("uid={}", demo::UID),
            "path=/api/lantern".to_owned(),
            "v=1".to_owned()
        ]
    );
    let a = records.iter().find(|r| r.kind == 1).unwrap();
    assert_eq!(a.address, Some(IpAddr::V4(me)));

    // A question for the instance, for the host, and for the list of services.
    let instance = dns_query(1, "Demo shelf._lantern._tcp.local", 33, false);
    assert!(
        dns_records(&reply(&instance, from, true).unwrap().message)
            .iter()
            .any(|r| r.kind == 33)
    );
    let host = dns_query(1, "lantern-3d5c7e1a.local", 1, false);
    assert!(
        dns_records(&reply(&host, from, true).unwrap().message)
            .iter()
            .any(|r| r.kind == 1)
    );
    let services = dns_query(1, "_services._dns-sd._udp.local", 12, false);
    let listed = dns_records(&reply(&services, from, true).unwrap().message);
    assert_eq!(listed[0].target.as_deref(), Some("_lantern._tcp.local"));

    // From port 5353 without a unicast request: to the group; with one, to the querier.
    let mdns_from = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 7), 5353));
    let plain = reply(
        &dns_query(0, "_lantern._tcp.local", 12, false),
        mdns_from,
        true,
    )
    .unwrap();
    assert_eq!(plain.to, Destination::Multicast);
    assert_eq!(&plain.message[..2], &[0, 0], "no id for a multicast answer");
    let asked = reply(
        &dns_query(0, "_lantern._tcp.local", 12, true),
        mdns_from,
        true,
    )
    .unwrap();
    assert_eq!(asked.to, Destination::Unicast(mdns_from));
    assert_eq!(
        reply(
            &dns_query(0, "_lantern._tcp.local", 12, false),
            mdns_from,
            false
        )
        .unwrap()
        .to,
        Destination::Unicast(mdns_from)
    );

    // Silence for what it has nothing for, for an answer, for garbage and for an address outside the networks.
    assert!(reply(&dns_query(1, "_other._tcp.local", 12, false), from, true).is_none());
    assert!(reply(&plain.message, from, true).is_none());
    assert!(reply(&[1, 2, 3], from, true).is_none());
    assert!(
        reply(
            &query,
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 4000)),
            true
        )
        .is_none()
    );
    // A name that points forward is malformed.
    let mut loop_query = dns_query(1, "x.local", 12, false);
    loop_query.splice(12..13, [0xC0, 12]);
    assert!(reply(&loop_query, from, true).is_none());

    // The announcement is a response with the service's records.
    let announced = dns_records(&responder.announcement(&[IpAddr::V4(me)]));
    assert!(announced.iter().any(|r| r.kind == 12) && announced.iter().any(|r| r.kind == 33));
}

#[test]
fn dns_sd_answers_over_ipv6_with_aaaa_records() {
    let r = rig();
    let responder = Responder::for_server(&r.server, 443);
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let v6: IpAddr = "fe80::20".parse().unwrap();
    let from: SocketAddr = "[fe80::7]:40000".parse().unwrap();
    let both = [v4, v6];

    // The service's records carry the AAAA beside the A, and the SRV targets the host.
    let query = dns_query(7, "_lantern._tcp.local", 12, false);
    let answer = responder.reply(&query, from, &both, true).unwrap();
    assert_eq!(answer.to, Destination::Unicast(from));
    let records = dns_records(&answer.message);
    let addresses: Vec<_> = records.iter().filter_map(|r| r.address).collect();
    assert_eq!(addresses, [v4, v6]);
    assert!(
        records
            .iter()
            .any(|r| r.kind == 28 && r.name == "lantern-3d5c7e1a.local")
    );

    // A question for the host gets the kind it asks for, and ANY both.
    let kinds = |kind: u16| {
        let query = dns_query(1, "lantern-3d5c7e1a.local", kind, false);
        responder.reply(&query, from, &both, true).map(|a| {
            dns_records(&a.message)
                .iter()
                .filter_map(|r| r.address)
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(kinds(28), Some(vec![v6]));
    assert_eq!(kinds(1), Some(vec![v4]));
    assert_eq!(kinds(255), Some(vec![v4, v6]));
    // Without an IPv6 address there is no AAAA to give.
    let query = dns_query(1, "lantern-3d5c7e1a.local", 28, false);
    assert!(responder.reply(&query, from, &[v4], true).is_none());

    // From port 5353 over IPv6, to the group; an IPv4-mapped address counts as IPv4.
    let mdns_from: SocketAddr = "[fe80::7]:5353".parse().unwrap();
    let plain = dns_query(0, "_lantern._tcp.local", 12, false);
    assert_eq!(
        responder.reply(&plain, mdns_from, &both, true).unwrap().to,
        Destination::Multicast
    );
    let mapped = IpAddr::V6("::ffff:192.168.1.20".parse().unwrap());
    let announced = dns_records(&responder.announcement(&[mapped, v6]));
    assert_eq!(
        announced
            .iter()
            .filter_map(|r| r.address)
            .collect::<Vec<_>>(),
        [v4, v6]
    );
    // The announcement of an IPv6-only host has no A.
    let announced = dns_records(&responder.announcement(&[v6]));
    assert!(announced.iter().all(|r| r.kind != 1) && announced.iter().any(|r| r.kind == 28));
}

#[test]
fn dns_sd_serves_a_socket_over_ipv6_loopback() {
    // The multicast of IPv6 is not testable in CI; a one-shot unicast query to a socket of the
    // family is. Skipped on a host without IPv6.
    let Ok(socket) = std::net::UdpSocket::bind("[::1]:0") else {
        return;
    };
    let r = rig();
    let responder = Responder::for_server(&r.server, 443);
    let target = socket.local_addr().unwrap();
    let loopback: IpAddr = "::1".parse().unwrap();
    std::thread::spawn(move || {
        let _ = responder.serve(&socket, Some(&[loopback]));
    });
    let client = std::net::UdpSocket::bind("[::1]:0").unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    client
        .send_to(&dns_query(9, "_lantern._tcp.local", 12, false), target)
        .unwrap();
    let mut buffer = [0u8; 9000];
    let (n, _) = client.recv_from(&mut buffer).unwrap();
    let records = dns_records(&buffer[..n]);
    assert!(
        records
            .iter()
            .any(|r| r.kind == 28 && r.address == Some(loopback))
    );
}

// A connected socket is how a failed read is provoked; it is Linux that answers `send_to` on one
// (macOS refuses it, Windows reports the reset differently).
/// Runs `serve` on a socket connected to a client that then goes away, so its next read fails
/// (a refused connection), and checks that a fresh query is still answered afterwards (B17).
#[cfg(target_os = "linux")]
fn serves_through_a_failed_read(
    serve: impl FnOnce(std::net::UdpSocket) + Send + 'static,
    query: &[u8],
) -> bool {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = socket.local_addr().unwrap();
    let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_at = gone.local_addr().unwrap();
    socket.connect(client_at).unwrap();
    let poke = socket.try_clone().unwrap();
    std::thread::spawn(move || serve(socket));
    std::thread::sleep(Duration::from_millis(300)); // it is blocked in its read
    drop(gone);
    poke.send(b"x").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let Ok(client) = std::net::UdpSocket::bind(client_at) else {
        return true; // the port was taken meanwhile: nothing to check
    };
    client
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .unwrap();
    client.send_to(query, target).unwrap();
    let mut buffer = [0u8; 9000];
    client.recv_from(&mut buffer).is_ok()
}

#[test]
#[cfg(target_os = "linux")]
fn dns_sd_keeps_answering_after_a_failed_read() {
    let r = rig();
    let responder = Responder::for_server(&r.server, 443);
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(serves_through_a_failed_read(
        move |socket| {
            let _ = responder.serve(&socket, Some(&[loopback]));
        },
        &dns_query(9, "_lantern._tcp.local", 12, false),
    ));
}

#[test]
#[cfg(target_os = "linux")]
fn discovery_keeps_answering_after_a_failed_read() {
    let r = rig();
    let discovery = Discovery::new(Arc::new(r.server), 443);
    assert!(serves_through_a_failed_read(
        move |socket| {
            let _ = discovery.serve(&socket);
        },
        br#"{"schema":1,"lantern":"discover"}"#,
    ));
}

#[test]
fn dns_sd_limits_the_answers_to_one_address() {
    let r = rig();
    let responder = Responder::for_server(&r.server, 443);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = socket.local_addr().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    std::thread::spawn(move || {
        let _ = responder.serve(&socket, Some(&[loopback]));
    });
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    for id in 0..60 {
        client
            .send_to(&dns_query(id, "_lantern._tcp.local", 12, false), target)
            .unwrap();
    }
    let mut buffer = [0u8; 9000];
    let mut answered = 0;
    while client.recv_from(&mut buffer).is_ok() {
        answered += 1;
    }
    assert!(answered >= 1, "the first questions are answered");
    assert!(
        answered <= 20,
        "{answered} answers to 60 questions in a burst"
    );
}

#[test]
fn dns_sd_names_the_instance_within_the_limit_of_a_label() {
    let r = rig();
    // 40 two-byte letters: 80 bytes, past the 63 a label holds.
    let name = "é".repeat(40);
    let responder = Responder::new("_lantern._tcp", &name, 443, &[], "lantern-1");
    let from = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 7), 40_000));
    let me = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let listed = responder
        .reply(
            &dns_query(1, "_lantern._tcp.local", 12, false),
            from,
            &[me],
            true,
        )
        .unwrap();
    let ptr = dns_records(&listed.message)
        .into_iter()
        .find(|r| r.kind == 12)
        .unwrap();
    let target = ptr.target.unwrap();
    let label = target.split("._lantern").next().unwrap();
    assert!(label.len() <= 63, "{} bytes", label.len());
    assert!(
        !label.contains('\u{fffd}'),
        "a letter cut in two: {label:?}"
    );
    // The name it lists is the name it answers to.
    let asked = format!("{label}._lantern._tcp.local");
    let srv = responder
        .reply(&dns_query(2, &asked, 33, false), from, &[me], true)
        .expect("the listed instance is answered");
    assert!(dns_records(&srv.message).iter().any(|r| r.kind == 33));
    drop(r);
}

fn dns_query(id: u16, name: &str, kind: u16, unicast: bool) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(if unicast { 0x8001u16 } else { 1 }).to_be_bytes());
    out
}

#[derive(Debug)]
struct Rec {
    name: String,
    kind: u16,
    target: Option<String>,
    port: u16,
    txt: Vec<String>,
    address: Option<IpAddr>,
}

fn dns_name(data: &[u8], mut pos: usize) -> (String, usize) {
    let mut parts = Vec::new();
    let mut end = None;
    loop {
        let n = usize::from(data[pos]);
        if n == 0 {
            pos += 1;
            break;
        }
        if n & 0xC0 == 0xC0 {
            end.get_or_insert(pos + 2);
            pos = ((n & 0x3F) << 8) | usize::from(data[pos + 1]);
            continue;
        }
        parts.push(String::from_utf8_lossy(&data[pos + 1..pos + 1 + n]).into_owned());
        pos += 1 + n;
    }
    (parts.join("."), end.unwrap_or(pos))
}

/// The records of a message's answer and additional sections.
fn dns_records(data: &[u8]) -> Vec<Rec> {
    let count = |at: usize| usize::from(u16::from_be_bytes([data[at], data[at + 1]]));
    let (questions, answers, extra) = (count(4), count(6), count(10));
    let mut pos = 12;
    for _ in 0..questions {
        pos = dns_name(data, pos).1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..answers + extra {
        let (name, next) = dns_name(data, pos);
        let kind = u16::from_be_bytes([data[next], data[next + 1]]);
        let length = usize::from(u16::from_be_bytes([data[next + 8], data[next + 9]]));
        let start = next + 10;
        let rdata = &data[start..start + length];
        let mut rec = Rec {
            name,
            kind,
            target: None,
            port: 0,
            txt: Vec::new(),
            address: None,
        };
        match kind {
            12 => rec.target = Some(dns_name(data, start).0),
            33 => {
                rec.port = u16::from_be_bytes([rdata[4], rdata[5]]);
                rec.target = Some(dns_name(data, start + 6).0);
            }
            16 => {
                let mut at = 0;
                while at < rdata.len() {
                    let n = usize::from(rdata[at]);
                    rec.txt
                        .push(String::from_utf8_lossy(&rdata[at + 1..at + 1 + n]).into_owned());
                    at += 1 + n;
                }
            }
            1 => rec.address = Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).into()),
            28 => {
                let octets: [u8; 16] = rdata.try_into().unwrap();
                rec.address = Some(Ipv6Addr::from(octets).into());
            }
            _ => {}
        }
        out.push(rec);
        pos = start + length;
    }
    out
}
