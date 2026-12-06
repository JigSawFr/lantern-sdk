//! Mirrors, grants and peers (SPEC.md § 19): the grant vectors, the addresses
//! a client reads, and the client's sources against scripted servers: the
//! order, the checks, and what never leaves for a mirror or a peer.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    clippy::unnecessary_wraps
)]

use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::bytes::from_hex;
use lantern_protocol::client::{Client, ClientOptions, Entropy, Source, Sources};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::discovery::{discover_peers, peers_of, read_peer_reply};
use lantern_protocol::download::{Expected, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::Mirror;
use lantern_protocol::peers::{
    GRANT_LIMIT, Peer, blob_url, grant_contents, is_private_address, make_grant_payload,
    mirror_allowed, peer_url, plain_http_to_peer, sign_grant, usable_mirrors, verify_grant,
};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

fn mirror(url: &str) -> Mirror {
    serde_json::from_value(json!({ "url": url })).unwrap()
}

fn vectors() -> Value {
    let path = format!("{}/../spec/vectors/grants.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_grant_of_the_vectors_is_the_payload_signed_byte_for_byte() {
    let file = vectors();
    let seed: [u8; 32] = from_hex(file["key"]["seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let grant = file["grant"].as_str().unwrap();
    let contents = grant_contents(grant).unwrap();
    let key = DeviceKey::from_seed(seed);
    let signed = sign_grant(
        &key,
        &contents.uid,
        &contents.sha256,
        contents.size,
        contents.exp,
    )
    .unwrap();
    assert_eq!(signed, grant);
    let payload =
        make_grant_payload(&contents.uid, &contents.sha256, contents.size, contents.exp).unwrap();
    assert_eq!(payload, file["payload"].as_str().unwrap().as_bytes());
}

#[test]
fn what_a_peer_decides_of_each_grant() {
    for case in vectors()["cases"].as_array().unwrap() {
        let servers: HashMap<String, String> = case["servers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let got = verify_grant(
            case["grant"].as_str().unwrap(),
            &servers,
            case["peer_time"].as_i64().unwrap(),
        );
        let served = got.is_some_and(|g| g.sha256 == case["path_sha256"].as_str().unwrap());
        assert_eq!(
            served,
            case["serves"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn a_grant_is_read_only_in_its_canonical_bytes() {
    let sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    let key = DeviceKey::from_seed([9; 32]);
    let grant = sign_grant(&key, "u", sha, 10, 100).unwrap();
    assert!(grant_contents(&grant).is_some());
    assert!(grant_contents(&format!("{grant}.x")).is_none());
    assert!(grant_contents(&grant.replace('.', "")).is_none());
    assert!(grant_contents(&"a".repeat(GRANT_LIMIT + 1)).is_none());
    // Another spelling of the same object (a space) is not a grant.
    let (body, signature) = grant.split_once('.').unwrap();
    let text = String::from_utf8(lantern_protocol::bytes::from_base64url(body).unwrap()).unwrap();
    let spaced = text.replacen("\"exp\":", "\"exp\": ", 1);
    let respelled = format!(
        "{}.{signature}",
        lantern_protocol::signatures::to_base64url(spaced.as_bytes())
    );
    assert!(grant_contents(&respelled).is_none());
    // A padded or non-canonical base64url is not one either.
    assert!(grant_contents(&format!("{body}=.{signature}")).is_none());
    assert!(make_grant_payload("u", &sha.to_uppercase(), 1, 1).is_err());
    assert!(make_grant_payload("u", sha, -1, 1).is_err());
    assert!(make_grant_payload("u", sha, 1, 1 << 53).is_err());
}

#[test]
fn private_addresses_and_mirrors() {
    for host in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.20",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "[fe80::1]",
        "fe80::1%eth0",
        "::ffff:192.168.1.2",
    ] {
        assert!(is_private_address(host), "{host} is private");
    }
    for host in [
        "8.8.8.8",
        "172.32.0.1",
        "172.15.0.1",
        "192.169.0.1",
        "11.0.0.1",
        "2001:db8::1",
        "fec0::1",
        "example.org",
        "",
        "127.0.0.1",
    ] {
        assert!(!is_private_address(host), "{host} is not private");
    }
    assert!(plain_http_to_peer("127.0.0.1") && plain_http_to_peer("::1"));
    assert!(!plain_http_to_peer("8.8.8.8"));
    for url in [
        "https://mirror.example.org/f.nsz",
        "http://192.168.1.5:8080/f",
        "http://127.0.0.1/f",
        "http://[fd00::1]/f",
    ] {
        assert!(mirror_allowed(url), "{url} is allowed");
    }
    for url in [
        "http://mirror.example.org/f",
        "http://8.8.8.8/f",
        "ftp://192.168.1.5/f",
        "https://user:pw@mirror.example.org/f",
        "https://user@mirror.example.org/f",
        "https://@mirror.example.org/f",
        "https://mirror.example.org/f#x",
        "https://mirror.example.org\\@evil.example/f",
        "https://mirror.example.org/f g",
        "https://mirror.example.org/f\r\nX-Injected: yes",
        "https://mirror.example.org/f\nx",
        "https://mirror.example.org/f\ty",
        "https://mirror.example.org/f\0",
        "https://mirror.example.org/f\x7f",
        "/relative",
        "https:///f",
        "https://",
    ] {
        assert!(!mirror_allowed(url), "{url} is refused");
    }
    let mut many: Vec<Mirror> = (0..12).map(|_| mirror("https://m.example.org/f")).collect();
    many[1].url = "http://8.8.8.8/f".to_owned();
    assert_eq!(usable_mirrors(&many).len(), 7, "of the first 8");
}

#[test]
fn a_peers_address() {
    let lan: IpAddr = "192.168.1.9".parse().unwrap();
    let url = peer_url(lan, 47116, "/lantern/", false).unwrap();
    assert_eq!(url, "http://192.168.1.9:47116/lantern");
    assert_eq!(
        peer_url("fe80::1".parse().unwrap(), 1, "/l", true).unwrap(),
        "https://[fe80::1]:1/l"
    );
    assert!(matches!(
        peer_url("8.8.8.8".parse().unwrap(), 1, "/l", false),
        Err(Error::InsecureTransport(_))
    ));
    let sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    assert_eq!(
        blob_url(&format!("{url}/"), sha).unwrap(),
        format!("{url}/v1/blobs/sha256/{sha}")
    );
    assert!(blob_url(&url, "ABC").is_err());
    assert!(blob_url("http://8.8.8.8:1/l", sha).is_err());
    assert!(blob_url("https://8.8.8.8:1/l", sha).is_ok());
    assert!(blob_url("http://user:pw@192.168.1.9/l", sha).is_err());
    assert!(blob_url("ftp://192.168.1.9/l", sha).is_err());
}

// Sources.

const URL: &str = "https://shelf.example.org";
const UID: &str = "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14";
const NOW: f64 = 1000.0;
const PEER_REPLY: &str = r#"{"schema":1,"lantern":"peer","uid":"p1","name":"Lea's Switch","port":47116,"base":"/lantern","tls":false,"slots":2,"servers":["6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14"]}"#;

type Handler = dyn Fn(&Request, usize) -> Result<Response> + Send + Sync;

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    handler: Arc<Handler>,
}

impl Fake {
    fn new(handler: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static) -> Self {
        Self {
            seen: Arc::default(),
            handler: Arc::new(handler),
        }
    }
    fn requests(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        let n = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(request.clone());
            seen.len() - 1
        };
        (self.handler)(request, n)
    }
}

struct Zero;
impl Entropy for Zero {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }
}

/// A body that gives `good` bytes, then fails as a cut connection does.
struct Cut(Cursor<Vec<u8>>);
impl Read for Cut {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::Error::new(io::ErrorKind::ConnectionReset, "cut")),
            n => Ok(n),
        }
    }
}

fn answer(status: u16, headers: &[(&str, &str)], body: Box<dyn Read + Send>) -> Result<Response> {
    let mut h = Headers::new();
    for (k, v) in headers {
        h.set(k, *v);
    }
    Ok(Response {
        status,
        headers: h,
        spki: None,
        body,
    })
}

fn bytes(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Result<Response> {
    answer(status, headers, Box::new(Cursor::new(body.to_vec())))
}

fn grant_key() -> DeviceKey {
    DeviceKey::from_seed([7; 32])
}

fn handshake(key: &DeviceKey, lifetime: i64) -> Value {
    let path = format!(
        "{}/../spec/examples/v1/handshake.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut hello: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    hello["peers"] = json!({"key": key.public_key_base64(), "grant_lifetime": lifetime});
    hello
}

struct World {
    sha: String,
    body: &'static [u8],
    server: Fake,
    peer: Fake,
    mirror: Fake,
}

/// A server with a grant for `body`, a peer and a mirror made by the test.
fn world(
    body: &'static [u8],
    grant: impl Fn(&str) -> Option<Value> + Send + Sync + 'static,
    peer: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static,
    mirror: impl Fn(&Request, usize) -> Result<Response> + Send + Sync + 'static,
) -> World {
    let sha = sha256_hex(body);
    let key = grant_key();
    let server = Fake::new(move |request, _| {
        let path = request.url.strip_prefix(URL).unwrap();
        if path == "/.well-known/lantern" {
            return bytes(
                200,
                &[("Content-Type", "application/json")],
                handshake(&key, 600).to_string().as_bytes(),
            );
        }
        if let Some(wanted) = path.strip_prefix("/api/lantern/v1/grants/sha256/") {
            return match grant(wanted) {
                Some(doc) => bytes(
                    200,
                    &[("Content-Type", "application/json")],
                    doc.to_string().as_bytes(),
                ),
                None => bytes(
                    404,
                    &[("Content-Type", "application/problem+json")],
                    br#"{"status":404,"code":"not_found"}"#,
                ),
            };
        }
        assert_eq!(path, "/files/x", "{path}");
        bytes(200, &[("Content-Type", "application/octet-stream")], body)
    });
    World {
        sha,
        body,
        server,
        peer: Fake::new(peer),
        mirror: Fake::new(mirror),
    }
}

fn grant_doc(sha: &str, size: i64, exp: i64) -> Value {
    json!({
        "schema": 1,
        "sha256": sha,
        "size": size,
        "grant": sign_grant(&grant_key(), UID, sha, size, exp).unwrap(),
        "expires": "2026-10-30T09:40:00Z",
    })
}

fn client(world: &World) -> Client<Fake> {
    let mut options = ClientOptions::new(Arc::new(Zero));
    options.clock = Arc::new(|| NOW);
    let mut client = Client::new(URL, world.server.clone(), options).unwrap();
    client
        .set_token(Some("et_secret"), Some(DeviceKey::from_seed([1; 32])))
        .unwrap();
    client
}

fn the_peer() -> Vec<Peer> {
    vec![read_peer_reply(PEER_REPLY.as_bytes(), "192.168.1.30".parse().unwrap()).unwrap()]
}

fn mirrors(urls: &[&str]) -> Vec<Mirror> {
    urls.iter().map(|u| mirror(u)).collect()
}

fn expected(world: &World) -> Expected<'_> {
    Expected {
        sha256: &world.sha,
        size: world.body.len() as u64,
    }
}

fn nothing_of_the_servers(request: &Request) {
    for name in [
        "Authorization",
        "Signature",
        "Signature-Input",
        "Content-Digest",
        "Cookie",
    ] {
        assert!(
            !request.headers.contains(name),
            "{name} went to {}",
            request.url
        );
    }
}

const BODY: &[u8] = b"the quick brown fox jumps over the lazy dog";

fn serving(request: &Request) -> Result<Response> {
    match request.headers.get("Range") {
        Some(range) => {
            let from: usize = range
                .strip_prefix("bytes=")
                .and_then(|r| r.strip_suffix('-'))
                .unwrap()
                .parse()
                .unwrap();
            bytes(
                206,
                &[(
                    "Content-Range",
                    &format!("bytes {from}-{}/{}", BODY.len() - 1, BODY.len()),
                )],
                &BODY[from..],
            )
        }
        None => bytes(200, &[], BODY),
    }
}

#[test]
fn a_file_comes_from_a_peer_with_a_grant_and_nothing_else() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
        |request, _| serving(request),
        |_, _| panic!("a mirror was asked"),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.peer)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://mirror.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Peer);
    assert_eq!(sink.bytes(), BODY);
    assert!(sink.committed());
    let sent = w.peer.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].url,
        format!(
            "http://192.168.1.30:47116/lantern/v1/blobs/sha256/{}",
            w.sha
        )
    );
    nothing_of_the_servers(&sent[0]);
    assert!(sent[0].headers.get("Lantern-Grant").unwrap().contains('.'));
    assert!(
        !w.server
            .requests()
            .iter()
            .any(|r| r.url.ends_with("/files/x")),
        "the server was not asked for the file"
    );
}

#[test]
fn a_peer_at_a_public_address_is_sent_no_grant() {
    // The hostile server's `public-peer`: a peer found at 203.0.113.9 with `tls=1` is on no LAN.
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |wanted| (wanted == sha256_hex(BODY)).then(|| doc.clone()),
        |_, _| panic!("a peer at a public address was asked"),
        |_, _| panic!("a mirror was asked"),
    );
    let mut client = client(&w);
    let reply = PEER_REPLY.replace("\"tls\":false", "\"tls\":true");
    let peers = vec![read_peer_reply(reply.as_bytes(), "203.0.113.9".parse().unwrap()).unwrap()];
    assert!(peers[0].tls && peers[0].url.starts_with("https://203.0.113.9:"));
    let mut sink = MemorySink::new();
    let sources = Sources::new().with_peers(&peers, &w.peer);
    let got = client
        .download_via("/files/x", &[], expected(&w), &mut sink, &sources)
        .unwrap();
    assert_eq!(got, Source::Server);
    assert!(w.peer.requests().is_empty());
}

#[test]
fn a_source_whose_bytes_fail_the_check_is_passed_by() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| bytes(200, &[], b"the quick brown fox jumps over the lazy cat"),
        |request, n| match n {
            0 => bytes(200, &[], &BODY[..BODY.len() - 1]), // short
            _ => serving(request),
        },
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.peer)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m1.example.org/x", "https://m2.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Mirror);
    assert_eq!(sink.bytes(), BODY);
    let asked: Vec<String> = w.mirror.requests().iter().map(|r| r.url.clone()).collect();
    assert_eq!(
        asked,
        ["https://m1.example.org/x", "https://m2.example.org/x"]
    );
    for request in w.mirror.requests() {
        nothing_of_the_servers(&request);
        assert!(
            !request.headers.contains("Lantern-Grant"),
            "a mirror gets no grant"
        );
    }
}

#[test]
fn a_copy_a_source_left_half_done_is_resumed_from_the_next_one() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| answer(200, &[], Box::new(Cut(Cursor::new(BODY[..12].to_vec())))),
        |request, _| serving(request),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.peer)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Mirror);
    assert_eq!(sink.bytes(), BODY);
    assert_eq!(
        w.mirror.requests()[0].headers.get("Range"),
        Some("bytes=12-")
    );
}

#[test]
fn what_a_client_may_not_read_is_never_asked_and_the_server_gives_the_file() {
    let w = world(
        BODY,
        |_| None, // no grant: the server would not serve this file to a peer
        |_, _| panic!("a peer was asked without a grant"),
        |_, _| bytes(500, &[], b""),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.peer)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&[
                "http://8.8.8.8/x",
                "ftp://192.168.1.2/x",
                "https://user:pw@m.example.org/x",
                "https://m.example.org/x", // asked, and it fails
            ]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert_eq!(sink.bytes(), BODY);
    let asked: Vec<String> = w.mirror.requests().iter().map(|r| r.url.clone()).collect();
    assert_eq!(asked, ["https://m.example.org/x"]);
    // The server's own file is asked with its credentials, as ever.
    let file = w
        .server
        .requests()
        .into_iter()
        .find(|r| r.url.ends_with("/files/x"))
        .unwrap();
    assert!(file.headers.contains("Authorization"));
}

#[test]
fn a_redirect_from_a_source_is_not_followed() {
    let sha = sha256_hex(BODY);
    let doc = grant_doc(&sha, BODY.len() as i64, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| bytes(302, &[("Location", "https://evil.example.org/x")], b""),
        |_, _| bytes(307, &[("Location", "http://192.168.1.1/x")], b""),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let sources = Sources::new()
        .with_peers(&peers, &w.peer)
        .with_mirrors(&w.mirror);
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &sources,
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert_eq!(w.peer.requests().len(), 1);
    assert_eq!(w.mirror.requests().len(), 1);
}

#[test]
fn no_source_means_the_server() {
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    let mut client = client(&w);
    let mut sink = MemorySink::new();
    let got = client
        .download_via(
            "/files/x",
            &mirrors(&["https://m.example.org/x"]),
            expected(&w),
            &mut sink,
            &Sources::new(),
        )
        .unwrap();
    assert_eq!(got, Source::Server);
    assert!(
        !w.server
            .requests()
            .iter()
            .any(|r| r.url.contains("/grants/")),
        "no grant is asked when no peer is to be tried"
    );
}

#[test]
fn a_server_that_cannot_be_trusted_with_the_file_still_fails_the_check() {
    // The server's own bytes are checked too: a source never makes it laxer.
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    let mut client = client(&w);
    let mut sink = MemorySink::new();
    let wrong = "0".repeat(64);
    let err = client
        .download_via(
            "/files/x",
            &[],
            Expected {
                sha256: &wrong,
                size: BODY.len() as u64,
            },
            &mut sink,
            &Sources::new(),
        )
        .unwrap_err();
    assert!(matches!(err, Error::Integrity(_)), "{err:?}");
    assert!(sink.bytes().is_empty());
}

#[test]
fn a_grant_is_checked_before_it_is_given() {
    let sha = sha256_hex(BODY);
    let size = BODY.len() as i64;
    let other = "ab".repeat(32);
    let cases: Vec<(&str, Value)> = vec![
        ("fine", grant_doc(&sha, size, 1500)),
        ("expired", grant_doc(&sha, size, 900)),
        (
            "of another key",
            json!({"schema": 1, "sha256": sha, "size": size, "expires": "x",
                "grant": sign_grant(&DeviceKey::from_seed([8; 32]), UID, &sha, size, 1500).unwrap()}),
        ),
        (
            "of another server",
            json!({"schema": 1, "sha256": sha, "size": size, "expires": "x",
                "grant": sign_grant(&grant_key(), "another", &sha, size, 1500).unwrap()}),
        ),
        ("another file", {
            let mut d = grant_doc(&other, size, 1500);
            d["sha256"] = json!(sha);
            d
        }),
        ("another size", {
            let mut d = grant_doc(&sha, size, 1500);
            d["size"] = json!(size + 1);
            d
        }),
        ("living too long", grant_doc(&sha, size, 5000)),
    ];
    for (name, doc) in cases {
        let w = world(
            BODY,
            move |_| Some(doc.clone()),
            |_, _| panic!(),
            |_, _| panic!(),
        );
        let result = client(&w).grant(&sha);
        if name == "fine" {
            assert_eq!(result.unwrap().sha256, sha);
        } else {
            assert!(
                matches!(result, Err(Error::UnexpectedResponse { .. })),
                "{name}: {result:?}"
            );
        }
    }
    // A file the server would not serve is a plain 404.
    let w = world(BODY, |_| None, |_, _| panic!(), |_, _| panic!());
    match client(&w).grant(&sha) {
        Err(Error::Problem(p)) => assert_eq!(p.kind, ProblemKind::NotFound),
        other => panic!("{other:?}"),
    }
    assert!(client(&w).grant("ABC").is_err());
}

#[test]
fn a_grant_that_is_wrong_is_no_reason_to_ask_a_peer() {
    let sha = sha256_hex(BODY);
    // A grant of another size than the document's: the peers are passed by.
    let doc = grant_doc(&sha, BODY.len() as i64 + 5, 1500);
    let w = world(
        BODY,
        move |_| Some(doc.clone()),
        |_, _| panic!("a peer was asked with a grant that does not hold"),
        |_, _| panic!(),
    );
    let mut client = client(&w);
    let peers = the_peer();
    let mut sink = MemorySink::new();
    let got = client
        .download_via(
            "/files/x",
            &[],
            expected(&w),
            &mut sink,
            &Sources::new().with_peers(&peers, &w.peer),
        )
        .unwrap();
    assert_eq!(got, Source::Server);
}

#[test]
fn peers_are_found_and_kept_for_a_server() {
    use lantern_protocol::discovery::{Datagram, PEERS_REQUEST, PeerFinder, UdpDatagram};
    use std::net::{Ipv4Addr, SocketAddr};

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let responder = UdpDatagram::bind(SocketAddr::new(loopback, 0)).unwrap();
    let target = responder.local_addr().unwrap();
    let asker = UdpDatagram::bind(SocketAddr::new(loopback, 0)).unwrap();
    let asker_at = asker.local_addr().unwrap();
    let other = PEER_REPLY
        .replace("\"p1\"", "\"p2\"")
        .replace(UID, "another-server");
    let server = r#"{"schema":1,"lantern":"server","uid":"u","name":"n","base":"/api","port":8443,"versions":[1]}"#;
    let helper = std::thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        let (n, _) = responder
            .recv_from(&mut buffer, Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], PEERS_REQUEST);
        for reply in [server, PEER_REPLY, PEER_REPLY, other.as_str()] {
            responder.send_to(reply.as_bytes(), asker_at).unwrap();
        }
    });
    let peers = discover_peers(&asker, &[target], Duration::from_millis(500)).unwrap();
    helper.join().unwrap();
    assert_eq!(
        peers.len(),
        2,
        "a server's reply and a repeated one are left out"
    );
    let of = peers_of(&peers, UID);
    assert_eq!(of.len(), 1);
    assert_eq!(of[0].uid, "p1");
    assert_eq!(of[0].slots, 2);
    assert_eq!(of[0].name, "Lea's Switch");

    // A search at most once a minute (L-19.5-2).
    let clock = Arc::new(Mutex::new(Duration::ZERO));
    let searches = Arc::new(Mutex::new(0usize));
    let (c, s, found) = (clock.clone(), searches.clone(), peers.clone());
    let mut finder = PeerFinder::with_clock(
        move || {
            *s.lock().unwrap() += 1;
            Ok(found.clone())
        },
        Duration::from_secs(60),
        move || *c.lock().unwrap(),
    );
    assert_eq!(finder.peers(UID).unwrap().len(), 1);
    *clock.lock().unwrap() = Duration::from_secs(59);
    assert_eq!(finder.peers(UID).unwrap().len(), 1);
    assert_eq!(*searches.lock().unwrap(), 1);
    *clock.lock().unwrap() = Duration::from_secs(60);
    finder.peers("another-server").unwrap();
    assert_eq!(*searches.lock().unwrap(), 2);
}
