//! The server over the demo library, without a network: what it answers to
//! each request, and the client reading it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::assigning_clones
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::time::Duration;

use common::demo;
use lantern_protocol::client::{AppsOptions, Client, ClientOptions, Entropy, MissingOptions};
use lantern_protocol::download::MemorySink;
use lantern_protocol::error::Result;
use lantern_protocol::generated::models::{AppsPage, Handshake, Problem as ProblemDocument};
use lantern_protocol::server::{
    File, Library, LibraryError, Options, Problem, Reply, Request, Server,
};
use lantern_protocol::transport::{Headers, Request as ClientRequest, Response, Transport};
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.wrapping_add(u8::try_from(i % 251).unwrap());
        }
    }
}

fn server_with(tune: impl FnOnce(&mut Options)) -> Server {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.motd = "A fictional library, for tests.".to_owned();
    options.cors_origins = vec![demo::ORIGIN.to_owned()];
    tune(&mut options);
    Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap()
}

fn server() -> Server {
    server_with(|_| {})
}

fn request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Request {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut set = Headers::new();
    for (name, value) in headers {
        set.set(name, *value);
    }
    Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers: set,
        body: body.to_vec(),
        secure: false,
        remote: None,
    }
}

fn get(server: &Server, target: &str, headers: &[(&str, &str)]) -> Reply {
    server.handle(&request("GET", target, headers, b""))
}

fn json_of(reply: Reply) -> Value {
    serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap()
}

#[allow(clippy::needless_pass_by_value)]
fn missing_body(installed: &[(&str, i64)], want: &[&str], more: Value) -> Vec<u8> {
    let mut body = json!({
        "schema": 1,
        "installed": installed.iter().map(|(id, code)| json!({"app_id": id, "version_code": code})).collect::<Vec<_>>(),
        "want": want,
    });
    for (k, v) in more.as_object().cloned().unwrap_or_default() {
        body[k] = v;
    }
    serde_json::to_vec(&body).unwrap()
}

fn post_missing(server: &Server, target: &str, body: &[u8]) -> Reply {
    server.handle(&request(
        "POST",
        target,
        &[("Content-Type", "application/json")],
        body,
    ))
}

fn ids_of(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap().to_owned())
        .collect()
}

fn names(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| format!("{} {}", a["name"].as_str().unwrap(), a["version_code"]))
        .collect()
}

#[test]
fn handshake_is_the_same_in_both_places_and_anonymous() {
    let s = server();
    let a = get(&s, "/.well-known/lantern", &[]);
    assert_eq!(a.status, 200);
    assert_eq!(a.headers.get("Content-Language"), Some("en"));
    assert_eq!(a.headers.get("Content-Type"), Some("application/json"));
    let a: Handshake = serde_json::from_slice(&a.into_bytes().unwrap()).unwrap();
    let b = get(&s, "/api/lantern/v1/", &[]);
    let b: Handshake = serde_json::from_slice(&b.into_bytes().unwrap()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.uid, demo::UID);
    assert_eq!(a.account.state, "anonymous");
    assert_eq!(a.account.scopes, ["library"]);
    assert_eq!(a.platforms, ["android", "switch"]);
    assert_eq!(a.features["library"], 1);
    for family in ["titles", "changes", "sections", "homebrew", "cheats"] {
        assert_eq!(a.features[family], 1, "{family}");
    }
    assert_eq!(a.features["saves"], 0);
    assert_eq!(a.features.len(), 16);
    assert_eq!(a.limits.unwrap().page_size, Some(500));
}

#[test]
fn apps_pages_by_cursor_without_a_repeat_or_a_gap() {
    let s = server();
    let first = json_of(get(
        &s,
        "/api/lantern/v1/apps?page_size=3&platform=switch",
        &[],
    ));
    assert_eq!(first["total"], 10);
    assert_eq!(first["items"].as_array().unwrap().len(), 3);
    let mut all = names(&first);
    let mut ids = ids_of(&first);
    let mut next = first["next"].as_str().map(str::to_owned);
    let mut pages = 1;
    while let Some(cursor) = next {
        let page = json_of(get(
            &s,
            &format!("/api/lantern/v1/apps?page_size=3&platform=switch&cursor={cursor}"),
            &[],
        ));
        all.extend(names(&page));
        ids.extend(ids_of(&page));
        next = page["next"].as_str().map(str::to_owned);
        pages += 1;
    }
    assert_eq!(pages, 4);
    assert_eq!(all.len(), 10);
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), 10, "no repeat: {all:?}");
    // By name, accents folded: "Éclat du Verger" sorts as "eclat…", before "Lumen".
    assert!(all[0].starts_with("Copper Moth"), "{all:?}");
    assert!(
        all.iter().position(|n| n.starts_with("Éclat")).unwrap()
            < all.iter().position(|n| n.starts_with("Lumen")).unwrap()
    );
}

#[test]
fn apps_filters_search_and_sorts() {
    let s = server();
    let found = json_of(get(&s, "/api/lantern/v1/apps?q=%C3%A9CLAT", &[]));
    assert_eq!(names(&found), ["Éclat du Verger 0"]);
    let found = json_of(get(
        &s,
        "/api/lantern/v1/apps?type=update&platform=switch",
        &[],
    ));
    assert_eq!(found["total"], 3);
    let found = json_of(get(
        &s,
        "/api/lantern/v1/apps?title_id=0100AB1200010000&format=nsz",
        &[],
    ));
    assert_eq!(found["total"], 2);
    let added = json_of(get(&s, "/api/lantern/v1/apps?sort=added&page_size=1", &[]));
    assert_eq!(names(&added), ["Lumen Android 12"], "newest first");
    let release = json_of(get(&s, "/api/lantern/v1/apps?sort=release", &[]));
    assert_eq!(release["items"].as_array().unwrap().len(), 11);
    // Over the header, too.
    let android = json_of(get(
        &s,
        "/api/lantern/v1/apps",
        &[("Lantern-Platform", "android")],
    ));
    assert_eq!(android["total"], 1);
}

#[test]
fn bad_requests_are_problems() {
    let s = server();
    for (target, status) in [
        ("/api/lantern/v1/apps?sort=size", 400),
        ("/api/lantern/v1/apps?page_size=0", 400),
        ("/api/lantern/v1/apps?page_size=-1", 400),
        ("/api/lantern/v1/apps?platform=Nope!", 400),
        ("/api/lantern/v1/apps?type=Base", 400),
        ("/api/lantern/v1/apps?platform=a&platform=b", 400),
        ("/api/lantern/v1/apps?cursor=made-up", 400),
        ("/api/lantern/v1/nothing", 404),
        ("/api/lantern/v1/files/", 404),
        ("/api/lantern/v1/files/%zz", 404),
        ("/api/lantern/v1/files/f_unknown", 404),
        ("/elsewhere", 404),
    ] {
        let reply = get(&s, target, &[]);
        assert_eq!(reply.status, status, "{target}");
        assert_eq!(
            reply.headers.get("Content-Type"),
            Some("application/problem+json")
        );
        let problem: ProblemDocument =
            serde_json::from_slice(&reply.into_bytes().unwrap()).unwrap();
        assert_eq!(i64::from(status), problem.status);
        assert!(!problem.code.is_empty());
    }
    // A page size above the limit is lowered, not refused; a huge one too.
    let page = json_of(get(
        &s,
        "/api/lantern/v1/apps?page_size=99999999999999999999999",
        &[],
    ));
    assert_eq!(page["total"], 11);
    // A method the route does not take says which it takes.
    let reply = s.handle(&request("DELETE", "/api/lantern/v1/apps", &[], b""));
    assert_eq!(reply.status, 405);
    assert_eq!(reply.headers.get("Allow"), Some("GET, HEAD"));
}

#[test]
fn a_cursor_is_for_its_own_list_and_expires() {
    let now = Arc::new(AtomicI64::new(1_800_000_000));
    let clock = Arc::clone(&now);
    let s = server_with(move |o| o.clock = Arc::new(move || clock.load(Ordering::SeqCst)));
    let first = json_of(get(&s, "/api/lantern/v1/apps?page_size=2", &[]));
    let cursor = first["next"].as_str().unwrap().to_owned();
    let other = get(
        &s,
        &format!("/api/lantern/v1/apps?page_size=2&type=base&cursor={cursor}"),
        &[],
    );
    assert_eq!(other.status, 400, "a cursor of another listing");
    // A tampered one is one the server never gave.
    let tampered = format!("{cursor}x");
    assert_eq!(
        get(
            &s,
            &format!("/api/lantern/v1/apps?page_size=2&cursor={tampered}"),
            &[]
        )
        .status,
        400
    );
    assert_eq!(
        get(
            &s,
            &format!("/api/lantern/v1/apps?page_size=2&cursor={cursor}"),
            &[]
        )
        .status,
        200
    );
    now.fetch_add(3601, Ordering::SeqCst);
    let late = get(
        &s,
        &format!("/api/lantern/v1/apps?page_size=2&cursor={cursor}"),
        &[],
    );
    assert_eq!(late.status, 410);
}

#[test]
fn two_identical_reads_give_one_etag_and_a_304() {
    let s = server();
    let a = get(&s, "/api/lantern/v1/apps?page_size=2", &[]);
    let etag = a.headers.get("ETag").unwrap().to_owned();
    let b = get(&s, "/api/lantern/v1/apps?page_size=2", &[]);
    assert_eq!(b.headers.get("ETag"), Some(etag.as_str()));
    let c = get(
        &s,
        "/api/lantern/v1/apps?page_size=2",
        &[("If-None-Match", &etag)],
    );
    assert_eq!(c.status, 304);
    assert_eq!(c.headers.get("Content-Length"), Some("0"));
    assert!(c.into_bytes().unwrap().is_empty());
    let head = s.handle(&request(
        "HEAD",
        "/api/lantern/v1/apps?page_size=2",
        &[],
        b"",
    ));
    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get("ETag"), Some(etag.as_str()));
    assert!(head.into_bytes().unwrap().is_empty());
}

#[test]
fn a_long_answer_is_gzipped_with_an_etag_of_its_own() {
    use std::io::Read;
    let s = server();
    let plain = get(&s, "/api/lantern/v1/apps", &[]);
    let plain_tag = plain.headers.get("ETag").unwrap().to_owned();
    let zipped = get(
        &s,
        "/api/lantern/v1/apps",
        &[("Accept-Encoding", "gzip, br;q=0.5")],
    );
    assert_eq!(zipped.headers.get("Content-Encoding"), Some("gzip"));
    assert_ne!(zipped.headers.get("ETag").unwrap(), plain_tag);
    assert!(
        zipped
            .headers
            .get("Vary")
            .unwrap()
            .contains("Accept-Encoding")
    );
    let bytes = zipped.into_bytes().unwrap();
    let mut text = String::new();
    flate2::read::GzDecoder::new(bytes.as_slice())
        .read_to_string(&mut text)
        .unwrap();
    let again: AppsPage = serde_json::from_str(&text).unwrap();
    assert_eq!(again.total, Some(11));
    // gzip refused (q=0) or absent: JSON as it is.
    let refused = get(
        &s,
        "/api/lantern/v1/apps",
        &[("Accept-Encoding", "gzip;q=0")],
    );
    assert_eq!(refused.headers.get("Content-Encoding"), None);
}

fn decoded(coding: &str, bytes: &[u8]) -> String {
    use std::io::Read;
    let mut text = String::new();
    match coding {
        "gzip" => flate2::read::GzDecoder::new(bytes).read_to_string(&mut text),
        "zstd" => ruzstd::decoding::StreamingDecoder::new(bytes)
            .unwrap()
            .read_to_string(&mut text),
        _ => brotli::Decompressor::new(bytes, 4096).read_to_string(&mut text),
    }
    .unwrap();
    text
}

#[test]
fn a_long_answer_is_sent_in_the_coding_the_client_weighs_most() {
    let s = server();
    let plain = get(&s, "/api/lantern/v1/apps", &[]);
    let plain_text = String::from_utf8(plain.into_bytes().unwrap()).unwrap();
    for (header, coding) in [
        ("br", "br"),
        ("zstd", "zstd"),
        ("gzip", "gzip"),
        ("gzip, deflate, br, zstd", "br"),
        ("gzip;q=0.9, zstd;q=0.8, br;q=0.1", "gzip"),
        ("gzip;q=0.5, zstd", "zstd"),
        ("br;q=0, zstd;q=0, *;q=0.5", "gzip"),
        ("br;q=0, *", "zstd"),
        ("*", "br"),
    ] {
        let reply = get(&s, "/api/lantern/v1/apps", &[("Accept-Encoding", header)]);
        assert_eq!(
            reply.headers.get("Content-Encoding"),
            Some(coding),
            "{header}"
        );
        assert!(
            reply
                .headers
                .get("ETag")
                .unwrap()
                .ends_with(&format!("-{coding}\""))
        );
        let bytes = reply.into_bytes().unwrap();
        assert_eq!(decoded(coding, &bytes), plain_text, "{header}");
    }
    // Nothing taken: JSON as it is, whatever else is listed.
    for header in [
        "identity",
        "deflate",
        "br;q=0, zstd;q=0, gzip;q=0",
        "br;q=0, *;q=0",
    ] {
        let reply = get(&s, "/api/lantern/v1/apps", &[("Accept-Encoding", header)]);
        assert_eq!(reply.headers.get("Content-Encoding"), None, "{header}");
    }
}

fn file_of(s: &Server, name: &str, kind: &str, code: i64) -> (String, i64, String) {
    let page = json_of(get(s, "/api/lantern/v1/apps?platform=switch", &[]));
    let app = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == name && a["type"] == kind && a["version_code"] == code)
        .unwrap();
    (
        app["file"].as_str().unwrap().to_owned(),
        app["size"].as_i64().unwrap(),
        app["sha256"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn files_whole_ranged_and_out_of_range() {
    let s = server();
    let (path, size, sha) = file_of(&s, "Lumen Drift", "base", 0);
    assert_eq!(size, 5000);
    let whole = get(&s, &path, &[]);
    assert_eq!(whole.status, 200);
    assert_eq!(whole.headers.get("Content-Length"), Some("5000"));
    assert_eq!(whole.headers.get("Accept-Ranges"), Some("bytes"));
    assert!(
        whole
            .headers
            .get("Repr-Digest")
            .unwrap()
            .starts_with("sha-256=:")
    );
    assert_eq!(whole.headers.get("Content-Encoding"), None);
    let etag = whole.headers.get("ETag").unwrap().to_owned();
    let bytes = whole.into_bytes().unwrap();
    assert_eq!(bytes, demo::blob("0100AB1200010000v0", 5000));
    assert_eq!(lantern_protocol::digest::sha256_hex(&bytes), sha);

    let part = get(&s, &path, &[("Range", "bytes=100-199")]);
    assert_eq!(part.status, 206);
    assert_eq!(
        part.headers.get("Content-Range"),
        Some("bytes 100-199/5000")
    );
    assert_eq!(part.headers.get("Content-Length"), Some("100"));
    assert!(
        part.headers.get("Repr-Digest").is_some(),
        "the whole file's digest, ranged or not"
    );
    assert_eq!(part.into_bytes().unwrap(), bytes[100..200]);
    let tail = get(&s, &path, &[("Range", "bytes=-10")]);
    assert_eq!(
        tail.headers.get("Content-Range"),
        Some("bytes 4990-4999/5000")
    );
    assert_eq!(tail.into_bytes().unwrap(), bytes[4990..]);

    let beyond = get(&s, &path, &[("Range", "bytes=5000-")]);
    assert_eq!(beyond.status, 416);
    assert_eq!(beyond.headers.get("Content-Range"), Some("bytes */5000"));
    // An If-Range that is not the tag leaves the whole file; one that is, the range.
    let stale = get(
        &s,
        &path,
        &[("Range", "bytes=0-9"), ("If-Range", "\"other\"")],
    );
    assert_eq!(stale.status, 200);
    let fresh = get(&s, &path, &[("Range", "bytes=0-9"), ("If-Range", &etag)]);
    assert_eq!(fresh.status, 206);
    // Several ranges are not served: the whole file.
    assert_eq!(get(&s, &path, &[("Range", "bytes=0-1,5-6")]).status, 200);

    let head = s.handle(&request("HEAD", &path, &[], b""));
    assert_eq!(head.status, 200);
    assert_eq!(head.headers.get("Content-Length"), Some("5000"));
    assert!(head.headers.get("Repr-Digest").is_some());
    assert!(head.into_bytes().unwrap().is_empty());

    // An empty file.
    let (empty, size, _) = file_of(&s, "Quiet Tide", "base", 0);
    assert_eq!(size, 0);
    let reply = get(&s, &empty, &[]);
    assert_eq!(reply.status, 200);
    assert!(reply.into_bytes().unwrap().is_empty());
}

#[test]
fn what_a_device_is_missing() {
    let s = server();
    let target = "/api/lantern/v1/apps/missing?platform=switch";
    // Lumen Drift 1.0 installed: its newest update (and only that), its add-on.
    let body = missing_body(&[("0100AB1200010000", 0)], &["update", "dlc"], json!({}));
    let page = json_of(post_missing(&s, target, &body));
    assert_eq!(
        names(&page),
        ["Lumen Drift 131072", "Lumen Drift: Comet Pack 0"]
    );
    // Already up to date.
    let body = missing_body(
        &[("0100AB1200010000", 0), ("0100AB1200010800", 131_072)],
        &["update"],
        json!({}),
    );
    assert_eq!(json_of(post_missing(&s, target, &body))["total"], 0);
    // Nothing installed: the games.
    let body = missing_body(&[], &["base"], json!({}));
    let page = json_of(post_missing(&s, target, &body));
    assert_eq!(page["total"], 6, "{:?}", names(&page));
    // A device that reads nsp only, and needs nothing of the firmware.
    let body = missing_body(&[], &["base"], json!({"formats": ["nsp"], "satisfies": []}));
    assert_eq!(
        names(&json_of(post_missing(&s, target, &body))),
        ["Éclat du Verger 0", "Lumen Drift 0", "Quiet Tide 0"].map(String::from)
    );
    // A package of the library that includes an update installs it too (L-6.3-4): that update is
    // not offered to a device that has the package.
    let body = missing_body(&[("0100CD3400020000", 0)], &["update"], json!({}));
    assert_eq!(json_of(post_missing(&s, target, &body))["total"], 0);
    let body = missing_body(
        &[("0100CD3400020000", 0)],
        &["update"],
        json!({"formats": ["nsp"]}),
    );
    assert_eq!(json_of(post_missing(&s, target, &body))["total"], 0);
    let body = missing_body(
        &[],
        &["base"],
        json!({"formats": ["xcz"], "satisfies": ["fs-compression", "sigpatch"]}),
    );
    assert_eq!(
        names(&json_of(post_missing(&s, target, &body))),
        ["Copper Moth 0"]
    );
}

#[test]
fn a_malformed_missing_request_is_a_problem() {
    let s = server();
    let target = "/api/lantern/v1/apps/missing?platform=switch";
    let ok = missing_body(&[], &["base"], json!({}));
    assert_eq!(post_missing(&s, target, &ok).status, 200);
    assert_eq!(
        post_missing(&s, "/api/lantern/v1/apps/missing", &ok).status,
        400,
        "no platform"
    );
    for (body, why) in [
        (b"not json".to_vec(), "not JSON"),
        (missing_body(&[], &[], json!({})), "empty want"),
        (
            missing_body(&[], &["everything"], json!({})),
            "unknown want",
        ),
        (
            missing_body(&[("a b", 1)], &["base"], json!({})),
            "bad app id",
        ),
        (
            missing_body(&[("a", -1)], &["base"], json!({})),
            "negative version",
        ),
        (
            missing_body(&[], &["base"], json!({"formats": "nsp"})),
            "formats not an array",
        ),
        (
            missing_body(&[], &["base"], json!({"formats": ["NSP"]})),
            "formats word",
        ),
        (
            missing_body(
                &[],
                &["base"],
                json!({"satisfies": (0..17).map(|i| format!("t{i}")).collect::<Vec<_>>()}),
            ),
            "too many words",
        ),
        (br#"{"installed":[],"want":["base"]}"#.to_vec(), "no schema"),
        (
            serde_json::to_vec(&json!({"schema": 1.5, "installed": [], "want": ["base"]})).unwrap(),
            "schema not an integer",
        ),
    ] {
        let reply = post_missing(&s, target, &body);
        assert_eq!(reply.status, 400, "{why}");
    }
    let newer =
        serde_json::to_vec(&json!({"schema": 2, "installed": [], "want": ["base"]})).unwrap();
    let reply = post_missing(&s, target, &newer);
    assert_eq!(reply.status, 422);
    assert_eq!(json_of(reply)["code"], "unsupported_schema");
    let wrong_type = s.handle(&request(
        "POST",
        target,
        &[("Content-Type", "text/plain")],
        &ok,
    ));
    assert_eq!(wrong_type.status, 400);
    let big = s.handle(&request(
        "POST",
        target,
        &[("Content-Type", "application/json")],
        &vec![b' '; (1 << 20) + 1],
    ));
    assert_eq!(big.status, 413);
    assert_eq!(s.handle(&request("GET", target, &[], b"")).status, 405);
}

#[test]
fn a_token_is_refused_because_none_is_known() {
    let s = server();
    for target in ["/.well-known/lantern", "/api/lantern/v1/apps"] {
        let reply = get(&s, target, &[("Authorization", "Bearer abc")]);
        assert_eq!(reply.status, 401, "{target}");
        assert_eq!(
            reply.headers.get("WWW-Authenticate"),
            Some(r#"Bearer realm="lantern", error="invalid_token""#)
        );
        assert_eq!(reply.headers.get("Cache-Control"), Some("private"));
    }
    let basic = get(
        &s,
        "/api/lantern/v1/apps",
        &[("Authorization", "Basic YTpi")],
    );
    assert_eq!(basic.status, 401);
    assert_eq!(
        basic.headers.get("WWW-Authenticate"),
        Some(r#"Bearer realm="lantern""#)
    );
    assert_eq!(
        get(&s, "/api/lantern/v1/apps", &[])
            .headers
            .get("Cache-Control"),
        Some("no-cache")
    );
}

#[test]
fn browsers_get_cors_for_the_origins_named_only() {
    let s = server();
    let preflight = s.handle(&request(
        "OPTIONS",
        "/api/lantern/v1/apps",
        &[
            ("Origin", demo::ORIGIN),
            ("Access-Control-Request-Method", "GET"),
            (
                "Access-Control-Request-Headers",
                "authorization, range, x-unknown",
            ),
        ],
        b"",
    ));
    assert_eq!(preflight.status, 204);
    assert_eq!(
        preflight.headers.get("Access-Control-Allow-Origin"),
        Some(demo::ORIGIN)
    );
    assert_eq!(
        preflight.headers.get("Access-Control-Allow-Headers"),
        Some("Authorization, Range")
    );
    assert_eq!(preflight.headers.get("Access-Control-Max-Age"), Some("600"));
    assert_eq!(preflight.headers.get("Access-Control-Expose-Headers"), None);
    assert!(preflight.headers.get("Vary").unwrap().contains("Origin"));
    assert_eq!(
        preflight.headers.get("Access-Control-Allow-Credentials"),
        None
    );

    let read = get(&s, "/api/lantern/v1/apps", &[("Origin", demo::ORIGIN)]);
    assert_eq!(
        read.headers.get("Access-Control-Allow-Origin"),
        Some(demo::ORIGIN)
    );
    assert!(
        read.headers
            .get("Access-Control-Expose-Headers")
            .unwrap()
            .contains("Repr-Digest")
    );
    assert!(read.headers.get("Vary").unwrap().contains("Origin"));
    // An error carries them too.
    let missing = get(&s, "/api/lantern/v1/nothing", &[("Origin", demo::ORIGIN)]);
    assert_eq!(
        missing.headers.get("Access-Control-Allow-Origin"),
        Some(demo::ORIGIN)
    );

    let other = get(
        &s,
        "/api/lantern/v1/apps",
        &[("Origin", "https://evil.example.org")],
    );
    assert_eq!(other.headers.get("Access-Control-Allow-Origin"), None);
    let refused = s.handle(&request(
        "OPTIONS",
        "/api/lantern/v1/apps",
        &[
            ("Origin", "https://evil.example.org"),
            ("Access-Control-Request-Method", "GET"),
        ],
        b"",
    ));
    assert_eq!(refused.status, 405);
    // No origin named: none allowed.
    let closed = server_with(|o| o.cors_origins.clear());
    let reply = get(&closed, "/api/lantern/v1/apps", &[("Origin", demo::ORIGIN)]);
    assert_eq!(reply.headers.get("Access-Control-Allow-Origin"), None);
    let any = server_with(|o| o.cors_origins = vec!["*".to_owned()]);
    let reply = get(
        &any,
        "/api/lantern/v1/apps",
        &[("Origin", "https://x.example.org")],
    );
    assert_eq!(reply.headers.get("Access-Control-Allow-Origin"), Some("*"));
}

#[test]
fn over_tls_every_answer_carries_hsts() {
    let s = server();
    let mut tls = request("GET", "/api/lantern/v1/nothing", &[], b"");
    assert_eq!(
        s.handle(&tls).headers.get("Strict-Transport-Security"),
        None
    );
    tls.secure = true;
    assert_eq!(
        s.handle(&tls).headers.get("Strict-Transport-Security"),
        Some("max-age=31536000")
    );
    let behind = server_with(|o| o.hsts = true);
    assert!(
        get(&behind, "/api/lantern/v1/apps", &[])
            .headers
            .get("Strict-Transport-Security")
            .is_some()
    );
}

#[test]
fn options_that_break_the_specification_are_refused() {
    let library = || -> Arc<dyn Library> { Arc::new(demo::library(Arc::new(Counter)).unwrap()) };
    let make = |tune: &dyn Fn(&mut Options)| {
        let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
        tune(&mut options);
        Server::new(library(), options).err().map(|e| e.to_string())
    };
    assert!(make(&|_| {}).is_none());
    assert!(make(&|o| o.uid = "3D5C7E1A-0B2F-4C6D-9E8A-1F2B3C4D5E6F".to_owned()).is_some());
    assert!(
        make(&|o| o.uid = "3d5c7e1a-0b2f-1c6d-9e8a-1f2b3c4d5e6f".to_owned()).is_some(),
        "version 1"
    );
    assert!(make(&|o| o.name.clear()).is_some());
    assert!(make(&|o| o.base = "api/lantern".to_owned()).is_some());
    assert!(make(&|o| o.base = "/api/lantern/".to_owned()).is_some());
    assert!(make(&|o| o.page_limit = 1001).is_some());
    assert!(make(&|o| o.hsts_max_age = 3600).is_some());
    assert!(make(&|o| o.cors_origins = vec!["https://x.example.org/path".to_owned()]).is_some());
    assert!(make(&|o| o.platforms = Some(vec!["Bad Name".to_owned()])).is_some());
}

struct Failing;
impl Library for Failing {
    fn apps(
        &self,
    ) -> std::result::Result<Vec<lantern_protocol::generated::models::App>, LibraryError> {
        Err(LibraryError::Other("the disk is gone".into()))
    }
    fn file(&self, _: &str) -> std::result::Result<File, LibraryError> {
        Err(Problem::unavailable("Scanning; try again.", 30).into())
    }
}

#[test]
fn a_library_that_fails_is_a_500_and_one_that_says_so_is_what_it_says() {
    let told = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&told);
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.on_error = Some(Arc::new(move |_, message| {
        sink.lock().unwrap().push(message.to_owned());
    }));
    let s = Server::new(Arc::new(Failing), options).unwrap();
    let apps = get(&s, "/api/lantern/v1/apps", &[]);
    assert_eq!(apps.status, 500);
    let problem = json_of(apps);
    assert_eq!(problem["code"], "internal");
    assert!(
        !problem.to_string().contains("disk"),
        "the failure is the server's own"
    );
    assert_eq!(told.lock().unwrap().as_slice(), ["the disk is gone"]);
    let file = get(&s, "/api/lantern/v1/files/x", &[]);
    assert_eq!(file.status, 503);
    assert_eq!(file.headers.get("Retry-After"), Some("30"));
}

#[test]
fn the_platforms_can_be_fixed() {
    let s = server_with(|o| {
        o.platforms = Some(vec![
            "switch".to_owned(),
            "ps4".to_owned(),
            "switch".to_owned(),
        ]);
    });
    let hello: Handshake =
        serde_json::from_slice(&get(&s, "/.well-known/lantern", &[]).into_bytes().unwrap())
            .unwrap();
    assert_eq!(hello.platforms, ["ps4", "switch"]);
}

/// A transport that hands the client's requests to the server, in memory.
struct InMemory(Server);

impl Transport for InMemory {
    fn send(&self, request: &ClientRequest, _timeout: Duration) -> Result<Response> {
        let url = url::Url::parse(&request.url).unwrap();
        let mut headers = Headers::new();
        for (name, value) in request.headers.iter() {
            headers.add(name, value);
        }
        let reply = self.0.handle(&Request {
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
fn the_client_reads_and_downloads_from_the_server() {
    let mut client = Client::new(
        "https://shelf.example.org",
        InMemory(server()),
        ClientOptions::new(Arc::new(Counter)),
    )
    .unwrap();
    let hello = client.handshake().unwrap();
    assert_eq!(hello.name, "Demo shelf");
    assert!(client.offers("library").unwrap());
    assert!(!client.offers("saves").unwrap());
    let apps = client
        .all_apps(&AppsOptions {
            platform: Some("switch".to_owned()),
            page_size: Some(4),
            ..AppsOptions::default()
        })
        .unwrap();
    assert_eq!(apps.len(), 10);
    let game = apps
        .iter()
        .find(|a| a.name.as_deref() == Some("Lumen Drift") && a.r#type == "base")
        .unwrap();
    let mut sink = MemorySink::default();
    client.download_app(game, &mut sink).unwrap();
    assert_eq!(sink.bytes(), demo::blob("0100AB1200010000v0", 5000));
    let page = client
        .missing(
            &[("0100AB1200010000".to_owned(), 0)],
            &["update"],
            &MissingOptions {
                platform: Some("switch".to_owned()),
                ..MissingOptions::default()
            },
        )
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].version_code, 131_072);
}
