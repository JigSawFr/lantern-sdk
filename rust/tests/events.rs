//! Events (SPEC.md § 18) on the client's side: the Server-Sent Events parser
//! and its bounds, the rules a reader keeps, the stream's reconnections
//! (retry, `Last-Event-ID`, 410, 429, shutdown) and the long poll, against a
//! scripted server.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::collections::VecDeque;
use std::io::{self, Cursor, Read};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::client::{Client, ClientOptions, Entropy, EventsOptions};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::events::{Backoff, RawEvent, SseParser, event_of, read_event, read_timeout};
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};

const URL: &str = "https://shelf.example.org";

// The parser.

fn parse(data: &[u8], parser: &mut SseParser) -> Vec<RawEvent> {
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        // As a network would cut it.
        out.extend(parser.feed(chunk).unwrap());
    }
    out
}

#[test]
fn the_parser_reads_the_whatwg_form() {
    let raw = b"\xef\xbb\xbfretry: 5000\r\n\r\n\
        id: s_1\nevent: ready\ndata: {\"schema\":1}\n\n\
        : heartbeat\n\n\
        id: s_2\revent: request\rdata:{\"schema\":1,\rdata: \"id\":\"r_7\"}\r\r\
        data: no event type\n\n\
        id\nevent: sync\ndata: {}\n\n";
    let mut p = SseParser::new();
    let events = parse(raw, &mut p);
    assert_eq!(p.retry(), Some(5000));
    let kinds: Vec<_> = events
        .iter()
        .map(|e| (e.event.as_str(), e.id.as_deref()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("ready", Some("s_1")),
            ("request", Some("s_2")),
            ("message", Some("s_2")),
            ("sync", None),
        ]
    );
    assert_eq!(events[1].data, "{\"schema\":1,\n\"id\":\"r_7\"}");
    assert!(p.seen() > 8, "comments and blank lines are signs of life");
}

#[test]
fn ids_with_nul_and_retry_not_digits_are_ignored() {
    let mut p = SseParser::new();
    let events = parse(b"retry: soon\nid: a\x00b\nid: s_9\ndata: x\n\n", &mut p);
    assert_eq!(p.retry(), None);
    assert_eq!(events[0].id.as_deref(), Some("s_9"));
}

#[test]
fn the_bounds() {
    let mut line = SseParser::with_limits(100, 4096);
    let mut long = b"data: ".to_vec();
    long.extend(vec![b'x'; 200]);
    assert!(
        matches!(line.feed(&long), Err(Error::Document { message, .. }) if message.contains("line"))
    );
    assert!(
        line.feed(b"\n\n").is_err(),
        "a refused stream stays refused"
    );

    let mut big = b"data: ".to_vec();
    big.extend(vec![b'x'; 3000]);
    big.extend(b"\ndata: ");
    big.extend(vec![b'x'; 3000]);
    big.extend(b"\n\n");
    let mut data = SseParser::new();
    let mut failed = None;
    for chunk in big.chunks(500) {
        if let Err(e) = data.feed(chunk) {
            failed = Some(e);
            break;
        }
    }
    assert!(matches!(failed, Some(Error::Document { message, .. }) if message.contains("data")));

    assert!(matches!(
        SseParser::new().feed(b"data: \xff\n"),
        Err(Error::Document { message, .. }) if message.contains("UTF-8")
    ));
    let mut exact = b"data: ".to_vec();
    exact.extend(vec![b'x'; 4096]);
    exact.extend(b"\n\n");
    let mut ok = SseParser::new();
    assert_eq!(parse(&exact, &mut ok).len(), 1, "4 KiB is the bound itself");
}

#[test]
fn the_events_before_a_bound_broken_come_first() {
    let mut p = SseParser::new();
    let mut input = b"id: s_1\nevent: ready\ndata: {\"schema\":1}\n\ndata: ".to_vec();
    input.extend(vec![b'x'; 5000]);
    let out = p.feed(&input).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].event, "ready");
    assert!(p.failed());
    assert!(p.feed(b"\n\n").is_err());
}

fn raw(event: &str, data: &str) -> RawEvent {
    RawEvent {
        event: event.to_owned(),
        data: data.to_owned(),
        id: Some("s_1".to_owned()),
    }
}

#[test]
fn what_a_reader_skips() {
    assert!(read_event(&raw("ready", "{\"schema\":1}")).is_some());
    assert!(read_event(&raw("x-unknown", "{\"schema\":1}")).is_none()); // L-18.1-5
    assert!(read_event(&raw("request", "{\"schema\":2,\"id\":\"r\"}")).is_none()); // newer
    assert!(read_event(&raw("request", "not json")).is_none());
    assert!(read_event(&raw("request", "{\"id\":\"r\"}")).is_none()); // no schema
    assert!(read_event(&raw("request", "{\"schema\":0}")).is_none());
    assert!(read_event(&raw("request", "{\"schema\":true}")).is_none());
    assert!(read_event(&raw("request", "[1]")).is_none());
    let later = json!({"schema": 1, "collection": "wishes", "rev": 3, "x-later": true});
    let kept = event_of(Some("s_1".to_owned()), "sync", later).unwrap();
    assert_eq!(kept.data["x-later"], json!(true), "unknown fields are kept");
}

#[test]
fn backoff_and_timeout() {
    let mut b = Backoff::new(60.0);
    let waits: Vec<f64> = (0..8).map(|_| b.next(5000, 1.0)).collect();
    assert!((waits[0] - 5.0).abs() < f64::EPSILON);
    assert!(waits.iter().all(|w| *w >= 5.0 && *w <= 60.0));
    assert!(waits[3] > waits[1]);
    b.reset();
    assert!((b.next(5000, 0.0) - 5.0).abs() < f64::EPSILON);
    assert!((read_timeout(Some(15)) - 35.0).abs() < f64::EPSILON);
    assert!((read_timeout(None) - 125.0).abs() < f64::EPSILON);
}

// The stream.

/// A body that gives a few bytes at a time, as a network would.
struct Slow(Cursor<Vec<u8>>);

impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(7);
        self.0.read(&mut buf[..n])
    }
}

struct Zero;
impl Entropy for Zero {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.fill(0);
    }
}

type Answer = (u16, Vec<(&'static str, String)>, Vec<u8>);

#[derive(Clone)]
struct Server {
    streams: Arc<Mutex<VecDeque<Answer>>>,
    opened: Arc<Mutex<Vec<Request>>>,
    poll: Arc<Mutex<Option<Value>>>,
}

impl Server {
    fn new(streams: Vec<Answer>) -> Self {
        Self {
            streams: Arc::new(Mutex::new(streams.into())),
            opened: Arc::new(Mutex::new(Vec::new())),
            poll: Arc::new(Mutex::new(None)),
        }
    }
    fn opened(&self) -> Vec<Request> {
        self.opened.lock().unwrap().clone()
    }
}

fn handshake() -> Value {
    let mut hello: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../spec/examples/v1/handshake.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap(),
    )
    .unwrap();
    hello["limits"]["heartbeat"] = json!(5);
    hello
}

#[allow(clippy::unnecessary_wraps)]
fn response(status: u16, headers: &[(&str, String)], body: Vec<u8>) -> Result<Response> {
    let mut h = Headers::new();
    for (k, v) in headers {
        h.set(k, v.clone());
    }
    Ok(Response {
        status,
        headers: h,
        spki: None,
        body: Box::new(Slow(Cursor::new(body))),
    })
}

impl Transport for Server {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        if request.url.ends_with("/.well-known/lantern") {
            return response(
                200,
                &[("Content-Type", "application/json".to_owned())],
                handshake().to_string().into_bytes(),
            );
        }
        if request.url.contains("/v1/changes") {
            self.opened.lock().unwrap().push(request.clone());
            let doc = self.poll.lock().unwrap().clone().unwrap();
            return response(
                200,
                &[("Content-Type", "application/json".to_owned())],
                doc.to_string().into_bytes(),
            );
        }
        assert!(request.url.contains("/v1/events"), "{}", request.url);
        self.opened.lock().unwrap().push(request.clone());
        let next = self.streams.lock().unwrap().pop_front();
        match next {
            Some((status, headers, body)) => response(status, &headers, body),
            None => response(
                503,
                &[
                    ("Content-Type", "application/problem+json".to_owned()),
                    ("Retry-After", "1".to_owned()),
                ],
                b"{}".to_vec(),
            ),
        }
    }
}

fn client(server: &Server) -> Client<Server> {
    let mut o = ClientOptions::new(Arc::new(Zero));
    o.clock = Arc::new(|| 0.0);
    let mut client = Client::new(URL, server.clone(), o).unwrap();
    client.set_token(Some("et_t"), None).unwrap();
    client
}

fn sse(events: &[(&str, &str, Value)], retry: u32) -> Vec<u8> {
    let mut out = format!("retry: {retry}\n\n").into_bytes();
    for (id, kind, data) in events {
        out.extend(format!("id: {id}\nevent: {kind}\ndata: {data}\n\n").into_bytes());
    }
    out
}

fn stream_ok(body: Vec<u8>) -> Answer {
    (
        200,
        vec![("Content-Type", "text/event-stream".to_owned())],
        body,
    )
}

fn problem(status: u16, code: &str, retry_after: Option<&str>) -> Answer {
    let mut headers = vec![("Content-Type", "application/problem+json".to_owned())];
    if let Some(after) = retry_after {
        headers.push(("Retry-After", after.to_owned()));
    }
    (
        status,
        headers,
        json!({"status": status, "code": code})
            .to_string()
            .into_bytes(),
    )
}

fn napping() -> (EventsOptions, Arc<Mutex<Vec<f64>>>) {
    let waits = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&waits);
    let options = EventsOptions {
        sleep: Arc::new(move |d| seen.lock().unwrap().push(d.as_secs_f64())),
        ..EventsOptions::default()
    };
    (options, waits)
}

#[test]
fn a_stream_resumes_with_last_event_id() {
    let server = Server::new(vec![
        stream_ok(sse(
            &[
                ("s_1", "ready", json!({"schema": 1})),
                (
                    "s_2",
                    "request",
                    json!({"schema": 1, "id": "r_1", "status": "done"}),
                ),
            ],
            2000,
        )),
        stream_ok(sse(
            &[
                ("s_2", "ready", json!({"schema": 1})),
                ("s_3", "x-later", json!({"schema": 1})),
                (
                    "s_4",
                    "sync",
                    json!({"schema": 1, "collection": "wishes", "rev": 2}),
                ),
            ],
            2000,
        )),
    ]);
    let mut c = client(&server);
    let (options, waits) = napping();
    let mut stream = c.events(options);
    let got: Vec<_> = (0..4).map(|_| stream.next().unwrap().unwrap()).collect();
    let seen: Vec<_> = got
        .iter()
        .map(|e| (e.event.as_str(), e.id.as_deref().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            ("ready", "s_1"),
            ("request", "s_2"),
            ("ready", "s_2"),
            ("sync", "s_4")
        ]
    );
    assert_eq!(stream.last_id(), Some("s_4"));
    assert_eq!(stream.retry(), 2000);
    stream.close();
    assert!(stream.next().is_none());
    let opened = server.opened();
    assert!(!opened[0].headers.contains("Last-Event-ID"));
    assert_eq!(opened[1].headers.get("Last-Event-ID"), Some("s_2"));
    assert_eq!(opened[0].headers.get("Accept"), Some("text/event-stream"));
    assert_eq!(opened[0].headers.get("Authorization"), Some("Bearer et_t"));
    assert_eq!(
        *waits.lock().unwrap(),
        [2.0],
        "the server's retry at least (L-18.1-9)"
    );
}

#[test]
fn gone_slow_down_and_shutdown() {
    let server = Server::new(vec![
        problem(429, "slow_down", Some("7")),
        stream_ok(sse(
            &[
                ("s_5", "ready", json!({"schema": 1})),
                ("s_6", "shutdown", json!({"schema": 1, "retry": 30})),
            ],
            2000,
        )),
        problem(410, "gone", None),
        stream_ok(sse(&[("s_9", "ready", json!({"schema": 1}))], 2000)),
    ]);
    let mut c = client(&server);
    let (mut options, waits) = napping();
    options.since = Some("s_4".to_owned());
    let mut stream = c.events(options);
    assert_eq!(stream.next().unwrap().unwrap().event, "ready");
    assert_eq!(stream.next().unwrap().unwrap().event, "shutdown");
    match stream.next().unwrap() {
        Err(Error::Problem(p)) => assert_eq!(p.kind, ProblemKind::Gone),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        stream.last_id(),
        None,
        "the next connection starts from now (§ 18.1)"
    );
    assert_eq!(stream.next().unwrap().unwrap().id.as_deref(), Some("s_9"));
    stream.close();
    let waits = waits.lock().unwrap().clone();
    assert!(waits[0] >= 7.0, "Retry-After: {waits:?}");
    assert!(waits[1] >= 30.0, "shutdown's retry: {waits:?}");
    let resumed: Vec<_> = server
        .opened()
        .iter()
        .map(|r| r.headers.get("Last-Event-ID").map(str::to_owned))
        .collect();
    assert_eq!(
        resumed,
        [
            Some("s_4".to_owned()),
            Some("s_4".to_owned()),
            Some("s_6".to_owned()),
            None
        ]
    );
}

#[test]
fn refusals_are_raised_and_a_stream_without_reconnect_ends() {
    let forbidden = Server::new(vec![problem(403, "forbidden", None)]);
    let mut c = client(&forbidden);
    let mut stream = c.events(EventsOptions::default());
    assert!(matches!(
        stream.next(),
        Some(Err(Error::Problem(p))) if p.kind == ProblemKind::Forbidden
    ));

    let once = Server::new(vec![stream_ok(sse(
        &[("s_1", "ready", json!({"schema": 1}))],
        1000,
    ))]);
    let mut c = client(&once);
    let events: Vec<_> = c
        .events(EventsOptions {
            reconnect: false,
            ..EventsOptions::default()
        })
        .map(|e| e.unwrap().event)
        .collect();
    assert_eq!(events, ["ready"]);

    let json_answer = Server::new(vec![(
        200,
        vec![("Content-Type", "application/json".to_owned())],
        b"{}".to_vec(),
    )]);
    let mut c = client(&json_answer);
    assert!(matches!(
        c.events(EventsOptions::default()).next(),
        Some(Err(Error::UnexpectedResponse { .. }))
    ));
}

#[test]
fn a_server_failure_is_waited_out_when_the_stream_reconnects() {
    let server = Server::new(vec![
        problem(503, "unavailable", Some("3")),
        stream_ok(sse(&[("s_1", "ready", json!({"schema": 1}))], 1000)),
    ]);
    let mut c = client(&server);
    let (options, waits) = napping();
    let mut stream = c.events(options);
    assert_eq!(stream.next().unwrap().unwrap().event, "ready");
    assert!(waits.lock().unwrap()[0] >= 3.0);
}

#[test]
fn an_oversized_event_closes_the_stream() {
    let mut big = b"retry: 1000\n\nid: s_1\nevent: library\ndata: ".to_vec();
    big.extend(vec![b'x'; 9000]);
    big.extend(b"\n\n");
    let server = Server::new(vec![stream_ok(big)]);
    let mut c = client(&server);
    let mut stream = c.events(EventsOptions::default());
    assert!(matches!(stream.next(), Some(Err(Error::Document { .. }))));
    assert!(stream.next().is_none());
}

#[test]
fn a_stream_is_ended_from_another_thread() {
    let server = Server::new(vec![stream_ok(sse(
        &[("s_1", "ready", json!({"schema": 1}))],
        1000,
    ))]);
    let mut c = client(&server);
    let mut stream = c.events(EventsOptions::default());
    let stop = stream.stop_handle();
    assert_eq!(stream.next().unwrap().unwrap().event, "ready");
    std::thread::spawn(move || stop.stop()).join().unwrap();
    assert!(stream.next().is_none());
}

#[test]
fn the_platform_is_asked_for_in_the_query() {
    let server = Server::new(vec![stream_ok(sse(
        &[("s_1", "ready", json!({"schema": 1}))],
        1000,
    ))]);
    let mut c = client(&server);
    let mut stream = c.events(EventsOptions {
        platform: Some("switch".to_owned()),
        ..EventsOptions::default()
    });
    stream.next().unwrap().unwrap();
    assert!(server.opened()[0].url.ends_with("/events?platform=switch"));
}

// The long poll.

#[test]
fn a_long_poll() {
    let server = Server::new(vec![]);
    *server.poll.lock().unwrap() = Some(json!({
        "schema": 1, "added": [], "removed": [], "since": "s_4",
        "events": [
            {"id": "s_2", "event": "request", "data": {"schema": 1, "id": "r_1", "status": "done"}},
            {"id": "s_3", "event": "x-later", "data": {"schema": 1}},
            {"id": "s_4", "event": "pairing", "data": {"schema": 2}},
            {"id": "s_4", "event": "ready", "data": {"schema": 1}},
        ],
    }));
    let mut c = client(&server);
    let (found, since) = c.poll_events("s_1", 600, None).unwrap();
    let ids: Vec<_> = found.iter().map(|e| e.id.as_deref().unwrap()).collect();
    assert_eq!(ids, ["s_2"]);
    assert_eq!(since, "s_4");
    let url = &server.opened()[0].url;
    assert!(
        url.contains("wait=60"),
        "lowered to limits.wait (§ 18.3): {url}"
    );
    assert!(url.contains("since=s_1"), "{url}");
    assert!(matches!(
        c.wait_changes("", 5, None),
        Err(Error::Document { .. })
    ));
}
