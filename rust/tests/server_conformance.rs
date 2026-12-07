//! The specification's conformance suite (`spec/conformance/run.py`) against
//! the demo server over loopback, twice: as a library served to everyone, and
//! as a private one that pairs, with the token and the key of a device the test
//! pairs and approves (SPEC.md § 5). The whole of it passes, nothing the server
//! offers is skipped, and the levels reached are [`LEVELS`].
//!
//! It needs a Python with `jsonschema` and `referencing`
//! (`spec/tools/requirements.txt`): `LANTERN_PYTHON` names it, and the test is
//! skipped without it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::assigning_clones,
    clippy::format_push_string,
    clippy::regex_creation_in_loops
)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::mdns::Responder;
use lantern_protocol::server::static_export::{
    FolderSink, StaticExportOptions, export_static_library,
};
use lantern_protocol::server::{
    AccountInfo, Auth, Discovery, EventOptions, MemoryAccounts, MemoryRequests, MemorySaves,
    MemorySync, MemoryTokens, Options, PeersOptions, SaveOptions, Server,
};
use lantern_protocol::signatures::{DeviceKey, new_nonce};
use regex::Regex;

/// The conformance levels the demo server reaches (SPEC.md § 17), to a caller with a
/// token that may use saves, requests and the administration: `tools/site_data.py` reads
/// them from here for the site. Anonymously, it reaches [`ANONYMOUS_LEVELS`].
#[rustfmt::skip]
const LEVELS: &str = "Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas";

/// The levels reached without a token.
const ANONYMOUS_LEVELS: &str = "Lantern Core +titles +homebrew +cheats +peers +deltas";

/// The checks of what the server offers: each must pass, not be skipped.
const REQUIRED: &[&str] = &[
    "handshake.well-known",
    "handshake.v1",
    "handshake.anonymous",
    "handshake.platforms",
    "auth.unknown-token",
    "auth.unknown-handshake",
    "auth.basic-refused",
    "apps.first-page",
    "apps.pages.name",
    "apps.pages.added",
    "apps.pages.release",
    "apps.sha256",
    "apps.platforms",
    "apps.page-size",
    "apps.bad-cursor",
    "apps.filters",
    "apps.etag",
    "apps.search",
    "apps.empty",
    "apps.format",
    "platforms.filter",
    "platforms.query",
    "platforms.unknown",
    "platforms.bad-name",
    "missing.no-platform",
    "missing.installed",
    "missing.up-to-date",
    "missing.base",
    "missing.malformed",
    "missing.formats",
    "missing.satisfies",
    "missing.arrays",
    "missing.includes",
    "files.whole",
    "files.ranges",
    "files.unsatisfiable",
    "files.unknown",
    "files.if-range",
    "compression.etag",
    "compression.files",
    "caching.not-modified",
    "cors.preflight",
    "cors.max-age",
    "cors.responses",
    "cors.other-origin",
    "cors.credentials",
    "routes.paths",
    "routes.head",
    "routes.content-type",
    "routes.query-twice",
    "routes.query-lenient",
    "values.i-json-refused",
    "schema.refused.library",
    "errors.unknown-route",
    "errors.problem",
    "errors.never-200",
    "discovery.reply",
    "discovery.rate",
    "platforms.web",
    "budget.cold-start",
    "titles.known",
    "titles.unknown",
    "titles.bulk",
    "titles.bulk-limit",
    "titles.images",
    "titles.changes",
    "homebrew.entries",
    "homebrew.pages",
    "homebrew.filters",
    "homebrew.packages",
    "homebrew.manifests",
    "homebrew.updates",
    "cheats.sets",
    "cheats.text",
    "peers.handshake",
    "peers.grant",
    "deltas.index",
    "deltas.cut",
    "deltas.route",
    "deltas.update",
    "values.hex-case",
];

/// What the suite checks besides those, on a server that pairs and takes a token.
const REQUIRED_WITH_TOKEN: &[&str] = &[
    "handshake.auth",
    "handshake.account",
    "auth.unknown-token",
    "auth.unknown-handshake",
    "auth.basic-refused",
    "auth.missing",
    "auth.tokens",
    "pairing.offered",
    "pairing.code",
    "pairing.verify-complete",
    "pairing.waiting",
    "pairing.slow-down",
    "pairing.unknown",
    "pairing.key",
    "pairing.after-slow-down",
    "pairing.rate-limit",
    "signatures.unsigned",
    "signatures.invalid",
    "signatures.stale",
    "signatures.replayed",
    "signatures.digest",
    "signatures.accept-signature",
    "caching.private",
    "discovery.dns-sd",
    "discovery.reply",
    "apps.first-page",
    "saves.limits",
    "saves.list",
    "saves.no-platform",
    "saves.upload",
    "saves.read",
    "saves.upload-digest",
    "saves.upload-too-large",
    "saves.single",
    "saves.cleanup",
    "e2e.upload",
    "requests.list",
    "requests.create",
    "requests.delete",
    "admin.refused",
    "admin.users",
    "admin.pairings",
    "admin.rating-cap",
    "admin.refuse",
    "admin.devices",
    "admin.invitations",
    "admin.requests",
    "admin.users-write",
    "admin.users-delete",
    "sync.overview",
    "sync.write",
    "sync.future",
    "sync.if-match",
    "sync.generation",
    "sync.installed",
    "sync.malformed",
    "sync.limits",
    "invitations.rate-limit",
    "schema.refused.saves",
    "schema.refused.requests",
];

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        use std::sync::atomic::{AtomicU8, Ordering};
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = n.wrapping_add(u8::try_from(i % 251).unwrap());
        }
    }
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.trim_end().lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

fn options() -> Options {
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.motd = "A fictional library, for tests.".to_owned();
    options.cors_origins = vec![demo::ORIGIN.to_owned()];
    // The grant key is one of its own, never a device's.
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    options.peers = Some(PeersOptions::new(DeviceKey::from_seed(seed)));
    options
}

fn demo_server(options: Options) -> Arc<Server> {
    Arc::new(
        Server::new(
            Arc::new(demo::library_with(Arc::new(Counter), true).unwrap()),
            options,
        )
        .unwrap(),
    )
}

/// Serves `server` over loopback, with the callers' addresses, and gives the port.
fn serve(server: &Arc<Server>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = router(Arc::clone(server), false);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
    });
    port
}

/// Answers LAN discovery on a UDP port of its own, and gives it.
fn discover(server: &Arc<Server>, port: u16) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = socket.local_addr().unwrap().port();
    let discovery = Discovery::new(Arc::clone(server), port);
    std::thread::spawn(move || {
        let _ = discovery.serve(&socket);
    });
    udp
}

/// Runs the suite with `args` and checks what it reports: no failure, the
/// `required` checks passed, the levels reached.
fn run_suite(args: &[String], port: u16, required: &[&str], levels: &str) {
    let python = std::env::var("LANTERN_PYTHON").unwrap();
    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/conformance/run.py");
    let output = Command::new(python)
        .arg(&suite)
        .arg(format!("http://127.0.0.1:{port}/"))
        .args(["--origin", demo::ORIGIN])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the suite:\n{}", tail(&report, 60));
    eprintln!("{}", tail(&report, 20));
    let count = Regex::new(r"(\d+) passed, (\d+) failed")
        .unwrap()
        .captures(&report)
        .unwrap_or_else(|| panic!("no count in:\n{}", tail(&report, 20)));
    assert_eq!(&count[2], "0", "failed checks:\n{}", tail(&report, 60));
    for id in required {
        let passed = Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
        assert!(
            passed.is_match(&report),
            "{id} did not pass:\n{}",
            report
                .lines()
                .filter(|line| line.contains(id))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    let reached = Regex::new(r"(?m)^Levels reached \([^)]*\): (.*)$")
        .unwrap()
        .captures(&report)
        .unwrap_or_else(|| panic!("no levels in:\n{}", tail(&report, 14)));
    assert_eq!(&reached[1], levels, "{}", tail(&report, 14));
}

fn python_available() -> bool {
    if std::env::var("LANTERN_PYTHON").is_err() {
        // A run that lost its Python must not pass by checking nothing
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no conformance suite to run"
        );
        eprintln!("LANTERN_PYTHON is not set: no conformance suite to run");
        return false;
    }
    true
}

#[test]
fn the_suite_passes_against_the_demo_server() {
    if !python_available() {
        return;
    }
    let server = demo_server(options());
    let port = serve(&server);
    let udp = discover(&server, port);
    let args: Vec<String> = [
        "--discover",
        "127.0.0.1",
        "--discover-port",
        &udp.to_string(),
    ]
    .map(str::to_owned)
    .to_vec();
    run_suite(&args, port, REQUIRED, ANONYMOUS_LEVELS);
}

/// One HTTP/1.1 exchange over loopback, for the test to pair a device.
fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(b"\r\n").unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = String::from_utf8_lossy(&raw[..split])
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

#[test]
fn the_suite_passes_with_a_token_and_its_key_on_a_server_that_pairs() {
    if !python_available() {
        return;
    }
    let accounts = Arc::new(MemoryAccounts::new());
    accounts.insert(AccountInfo::new(
        "lea",
        &[
            "library",
            "saves",
            "requests",
            "admin",
            "sync.read",
            "sync.write",
        ],
    ));
    let mut auth = Auth::new(
        Arc::clone(&accounts) as _,
        Arc::new(MemoryTokens::new()),
        Arc::new(Counter),
    )
    .with_admin(accounts);
    auth.public = false;
    let mut options = options();
    options.auth = Some(auth);
    options.saves = Some(SaveOptions::new(Arc::new(MemorySaves::new())));
    options.requests = Some(Arc::new(MemoryRequests::new()));
    options.events = Some(EventOptions::new(&Counter));
    options.sync = Some(Arc::new(MemorySync::new()));
    let server = demo_server(options);
    let port = serve(&server);
    let udp = discover(&server, port);

    // A device pairs with a key; the server's side approves; the device collects its token.
    let mut seed = [0u8; 32];
    Counter.fill(&mut seed);
    let key = DeviceKey::from_seed(seed);
    let body = serde_json::to_vec(&serde_json::json!({
        "schema": 1, "device": "Conformance", "scopes": ["library", "saves", "requests", "admin", "sync.read", "sync.write"], "key": key.document()
    }))
    .unwrap();
    let (status, answer) = http(
        port,
        "POST",
        "/api/lantern/v1/pairing",
        &[("Content-Type".to_owned(), "application/json".to_owned())],
        &body,
    );
    assert_eq!(status, 200);
    let code: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    let waiting = server.pairings();
    assert_eq!(waiting.len(), 1);
    server
        .approve_pairing(&waiting[0].id, "lea", None, None)
        .unwrap();
    let poll = code["poll"].as_str().unwrap();
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut nonce = [0u8; 16];
    Counter.fill(&mut nonce);
    let signed = key
        .sign_request(
            "GET",
            &format!("http://127.0.0.1:{port}{poll}"),
            None,
            &[],
            created,
            &new_nonce(nonce),
        )
        .unwrap();
    let (status, answer) = http(
        port,
        "GET",
        poll,
        &[
            ("Signature-Input".to_owned(), signed.signature_input),
            ("Signature".to_owned(), signed.signature),
        ],
        &[],
    );
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    let token: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    let token = token["token"].as_str().unwrap().to_owned();
    let seed_file = std::env::temp_dir().join(format!("lantern-rust-seed-{port}"));
    std::fs::write(&seed_file, key.seed_base64()).unwrap();

    let responder = Responder::for_server(&server, port);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dns = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let _ = responder.serve(&socket, Some(&["127.0.0.1".parse().unwrap()]));
    });

    let args: Vec<String> = [
        "--admin-writes",
        "--token",
        &token,
        "--key",
        seed_file.to_str().unwrap(),
        "--discover",
        "127.0.0.1",
        "--discover-port",
        &udp.to_string(),
        "--dns-sd",
        &format!("127.0.0.1:{dns}"),
    ]
    .map(str::to_owned)
    .to_vec();
    run_suite(&args, port, REQUIRED_WITH_TOKEN, LEVELS);
    std::fs::remove_file(seed_file).unwrap();
}

/// The static library the generator writes from the demo library, read by the suite's `--static`
/// (SPEC.md § 21): its handshake, pages, titles, homebrew with their manifests, cheat sets, paths,
/// files and chunk indexes.
#[test]
fn the_suite_passes_over_the_static_library_the_generator_writes() {
    if !python_available() {
        return;
    }
    let library = demo::library_with(Arc::new(Counter), true).unwrap();
    for page_size in [100, 2] {
        let root = std::env::temp_dir().join(format!(
            "lantern-rust-static-{}-{page_size}",
            std::process::id()
        ));
        let mut sink = FolderSink::new(&root).unwrap();
        let mut options = StaticExportOptions::new(demo::UID, "Demo shelf", "2026-12-04T10:00:00Z");
        options.page_size = page_size;
        export_static_library(&library, &mut sink, &options).unwrap();
        let python = std::env::var("LANTERN_PYTHON").unwrap();
        let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/conformance/run.py");
        let output = Command::new(python)
            .arg(&suite)
            .arg("--static")
            .arg(&root)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.status.success(), "the suite:\n{}", tail(&report, 60));
        eprintln!("{}", tail(&report, 12));
        let count = Regex::new(r"(\d+) passed, (\d+) failed")
            .unwrap()
            .captures(&report)
            .unwrap_or_else(|| panic!("no count in:\n{}", tail(&report, 20)));
        assert_eq!(&count[2], "0", "failed checks:\n{}", tail(&report, 60));
        assert!(
            report.contains("Levels reached (SPEC.md § 17, draft 0.11): Lantern Static\n"),
            "{}",
            tail(&report, 6)
        );
        for id in STATIC_REQUIRED {
            let passed =
                Regex::new(&format!(r"(?m)^PASS\s+§ \S+\s+{}\s", regex::escape(id))).unwrap();
            assert!(
                passed.is_match(&report),
                "{id} did not pass (pages of {page_size}):\n{}",
                tail(&report, 40)
            );
        }
    }
}

/// What the suite checks of a static library that holds the demo's families and chunk indexes.
const STATIC_REQUIRED: &[&str] = &[
    "static.handshake",
    "static.pages.apps",
    "static.pages.titles",
    "static.pages.homebrew",
    "static.homebrew",
    "static.cheats",
    "static.paths",
    "static.files",
    "static.manifests",
    "static.limits",
    "static.chunks",
];
