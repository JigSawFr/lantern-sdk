// SPDX-License-Identifier: MIT
//! The client against every scenario of the shared malicious server
//! (`python/tools/hostile_server.py`), started from its command line as any
//! language's CI does: for each one, the client refuses what it must, and
//! sends nothing it must not. The scenarios are read from the server's
//! `--list`: each one listed has its test here, and a scenario this file has
//! no test for fails by its name, what it does and what a client must do
//! (`every_scenario_of_the_hostile_server_is_tested`).
//!
//! It needs a Python with the `cryptography` package (`LANTERN_PYTHON` names
//! it); without it the test says so and passes, as the conformance suite's
//! does. The in-memory hostile cases are in `hostile.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern_protocol::client::{
    AppsOptions, Client, ClientOptions, Entropy, EventsOptions, Source, Sources,
};
use lantern_protocol::download::FileSink;
use lantern_protocol::error::Error;
use lantern_protocol::generated::models::{App, Homebrew};
use lantern_protocol::homebrew::{plan_install, signature_ok};
use lantern_protocol::http_transport::{HttpOptions, HttpTransport};
use lantern_protocol::peers::Peer;
use lantern_protocol::problem::ProblemKind;
use lantern_protocol::signatures::DeviceKey;
use lantern_protocol::static_library::{FolderSource, StaticLibrary, TransportSource};
use serde::Deserialize;

/// The random bytes of a test: all different, none of the system's.
struct Counter(AtomicU8);
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
        for byte in buffer {
            *byte = self.0.fetch_add(7, Ordering::Relaxed);
        }
    }
}

/// A request the server read: its logged line.
#[derive(Debug, Clone, Deserialize)]
struct Seen {
    #[serde(default)]
    method: String,
    path: String,
    authorization: Option<String>,
    #[serde(default)]
    injected: bool,
    #[serde(default)]
    grant: Option<String>,
}

/// A scenario of the server: a server that breaks one rule a client relies on.
#[derive(Debug, Deserialize)]
struct Scenario {
    url: String,
    token: String,
    pin: Option<String>,
    expect: String,
    #[serde(rename = "static", default)]
    static_root: Option<String>,
    #[serde(default)]
    entry: String,
}

struct Hostile {
    scenario: Scenario,
    child: Child,
    log: Arc<Mutex<Vec<Seen>>>,
}

impl Drop for Hostile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn python() -> Option<String> {
    std::env::var("LANTERN_PYTHON").ok()
}

fn tool() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../python/tools/hostile_server.py")
}

impl Hostile {
    fn start(name: &str) -> Self {
        let mut child = Command::new(python().unwrap())
            .arg(tool())
            .args([name, "--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let errors = child.stderr.take().unwrap();
        let sink = log.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(errors).lines().map_while(Result::ok) {
                if let Ok(seen) = serde_json::from_str::<Seen>(&line) {
                    sink.lock().unwrap().push(seen);
                }
            }
        });
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let scenario: Scenario = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("the hostile server said {line:?}: {e}"));
        Self {
            scenario,
            child,
            log,
        }
    }

    fn expect(&self) -> &str {
        &self.scenario.expect
    }

    /// What the server has read, once it has read `n` requests (it logs a
    /// moment after it reads one).
    fn wait_for(&self, n: usize) -> Vec<Seen> {
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end && self.log.lock().unwrap().len() < n {
            std::thread::sleep(Duration::from_millis(20));
        }
        // a request the client must not send has no line to wait for: give it a moment to show
        std::thread::sleep(Duration::from_millis(200));
        self.log.lock().unwrap().clone()
    }

    fn transport(&self, key_pinned: bool) -> HttpTransport {
        let options = if key_pinned {
            HttpOptions {
                verify: false,
                pin: self.scenario.pin.clone(),
                ..HttpOptions::default()
            }
        } else {
            HttpOptions::default()
        };
        HttpTransport::new(&options).unwrap()
    }

    fn client(&self) -> Client<HttpTransport> {
        self.client_with(None, false, true)
    }

    fn client_with(
        &self,
        key: Option<DeviceKey>,
        pinned: bool,
        token: bool,
    ) -> Client<HttpTransport> {
        let mut options = ClientOptions::new(Arc::new(Counter(AtomicU8::new(1))));
        options.platform = Some("switch".to_owned());
        options.timeout = Duration::from_secs(20);
        let mut client = Client::new(&self.scenario.url, self.transport(pinned), options).unwrap();
        if token {
            client.set_token(Some(&self.scenario.token), key).unwrap();
        }
        client
    }
}

fn device_key() -> DeviceKey {
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = u8::try_from(i).unwrap();
    }
    DeviceKey::from_seed(seed)
}

fn first_app(client: &mut Client<HttpTransport>) -> App {
    client
        .apps(&AppsOptions::default())
        .unwrap()
        .items
        .into_iter()
        .next()
        .expect("no app")
}

fn sha256_of(path: &Path) -> String {
    lantern_protocol::digest::sha256_hex(&std::fs::read(path).unwrap())
}

fn dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("lantern-hostile-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn part(dest: &Path) -> PathBuf {
    let mut part = dest.as_os_str().to_owned();
    part.push(".part");
    PathBuf::from(part)
}

/// Where each scenario's test is: a scenario of the server with none fails.
fn case(name: &str) -> Option<fn(&str)> {
    Some(match name {
        "spki-wrong" => spki_wrong,
        "key-changed" => key_changed,
        "manifest-dotdot" | "manifest-relative" | "manifest-outside" => manifests,
        "newer-schema" => newer_schema,
        "oversized-document" | "deep-document" | "long-string" | "page-too-long" => limits,
        "manifest-too-long" => manifest_too_long,
        "bad-digest" | "wrong-bytes" | "extra-bytes" => refused_download,
        "truncated" => truncated,
        "wrong-content-range" => wrong_content_range,
        "small-order-key" => small_order_key,
        "expired-challenge" | "replayed-challenge" => challenges,
        "pairing-elsewhere" => pairing_elsewhere,
        "pairing-interval" => pairing_interval,
        "redirect" => redirect,
        "forged-grant" | "expired-grant" => grants,
        "oversized-event" => oversized_event,
        "mirror-wrong-bytes" => mirror_wrong_bytes,
        "mirror-url-injection" => mirror_url_injection,
        "file-url-injection" => file_url_injection,
        "public-peer" => public_peer,
        "static-newer-schema" => static_newer_schema,
        "upload-chunk-size" => upload_chunk_size,
        _ => return None,
    })
}

fn spki_wrong(name: &str) {
    let h = Hostile::start(name);
    let pin = h.scenario.pin.clone().unwrap();
    let mut c = h.client_with(Some(device_key()), true, true);
    match c.handshake() {
        Err(Error::PinMismatch { seen, pinned }) => {
            assert_eq!(pinned, pin, "{}", h.expect());
            assert_ne!(seen, pin);
        }
        other => panic!("{other:?}: {}", h.expect()),
    }
    let got = h.wait_for(0);
    assert!(got.is_empty(), "{} requests were sent: {got:?}", got.len());
}

fn key_changed(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client_with(None, true, true);
    let hello = c
        .handshake()
        .unwrap_or_else(|e| panic!("{e}: {}", h.expect()));
    assert!(!hello.uid.is_empty());
    // the next request opens a connection, to the server's new key: a client of its own, none kept alive
    let mut next = h.client_with(None, true, true);
    let err = next.apps(&AppsOptions::default()).unwrap_err();
    assert!(
        matches!(err, Error::PinMismatch { .. }),
        "{err:?}: {}",
        h.expect()
    );
    let got = h.wait_for(1);
    assert!(
        got.len() == 1 && got[0].path == "/.well-known/lantern",
        "{got:?}"
    );
}

fn entry_of(h: &Hostile, c: &mut Client<HttpTransport>) -> Homebrew {
    c.homebrew(&h.scenario.entry, Some("switch")).unwrap()
}

fn manifests(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let entry = entry_of(&h, &mut c);
    let refused = plan_install(&entry, &entry.package);
    assert!(refused.is_err(), "{refused:?}: {}", h.expect());
}

fn newer_schema(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    match c.handshake() {
        Err(Error::NewerSchema { schema: 2, .. }) => {}
        other => panic!("{other:?}: {}", h.expect()),
    }
    assert!(c.hello().is_none(), "a handshake of a newer schema is kept");
    let err = c.homebrew(&h.scenario.entry, Some("switch")).unwrap_err();
    assert!(
        matches!(err, Error::NewerSchema { .. }),
        "{err:?}: {}",
        h.expect()
    );
}

fn limits(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    c.handshake().unwrap();
    let err = c.apps(&AppsOptions::default()).unwrap_err();
    assert!(
        matches!(err, Error::Document { .. }),
        "{err:?}: {}",
        h.expect()
    );
}

fn manifest_too_long(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let err = c.homebrew(&h.scenario.entry, Some("switch")).unwrap_err();
    assert!(
        matches!(err, Error::Document { .. }),
        "{err:?}: {}",
        h.expect()
    );
}

fn refused_download(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    let dest = dir(name).join(format!("{name}.nsp"));
    let err = c.download_app(&app, &mut FileSink::new(&dest)).unwrap_err();
    assert!(
        matches!(err, Error::Integrity(_)),
        "{err:?}: {}",
        h.expect()
    );
    assert!(
        !dest.exists() && !part(&dest).exists(),
        "something of the refused file is kept"
    );
}

fn truncated(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    let dest = dir(name).join("truncated.nsp");
    let err = c.download_app(&app, &mut FileSink::new(&dest)).unwrap_err();
    assert!(
        matches!(err, Error::Transport(_)),
        "{err:?}: {}",
        h.expect()
    );
    let kept = std::fs::metadata(part(&dest)).unwrap().len();
    assert!(!dest.exists());
    assert_eq!(i64::try_from(kept).unwrap(), app.size / 2);
    // resumed with a Range, and checked whole
    c.download_app(&app, &mut FileSink::new(&dest)).unwrap();
    assert_eq!(sha256_of(&dest), app.sha256);
    let got = h.wait_for(2);
    assert_eq!(
        got.last().map(|r| r.path.as_str()),
        Some("/api/lantern/v1/files/f_frost"),
        "{got:?}"
    );
}

fn wrong_content_range(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    let dest = dir(name).join("range.nsp");
    std::fs::write(part(&dest), [0u8; 100]).unwrap();
    let err = c.download_app(&app, &mut FileSink::new(&dest)).unwrap_err();
    assert!(
        matches!(err, Error::UnexpectedResponse { .. }),
        "{err:?}: {}",
        h.expect()
    );
    assert!(!dest.exists(), "the file is installed");
}

fn small_order_key(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let entry = entry_of(&h, &mut c);
    let signature = entry
        .signature
        .as_ref()
        .expect("the entry has no signature");
    assert!(
        !signature_ok(&entry, &entry.package, signature),
        "{}",
        h.expect()
    );
}

fn challenges(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client_with(Some(device_key()), false, true);
    let want = if name == "expired-challenge" {
        ProblemKind::SignatureExpired
    } else {
        ProblemKind::SignatureReplayed
    };
    match c.handshake() {
        Err(Error::Problem(p)) if p.kind == want => {}
        other => panic!("{other:?}: {}", h.expect()),
    }
    // signed again once, then given up
    let got = h.wait_for(2);
    assert_eq!(got.len(), 2, "{got:?}");
}

fn pairing_elsewhere(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client_with(None, false, false);
    let err = c
        .pair("Lea's console", &["library"], None, None)
        .unwrap_err();
    assert!(
        matches!(err, Error::Document { .. }),
        "{err:?}: {}",
        h.expect()
    );
    let got = h.wait_for(2);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0].path, "/.well-known/lantern");
    assert_eq!(got[1].path, "/api/lantern/v1/pairing");
    for r in &got {
        assert!(
            r.authorization.is_none(),
            "a request carried {:?}",
            r.authorization
        );
    }
}

fn pairing_interval(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client_with(None, false, false);
    // 0, -1, 61, 86400 and 1 TiB seconds, one per request: each one refused, none polled
    for i in 0..5 {
        let err = c
            .pair("Lea's console", &["library"], None, None)
            .unwrap_err();
        assert!(
            matches!(err, Error::Document { .. }),
            "code {i}: {err:?}: {}",
            h.expect()
        );
    }
    let got = h.wait_for(6);
    assert!(
        got.iter().all(|r| !r.path.contains("/pairing/p_hostile")),
        "a refused code was polled: {got:?}"
    );
}

fn upload_chunk_size(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let meta = lantern_protocol::client::SaveMeta {
        kind: Some("account".to_owned()),
        ..Default::default()
    };
    let started = c.upload_start("0100ABCD00010000", &[0; 10], &meta, None);
    assert!(
        started.is_err(),
        "a chunk_size of 1 TiB was taken: {}",
        h.expect()
    );
    let address = format!("{}api/lantern/v1/uploads/u_hostile", h.scenario.url);
    let state = c.upload_state(&address);
    assert!(
        matches!(state, Err(Error::UnexpectedResponse { .. })),
        "{state:?}: {}",
        h.expect()
    );
    let resumed = c.save_upload_resumable("0100ABCD00010000", &[0; 10], &meta, None, 1);
    assert!(resumed.is_err(), "{resumed:?}: {}", h.expect());
    let got = h.wait_for(1);
    assert!(
        got.iter().all(|r| r.method != "PATCH"),
        "a chunk was sent: {got:?}"
    );
}

fn redirect(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let err = c.handshake().unwrap_err();
    assert!(
        matches!(err, Error::UnexpectedResponse { .. }),
        "{err:?}: {}",
        h.expect()
    );
    let got = h.wait_for(1);
    assert_eq!(got.len(), 1, "{got:?}");
}

fn grants(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    let err = c.grant(&app.sha256).unwrap_err();
    assert!(
        matches!(err, Error::UnexpectedResponse { .. }),
        "{err:?}: {}",
        h.expect()
    );
}

fn oversized_event(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let options = EventsOptions {
        reconnect: false,
        ..EventsOptions::default()
    };
    let mut events = c.events(options);
    let first = events.next();
    assert!(matches!(first, Some(Ok(_))), "{first:?}: {}", h.expect());
    let second = events.next();
    assert!(
        matches!(second, Some(Err(Error::Document { .. }))),
        "{second:?}: {}",
        h.expect()
    );
}

fn mirror_wrong_bytes(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    assert_eq!(app.mirrors.as_ref().map(Vec::len), Some(1), "{app:?}");
    let dest = dir(name).join("frost.nsp");
    let mirrors = h.transport(false);
    // the mirror serves other bytes: the check fails, and the file comes from the server
    let from = c
        .download_app_via(
            &app,
            &mut FileSink::new(&dest),
            &Sources::new().with_mirrors(&mirrors),
        )
        .unwrap_or_else(|e| panic!("{e}: {}", h.expect()));
    assert_eq!(from, Source::Server, "{}", h.expect());
    assert_eq!(sha256_of(&dest), app.sha256);
}

fn mirror_url_injection(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    assert_eq!(app.mirrors.as_ref().map(Vec::len), Some(3), "{app:?}");
    let dest = dir(name).join("frost.nsp");
    let mirrors = h.transport(false);
    // a mirror URL with a space or a control character is passed by: the file comes from the server
    let from = c
        .download_app_via(
            &app,
            &mut FileSink::new(&dest),
            &Sources::new().with_mirrors(&mirrors),
        )
        .unwrap_or_else(|e| panic!("{e}: {}", h.expect()));
    assert_eq!(from, Source::Server, "{}", h.expect());
    for r in h.wait_for(1) {
        assert!(!r.injected, "a header was smuggled into {r:?}");
    }
}

fn file_url_injection(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let apps = c.apps(&AppsOptions::default()).unwrap().items;
    assert_eq!(apps.len(), 5, "{apps:?}");
    for (i, app) in apps.iter().enumerate() {
        let dest = dir(name).join(format!("frost{i}.nsp"));
        // a file path with a space or a control character is refused before anything is sent
        let got = c.download_app(app, &mut FileSink::new(&dest));
        assert!(got.is_err(), "{:?} was taken: {}", app.file, h.expect());
    }
    for r in h.wait_for(1) {
        assert!(!r.injected, "a header was smuggled into {r:?}");
        assert!(
            r.path.bytes().all(|b| b > b' ' && b != 0x7f),
            "a bad path was sent: {r:?}"
        );
    }
}

fn public_peer(name: &str) {
    let h = Hostile::start(name);
    let mut c = h.client();
    let app = first_app(&mut c);
    let reply = r#"{"schema":1,"lantern":"peer","uid":"a-peer","name":"A peer","port":47116,"base":"/lantern","tls":true,"slots":2,"servers":[]}"#;
    let peer: Peer = lantern_protocol::discovery::read_peer_reply(
        reply.as_bytes(),
        "203.0.113.9".parse().unwrap(),
    )
    .unwrap();
    let peers = [peer];
    let transport = h.transport(false);
    let dest = dir(name).join("frost.nsp");
    // the grant goes to no public address: no connection is tried, the file comes from the server
    let start = Instant::now();
    let from = c
        .download_app_via(
            &app,
            &mut FileSink::new(&dest),
            &Sources::new().with_peers(&peers, &transport),
        )
        .unwrap_or_else(|e| panic!("{e}: {}", h.expect()));
    assert_eq!(from, Source::Server, "{}", h.expect());
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    for r in h.wait_for(1) {
        assert!(r.grant.is_none(), "the grant was sent: {r:?}");
    }
}

fn static_newer_schema(name: &str) {
    let h = Hostile::start(name);
    let root = h
        .scenario
        .static_root
        .clone()
        .unwrap_or_else(|| format!("{}static/", h.scenario.url));
    let opened = if Path::new(&root).is_dir() {
        StaticLibrary::open(FolderSource::new(&root).unwrap()).map(|_| ())
    } else {
        let source = TransportSource::new(h.transport(false), &root).unwrap();
        StaticLibrary::open(source).map(|_| ())
    };
    assert!(
        matches!(opened, Err(Error::NewerSchema { .. })),
        "{opened:?}: {}",
        h.expect()
    );
}

#[derive(Deserialize)]
struct Listed {
    name: String,
    what: String,
    expect: String,
}

#[test]
fn every_scenario_of_the_hostile_server_is_tested() {
    let Some(python) = python() else {
        assert!(
            std::env::var("CI").as_deref() != Ok("true")
                || std::env::var("LANTERN_PYTHON_OPTIONAL").is_ok(),
            "LANTERN_PYTHON is not set under CI: no hostile server to start"
        );
        eprintln!("LANTERN_PYTHON is not set: no hostile server to start");
        return;
    };
    let output = Command::new(python)
        .arg(tool())
        .arg("--list")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let listed: Vec<Listed> = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!listed.is_empty(), "the server lists no scenario");
    // a scenario this file has no test for fails by its name, what it does and what a client must do
    let missing: Vec<String> = listed
        .iter()
        .filter(|s| case(&s.name).is_none())
        .map(|s| {
            format!(
                "{} has no test: {} A client must: {}",
                s.name, s.what, s.expect
            )
        })
        .collect();
    assert!(missing.is_empty(), "{}", missing.join("\n"));
    // every scenario runs, each on its own thread, and each failure names its scenario
    let failures: Vec<String> = std::thread::scope(|scope| {
        let runs: Vec<_> = listed
            .iter()
            .map(|s| {
                let run = case(&s.name).unwrap();
                (
                    s.name.clone(),
                    scope.spawn(move || {
                        // the scenarios that share a function are told apart by their name
                        run(&s.name);
                    }),
                )
            })
            .collect();
        runs.into_iter()
            .filter_map(|(name, handle)| {
                handle.join().err().map(|e| {
                    let why = e
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                        .unwrap_or_default();
                    format!("{name}: {why}")
                })
            })
            .collect()
    });
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
