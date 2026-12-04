//! The specification's conformance suite (`spec/conformance/run.py`) against
//! the demo server, anonymously, over loopback: the whole of it passes, nothing
//! the server offers is skipped, and the levels reached are [`LEVELS`].
//!
//! It needs a Python with `jsonschema` and `referencing`
//! (`spec/tools/requirements.txt`): `LANTERN_PYTHON` names it, and the test is
//! skipped without it.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

mod common;

use std::net::{TcpListener, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::server::axum_adapter::router;
use lantern_protocol::server::{Discovery, Options, Server};
use regex::Regex;

/// The conformance levels the demo server reaches (SPEC.md § 17): `tools/site_data.py`
/// reads them from here for the site.
const LEVELS: &str = "Lantern Core";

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

#[test]
fn the_suite_passes_against_the_demo_server() {
    let Ok(python) = std::env::var("LANTERN_PYTHON") else {
        eprintln!("LANTERN_PYTHON is not set: no conformance suite to run");
        return;
    };
    let suite = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spec/conformance/run.py");
    let mut options = Options::new(demo::UID, "Demo shelf", &Counter);
    options.base = demo::BASE.to_owned();
    options.motd = "A fictional library, for tests.".to_owned();
    options.cors_origins = vec![demo::ORIGIN.to_owned()];
    let server = Arc::new(
        Server::new(Arc::new(demo::library(Arc::new(Counter)).unwrap()), options).unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = router(Arc::clone(&server), false);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });

    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let discovery_port = socket.local_addr().unwrap().port();
    let discovery = Discovery::new(Arc::clone(&server), port);
    std::thread::spawn(move || {
        let _ = discovery.serve(&socket);
    });

    let output = Command::new(python)
        .arg(&suite)
        .arg(format!("http://127.0.0.1:{port}/"))
        .args(["--origin", demo::ORIGIN, "--discover", "127.0.0.1"])
        .args(["--discover-port", &discovery_port.to_string()])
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
    for id in REQUIRED {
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
    let levels = Regex::new(r"(?m)^Levels reached \([^)]*\): (.*)$")
        .unwrap()
        .captures(&report)
        .unwrap_or_else(|| panic!("no levels in:\n{}", tail(&report, 14)));
    assert_eq!(&levels[1], LEVELS, "{}", tail(&report, 14));
}
