#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::unwrap_used,
    clippy::assigning_clones,
    clippy::type_complexity,
    clippy::too_many_lines
)]

//! A small fictional library: games and an Android app that do not exist, for
//! the server's tests and the conformance runs (`examples/demo.rs`). The bytes
//! of a file are made from its name, so they are the same on each run, and are
//! no real game's.

use std::sync::Arc;

use lantern_protocol::client::Entropy;
use lantern_protocol::generated::models::{App, AppIncludes};
use lantern_protocol::server::MemoryLibrary;
use sha2::{Digest, Sha256};

/// The demo server's `uid`.
pub const UID: &str = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";
/// The path its routes live under.
pub const BASE: &str = "/api/lantern";
/// The origin of the page the conformance suite plays (SPEC.md § 2.5): the demo allows this one.
pub const ORIGIN: &str = "https://app.example.org";

/// `size` bytes, the same on each run, that are no real game's.
pub fn blob(label: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size + 32);
    let mut counter = 0u32;
    while out.len() < size {
        out.extend_from_slice(&Sha256::digest(format!("{label}:{counter}").as_bytes()));
        counter += 1;
    }
    out.truncate(size);
    out
}

fn app(
    name: &str,
    title_id: &str,
    app_id: &str,
    kind: &str,
    code: i64,
    version_name: Option<&str>,
    format: &str,
    added: &str,
) -> App {
    let mut app = App::default();
    app.platform = "switch".to_owned();
    app.title_id = title_id.to_owned();
    app.app_id = app_id.to_owned();
    app.r#type = kind.to_owned();
    app.version_code = code;
    app.name = Some(name.to_owned());
    app.version_name = version_name.map(str::to_owned);
    app.format = format.to_owned();
    app.added = Some(added.to_owned());
    app
}

/// The demo's library: Switch games (a base, two updates and an add-on, a second game, variants
/// that need what a device may lack, a package that includes an update, a name with accents) and
/// an Android app.
pub fn library(entropy: Arc<dyn Entropy>) -> Result<MemoryLibrary, String> {
    let library = MemoryLibrary::new(BASE, entropy);
    // name, title id, app id, type, version code, version name, format, size
    let games: [(&str, &str, &str, &str, i64, &str, &str, usize); 8] = [
        (
            "Lumen Drift",
            "0100AB1200010000",
            "0100AB1200010000",
            "base",
            0,
            "1.0.0",
            "nsp",
            5000,
        ),
        (
            "Lumen Drift",
            "0100AB1200010000",
            "0100AB1200010800",
            "update",
            65536,
            "1.1.0",
            "nsz",
            1200,
        ),
        (
            "Lumen Drift",
            "0100AB1200010000",
            "0100AB1200010800",
            "update",
            131_072,
            "1.2.0",
            "nsz",
            1500,
        ),
        (
            "Lumen Drift: Comet Pack",
            "0100AB1200010000",
            "0100AB1200011001",
            "dlc",
            0,
            "",
            "nsp",
            600,
        ),
        (
            "Copper Moth",
            "0100CD3400020000",
            "0100CD3400020000",
            "base",
            0,
            "1.0.0",
            "xci",
            4000,
        ),
        (
            "Copper Moth",
            "0100CD3400020000",
            "0100CD3400020800",
            "update",
            196_608,
            "1.3.0",
            "nsp",
            900,
        ),
        (
            "Quiet Tide",
            "0100EF5600030000",
            "0100EF5600030000",
            "base",
            0,
            "1.0.0",
            "nsp",
            0,
        ),
        (
            "Éclat du Verger",
            "0100AA7800040000",
            "0100AA7800040000",
            "base",
            0,
            "1.0.0",
            "nsp",
            2500,
        ),
    ];
    for (i, (name, title_id, app_id, kind, code, version_name, format, size)) in
        games.into_iter().enumerate()
    {
        let added = format!("2026-10-{:02}T12:00:00Z", 10 + i);
        let version_name = (!version_name.is_empty()).then_some(version_name);
        let one = app(
            name,
            title_id,
            app_id,
            kind,
            code,
            version_name,
            format,
            &added,
        );
        library.add_app_bytes(one, blob(&format!("{app_id}v{code}"), size))?;
    }
    // Variants of one game (SPEC.md § 6.1): the same app_id and version_code in another format,
    // one needing the firmware's compression layer; and a package that includes the update it was
    // built from.
    let mut quiet = app(
        "Quiet Tide",
        "0100EF5600030000",
        "0100EF5600030000",
        "base",
        0,
        Some("1.0.0"),
        "nsz",
        "2026-10-16T12:00:00Z",
    );
    quiet.requires = Some(vec!["fs-compression".to_owned()]);
    library.add_app_bytes(quiet, blob("0100EF5600030000v0z", 0))?;
    let mut moth = app(
        "Copper Moth",
        "0100CD3400020000",
        "0100CD3400020000",
        "base",
        0,
        Some("1.3.0"),
        "xcz",
        "2026-10-17T12:00:00Z",
    );
    moth.requires = Some(vec!["fs-compression".to_owned(), "sigpatch".to_owned()]);
    let mut included = AppIncludes::default();
    included.app_id = "0100CD3400020800".to_owned();
    included.version_code = 196_608;
    moth.includes = Some(vec![included]);
    library.add_app_bytes(moth, blob("0100CD3400020000v0xcz", 3000))?;
    let mut android = App::default();
    android.platform = "android".to_owned();
    android.title_id = "org.example.lumen".to_owned();
    android.app_id = "org.example.lumen".to_owned();
    android.r#type = "base".to_owned();
    android.version_code = 12;
    android.name = Some("Lumen Android".to_owned());
    android.version_name = Some("1.2".to_owned());
    android.format = "apk".to_owned();
    android.added = Some("2026-10-20T12:00:00Z".to_owned());
    library.add_app_bytes(android, blob("lumen-android", 2048))?;
    Ok(library)
}
