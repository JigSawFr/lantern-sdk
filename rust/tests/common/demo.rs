#![allow(
    dead_code,
    clippy::too_many_arguments,
    clippy::unwrap_used,
    clippy::indexing_slicing,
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
use lantern_protocol::generated::models::{
    App, AppIncludes, Homebrew, Image, ManifestEntry, Package, Players, Rating, Title,
};
use lantern_protocol::homebrew::manifest_digest;
use lantern_protocol::server::{CheatDraft, File, MemoryLibrary, media_path};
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
    library_with(entropy, false)
}

/// Two versions of one update whose bytes are mostly the same (SPEC.md § 22): the newer is the
/// older with 2,000 bytes inserted at 150,000 and 1,000 replaced at 260,000, so that most chunks
/// are shared.
pub fn delta_pair() -> (Vec<u8>, Vec<u8>) {
    let old = blob("glass-orchard-old", 400_000);
    let mut new = old[..150_000].to_vec();
    new.extend(blob("an insertion", 2_000));
    new.extend_from_slice(&old[150_000..260_000]);
    new.extend(blob("a change", 1_000));
    new.extend_from_slice(&old[261_000..]);
    (old, new)
}

/// [`library`], with `deltas`: the two versions of an update that share most of their bytes
/// ([`delta_pair`]), which the server cuts into chunks. The tests that count the apps ask for
/// none.
pub fn library_with(entropy: Arc<dyn Entropy>, deltas: bool) -> Result<MemoryLibrary, String> {
    let library = MemoryLibrary::new(BASE, entropy);
    let library = if deltas {
        library.with_deltas(None)?
    } else {
        library
    };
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
    let android = library.add_app_bytes(android, blob("lumen-android", 2048))?;
    add_extras(&library, &android)?;
    if deltas {
        let (old, new) = delta_pair();
        for (code, name, data) in [(65_536, "1.1.0", old), (196_608, "1.3.0", new)] {
            library.add_app_bytes(
                app(
                    "Glass Orchard",
                    "0100AA7800040000",
                    "0100AA7800040800",
                    "update",
                    code,
                    Some(name),
                    "nsz",
                    "2026-10-18T12:00:00Z",
                ),
                data,
            )?;
        }
    }
    Ok(library)
}

/// A 1 by 1 PNG: the demo's cover art, which is no game's.
const PIXEL: [u8; 67] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
    0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x56, 0xc7, 0x2f, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae,
];

fn title(
    name: &str,
    title_id: &str,
    genres: &[&str],
    rating: (&str, &str),
    cover: &Image,
) -> Title {
    let mut title = Title::default();
    title.platform = "switch".to_owned();
    title.title_id = title_id.to_owned();
    title.language = Some("en".to_owned());
    title.name = name.to_owned();
    title.publisher = Some("Fjord Works".to_owned());
    title.release = Some("2025-03-14".to_owned());
    title.updated = Some("2026-10-28T19:02:11Z".to_owned());
    title.genres = Some(genres.iter().map(|g| (*g).to_owned()).collect());
    title.tags = Some(vec!["co-op".to_owned(), "winter".to_owned()]);
    let mut players = Players::default();
    players.min = Some(1);
    players.max = Some(4);
    players.online = Some(false);
    title.players = Some(players);
    let mut rated = Rating::default();
    rated.system = rating.0.to_owned();
    rated.rating = rating.1.to_owned();
    title.ratings = Some(vec![rated]);
    title.summary = Some(format!("{name}, a fictional game."));
    title.icon = Some(cover.clone());
    title
}

/// A homebrew whose only package is one file at `path`, of the format `format`.
fn homebrew(
    id: &str,
    name: &str,
    kind: &str,
    format: &str,
    path: &str,
    build: i64,
    data: Vec<u8>,
) -> (Homebrew, Vec<(String, File)>) {
    let file = File::from_bytes(data);
    let mut manifest = ManifestEntry::default();
    manifest.path = path.to_owned();
    manifest.size = i64::try_from(file.size).unwrap();
    manifest.sha256 = file.sha256.clone();
    let mut package = Package::default();
    package.format = format.to_owned();
    package.file = "package".to_owned();
    package.size = manifest.size;
    package.sha256 = file.sha256.clone();
    package.manifest_sha256 = manifest_digest(std::slice::from_ref(&manifest));
    package.path = Some(path.to_owned());
    let mut entry = Homebrew::default();
    entry.id = id.to_owned();
    entry.platform = "switch".to_owned();
    entry.kind = Some(kind.to_owned());
    entry.name = name.to_owned();
    entry.author = Some("Noor".to_owned());
    entry.version = format!("1.{build}.0");
    entry.build = build;
    entry.license = Some("MIT".to_owned());
    entry.language = Some("en".to_owned());
    entry.summary = Some(format!("{name}, a fictional homebrew."));
    entry.package = package;
    (entry, vec![("package".to_owned(), file)])
}

/// An archive of `files` (a path without its leading `/`, and the bytes), stored without compression.
fn stored_zip(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, data) in files {
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let (size, offset) = (
            u32::try_from(data.len()).unwrap(),
            u32::try_from(out.len()).unwrap(),
        );
        let name_len = u16::try_from(name.len()).unwrap();
        let common = |buffer: &mut Vec<u8>| {
            buffer.extend_from_slice(&[0, 0, 0, 0, 0, 0, 33, 0]); // flags, method, time, date
            buffer.extend_from_slice(&crc.sum().to_le_bytes());
            buffer.extend_from_slice(&size.to_le_bytes());
            buffer.extend_from_slice(&size.to_le_bytes());
            buffer.extend_from_slice(&name_len.to_le_bytes());
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(&[0, 0]); // no extra field
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        common(&mut directory);
        directory.extend_from_slice(&[0; 8]); // extra, comment, disk, internal attributes
        directory.extend_from_slice(&[0; 4]); // external attributes
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let (count, at) = (
        u16::try_from(files.len()).unwrap(),
        u32::try_from(out.len()).unwrap(),
    );
    let length = u32::try_from(directory.len()).unwrap();
    out.extend_from_slice(&directory);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

/// A homebrew that is an archive of `files`, each installed at `/` and its name.
fn archived(
    id: &str,
    name: &str,
    build: i64,
    files: &[(&str, Vec<u8>)],
) -> (Homebrew, Vec<(String, File)>) {
    let file = File::from_bytes(stored_zip(files));
    let manifest: Vec<ManifestEntry> = files
        .iter()
        .map(|(path, data)| {
            let mut entry = ManifestEntry::default();
            entry.path = format!("/{path}");
            entry.size = i64::try_from(data.len()).unwrap();
            entry.sha256 = lantern_protocol::digest::sha256_hex(data);
            entry
        })
        .collect();
    let mut package = Package::default();
    package.format = "zip".to_owned();
    package.file = "package".to_owned();
    package.size = i64::try_from(file.size).unwrap();
    package.sha256 = file.sha256.clone();
    package.manifest_sha256 = manifest_digest(&manifest);
    package.installed_size = Some(manifest.iter().map(|m| m.size).sum());
    package.manifest = Some(manifest);
    let mut entry = Homebrew::default();
    entry.id = id.to_owned();
    entry.platform = "switch".to_owned();
    entry.kind = Some("game".to_owned());
    entry.genres = Some(vec!["puzzle".to_owned()]);
    entry.name = name.to_owned();
    entry.author = Some("Noor".to_owned());
    entry.version = format!("0.{build}.0");
    entry.build = build;
    entry.package = package;
    (entry, vec![("package".to_owned(), file)])
}

/// What the other families serve: the sheets of the games, two homebrew, cheat sets and a shelf.
fn add_extras(library: &MemoryLibrary, android: &App) -> Result<(), String> {
    let name = library.add_media(PIXEL.to_vec(), "png")?;
    let mut cover = Image::default();
    cover.url = media_path(BASE, &name);
    cover.width = Some(1);
    cover.height = Some(1);
    cover.sha256 = Some(name.trim_end_matches(".png").to_owned());
    library.add_title(title(
        "Lumen Drift",
        "0100AB1200010000",
        &["racing", "puzzle"],
        ("PEGI", "7"),
        &cover,
    ))?;
    library.add_title(title(
        "Copper Moth",
        "0100CD3400020000",
        &["adventure"],
        ("ESRB", "T"),
        &cover,
    ))?;
    library.add_title(title(
        "Éclat du Verger",
        "0100AA7800040000",
        &["simulation"],
        ("PEGI", "3"),
        &cover,
    ))?;
    let (pad, files) = homebrew(
        "org.example.lumenpad",
        "Lumen Pad",
        "app",
        "nro",
        "/switch/org.example.lumenpad/org.example.lumenpad.nro",
        3,
        blob("lumenpad", 900),
    );
    library.add_homebrew(pad, &files)?;
    let (clock, files) = homebrew(
        "org.example.lumenclock",
        "lumen clock",
        "overlay",
        "ovl",
        "/switch/.overlays/lumen-clock.ovl",
        7,
        blob("lumenclock", 400),
    );
    library.add_homebrew(clock, &files)?;
    let (pack, files) = archived(
        "org.example.lumenpack",
        "Lumen Pack",
        2,
        &[
            (
                "switch/org.example.lumenpack/pack.nro",
                blob("pack-nro", 600),
            ),
            (
                "config/org.example.lumenpack/settings.ini",
                blob("pack-ini", 96),
            ),
        ],
    );
    library.add_homebrew(pack, &files)?;
    let mut atmosphere = CheatDraft::new(
        "switch",
        "0100AB1200010000",
        "Community list",
        "[Endless lamp oil]\n04000000 0123ABCD 00000063\n",
    );
    atmosphere.build_id = Some("4A1B2C3D4E5F6071".to_owned());
    atmosphere.note = Some("Endless lamp oil".to_owned());
    library.add_cheat(atmosphere)?;
    library.add_section("new", "New", &[&android.id])?;
    Ok(())
}
