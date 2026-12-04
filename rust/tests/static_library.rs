//! Static libraries (SPEC.md § 21): the layout against the specification's
//! vectors, then a library written to a folder and read back from it, over a
//! scripted web host, and by what an address is (L-21.3-3).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::needless_pass_by_value
)]

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lantern_protocol::chunks::{build_chunk_index, chunks_ref_for};
use lantern_protocol::digest::sha256_hex;
use lantern_protocol::download::{DownloadSink, Expected, MemorySink};
use lantern_protocol::error::{Error, Result};
use lantern_protocol::generated::models::InstalledApp;
use lantern_protocol::missing::missing;
use lantern_protocol::static_library::{
    FolderSource, Found, Layout, NOT_STATIC, StaticLibrary, StaticSource, TransportSource,
    find_library, read_document, relative_ok,
};
use lantern_protocol::transport::{Headers, Request, Response, Transport};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = format!(
        "{}/../spec/vectors/static-layout.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

/// The vectors' bytes: SHA-256(seed ‖ i, i on 8 bytes big-endian), cut to `size`.
fn stream(seed: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(size + 32);
    let mut i = 0u64;
    while out.len() < size {
        let mut input = seed.as_bytes().to_vec();
        input.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&Sha256::digest(&input));
        i += 1;
    }
    out.truncate(size);
    out
}

fn older() -> Vec<u8> {
    stream("lantern-cdc-1 vector", 1_000_000)
}

/// The older file with an insertion and a cut: most of its chunks stay.
fn newer() -> Vec<u8> {
    let original = older();
    let mut out = original[..300_000].to_vec();
    out.extend(stream("an insertion", 777));
    out.extend_from_slice(&original[300_000..700_000]);
    out.extend_from_slice(&original[710_000..]);
    out
}

const TITLE: &str = "0100ABCD00010000";
const UPDATE: &str = "0100ABCD00010800";
const DLC: &str = "0100ABCD00011001";

/// A folder removed when it goes out of scope.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "lantern-static-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn put(&self, rel: &str, data: &[u8]) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    fn json(&self, rel: &str, doc: &Value) {
        self.put(rel, doc.to_string().as_bytes());
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn blob(folder: &Folder, data: &[u8]) -> String {
    let rel = format!("v1/blobs/sha256/{}", sha256_hex(data));
    folder.put(&rel, data);
    rel
}

fn handshake() -> Value {
    let mut features = json!({
        "library": 1, "titles": 1, "homebrew": 1, "cheats": 1, "deltas": 1
    });
    for family in NOT_STATIC {
        features[family] = 0.into();
    }
    json!({
        "schema": 1,
        "uid": "6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14",
        "name": "Demo shelf, static",
        "base": ".",
        "versions": [1],
        "platforms": ["switch", "android"],
        "account": {"state": "anonymous", "scopes": ["library", "cheats"]},
        "features": features,
        "language": "en",
        "limits": {"page_size": 2},
        "static": {"generated": "2026-12-04T18:00:00Z", "page_size": 2}
    })
}

fn app(
    id: &str,
    kind: &str,
    code: i64,
    name: &str,
    data: &[u8],
    file: &str,
    extra: &Value,
) -> Value {
    let mut doc = json!({
        "id": format!("a_{id}"), "platform": "switch", "title_id": TITLE, "app_id": id,
        "type": kind, "version_code": code, "name": name, "size": data.len(),
        "format": "nsp", "sha256": sha256_hex(data), "file": file
    });
    for (k, v) in extra.as_object().unwrap() {
        doc[k] = v.clone();
    }
    doc
}

/// A library of the Switch in three apps (two pages), nothing for Android, a
/// title, a homebrew entry and a cheat set: what a generator writes.
fn write_library() -> Folder {
    let folder = Folder::new();
    folder.json("lantern.json", &handshake());
    let old = older();
    let new = newer();
    let (_, old_index) = build_chunk_index(&old, None).unwrap();
    let (_, new_index) = build_chunk_index(&new, None).unwrap();
    let old_url = format!("v1/chunks/sha256/{}.json", sha256_hex(&old));
    let new_url = format!("v1/chunks/sha256/{}.json", sha256_hex(&new));
    folder.put(&old_url, &old_index);
    folder.put(&new_url, &new_index);
    let dlc = stream("dlc", 4096);
    let base = app(
        TITLE,
        "base",
        0,
        "Frostline",
        &old,
        &blob(&folder, &old),
        &json!({"chunks": chunks_ref_for(&old_url, &old_index)}),
    );
    let update = app(
        UPDATE,
        "update",
        65536,
        "Frostline",
        &new,
        &blob(&folder, &new),
        &json!({"chunks": chunks_ref_for(&new_url, &new_index)}),
    );
    let add_on = app(
        DLC,
        "dlc",
        0,
        "Frostline: Deep Winter",
        &dlc,
        &blob(&folder, &dlc),
        &json!({}),
    );
    folder.json(
        "v1/apps/switch/pages/1.json",
        &json!({"schema": 1, "items": [base, update], "next": "2"}),
    );
    folder.json(
        "v1/apps/switch/pages/2.json",
        &json!({"schema": 1, "items": [add_on], "next": null}),
    );
    folder.json(
        "v1/apps/android/pages/1.json",
        &json!({"schema": 1, "items": [], "next": null}),
    );
    let title = json!({"schema": 1, "platform": "switch", "title_id": TITLE, "name": "Frostline"});
    folder.json(&format!("v1/titles/switch/{TITLE}.json"), &title);
    folder.json(
        "v1/titles/switch/pages/1.json",
        &json!({"schema": 1, "titles": [title], "unknown": [], "next": null}),
    );
    folder.json(
        "v1/titles/android/pages/1.json",
        &json!({"schema": 1, "titles": [], "unknown": [], "next": null}),
    );
    let package = stream("a homebrew", 2000);
    let entry = json!({
        "schema": 1, "id": "org.example.frostline", "platform": "switch", "name": "Frostline Tools",
        "version": "1.2.0", "build": 12,
        "package": {
            "format": "zip", "file": blob(&folder, &package), "size": package.len(),
            "sha256": sha256_hex(&package), "manifest_sha256": sha256_hex(b"manifest")
        }
    });
    folder.json(
        "v1/homebrew/switch/pages/1.json",
        &json!({"schema": 1, "items": [entry], "next": null}),
    );
    folder.json("v1/homebrew/switch/org.example.frostline.json", &entry);
    folder.json(
        "v1/homebrew/android/pages/1.json",
        &json!({"schema": 1, "items": [], "next": null}),
    );
    let text = b"[Endless lamp oil]\n04000000 0000 0001\n";
    folder.put("v1/cheats/cs_Jt3Vx0.txt", text);
    folder.json(
        &format!("v1/cheats/switch/{TITLE}.json"),
        &json!({"schema": 1, "cheats": [{
            "id": "cs_Jt3Vx0", "platform": "switch", "title_id": TITLE,
            "size": text.len(), "sha256": sha256_hex(text)
        }]}),
    );
    folder
}

fn open(folder: &Folder) -> StaticLibrary<FolderSource> {
    StaticLibrary::open(FolderSource::new(folder.path()).unwrap()).unwrap()
}

// The layout.

#[test]
fn the_layout_is_the_one_of_the_vectors() {
    let v = vectors();
    let sha = "3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817";
    let mine = [
        ("The handshake", Layout::Handshake),
        (
            "Apps of the Switch, page 1",
            Layout::Apps {
                platform: "switch",
                page: 1,
            },
        ),
        (
            "Apps of the Switch, the page after cursor 2",
            Layout::Apps {
                platform: "switch",
                page: 2,
            },
        ),
        (
            "A title",
            Layout::Title {
                platform: "switch",
                title_id: "0100ABCD00010000",
            },
        ),
        (
            "Every title of Android, page 1",
            Layout::Titles {
                platform: "android",
                page: 1,
            },
        ),
        (
            "Homebrew of Linux, page 1",
            Layout::HomebrewPage {
                platform: "linux",
                page: 1,
            },
        ),
        (
            "A homebrew entry",
            Layout::Homebrew {
                platform: "switch",
                id: "org.example.frostline",
            },
        ),
        (
            "A title's cheat sets",
            Layout::Cheats {
                platform: "switch",
                title_id: "0100ABCD00010000",
            },
        ),
        ("A cheat set's text", Layout::CheatText { id: "cs_Jt3Vx0" }),
        ("A file", Layout::Blob { sha256: sha }),
        ("A file's chunk index", Layout::Chunks { sha256: sha }),
    ];
    let mut names: Vec<&str> = v["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    let mut known: Vec<&str> = mine.iter().map(|m| m.0).collect();
    known.sort_unstable();
    assert_eq!(names, known, "every route of the vectors is known here");
    for route in v["routes"].as_array().unwrap() {
        let name = route["name"].as_str().unwrap();
        let layout = mine.iter().find(|m| m.0 == name).unwrap().1;
        assert_eq!(
            layout.path().unwrap(),
            route["file"].as_str().unwrap(),
            "{name}"
        );
    }
    for case in v["paths"].as_array().unwrap() {
        let path = case["path"].as_str().unwrap();
        assert_eq!(
            relative_ok(path),
            case["accepted"].as_bool().unwrap(),
            "{path}"
        );
    }
}

#[test]
fn a_route_needs_what_it_is_made_of() {
    for layout in [
        Layout::Apps {
            platform: "switch",
            page: 0,
        },
        Layout::Apps {
            platform: "",
            page: 1,
        },
        Layout::Apps {
            platform: "a/b",
            page: 1,
        },
        Layout::Title {
            platform: "switch",
            title_id: "..",
        },
        Layout::Homebrew {
            platform: "switch",
            id: "a\\b",
        },
        Layout::CheatText { id: "" },
        Layout::Blob { sha256: "3A7B" },
        Layout::Chunks { sha256: "../../x" },
    ] {
        assert!(layout.path().is_err(), "{layout:?}");
    }
}

// A library in a folder.

#[test]
fn a_folder_is_read_page_by_page() {
    let folder = write_library();
    let lib = open(&folder);
    assert_eq!(lib.handshake().base, ".");
    assert_eq!(lib.handshake().features["sync"], 0);
    assert_eq!(lib.generated(), "2026-12-04T18:00:00Z");
    assert_eq!(lib.platforms(), ["switch", "android"]);
    let apps = lib.apps("switch").unwrap();
    assert_eq!(
        apps.iter().map(|a| a.app_id.as_str()).collect::<Vec<_>>(),
        [TITLE, UPDATE, DLC]
    );
    assert!(lib.apps("android").unwrap().is_empty());
    assert!(
        lib.apps("linux").unwrap().is_empty(),
        "a platform it does not hold"
    );
    assert_eq!(lib.titles("switch").unwrap().len(), 1);
    assert_eq!(
        lib.title("switch", TITLE).unwrap().unwrap().name,
        "Frostline"
    );
    assert!(lib.title("switch", "0100ABCD00020000").unwrap().is_none());
    let homebrew = lib.homebrew("switch").unwrap();
    assert_eq!(homebrew.len(), 1);
    let entry = lib
        .homebrew_entry("switch", "org.example.frostline")
        .unwrap()
        .unwrap();
    assert_eq!(entry, homebrew[0]);
    assert!(
        lib.homebrew_entry("switch", "org.example.nothing")
            .unwrap()
            .is_none()
    );
    assert!(lib.apps("not a platform").is_err());
}

#[test]
fn what_is_missing_is_what_a_server_computes() {
    let folder = write_library();
    let lib = open(&folder);
    let installed: [InstalledApp; 1] =
        [serde_json::from_value(json!({"app_id": TITLE, "version_code": 0})).unwrap()];
    let want = ["update".to_owned(), "dlc".to_owned()];
    let found = lib
        .missing("switch", &installed, &want, None, None)
        .unwrap();
    let served = missing(
        &lib.apps("switch").unwrap(),
        "switch",
        &installed,
        &want,
        None,
        None,
    );
    assert_eq!(found, served);
    assert_eq!(
        found.iter().map(|a| a.app_id.as_str()).collect::<Vec<_>>(),
        [UPDATE, DLC]
    );
    let base = lib
        .missing("switch", &[], &["base".to_owned()], None, None)
        .unwrap();
    assert_eq!(base.len(), 1);
    assert_eq!(base[0].app_id, TITLE);
}

#[test]
fn homebrew_is_an_update_when_it_is_installed_and_older() {
    let folder = write_library();
    let lib = open(&folder);
    let id = "org.example.frostline".to_owned();
    assert_eq!(
        lib.homebrew_updates("switch", &[(id.clone(), 3)])
            .unwrap()
            .len(),
        1
    );
    assert!(
        lib.homebrew_updates("switch", &[(id.clone(), 12)])
            .unwrap()
            .is_empty()
    );
    assert!(
        lib.homebrew_updates("switch", &[("org.example.other".into(), 0)])
            .unwrap()
            .is_empty()
    );
    // The highest build installed counts.
    assert!(
        lib.homebrew_updates("switch", &[(id.clone(), 3), (id, 12)])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn cheats_are_checked_by_their_size_and_sha256() {
    let folder = write_library();
    let lib = open(&folder);
    let sets = lib.cheats("switch", TITLE).unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(
        lib.cheat_text(&sets[0]).unwrap(),
        b"[Endless lamp oil]\n04000000 0000 0001\n"
    );
    assert!(lib.cheats("switch", "0100ABCD00020000").unwrap().is_empty());
    folder.put(
        "v1/cheats/cs_Jt3Vx0.txt",
        b"[Endless lamp water]\n04000000 0000 0001\n",
    );
    assert!(matches!(lib.cheat_text(&sets[0]), Err(Error::Integrity(_))));
    let mut huge = sets[0].clone();
    huge.size = (1 << 20) + 1;
    assert!(lib.cheat_text(&huge).is_err());
}

#[test]
fn a_file_is_kept_only_once_it_is_whole_and_right() {
    let folder = write_library();
    let lib = open(&folder);
    let apps = lib.apps("switch").unwrap();
    let dlc = apps.iter().find(|a| a.app_id == DLC).unwrap();
    let mut sink = MemorySink::new();
    lib.download_app(dlc, &mut sink).unwrap();
    assert!(sink.committed());
    assert_eq!(sha256_hex(sink.bytes()), dlc.sha256);
    // A blob changed on the storage: refused, nothing kept.
    let path = folder.path().join(&dlc.file);
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, &bytes).unwrap();
    let mut bad = MemorySink::new();
    assert!(matches!(
        lib.download_app(dlc, &mut bad),
        Err(Error::Integrity(_))
    ));
    assert_eq!(bad.held_size().unwrap(), 0);
    assert!(!bad.committed());
    // Longer than its size.
    bytes[0] ^= 1;
    bytes.push(0);
    fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        lib.download_app(dlc, &mut bad),
        Err(Error::Integrity(_))
    ));
    assert_eq!(bad.held_size().unwrap(), 0);
    // Not there at all.
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        lib.download_app(dlc, &mut bad),
        Err(Error::UnexpectedResponse {
            status: Some(404),
            ..
        })
    ));
}

#[test]
fn an_update_is_put_together_from_the_older_file() {
    let folder = write_library();
    let lib = open(&folder);
    let apps = lib.apps("switch").unwrap();
    let update = apps.iter().find(|a| a.app_id == UPDATE).unwrap();
    let old = older();
    let mut sink = MemorySink::new();
    let report = lib
        .download_app_with_seeds(update, &mut sink, &[old.as_slice()])
        .unwrap()
        .expect("the older file's chunks are reused");
    assert_eq!(sink.bytes(), newer().as_slice());
    assert!(sink.committed());
    assert!(report.reused > report.read, "{report:?}");
    assert!(report.ranges >= 1);
    assert_eq!(report.size, update.size.cast_unsigned());
    assert_eq!(report.reused + report.read, report.size);

    // Nothing in common: the whole file, without a report.
    let mut whole = MemorySink::new();
    let unrelated = stream("unrelated", 200_000);
    assert!(
        lib.download_app_with_seeds(update, &mut whole, &[unrelated.as_slice()])
            .unwrap()
            .is_none()
    );
    assert_eq!(whole.bytes(), newer().as_slice());

    // No seed: the whole file.
    let mut plain = MemorySink::new();
    assert!(
        lib.download_app_with_seeds(update, &mut plain, &[])
            .unwrap()
            .is_none()
    );
    assert_eq!(plain.bytes(), newer().as_slice());
}

#[test]
fn an_index_that_cannot_be_used_gives_the_whole_file() {
    let folder = write_library();
    let lib = open(&folder);
    let apps = lib.apps("switch").unwrap();
    let update = apps.iter().find(|a| a.app_id == UPDATE).unwrap();
    let url = &update.chunks.as_ref().unwrap().url;
    assert!(
        lib.chunk_index(
            update.chunks.as_ref(),
            &update.sha256,
            update.size.cast_unsigned()
        )
        .unwrap()
        .is_some()
    );
    // The index changed on the storage (its SHA-256 no longer matches).
    let mut raw = fs::read(folder.path().join(url)).unwrap();
    let at = raw.len() - 5;
    raw[at] = if raw[at] == b'0' { b'1' } else { b'0' };
    fs::write(folder.path().join(url), &raw).unwrap();
    assert!(
        lib.chunk_index(
            update.chunks.as_ref(),
            &update.sha256,
            update.size.cast_unsigned()
        )
        .unwrap()
        .is_none()
    );
    let old = older();
    let mut sink = MemorySink::new();
    assert!(
        lib.download_app_with_seeds(update, &mut sink, &[old.as_slice()])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), newer().as_slice());
    // The index is gone.
    fs::remove_file(folder.path().join(url)).unwrap();
    let mut again = MemorySink::new();
    assert!(
        lib.download_app_with_seeds(update, &mut again, &[old.as_slice()])
            .unwrap()
            .is_none()
    );
    assert_eq!(again.bytes(), newer().as_slice());
}

#[test]
fn a_library_that_withdrew_deltas_is_read_whole() {
    let folder = write_library();
    let mut hello = handshake();
    hello["features"]["deltas"] = 0.into();
    folder.json("lantern.json", &hello);
    let lib = open(&folder);
    let apps = lib.apps("switch").unwrap();
    let update = apps.iter().find(|a| a.app_id == UPDATE).unwrap();
    let old = older();
    let mut sink = MemorySink::new();
    assert!(
        lib.download_app_with_seeds(update, &mut sink, &[old.as_slice()])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), newer().as_slice());
}

// What a folder or a document may not be.

#[test]
fn what_is_not_a_static_library_is_not_opened() {
    let folder = Folder::new();
    assert!(matches!(
        StaticLibrary::open(FolderSource::new(folder.path()).unwrap()),
        Err(Error::UnexpectedResponse {
            status: Some(404),
            ..
        })
    ));
    let mut hello = handshake();
    hello.as_object_mut().unwrap().remove("static");
    folder.json("lantern.json", &hello);
    assert!(matches!(
        StaticLibrary::open(FolderSource::new(folder.path()).unwrap()),
        Err(Error::Document { .. })
    ));
    let mut hello = handshake();
    hello["versions"] = json!([2]);
    folder.json("lantern.json", &hello);
    assert!(matches!(
        StaticLibrary::open(FolderSource::new(folder.path()).unwrap()),
        Err(Error::Document { .. })
    ));
    folder.put("lantern.json", b"not json");
    assert!(StaticLibrary::open(FolderSource::new(folder.path()).unwrap()).is_err());
}

#[test]
fn a_document_of_a_newer_schema_is_absent_and_a_field_it_does_not_know_is_kept() {
    let folder = write_library();
    let mut hello = handshake();
    hello["schema"] = 2.into();
    folder.json("lantern.json", &hello);
    assert!(matches!(
        StaticLibrary::open(FolderSource::new(folder.path()).unwrap()),
        Err(Error::NewerSchema { schema: 2, .. })
    ));
    folder.json("lantern.json", &handshake());
    let lib = open(&folder);
    folder.json(
        "v1/apps/android/pages/1.json",
        &json!({"schema": 2, "items": [], "next": null}),
    );
    assert!(matches!(
        lib.apps("android"),
        Err(Error::NewerSchema { .. })
    ));
    let mut title =
        json!({"schema": 1, "platform": "switch", "title_id": TITLE, "name": "Frostline"});
    title["from_the_future"] = json!({"a": [1, 2]});
    folder.json(&format!("v1/titles/switch/{TITLE}.json"), &title);
    let read = lib.title("switch", TITLE).unwrap().unwrap();
    assert_eq!(read.extra["from_the_future"], json!({"a": [1, 2]}));
}

#[test]
fn a_page_chain_that_is_not_one_is_refused() {
    let folder = write_library();
    let lib = open(&folder);
    // Page 1 points at page 3.
    let mut page: Value = serde_json::from_slice(
        &fs::read(folder.path().join("v1/apps/switch/pages/1.json")).unwrap(),
    )
    .unwrap();
    page["next"] = "3".into();
    folder.json("v1/apps/switch/pages/1.json", &page);
    assert!(lib.apps("switch").is_err());
    // Page 1 points at page 2, which is not there.
    page["next"] = "2".into();
    folder.json("v1/apps/switch/pages/1.json", &page);
    fs::remove_file(folder.path().join("v1/apps/switch/pages/2.json")).unwrap();
    assert!(lib.apps("switch").is_err());
    // A chain that never ends is given up on.
    page["next"] = "2".into();
    for n in 2..=10_001 {
        if n > 10_000 {
            break;
        }
        folder.json(
            &format!("v1/apps/switch/pages/{n}.json"),
            &json!({"schema": 1, "items": [], "next": (n + 1).to_string()}),
        );
    }
    assert!(lib.apps("switch").is_err());
}

#[test]
fn a_path_that_leaves_the_root_is_refused() {
    let folder = write_library();
    let lib = open(&folder);
    let source = FolderSource::new(folder.path()).unwrap();
    assert!(source.read("../static/lantern.json", 1000).is_err());
    assert!(source.open("/etc/passwd").is_err());
    assert!(source.read("v1\\blobs", 1000).is_err());
    // An app whose file is not below the root is not given.
    let mut page: Value = serde_json::from_slice(
        &fs::read(folder.path().join("v1/apps/switch/pages/2.json")).unwrap(),
    )
    .unwrap();
    for bad in [
        "../outside",
        "/etc/passwd",
        "https://example.org/x",
        "v1/blobs?x=1",
    ] {
        page["items"][0]["file"] = bad.into();
        folder.json("v1/apps/switch/pages/2.json", &page);
        assert!(lib.apps("switch").is_err(), "{bad}");
    }
    let mut sink = MemorySink::new();
    let expected = Expected {
        sha256: &"0".repeat(64),
        size: 1,
    };
    assert!(lib.download("../outside", expected, &mut sink).is_err());
}

#[cfg(unix)]
#[test]
fn a_link_leading_out_of_the_folder_is_refused() {
    let folder = write_library();
    let outside = Folder::new();
    outside.put("secret.json", b"{\"schema\":1}");
    std::os::unix::fs::symlink(outside.path(), folder.path().join("v1/leak")).unwrap();
    let source = FolderSource::new(folder.path()).unwrap();
    assert!(source.read("v1/leak/secret.json", 1000).is_err());
    assert!(source.read("v1/nothing.json", 1000).unwrap().is_none());
}

#[test]
fn a_document_beyond_the_limit_is_refused() {
    let folder = write_library();
    let source = FolderSource::new(folder.path()).unwrap();
    assert!(source.read("lantern.json", 10).is_err());
    assert!(
        read_document::<Value>(&source, "lantern.json")
            .unwrap()
            .is_some()
    );
}

// A web host.

/// A URL asked for, and the range asked with it.
type Seen = (String, Option<String>);

type Hook = dyn Fn(&Request) -> Option<Response> + Send + Sync;

/// A web host serving a folder under `/shelf/`, ranges included, whatever the
/// type of the files; `hook` may answer first.
#[derive(Clone)]
struct Host {
    folder: Arc<PathBuf>,
    hook: Arc<Hook>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl std::fmt::Debug for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Host")
    }
}

impl Host {
    fn new(
        folder: &Folder,
        hook: impl Fn(&Request) -> Option<Response> + Send + Sync + 'static,
    ) -> Self {
        Self {
            folder: Arc::new(folder.path().to_path_buf()),
            hook: Arc::new(hook),
            seen: Arc::default(),
        }
    }
    fn ranges(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.1.is_some())
            .count()
    }
}

fn answer(status: u16, headers: &[(&str, String)], body: Vec<u8>) -> Response {
    let mut h = Headers::new();
    h.set("Content-Type", "application/octet-stream");
    for (k, v) in headers {
        h.set(k, v.clone());
    }
    Response {
        status,
        headers: h,
        spki: None,
        body: Box::new(Cursor::new(body)),
    }
}

impl Transport for Host {
    fn send(&self, request: &Request, _timeout: Duration) -> Result<Response> {
        let range = request.headers.get("Range").map(str::to_owned);
        self.seen
            .lock()
            .unwrap()
            .push((request.url.clone(), range.clone()));
        if let Some(response) = (self.hook)(request) {
            return Ok(response);
        }
        assert!(
            request.headers.get("Authorization").is_none(),
            "no credential goes to a static library"
        );
        assert_eq!(request.headers.get("Accept-Encoding"), Some("identity"));
        let Some(path) = request.url.strip_prefix("http://127.0.0.1:8080/shelf/") else {
            return Ok(answer(404, &[], Vec::new()));
        };
        let Ok(data) = fs::read(self.folder.join(path)) else {
            return Ok(answer(404, &[], Vec::new()));
        };
        match range {
            None => Ok(answer(200, &[], data)),
            Some(r) => {
                let (start, end) = r.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
                let end = end.min(data.len() - 1);
                Ok(answer(
                    206,
                    &[(
                        "Content-Range",
                        format!("bytes {start}-{end}/{}", data.len()),
                    )],
                    data[start..=end].to_vec(),
                ))
            }
        }
    }
}

const SHELF: &str = "http://127.0.0.1:8080/shelf/";

#[test]
fn a_web_host_is_read_whatever_the_content_type() {
    let folder = write_library();
    let host = Host::new(&folder, |_| None);
    let lib = StaticLibrary::open(TransportSource::new(host.clone(), SHELF).unwrap()).unwrap();
    assert_eq!(lib.apps("switch").unwrap().len(), 3);
    assert_eq!(lib.homebrew("switch").unwrap().len(), 1);
    assert_eq!(lib.cheats("switch", TITLE).unwrap().len(), 1);
    let sets = lib.cheats("switch", TITLE).unwrap();
    assert_eq!(
        lib.cheat_text(&sets[0]).unwrap().len(),
        usize::try_from(sets[0].size).unwrap()
    );
    // The root with or without its last slash is the same root.
    let bare = TransportSource::new(host.clone(), "http://127.0.0.1:8080/shelf").unwrap();
    assert_eq!(bare.root(), SHELF);
    assert!(StaticLibrary::open(bare).is_ok());
}

#[test]
fn a_web_host_gives_ranges_to_an_update() {
    let folder = write_library();
    let host = Host::new(&folder, |_| None);
    let lib = StaticLibrary::open(TransportSource::new(host.clone(), SHELF).unwrap()).unwrap();
    let apps = lib.apps("switch").unwrap();
    let update = apps.iter().find(|a| a.app_id == UPDATE).unwrap();
    let old = older();
    let mut sink = MemorySink::new();
    let report = lib
        .download_app_with_seeds(update, &mut sink, &[old.as_slice()])
        .unwrap()
        .expect("reused");
    assert_eq!(sink.bytes(), newer().as_slice());
    assert_eq!(report.ranges, host.ranges());
    assert!(report.read < report.size / 2, "{report:?}");
}

#[test]
fn a_range_that_is_not_the_one_asked_for_gives_the_whole_file() {
    let folder = write_library();
    let honest = Host::new(&folder, |_| None);
    // The host answers a range with another one.
    let liar = Host::new(&folder, {
        let honest = honest.clone();
        move |r| {
            r.headers.get("Range")?;
            let data = fs::read(honest.folder.join(r.url.strip_prefix(SHELF)?)).ok()?;
            Some(answer(
                206,
                &[("Content-Range", format!("bytes 0-9/{}", data.len()))],
                data[..10].to_vec(),
            ))
        }
    });
    let lib = StaticLibrary::open(TransportSource::new(liar.clone(), SHELF).unwrap()).unwrap();
    let apps = lib.apps("switch").unwrap();
    let update = apps.iter().find(|a| a.app_id == UPDATE).unwrap();
    let old = older();
    let mut sink = MemorySink::new();
    assert!(
        lib.download_app_with_seeds(update, &mut sink, &[old.as_slice()])
            .unwrap()
            .is_none()
    );
    assert_eq!(sink.bytes(), newer().as_slice());
    // And the same host refused a range directly.
    let source = TransportSource::new(liar, SHELF).unwrap();
    assert!(source.range("lantern.json", 1, 5).is_err());
}

#[test]
fn a_redirect_or_an_encoding_is_refused_and_plain_http_stays_on_loopback() {
    let folder = write_library();
    let moved = Host::new(&folder, |_| {
        Some(answer(
            302,
            &[("Location", "https://example.org/".into())],
            Vec::new(),
        ))
    });
    assert!(matches!(
        StaticLibrary::open(TransportSource::new(moved, SHELF).unwrap()),
        Err(Error::UnexpectedResponse {
            status: Some(302),
            ..
        })
    ));
    let coded = Host::new(&folder, |_| {
        Some(answer(
            200,
            &[("Content-Encoding", "gzip".into())],
            b"x".to_vec(),
        ))
    });
    assert!(matches!(
        StaticLibrary::open(TransportSource::new(coded, SHELF).unwrap()),
        Err(Error::UnexpectedResponse { .. })
    ));
    let host = Host::new(&folder, |_| None);
    assert!(matches!(
        TransportSource::new(host.clone(), "http://192.0.2.1/shelf/"),
        Err(Error::InsecureTransport(_))
    ));
    assert!(TransportSource::new(host.clone(), "https://lea.example.org/library/").is_ok());
    assert!(TransportSource::new(host.clone(), "https://lea.example.org/library/?x=1").is_err());
    assert!(TransportSource::new(host, "ftp://lea.example.org/").is_err());
}

#[test]
fn a_host_that_never_stops_is_cut_off() {
    struct Endless;
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b' ');
            Ok(buf.len())
        }
    }
    let folder = write_library();
    let host = Host::new(&folder, |_| {
        let mut r = answer(200, &[], Vec::new());
        r.body = Box::new(Endless);
        Some(r)
    });
    assert!(StaticLibrary::open(TransportSource::new(host, SHELF).unwrap()).is_err());
}

// What an address is.

#[test]
fn an_address_is_a_server_or_a_static_library_looked_for_in_that_order() {
    let folder = write_library();
    let hello = handshake();
    let well_known: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let host = Host::new(&folder, {
        let well_known = well_known.clone();
        move |r| {
            let path = r.url.strip_prefix("http://127.0.0.1:8080")?;
            if path == "/.well-known/lantern" {
                return Some(match well_known.lock().unwrap().clone() {
                    Some(body) => answer(200, &[], body),
                    None => answer(404, &[], Vec::new()),
                });
            }
            // Only the one file the address leads to.
            (path != "/shelf/lantern.json").then(|| answer(404, &[], Vec::new()))
        }
    });
    let host = {
        // The folder's own files answer what the hook leaves.
        let mut h = host;
        let inner = h.hook.clone();
        let folder_root = h.folder.clone();
        h.hook = Arc::new(move |r| {
            inner(r).or_else(|| {
                let path = r.url.strip_prefix(SHELF)?;
                fs::read(folder_root.join(path))
                    .ok()
                    .map(|d| answer(200, &[], d))
            })
        });
        h
    };
    let address = "http://127.0.0.1:8080/shelf/";

    // Nothing at the origin's well-known address: the address's lantern.json.
    let found = find_library(address, host.clone())
        .unwrap()
        .expect("a static library");
    let Found::Static { root, library } = found else {
        panic!("{found:?}");
    };
    assert_eq!(root, address);
    assert_eq!(library.generated(), "2026-12-04T18:00:00Z");

    // Not JSON there, or a static library's handshake: passed over, never the origin's root.
    for bad in [b"not json".to_vec(), hello.to_string().into_bytes()] {
        *well_known.lock().unwrap() = Some(bad);
        assert!(matches!(
            find_library(address, host.clone()).unwrap(),
            Some(Found::Static { .. })
        ));
        assert!(
            find_library("http://127.0.0.1:8080/nothing/", host.clone())
                .unwrap()
                .is_none()
        );
    }

    // A server's handshake there (one without `static`): the server of that origin.
    let mut served = hello;
    served.as_object_mut().unwrap().remove("static");
    served["base"] = "/lantern".into();
    *well_known.lock().unwrap() = Some(served.to_string().into_bytes());
    let found = find_library(address, host.clone()).unwrap();
    let Some(Found::Server { root, handshake }) = found else {
        panic!("{found:?}");
    };
    assert_eq!(root, "http://127.0.0.1:8080");
    assert_eq!(handshake.base, "/lantern");

    // A handshake of a newer schema is a document it cannot read: passed over.
    let mut newer_schema = served;
    newer_schema["schema"] = 2.into();
    *well_known.lock().unwrap() = Some(newer_schema.to_string().into_bytes());
    assert!(matches!(
        find_library(address, host.clone()).unwrap(),
        Some(Found::Static { .. })
    ));

    // Plain HTTP beyond loopback is refused, as for a static library.
    assert!(matches!(
        find_library("http://192.0.2.1/shelf/", host.clone()),
        Err(Error::InsecureTransport(_))
    ));
    assert!(find_library("not an address", host).is_err());
}

#[test]
fn a_transport_can_be_lent() {
    let folder = write_library();
    let host = Host::new(&folder, |_| None);
    let lent = StaticLibrary::open(TransportSource::new(&host, SHELF).unwrap()).unwrap();
    assert_eq!(lent.apps("switch").unwrap().len(), 3);
    let shared = Arc::new(host);
    let lib = StaticLibrary::open(TransportSource::new(shared, SHELF).unwrap()).unwrap();
    assert_eq!(lib.titles("switch").unwrap().len(), 1);
}
