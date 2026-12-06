//! Writing a static library (SPEC.md § 21): the demo library written to a folder, read back with the
//! Rust reader, the rules of the export (a newer `lantern.json` left alone, a `v1/` no export wrote, the
//! members it does not know kept), and the same files on each run.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic,
    clippy::cast_possible_wrap,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::maybe_infinite_iter
)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use common::demo;
use lantern_protocol::client::Entropy;
use lantern_protocol::download::MemorySink;
use lantern_protocol::error::Error;
use lantern_protocol::server::static_export::{
    FolderSink, StaticExportOptions, export_static_library,
};
use lantern_protocol::server::{Library, MemoryLibrary};
use lantern_protocol::static_library::{FolderSource, NOT_STATIC, StaticLibrary};
use serde_json::{Value, json};

struct Counter;
impl Entropy for Counter {
    fn fill(&self, buffer: &mut [u8]) {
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

/// A folder removed when it goes out of scope.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "lantern-export-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn options(page_size: usize) -> StaticExportOptions {
    let mut options = StaticExportOptions::new(demo::UID, "Demo shelf", "2026-12-04T10:00:00Z");
    options.page_size = page_size;
    options
}

fn library() -> MemoryLibrary {
    demo::library_with(Arc::new(Counter), true).unwrap()
}

/// Every file below `root` by its path, with its bytes.
fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, at: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn export(folder: &Folder, library: &dyn Library, options: &StaticExportOptions) {
    let mut sink = FolderSink::new(&folder.0).unwrap();
    export_static_library(library, &mut sink, options).unwrap();
}

#[test]
fn the_demo_library_is_written_and_read_back() {
    let library = library();
    let folder = Folder::new();
    // Pages of 3: the apps of a platform cut into several
    let mut sink = FolderSink::new(&folder.0).unwrap();
    let summary = export_static_library(&library, &mut sink, &options(3)).unwrap();
    assert!(summary.platforms.contains(&"switch".to_owned()));
    assert_eq!(summary.indexes, 2);
    assert!(summary.files > 10 && summary.documents > 10);

    let read = StaticLibrary::open(FolderSource::new(&folder.0).unwrap()).unwrap();
    let hello = read.handshake();
    assert_eq!(hello.uid, demo::UID);
    assert_eq!(hello.base, ".");
    assert_eq!(hello.account.state, "anonymous");
    assert_eq!(hello.features["library"], 1);
    assert_eq!(hello.features["titles"], 1);
    assert_eq!(hello.features["homebrew"], 1);
    assert_eq!(hello.features["cheats"], 1);
    assert_eq!(hello.features["deltas"], 1);
    for family in NOT_STATIC {
        assert_eq!(hello.features[family], 0, "{family}");
    }
    assert_eq!(read.generated(), "2026-12-04T10:00:00Z");

    for platform in &summary.platforms {
        // The apps: those of the library, each file one that checks
        let mut want: Vec<String> = library
            .apps()
            .unwrap()
            .into_iter()
            .filter(|a| &a.platform == platform)
            .map(|a| a.id)
            .collect();
        want.sort();
        let apps = read.apps(platform).unwrap();
        let mut have: Vec<String> = apps.iter().map(|a| a.id.clone()).collect();
        have.sort();
        assert_eq!(have, want, "{platform}");
        for app in &apps {
            assert!(app.file.starts_with("v1/blobs/sha256/"));
            let mut sink = MemorySink::new();
            read.download_app(app, &mut sink).unwrap();
            assert_eq!(sink.bytes().len() as i64, app.size);
        }
    }

    // The update with chunks reads its older version as a seed
    let apps = read.apps("switch").unwrap();
    let mut glass: Vec<_> = apps.iter().filter(|a| a.chunks.is_some()).collect();
    glass.sort_by_key(|a| a.version_code);
    assert_eq!(glass.len(), 2);
    let (old, new) = demo::delta_pair();
    assert!(
        glass[1]
            .chunks
            .as_ref()
            .unwrap()
            .url
            .starts_with("v1/chunks/sha256/")
    );
    let mut sink = MemorySink::new();
    let report = read
        .download_app_with_seeds(glass[1], &mut sink, &[&old])
        .unwrap();
    assert!(report.is_some());
    assert!(sink.bytes() == new.as_slice(), "the file put together");

    // The homebrew with its manifest, a cheat set with its text
    let entries = read.homebrew("switch").unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| e.package.manifest.is_none()));
    let mut manifests = 0;
    for listed in &entries {
        let entry = read.homebrew_entry("switch", &listed.id).unwrap().unwrap();
        manifests += usize::from(entry.package.manifest.is_some());
    }
    // A manifest is in the entry's own document
    assert!(manifests > 0);
    let titles = read.titles("switch").unwrap();
    assert!(!titles.is_empty());
    let mut found_text = false;
    for title in &titles {
        for set in read.cheats("switch", &title.title_id).unwrap() {
            let text = read.cheat_text(&set).unwrap();
            assert_eq!(text.len() as i64, set.size);
            found_text = true;
        }
    }
    assert!(found_text);
}

#[test]
fn the_same_library_gives_the_same_files_and_a_new_export_replaces_the_tree() {
    let library = library();
    let (one, other) = (Folder::new(), Folder::new());
    export(&one, &library, &options(100));
    export(&other, &library, &options(100));
    assert!(snapshot(&one.0) == snapshot(&other.0), "byte for byte");
    // Again over the first, a day later and with another page size: the tree is written whole again
    export(&one, &library, &options(2));
    let after = snapshot(&one.0);
    assert!(after.keys().any(|path| path.ends_with("/pages/3.json")));
    // A file the export did not write stays where it is
    fs::write(one.0.join("README.txt"), b"mine").unwrap();
    export(&one, &library, &options(100));
    assert!(snapshot(&one.0).contains_key("README.txt"));
    assert!(
        !snapshot(&one.0)
            .keys()
            .any(|path| path.ends_with("/pages/3.json"))
    );
    // No half file is left
    assert!(!snapshot(&one.0).keys().any(|path| path.ends_with(".part")));
}

#[test]
fn a_page_of_apps_is_chained_and_ends_with_null() {
    let folder = Folder::new();
    export(&folder, &library(), &options(2));
    let page = |n: u32| -> Value {
        serde_json::from_slice(
            &fs::read(folder.0.join(format!("v1/apps/switch/pages/{n}.json"))).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(page(1)["next"], "2");
    assert_eq!(page(2)["next"], "3");
    let last = (1..).find(|n| page(*n)["next"].is_null()).unwrap();
    assert!(last >= 3);
    assert_eq!(page(1)["items"].as_array().unwrap().len(), 2);
    // A platform with nothing of a family has an empty first page
    let titles: Value =
        serde_json::from_slice(&fs::read(folder.0.join("v1/titles/android/pages/1.json")).unwrap())
            .unwrap();
    assert_eq!(titles["next"], Value::Null);
}

#[test]
fn what_cannot_be_overwritten_is_left_alone() {
    let library = library();
    let sink = |folder: &Folder| FolderSink::new(&folder.0).unwrap();

    // A lantern.json of a newer schema, nothing is written
    let folder = Folder::new();
    fs::write(
        folder.0.join("lantern.json"),
        br#"{"schema":2,"static":{}}"#,
    )
    .unwrap();
    let error = export_static_library(&library, &mut sink(&folder), &options(100)).unwrap_err();
    assert!(matches!(error, Error::NewerSchema { .. }), "{error:?}");
    assert_eq!(snapshot(&folder.0).len(), 1);

    // A v1/ that no earlier export wrote
    let folder = Folder::new();
    fs::create_dir_all(folder.0.join("v1")).unwrap();
    fs::write(folder.0.join("v1/mine.txt"), b"mine").unwrap();
    export_static_library(&library, &mut sink(&folder), &options(100)).unwrap_err();
    assert_eq!(snapshot(&folder.0).len(), 1);

    // The members of an earlier lantern.json that this version does not know are kept
    let folder = Folder::new();
    export(&folder, &library, &options(100));
    let mut hello: Value =
        serde_json::from_slice(&fs::read(folder.0.join("lantern.json")).unwrap()).unwrap();
    hello["later"] = json!({"kept": true});
    fs::write(
        folder.0.join("lantern.json"),
        serde_json::to_vec(&hello).unwrap(),
    )
    .unwrap();
    export(&folder, &library, &options(100));
    let hello: Value =
        serde_json::from_slice(&fs::read(folder.0.join("lantern.json")).unwrap()).unwrap();
    assert_eq!(hello["later"], json!({"kept": true}));
}

#[test]
fn options_the_protocol_does_not_allow_are_refused() {
    let library = library();
    let folder = Folder::new();
    let mut sink = FolderSink::new(&folder.0).unwrap();
    for bad in [
        StaticExportOptions::new("not-a-uid", "x", "2026-12-04T10:00:00Z"),
        StaticExportOptions::new(demo::UID, "", "2026-12-04T10:00:00Z"),
        StaticExportOptions::new(demo::UID, "x", "yesterday"),
        options(0),
        options(1001),
    ] {
        assert!(
            export_static_library(&library, &mut sink, &bad).is_err(),
            "{bad:?}"
        );
    }
    let mut elsewhere = options(100);
    elsewhere.platforms = vec!["../switch".to_owned()];
    assert!(export_static_library(&library, &mut sink, &elsewhere).is_err());
    assert!(snapshot(&folder.0).is_empty());
}

#[test]
fn platforms_can_be_chosen() {
    let folder = Folder::new();
    let mut only = options(100);
    only.platforms = vec!["switch".to_owned()];
    let mut sink = FolderSink::new(&folder.0).unwrap();
    let summary = export_static_library(&library(), &mut sink, &only).unwrap();
    assert_eq!(summary.platforms, ["switch"]);
    let read = StaticLibrary::open(FolderSource::new(&folder.0).unwrap()).unwrap();
    assert_eq!(read.platforms(), ["switch"]);
}

#[cfg(unix)]
#[test]
fn a_part_that_is_a_link_is_replaced_and_what_it_points_to_is_left_alone() {
    use lantern_protocol::server::static_export::StaticSink;
    let folder = Folder::new();
    let victim = folder.0.join("victim");
    fs::write(&victim, b"keep").unwrap();
    let site = folder.0.join("site");
    let mut sink = FolderSink::new(&site).unwrap();
    std::os::unix::fs::symlink(&victim, site.join("page.json.part")).unwrap();
    sink.begin("page.json").unwrap();
    sink.append(b"new").unwrap();
    sink.end(true).unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"keep");
    assert_eq!(fs::read(site.join("page.json")).unwrap(), b"new");
}
