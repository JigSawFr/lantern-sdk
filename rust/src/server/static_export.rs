//! Writing a static library (SPEC.md § 21): a [`Library`] written as the files of § 21.1, for a
//! web host (GitHub Pages, a NAS), a USB key or an SD card, with no server at all. The reading side is
//! [`crate::static_library`].
//!
//! - [`export_static_library`] reads a [`Library`] (what a server would serve: its apps, titles,
//!   homebrew and cheat sets, and their files) and writes `lantern.json` and `v1/` into a
//!   [`StaticSink`], the folder or the storage the application gives ([`FolderSink`] is a folder).
//! - The documents are those a server answers: the apps, titles and homebrew sorted by name as
//!   § 2.3 compares names, then by id; cut into pages of `page_size`, their cursors fixed (`"2"`,
//!   `"3"`… and `null` on the last); every file by its SHA-256 at `v1/blobs/sha256/<hex>`, its
//!   chunk index (§ 22.1) at `v1/chunks/sha256/<hex>.json`, a cheat set's text at
//!   `v1/cheats/<id>.txt`. The same library gives the same files, byte for byte, but for
//!   `generated`.
//! - A file is copied as it is, and checked again once copied, as a reader will check it (§ 6.6):
//!   a file that is not the one of its SHA-256 is never left in the library.
//! - An export replaces the `lantern.json` and `v1/` of an earlier one, and nothing else of the
//!   folder. It writes nothing over a `lantern.json` of a newer schema (§ 3.2), nor beside a `v1/`
//!   that no earlier export wrote, and keeps the members of the `lantern.json` it replaces that it
//!   does not know. `v1/` is written whole, then `lantern.json` last, so that a reader never sees
//!   a handshake without its pages.
//! - What a static library cannot answer is not written (§ 21.2): sections, changes, saves,
//!   requests, pairing, events, peers, sync and the rest; `features` says 0 for them.
//!
//! An image a title shows is a path relative to the root or an address of elsewhere (L-21.1-2): an
//! image the library holds on its own server (a path from `/`) has no file here and is left out of
//! the document; an address of elsewhere is marked `external`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::library::{File, Library};
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    Account, App, CheatSet, Handshake, HandshakeStatic, Homebrew, Image, Limits, Package, Software,
    Title,
};
use crate::homebrew::caseless_key;
use crate::limits::JSON_DOCUMENT;
use crate::static_library::{HANDSHAKE, NOT_STATIC, relative_ok};
use crate::vocabulary::{FAMILIES, is_platform, is_sha256_hex};

/// A name that goes into one segment of a path: 128 bytes at most.
const SEGMENT: usize = 128;
/// The most items a page holds (SPEC.md § 21.2).
const PAGE_MAX: usize = 1000;

/// Where a static library is written: a folder, a card, memory. The generator calls it from one
/// thread, one file at a time: [`begin`](Self::begin), [`append`](Self::append) as many times as it
/// needs, then [`end`](Self::end).
pub trait StaticSink {
    /// The bytes of the `lantern.json` that is there, or nothing when there is none.
    ///
    /// # Errors
    ///
    /// When the storage cannot be read.
    fn read_handshake(&mut self) -> io::Result<Option<Vec<u8>>>;

    /// Whether a `v1/` is there.
    ///
    /// # Errors
    ///
    /// When the storage cannot be read.
    fn has_tree(&mut self) -> io::Result<bool>;

    /// Removes `v1/` and everything in it.
    ///
    /// # Errors
    ///
    /// When the storage cannot be written.
    fn remove_tree(&mut self) -> io::Result<()>;

    /// Starts the file at `path` (relative to the root, [`relative_ok`], its folders made when they
    /// are not there). A reader sees it only once [`end`](Self::end)`(true)` has been called: a sink
    /// writes it under another name, then renames it, so that a reader never gets half a file
    /// (`lantern.json` especially).
    ///
    /// # Errors
    ///
    /// When the storage cannot be written.
    fn begin(&mut self, path: &str) -> io::Result<()>;

    /// Adds bytes to the file begun.
    ///
    /// # Errors
    ///
    /// When the storage cannot be written.
    fn append(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Ends the file; `keep` false throws what was written away (a file that did not check).
    ///
    /// # Errors
    ///
    /// When the storage cannot be written.
    fn end(&mut self, keep: bool) -> io::Result<()>;
}

/// A [`StaticSink`] on a folder of the file system.
#[derive(Debug)]
pub struct FolderSink {
    root: PathBuf,
    open: Option<(PathBuf, PathBuf, fs::File)>,
}

impl FolderSink {
    /// A sink on `root`, which is made when it is not there.
    ///
    /// # Errors
    ///
    /// When the folder cannot be made.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        Ok(Self { root, open: None })
    }
}

impl StaticSink for FolderSink {
    fn read_handshake(&mut self) -> io::Result<Option<Vec<u8>>> {
        match fs::read(self.root.join(HANDSHAKE)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn has_tree(&mut self) -> io::Result<bool> {
        Ok(self.root.join("v1").exists())
    }

    fn remove_tree(&mut self) -> io::Result<()> {
        match fs::remove_dir_all(self.root.join("v1")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn begin(&mut self, path: &str) -> io::Result<()> {
        if !relative_ok(path) || self.open.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a path below the root, one file at a time",
            ));
        }
        let target = self.root.join(path);
        if let Some(folder) = target.parent() {
            fs::create_dir_all(folder)?;
        }
        let mut name = target.file_name().unwrap_or_default().to_os_string();
        name.push(".part");
        let part = target.with_file_name(name);
        // What an earlier run left under this name goes first (removing a link removes the link, not what
        // it points to); the name is then made new, so that nothing is written through a link.
        match fs::remove_file(&part) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let file = crate::fsafe::create_new(&part, 0o644)?;
        self.open = Some((part, target, file));
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let (_, _, file) = self
            .open
            .as_mut()
            .ok_or_else(|| io::Error::other("no file begun"))?;
        file.write_all(bytes)
    }

    fn end(&mut self, keep: bool) -> io::Result<()> {
        let (part, target, file) = self
            .open
            .take()
            .ok_or_else(|| io::Error::other("no file begun"))?;
        if keep {
            file.sync_all()?;
            drop(file);
            fs::rename(&part, &target)?;
            crate::fsafe::sync_folder(&target);
            Ok(())
        } else {
            drop(file);
            fs::remove_file(part)
        }
    }
}

/// What a library is written as.
#[derive(Debug, Clone)]
pub struct StaticExportOptions {
    /// The library's `uid`, which never changes (SPEC.md § 4.2: a UUID of version 4 or 7, in
    /// lower case).
    pub uid: String,
    /// Its name.
    pub name: String,
    /// The language of its texts, asked of [`Library::titles`] and [`Library::homebrew`].
    pub language: String,
    /// When it was generated, UTC: `2026-12-04T10:00:00Z`. The core has no clock: the application
    /// gives the time.
    pub generated: String,
    /// The software that wrote it: this crate's when `None`.
    pub software: Option<(String, Option<String>)>,
    /// The platforms to write; empty: every one the library has something for.
    pub platforms: Vec<String>,
    /// Items per page, 1 to 1000 (SPEC.md § 21.2).
    pub page_size: usize,
}

impl StaticExportOptions {
    /// Options with the library's `uid` and name, English, pages of 100.
    #[must_use]
    pub fn new(uid: &str, name: &str, generated: &str) -> Self {
        Self {
            uid: uid.to_owned(),
            name: name.to_owned(),
            language: "en".to_owned(),
            generated: generated.to_owned(),
            software: None,
            platforms: Vec::new(),
            page_size: 100,
        }
    }
}

/// What an export wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticExportSummary {
    /// JSON documents, `lantern.json` included.
    pub documents: usize,
    /// Packages and cheat texts copied.
    pub files: usize,
    /// Chunk indexes.
    pub indexes: usize,
    /// The platforms written, sorted.
    pub platforms: Vec<String>,
}

fn usage(detail: impl Into<String>) -> Error {
    Error::document(detail.into())
}

fn io_error(e: &io::Error) -> Error {
    Error::document(format!("the storage failed: {e}"))
}

fn is_time(text: &str) -> bool {
    // 2026-12-04T10:00:00Z
    const SHAPE: &[u8] = b"dddd-dd-ddTdd:dd:ddZ";
    text.len() == SHAPE.len()
        && text.bytes().zip(SHAPE).all(|(c, s)| {
            if *s == b'd' {
                c.is_ascii_digit()
            } else {
                c == *s
            }
        })
}

/// A name that goes into a path of the library: one segment, nothing a path can mean.
fn segment_ok(value: &str, what: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > SEGMENT
        || matches!(value, "." | "..")
        || value.contains(['/', '\\'])
        || !relative_ok(value)
    {
        return Err(usage(format!(
            "{what} is not a name a static library can put in a path"
        )));
    }
    Ok(())
}

/// An image a static library can point at (L-21.1-2): a path relative to the root as it is; an
/// address of elsewhere marked external; one on the server's own origin (a path from `/`) has no
/// file here.
fn keep_image(image: &mut Image) -> bool {
    if image.external == Some(true) || relative_ok(&image.url) {
        return true;
    }
    let lower = image.url.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        image.external = Some(true);
        return true;
    }
    false
}

fn keep_images(
    icon: &mut Option<Image>,
    banner: Option<&mut Option<Image>>,
    screenshots: &mut Option<Vec<Image>>,
) {
    if icon.as_mut().is_some_and(|i| !keep_image(i)) {
        *icon = None;
    }
    if let Some(banner) = banner
        && banner.as_mut().is_some_and(|i| !keep_image(i))
    {
        *banner = None;
    }
    if let Some(shots) = screenshots {
        shots.retain_mut(keep_image);
    }
}

fn value_of<T: serde::Serialize>(item: &T) -> Result<Value> {
    serde_json::to_value(item).map_err(|e| usage(format!("a document cannot be written: {e}")))
}

fn bytes_of(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| usage(format!("a document cannot be written: {e}")))
}

/// The items of `platform`, by name as SPEC.md § 2.3 compares names, then by id as bytes.
fn by_name<'a, T>(
    all: &'a [T],
    platform: &str,
    of: impl Fn(&T) -> (&str, &str, &str),
) -> Vec<&'a T> {
    let mut keyed: Vec<(String, &str, &T)> = all
        .iter()
        .filter(|item| of(item).0 == platform)
        .map(|item| (caseless_key(of(item).1), of(item).2, item))
        .collect();
    keyed.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    keyed.into_iter().map(|(_, _, item)| item).collect()
}

#[allow(clippy::struct_excessive_bools)]
struct Exporter<'a> {
    library: &'a dyn Library,
    sink: &'a mut dyn StaticSink,
    options: &'a StaticExportOptions,
    previous: Option<Map<String, Value>>,
    tree: bool,
    apps: Vec<App>,
    titles: Vec<Title>,
    entries: Vec<Homebrew>,
    cheats: Vec<CheatSet>,
    chosen: Vec<String>,
    /// Path: the document's bytes.
    docs: BTreeMap<String, Vec<u8>>,
    /// SHA-256 in hex: the name of the file in the library.
    blobs: BTreeMap<String, String>,
    /// SHA-256 of the file in hex: its chunk index.
    indexes: BTreeMap<String, Vec<u8>>,
    /// The id of a cheat set: its path.
    texts: BTreeMap<String, String>,
    any_cheats: bool,
    offers_titles: bool,
    offers_homebrew: bool,
}

impl Exporter<'_> {
    fn check_options(&self) -> Result<()> {
        let o = self.options;
        if !super::valid_uid(&o.uid) {
            return Err(usage(
                "uid is a UUID of version 4 or 7, in lower case (SPEC.md 4.2)",
            ));
        }
        if o.name.is_empty() {
            return Err(usage("a library has a name"));
        }
        if !(1..=PAGE_MAX).contains(&o.page_size) {
            return Err(usage("page_size is 1 to 1000 (SPEC.md 21.2)"));
        }
        if !is_time(&o.generated) {
            return Err(usage("generated is a UTC time, 2026-12-04T10:00:00Z"));
        }
        if o.language.is_empty() {
            return Err(usage("a library has a language"));
        }
        Ok(())
    }

    /// The `lantern.json` that is there: of a newer schema, nothing is written (§ 3.2); of an
    /// earlier export, its unknown members are kept; beside a `v1/` that no earlier export wrote,
    /// nothing is written either.
    fn read_previous(&mut self) -> Result<()> {
        let text = self.sink.read_handshake().map_err(|e| io_error(&e))?;
        self.tree = self.sink.has_tree().map_err(|e| io_error(&e))?;
        if let Some(text) = text
            && let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(&text)
        {
            if root
                .get("schema")
                .and_then(Value::as_i64)
                .is_some_and(|schema| schema > SCHEMA)
            {
                return Err(Error::NewerSchema {
                    schema: root.get("schema").and_then(Value::as_i64).unwrap_or(0),
                    what:
                        "lantern.json is of a newer schema than this library writes: left as it is"
                            .to_owned(),
                });
            }
            if root.get("static").is_some_and(Value::is_object) {
                self.previous = Some(root);
            }
        }
        if self.tree && self.previous.is_none() {
            return Err(usage(
                "v1/ is not an earlier export's (no static lantern.json beside it): left as it is",
            ));
        }
        Ok(())
    }

    fn collect(&mut self) -> Result<()> {
        let fail = |e| usage(format!("the library failed: {e}"));
        let languages = vec![self.options.language.clone()];
        self.apps = self
            .library
            .apps()
            .map_err(fail)?
            .into_iter()
            .filter(|a| a.platform != "web")
            .collect();
        self.offers_titles = self.library.offers("titles");
        self.offers_homebrew = self.library.offers("homebrew");
        if self.offers_titles {
            self.titles = self.library.titles(&languages).map_err(fail)?;
        }
        if self.offers_homebrew {
            self.entries = self.library.homebrew(&languages).map_err(fail)?;
        }
        if self.library.offers("cheats") {
            self.cheats = self.library.cheats().map_err(fail)?;
        }
        let found: BTreeSet<&str> = self
            .apps
            .iter()
            .map(|a| a.platform.as_str())
            .chain(self.titles.iter().map(|t| t.platform.as_str()))
            .chain(self.entries.iter().map(|e| e.platform.as_str()))
            .chain(self.cheats.iter().map(|c| c.platform.as_str()))
            .collect();
        let chosen: BTreeSet<String> = if self.options.platforms.is_empty() {
            found.into_iter().map(str::to_owned).collect()
        } else {
            self.options.platforms.iter().cloned().collect()
        };
        for platform in &chosen {
            segment_ok(platform, "a platform")?;
            if !is_platform(platform) {
                return Err(usage(format!("{platform:?} is not a platform")));
            }
        }
        self.chosen = chosen.into_iter().collect();
        Ok(())
    }

    /// A file of the library by the SHA-256 the document gives, and the path it will be at.
    fn blob(&mut self, file: &str, sha256: &str, size: i64) -> Result<String> {
        let name = file.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        let found = self
            .library
            .file(name)
            .map_err(|e| usage(format!("the library failed: {e}")))?;
        if found.sha256 != sha256 || i64::try_from(found.size).ok() != Some(size) {
            return Err(usage(
                "a file of a document is not in the library with its size and SHA-256",
            ));
        }
        self.blobs.insert(sha256.to_owned(), name.to_owned());
        Ok(format!("v1/blobs/sha256/{sha256}"))
    }

    /// `chunks` made a path of the library (L-21.1-2), with the index it names kept to be written,
    /// or dropped when the library holds no index for the file (§ 22.1).
    fn chunked(
        &mut self,
        sha256: &str,
        chunks: &mut Option<crate::generated::models::ChunksRef>,
    ) -> Result<()> {
        let Some(reference) = chunks.as_mut() else {
            return Ok(());
        };
        let found = self
            .library
            .chunk_index(sha256)
            .map_err(|e| usage(format!("the library failed: {e}")))?;
        let Some(index) = found else {
            *chunks = None;
            return Ok(());
        };
        if index.size > JSON_DOCUMENT as u64 {
            return Err(usage(
                "a chunk index beyond SPEC.md 13's limit of a document",
            ));
        }
        let mut bytes = Vec::new();
        (index.open)()
            .and_then(|source| {
                source
                    .take(index.size.saturating_add(1))
                    .read_to_end(&mut bytes)
            })
            .map_err(|e| io_error(&e))?;
        // The bytes whose size and SHA-256 `chunks` gives (§ 22.1)
        if i64::try_from(bytes.len()).ok() != Some(reference.size)
            || crate::digest::sha256_hex(&bytes) != reference.sha256
        {
            return Err(usage(
                "a chunk index is not the file its `chunks` gives the size and SHA-256 of",
            ));
        }
        reference.url = format!("v1/chunks/sha256/{sha256}.json");
        self.indexes.insert(sha256.to_owned(), bytes);
        Ok(())
    }

    /// A listing cut into pages of `page_size`, their cursors fixed: `"<n+1>"`, null on the last
    /// (§ 21.1).
    fn pages(
        &mut self,
        family: &str,
        platform: &str,
        member: &str,
        items: &[Value],
        total: bool,
        unknown: bool,
    ) -> Result<()> {
        let size = self.options.page_size;
        let count = items.len().div_ceil(size).max(1);
        for n in 1..=count {
            let from = (n - 1) * size;
            let to = items.len().min(n * size);
            let mut doc = Map::new();
            doc.insert("schema".to_owned(), json!(SCHEMA));
            doc.insert(
                member.to_owned(),
                Value::Array(items.get(from..to).unwrap_or_default().to_vec()),
            );
            if total {
                doc.insert("total".to_owned(), json!(items.len()));
            }
            if unknown {
                doc.insert("unknown".to_owned(), json!([]));
            }
            doc.insert(
                "next".to_owned(),
                if n < count {
                    json!((n + 1).to_string())
                } else {
                    Value::Null
                },
            );
            self.docs.insert(
                format!("v1/{family}/{platform}/pages/{n}.json"),
                bytes_of(&Value::Object(doc))?,
            );
        }
        Ok(())
    }

    fn package_file(&mut self, package: &mut Package) -> Result<()> {
        let path = self.blob(&package.file, &package.sha256, package.size)?;
        package.file = path;
        let sha256 = package.sha256.clone();
        self.chunked(&sha256, &mut package.chunks)
    }

    fn build_platform(&mut self, platform: &str) -> Result<()> {
        // The apps
        let mut items = Vec::new();
        let apps: Vec<App> = by_name(&self.apps, platform, |a| {
            (&a.platform, a.name.as_deref().unwrap_or(""), &a.id)
        })
        .into_iter()
        .cloned()
        .collect();
        for mut app in apps {
            app.file = self.blob(&app.file, &app.sha256, app.size)?;
            let sha256 = app.sha256.clone();
            self.chunked(&sha256, &mut app.chunks)?;
            items.push(value_of(&app)?);
        }
        self.pages("apps", platform, "items", &items, true, false)?;

        // The titles: a document of its own, and the page's item
        items.clear();
        let titles: Vec<Title> = by_name(&self.titles, platform, |t| {
            (&t.platform, &t.name, &t.title_id)
        })
        .into_iter()
        .cloned()
        .collect();
        for mut title in titles {
            segment_ok(&title.title_id, "a title_id")?;
            keep_images(
                &mut title.icon,
                Some(&mut title.banner),
                &mut title.screenshots,
            );
            title.schema = None;
            let item = value_of(&title)?;
            title.schema = Some(SCHEMA);
            self.docs.insert(
                format!("v1/titles/{platform}/{}.json", title.title_id),
                bytes_of(&value_of(&title)?)?,
            );
            items.push(item);
        }
        self.pages("titles", platform, "titles", &items, false, true)?;

        // The homebrew: the entry with its manifests, the page's item without
        items.clear();
        let entries: Vec<Homebrew> =
            by_name(&self.entries, platform, |e| (&e.platform, &e.name, &e.id))
                .into_iter()
                .cloned()
                .collect();
        for mut entry in entries {
            segment_ok(&entry.id, "a homebrew id")?;
            keep_images(&mut entry.icon, None, &mut entry.screenshots);
            self.package_file(&mut entry.package)?;
            for extra in entry.packages.iter_mut().flatten() {
                self.package_file(extra)?;
            }
            let mut listed = entry.clone();
            listed.schema = None;
            listed.package.manifest = None;
            for extra in listed.packages.iter_mut().flatten() {
                extra.manifest = None;
            }
            items.push(value_of(&listed)?);
            entry.schema = Some(SCHEMA);
            self.docs.insert(
                format!("v1/homebrew/{platform}/{}.json", entry.id),
                bytes_of(&value_of(&entry)?)?,
            );
        }
        self.pages("homebrew", platform, "items", &items, true, false)
    }

    /// The cheat sets, a document per title (§ 21.1) and a text per set.
    fn build_cheats(&mut self) -> Result<()> {
        let mut sorted: Vec<(String, &CheatSet)> = self
            .cheats
            .iter()
            .filter(|set| self.chosen.contains(&set.platform))
            .map(|set| (caseless_key(set.source.as_deref().unwrap_or("")), set))
            .collect();
        sorted.sort_by(|(a_source, a), (b_source, b)| {
            (&a.platform, &a.title_id, &a.build_id, a_source, &a.id).cmp(&(
                &b.platform,
                &b.title_id,
                &b.build_id,
                b_source,
                &b.id,
            ))
        });
        let mut texts = BTreeMap::new();
        let mut docs = BTreeMap::new();
        let mut at = 0;
        while at < sorted.len() {
            let Some(&(_, first)) = sorted.get(at) else {
                break;
            };
            segment_ok(&first.title_id, "a title_id")?;
            let mut sets = Vec::new();
            while let Some((_, set)) = sorted.get(at)
                && set.platform == first.platform
                && set.title_id == first.title_id
            {
                segment_ok(&set.id, "a cheat set id")?;
                let text = self
                    .library
                    .cheat_file(&set.id)
                    .map_err(|e| usage(format!("the library failed: {e}")))?;
                if text.sha256 != set.sha256 || i64::try_from(text.size).ok() != Some(set.size) {
                    return Err(usage(
                        "a cheat set has no text of its size and SHA-256 in the library",
                    ));
                }
                texts.insert(set.id.clone(), format!("v1/cheats/{}.txt", set.id));
                let mut listed = (*set).clone();
                listed.schema = None;
                sets.push(value_of(&listed)?);
                at += 1;
            }
            docs.insert(
                format!("v1/cheats/{}/{}.json", first.platform, first.title_id),
                bytes_of(&json!({"schema": SCHEMA, "cheats": sets}))?,
            );
        }
        self.any_cheats = !texts.is_empty();
        self.texts = texts;
        self.docs.extend(docs);
        Ok(())
    }

    /// `lantern.json` (§ 21.2): anonymous, the families a static library can answer, no more.
    fn hello(&self) -> Result<Vec<u8>> {
        let (name, version) = self.options.software.clone().unwrap_or_else(|| {
            (
                "lantern-protocol".to_owned(),
                Some(env!("CARGO_PKG_VERSION").to_owned()),
            )
        });
        let mut features: BTreeMap<String, i64> =
            FAMILIES.iter().map(|f| ((*f).to_owned(), 0)).collect();
        let offered = [
            ("library", true),
            ("titles", self.offers_titles),
            ("homebrew", self.offers_homebrew),
            ("cheats", self.any_cheats),
            ("deltas", !self.indexes.is_empty()),
        ];
        for (family, yes) in offered {
            debug_assert!(!NOT_STATIC.contains(&family));
            features.insert(family.to_owned(), i64::from(yes) * SCHEMA);
        }
        let mut scopes = vec!["library".to_owned()];
        if self.any_cheats {
            scopes.push("cheats".to_owned());
        }
        let mut hello = Handshake {
            schema: SCHEMA,
            uid: self.options.uid.clone(),
            name: self.options.name.clone(),
            software: Some(Software {
                name: Some(name),
                version,
                extra: Map::new(),
            }),
            base: ".".to_owned(),
            versions: vec![1],
            platforms: self.chosen.clone(),
            account: Account {
                state: "anonymous".to_owned(),
                scopes,
                ..Account::default()
            },
            features,
            limits: Some(Limits {
                page_size: Some(i64::try_from(self.options.page_size).unwrap_or(i64::MAX)),
                ..Limits::default()
            }),
            language: Some(self.options.language.clone()),
            r#static: Some(HandshakeStatic {
                generated: self.options.generated.clone(),
                page_size: i64::try_from(self.options.page_size).unwrap_or(i64::MAX),
                extra: Map::new(),
            }),
            ..Handshake::default()
        };
        // What an earlier export's lantern.json held that this does not know, kept as it was
        if let Some(previous) = &self.previous {
            const KNOWN: [&str; 15] = [
                "schema",
                "uid",
                "name",
                "software",
                "base",
                "versions",
                "platforms",
                "motd",
                "account",
                "features",
                "limits",
                "language",
                "auth",
                "peers",
                "static",
            ];
            for (key, value) in previous {
                if !KNOWN.contains(&key.as_str()) {
                    hello.extra.insert(key.clone(), value.clone());
                }
            }
        }
        bytes_of(&value_of(&hello)?)
    }

    fn put(&mut self, path: &str, bytes: &[u8]) -> Result<()> {
        self.sink.begin(path).map_err(|e| io_error(&e))?;
        if let Err(e) = self.sink.append(bytes) {
            let _ = self.sink.end(false);
            return Err(io_error(&e));
        }
        self.sink.end(true).map_err(|e| io_error(&e))
    }

    /// A file of the library copied as it is, and checked again once copied, as a reader will
    /// (§ 6.6).
    fn copy(&mut self, path: &str, file: &File, size: u64, sha256: &str) -> Result<()> {
        let mut source = (file.open)().map_err(|e| io_error(&e))?;
        self.sink.begin(path).map_err(|e| io_error(&e))?;
        let mut buffer = vec![0u8; 64 * 1024];
        let mut hash = Sha256::new();
        let mut offset = 0u64;
        while offset < size {
            let want = usize::try_from(size - offset).map_or(buffer.len(), |n| n.min(buffer.len()));
            let Some(chunk) = buffer.get_mut(..want) else {
                let _ = self.sink.end(false);
                return Err(usage("a buffer shorter than its read"));
            };
            let got = match source.read(chunk) {
                Ok(0) => {
                    let _ = self.sink.end(false);
                    return Err(usage("a file of the library is shorter than its size"));
                }
                Ok(got) => got,
                Err(e) => {
                    let _ = self.sink.end(false);
                    return Err(io_error(&e));
                }
            };
            let read = buffer.get(..got).unwrap_or_default();
            hash.update(read);
            if let Err(e) = self.sink.append(read) {
                let _ = self.sink.end(false);
                return Err(io_error(&e));
            }
            offset += got as u64;
        }
        if crate::bytes::to_hex(&hash.finalize()) != sha256 {
            let _ = self.sink.end(false);
            return Err(usage(
                "a file of the library is not the file of its SHA-256 once copied",
            ));
        }
        self.sink.end(true).map_err(|e| io_error(&e))
    }

    /// `v1/` whole, then `lantern.json` last, so that a reader never sees a handshake without its
    /// pages.
    fn write_all(&mut self) -> Result<StaticExportSummary> {
        if self.tree {
            self.sink.remove_tree().map_err(|e| io_error(&e))?;
        }
        let docs = std::mem::take(&mut self.docs);
        for (path, bytes) in &docs {
            self.put(path, bytes)?;
        }
        let indexes = std::mem::take(&mut self.indexes);
        for (hex, bytes) in &indexes {
            self.put(&format!("v1/chunks/sha256/{hex}.json"), bytes)?;
        }
        let blobs = std::mem::take(&mut self.blobs);
        for (hex, name) in &blobs {
            let file = self
                .library
                .file(name)
                .map_err(|e| usage(format!("the library failed: {e}")))?;
            if !is_sha256_hex(hex) {
                return Err(usage("a file of the library is gone"));
            }
            let size = file.size;
            self.copy(&format!("v1/blobs/sha256/{hex}"), &file, size, hex)?;
        }
        let texts = std::mem::take(&mut self.texts);
        for (id, path) in &texts {
            let file = self
                .library
                .cheat_file(id)
                .map_err(|e| usage(format!("the library failed: {e}")))?;
            let (size, sha256) = (file.size, file.sha256.clone());
            self.copy(path, &file, size, &sha256)?;
        }
        // `hello` counts the indexes written
        self.indexes = indexes;
        let hello = self.hello()?;
        self.put(HANDSHAKE, &hello)?;
        Ok(StaticExportSummary {
            documents: docs.len() + 1,
            files: blobs.len() + texts.len(),
            indexes: self.indexes.len(),
            platforms: self.chosen.clone(),
        })
    }

    fn run(&mut self) -> Result<StaticExportSummary> {
        self.check_options()?;
        self.read_previous()?;
        self.collect()?;
        for platform in self.chosen.clone() {
            self.build_platform(&platform)?;
        }
        self.build_cheats()?;
        self.write_all()
    }
}

/// Writes `library` as a static library into `sink`. The families it writes are those the library
/// offers (apps always; titles, homebrew and cheats when it says so).
///
/// # Errors
///
/// [`Error::Document`] for options the protocol does not allow, a document that is not what a
/// static library may hold (a file the library does not have, of another size or SHA-256), a
/// `lantern.json` that a `v1/` no earlier export wrote sits beside, a file that did not check once
/// copied, or a library or a sink that failed; [`Error::NewerSchema`] for a `lantern.json` of a
/// newer schema (nothing is written then). Nothing is written until every document is built.
pub fn export_static_library(
    library: &dyn Library,
    sink: &mut dyn StaticSink,
    options: &StaticExportOptions,
) -> Result<StaticExportSummary> {
    Exporter {
        library,
        sink,
        options,
        previous: None,
        tree: false,
        apps: Vec::new(),
        titles: Vec::new(),
        entries: Vec::new(),
        cheats: Vec::new(),
        chosen: Vec::new(),
        docs: BTreeMap::new(),
        blobs: BTreeMap::new(),
        indexes: BTreeMap::new(),
        texts: BTreeMap::new(),
        any_cheats: false,
        offers_titles: false,
        offers_homebrew: false,
    }
    .run()
}
