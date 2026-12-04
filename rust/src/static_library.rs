//! Static libraries (SPEC.md § 21): a library served as files, on a web host
//! or on a storage read with no server at all.
//!
//! This module holds the layout (each read route's file below the library's
//! root, [`Layout`]), the rule for the paths its documents hold
//! ([`relative_ok`]), and [`StaticLibrary`], which reads one over any
//! [`StaticSource`]: a folder ([`FolderSource`]) or HTTP(S) over the caller's
//! [`Transport`] ([`TransportSource`]). [`find_library`] tells a server from a
//! static library at an address (L-21.3-3).
//!
//! What a static library cannot answer, the reader computes from its pages
//! (§ 21.3): what a device is missing (§ 6.3's rules, L-21.3-2) and the updates
//! of homebrew. Every file it reads is checked by its size and SHA-256, as
//! from a server (L-21.3-1), and its documents are JSON whatever their
//! `Content-Type`. A document of a newer `schema` is [`Error::NewerSchema`]:
//! treat it as absent, and never write over it.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use url::Url;

use crate::chunks::{ChunkList, Piece, assemble, delta_plan, read_chunk_index};
use crate::client::DeltaReport;
use crate::documents::{SCHEMA, read, schema_of};
use crate::download::{DownloadSink, Expected, Verifier};
use crate::error::{Error, Result};
use crate::generated::models::{
    App, AppsPage, CheatSet, CheatSets, ChunksRef, Handshake, Homebrew, HomebrewPage, InstalledApp,
    Package, Title, Titles,
};
use crate::homebrew::check_package;
use crate::http::{content_range, origin, plain_http_allowed};
use crate::limits::{CHEAT_SET, CHUNK_INDEX, JSON_DOCUMENT, PAGES, clip, load_json};
use crate::missing::missing;
use crate::transport::{Headers, Request, Transport, read_body};
use crate::vocabulary::{is_platform, is_sha256_hex};

/// The handshake's file (SPEC.md § 21.1).
pub const HANDSHAKE: &str = "lantern.json";

/// The families a static library cannot offer (SPEC.md § 21.2, L-21.2-1): its
/// handshake gives 0 to each.
pub const NOT_STATIC: [&str; 11] = [
    "changes",
    "sections",
    "saves",
    "encrypted_saves",
    "requests",
    "pairing",
    "signatures",
    "admin",
    "events",
    "peers",
    "sync",
];

/// The most a path may hold (SPEC.md § 21.1, L-21.1-2).
const PATH_MAX: usize = 4096;

/// The file of a read route, relative to the root (SPEC.md § 21.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layout<'a> {
    /// The handshake, `lantern.json`.
    Handshake,
    /// Page `page` (from 1) of a platform's apps.
    Apps {
        /// The platform.
        platform: &'a str,
        /// The page, counted from 1.
        page: u32,
    },
    /// Page `page` (from 1) of a platform's titles.
    Titles {
        /// The platform.
        platform: &'a str,
        /// The page, counted from 1.
        page: u32,
    },
    /// Page `page` (from 1) of a platform's homebrew.
    HomebrewPage {
        /// The platform.
        platform: &'a str,
        /// The page, counted from 1.
        page: u32,
    },
    /// One title.
    Title {
        /// The platform.
        platform: &'a str,
        /// The title's id.
        title_id: &'a str,
    },
    /// One homebrew entry, with its manifests.
    Homebrew {
        /// The platform.
        platform: &'a str,
        /// The entry's id.
        id: &'a str,
    },
    /// A title's cheat sets.
    Cheats {
        /// The platform.
        platform: &'a str,
        /// The title's id.
        title_id: &'a str,
    },
    /// A cheat set's text.
    CheatText {
        /// The set's id.
        id: &'a str,
    },
    /// A file, named by its SHA-256 (lower-case hex).
    Blob {
        /// The file's SHA-256.
        sha256: &'a str,
    },
    /// A file's chunk index, named by the file's SHA-256 (lower-case hex).
    Chunks {
        /// The file's SHA-256.
        sha256: &'a str,
    },
}

fn segment<'v>(value: &'v str, what: &str) -> Result<&'v str> {
    if value.is_empty() || value.contains(['/', '\\']) || value == "." || value == ".." {
        return Err(Error::field(format!("a {what} is needed"), "path"));
    }
    Ok(value)
}

fn page_of(page: u32) -> Result<u32> {
    if page < 1 {
        return Err(Error::field("pages count from 1", "page"));
    }
    Ok(page)
}

impl Layout<'_> {
    /// The path of the file, below the root.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] when a part is empty, holds a `/` or a `\`, or is
    /// `.` or `..`; for a page below 1; for a file that is not named by a
    /// SHA-256.
    pub fn path(&self) -> Result<String> {
        Ok(match *self {
            Layout::Handshake => HANDSHAKE.to_owned(),
            Layout::Apps { platform, page } => format!(
                "v1/apps/{}/pages/{}.json",
                segment(platform, "platform")?,
                page_of(page)?
            ),
            Layout::Titles { platform, page } => format!(
                "v1/titles/{}/pages/{}.json",
                segment(platform, "platform")?,
                page_of(page)?
            ),
            Layout::HomebrewPage { platform, page } => format!(
                "v1/homebrew/{}/pages/{}.json",
                segment(platform, "platform")?,
                page_of(page)?
            ),
            Layout::Title { platform, title_id } => format!(
                "v1/titles/{}/{}.json",
                segment(platform, "platform")?,
                segment(title_id, "title id")?
            ),
            Layout::Homebrew { platform, id } => format!(
                "v1/homebrew/{}/{}.json",
                segment(platform, "platform")?,
                segment(id, "homebrew id")?
            ),
            Layout::Cheats { platform, title_id } => format!(
                "v1/cheats/{}/{}.json",
                segment(platform, "platform")?,
                segment(title_id, "title id")?
            ),
            Layout::CheatText { id } => format!("v1/cheats/{}.txt", segment(id, "cheat set id")?),
            Layout::Blob { sha256 } => format!("v1/blobs/sha256/{}", named(sha256, "a blob")?),
            Layout::Chunks { sha256 } => {
                format!("v1/chunks/sha256/{}.json", named(sha256, "a chunk index")?)
            }
        })
    }
}

fn named<'v>(sha256: &'v str, what: &str) -> Result<&'v str> {
    if !is_sha256_hex(sha256) {
        return Err(Error::field(
            format!("{what} is named by its SHA-256"),
            "path",
        ));
    }
    Ok(sha256)
}

/// Whether a document's `file` or image `url` is a path relative to the root
/// (SPEC.md § 21.1, L-21.1-2): no scheme, no leading `/`, no `..` part, no
/// `\`, no query.
#[must_use]
pub fn relative_ok(path: &str) -> bool {
    if path.is_empty()
        || path.chars().count() > PATH_MAX
        || path.starts_with('/')
        || path.contains(['\\', '?', '#'])
    {
        return false;
    }
    let mut chars = path.chars();
    if chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        let scheme = chars
            .by_ref()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')));
        if scheme == Some(':') {
            return false;
        }
    }
    !path.split('/').any(|part| part == "..")
}

/// Where a static library's files are read from: a web host, a folder.
pub trait StaticSource {
    /// What it is, for errors.
    fn describe(&self) -> String;

    /// A file's bytes, `limit` at most; `None` when it is not there.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] beyond `limit` or for a path that is not below the
    /// root; [`Error::Transport`] when the read fails.
    fn read(&self, rel: &str, limit: usize) -> Result<Option<Vec<u8>>>;

    /// A file's bytes as a stream; `None` when it is not there.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    fn open(&self, rel: &str) -> Result<Option<Box<dyn Read + Send>>>;

    /// Whether [`range`](Self::range) works: a source without it reads a file
    /// whole (SPEC.md § 22.3, L-22.3-4).
    fn ranges(&self) -> bool {
        false
    }

    /// The bytes `start` to `end` (inclusive) of a file, exactly those;
    /// `None` when it is not there.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read); [`Error::UnexpectedResponse`] or
    /// [`Error::Document`] when the source gives anything but those bytes.
    fn range(&self, rel: &str, start: u64, end: u64) -> Result<Option<Vec<u8>>> {
        let _ = (rel, start, end);
        Ok(None)
    }
}

/// A static library in a folder: a storage the device reads, with no server.
#[derive(Debug, Clone)]
pub struct FolderSource {
    root: PathBuf,
}

impl FolderSource {
    /// The library whose root is the folder `root`.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when the folder cannot be read.
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root
            .as_ref()
            .canonicalize()
            .map_err(|e| Error::Transport(format!("{}: {e}", root.as_ref().display())))?;
        Ok(Self { root })
    }

    /// The file's path, when it is there and below the root (a link leading
    /// out of it is refused).
    fn locate(&self, rel: &str) -> Result<Option<PathBuf>> {
        if !relative_ok(rel) {
            return Err(not_below(rel));
        }
        let resolved = match self.root.join(rel).canonicalize() {
            Ok(path) => path,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Transport(format!("{}: {e}", clip(rel, 80)))),
        };
        if !resolved.starts_with(&self.root) {
            return Err(not_below(rel));
        }
        Ok(resolved.is_file().then_some(resolved))
    }
}

fn not_below(rel: &str) -> Error {
    Error::field(
        format!("{} is not a path below the root", clip(rel, 80)),
        "path",
    )
}

impl StaticSource for FolderSource {
    fn describe(&self) -> String {
        self.root.display().to_string()
    }

    fn read(&self, rel: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(path) = self.locate(rel)? else {
            return Ok(None);
        };
        let mut file = open_file(&path, rel)?;
        read_body(&mut file, limit, rel).map(Some)
    }

    fn open(&self, rel: &str) -> Result<Option<Box<dyn Read + Send>>> {
        let Some(path) = self.locate(rel)? else {
            return Ok(None);
        };
        Ok(Some(Box::new(open_file(&path, rel)?)))
    }

    fn ranges(&self) -> bool {
        true
    }

    fn range(&self, rel: &str, start: u64, end: u64) -> Result<Option<Vec<u8>>> {
        let Some(path) = self.locate(rel)? else {
            return Ok(None);
        };
        let length = end
            .checked_sub(start)
            .and_then(|n| usize::try_from(n.checked_add(1)?).ok())
            .ok_or_else(|| Error::field("a range that ends before it starts", rel))?;
        let mut file = open_file(&path, rel)?;
        file.seek(SeekFrom::Start(start))
            .map_err(|e| Error::Transport(format!("{}: {e}", clip(rel, 80))))?;
        let mut data = vec![0u8; length];
        file.read_exact(&mut data).map_err(|e| {
            Error::document(format!(
                "{}: {length} bytes from {start}: {e}",
                clip(rel, 80)
            ))
        })?;
        Ok(Some(data))
    }
}

fn open_file(path: &Path, rel: &str) -> Result<File> {
    File::open(path).map_err(|e| Error::Transport(format!("{}: {e}", clip(rel, 80))))
}

/// A static library over HTTP(S), the requests sent by the caller's
/// [`Transport`]: HTTPS, or plain HTTP on loopback (SPEC.md § 2, § 21.3). No
/// credential is sent and no redirect is followed; whatever the
/// `Content-Type`, a document is read as JSON. The files are asked for
/// without a content coding (`Accept-Encoding: identity`): a transport that
/// decodes one hands over the bytes decoded, and one that does not gets a file
/// it can check.
#[derive(Debug)]
pub struct TransportSource<T: Transport> {
    transport: T,
    root: Url,
    timeout: Duration,
}

impl<T: Transport> TransportSource<T> {
    /// The library at `root` (an address, with or without its last `/`).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] when `root` is not an absolute http(s) URL or has a
    /// query; [`Error::InsecureTransport`] for plain HTTP off loopback.
    pub fn new(transport: T, root: &str) -> Result<Self> {
        origin(root)?;
        let mut url = Url::parse(root)
            .map_err(|_| Error::field(format!("{} is not an address", clip(root, 100)), "root"))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(Error::field("a static library's root has no query", "root"));
        }
        if !plain_http_allowed(url.as_str())? {
            return Err(Error::InsecureTransport(format!(
                "{url}: plain HTTP is allowed only to a loopback address (SPEC.md § 2)"
            )));
        }
        if !url.path().ends_with('/') {
            let path = format!("{}/", url.path());
            url.set_path(&path);
        }
        Ok(Self {
            transport,
            root: url,
            timeout: Duration::from_secs(30),
        })
    }

    /// Waits `timeout` for an answer's headers, and between two reads of its body.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The root, ending in `/`.
    #[must_use]
    pub fn root(&self) -> &str {
        self.root.as_str()
    }

    /// The answer to a GET of `rel` with status `ok`; `None` for a 404 or a 410.
    fn get(
        &self,
        rel: &str,
        range: Option<(u64, u64)>,
        ok: u16,
    ) -> Result<Option<crate::transport::Response>> {
        if !relative_ok(rel) {
            return Err(not_below(rel));
        }
        let url = self.root.join(rel).map_err(|_| not_below(rel))?.to_string();
        let mut headers = Headers::new();
        headers.set(
            "User-Agent",
            format!("lantern-protocol/{} (rust)", env!("CARGO_PKG_VERSION")),
        );
        headers.set("Accept", "*/*");
        headers.set("Accept-Encoding", "identity");
        if let Some((start, end)) = range {
            headers.set("Range", format!("bytes={start}-{end}"));
        }
        let request = Request {
            method: "GET".to_owned(),
            url,
            headers,
            body: Vec::new(),
        };
        let response = self.transport.send(&request, self.timeout)?;
        if response.status == 404 || response.status == 410 {
            return Ok(None);
        }
        if response.status != ok {
            // A redirect is not followed: a static library's files are not routes (§ 2.4).
            return Err(Error::UnexpectedResponse {
                message: format!("{}: status {}", clip(rel, 80), response.status),
                status: Some(response.status),
            });
        }
        if let Some(coding) = response.headers.get("Content-Encoding")
            && !coding.trim().eq_ignore_ascii_case("identity")
        {
            return Err(Error::UnexpectedResponse {
                message: format!("{}: served with Content-Encoding {coding:?}", clip(rel, 80)),
                status: Some(response.status),
            });
        }
        Ok(Some(response))
    }
}

impl<T: Transport> StaticSource for TransportSource<T> {
    fn describe(&self) -> String {
        self.root.to_string()
    }

    fn read(&self, rel: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let Some(mut response) = self.get(rel, None, 200)? else {
            return Ok(None);
        };
        read_body(&mut response.body, limit, rel).map(Some)
    }

    fn open(&self, rel: &str) -> Result<Option<Box<dyn Read + Send>>> {
        Ok(self.get(rel, None, 200)?.map(|r| r.body))
    }

    fn ranges(&self) -> bool {
        true
    }

    /// A 206 whose `Content-Range` is the one asked for, read up to its length
    /// and no more (L-22.3-3).
    fn range(&self, rel: &str, start: u64, end: u64) -> Result<Option<Vec<u8>>> {
        let Some(mut response) = self.get(rel, Some((start, end)), 206)? else {
            return Ok(None);
        };
        let given = response.headers.get("Content-Range").unwrap_or("");
        match content_range(given) {
            Some((first, last, _)) if first == start && last == end => {}
            _ => {
                return Err(Error::UnexpectedResponse {
                    message: format!(
                        "{}: Content-Range is not bytes {start}-{end}",
                        clip(rel, 80)
                    ),
                    status: Some(206),
                });
            }
        }
        let length = usize::try_from(end - start + 1).unwrap_or(usize::MAX);
        let data = read_body(&mut response.body, length, rel)
            .map_err(|_| Error::document(format!("more than the {length} bytes asked for")))?;
        if data.len() != length {
            return Err(Error::document(format!(
                "{} bytes for a range of {length}",
                data.len()
            )));
        }
        Ok(Some(data))
    }
}

/// A document of the library: JSON whatever its type, within SPEC.md § 13's
/// limits, of a `schema` this library reads. `None` when the file is not there.
///
/// # Errors
///
/// [`Error::NewerSchema`] for a newer `schema` (treat the document as absent);
/// [`Error::Document`] for one that is not a `T`.
pub fn read_document<T: DeserializeOwned>(
    source: &dyn StaticSource,
    rel: &str,
) -> Result<Option<T>> {
    let Some(raw) = source.read(rel, JSON_DOCUMENT)? else {
        return Ok(None);
    };
    let doc = load_json(&raw, JSON_DOCUMENT, rel)?;
    let schema = schema_of(&doc, rel)?;
    if schema > SCHEMA {
        return Err(Error::NewerSchema {
            what: rel.to_owned(),
            schema,
        });
    }
    read(doc, SCHEMA, rel)
}

/// What a page of a listing holds.
trait Listing: DeserializeOwned {
    type Item;
    /// The items, and the cursor of the next page.
    fn split(self) -> (Vec<Self::Item>, Option<String>);
}

impl Listing for AppsPage {
    type Item = App;
    fn split(self) -> (Vec<App>, Option<String>) {
        (self.items, self.next)
    }
}

impl Listing for HomebrewPage {
    type Item = Homebrew;
    fn split(self) -> (Vec<Homebrew>, Option<String>) {
        (self.items, self.next)
    }
}

impl Listing for Titles {
    type Item = Title;
    fn split(self) -> (Vec<Title>, Option<String>) {
        (self.titles, self.next.flatten())
    }
}

/// A static library read as a client reads a server (SPEC.md § 21.3): its
/// handshake, pages, titles, homebrew and cheat sets, and its files checked by
/// their size and SHA-256.
#[derive(Debug)]
pub struct StaticLibrary<S: StaticSource> {
    source: S,
    hello: Handshake,
}

impl<S: StaticSource> StaticLibrary<S> {
    /// Reads a static library's `lantern.json`.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedResponse`] (404) when there is none;
    /// [`Error::Document`] for a handshake without `static` or that does not
    /// follow version 1; [`Error::NewerSchema`] for a newer one.
    pub fn open(source: S) -> Result<Self> {
        let hello = read_document::<Handshake>(&source, HANDSHAKE)?.ok_or_else(|| {
            Error::UnexpectedResponse {
                message: format!("{}: no {HANDSHAKE}", source.describe()),
                status: Some(404),
            }
        })?;
        if hello.r#static.is_none() {
            return Err(Error::field(
                "a handshake without static: not a static library",
                HANDSHAKE,
            ));
        }
        if !hello.versions.contains(&1) {
            return Err(Error::document(
                "the library does not follow version 1 of the protocol",
            ));
        }
        Ok(Self { source, hello })
    }

    /// Its handshake.
    #[must_use]
    pub fn handshake(&self) -> &Handshake {
        &self.hello
    }

    /// Where its files are read from.
    #[must_use]
    pub fn source(&self) -> &S {
        &self.source
    }

    /// When its files were written: a client reads its pages again when this
    /// changed (§ 21.3).
    #[must_use]
    pub fn generated(&self) -> &str {
        self.hello
            .r#static
            .as_ref()
            .map_or("", |s| s.generated.as_str())
    }

    /// The platforms it holds.
    #[must_use]
    pub fn platforms(&self) -> &[String] {
        &self.hello.platforms
    }

    fn platform(platform: &str) -> Result<&str> {
        if !is_platform(platform) {
            return Err(Error::field(
                format!("{} is not a platform's name", clip(platform, 40)),
                "platform",
            ));
        }
        Ok(platform)
    }

    /// Every item of a platform's pages, chained by `next` (§ 21.1).
    fn listing<L: Listing>(
        &self,
        platform: &str,
        path: impl Fn(&str, u32) -> Layout<'_>,
    ) -> Result<Vec<L::Item>> {
        let platform = Self::platform(platform)?;
        let mut out = Vec::new();
        if !self.hello.platforms.iter().any(|p| p == platform) {
            return Ok(out);
        }
        for n in 1..=u32::try_from(PAGES).unwrap_or(u32::MAX) {
            let rel = path(platform, n).path()?;
            let Some(page) = read_document::<L>(&self.source, &rel)? else {
                if n == 1 {
                    return Ok(out); // a family it does not have
                }
                return Err(Error::field(
                    format!("page {} points at page {n}, which is not there", n - 1),
                    rel,
                ));
            };
            let (items, next) = page.split();
            out.extend(items);
            match next {
                None => return Ok(out),
                Some(next) if next == (n + 1).to_string() => {}
                Some(next) => {
                    return Err(Error::field(
                        format!("next is {:?}, not \"{}\"", clip(&next, 40), n + 1),
                        rel,
                    ));
                }
            }
        }
        Err(Error::field("too many pages", platform))
    }

    fn check_file(file: &str, what: &str) -> Result<()> {
        if relative_ok(file) {
            Ok(())
        } else {
            Err(Error::field(
                format!("{} is not a path below the root", clip(file, 80)),
                what,
            ))
        }
    }

    /// Every app of a platform, in the order of its pages.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a page that is broken, a chain that is not
    /// `1, 2, 3…` or a `file` that is not below the root.
    pub fn apps(&self, platform: &str) -> Result<Vec<App>> {
        let apps =
            self.listing::<AppsPage>(platform, |platform, page| Layout::Apps { platform, page })?;
        for app in &apps {
            Self::check_file(&app.file, &format!("app {}", clip(&app.id, 80)))?;
        }
        Ok(apps)
    }

    /// Every title of a platform.
    ///
    /// # Errors
    ///
    /// As [`apps`](Self::apps).
    pub fn titles(&self, platform: &str) -> Result<Vec<Title>> {
        self.listing::<Titles>(platform, |platform, page| Layout::Titles { platform, page })
    }

    /// A title, or `None`.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::NewerSchema`] for a file that cannot be used.
    pub fn title(&self, platform: &str, title_id: &str) -> Result<Option<Title>> {
        let rel = Layout::Title {
            platform: Self::platform(platform)?,
            title_id,
        }
        .path()?;
        read_document(&self.source, &rel)
    }

    /// Every homebrew entry of a platform, as its listing gives it (without
    /// manifests: see [`homebrew_entry`](Self::homebrew_entry)).
    ///
    /// # Errors
    ///
    /// As [`apps`](Self::apps).
    pub fn homebrew(&self, platform: &str) -> Result<Vec<Homebrew>> {
        let entries = self.listing::<HomebrewPage>(platform, |platform, page| {
            Layout::HomebrewPage { platform, page }
        })?;
        for entry in &entries {
            Self::check_entry(entry)?;
        }
        Ok(entries)
    }

    fn check_entry(entry: &Homebrew) -> Result<()> {
        let what = format!("homebrew {}", clip(&entry.id, 80));
        for package in std::iter::once(&entry.package).chain(entry.packages.iter().flatten()) {
            Self::check_file(&package.file, &what)?;
        }
        Ok(())
    }

    /// A homebrew entry, with its manifests, or `None`.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::NewerSchema`] for a file that cannot be used.
    pub fn homebrew_entry(&self, platform: &str, id: &str) -> Result<Option<Homebrew>> {
        let rel = Layout::Homebrew {
            platform: Self::platform(platform)?,
            id,
        }
        .path()?;
        let entry = read_document::<Homebrew>(&self.source, &rel)?;
        if let Some(entry) = &entry {
            Self::check_entry(entry)?;
        }
        Ok(entry)
    }

    /// A title's cheat sets (none when it has no file of them).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::NewerSchema`] for a file that cannot be used.
    pub fn cheats(&self, platform: &str, title_id: &str) -> Result<Vec<CheatSet>> {
        let rel = Layout::Cheats {
            platform: Self::platform(platform)?,
            title_id,
        }
        .path()?;
        Ok(read_document::<CheatSets>(&self.source, &rel)?
            .map(|doc| doc.cheats)
            .unwrap_or_default())
    }

    /// A cheat set's text, checked by its size and SHA-256 (1 MiB at most).
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a set above the limit; [`Error::Integrity`] when
    /// the text is not what the set says.
    pub fn cheat_text(&self, set: &CheatSet) -> Result<Vec<u8>> {
        let size = u64::try_from(set.size).map_err(|_| Error::field("a negative size", "size"))?;
        if size > CHEAT_SET as u64 {
            return Err(Error::field("a cheat set is 1 MiB at most", "size"));
        }
        let file = Layout::CheatText { id: &set.id }.path()?;
        let mut sink = crate::download::MemorySink::new();
        self.download(
            &file,
            Expected {
                sha256: &set.sha256,
                size,
            },
            &mut sink,
        )?;
        Ok(sink.bytes().to_vec())
    }

    /// What a device of `platform` is missing (SPEC.md § 6.3), computed over
    /// the whole listing as a server would (L-21.3-2): see
    /// [`missing`] for `want`, `formats` and `satisfies`.
    ///
    /// # Errors
    ///
    /// As [`apps`](Self::apps).
    pub fn missing(
        &self,
        platform: &str,
        installed: &[InstalledApp],
        want: &[String],
        formats: Option<&[String]>,
        satisfies: Option<&[String]>,
    ) -> Result<Vec<App>> {
        let apps = self.apps(platform)?;
        Ok(missing(
            &apps, platform, installed, want, formats, satisfies,
        ))
    }

    /// The homebrew of `platform` newer than what is installed (SPEC.md § 8.5),
    /// by `build`: `installed` is `(id, build)`; an entry that is not installed
    /// is not an update.
    ///
    /// # Errors
    ///
    /// As [`apps`](Self::apps).
    pub fn homebrew_updates(
        &self,
        platform: &str,
        installed: &[(String, i64)],
    ) -> Result<Vec<Homebrew>> {
        let mut builds = std::collections::HashMap::<&str, i64>::new();
        for (id, build) in installed {
            let have = builds.entry(id.as_str()).or_insert(*build);
            *have = (*have).max(*build);
        }
        Ok(self
            .homebrew(platform)?
            .into_iter()
            .filter(|e| {
                builds
                    .get(e.id.as_str())
                    .is_some_and(|have| e.build > *have)
            })
            .collect())
    }

    /// A file of the library (`file`, relative to the root) into `sink`,
    /// checked as it arrives: more bytes than its size, or another SHA-256, is
    /// [`Error::Integrity`] and empties the sink; it is committed only once
    /// whole.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] for a path that is not below the root;
    /// [`Error::UnexpectedResponse`] (404) when it is not in the library;
    /// [`Error::Integrity`]; [`Error::Transport`].
    pub fn download(
        &self,
        file: &str,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
    ) -> Result<()> {
        Self::check_file(file, "file")?;
        let verifier = Verifier::new(expected, file);
        sink.reset()?;
        let Some(mut stream) = self.source.open(file)? else {
            return Err(Error::UnexpectedResponse {
                message: format!("{}: not in the library", clip(file, 80)),
                status: Some(404),
            });
        };
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let outcome = (|| -> Result<()> {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let n = stream
                    .read(&mut buffer)
                    .map_err(|e| Error::Transport(format!("{file}: the read failed: {e}")))?;
                if n == 0 {
                    break;
                }
                let chunk = buffer.get(..n).unwrap_or(&[]);
                verifier.feed(&mut hasher, &mut size, chunk)?;
                sink.append(chunk)?;
            }
            verifier.finish(hasher, size)
        })();
        if let Err(e) = outcome {
            sink.reset()?;
            return Err(e);
        }
        sink.commit()
    }

    /// An app's file.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download).
    pub fn download_app(&self, app: &App, sink: &mut dyn DownloadSink) -> Result<()> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download(
            &app.file,
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
        )
    }

    /// A homebrew package's file, after the checks of [`check_package`]
    /// (manifest, signature) and before a byte is written.
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::Integrity`] from the package's checks,
    /// then as [`download`](Self::download).
    pub fn download_package(
        &self,
        entry: &Homebrew,
        package: &Package,
        sink: &mut dyn DownloadSink,
    ) -> Result<()> {
        check_package(entry, package)?;
        let size =
            u64::try_from(package.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download(
            &package.file,
            Expected {
                sha256: &package.sha256,
                size,
            },
            sink,
        )
    }

    /// The bytes of the index `chunks` names (SPEC.md § 22.1), read below the
    /// root; `None` when it is not there or cannot be a path or a size.
    fn index_bytes(&self, chunks: &ChunksRef) -> Result<Option<Vec<u8>>> {
        let Ok(size) = usize::try_from(chunks.size) else {
            return Ok(None);
        };
        if !relative_ok(&chunks.url) || size > CHUNK_INDEX {
            return Ok(None);
        }
        self.source.read(&chunks.url, size)
    }

    /// A file's chunk index (SPEC.md § 22.1, § 21.1), its path read below the
    /// root and checked as a server's is (L-22.3-1). `None` when the file
    /// carries none, the index is not there or cannot be used.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] when the read fails.
    pub fn chunk_index(
        &self,
        chunks: Option<&ChunksRef>,
        sha256: &str,
        size: u64,
    ) -> Result<Option<ChunkList>> {
        let Some(chunks) = chunks else {
            return Ok(None);
        };
        let Some(raw) = self.index_bytes(chunks)? else {
            return Ok(None);
        };
        match read_chunk_index(&raw, chunks, sha256, size) {
            Ok(index) => Ok(Some(index)),
            Err(Error::Document { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A file with the bytes the caller holds (its `seeds`) and only the rest
    /// read as ranges (SPEC.md § 22.3), when the source gives ranges: the same
    /// checks as [`Client::download_with_seeds`](crate::client::Client::download_with_seeds),
    /// and the file read whole, with `None` given, on any failure (L-22.3-4).
    /// Nothing of a failed attempt stays in the sink.
    ///
    /// # Errors
    ///
    /// As [`download`](Self::download), when the whole file is read.
    pub fn download_with_seeds(
        &self,
        file: &str,
        chunks: Option<&ChunksRef>,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let usable = chunks.filter(|_| {
            !seeds.is_empty()
                && self.source.ranges()
                && relative_ok(file)
                && self.hello.features.get("deltas") != Some(&0)
        });
        if let Some(chunks) = usable
            && let Ok(Some(report)) = self.delta_attempt(file, chunks, expected, sink, seeds)
        {
            return Ok(Some(report));
        }
        self.download(file, expected, sink)?;
        Ok(None)
    }

    /// One attempt: `Ok(None)` when it finds nothing to reuse.
    fn delta_attempt(
        &self,
        file: &str,
        chunks: &ChunksRef,
        expected: Expected<'_>,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let Some(index) = self.chunk_index(Some(chunks), expected.sha256, expected.size)? else {
            return Ok(None);
        };
        let plan = delta_plan(&index, seeds)?;
        let reused: u64 = plan
            .iter()
            .filter(|p| matches!(p.piece, Piece::Seed { .. }))
            .map(|p| p.length)
            .sum();
        if reused == 0 {
            return Ok(None);
        }
        sink.reset()?;
        let mut report = DeltaReport {
            reused,
            read: 0,
            ranges: 0,
            size: expected.size,
        };
        let outcome = assemble(
            &index,
            seeds,
            Some(&plan),
            &mut |start, end| {
                let data = self.source.range(file, start, end)?.ok_or_else(|| {
                    Error::UnexpectedResponse {
                        message: format!("{}: not in the library", clip(file, 80)),
                        status: Some(404),
                    }
                })?;
                report.ranges += 1;
                report.read += data.len() as u64;
                Ok(data)
            },
            &mut |piece| sink.append(piece),
            expected.sha256,
            expected.size,
        );
        if let Err(e) = outcome {
            sink.reset()?;
            return Err(e);
        }
        sink.commit()?;
        Ok(Some(report))
    }

    /// An app's file with the chunks `seeds` hold of an older version (see
    /// [`download_with_seeds`](Self::download_with_seeds)).
    ///
    /// # Errors
    ///
    /// As [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_app_with_seeds(
        &self,
        app: &App,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        let size = u64::try_from(app.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &app.file,
            app.chunks.as_ref(),
            Expected {
                sha256: &app.sha256,
                size,
            },
            sink,
            seeds,
        )
    }

    /// A homebrew package's file with the chunks `seeds` hold of an older
    /// version, after the checks of [`check_package`].
    ///
    /// # Errors
    ///
    /// [`Error::Document`] or [`Error::Integrity`] from the package's checks,
    /// then as [`download_with_seeds`](Self::download_with_seeds).
    pub fn download_package_with_seeds(
        &self,
        entry: &Homebrew,
        package: &Package,
        sink: &mut dyn DownloadSink,
        seeds: &[&[u8]],
    ) -> Result<Option<DeltaReport>> {
        check_package(entry, package)?;
        let size =
            u64::try_from(package.size).map_err(|_| Error::field("a negative size", "size"))?;
        self.download_with_seeds(
            &package.file,
            package.chunks.as_ref(),
            Expected {
                sha256: &package.sha256,
                size,
            },
            sink,
            seeds,
        )
    }
}

/// What an address is (SPEC.md § 21.3, L-21.3-3): a server, or a static library.
#[derive(Debug)]
#[non_exhaustive]
pub enum Found<T: Transport> {
    /// The server of the address's origin.
    Server {
        /// The origin: `scheme://authority`.
        root: String,
        /// Its handshake.
        handshake: Box<Handshake>,
    },
    /// A static library whose root is the address.
    Static {
        /// The root, ending in `/`.
        root: String,
        /// The library.
        library: Box<StaticLibrary<TransportSource<T>>>,
    },
}

/// What lies at an address, looked for in the order of SPEC.md § 21.3
/// (L-21.3-3): first the origin's `/.well-known/lantern`, where a handshake
/// without `static` is the server of that origin; then `<address>/lantern.json`,
/// where a handshake with `static` is a static library whose root is the
/// address. An error, a document it cannot read (not JSON, a newer `schema`)
/// and a document of the other kind are passed over: a static library's
/// handshake at `/.well-known/lantern` never makes the origin's root a library.
/// `None` when the address is neither. A folder on a storage has no origin:
/// open it with [`FolderSource`] and [`StaticLibrary::open`].
///
/// # Errors
///
/// [`Error::Document`] for an address that is not an http(s) URL;
/// [`Error::InsecureTransport`] for plain HTTP off loopback.
pub fn find_library<T: Transport + Clone>(address: &str, transport: T) -> Result<Option<Found<T>>> {
    let url = Url::parse(address).map_err(|_| {
        Error::field(
            format!("{} is not an address", clip(address, 100)),
            "address",
        )
    })?;
    let root = TransportSource::new(transport.clone(), address)?;
    let origin_root = url.origin().ascii_serialization();
    let at_origin = TransportSource::new(transport, &origin_root)?;
    if let Ok(Some(hello)) = read_document::<Handshake>(&at_origin, ".well-known/lantern")
        && hello.r#static.is_none()
    {
        return Ok(Some(Found::Server {
            root: origin_root,
            handshake: Box::new(hello),
        }));
    }
    let root_url = root.root().to_owned();
    Ok(StaticLibrary::open(root).ok().map(|library| Found::Static {
        root: root_url,
        library: Box::new(library),
    }))
}
