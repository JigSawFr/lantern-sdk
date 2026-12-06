//! What a server serves: a [`Library`] of apps and their files, and one held
//! in memory for demos, tests and small servers.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use super::events::{ChangeListener, LibraryChange};
use super::problem::{LibraryError, Problem};
use super::time::format_rfc3339;
use sha2::{Digest, Sha256};

use crate::bytes::{to_base64, to_hex};
use crate::client::Entropy;
use crate::digest::sha256_hex;
use crate::generated::models::{App, CheatSet, ChunksRef, Homebrew, RemovedTitle, Section, Title};
use crate::homebrew::check_package;
use crate::limits::{CHEAT_SET, PATH_PART, STRING};
use crate::profiles::{profile, roots, title_id_ok};
use crate::variants::{INCLUDES_MAX, REQUIRES_MAX};
use crate::vocabulary::{CORE_ID, SHA256_HEX, is_homebrew_id, is_platform};

/// Bytes a file gives, from any position.
pub trait Source: Read + Seek + Send {}
impl<T: Read + Seek + Send> Source for T {}

/// A file the server serves (SPEC.md § 6.6): its size and SHA-256 are known
/// beforehand (a server hashes a file before it lists it, L-6.1-1), and
/// `open` gives its bytes, which the server reads from the start of the range
/// asked.
#[derive(Clone)]
pub struct File {
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256, in lower-case hex.
    pub sha256: String,
    /// Its media type; `application/octet-stream` when empty.
    pub content_type: String,
    /// Opens its bytes.
    #[allow(clippy::type_complexity)]
    pub open: Arc<dyn Fn() -> io::Result<Box<dyn Source>> + Send + Sync>,
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("File")
            .field("size", &self.size)
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

impl File {
    /// A file held in memory.
    #[must_use]
    pub fn from_bytes(data: Vec<u8>) -> Self {
        let sha256 = sha256_hex(&data);
        let size = data.len() as u64;
        let data: Arc<[u8]> = Arc::from(data);
        Self {
            size,
            sha256,
            content_type: String::new(),
            open: Arc::new(move || Ok(Box::new(Cursor::new(Arc::clone(&data))) as Box<dyn Source>)),
        }
    }

    /// The file at `path`, hashed now.
    ///
    /// # Errors
    ///
    /// When the file cannot be read.
    pub fn from_path(path: impl AsRef<Path>) -> io::Result<Self> {
        let path: PathBuf = path.as_ref().to_path_buf();
        let mut hasher = Sha256::new();
        let mut file = std::fs::File::open(&path)?;
        let mut buffer = vec![0u8; 1 << 16];
        let mut size = 0u64;
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(buffer.get(..n).unwrap_or_default());
            size += n as u64;
        }
        Ok(Self {
            size,
            sha256: to_hex(&hasher.finalize()),
            content_type: String::new(),
            open: Arc::new(move || Ok(Box::new(std::fs::File::open(&path)?) as Box<dyn Source>)),
        })
    }

    /// The file's strong entity tag, from its content: the same file gives the same one.
    #[must_use]
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.sha256.get(..32).unwrap_or(&self.sha256))
    }
}

/// A cheat set a client writes (SPEC.md § 10), checked by the server before the library sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheatDraft {
    /// The platform's name.
    pub platform: String,
    /// The title it is for.
    pub title_id: String,
    /// The build of the game, in the profile's form, where the platform has one.
    pub build_id: Option<String>,
    /// Where it comes from (`Lantern` when the client gave none).
    pub source: String,
    /// A note for people, on one line.
    pub note: Option<String>,
    /// Its text, in the platform's own format, 1 MiB at most.
    pub text: String,
}

impl CheatDraft {
    /// A draft for the set of `source` for a title, with its `text`; no build and no note.
    #[must_use]
    pub fn new(platform: &str, title_id: &str, source: &str, text: &str) -> Self {
        Self {
            platform: platform.to_owned(),
            title_id: title_id.to_owned(),
            build_id: None,
            source: source.to_owned(),
            note: None,
            text: text.to_owned(),
        }
    }
}

/// A library's change journal, for `GET <base>/v1/changes` and
/// `GET <base>/v1/titles/changes` (SPEC.md § 6.4, § 7.3). Positions grow with
/// each change; the epoch changes when the journal starts over (a token of
/// another epoch is too old).
pub trait Journal: Send + Sync {
    /// The journal's epoch.
    fn epoch(&self) -> String;

    /// The position of the last change.
    fn position(&self) -> u64;

    /// The oldest position the journal still answers from.
    fn oldest(&self) -> u64;

    /// The apps added since `after` and still there, and the ids of those
    /// removed, for `platform` or for every one.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn app_changes(
        &self,
        after: u64,
        platform: Option<&str>,
    ) -> Result<(Vec<App>, Vec<String>), LibraryError>;

    /// The titles added or changed since `after`, and those removed.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn title_changes(
        &self,
        after: u64,
        platform: Option<&str>,
        languages: &[String],
    ) -> Result<(Vec<Title>, Vec<RemovedTitle>), LibraryError>;
}

/// What an application implements to be served: the apps it holds (SPEC.md
/// § 6.1) and their files (§ 6.6), and, to serve more than the family
/// `library`, the rest (every method after `file` has a default that serves
/// nothing).
pub trait Library: Send + Sync {
    /// Every app of every platform, each with its `sha256` and `size` known
    /// (the library hashed the file before it listed it). An app's `file` is
    /// its file's path, [`file_path`], or the file's id alone, which the server
    /// completes with its base.
    ///
    /// # Errors
    ///
    /// A [`LibraryError`]; any but a [`Problem`] is a 500 to the client.
    fn apps(&self) -> Result<Vec<App>, LibraryError>;

    /// The file of an id: a [`Problem::not_found`] or [`Problem::gone`] for one
    /// it does not know or that expired.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn file(&self, id: &str) -> Result<File, LibraryError>;

    /// Whether the library has the family `titles`, `homebrew`, `cheats` or
    /// `sections` to serve (SPEC.md § 4.2): the handshake offers a family that
    /// it has, and the routes of one it has not are 404. `changes` is offered
    /// when [`Library::journal`] gives one.
    fn offers(&self, family: &str) -> bool {
        let _ = family;
        false
    }

    /// The titles it knows (SPEC.md § 7), the best sheet it has for each of
    /// the `languages` asked (`Accept-Language`, best first).
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn titles(&self, languages: &[String]) -> Result<Vec<Title>, LibraryError> {
        let _ = languages;
        Ok(Vec::new())
    }

    /// The homebrew it offers (SPEC.md § 8), manifests included: the server
    /// leaves them out of a listing.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn homebrew(&self, languages: &[String]) -> Result<Vec<Homebrew>, LibraryError> {
        let _ = languages;
        Ok(Vec::new())
    }

    /// The cheat sets it holds (SPEC.md § 10).
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn cheats(&self) -> Result<Vec<CheatSet>, LibraryError> {
        Ok(Vec::new())
    }

    /// The text of the cheat set `id`.
    ///
    /// # Errors
    ///
    /// As [`Library::file`].
    fn cheat_file(&self, id: &str) -> Result<File, LibraryError> {
        let _ = id;
        Err(Problem::not_found("No such cheat set.").into())
    }

    /// The shelves it curates (SPEC.md § 6.5), each with the ids of its apps in order.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn sections(&self, languages: &[String]) -> Result<Vec<Section>, LibraryError> {
        let _ = languages;
        Ok(Vec::new())
    }

    /// An image of a title, by the name its `url` ends with
    /// (`<sha256>.<extension>`, SPEC.md § 7.1).
    ///
    /// # Errors
    ///
    /// As [`Library::file`].
    fn media(&self, name: &str) -> Result<File, LibraryError> {
        let _ = name;
        Err(Problem::not_found("No such image.").into())
    }

    /// The chunk index of the file whose SHA-256 is `sha256` (SPEC.md § 22.1), as a file: its
    /// bytes are those whose size and SHA-256 the app's or package's `chunks` gives. `None` for
    /// a file it has no index for. The server answers the route only for a file that an app or a
    /// package the caller may read gives `chunks` for; the library offers the family `deltas`
    /// with [`Library::offers`].
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn chunk_index(&self, sha256: &str) -> Result<Option<File>, LibraryError> {
        let _ = sha256;
        Ok(None)
    }

    /// The journal of its changes, which `changes` and the title changes read.
    fn journal(&self) -> Option<&dyn Journal> {
        None
    }

    /// Told of the server's wish to know the library's changes (the events of SPEC.md § 18.2):
    /// the server calls it once, at its start, with a function the library calls at each change,
    /// with the position of its journal after it (0 without a journal). The function does not
    /// call back into the library: call it after the change, or while holding the library's own
    /// lock. A library that does not call it tells the server with
    /// [`Server::library_changed`](super::Server::library_changed).
    fn on_change(&self, listen: ChangeListener) {
        let _ = listen;
    }

    /// Whether clients may write cheat sets (scope `cheats.write`, SPEC.md
    /// § 10): then [`Library::write_cheat`] and [`Library::delete_cheat`] are
    /// the library's to implement. A server that does not pair never takes them.
    fn writes_cheats(&self) -> bool {
        false
    }

    /// Keeps a cheat set, new, or replacing the set `replacing` under its
    /// own id; the server has checked the draft (the platform's forms, the
    /// size, the format, that a new set does not exist) and the set it replaces.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn write_cheat(
        &self,
        draft: CheatDraft,
        replacing: Option<&str>,
    ) -> Result<CheatSet, LibraryError> {
        let _ = (draft, replacing);
        Err(Problem::method_not_allowed(&["GET", "HEAD"]).into())
    }

    /// Removes the cheat set `id`; false when there is none.
    ///
    /// # Errors
    ///
    /// As [`Library::apps`].
    fn delete_cheat(&self, id: &str) -> Result<bool, LibraryError> {
        let _ = id;
        Err(Problem::method_not_allowed(&["GET", "HEAD"]).into())
    }
}

/// The path of the file with `id`, as an app's `file` gives it (SPEC.md § 6.1).
#[must_use]
pub fn file_path(base: &str, id: &str) -> String {
    format!("{base}/v1/files/{id}")
}

/// A [`Library`] held in memory.
pub struct MemoryLibrary {
    base: String,
    entropy: Arc<dyn Entropy>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    families: Vec<&'static str>,
    /// Whether the library writes chunk indexes (SPEC.md § 22.1), and at which chunker size:
    /// the size each file's length suits when `None`.
    deltas: bool,
    chunker: Option<u64>,
    epoch: String,
    state: RwLock<State>,
}

/// What the journal records: an app added or removed, a title changed or removed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Removed,
    Title,
}

/// A change: its position, what it is, its key (an app's id, or `platform/title_id`) and its platform.
struct Entry {
    position: u64,
    kind: Change,
    key: String,
    platform: String,
}

/// How many changes the journal keeps.
const JOURNAL_KEPT: usize = 10_000;

#[derive(Default)]
struct State {
    apps: Vec<App>,
    files: HashMap<String, File>,
    titles: BTreeMap<(String, String), Title>,
    homebrew: BTreeMap<(String, String), Homebrew>,
    cheats: BTreeMap<String, CheatSet>,
    cheat_files: HashMap<String, File>,
    chunk_indexes: HashMap<String, File>,
    sections: Vec<Section>,
    media: HashMap<String, File>,
    journal: Vec<Entry>,
    position: u64,
    floor: u64,
    listeners: Vec<ChangeListener>,
}

impl State {
    fn record(&mut self, kind: Change, key: String, platform: &str) {
        self.position += 1;
        self.journal.push(Entry {
            position: self.position,
            kind,
            key,
            platform: platform.to_owned(),
        });
        if self.journal.len() > JOURNAL_KEPT {
            let dropped = self.journal.len() - JOURNAL_KEPT;
            if let Some(last) = self.journal.get(dropped - 1) {
                self.floor = last.position;
            }
            self.journal.drain(..dropped);
        }
    }

    /// Drops the chunk indexes of files no app and no package gives `chunks` for any more.
    fn prune_indexes(&mut self) {
        let mut kept: std::collections::HashSet<&str> = self
            .apps
            .iter()
            .filter(|a| a.chunks.is_some())
            .map(|a| a.sha256.as_str())
            .collect();
        for entry in self.homebrew.values() {
            for package in std::iter::once(&entry.package).chain(entry.packages.iter().flatten()) {
                if package.chunks.is_some() {
                    kept.insert(package.sha256.as_str());
                }
            }
        }
        let kept: std::collections::HashSet<String> = kept.into_iter().map(str::to_owned).collect();
        self.chunk_indexes.retain(|sha256, _| kept.contains(sha256));
    }

    /// Tells the listeners of a change, with the journal's position after it. The library's
    /// lock is held: a listener does not call back into the library.
    fn announce(&self, change: &LibraryChange) {
        for listen in &self.listeners {
            listen(self.position, vec![change.clone()]);
        }
    }

    fn since(&self, after: u64, kinds: &[Change], platform: Option<&str>) -> Vec<&Entry> {
        self.journal
            .iter()
            .filter(|e| {
                e.position > after
                    && kinds.contains(&e.kind)
                    && platform.is_none_or(|p| e.platform == p)
            })
            .collect()
    }
}

/// The families a [`MemoryLibrary`] offers unless told otherwise.
const MEMORY_FAMILIES: &[&str] = &["titles", "homebrew", "cheats", "sections"];

/// The image types a library serves under `/media`, by extension (SPEC.md § 7.1).
fn image_type(extension: &str) -> Option<&'static str> {
    match extension {
        "png" => Some("image/png"),
        "jpg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

/// The path of the image `name`, as a title's `url` gives it (SPEC.md § 7.1).
#[must_use]
pub fn media_path(base: &str, name: &str) -> String {
    format!("{base}/v1/media/{name}")
}

fn random_id(entropy: &dyn Entropy, prefix: &str, count: usize) -> String {
    let mut raw = vec![0u8; count];
    entropy.fill(&mut raw);
    let text = to_base64(&raw)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    format!("{prefix}{text}")
}

impl MemoryLibrary {
    /// An empty library whose apps' files are served under `base` (the server's).
    #[must_use]
    pub fn new(base: &str, entropy: Arc<dyn Entropy>) -> Self {
        Self {
            base: base.to_owned(),
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
            }),
            families: MEMORY_FAMILIES.to_vec(),
            deltas: false,
            chunker: None,
            epoch: random_id(entropy.as_ref(), "", 4),
            entropy,
            state: RwLock::new(State::default()),
        }
    }

    /// Offers only these families besides `library`: `titles`, `homebrew`,
    /// `cheats` and `sections` (all four by default). The journal, which
    /// `changes` reads, is always kept.
    #[must_use]
    pub fn with_families(mut self, families: &[&str]) -> Self {
        self.families = MEMORY_FAMILIES
            .iter()
            .copied()
            .filter(|f| families.contains(f))
            .collect();
        self
    }

    /// Writes a chunk index (SPEC.md § 22.1) for each file added from now on that is at least a
    /// chunk long, and offers the family `deltas`. `size` is the chunker's (a power of two from
    /// 64 KiB to 4 MiB), or `None` for the smallest that keeps the chunks about 16,384.
    ///
    /// # Errors
    ///
    /// When `size` is not one the chunker has.
    pub fn with_deltas(mut self, size: Option<u64>) -> Result<Self, String> {
        if let Some(size) = size
            && !crate::chunks::CHUNKER_SIZES.contains(&size)
        {
            return Err(format!(
                "{size} is not a chunker size: a power of two from 65,536 to 4,194,304"
            ));
        }
        self.deltas = true;
        self.chunker = size;
        Ok(self)
    }

    /// The `chunks` of a file and the file of its index, when the library writes indexes and the
    /// file is worth one.
    fn chunks_of(&self, file: &File) -> Result<Option<(ChunksRef, File)>, String> {
        if !self.deltas {
            return Ok(None);
        }
        let Some(size) = self
            .chunker
            .or_else(|| crate::chunks::chunk_size_for(file.size))
        else {
            return Ok(None);
        };
        // A file shorter than a chunk gains nothing from an index (SPEC.md § 22.1)
        if file.size < size {
            return Ok(None);
        }
        let mut data = Vec::new();
        (file.open)()
            .and_then(|source| {
                source
                    .take(file.size.saturating_add(1))
                    .read_to_end(&mut data)
            })
            .map_err(|e| format!("cannot read the file to cut it: {e}"))?;
        if data.len() as u64 != file.size || crate::digest::sha256_hex(&data) != file.sha256 {
            return Err("the file is not the size and the SHA-256 it was given with".to_owned());
        }
        let (_, raw) =
            crate::chunks::build_chunk_index(&data, Some(size)).map_err(|e| e.to_string())?;
        let url = format!("{}/v1/chunks/sha256/{}", self.base, file.sha256);
        let reference = crate::chunks::chunks_ref_for(&url, &raw);
        let mut index = File::from_bytes(raw);
        "application/json".clone_into(&mut index.content_type);
        Ok(Some((reference, index)))
    }

    /// Sets the clock, in Unix seconds, that dates the apps added without a date.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Adds an app and its file. `app` needs its `platform`, `title_id`,
    /// `app_id`, `type`, `version_code` and `format`; its `id` (kept when set),
    /// `size`, `sha256`, `added` (kept when set) and `file` are given from the
    /// file. The app as listed is returned.
    ///
    /// # Errors
    ///
    /// When the app or its file breaks the schema or SPEC.md § 6.1, or its id is taken.
    pub fn add_app(&self, mut app: App, file: File) -> Result<App, String> {
        if !SHA256_HEX.is_match(&file.sha256) {
            return Err(
                "a file needs its SHA-256 (hashed before it is listed) and its bytes".to_owned(),
            );
        }
        if !is_platform(&app.platform) || app.platform == "web" {
            return Err(format!(
                "{:?} is not a platform a server serves (SPEC.md Annex A.7)",
                app.platform
            ));
        }
        for id in [&app.title_id, &app.app_id] {
            if !CORE_ID.is_match(id) {
                return Err(format!(
                    "{id:?} is not a title or app id: 1 to 128 letters, digits, '.', '_' and '-'"
                ));
            }
        }
        if !title_id_ok(&app.platform, &app.title_id) {
            return Err(format!(
                "{:?} is not a {} title id",
                app.title_id, app.platform
            ));
        }
        check_app(&app)?;
        let file_id = random_id(self.entropy.as_ref(), "f_", 12);
        if app.id.is_empty() {
            app.id = random_id(self.entropy.as_ref(), "a_", 9);
        }
        app.size = i64::try_from(file.size).map_err(|_| "a file beyond 2^63 bytes".to_owned())?;
        app.sha256.clone_from(&file.sha256);
        app.file = file_path(&self.base, &file_id);
        let index = self.chunks_of(&file)?;
        if self.deltas {
            app.chunks = index.as_ref().map(|(reference, _)| reference.clone());
        }
        if app.added.is_none() {
            app.added = Some(format_rfc3339((self.clock)()));
        }
        let mut state = self
            .state
            .write()
            .map_err(|_| "the library's lock is poisoned".to_owned())?;
        if state.apps.iter().any(|a| a.id == app.id) {
            return Err(format!("the app id {} is taken", app.id));
        }
        state.record(Change::Added, app.id.clone(), &app.platform);
        state.apps.push(app.clone());
        state.files.insert(file_id, file);
        if let Some((_, index)) = index {
            state.chunk_indexes.insert(app.sha256.clone(), index);
        }
        state.announce(&LibraryChange::new("apps", &app.platform).title(&app.title_id));
        Ok(app)
    }

    /// Adds an app whose file is `data`.
    ///
    /// # Errors
    ///
    /// As [`MemoryLibrary::add_app`].
    pub fn add_app_bytes(&self, app: App, data: Vec<u8>) -> Result<App, String> {
        self.add_app(app, File::from_bytes(data))
    }

    /// Adds an app whose file is the one at `path`, hashed now.
    ///
    /// # Errors
    ///
    /// As [`MemoryLibrary::add_app`], or when the file cannot be read.
    pub fn add_app_file(&self, app: App, path: impl AsRef<Path>) -> Result<App, String> {
        let file = File::from_path(path).map_err(|e| e.to_string())?;
        self.add_app(app, file)
    }

    /// Removes the app with this id and its file; nothing for an id it does not hold.
    pub fn remove_app(&self, id: &str) {
        if let Ok(mut state) = self.state.write()
            && let Some(at) = state.apps.iter().position(|a| a.id == id)
        {
            let app = state.apps.remove(at);
            let file_id = app.file.rsplit('/').next().unwrap_or("").to_owned();
            state.files.remove(&file_id);
            state.prune_indexes();
            state.record(Change::Removed, app.id.clone(), &app.platform);
            state.announce(&LibraryChange::new("apps", &app.platform).title(&app.title_id));
        }
    }

    /// Adds a title's sheet (SPEC.md § 7.1), or replaces the one of its platform and id.
    ///
    /// # Errors
    ///
    /// When the title breaks SPEC.md § 7.1 or § 13: a platform a server does not
    /// serve, an id the platform's profile does not allow, a name that is empty
    /// or too long, more than 32 tags or 16 screenshots.
    pub fn add_title(&self, mut title: Title) -> Result<Title, String> {
        if !is_platform(&title.platform) || title.platform == "web" {
            return Err(format!(
                "{:?} is not a platform a server serves (SPEC.md Annex A.7)",
                title.platform
            ));
        }
        if !CORE_ID.is_match(&title.title_id) || !title_id_ok(&title.platform, &title.title_id) {
            return Err(format!(
                "{:?} is not a {} title id",
                title.title_id, title.platform
            ));
        }
        if title.name.is_empty() || title.name.len() > STRING {
            return Err("a title's name is 1 to 4096 bytes".to_owned());
        }
        if title.tags.as_ref().is_some_and(|t| {
            t.len() > crate::limits::TAGS || t.iter().any(|x| x.len() > crate::limits::TAG)
        }) {
            return Err("a title has 32 tags at most, of 64 bytes".to_owned());
        }
        if title.screenshots.as_ref().is_some_and(|s| s.len() > 16) {
            return Err("a title has 16 screenshots at most".to_owned());
        }
        title.schema = None;
        let mut state = self.write()?;
        state.record(
            Change::Title,
            format!("{}/{}", title.platform, title.title_id),
            &title.platform,
        );
        state.titles.insert(
            (title.platform.clone(), title.title_id.clone()),
            title.clone(),
        );
        state.announce(&LibraryChange::new("titles", &title.platform).title(&title.title_id));
        Ok(title)
    }

    /// Removes a title's sheet; nothing for one it does not hold.
    pub fn remove_title(&self, platform: &str, title_id: &str) {
        if let Ok(mut state) = self.state.write()
            && state
                .titles
                .remove(&(platform.to_owned(), title_id.to_owned()))
                .is_some()
        {
            state.record(Change::Title, format!("{platform}/{title_id}"), platform);
            state.announce(&LibraryChange::new("titles", platform).title(title_id));
        }
    }

    /// Adds a homebrew entry (SPEC.md § 8), or replaces the one of its platform
    /// and id. `files` gives each package's file under the name the package's
    /// `file` holds (a placeholder); it is checked against the package's size
    /// and SHA-256, and the package's `file` becomes its path on this server.
    /// The entry as served is returned.
    ///
    /// # Errors
    ///
    /// When the entry breaks SPEC.md § 8: an id that is not a homebrew's, a
    /// manifest with a path that breaks § 8.2 or lies outside the profile's
    /// roots, a digest or a signature that does not verify, a package without
    /// its file or with another file's size, an `arch` the platform does not
    /// have, a `system_id` another entry of the platform has.
    pub fn add_homebrew(
        &self,
        mut entry: Homebrew,
        files: &[(String, File)],
    ) -> Result<Homebrew, String> {
        if !is_homebrew_id(&entry.id) {
            return Err(format!(
                "{:?} is not a homebrew id (SPEC.md § 8.1)",
                entry.id
            ));
        }
        if !is_platform(&entry.platform) || entry.platform == "web" {
            return Err(format!(
                "{:?} is not a platform a server serves (SPEC.md Annex A.7)",
                entry.platform
            ));
        }
        let mut stored: Vec<(String, File)> = Vec::new();
        let mut indexes: Vec<(String, File)> = Vec::new();
        let platform = entry.platform.clone();
        let packages =
            std::iter::once(&mut entry.package).chain(entry.packages.iter_mut().flatten());
        for package in packages {
            let file = files
                .iter()
                .find(|(name, _)| *name == package.file)
                .map(|(_, f)| f)
                .ok_or_else(|| format!("no file for the package {:?}", package.file))?;
            if i64::try_from(file.size).ok() != Some(package.size) || file.sha256 != package.sha256
            {
                return Err(format!("{:?} is not its package's file", package.file));
            }
            let id = random_id(self.entropy.as_ref(), "f_", 12);
            package.file = file_path(&self.base, &id);
            stored.push((id, file.clone()));
            if self.deltas {
                let index = self.chunks_of(file)?;
                package.chunks = index.as_ref().map(|(reference, _)| reference.clone());
                if let Some((_, index)) = index {
                    indexes.push((file.sha256.clone(), index));
                }
            }
        }
        check_entry(&entry, &platform)?;
        entry.schema = None;
        if entry.updated.is_none() {
            entry.updated = Some(format_rfc3339((self.clock)()));
        }
        let mut state = self.write()?;
        if let Some(system_id) = &entry.system_id
            && state.homebrew.values().any(|h| {
                h.platform == entry.platform
                    && h.id != entry.id
                    && h.system_id.as_ref() == Some(system_id)
            })
        {
            return Err(format!(
                "another entry of {} has the system_id {system_id} (SPEC.md § 8.3)",
                entry.platform
            ));
        }
        if let Some(old) = state
            .homebrew
            .insert((entry.platform.clone(), entry.id.clone()), entry.clone())
        {
            for package in std::iter::once(&old.package).chain(old.packages.iter().flatten()) {
                let id = package.file.rsplit('/').next().unwrap_or("");
                state.files.remove(id);
            }
        }
        state.files.extend(stored);
        state.chunk_indexes.extend(indexes);
        state.prune_indexes();
        state.announce(
            &LibraryChange::new("homebrew", &entry.platform).rated(entry.ratings.clone()),
        );
        Ok(entry)
    }

    /// Removes a homebrew entry and its files; nothing for one it does not hold.
    pub fn remove_homebrew(&self, platform: &str, id: &str) {
        if let Ok(mut state) = self.state.write()
            && let Some(old) = state.homebrew.remove(&(platform.to_owned(), id.to_owned()))
        {
            for package in std::iter::once(&old.package).chain(old.packages.iter().flatten()) {
                let file = package.file.rsplit('/').next().unwrap_or("");
                state.files.remove(file);
            }
            state.prune_indexes();
            state.announce(&LibraryChange::new("homebrew", platform).rated(old.ratings.clone()));
        }
    }

    /// Adds a cheat set from its text (SPEC.md § 10): the set as listed.
    ///
    /// # Errors
    ///
    /// When the platform is not one a server serves, the title id is not one of
    /// it, or the text is beyond 1 MiB.
    pub fn add_cheat(&self, draft: CheatDraft) -> Result<CheatSet, String> {
        let id = random_id(self.entropy.as_ref(), "cs_", 9);
        self.put_cheat(&id, draft)
    }

    fn put_cheat(&self, id: &str, draft: CheatDraft) -> Result<CheatSet, String> {
        if !is_platform(&draft.platform) || draft.platform == "web" {
            return Err(format!(
                "{:?} is not a platform a server serves (SPEC.md Annex A.7)",
                draft.platform
            ));
        }
        if !CORE_ID.is_match(&draft.title_id) || !title_id_ok(&draft.platform, &draft.title_id) {
            return Err(format!(
                "{:?} is not a {} title id",
                draft.title_id, draft.platform
            ));
        }
        if draft.text.len() > CHEAT_SET {
            return Err(format!("a cheat set is {CHEAT_SET} bytes at most"));
        }
        let mut file = File::from_bytes(draft.text.into_bytes());
        "text/plain; charset=utf-8".clone_into(&mut file.content_type);
        let set = CheatSet {
            id: id.to_owned(),
            platform: draft.platform,
            title_id: draft.title_id,
            build_id: draft.build_id,
            source: Some(draft.source),
            note: draft.note,
            updated: Some(format_rfc3339((self.clock)())),
            size: i64::try_from(file.size)
                .map_err(|_| "a cheat set beyond 2^63 bytes".to_owned())?,
            sha256: file.sha256.clone(),
            ..CheatSet::default()
        };
        let mut state = self.write()?;
        state.cheats.insert(set.id.clone(), set.clone());
        state.cheat_files.insert(set.id.clone(), file);
        state.announce(&LibraryChange::new("cheats", &set.platform).title(&set.title_id));
        Ok(set)
    }

    /// Adds a shelf the server curates (SPEC.md § 6.5): its id, its title and
    /// the ids of its apps in order. A shelf of an id it has is replaced.
    ///
    /// # Errors
    ///
    /// When the id or the title is empty or too long.
    pub fn add_section(&self, id: &str, title: &str, apps: &[&str]) -> Result<Section, String> {
        if !CORE_ID.is_match(id) || title.is_empty() || title.len() > STRING {
            return Err(
                "a section has an id (1 to 128 letters, digits, '.', '_', '-') and a title"
                    .to_owned(),
            );
        }
        let section = Section {
            id: id.to_owned(),
            title: title.to_owned(),
            apps: apps.iter().map(|a| (*a).to_owned()).collect(),
            ..Section::default()
        };
        let mut state = self.write()?;
        state.sections.retain(|s| s.id != id);
        state.sections.push(section.clone());
        Ok(section)
    }

    /// Removes a shelf; nothing for one it does not hold.
    pub fn remove_section(&self, id: &str) {
        if let Ok(mut state) = self.state.write() {
            state.sections.retain(|s| s.id != id);
        }
    }

    /// Serves an image on this library's origin (SPEC.md § 7.1): its name is
    /// `<sha256>.<extension>` (png, jpg, webp or gif), and a title's image has
    /// [`media_path`] of it as its `url`, with its `sha256`.
    ///
    /// # Errors
    ///
    /// When the extension is not an image type's.
    pub fn add_media(&self, data: Vec<u8>, extension: &str) -> Result<String, String> {
        let kind = image_type(extension)
            .ok_or_else(|| "an image is a png, jpg, webp or gif".to_owned())?;
        let mut file = File::from_bytes(data);
        kind.clone_into(&mut file.content_type);
        let name = format!("{}.{extension}", file.sha256);
        self.write()?.media.insert(name.clone(), file);
        Ok(name)
    }

    fn write(&self) -> Result<std::sync::RwLockWriteGuard<'_, State>, String> {
        self.state
            .write()
            .map_err(|_| "the library's lock is poisoned".to_owned())
    }

    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, State>, LibraryError> {
        self.state
            .read()
            .map_err(|_| LibraryError::Other("the library's lock is poisoned".into()))
    }
}

/// Every way `entry` breaks SPEC.md § 8 for the server: manifests, roots, digests, signatures, arches.
fn check_entry(entry: &Homebrew, platform: &str) -> Result<(), String> {
    let profile = profile(platform);
    if entry
        .packages
        .as_ref()
        .is_some_and(|p| p.len() > crate::limits::PACKAGES)
    {
        return Err("an entry has 16 packages at most".to_owned());
    }
    let (free, consent) = profile.map_or_else(|| (Vec::new(), Vec::new()), |p| roots(p, &entry.id));
    let packages = std::iter::once(&entry.package).chain(entry.packages.iter().flatten());
    for package in packages {
        let listed: Vec<crate::generated::models::ManifestEntry> =
            match (&package.manifest, &package.path) {
                (Some(manifest), _) => manifest.clone(),
                (None, Some(path)) => vec![crate::generated::models::ManifestEntry {
                    path: path.clone(),
                    size: package.size,
                    sha256: package.sha256.clone(),
                    ..Default::default()
                }],
                (None, None) => Vec::new(),
            };
        crate::homebrew::check_manifest(&listed).map_err(|e| e.to_string())?;
        if crate::homebrew::manifest_digest(&listed) != package.manifest_sha256 {
            return Err("manifest_sha256 is not the digest of the manifest".to_owned());
        }
        if profile.is_some()
            && let Some(outside) = listed.iter().find(|f| {
                !free.iter().chain(&consent).any(|root| {
                    f.path.starts_with(root.as_str())
                        || root.strip_suffix('/').is_some_and(|r| f.path == r)
                })
            })
        {
            return Err(format!(
                "{:?} lies outside the roots of {platform}'s homebrew (Annex A)",
                outside.path
            ));
        }
        match (&package.arch, profile.and_then(|p| p.arches)) {
            (Some(_), None) if profile.is_some() => {
                return Err(format!("{platform} has one architecture: no arch"));
            }
            (Some(arches), _) => {
                if let Some(bad) = arches.iter().find(|a| !crate::vocabulary::ARCH.is_match(a)) {
                    return Err(format!("{bad:?} is not an architecture's name"));
                }
            }
            (None, _) => {}
        }
        check_package(entry, package).map_err(|e| e.to_string())?;
    }
    if entry
        .packages
        .iter()
        .flatten()
        .any(|p| p.arch.is_none() || p.signature.is_none() && entry.signature.is_some())
    {
        return Err(
            "each package of `packages` has an arch, and a signature when the entry is signed"
                .to_owned(),
        );
    }
    Ok(())
}

/// Every way `app` breaks SPEC.md § 6.1's limits and forms.
fn check_app(app: &App) -> Result<(), String> {
    if app
        .requires
        .as_ref()
        .is_some_and(|r| r.len() > REQUIRES_MAX)
        || app
            .includes
            .as_ref()
            .is_some_and(|i| i.len() > INCLUDES_MAX)
    {
        return Err(format!(
            "an app has {REQUIRES_MAX} requires at most and {INCLUDES_MAX} includes"
        ));
    }
    let long = [app.name.as_deref(), app.version_name.as_deref()]
        .into_iter()
        .flatten()
        .any(|text| text.len() > STRING);
    if long || app.format.len() > PATH_PART {
        return Err("a name or a version name is 4096 bytes at most".to_owned());
    }
    if app.version_code < 0 {
        return Err("version_code is not negative".to_owned());
    }
    Ok(())
}

impl Library for MemoryLibrary {
    fn apps(&self) -> Result<Vec<App>, LibraryError> {
        Ok(self.read()?.apps.clone())
    }

    fn file(&self, id: &str) -> Result<File, LibraryError> {
        self.read()?
            .files
            .get(id)
            .cloned()
            .ok_or_else(|| Problem::not_found("No such file; read the app again.").into())
    }

    fn offers(&self, family: &str) -> bool {
        self.families.contains(&family) || (family == "deltas" && self.deltas)
    }

    fn chunk_index(&self, sha256: &str) -> Result<Option<File>, LibraryError> {
        Ok(self.read()?.chunk_indexes.get(sha256).cloned())
    }

    fn titles(&self, _languages: &[String]) -> Result<Vec<Title>, LibraryError> {
        Ok(self.read()?.titles.values().cloned().collect())
    }

    fn homebrew(&self, _languages: &[String]) -> Result<Vec<Homebrew>, LibraryError> {
        Ok(self.read()?.homebrew.values().cloned().collect())
    }

    fn cheats(&self) -> Result<Vec<CheatSet>, LibraryError> {
        Ok(self.read()?.cheats.values().cloned().collect())
    }

    fn cheat_file(&self, id: &str) -> Result<File, LibraryError> {
        self.read()?
            .cheat_files
            .get(id)
            .cloned()
            .ok_or_else(|| Problem::not_found("No such cheat set.").into())
    }

    fn sections(&self, _languages: &[String]) -> Result<Vec<Section>, LibraryError> {
        Ok(self.read()?.sections.clone())
    }

    fn media(&self, name: &str) -> Result<File, LibraryError> {
        self.read()?
            .media
            .get(name)
            .cloned()
            .ok_or_else(|| Problem::not_found("No such image.").into())
    }

    fn journal(&self) -> Option<&dyn Journal> {
        Some(self)
    }

    fn on_change(&self, listen: ChangeListener) {
        if let Ok(mut state) = self.state.write() {
            state.listeners.push(listen);
        }
    }

    fn writes_cheats(&self) -> bool {
        true
    }

    fn write_cheat(
        &self,
        draft: CheatDraft,
        replacing: Option<&str>,
    ) -> Result<CheatSet, LibraryError> {
        let id =
            replacing.map_or_else(|| random_id(self.entropy.as_ref(), "cs_", 9), str::to_owned);
        self.put_cheat(&id, draft)
            .map_err(|e| LibraryError::Other(e.into()))
    }

    fn delete_cheat(&self, id: &str) -> Result<bool, LibraryError> {
        let mut state = self
            .state
            .write()
            .map_err(|_| LibraryError::Other("the library's lock is poisoned".into()))?;
        state.cheat_files.remove(id);
        let gone = state.cheats.remove(id);
        if let Some(set) = &gone {
            state.announce(&LibraryChange::new("cheats", &set.platform).title(&set.title_id));
        }
        Ok(gone.is_some())
    }
}

impl Journal for MemoryLibrary {
    fn epoch(&self) -> String {
        self.epoch.clone()
    }

    fn position(&self) -> u64 {
        self.state.read().map_or(0, |s| s.position)
    }

    fn oldest(&self) -> u64 {
        self.state.read().map_or(0, |s| s.floor)
    }

    fn app_changes(
        &self,
        after: u64,
        platform: Option<&str>,
    ) -> Result<(Vec<App>, Vec<String>), LibraryError> {
        let state = self.read()?;
        let events = state.since(after, &[Change::Added, Change::Removed], platform);
        let mut added: Vec<App> = Vec::new();
        for e in events.iter().filter(|e| e.kind == Change::Added) {
            if added.iter().all(|a| a.id != e.key)
                && let Some(app) = state.apps.iter().find(|a| a.id == e.key)
            {
                added.push(app.clone());
            }
        }
        let mut removed: Vec<String> = events
            .iter()
            .filter(|e| e.kind == Change::Removed && state.apps.iter().all(|a| a.id != e.key))
            .map(|e| e.key.clone())
            .collect();
        removed.sort();
        removed.dedup();
        Ok((added, removed))
    }

    fn title_changes(
        &self,
        after: u64,
        platform: Option<&str>,
        _languages: &[String],
    ) -> Result<(Vec<Title>, Vec<RemovedTitle>), LibraryError> {
        let state = self.read()?;
        let mut keys: Vec<&str> = state
            .since(after, &[Change::Title], platform)
            .iter()
            .map(|e| e.key.as_str())
            .collect();
        keys.sort_unstable();
        keys.dedup();
        let (mut changed, mut removed) = (Vec::new(), Vec::new());
        for key in keys {
            let (p, id) = key.split_once('/').unwrap_or((key, ""));
            match state.titles.get(&(p.to_owned(), id.to_owned())) {
                Some(title) => changed.push(title.clone()),
                None => removed.push(RemovedTitle {
                    platform: p.to_owned(),
                    title_id: id.to_owned(),
                    ..RemovedTitle::default()
                }),
            }
        }
        Ok((changed, removed))
    }
}
