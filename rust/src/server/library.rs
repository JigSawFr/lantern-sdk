//! What a server serves: a [`Library`] of apps and their files, and one held
//! in memory for demos, tests and small servers.

use std::collections::HashMap;
use std::io::{self, Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use super::problem::{LibraryError, Problem};
use super::time::format_rfc3339;
use sha2::{Digest, Sha256};

use crate::bytes::{to_base64, to_hex};
use crate::client::Entropy;
use crate::digest::sha256_hex;
use crate::generated::models::App;
use crate::limits::{PATH_PART, STRING};
use crate::profiles::title_id_ok;
use crate::variants::{INCLUDES_MAX, REQUIRES_MAX};
use crate::vocabulary::{CORE_ID, SHA256_HEX, is_platform};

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

/// What an application implements to be served: the apps it holds (SPEC.md
/// § 6.1) and their files (§ 6.6). The server calls it on each request.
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
    state: RwLock<State>,
}

#[derive(Default)]
struct State {
    apps: Vec<App>,
    files: HashMap<String, File>,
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
            entropy,
            clock: Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
            }),
            state: RwLock::new(State::default()),
        }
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
        state.apps.push(app.clone());
        state.files.insert(file_id, file);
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
        }
    }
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
        let state = self
            .state
            .read()
            .map_err(|_| LibraryError::Other("the library's lock is poisoned".into()))?;
        Ok(state.apps.clone())
    }

    fn file(&self, id: &str) -> Result<File, LibraryError> {
        let state = self
            .state
            .read()
            .map_err(|_| LibraryError::Other("the library's lock is poisoned".into()))?;
        state
            .files
            .get(id)
            .cloned()
            .ok_or_else(|| Problem::not_found("No such file; read the app again.").into())
    }
}
