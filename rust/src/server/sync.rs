//! Sync (SPEC.md § 20), on the server's side: each account's collections, `wishes` and
//! `installed`, merged item by item by § 20.4's rule, with their revisions, the deletions
//! kept at least 30 days (§ 20.5) and a `generation` that changes only when the
//! account's sync data is deleted.
//!
//! The server keeps no data of its own: a [`SyncStore`] does, and [`MemorySync`] is one, in
//! memory, a reference for a store of the application's own (a table with an item per row).
//! The server checks what is sent, answers as § 20 says, tells the account's streams of a
//! change (the event `sync`, § 18.2) and erases an account's data when the account is deleted.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};

use super::admin::no_content;
use super::auth::{Caller, StoreError};
use super::events::sync_data;
use super::paging::{Key, page_size, scope};
use super::respond::{json_reply, query};
use super::{Problem, Reply, Request, Server, document};
use crate::documents::SCHEMA;
use crate::generated::models::{Sync as SyncDocument, SyncCollection, SyncItem, SyncSummary};
use crate::limits::{NAME, NOTE};
use crate::profiles::title_id_ok;
use crate::sync::{
    SYNC_COLLECTIONS, SYNC_TOMBSTONE_DAYS, SYNC_WRITE_LIMIT, parse_sync_time, sync_merge,
};
use crate::vocabulary::{CORE_ID, PLATFORM, is_homebrew_id, is_platform};

/// How many items a collection holds at most by default (`limits.sync_items`, SPEC.md § 20.5).
pub const SYNC_ITEMS: usize = 10_000;

/// The most `limits.sync_items` may be (SPEC.md § 13).
pub const SYNC_ITEMS_LIMIT: usize = 100_000;

const DAY_MILLIS: i64 = 86_400_000;

/// What a [`SyncStore`] cannot do for a request.
#[derive(Debug)]
#[non_exhaustive]
pub enum SyncError {
    /// The deletions that far back are gone: the client reads the collection whole (`410`, L-20.3-1).
    Gone,
    /// A revision the collection never had (`400`).
    NeverGiven,
    /// A write of another `generation` than the account's: its data was deleted since (`409`, L-20.4-4).
    Conflict,
    /// `If-Match` is not the collection's: nothing changed (`412`, L-20.4-3).
    Precondition,
    /// The write would hold more than [`SyncStore::limit`] items (`413`, L-20.5-4).
    TooLarge,
    /// The store failed: the server answers `500`.
    Store(StoreError),
}

impl From<StoreError> for SyncError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gone => f.write_str("the deletions that far back are gone"),
            Self::NeverGiven => f.write_str("a revision the collection never had"),
            Self::Conflict => f.write_str("another generation than the account's"),
            Self::Precondition => f.write_str("If-Match is not the collection's"),
            Self::TooLarge => f.write_str("more items than the collection holds"),
            Self::Store(error) => write!(f, "the store failed: {error}"),
        }
    }
}

impl std::error::Error for SyncError {}

/// What an account keeps: its `generation`, and each collection's revision and live items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOverview {
    /// The account's generation.
    pub generation: String,
    /// By collection name: its revision and how many items it holds, deletions not counted.
    pub collections: BTreeMap<String, (i64, usize)>,
}

/// Items of a collection, with its generation and revision.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncRead {
    /// The account's generation.
    pub generation: String,
    /// The collection's revision.
    pub rev: i64,
    /// The items, each with its `rev`.
    pub items: Vec<SyncItem>,
}

/// A write to merge (SPEC.md § 20.4).
#[derive(Debug, Clone, Copy)]
pub struct SyncWriteRequest<'a> {
    /// The generation the client wrote for.
    pub generation: &'a str,
    /// The items sent, each with its `updated`, none with a `rev`.
    pub items: &'a [SyncItem],
    /// The request's `If-Match`, when it has one.
    pub if_match: Option<&'a str>,
    /// The server's time, in Unix milliseconds.
    pub now: i64,
    /// `auth.skew`, in seconds.
    pub skew: i64,
}

/// Where a server keeps the sync data of its accounts. The store merges and counts; the
/// server checks what is sent and answers. A store makes each call atomic.
pub trait SyncStore: Send + Sync {
    /// The most items a collection holds (`limits.sync_items`, 1 to [`SYNC_ITEMS_LIMIT`]).
    fn limit(&self) -> usize;
    /// What `user` keeps, a collection of this version with no item being `(0, 0)`.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn overview(&self, user: &str) -> Result<SyncOverview, StoreError>;
    /// A collection of `user`: with `since`, every item whose `rev` is above it, deletions
    /// included; without, every live item.
    ///
    /// # Errors
    ///
    /// [`SyncError::Gone`] when the deletions that far back are no longer kept,
    /// [`SyncError::NeverGiven`] for a revision above the collection's, [`SyncError::Store`].
    fn read(&self, user: &str, collection: &str, since: Option<i64>)
    -> Result<SyncRead, SyncError>;
    /// Merges the items of `write` into a collection of `user` by SPEC.md § 20.4's rule (see
    /// [`crate::sync::sync_merge`], which does it for one item): each item as the store then
    /// keeps it, and whether any item sent was kept. An item kept takes the collection's next `rev`.
    ///
    /// # Errors
    ///
    /// [`SyncError::Conflict`] for another `generation`, [`SyncError::Precondition`] when
    /// `if_match` is given and is not `"<generation>-<rev>"` of the collection,
    /// [`SyncError::TooLarge`], [`SyncError::Store`]. Nothing changes then.
    fn merge(
        &self,
        user: &str,
        collection: &str,
        write: &SyncWriteRequest<'_>,
    ) -> Result<(SyncRead, bool), SyncError>;
    /// Erases a collection of `user`, or every one, deletions included, and gives the
    /// account a new generation, which it returns (SPEC.md § 20.5, L-20.5-1).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn erase(&self, user: &str, collection: Option<&str>) -> Result<String, StoreError>;
    /// Erases the data of an account that is deleted (SPEC.md § 5.7, L-20.5-3).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;
}

#[derive(Debug, Default)]
struct Collection {
    rev: i64,
    /// The revision at or below which deletions were dropped.
    floor: i64,
    /// By key: the item, and when it was kept (Unix milliseconds).
    items: BTreeMap<String, (SyncItem, i64)>,
}

impl Collection {
    fn live(&self) -> usize {
        self.items.values().filter(|(i, _)| !i.is_deleted()).count()
    }
}

#[derive(Debug)]
struct Account {
    generation: String,
    collections: BTreeMap<String, Collection>,
}

#[derive(Debug, Default)]
struct Accounts {
    by_user: BTreeMap<String, Account>,
    /// Generations given so far.
    made: u64,
}

/// A [`SyncStore`] in memory, for tests, demos and small servers. A deletion is
/// dropped from a collection when a write finds it older than the retention
/// ([`SYNC_TOMBSTONE_DAYS`] days by default).
#[derive(Debug)]
pub struct MemorySync {
    limit: usize,
    retention: i64,
    state: Mutex<Accounts>,
}

impl Default for MemorySync {
    fn default() -> Self {
        Self::new()
    }
}

impl MemorySync {
    /// A store of [`SYNC_ITEMS`] items a collection.
    #[must_use]
    pub fn new() -> Self {
        Self {
            limit: SYNC_ITEMS,
            retention: i64::from(SYNC_TOMBSTONE_DAYS) * DAY_MILLIS,
            state: Mutex::new(Accounts::default()),
        }
    }

    /// A store of `limit` items a collection, `limit` being 1 to [`SYNC_ITEMS_LIMIT`]
    /// (SPEC.md § 13).
    ///
    /// # Errors
    ///
    /// [`crate::Error::Document`] for another limit.
    pub fn with_limit(limit: usize) -> crate::error::Result<Self> {
        if !(1..=SYNC_ITEMS_LIMIT).contains(&limit) {
            return Err(crate::error::Error::field(
                "1 to 100000 (SPEC.md § 13)",
                "limit",
            ));
        }
        Ok(Self {
            limit,
            ..Self::new()
        })
    }

    /// Keeps a deletion `days` days, at least [`SYNC_TOMBSTONE_DAYS`]: SPEC.md § 20.5
    /// allows no less. A shorter time is for tests, through [`MemorySync::retaining`].
    #[must_use]
    pub fn retaining(mut self, millis: i64) -> Self {
        self.retention = millis.max(0);
        self
    }

    fn lock(&self) -> MutexGuard<'_, Accounts> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Accounts {
    /// An account's data, begun when it has none; the generation is `g_` and 12 digits
    /// that grow, so that two never repeat in a process (an application keeping its
    /// data draws it at random).
    fn account(&mut self, user: &str) -> &mut Account {
        if !self.by_user.contains_key(user) {
            let generation = self.generation();
            self.by_user.insert(
                user.to_owned(),
                Account {
                    generation,
                    collections: BTreeMap::new(),
                },
            );
        }
        self.by_user
            .entry(user.to_owned())
            .or_insert_with(|| Account {
                generation: String::new(),
                collections: BTreeMap::new(),
            })
    }

    fn generation(&mut self) -> String {
        self.made += 1;
        format!("g_{:012}", self.made)
    }
}

impl SyncStore for MemorySync {
    fn limit(&self) -> usize {
        self.limit
    }

    fn overview(&self, user: &str) -> Result<SyncOverview, StoreError> {
        let mut state = self.lock();
        let account = state.account(user);
        let collections = SYNC_COLLECTIONS
            .iter()
            .map(|name| {
                let (rev, live) = account
                    .collections
                    .get(*name)
                    .map_or((0, 0), |c| (c.rev, c.live()));
                ((*name).to_owned(), (rev, live))
            })
            .collect();
        Ok(SyncOverview {
            generation: account.generation.clone(),
            collections,
        })
    }

    fn read(
        &self,
        user: &str,
        collection: &str,
        since: Option<i64>,
    ) -> Result<SyncRead, SyncError> {
        let mut state = self.lock();
        let account = state.account(user);
        let generation = account.generation.clone();
        let empty = Collection::default();
        let col = account.collections.get(collection).unwrap_or(&empty);
        let items = match since {
            None => col
                .items
                .values()
                .filter(|(i, _)| !i.is_deleted())
                .map(|(i, _)| i.clone())
                .collect(),
            Some(since) => {
                if since > col.rev {
                    return Err(SyncError::NeverGiven);
                }
                if since < col.floor {
                    return Err(SyncError::Gone);
                }
                col.items
                    .values()
                    .filter(|(i, _)| i.rev.unwrap_or(0) > since)
                    .map(|(i, _)| i.clone())
                    .collect()
            }
        };
        Ok(SyncRead {
            generation,
            rev: col.rev,
            items,
        })
    }

    fn merge(
        &self,
        user: &str,
        collection: &str,
        write: &SyncWriteRequest<'_>,
    ) -> Result<(SyncRead, bool), SyncError> {
        let SyncWriteRequest {
            generation,
            items,
            if_match,
            now,
            skew,
        } = *write;
        let mut state = self.lock();
        let account = state.account(user);
        if generation != account.generation {
            return Err(SyncError::Conflict);
        }
        let current = account.generation.clone();
        let col = account
            .collections
            .entry(collection.to_owned())
            .or_default();
        // Deletions older than the retention go, and the floor says up to where.
        let oldest = now.saturating_sub(self.retention);
        let dropped: Vec<(String, i64)> = col
            .items
            .iter()
            .filter(|(_, (i, kept))| i.is_deleted() && *kept < oldest)
            .map(|(key, (i, _))| (key.clone(), i.rev.unwrap_or(0)))
            .collect();
        for (key, rev) in dropped {
            col.floor = col.floor.max(rev);
            col.items.remove(&key);
        }
        if let Some(wanted) = if_match
            && wanted.trim() != format!("\"{current}-{}\"", col.rev)
        {
            return Err(SyncError::Precondition);
        }
        // Tombstones count too: a key never seen, even sent as a deletion, takes a slot
        // until the retention drops it, or deletions of new keys would grow it unbounded.
        let fresh = items
            .iter()
            .filter(|i| !col.items.contains_key(&i.key))
            .count();
        if col.items.len() + fresh > self.limit {
            return Err(SyncError::TooLarge);
        }
        let mut out = Vec::with_capacity(items.len());
        let mut changed = false;
        for sent in items {
            let have = col.items.get(&sent.key).map(|(item, _)| item);
            let (kept, replaced) =
                sync_merge(have, sent, now, skew).map_err(|e| SyncError::Store(Box::new(e)))?;
            if replaced {
                col.rev += 1;
                changed = true;
                let mut kept = kept;
                kept.rev = Some(col.rev);
                col.items.insert(sent.key.clone(), (kept.clone(), now));
                out.push(kept);
            } else {
                out.push(kept);
            }
        }
        Ok((
            SyncRead {
                generation: current,
                rev: col.rev,
                items: out,
            },
            changed,
        ))
    }

    fn erase(&self, user: &str, collection: Option<&str>) -> Result<String, StoreError> {
        let mut state = self.lock();
        let generation = state.generation();
        let account = state.account(user);
        match collection {
            None => account.collections.clear(),
            Some(name) => {
                account.collections.remove(name);
            }
        }
        account.generation.clone_from(&generation);
        Ok(generation)
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.lock().by_user.remove(user);
        Ok(())
    }
}

/// How a collection's name is known: 404 for another (a later version may add some).
fn collection_of(name: &str) -> Result<&'static str, Problem> {
    SYNC_COLLECTIONS
        .iter()
        .find(|known| **known == name)
        .copied()
        .ok_or_else(|| {
            Problem::not_found(&format!(
                "No such collection: {}.",
                SYNC_COLLECTIONS.join(", ")
            ))
        })
}

fn bad_item(detail: &str) -> Problem {
    Problem::bad_request(detail)
}

/// Whether an optional text field of an object is absent, or 1 to `limit` characters.
fn text_within(object: &Map<String, Value>, name: &str, limit: usize) -> bool {
    match object.get(name) {
        None => true,
        Some(Value::String(text)) => !text.is_empty() && text.chars().count() <= limit,
        Some(_) => false,
    }
}

/// A wish's value (SPEC.md § 20.2): `{platform, title_id, name?, note?}`, those of its key.
fn wish_ok(value: &Value, platform: &str, title_id: &str) -> bool {
    value.as_object().is_some_and(|object| {
        object.get("platform").and_then(Value::as_str) == Some(platform)
            && object.get("title_id").and_then(Value::as_str) == Some(title_id)
            && text_within(object, "name", NAME)
            && text_within(object, "note", NOTE)
    })
}

/// A device's `installed` (SPEC.md § 20.2).
fn installed_ok(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let uint = |v: &Value| v.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991);
    let list =
        |name: &str, id: &str, number: &str, form: &dyn Fn(&str) -> bool| match object.get(name) {
            None => true,
            Some(Value::Array(items)) => items.iter().all(|item| {
                item.as_object().is_some_and(|o| {
                    o.get(id).and_then(Value::as_str).is_some_and(form)
                        && o.get(number).is_some_and(uint)
                })
            }),
            Some(_) => false,
        };
    object
        .get("device")
        .and_then(Value::as_str)
        .is_some_and(|d| !d.is_empty() && d.chars().count() <= NAME)
        && object
            .get("platform")
            .and_then(Value::as_str)
            .is_some_and(|p| is_platform(p) && p != "web")
        && list("apps", "app_id", "version_code", &|s| CORE_ID.is_match(s))
        && list("homebrew", "id", "build", &is_homebrew_id)
}

/// A device's id as the administration gives it (SPEC.md § 5.7): the key of its item of `installed`.
fn device_id_ok(key: &str) -> bool {
    key.strip_prefix("d_").is_some_and(|hex| {
        hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

impl Server {
    fn sync_of(&self) -> Result<&dyn SyncStore, Problem> {
        self.sync
            .as_deref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    fn sync_owner(caller: &Caller) -> Result<&str, Problem> {
        caller
            .name
            .as_deref()
            .ok_or_else(|| Problem::unauthorized("Pair this device first.", false))
    }

    /// A store's failure: 500 for the store's own, the problem of § 20 for the others.
    fn sync_problem(&self, request: &Request, error: SyncError) -> Problem {
        match error {
            SyncError::Gone => Problem::gone("Its deletions are gone: read the collection whole."),
            SyncError::NeverGiven => {
                Problem::bad_request("This revision was never given: read the collection whole.")
            }
            SyncError::Conflict => Problem::new(
                409,
                "conflict",
                "This sync data was deleted since: ask the user again (SPEC.md § 20.3).",
            ),
            SyncError::Precondition => {
                let mut problem = Problem::new(
                    412,
                    "precondition_failed",
                    "The collection changed since it was read: read it again.",
                );
                problem.title = Some("Precondition failed".to_owned());
                problem
            }
            SyncError::TooLarge => Problem::new(
                413,
                "too_large",
                &format!(
                    "A collection holds {} items at most here.",
                    self.sync.as_deref().map_or(0, SyncStore::limit)
                ),
            ),
            SyncError::Store(error) => self.failed(request, &error.to_string()),
        }
    }

    /// Tells the account's streams that a collection changed (SPEC.md § 18.2); `rev` is 0
    /// for a collection that was erased.
    fn sync_event(&self, user: &str, collection: &str, rev: i64) {
        self.emit(sync_data(collection, rev).about(Some(user), None, None));
    }

    /// Erases an account's sync data (SPEC.md § 5.7, L-20.5-3).
    pub(super) fn forget_sync(&self, request: &Request, name: &str) -> Result<(), Problem> {
        match &self.sync {
            Some(store) => store
                .forget(name)
                .map_err(|e| self.failed(request, &e.to_string())),
            None => Ok(()),
        }
    }

    /// `GET <base>/v1/sync` (SPEC.md § 20.3).
    pub(super) fn handle_sync_overview(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let store = self.sync_of()?;
        let user = Self::sync_owner(caller)?;
        query(request)?;
        let overview = store
            .overview(user)
            .map_err(|e| self.failed(request, &e.to_string()))?;
        let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        json_reply(
            request,
            200,
            &SyncDocument {
                schema: SCHEMA,
                generation: overview.generation,
                device: caller.device_id.clone().filter(|id| device_id_ok(id)),
                collections: overview
                    .collections
                    .into_iter()
                    .map(|(name, (rev, items))| {
                        (
                            name,
                            SyncSummary {
                                rev,
                                items: count(items),
                                extra: Map::new(),
                            },
                        )
                    })
                    .collect(),
                extra: Map::new(),
            },
        )
    }

    /// `DELETE <base>/v1/sync` (SPEC.md § 20.5): every collection, at once.
    pub(super) fn handle_sync_erase(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let store = self.sync_of()?;
        let user = Self::sync_owner(caller)?;
        query(request)?;
        store
            .erase(user, None)
            .map_err(|e| self.failed(request, &e.to_string()))?;
        for name in SYNC_COLLECTIONS {
            self.sync_event(user, name, 0);
        }
        Ok(no_content(request))
    }

    /// `GET <base>/v1/sync/{collection}` (SPEC.md § 20.3).
    pub(super) fn handle_sync_read(
        &self,
        request: &Request,
        caller: &Caller,
        name: &str,
    ) -> Result<Reply, Problem> {
        let store = self.sync_of()?;
        let user = Self::sync_owner(caller)?;
        let collection = collection_of(name)?;
        let q = query(request)?;
        let since = match q.get("since") {
            None => None,
            Some(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => Some(
                text.parse::<i64>()
                    .map_err(|_| Problem::bad_request("since is a revision, an integer."))?,
            ),
            Some(_) => return Err(Problem::bad_request("since is a revision, an integer.")),
        };
        let size = page_size(
            q.get("page_size").map(String::as_str),
            self.size,
            self.limit,
        )?;
        let read = store
            .read(user, collection, since)
            .map_err(|e| self.sync_problem(request, e))?;
        let scope_id = scope(&serde_json::json!([
            "sync",
            user,
            collection,
            since,
            read.generation
        ]));
        let page = self.cursors.paginate(
            &read.items,
            |item| {
                if since.is_some() {
                    vec![Key::Int(item.rev.unwrap_or(0)), Key::Text(item.key.clone())]
                } else {
                    vec![Key::Text(item.key.clone())]
                }
            },
            size,
            q.get("cursor").map(String::as_str),
            &scope_id,
        )?;
        json_reply(
            request,
            200,
            &SyncCollection {
                schema: SCHEMA,
                collection: collection.to_owned(),
                generation: read.generation,
                rev: read.rev,
                items: page.items,
                next: Some(page.next),
                extra: Map::new(),
            },
        )
    }

    /// An item sent, of its collection's form (SPEC.md § 20.2, § 20.4, L-20.4-6); 403 for
    /// another device's item of `installed` (L-20.4-5).
    fn sync_item(caller: &Caller, collection: &str, raw: &Value) -> Result<SyncItem, Problem> {
        let form =
            "An item is {key, value, updated} or {key, deleted: true, updated} (SPEC.md § 20.2).";
        let object = raw
            .as_object()
            .filter(|o| !o.contains_key("rev"))
            .ok_or_else(|| bad_item(form))?;
        if object
            .keys()
            .any(|k| !matches!(k.as_str(), "key" | "value" | "deleted" | "updated"))
        {
            return Err(bad_item(form));
        }
        let key = object
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| !k.is_empty() && k.len() <= 512)
            .ok_or_else(|| bad_item(form))?;
        let updated = object
            .get("updated")
            .and_then(Value::as_str)
            .filter(|u| parse_sync_time(u).is_some())
            .ok_or_else(|| {
                bad_item(
                    "updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.",
                )
            })?;
        let deleted = match object.get("deleted") {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return Err(bad_item("deleted is true, or absent.")),
        };
        if object.contains_key("value") == deleted {
            return Err(bad_item("An item has a value, or deleted: true, not both."));
        }
        let value = object.get("value");
        if collection == "wishes" {
            let (platform, title_id) = key.split_once('/').unwrap_or(("", ""));
            if !PLATFORM.is_match(platform) || !title_id_ok(platform, title_id) {
                return Err(bad_item(&format!(
                    "{:?}: a wish's key is <platform>/<title_id> (SPEC.md § 20.2).",
                    key.chars().take(80).collect::<String>()
                )));
            }
            if value.is_some_and(|v| !wish_ok(v, platform, title_id)) {
                return Err(bad_item(
                    "A wish is {platform, title_id, name?, note?}, those of its key.",
                ));
            }
        } else {
            if !device_id_ok(key) {
                return Err(bad_item(
                    "An item of installed is keyed by its device's id, d_….",
                ));
            }
            if value.is_some_and(|v| !installed_ok(v)) {
                return Err(bad_item(
                    "installed is {device, platform, apps: [{app_id, version_code}], homebrew: [{id, build}]} (SPEC.md § 20.2).",
                ));
            }
            if caller.device_id.as_deref() != Some(key) {
                return Err(Problem::new(
                    403,
                    "forbidden",
                    "A device writes its own item of installed only (SPEC.md § 20.4).",
                ));
            }
        }
        Ok(SyncItem {
            key: key.to_owned(),
            value: value.cloned(),
            deleted: deleted.then_some(true),
            updated: updated.to_owned(),
            rev: None,
            extra: Map::new(),
        })
    }

    /// `PATCH` and `DELETE <base>/v1/sync/{collection}` (SPEC.md § 20.4, § 20.5).
    pub(super) fn handle_sync_write(
        &self,
        request: &Request,
        caller: &Caller,
        name: &str,
    ) -> Result<Reply, Problem> {
        let store = self.sync_of()?;
        let user = Self::sync_owner(caller)?;
        let collection = collection_of(name)?;
        query(request)?;
        if request.method == "DELETE" {
            store
                .erase(user, Some(collection))
                .map_err(|e| self.failed(request, &e.to_string()))?;
            self.sync_event(user, collection, 0);
            return Ok(no_content(request));
        }
        let raw = document(request)?;
        let shape =
            format!("A write is {{schema, generation, items}}, 1 to {SYNC_WRITE_LIMIT} items.");
        let generation = raw
            .get("generation")
            .and_then(Value::as_str)
            .filter(|g| !g.is_empty() && g.len() <= 128)
            .ok_or_else(|| Problem::bad_request(&shape))?;
        let list = raw
            .get("items")
            .and_then(Value::as_array)
            .filter(|l| (1..=SYNC_WRITE_LIMIT).contains(&l.len()))
            .ok_or_else(|| Problem::bad_request(&shape))?;
        let items: Vec<SyncItem> = list
            .iter()
            .map(|raw| Self::sync_item(caller, collection, raw))
            .collect::<Result<_, _>>()?;
        let mut keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() != items.len() {
            return Err(Problem::bad_request("An item's key twice in one write."));
        }
        let now = (self.clock)().saturating_mul(1000);
        let skew = self
            .gate
            .as_ref()
            .map_or(300, |g| i64::try_from(g.auth.skew).unwrap_or(i64::MAX));
        let (read, changed) = store
            .merge(
                user,
                collection,
                &SyncWriteRequest {
                    generation,
                    items: &items,
                    if_match: request.headers.get("If-Match"),
                    now,
                    skew,
                },
            )
            .map_err(|e| self.sync_problem(request, e))?;
        if changed {
            self.sync_event(user, collection, read.rev);
        }
        json_reply(
            request,
            200,
            &SyncCollection {
                schema: SCHEMA,
                collection: collection.to_owned(),
                generation: read.generation,
                rev: read.rev,
                items: read.items,
                next: None,
                extra: Map::new(),
            },
        )
    }
}
