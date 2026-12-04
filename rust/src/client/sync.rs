//! Sync (SPEC.md § 20): the collections a user agreed to keep on their server,
//! and nothing else.
//!
//! A [`Syncer`] works on one profile's [`SyncState`], which the application
//! keeps (a file) and writes back after each call. The state is what the
//! client changes: the generation and the revisions last read, and the consent,
//! taken back when the server's generation is no longer the one kept
//! (L-20.3-2). Nothing of `/v1/sync` is read or written before the user agreed
//! to the collection by name (L-20.1-1, L-20.1-2).
//!
//! ```ignore
//! let mut state = SyncState::off(&hello.uid, "lea");
//! state.agree("wishes"); // after asking the user: which collections, to which server
//! let pull = client.syncer(&mut state).pull("wishes")?;
//! ```

use std::collections::HashSet;

use serde_json::to_vec;

use super::{Call, Client, document};
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{Sync as SyncInfo, SyncCollection, SyncItem, SyncWrite};
use crate::limits::{PAGES, clip};
use crate::problem::ProblemKind;
use crate::sync::{SYNC_WRITE_LIMIT, SyncState, if_match, parse_sync_time};
use crate::transport::Transport;

/// A collection as read (SPEC.md § 20.3): its generation and revision, and its
/// items.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncPull {
    /// The collection.
    pub collection: String,
    /// The account's generation.
    pub generation: String,
    /// The collection's revision when its first page was read.
    pub rev: i64,
    /// The items.
    pub items: Vec<SyncItem>,
    /// Whether the items are the whole collection (deletions left out), not
    /// the changes since a revision: the first read, or after the server no
    /// longer kept the deletions that far back.
    pub whole: bool,
}

/// How [`Syncer::push`] writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PushOptions {
    /// The items were made from the whole collection as the last pull read it:
    /// the write is then all or nothing (`If-Match`, L-20.4-3), and
    /// [`ProblemKind::PreconditionFailed`] means it changed since, so pull
    /// again. It takes [`SYNC_WRITE_LIMIT`] items at most. Without it the merge
    /// rule of § 20.4 settles each item and the items go as many at a time as a
    /// write takes.
    pub whole: bool,
}

/// The syncing of a profile's state with one server.
#[derive(Debug)]
pub struct Syncer<'a, T: Transport> {
    client: &'a mut Client<T>,
    state: &'a mut SyncState,
}

impl<T: Transport> Client<T> {
    /// The syncing of a profile's `state` with this server (SPEC.md § 20).
    pub fn syncer<'a>(&'a mut self, state: &'a mut SyncState) -> Syncer<'a, T> {
        Syncer {
            client: self,
            state,
        }
    }
}

fn valid_collection(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn check_collection(name: &str) -> Result<()> {
    if valid_collection(name) {
        Ok(())
    } else {
        Err(Error::field("not a collection name", clip(name, 64)))
    }
}

fn is_gone(error: &Error) -> bool {
    matches!(error, Error::Problem(p) if p.kind == ProblemKind::Gone)
}

fn is_conflict(error: &Error) -> bool {
    matches!(error, Error::Problem(p) if p.kind == ProblemKind::Conflict)
}

/// The cursor rules of a page that is not the last (SPEC.md § 6.2).
fn check_next(next: Option<&str>, items: usize) -> Result<()> {
    match next {
        Some("") => Err(Error::field("an empty cursor", "next")),
        Some(_) if items == 0 => Err(Error::field("an empty page that is not the last", "items")),
        _ => Ok(()),
    }
}

/// An item as it goes: a key, a value or a deletion, and a time; a `rev` the
/// server gave, or a field this version does not know, is not sent.
fn sent(item: &SyncItem) -> SyncItem {
    SyncItem {
        key: item.key.clone(),
        value: item.value.clone(),
        deleted: item.is_deleted().then_some(true),
        updated: item.updated.clone(),
        ..SyncItem::default()
    }
}

impl<T: Transport> Syncer<'_, T> {
    /// The profile's state, as the syncer changed it: keep it after each call.
    #[must_use]
    pub fn state(&self) -> &SyncState {
        self.state
    }

    /// Checks the user agreed to sync a collection, by name (L-20.1-1,
    /// L-20.1-2): nothing of `/v1/sync` is read or written before.
    fn consent(&self, collection: &str) -> Result<()> {
        if self.state.allows(collection) {
            Ok(())
        } else {
            Err(Error::ConsentRequired(format!(
                "{} was not agreed to",
                clip(collection, 64)
            )))
        }
    }

    /// Notes the generation a read gave. It is the one kept, or the first;
    /// another is L-20.3-2: the state is dropped and sync turned off.
    fn generation(&mut self, now: &str) -> Result<()> {
        if let Some(kept) = &self.state.generation
            && kept != now
        {
            let kept = kept.clone();
            self.state.turn_off();
            return Err(Error::GenerationChanged {
                kept,
                now: now.to_owned(),
            });
        }
        self.state.generation = Some(now.to_owned());
        Ok(())
    }

    /// What the account keeps (SPEC.md § 20.3): the generation, the caller's
    /// device key in `installed`, and each collection's revision and count.
    /// The user must have agreed to a collection.
    ///
    /// # Errors
    ///
    /// [`Error::ConsentRequired`] when sync is off, [`Error::GenerationChanged`]
    /// when the account's data was deleted since, or any error of the exchange.
    pub fn info(&mut self) -> Result<SyncInfo> {
        if self.state.consent.is_empty() {
            return Err(Error::ConsentRequired("sync is off".to_owned()));
        }
        let reply = self.client.send(&Call::get("sync", "/sync"))?;
        let info: SyncInfo = document(&reply.body, "sync")?;
        self.generation(&info.generation)?;
        Ok(info)
    }

    /// Reads a collection (SPEC.md § 20.3): its changes since the revision
    /// last read, deletions included, or all of it (without deletions) when
    /// none was read, or when the server answers `410` because it no longer
    /// keeps the deletions that far back. The state takes the generation and
    /// the revision.
    ///
    /// # Errors
    ///
    /// [`Error::ConsentRequired`] for a collection not agreed to,
    /// [`Error::GenerationChanged`] when the generation is not the one kept
    /// (sync is then off: ask the user again), or any error of the exchange.
    pub fn pull(&mut self, collection: &str) -> Result<SyncPull> {
        self.consent(collection)?;
        check_collection(collection)?;
        let since = self
            .state
            .generation
            .as_ref()
            .and_then(|_| self.state.revs.get(collection).copied());
        let out = match self.read_pages(collection, since) {
            Err(error) if since.is_some() && is_gone(&error) => self.read_pages(collection, None),
            other => other,
        }?;
        self.generation(&out.generation)?;
        self.state.revs.insert(collection.to_owned(), out.rev);
        Ok(out)
    }

    fn read_pages(&mut self, collection: &str, since: Option<i64>) -> Result<SyncPull> {
        let path = format!("/sync/{collection}");
        let mut out = SyncPull {
            collection: collection.to_owned(),
            generation: String::new(),
            rev: 0,
            items: Vec::new(),
            whole: since.is_none(),
        };
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        let mut first = true;
        loop {
            if seen.len() >= PAGES {
                return Err(Error::UnexpectedResponse {
                    message: "sync: the server gave more pages than a client follows".to_owned(),
                    status: None,
                });
            }
            let mut call = Call::get("sync", &path);
            if let Some(rev) = since {
                call.query.push(("since".to_owned(), rev.to_string()));
            }
            if let Some(cursor) = &cursor {
                call.query.push(("cursor".to_owned(), cursor.clone()));
            }
            let reply = self.client.send(&call)?;
            let page: SyncCollection = document(&reply.body, "sync")?;
            if page.collection != collection {
                return Err(Error::field(
                    format!("the collection {:?}, not {collection:?}", page.collection),
                    "sync",
                ));
            }
            let next = page.next.flatten();
            check_next(next.as_deref(), page.items.len())?;
            if first {
                // `rev` is the collection's when its first page was read.
                out.generation.clone_from(&page.generation);
                out.rev = page.rev;
            } else if page.generation != out.generation {
                return Err(Error::field(
                    "the generation changed while a collection was read",
                    "sync",
                ));
            }
            // A whole read carries no deletion.
            out.items.extend(
                page.items
                    .into_iter()
                    .filter(|item| since.is_some() || !item.is_deleted()),
            );
            let Some(next) = next else {
                return Ok(out);
            };
            if !seen.insert(next.clone()) {
                return Err(Error::field("a cursor given twice", "next"));
            }
            cursor = Some(next);
            first = false;
        }
    }

    /// Writes items to a collection (SPEC.md § 20.4) and gives each as the
    /// server keeps it, with its `rev`. The collection must have been read
    /// first (the generation is needed). A write of another generation (`409`)
    /// is the data deleted since: sync is turned off as for a read, when the
    /// server's generation is read to be another.
    ///
    /// Items go [`SYNC_WRITE_LIMIT`] at a time; an error after the first write
    /// leaves the earlier ones taken by the server: pull again.
    ///
    /// # Errors
    ///
    /// [`Error::ConsentRequired`] for a collection not agreed to, an item the
    /// specification refuses (no key, a deletion with a value, a time that is
    /// none), [`Error::GenerationChanged`], or any error of the exchange.
    pub fn push(
        &mut self,
        collection: &str,
        items: &[SyncItem],
        options: PushOptions,
    ) -> Result<Vec<SyncItem>> {
        self.consent(collection)?;
        check_collection(collection)?;
        let Some(generation) = self.state.generation.clone() else {
            return Err(Error::document(
                "pull the collection before writing to it: the generation is not known",
            ));
        };
        if options.whole && items.len() > SYNC_WRITE_LIMIT {
            return Err(Error::document(format!(
                "a write that is all or nothing takes {SYNC_WRITE_LIMIT} items at most"
            )));
        }
        let rev = self.state.revs.get(collection).copied();
        if options.whole && rev.is_none() {
            return Err(Error::document(
                "pull the collection before writing it whole: its revision is not known",
            ));
        }
        for item in items {
            let wrong_form = item.key.is_empty()
                || (item.is_deleted() && item.value.is_some())
                || (!item.is_deleted() && item.value.is_none());
            if wrong_form {
                return Err(Error::field(
                    "an item has a key, and a value or a deletion",
                    clip(&item.key, 64),
                ));
            }
            if parse_sync_time(&item.updated).is_none() {
                return Err(Error::field(
                    "updated is not a UTC time to the millisecond",
                    clip(&item.key, 64),
                ));
            }
        }
        let path = format!("/sync/{collection}");
        let mut kept = Vec::with_capacity(items.len());
        for chunk in items.chunks(SYNC_WRITE_LIMIT) {
            let body = SyncWrite {
                schema: SCHEMA,
                generation: generation.clone(),
                items: chunk.iter().map(sent).collect(),
                ..SyncWrite::default()
            };
            let mut call = Call::get("sync", &path);
            call.method = "PATCH";
            call.body = Some(to_vec(&body).map_err(|e| Error::document(e.to_string()))?);
            call.json_body = true;
            if let (true, Some(rev)) = (options.whole, rev) {
                call.headers.push(("If-Match", if_match(&generation, rev)));
            }
            let reply = match self.client.send(&call) {
                Err(error) if is_conflict(&error) => return Err(self.conflict(error)),
                other => other?,
            };
            let page: SyncCollection = document(&reply.body, "sync")?;
            if page.collection != collection {
                return Err(Error::field(
                    format!("the collection {:?}, not {collection:?}", page.collection),
                    "sync",
                ));
            }
            if page.generation != generation {
                self.generation(&page.generation)?;
            }
            kept.extend(page.items);
        }
        Ok(kept)
    }

    /// A write the server refused with `409`: the data was deleted since
    /// (L-20.4-4). The generation is read again to be sure; another one turns
    /// sync off.
    fn conflict(&mut self, refused: Error) -> Error {
        let info = self
            .client
            .send(&Call::get("sync", "/sync"))
            .and_then(|reply| document::<SyncInfo>(&reply.body, "sync"));
        match info {
            Ok(info) => self.generation(&info.generation).err().unwrap_or(refused),
            Err(_) => refused,
        }
    }

    /// Erases the items the server keeps of a collection, or of every one when
    /// `collection` is `None`, and gives the account a new generation
    /// (SPEC.md § 20.5). It needs no consent: it is what the user asks when
    /// they turn sync off (L-20.1-3). The state forgets the generation and the
    /// revisions: read the collections again.
    ///
    /// # Errors
    ///
    /// When `collection` is not a name, or any error of the exchange.
    pub fn delete(&mut self, collection: Option<&str>) -> Result<()> {
        let path = match collection {
            Some(name) => {
                check_collection(name)?;
                format!("/sync/{name}")
            }
            None => "/sync".to_owned(),
        };
        let mut call = Call::get("sync", &path);
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        self.client.send(&call)?;
        // The account has a new generation: what was read of every collection
        // is gone with it.
        self.state.generation = None;
        self.state.revs.clear();
        Ok(())
    }
}
