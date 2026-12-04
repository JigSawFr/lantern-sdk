//! Sync (SPEC.md § 20): a user's wishes, and what each of their devices has
//! installed, kept by their server.
//!
//! This is what a client and a server share: the times of items, the merge
//! rule, the `If-Match` of a write made from the whole collection, and the
//! [`SyncState`] a client keeps for one profile and one server. The calls are
//! [`crate::client::Syncer`]'s.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::canonical::canonical_bytes;
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::SyncItem;

/// The collections of this version (SPEC.md § 20.2); a later version may add
/// others, which a reader skips.
pub const SYNC_COLLECTIONS: [&str; 2] = ["wishes", "installed"];

/// The items of one write at most (SPEC.md § 13).
pub const SYNC_WRITE_LIMIT: usize = 1000;

/// How long a server keeps a deletion at least (SPEC.md § 20.5), in days.
pub const SYNC_TOMBSTONE_DAYS: u32 = 30;

const MILLIS_PER_DAY: i64 = 86_400_000;

fn digits(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// An item's time in milliseconds since the epoch: UTC, to the millisecond at
/// most (`2026-10-30T09:12:03.250Z`, SPEC.md § 20.2). `None` when `text` is
/// not one, or not a date that exists.
#[must_use]
pub fn parse_sync_time(text: &str) -> Option<i64> {
    let body = text.strip_suffix('Z')?;
    let (main, fraction) = body.split_at_checked(19)?;
    let b = main.as_bytes();
    let layout = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if layout.iter().any(|&(at, sep)| b.get(at) != Some(&sep)) {
        return None;
    }
    let year = digits(main.get(0..4)?)?;
    let month = digits(main.get(5..7)?)?;
    let day = digits(main.get(8..10)?)?;
    let hour = digits(main.get(11..13)?)?;
    let minute = digits(main.get(14..16)?)?;
    let second = digits(main.get(17..19)?)?;
    let millis = match fraction {
        "" => 0,
        f => {
            let f = f.strip_prefix('.')?;
            if f.len() > 3 {
                return None;
            }
            digits(f)? * 10_i64.pow(3 - u32::try_from(f.len()).ok()?)
        }
    };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * MILLIS_PER_DAY + ((hour * 60 + minute) * 60 + second) * 1000 + millis)
}

/// A time as items carry it: `2026-10-30T09:12:03.250Z`.
#[must_use]
pub fn format_sync_time(millis: i64) -> String {
    let days = millis.div_euclid(MILLIS_PER_DAY);
    let rest = millis.rem_euclid(MILLIS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let (second, ms) = (rest / 1000, rest % 1000);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

impl SyncItem {
    /// Whether the item is a deletion.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.deleted == Some(true)
    }
}

/// An item to send: a value at `updated`, a time in milliseconds (the
/// device's, corrected by its offset to the server's `Date`, Annex B.9).
#[must_use]
pub fn sync_value(key: &str, value: Value, updated: i64) -> SyncItem {
    SyncItem {
        key: key.to_owned(),
        value: Some(value),
        updated: format_sync_time(updated),
        ..SyncItem::default()
    }
}

/// An item to send that deletes its key at `updated`.
#[must_use]
pub fn sync_deletion(key: &str, updated: i64) -> SyncItem {
    SyncItem {
        key: key.to_owned(),
        deleted: Some(true),
        updated: format_sync_time(updated),
        ..SyncItem::default()
    }
}

/// The `If-Match` of a write made from the whole collection:
/// `"<generation>-<rev>"` (SPEC.md § 20.4).
#[must_use]
pub fn if_match(generation: &str, rev: i64) -> String {
    format!("\"{generation}-{rev}\"")
}

/// A wish's key: `<platform>/<title_id>` (SPEC.md § 20.2).
#[must_use]
pub fn wish_key(platform: &str, title_id: &str) -> String {
    format!("{platform}/{title_id}")
}

fn time_of(item: &SyncItem) -> Result<i64> {
    parse_sync_time(&item.updated)
        .ok_or_else(|| Error::field("not a UTC time to the millisecond", "updated"))
}

/// Whether the item sent replaces the item a server has (SPEC.md § 20.4); `have`
/// is `None` when nothing is kept. The later `updated` wins; on the same one
/// a deletion wins, and between two values the greater canonical JSON
/// (§ 2.3); the same item again changes nothing.
///
/// # Errors
///
/// When the `updated` of the item sent is not a time, or a value cannot be
/// written canonically.
pub fn sync_replaces(have: Option<&SyncItem>, sent: &SyncItem) -> Result<bool> {
    let sent_at = time_of(sent)?;
    let Some(have) = have else {
        return Ok(true);
    };
    let Some(have_at) = parse_sync_time(&have.updated) else {
        return Ok(true);
    };
    if sent_at != have_at {
        return Ok(sent_at > have_at);
    }
    let (sent_deleted, have_deleted) = (sent.is_deleted(), have.is_deleted());
    if sent_deleted || have_deleted {
        return Ok(sent_deleted && !have_deleted);
    }
    let canonical = |item: &SyncItem| canonical_bytes(item.value.as_ref().unwrap_or(&Value::Null));
    Ok(canonical(sent)? > canonical(have)?)
}

/// The item a server keeps of `have` and `sent` (SPEC.md § 20.4), at its time
/// `now` (milliseconds) with its `skew` (seconds, `auth.skew`): `sent`, its
/// `updated` normalized (to the millisecond, and to the server's time when it
/// is more than `skew` ahead), when it replaces `have`; `have` otherwise. The
/// second value is whether `sent` was kept: it then takes the collection's
/// next `rev`, which is the caller's to give.
///
/// # Errors
///
/// As [`sync_replaces`].
pub fn sync_merge(
    have: Option<&SyncItem>,
    sent: &SyncItem,
    now: i64,
    skew: i64,
) -> Result<(SyncItem, bool)> {
    let mut at = time_of(sent)?;
    if at > now.saturating_add(skew.saturating_mul(1000)) {
        at = now;
    }
    let mut sent = sent.clone();
    sent.updated = format_sync_time(at);
    if sync_replaces(have, &sent)? {
        return Ok((sent, true));
    }
    Ok((have.cloned().unwrap_or(sent), false))
}

/// What one console profile agreed to sync with one server (SPEC.md § 20.1),
/// and what it last read: the collections by name, each given on its own, the
/// generation and the revisions.
///
/// The application asks its user, then calls [`SyncState::agree`]; nothing of
/// sync goes before. It is a document of its own `schema`, kept by the
/// application (a file): read it with [`SyncState::read`], which keeps what it
/// does not know, so that a state written back loses nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SyncState {
    /// The version of this document.
    pub schema: i64,
    /// The server, by its `uid`.
    pub server: String,
    /// The console profile.
    pub profile: String,
    /// The collections the user agreed to sync, by name.
    pub consent: Vec<String>,
    /// The generation last read; `null` when none was.
    #[serde(default)]
    pub generation: Option<String>,
    /// The revision of each collection last read.
    pub revs: BTreeMap<String, i64>,
    /// The fields this version does not know, kept (SPEC.md § 3.2).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SyncState {
    /// A state of no consent: sync off, for a server (its `uid`) and a profile.
    #[must_use]
    pub fn off(server: &str, profile: &str) -> Self {
        Self {
            schema: SCHEMA,
            server: server.to_owned(),
            profile: profile.to_owned(),
            consent: Vec::new(),
            generation: None,
            revs: BTreeMap::new(),
            extra: Map::new(),
        }
    }

    /// Reads a state as kept, by the schema rule (SPEC.md § 3.2): `None` when
    /// the bytes are absent, of a newer schema, or not a state, so that the
    /// application asks its user again; the stored bytes are never to be
    /// written over.
    #[must_use]
    pub fn read(raw: &[u8]) -> Option<Self> {
        crate::documents::parse::<Self>(raw, SCHEMA, "sync state")
            .ok()
            .flatten()
    }

    /// The state as bytes to keep.
    ///
    /// # Errors
    ///
    /// Never in practice; the document is made of strings and numbers.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| Error::document(e.to_string()))
    }

    /// Whether the user agreed to sync a collection, by name.
    #[must_use]
    pub fn allows(&self, collection: &str) -> bool {
        self.consent.iter().any(|c| c == collection)
    }

    /// Records the user's consent to sync a collection (SPEC.md § 20.1).
    pub fn agree(&mut self, collection: &str) {
        if !self.allows(collection) {
            self.consent.push(collection.to_owned());
        }
    }

    /// Turns sync off (L-20.1-3): no consent, nothing read. Whether to delete
    /// what the server keeps is the user's to say ([`crate::client::Syncer::delete`]).
    pub fn turn_off(&mut self) {
        self.consent.clear();
        self.generation = None;
        self.revs.clear();
    }
}
