//! Lists by cursor (SPEC.md § 6.2): a page ends where its last item's sort key
//! says, and the cursor that says so is sealed with the server's secret, so
//! that it comes back unchanged or not at all.

use std::sync::Arc;

use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::Problem;
use crate::bytes::{from_base64, to_base64, to_hex};

type HmacSha256 = Hmac<Sha256>;

/// Base64 without padding, with `-` and `_` for `+` and `/`.
fn b64_encode(bytes: &[u8]) -> String {
    to_base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut standard = text.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    from_base64(&standard)
}

/// Seals small JSON payloads with an HMAC.
pub(crate) struct Sealer {
    secret: Vec<u8>,
}

impl Sealer {
    pub(crate) fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }

    fn mac(&self, prefix: &str, raw: &[u8]) -> Vec<u8> {
        // HMAC takes a key of any length.
        #[allow(clippy::expect_used)]
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC takes any key");
        mac.update(prefix.as_bytes());
        mac.update(b".");
        mac.update(raw);
        mac.finalize()
            .into_bytes()
            .iter()
            .take(16)
            .copied()
            .collect()
    }

    pub(crate) fn seal(&self, prefix: &str, payload: &Value) -> String {
        let raw = serde_json::to_vec(payload).unwrap_or_default();
        format!(
            "{prefix}_{}.{}",
            b64_encode(&raw),
            b64_encode(&self.mac(prefix, &raw))
        )
    }

    /// The payload of a token this sealer gave with `prefix`; `None` for any other.
    pub(crate) fn open(&self, prefix: &str, token: &str) -> Option<Vec<u8>> {
        let (head, rest) = token.split_once('_')?;
        let (body, mac) = rest.split_once('.')?;
        if head != prefix || body.is_empty() || mac.is_empty() || token.len() > 1024 {
            return None;
        }
        let raw = b64_decode(body)?;
        let given = b64_decode(mac)?;
        let want = self.mac(prefix, &raw);
        // Compared without stopping at the first difference.
        let same = given.len() == want.len()
            && given
                .iter()
                .zip(&want)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        same.then_some(raw)
    }
}

/// One element of a sort key: a string or an integer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Key {
    Int(i64),
    Text(String),
}

/// An item's unique sort key (tie broken by its id), compared element by element.
pub(crate) type SortKey = Vec<Key>;

/// A page of a list.
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    /// The cursor of the next page; `None` on the last.
    pub(crate) next: Option<String>,
    pub(crate) total: usize,
}

/// The cursors a server gives and reads.
pub(crate) struct Cursors {
    sealer: Sealer,
    lifetime: i64,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl Cursors {
    pub(crate) fn new(
        sealer: Sealer,
        lifetime: i64,
        now: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            sealer,
            lifetime,
            now,
        }
    }

    /// When a cursor is given, to a sixtieth of its lifetime (a minute for an
    /// hour): two identical requests in a row give the same page, so the same
    /// `ETag` (SPEC.md § 14).
    fn issued(&self) -> i64 {
        let step = (self.lifetime / 60).max(1);
        (self.now)() / step * step
    }

    fn after(&self, cursor: &str, scope: &str) -> Result<SortKey, Problem> {
        let raw = self
            .sealer
            .open("c", cursor)
            .ok_or_else(|| Problem::bad_request("Unknown cursor: one this server never gave."))?;
        let payload: Value =
            serde_json::from_slice(&raw).map_err(|_| Problem::bad_request("Unknown cursor."))?;
        if payload.get("s").and_then(Value::as_str) != Some(scope) {
            return Err(Problem::bad_request(
                "This cursor belongs to another listing.",
            ));
        }
        let issued = payload.get("t").and_then(Value::as_i64).unwrap_or(0);
        if (self.now)() - issued > self.lifetime {
            return Err(Problem::gone(
                "Cursor expired: read the list again from its start.",
            ));
        }
        let mut key = SortKey::new();
        for part in payload
            .get("k")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
        {
            match part {
                Value::String(text) => key.push(Key::Text(text.clone())),
                Value::Number(n) => key.push(Key::Int(
                    n.as_i64()
                        .ok_or_else(|| Problem::bad_request("Unknown cursor."))?,
                )),
                _ => {}
            }
        }
        Ok(key)
    }

    /// The page of `items` (in any order) after `cursor`, of `size` items at most.
    pub(crate) fn paginate<T: Clone>(
        &self,
        items: &[T],
        key: impl Fn(&T) -> SortKey,
        size: usize,
        cursor: Option<&str>,
        scope: &str,
    ) -> Result<Page<T>, Problem> {
        let mut ordered: Vec<(SortKey, &T)> = items.iter().map(|item| (key(item), item)).collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some(cursor) = cursor {
            let last = self.after(cursor, scope)?;
            let start = ordered
                .iter()
                .position(|(k, _)| *k > last)
                .unwrap_or(ordered.len());
            ordered.drain(..start);
        }
        let mut next = None;
        if ordered.len() > size {
            let last = ordered
                .get(size.saturating_sub(1))
                .map(|(k, _)| k.clone())
                .unwrap_or_default();
            let parts: Vec<Value> = last
                .iter()
                .map(|k| match k {
                    Key::Int(n) => json!(n),
                    Key::Text(t) => json!(t),
                })
                .collect();
            next = Some(
                self.sealer
                    .seal("c", &json!({"s": scope, "k": parts, "t": self.issued()})),
            );
            ordered.truncate(size);
        }
        Ok(Page {
            items: ordered.into_iter().map(|(_, item)| item.clone()).collect(),
            next,
            total: items.len(),
        })
    }
}

/// What an event id holds: the journal's epoch and position, and the events' epoch and the
/// last event (a plain `changes` token holds the last two).
pub(crate) struct EventToken {
    pub(crate) epoch: String,
    pub(crate) position: u64,
    pub(crate) events: Option<String>,
    pub(crate) last: Option<u64>,
}

/// The `since` tokens of the change routes (SPEC.md § 6.4, § 7.3): a position
/// in the journal of an epoch, sealed so that the server reads back only what
/// it gave. The same position gives the same token.
pub(crate) struct Since {
    sealer: Sealer,
}

impl Since {
    pub(crate) fn new(sealer: Sealer) -> Self {
        Self { sealer }
    }

    /// The token of `position` in the journal of `epoch`, of a `kind` (`s` for
    /// apps, `t` for titles): a token of one kind is not read as another's.
    pub(crate) fn give(&self, kind: &str, epoch: &str, position: u64) -> String {
        self.sealer.seal(kind, &json!({"e": epoch, "n": position}))
    }

    /// The token that is an event's id (SPEC.md § 18.1, L-18.1-1): a token of `changes` (the
    /// position of the journal of `epoch`) that also holds the epoch of the events and the
    /// event's sequence number.
    pub(crate) fn give_event(&self, epoch: &str, position: u64, events: &str, last: u64) -> String {
        self.sealer.seal(
            "s",
            &json!({"e": epoch, "n": position, "v": events, "m": last}),
        )
    }

    /// What an event id holds: 400 when the server never gave it.
    pub(crate) fn open_event(&self, token: &str) -> Result<EventToken, Problem> {
        let unknown = || Problem::bad_request("Unknown event id: one this server never gave.");
        let raw = self.sealer.open("s", token).ok_or_else(unknown)?;
        let payload: Value = serde_json::from_slice(&raw).map_err(|_| unknown())?;
        Ok(EventToken {
            epoch: payload
                .get("e")
                .and_then(Value::as_str)
                .ok_or_else(unknown)?
                .to_owned(),
            position: payload
                .get("n")
                .and_then(Value::as_u64)
                .ok_or_else(unknown)?,
            events: payload.get("v").and_then(Value::as_str).map(str::to_owned),
            last: payload.get("m").and_then(Value::as_u64),
        })
    }

    /// The token of an approval form (SPEC.md § 5.2): it names the pairing and
    /// the account the page was shown to, and when, so that a form sent from
    /// another site, to another account or after the code lived is refused.
    pub(crate) fn give_form(&self, pairing: &str, account: &str, now: i64) -> String {
        self.sealer
            .seal("a", &json!({"p": pairing, "a": account, "t": now}))
    }

    /// The pairing an approval form's token names, for `account`, when the
    /// token is one this server gave to that account at most `lifetime`
    /// seconds before `now`.
    pub(crate) fn form_pairing(
        &self,
        token: &str,
        account: &str,
        now: i64,
        lifetime: i64,
    ) -> Option<String> {
        let raw = self.sealer.open("a", token)?;
        let payload: Value = serde_json::from_slice(&raw).ok()?;
        let given = payload.get("t").and_then(Value::as_i64)?;
        (payload.get("a").and_then(Value::as_str) == Some(account)
            && given <= now
            && now - given <= lifetime)
            .then(|| payload.get("p").and_then(Value::as_str).map(str::to_owned))
            .flatten()
    }

    /// The position a token names: 400 when the server never gave it, 410
    /// when it is too old for the journal (another epoch, before `oldest`, or after `current`).
    pub(crate) fn position(
        &self,
        kind: &str,
        token: &str,
        epoch: &str,
        oldest: u64,
        current: u64,
    ) -> Result<u64, Problem> {
        let raw = self.sealer.open(kind, token).ok_or_else(|| {
            Problem::bad_request("Unknown since token: one this server never gave.")
        })?;
        let payload: Value = serde_json::from_slice(&raw)
            .map_err(|_| Problem::bad_request("Unknown since token."))?;
        let position = payload
            .get("n")
            .and_then(Value::as_u64)
            .ok_or_else(|| Problem::bad_request("Unknown since token."))?;
        if payload.get("e").and_then(Value::as_str) != Some(epoch)
            || position < oldest
            || position > current
        {
            return Err(Problem::gone(
                "Token too old for this server: read them all again.",
            ));
        }
        Ok(position)
    }
}

/// A listing's identity, from its route and its filters: a cursor of another listing is refused.
pub(crate) fn scope(parts: &Value) -> String {
    let raw = serde_json::to_vec(parts).unwrap_or_default();
    to_hex(&Sha256::digest(raw)).chars().take(16).collect()
}

/// A listing's `page_size` (SPEC.md § 6.2): a positive integer, lowered to
/// `limit`; a 400 otherwise. Without one, the server's default (within `limit`).
pub(crate) fn page_size(
    value: Option<&str>,
    default: usize,
    limit: usize,
) -> Result<usize, Problem> {
    let Some(value) = value else {
        return Ok(default.min(limit));
    };
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Problem::bad_request("page_size is a positive integer."));
    }
    // Digits only: too many for a number is beyond the limit.
    let Ok(n) = value.parse::<usize>() else {
        return Ok(limit);
    };
    if n < 1 {
        return Err(Problem::bad_request("page_size is a positive integer."));
    }
    Ok(n.min(limit))
}
