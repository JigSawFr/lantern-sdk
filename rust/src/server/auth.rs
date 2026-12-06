//! Who calls (SPEC.md § 5.1, § 5.4): accounts, tokens kept as hashes, the
//! caller a request's `Authorization` and signature make, and what it may do.

use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::client::Entropy;
use crate::digest::{digest_sha256, sha256_hex};
use crate::generated::models::{RatingCap, SCOPES};
use crate::ratings::stricter_cap;
use crate::signatures::{
    NonceCache, RequestHeaders, SKEW, SKEW_RANGE, VerifyOptions, accept_signature, keyid,
    received_uri, verify_request,
};

use super::admin::AccountAdmin;
use super::{Problem, Request, Server};

/// What a store of accounts or tokens fails with: the server answers 500
/// `internal` after telling [`Options::on_error`](super::Options::on_error).
pub type StoreError = Box<dyn StdError + Send + Sync>;

/// An account: who it is, what it may do, whether it is frozen (SPEC.md § 4.2).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct AccountInfo {
    /// The account's name.
    pub name: String,
    /// The scopes it holds; a token never holds one the account does not (SPEC.md § 5.1).
    pub scopes: Vec<String>,
    /// A frozen account may do nothing; its tokens are kept.
    pub frozen: bool,
    /// When it was made, Unix seconds; `None` when the store does not know.
    pub created: Option<i64>,
    /// A cap that holds for every device of the account, whatever the cap its
    /// token carries: the stricter of the two applies (SPEC.md § 5.6).
    pub rating_cap: Option<RatingCap>,
}

impl AccountInfo {
    /// An account named `name` that holds `scopes`.
    #[must_use]
    pub fn new(name: &str, scopes: &[&str]) -> Self {
        Self {
            name: name.to_owned(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            frozen: false,
            created: None,
            rating_cap: None,
        }
    }
}

/// The accounts of a server, the application's to keep. The server only reads them.
pub trait Accounts: Send + Sync {
    /// The account `name`, or `None` when there is none (its tokens then
    /// give 401, as a revoked one does).
    fn account(&self, name: &str) -> Option<AccountInfo>;
}

/// Accounts in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryAccounts {
    pub(super) table: Mutex<BTreeMap<String, AccountInfo>>,
    pub(super) invitations: Mutex<BTreeMap<String, super::admin::Invitation>>,
}

impl MemoryAccounts {
    /// No account yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `account`, or replaces the one of its name.
    pub fn insert(&self, account: AccountInfo) {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(account.name.clone(), account);
    }

    /// Freezes or thaws the account `name`; false when there is none.
    pub fn set_frozen(&self, name: &str, frozen: bool) -> bool {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.get_mut(name).map(|a| a.frozen = frozen).is_some()
    }

    /// Removes the account `name`; false when there is none.
    pub fn remove(&self, name: &str) -> bool {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .is_some()
    }
}

impl Accounts for MemoryAccounts {
    fn account(&self, name: &str) -> Option<AccountInfo> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }
}

/// What a device's token stands for (SPEC.md § 5.1): kept under the token's
/// hash, never the token.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct TokenRecord {
    /// The device's id for the administration (`d_…`, SPEC.md § 5.7): made
    /// with the token, not derived from it, so that it tells nothing of it.
    pub id: String,
    /// The account it belongs to.
    pub account: String,
    /// The device's name, as it gave it at pairing.
    pub device: String,
    /// The scopes the user approved.
    pub scopes: Vec<String>,
    /// When it was issued, Unix seconds.
    pub created: i64,
    /// When it expires, Unix seconds; `None` for a token that does not.
    pub expires: Option<i64>,
    /// The device's public key (32 bytes) when the token is bound to it (SPEC.md § 5.4).
    pub key: Option<Vec<u8>>,
    /// The rating cap the token carries (SPEC.md § 5.6).
    pub rating_cap: Option<RatingCap>,
    /// The id of the invitation (SPEC.md § 5.5) its device paired with, if any.
    pub invitation: Option<String>,
}

/// The tokens of a server, kept by the SHA-256 (lower-case hex) of the token
/// (SPEC.md § 5.1: the server keeps only a hash). The application's to
/// persist; [`MemoryTokens`] keeps them in memory.
pub trait Tokens: Send + Sync {
    /// Keeps `record` under `hash`.
    ///
    /// # Errors
    ///
    /// When the store fails: the pairing then fails with 500.
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError>;
    /// The record under `hash`, when there is one (expired or not: the server decides).
    fn find(&self, hash: &str) -> Option<TokenRecord>;
    /// Every record, with its hash: the devices of an account's user, for
    /// listing and revoking them (SPEC.md § 5.1).
    fn list(&self) -> Vec<(String, TokenRecord)>;
    /// Forgets the token under `hash`; false when there is none.
    fn revoke(&self, hash: &str) -> bool;
    /// Forgets the token of the device `id` (SPEC.md § 5.7); false when there is none.
    fn revoke_device(&self, id: &str) -> bool {
        self.list()
            .into_iter()
            .find(|(_, record)| record.id == id)
            .is_some_and(|(hash, _)| self.revoke(&hash))
    }
}

/// Tokens in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryTokens {
    table: Mutex<BTreeMap<String, TokenRecord>>,
}

impl MemoryTokens {
    /// No token yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Tokens for MemoryTokens {
    fn insert(&self, hash: &str, record: TokenRecord) -> Result<(), StoreError> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(hash.to_owned(), record);
        Ok(())
    }

    fn find(&self, hash: &str) -> Option<TokenRecord> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(hash)
            .cloned()
    }

    fn list(&self) -> Vec<(String, TokenRecord)> {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(hash, record)| (hash.clone(), record.clone()))
            .collect()
    }

    fn revoke(&self, hash: &str) -> bool {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(hash)
            .is_some()
    }
}

/// The hash a token is kept under: its SHA-256, lower-case hex.
#[must_use]
pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Who signs in on the approval page (SPEC.md § 5.2, § 5.3): the application's
/// own sign-in, which the server never sees the secret of. Given what that
/// sign-in left on a request (a session cookie, a header a reverse proxy
/// sets), it names the account; the page then shows the form that approves or
/// refuses a pairing for that account. Without one the page only shows the
/// device and the key's fingerprint, and the application approves elsewhere.
pub trait Approver: Send + Sync {
    /// The account whose user sent `request`, or `None` for no one signed in.
    fn account(&self, request: &Request) -> Option<String>;
}

/// How a server knows who calls and pairs the devices that ask (SPEC.md § 5):
/// give it to [`Options::auth`](super::Options::auth). Without it, a server
/// takes no token and pairs nobody (a public library).
///
/// The approval of a pairing is the application's (SPEC.md § 5.2): with an
/// [`Approver`], the server's own page asks the user to approve or refuse the
/// device; otherwise its page or an administration the application builds
/// calls [`Server::pairing_by_code`], [`Server::approve_pairing`] and
/// [`Server::refuse_pairing`].
#[derive(Clone)]
#[non_exhaustive]
pub struct Auth {
    /// The accounts.
    pub accounts: Arc<dyn Accounts>,
    /// The tokens.
    pub tokens: Arc<dyn Tokens>,
    /// The random bytes of tokens, codes and poll addresses.
    pub entropy: Arc<dyn Entropy>,
    /// Whether an anonymous caller may read the library (a public server).
    /// Private by default: it answers 401 without a token, and the handshake
    /// is all it gives (SPEC.md § 4.2).
    pub public: bool,
    /// Whether the server still issues and takes tokens that no key binds
    /// (SPEC.md § 5.4); `true` by default. At `false`, a pairing without a
    /// `key` is a 400 `key_required`, and a token without a key a 401
    /// `signature_required`.
    pub bearer_only: bool,
    /// How many seconds a signature's `created` may differ from the clock,
    /// 60 to 900 (300 by default).
    pub skew: u64,
    /// How long a token lives; `None`, the default, for a token that never expires.
    pub token_lifetime: Option<Duration>,
    /// Where the page of approval is, on the server's origin (`/pair` by default).
    pub pair_path: String,
    /// The short fingerprint of the key of the server's TLS certificate
    /// (`3F9A 1C07 B2E4 55D0`, SPEC.md § 5.3), which the page shows; the
    /// application knows it, the server does not.
    pub fingerprint: Option<String>,
    /// Seconds between two polls (5 by default, 1 to 60).
    pub pair_interval: u32,
    /// Seconds a code lives (600 by default, 600 at most).
    pub pair_expires: u32,
    /// Pairing requests one address may make in a window: `(count, seconds)`
    /// (30 a minute by default).
    pub pair_rate: (usize, i64),
    /// Failed attempts at a code one address may make: `(count, seconds)`
    /// (10 in ten minutes by default).
    pub pair_attempts: (usize, i64),
    /// How many live nonces the server keeps (200 000 by default, at least 1):
    /// past it a new nonce is refused with a 429 `slow_down`, never one
    /// forgotten before its time (SPEC.md § 5.4).
    pub nonce_limit: usize,
    /// Who signs in on the approval page; `None`, the default, leaves the page
    /// without a form (it approves nothing).
    pub approver: Option<Arc<dyn Approver>>,
    /// The accounts to list, make, change and delete, and the invitations
    /// (SPEC.md § 5.5, § 5.7): the family `admin`. `None`, the default, offers
    /// neither, and an invitation is a 410. [`MemoryAccounts`] is one; give it
    /// with [`Auth::with_admin`].
    pub admin: Option<Arc<dyn AccountAdmin>>,
    /// The SHA-256 of the key of the server's TLS certificate, lower-case hex
    /// (SPEC.md § 5.3): an invitation's link carries it as `spki=`, which the
    /// application knows and the server does not.
    pub spki: Option<String>,
}

impl Auth {
    /// The same, with the administration of accounts and invitations `admin`.
    #[must_use]
    pub fn with_admin(mut self, admin: Arc<dyn AccountAdmin>) -> Self {
        self.admin = Some(admin);
        self
    }

    /// Accounts and tokens, and the entropy that makes tokens, with the defaults for the rest.
    #[must_use]
    pub fn new(
        accounts: Arc<dyn Accounts>,
        tokens: Arc<dyn Tokens>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            accounts,
            tokens,
            entropy,
            public: false,
            bearer_only: true,
            skew: SKEW,
            token_lifetime: None,
            pair_path: "/pair".to_owned(),
            fingerprint: None,
            pair_interval: 5,
            pair_expires: 600,
            pair_rate: (30, 60),
            pair_attempts: (10, 600),
            nonce_limit: 200_000,
            approver: None,
            admin: None,
            spki: None,
        }
    }

    /// Whether the settings are what SPEC.md allows.
    pub(crate) fn valid(&self) -> Result<(), (&'static str, &'static str)> {
        if !(SKEW_RANGE.0..=SKEW_RANGE.1).contains(&self.skew) {
            return Err(("auth.skew", "60 to 900 seconds (SPEC.md § 5.4)"));
        }
        if !(1..=60).contains(&self.pair_interval) {
            return Err(("auth.pair_interval", "1 to 60 seconds (SPEC.md § 5.2)"));
        }
        if !(1..=600).contains(&self.pair_expires) {
            return Err((
                "auth.pair_expires",
                "1 to 600 seconds: a code lives 10 minutes at most (SPEC.md § 5.2)",
            ));
        }
        if !self.pair_path.starts_with('/') || self.pair_path.len() < 2 {
            return Err(("auth.pair_path", "a path such as /pair"));
        }
        if self.pair_rate.0 == 0 || self.pair_rate.1 < 1 || self.pair_attempts.0 == 0 {
            return Err(("auth.pair_rate", "a count and a window above zero"));
        }
        if self.nonce_limit == 0 {
            return Err(("auth.nonce_limit", "at least one nonce"));
        }
        if self.pair_attempts.1 < 1 {
            return Err(("auth.pair_attempts", "a count and a window above zero"));
        }
        if self
            .spki
            .as_deref()
            .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err((
                "auth.spki",
                "the 64 hex digits of a SHA-256 (SPEC.md § 5.3)",
            ));
        }
        if self.token_lifetime.is_some_and(|d| d.as_secs() == 0) {
            return Err(("auth.token_lifetime", "a lifetime above zero"));
        }
        Ok(())
    }
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth")
            .field("public", &self.public)
            .field("bearer_only", &self.bearer_only)
            .field("skew", &self.skew)
            .finish_non_exhaustive()
    }
}

/// The state of a caller's account (SPEC.md § 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Anonymous,
    Active,
    Frozen,
}

impl State {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::Active => "active",
            Self::Frozen => "frozen",
        }
    }
}

/// Who a request is from, once its token and its signature were checked.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    pub(crate) state: State,
    pub(crate) name: Option<String>,
    pub(crate) scopes: Vec<String>,
    pub(crate) bound: bool,
    pub(crate) rating_cap: Option<RatingCap>,
    /// The name of the device the token belongs to.
    pub(crate) device: Option<String>,
    /// The device's id (`d_…`, SPEC.md § 5.7).
    pub(crate) device_id: Option<String>,
}

/// The shared state of a server that pairs: the nonces taken, the pairings
/// waiting and the limits (SPEC.md § 5.2, § 5.4).
pub(crate) struct Gate {
    pub(crate) auth: Auth,
    pub(crate) nonces: Mutex<NonceCache>,
    pub(crate) pairings: super::pairing::Pairings,
}

impl Gate {
    pub(crate) fn new(auth: Auth) -> Self {
        #[allow(clippy::cast_precision_loss)]
        let keep = 2.0 * auth.skew as f64;
        Self {
            nonces: Mutex::new(NonceCache::new(keep, auth.nonce_limit)),
            pairings: super::pairing::Pairings::new(&auth),
            auth,
        }
    }
}

/// A scope the specification names.
pub(crate) fn known_scope(scope: &str) -> bool {
    SCOPES.contains(&scope)
}

impl Server {
    pub(crate) fn now(&self) -> i64 {
        (self.clock)()
    }

    /// The caller of `request`, or the 401 its token or its signature earns
    /// (SPEC.md § 5.1, § 5.4). A server without [`Auth`] takes no token: it
    /// answers whoever calls as `anonymous`, and refuses a call that carries one
    /// as it does a token it does not know (401 with the Bearer challenge,
    /// never one of Basic), the handshake's included (L-4.2-6).
    pub(crate) fn caller(&self, request: &Request) -> Result<Caller, Problem> {
        let anonymous = |public: bool| Caller {
            state: State::Anonymous,
            name: None,
            scopes: if public {
                vec!["library".to_owned()]
            } else {
                Vec::new()
            },
            bound: false,
            rating_cap: None,
            device: None,
            device_id: None,
        };
        let header = request
            .headers
            .get("Authorization")
            .map(str::trim)
            .filter(|h| !h.is_empty());
        let Some(gate) = &self.gate else {
            let Some(header) = header else {
                return Ok(anonymous(true));
            };
            let (scheme, value) = header.split_once(' ').unwrap_or((header, ""));
            if !scheme.eq_ignore_ascii_case("bearer") || value.trim().is_empty() {
                return Err(Problem::unauthorized(
                    "This server takes no token: Authorization: Bearer <token> is the only scheme, and none is needed here.",
                    false,
                ));
            }
            return Err(Problem::unauthorized(
                "Unknown, revoked or expired token.",
                true,
            ));
        };
        let Some(header) = header else {
            return Ok(anonymous(gate.auth.public));
        };
        let (scheme, value) = header.split_once(' ').unwrap_or((header, ""));
        let token = value.trim();
        if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() {
            return Err(Problem::unauthorized(
                "Send a token from pairing: Authorization: Bearer <token>.",
                false,
            ));
        }
        let invalid = || Problem::unauthorized("Unknown, revoked or expired token.", true);
        let record = gate
            .auth
            .tokens
            .find(&token_hash(token))
            .filter(|r| r.expires.is_none_or(|expires| self.now() < expires))
            .ok_or_else(invalid)?;
        let account = gate
            .auth
            .accounts
            .account(&record.account)
            .ok_or_else(invalid)?;
        match &record.key {
            Some(key) => self.check_signature(request, key, true)?,
            None if !gate.auth.bearer_only => {
                return Err(Self::signature_problem(
                    "signature_required",
                    "This server takes only tokens bound to a device key: pair this device again, with a key.",
                    true,
                    request,
                    None,
                ));
            }
            None => {}
        }
        check_digest(request, self.body_limit())?;
        let scopes = record
            .scopes
            .iter()
            .filter(|s| account.scopes.contains(s))
            .cloned()
            .collect();
        Ok(Caller {
            state: if account.frozen {
                State::Frozen
            } else {
                State::Active
            },
            name: Some(account.name),
            scopes,
            bound: record.key.is_some(),
            rating_cap: stricter_cap(record.rating_cap, account.rating_cap),
            device_id: Some(record.id),
            device: Some(record.device),
        })
    }

    /// The 401 of a signature (SPEC.md § 5.4): its code, the Bearer challenge
    /// and `Accept-Signature` with what the server wants.
    pub(crate) fn signature_problem(
        code: &str,
        detail: &str,
        with_token: bool,
        request: &Request,
        key: Option<&[u8]>,
    ) -> Problem {
        let mut problem = Problem::new(401, code, detail);
        problem.title = Some(
            match code {
                "signature_required" => "Signature required",
                "signature_expired" => "Signature expired",
                "signature_replayed" => "Signature replayed",
                _ => "Signature invalid",
            }
            .to_owned(),
        );
        let challenge = if with_token {
            r#"Bearer realm="lantern", error="invalid_token""#
        } else {
            r#"Bearer realm="lantern""#
        };
        problem
            .headers
            .push(("WWW-Authenticate".to_owned(), challenge.to_owned()));
        problem.headers.push((
            "Accept-Signature".to_owned(),
            accept_signature(
                with_token,
                !request.body.is_empty(),
                key.map(keyid).as_deref(),
            ),
        ));
        problem
    }

    /// Checks the signature of `request` by `key` (SPEC.md § 5.4), or gives its 401.
    pub(crate) fn check_signature(
        &self,
        request: &Request,
        key: &[u8],
        with_token: bool,
    ) -> Result<(), Problem> {
        let Some(gate) = &self.gate else {
            return Ok(());
        };
        let host = request.headers.get("Host").unwrap_or("");
        let target = if request.query.is_empty() {
            request.path.clone()
        } else {
            format!("{}?{}", request.path, request.query)
        };
        let uri = received_uri(if request.secure { "https" } else { "http" }, host, &target)
            .map_err(|_| Problem::bad_request("A signed request names its host: send Host."))?;
        let headers = RequestHeaders {
            authorization: request.headers.get("Authorization"),
            content_digest: request.headers.get("Content-Digest"),
            signature_input: request.headers.get("Signature-Input"),
            signature: request.headers.get("Signature"),
        };
        let mut nonces = gate.nonces.lock().unwrap_or_else(PoisonError::into_inner);
        #[allow(clippy::cast_precision_loss)]
        let now = self.now() as f64;
        verify_request(
            &request.method,
            &uri,
            &headers,
            key,
            VerifyOptions {
                with_token,
                with_body: !request.body.is_empty(),
                nonces: &mut nonces,
                skew: gate.auth.skew,
                now,
            },
        )
        .map(|_| ())
        .map_err(|refused| {
            if refused.code == "slow_down" {
                return super::pairing::slow_down(1, &refused.detail);
            }
            Self::signature_problem(
                refused.code,
                &refused.detail,
                with_token,
                request,
                Some(key),
            )
        })
    }

    /// What `caller` may do with `family` (SPEC.md § 5.1, § 4.2): 401 for an
    /// anonymous call to a server that asks for a token, 403 `account_frozen`
    /// for a frozen account, 403 `forbidden` without the scope.
    pub(crate) fn allow(caller: &Caller, family: &str) -> Result<(), Problem> {
        match caller.state {
            State::Anonymous if caller.scopes.is_empty() => Err(Problem::unauthorized(
                "This server asks for a token: pair this device first.",
                false,
            )),
            State::Frozen => Err(Problem::new(
                403,
                "account_frozen",
                "This account may do nothing for now.",
            )),
            _ if caller.scopes.iter().any(|s| s == family) => Ok(()),
            _ => Err(Problem::new(
                403,
                "forbidden",
                &format!("This account lacks the scope {family}."),
            )),
        }
    }
}

/// A body that does not match its `Content-Digest` is a 422 `digest_mismatch`
/// (SPEC.md § 5.4, § 9.2); one above the limit is the server's 413, not this.
fn check_digest(request: &Request, limit: usize) -> Result<(), Problem> {
    if request.body.is_empty() || request.body.len() > limit {
        return Ok(());
    }
    let Some(header) = request.headers.get("Content-Digest") else {
        return Ok(());
    };
    match digest_sha256(Some(header)) {
        Some(hex) if hex != sha256_hex(&request.body) => Err(Problem::new(
            422,
            "digest_mismatch",
            "The body does not match its Content-Digest.",
        )),
        _ => Ok(()),
    }
}
