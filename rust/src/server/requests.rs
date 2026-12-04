//! Requests for games (SPEC.md § 11): an account asks its server for a game
//! it does not have; its admin adds it, or declines it and says why. The
//! event `request` (§ 18.2) comes with the family `events` (R7 of the plan).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Map;

use super::admin::{no_content, typed_document};
use super::auth::{Caller, StoreError};
use super::paging::{Key, scope};
use super::respond::{json_reply, platform_of, query};
use super::time::format_rfc3339;
use super::{Problem, Reply, Request, Server};
use crate::documents::SCHEMA;
use crate::generated::models::{
    AdminRequestDecision, AdminRequests, RequestCreate, TitleRequest, TitleRequests,
};
use crate::profiles::title_id_ok;
use crate::signatures::to_base64url;
use crate::vocabulary::is_platform;

/// The most open requests an account holds.
const OPEN_LIMIT: usize = 1000;

/// A request as a [`RequestStore`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredRequest {
    /// Its id (`r_…`).
    pub id: String,
    /// The account that asked.
    pub user: String,
    /// The platform's name.
    pub platform: String,
    /// The title asked for.
    pub title_id: String,
    /// The title's name when the library knows it.
    pub name: Option<String>,
    /// `open`, `done` or `declined`.
    pub status: String,
    /// When it was made, Unix seconds.
    pub created: i64,
    /// When its status last changed, Unix seconds.
    pub updated: Option<i64>,
    /// An admin's words, on a declined request.
    pub reason: Option<String>,
}

impl StoredRequest {
    fn doc(&self, with_user: bool) -> TitleRequest {
        TitleRequest {
            schema: None,
            id: self.id.clone(),
            platform: self.platform.clone(),
            title_id: self.title_id.clone(),
            name: self.name.clone(),
            status: self.status.clone(),
            created: format_rfc3339(self.created),
            updated: self.updated.map(format_rfc3339),
            reason: self.reason.clone(),
            user: with_user.then(|| self.user.clone()),
            extra: Map::new(),
        }
    }
}

/// Where a server keeps the requests of its accounts: it keeps documents and
/// applies none of the protocol's rules, which the server does under its own
/// lock. [`MemoryRequests`] holds them in memory.
pub trait RequestStore: Send + Sync {
    /// The requests of `user`, or of every account when `None`, the oldest first.
    ///
    /// # Errors
    ///
    /// When the store fails: the server then answers 500.
    fn requests(&self, user: Option<&str>) -> Result<Vec<StoredRequest>, StoreError>;
    /// Keeps a new request.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn add(&self, request: StoredRequest) -> Result<(), StoreError>;
    /// Removes the request `id` of `user`; `None` when the account has none.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn remove(&self, user: &str, id: &str) -> Result<Option<StoredRequest>, StoreError>;
    /// Changes a request's status, with a reason for a declined one; `None`
    /// when there is none of that id.
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn set_status(
        &self,
        id: &str,
        status: &str,
        reason: Option<&str>,
        updated: i64,
    ) -> Result<Option<StoredRequest>, StoreError>;
    /// Erases an account's requests (SPEC.md § 5.7).
    ///
    /// # Errors
    ///
    /// When the store fails.
    fn forget(&self, user: &str) -> Result<(), StoreError>;
}

/// A [`RequestStore`] in memory, for tests, demos and small servers.
#[derive(Debug, Default)]
pub struct MemoryRequests {
    items: Mutex<Vec<StoredRequest>>,
}

impl MemoryRequests {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<StoredRequest>> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl RequestStore for MemoryRequests {
    fn requests(&self, user: Option<&str>) -> Result<Vec<StoredRequest>, StoreError> {
        Ok(self
            .lock()
            .iter()
            .filter(|r| user.is_none_or(|u| r.user == u))
            .cloned()
            .collect())
    }

    fn add(&self, request: StoredRequest) -> Result<(), StoreError> {
        self.lock().push(request);
        Ok(())
    }

    fn remove(&self, user: &str, id: &str) -> Result<Option<StoredRequest>, StoreError> {
        let mut items = self.lock();
        Ok(items
            .iter()
            .position(|r| r.user == user && r.id == id)
            .map(|at| items.remove(at)))
    }

    fn set_status(
        &self,
        id: &str,
        status: &str,
        reason: Option<&str>,
        updated: i64,
    ) -> Result<Option<StoredRequest>, StoreError> {
        let mut items = self.lock();
        Ok(items.iter_mut().find(|r| r.id == id).map(|r| {
            status.clone_into(&mut r.status);
            r.reason = reason.map(str::to_owned);
            r.updated = Some(updated);
            r.clone()
        }))
    }

    fn forget(&self, user: &str) -> Result<(), StoreError> {
        self.lock().retain(|r| r.user != user);
        Ok(())
    }
}

/// How the requests are kept: the store and the lock the server applies the table of states under.
pub(super) struct Requests {
    pub(super) store: Arc<dyn RequestStore>,
    pub(super) lock: Mutex<()>,
}

/// Requests newest first, the later added first among those of one second (SPEC.md § 11).
fn newest_first(mut found: Vec<StoredRequest>) -> Vec<StoredRequest> {
    found.reverse();
    found.sort_by_key(|r| std::cmp::Reverse(r.created));
    found
}

impl Server {
    fn requests_of(&self) -> Result<&Requests, Problem> {
        self.requests
            .as_ref()
            .ok_or_else(|| Problem::not_found("This server does not offer it."))
    }

    fn requests_failed(&self, request: &Request, error: &StoreError) -> Problem {
        self.failed(request, &error.to_string())
    }

    /// Erases an account's requests (SPEC.md § 5.7, L-5.7-7).
    pub(super) fn forget_requests(&self, request: &Request, name: &str) -> Result<(), Problem> {
        let Some(requests) = &self.requests else {
            return Ok(());
        };
        let _only_one = requests.lock.lock().unwrap_or_else(PoisonError::into_inner);
        requests
            .store
            .forget(name)
            .map_err(|e| self.requests_failed(request, &e))
    }

    /// Tells the streams that a request changed (SPEC.md § 18.2): its status, or that it was
    /// withdrawn (`deleted`).
    fn request_event(&self, stored: &StoredRequest, status: &str) {
        self.emit(
            super::events::request_data(&stored.id, &stored.platform, &stored.title_id, status)
                .about(
                    Some(&stored.user),
                    Some(&stored.platform),
                    Some(&stored.title_id),
                ),
        );
    }

    /// A title's name: from the library's titles, else its apps.
    fn title_name(&self, platform: &str, title_id: &str) -> Option<String> {
        if self.lib.offers("titles")
            && let Ok(titles) = self.lib.titles(&[])
            && let Some(title) = titles
                .into_iter()
                .find(|t| t.platform == platform && t.title_id == title_id)
        {
            return Some(title.name);
        }
        self.lib
            .apps()
            .ok()?
            .into_iter()
            .find(|a| a.platform == platform && a.title_id == title_id && a.name.is_some())
            .and_then(|a| a.name)
    }

    /// Marks done the open requests of a title that has arrived in the
    /// library (SPEC.md § 11): the server sees it. Called under the requests' lock.
    fn settle_requests(&self, request: &Request, requests: &Requests) -> Result<(), Problem> {
        let fail = |e: StoreError| self.requests_failed(request, &e);
        let open: Vec<StoredRequest> = requests
            .store
            .requests(None)
            .map_err(fail)?
            .into_iter()
            .filter(|q| q.status == "open")
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let have: HashSet<(String, String)> = self
            .apps(request)?
            .into_iter()
            .map(|a| (a.platform, a.title_id))
            .collect();
        for q in open {
            if have.contains(&(q.platform.clone(), q.title_id.clone())) {
                let done = requests
                    .store
                    .set_status(&q.id, "done", None, self.now())
                    .map_err(fail)?;
                if let Some(done) = done {
                    self.request_event(&done, "done");
                }
            }
        }
        Ok(())
    }

    /// `GET` and `POST <base>/v1/requests` (SPEC.md § 11).
    pub(super) fn handle_requests(
        &self,
        request: &Request,
        caller: &Caller,
    ) -> Result<Reply, Problem> {
        let requests = self.requests_of()?;
        let owner = Self::owner_of(caller)?;
        let q = query(request)?;
        let fail = |e: StoreError| self.requests_failed(request, &e);
        let _only_one = requests.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if request.method != "POST" {
            let platform = platform_of(request, &q, false)?;
            self.settle_requests(request, requests)?;
            let mine = requests.store.requests(Some(owner)).map_err(fail)?;
            let docs: Vec<TitleRequest> = newest_first(mine)
                .iter()
                .filter(|r| platform.as_deref().is_none_or(|p| r.platform == p))
                .map(|r| r.doc(false))
                .collect();
            return json_reply(
                request,
                200,
                &TitleRequests {
                    schema: SCHEMA,
                    requests: docs,
                    extra: Map::new(),
                },
            );
        }
        let body: RequestCreate =
            typed_document(request, "A request is {schema, platform?, title_id}.")?;
        let platform = match body.platform {
            Some(platform) => platform,
            None => platform_of(request, &q, true)?.unwrap_or_default(),
        };
        if !is_platform(&platform) || platform == "web" {
            return Err(Problem::bad_request(
                "platform is a platform's name (SPEC.md § 4.3).",
            ));
        }
        if !title_id_ok(&platform, &body.title_id) {
            return Err(Problem::bad_request(&format!(
                "title_id is not a title id of {platform}."
            )));
        }
        self.settle_requests(request, requests)?;
        let mine = requests.store.requests(Some(owner)).map_err(fail)?;
        let mut opened = 0;
        for existing in mine.iter().filter(|r| r.status == "open") {
            if existing.platform == platform && existing.title_id == body.title_id {
                let mut doc = existing.doc(false);
                doc.schema = Some(SCHEMA);
                return json_reply(request, 200, &doc);
            }
            opened += 1;
        }
        if opened >= OPEN_LIMIT {
            return Err(super::pairing::slow_down(
                3600,
                "At most 1000 open requests per account.",
            ));
        }
        let mut entropy = [0u8; 9];
        self.pairing_gate()?.auth.entropy.fill(&mut entropy);
        let made = StoredRequest {
            id: format!("r_{}", to_base64url(&entropy)),
            user: owner.to_owned(),
            name: self.title_name(&platform, &body.title_id),
            platform,
            title_id: body.title_id,
            status: "open".to_owned(),
            created: self.now(),
            updated: None,
            reason: None,
        };
        requests.store.add(made.clone()).map_err(fail)?;
        self.request_event(&made, "open");
        let mut doc = made.doc(false);
        doc.schema = Some(SCHEMA);
        json_reply(request, 201, &doc)
    }

    fn owner_of(caller: &Caller) -> Result<&str, Problem> {
        caller
            .name
            .as_deref()
            .ok_or_else(|| Problem::unauthorized("Pair this device first.", false))
    }

    /// `DELETE <base>/v1/requests/{id}`: the account withdraws its own request (L-11-2).
    pub(super) fn handle_request_delete(
        &self,
        request: &Request,
        caller: &Caller,
        id: &str,
    ) -> Result<Reply, Problem> {
        let requests = self.requests_of()?;
        let owner = Self::owner_of(caller)?;
        query(request)?;
        let _only_one = requests.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = requests
            .store
            .remove(owner, id)
            .map_err(|e| self.requests_failed(request, &e))?
            .ok_or_else(|| Problem::not_found("No such request of this account."))?;
        self.request_event(&removed, "deleted");
        Ok(no_content(request))
    }

    /// `GET <base>/v1/admin/requests?status=&user=&platform=` (SPEC.md § 11, § 5.7).
    pub(super) fn handle_admin_requests(&self, request: &Request) -> Result<Reply, Problem> {
        let requests = self.requests_of()?;
        let q = query(request)?;
        let status = q.get("status").map(String::as_str);
        let user = q.get("user").map(String::as_str);
        if status.is_some_and(|s| !matches!(s, "open" | "done" | "declined")) {
            return Err(Problem::bad_request("status is open, done or declined."));
        }
        if user.is_some_and(|u| u.is_empty() || u.len() > 64) {
            return Err(Problem::bad_request("user is an account's name."));
        }
        let platform = platform_of(request, &q, false)?;
        let all = {
            let _only_one = requests.lock.lock().unwrap_or_else(PoisonError::into_inner);
            self.settle_requests(request, requests)?;
            requests
                .store
                .requests(user)
                .map_err(|e| self.requests_failed(request, &e))?
        };
        let docs: Vec<TitleRequest> = newest_first(all)
            .iter()
            .filter(|r| {
                status.is_none_or(|s| r.status == s)
                    && platform.as_deref().is_none_or(|p| r.platform == p)
            })
            .map(|r| r.doc(true))
            .collect();
        // A page is newest first: the key counts back from the time.
        let (items, total, next) = self.admin_page(
            request,
            &docs,
            |d| {
                let created = super::time::parse_rfc3339(&d.created).unwrap_or(0);
                vec![Key::Int(-created), Key::Text(d.id.clone())]
            },
            &scope(&serde_json::json!([
                "admin-requests",
                status,
                user,
                platform
            ])),
        )?;
        json_reply(
            request,
            200,
            &AdminRequests {
                schema: Some(SCHEMA),
                items,
                total: Some(total),
                next,
                extra: Map::new(),
            },
        )
    }

    /// `POST <base>/v1/admin/requests/{id}` (SPEC.md § 11, L-11-4): decline, with a reason, or done.
    pub(super) fn handle_admin_request(
        &self,
        request: &Request,
        id: &str,
    ) -> Result<Reply, Problem> {
        let requests = self.requests_of()?;
        query(request)?;
        let body: AdminRequestDecision =
            typed_document(request, "A decision is {schema, decision, reason?}.")?;
        let status = match (body.decision.as_str(), &body.reason) {
            ("decline", _) => "declined",
            ("done", None) => "done",
            _ => {
                return Err(Problem::bad_request(
                    "decision is decline (with a reason, if any) or done; a reason goes with decline only.",
                ));
            }
        };
        if body
            .reason
            .as_deref()
            .is_some_and(|r| r.is_empty() || r.len() > 512)
        {
            return Err(Problem::bad_request("reason is 1 to 512 bytes."));
        }
        let fail = |e: StoreError| self.requests_failed(request, &e);
        let _only_one = requests.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.settle_requests(request, requests)?;
        let found = requests
            .store
            .requests(None)
            .map_err(fail)?
            .into_iter()
            .find(|q| q.id == id)
            .ok_or_else(|| Problem::not_found("No such request."))?;
        if found.status != "open" {
            return Err(Problem::new(
                409,
                "conflict",
                &format!("The request is {}: it is final.", found.status),
            ));
        }
        let after = requests
            .store
            .set_status(id, status, body.reason.as_deref(), self.now())
            .map_err(fail)?
            .ok_or_else(|| Problem::not_found("No such request."))?;
        self.request_event(&after, status);
        let mut doc = after.doc(true);
        doc.schema = Some(SCHEMA);
        json_reply(request, 200, &doc)
    }
}
