//! Administration (SPEC.md § 5.7, scope `admin`): accounts, devices, waiting
//! pairings, invitations and the requests of every account (§ 11).
//!
//! A server answers every route here with `403` to a token without the scope
//! `admin`; the client sends nothing it knows the specification refuses.

use serde_json::to_vec;

use super::{Call, Client, check_id, document};
use crate::documents::SCHEMA;
use crate::error::{Error, Result};
use crate::generated::models::{
    AdminDevice, AdminDevices, AdminPairing, AdminPairingDecision, AdminPairings,
    AdminRequestDecision, AdminRequests, AdminUser, AdminUserCreate, AdminUserUpdate, AdminUsers,
    Invitation, InvitationCreate, Invitations, RatingCap, SCOPES, TitleRequest,
};
use crate::transport::Transport;

/// The pages of an administration list (SPEC.md § 6.2).
#[derive(Debug, Clone, Default)]
pub struct AdminList {
    /// Items per page.
    pub page_size: Option<u32>,
    /// The cursor of the page, from the `next` of the previous one.
    pub cursor: Option<String>,
}

/// The options of the devices list.
#[derive(Debug, Clone, Default)]
pub struct AdminDevicesOptions {
    /// Only this account's devices.
    pub user: Option<String>,
    /// The page.
    pub list: AdminList,
}

/// The options of the requests list (SPEC.md § 11).
#[derive(Debug, Clone, Default)]
pub struct AdminRequestsOptions {
    /// `open`, `done` or `declined`.
    pub status: Option<String>,
    /// Only this account's requests.
    pub user: Option<String>,
    /// Only the requests of this platform.
    pub platform: Option<String>,
    /// The page.
    pub list: AdminList,
}

/// What an approval grants (SPEC.md § 5.7, L-5.7-4): at most what the device
/// asked for and the account holds.
#[derive(Debug, Clone, Default)]
pub struct Approval {
    /// The account the device joins; the admin's own when absent.
    pub user: Option<String>,
    /// The scopes granted; those the device asked for when absent.
    pub scopes: Option<Vec<String>>,
    /// The rating cap the token carries.
    pub rating_cap: Option<RatingCap>,
}

fn check_name(name: &str, field: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::field(
            "a name is 1 to 64 letters, digits, '.', '_' and '-'",
            field,
        ))
    }
}

fn check_scopes(scopes: &[String]) -> Result<()> {
    let unique = scopes
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len()
        == scopes.len();
    if !unique || scopes.iter().any(|s| !SCOPES.contains(&s.as_str())) {
        return Err(Error::field("not a scope of the protocol", "scopes"));
    }
    Ok(())
}

fn check_state(state: &str) -> Result<()> {
    if matches!(state, "active" | "frozen") {
        Ok(())
    } else {
        Err(Error::field("state is active or frozen", "state"))
    }
}

fn json<S: serde::Serialize>(value: &S) -> Result<Vec<u8>> {
    to_vec(value).map_err(|e| Error::document(e.to_string()))
}

impl<T: Transport> Client<T> {
    fn admin_list(what: &'static str, path: &'static str, list: &AdminList) -> Call<'static> {
        let mut call = Call::get(what, path);
        call.query = Self::listing(list.page_size, list.cursor.as_deref());
        call
    }

    /// Reads every page of an administration list, as [`Client::all_apps`]
    /// does: a cursor given twice, or too many pages, is an error.
    fn admin_pages<P, I>(
        &mut self,
        what: &str,
        mut list: AdminList,
        mut page: impl FnMut(&mut Self, &AdminList) -> Result<P>,
        mut split: impl FnMut(P) -> (Vec<I>, Option<String>),
    ) -> Result<Vec<I>> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        loop {
            if seen.len() >= crate::limits::PAGES {
                return Err(Error::UnexpectedResponse {
                    message: format!("{what}: the server gave more pages than a client follows"),
                    status: None,
                });
            }
            let (items, next) = split(page(self, &list)?);
            out.extend(items);
            let Some(next) = next else {
                return Ok(out);
            };
            if !seen.insert(next.clone()) {
                return Err(Error::UnexpectedResponse {
                    message: format!("{what}: the server gave the same cursor twice"),
                    status: None,
                });
            }
            list.cursor = Some(next);
        }
    }

    fn admin_delete(
        &mut self,
        what: &'static str,
        path: &str,
        query: Vec<(String, String)>,
    ) -> Result<()> {
        let mut call = Call::get(what, path);
        call.method = "DELETE";
        call.statuses = &[];
        call.empty_statuses = &[204];
        call.query = query;
        self.send(&call).map(|_| ())
    }

    fn admin_post(
        &mut self,
        what: &'static str,
        path: &str,
        body: Vec<u8>,
        statuses: &'static [u16],
        empty: &'static [u16],
    ) -> Result<super::Reply> {
        let mut call = Call::get(what, path);
        call.method = "POST";
        call.statuses = statuses;
        call.empty_statuses = empty;
        call.body = Some(body);
        call.json_body = true;
        self.send(&call)
    }

    // Accounts.

    /// A page of the accounts.
    ///
    /// # Errors
    ///
    /// Any error of the exchange; `403` without the scope `admin`.
    pub fn admin_users(&mut self, list: &AdminList) -> Result<AdminUsers> {
        let call = Self::admin_list("accounts", "/admin/users", list);
        let reply = self.send(&call)?;
        document(&reply.body, "accounts")
    }

    /// Every account, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_users(&mut self, list: &AdminList) -> Result<Vec<AdminUser>> {
        self.admin_pages("accounts", list.clone(), Self::admin_users, |p| {
            (p.items, p.next)
        })
    }

    /// Makes an account, without a password: its devices pair by invitation or
    /// are approved. `409` [`crate::problem::ProblemKind::Conflict`] when the name is taken.
    ///
    /// # Errors
    ///
    /// When the name or a scope is not one the protocol allows, or any error of
    /// the exchange.
    pub fn admin_user_create(
        &mut self,
        name: &str,
        scopes: &[String],
        state: Option<&str>,
    ) -> Result<AdminUser> {
        check_name(name, "name")?;
        check_scopes(scopes)?;
        if let Some(s) = state {
            check_state(s)?;
        }
        let doc = AdminUserCreate {
            schema: Some(SCHEMA),
            name: name.to_owned(),
            scopes: scopes.to_vec(),
            state: state.map(str::to_owned),
            ..AdminUserCreate::default()
        };
        let reply = self.admin_post("account", "/admin/users", json(&doc)?, &[201], &[])?;
        document(&reply.body, "account")
    }

    /// Changes an account's state, its scopes, or both. A frozen account
    /// loses its access at once (L-5.7-3).
    ///
    /// # Errors
    ///
    /// When there is nothing to change or a value is not one the protocol
    /// allows, or any error of the exchange.
    pub fn admin_user_update(
        &mut self,
        name: &str,
        state: Option<&str>,
        scopes: Option<&[String]>,
    ) -> Result<AdminUser> {
        check_name(name, "name")?;
        if state.is_none() && scopes.is_none() {
            return Err(Error::field(
                "change the state, the scopes, or both",
                "state",
            ));
        }
        if let Some(s) = state {
            check_state(s)?;
        }
        if let Some(s) = scopes {
            check_scopes(s)?;
        }
        let doc = AdminUserUpdate {
            schema: Some(SCHEMA),
            state: state.map(str::to_owned),
            scopes: scopes.map(<[String]>::to_vec),
            ..AdminUserUpdate::default()
        };
        let path = format!("/admin/users/{}", crate::http::quote(name));
        let mut call = Call::get("account", &path);
        call.method = "PATCH";
        call.body = Some(json(&doc)?);
        call.json_body = true;
        let reply = self.send(&call)?;
        document(&reply.body, "account")
    }

    /// Deletes an account, at once and whole (SPEC.md § 5.7): its devices,
    /// invitations, waiting pairings, save backups, requests and sync data.
    /// It cannot be undone. `confirm` is the name as the admin typed it again:
    /// one that differs is a `400`, and the caller's own account a `409`.
    ///
    /// # Errors
    ///
    /// When `name` is not a name, or any error of the exchange.
    pub fn admin_user_delete(&mut self, name: &str, confirm: &str) -> Result<()> {
        check_name(name, "name")?;
        let path = format!("/admin/users/{}", crate::http::quote(name));
        self.admin_delete(
            "account deletion",
            &path,
            vec![("confirm".to_owned(), confirm.to_owned())],
        )
    }

    // Devices.

    /// A page of the devices, one token each; never the token itself (L-5.7-2).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn admin_devices(&mut self, options: &AdminDevicesOptions) -> Result<AdminDevices> {
        let mut call = Self::admin_list("devices", "/admin/devices", &options.list);
        if let Some(user) = &options.user {
            check_name(user, "user")?;
            call.query.push(("user".to_owned(), user.clone()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "devices")
    }

    /// Every device, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_devices(&mut self, options: &AdminDevicesOptions) -> Result<Vec<AdminDevice>> {
        let user = options.user.clone();
        self.admin_pages(
            "devices",
            options.list.clone(),
            move |c, l| {
                c.admin_devices(&AdminDevicesOptions {
                    user: user.clone(),
                    list: l.clone(),
                })
            },
            |p| (p.items, p.next),
        )
    }

    /// Revokes a device's token: it gives `401` from its next request.
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn admin_device_revoke(&mut self, id: &str) -> Result<()> {
        check_id(id, "id")?;
        let path = format!("/admin/devices/{}", crate::http::quote(id));
        self.admin_delete("device", &path, Vec::new())
    }

    // Pairings.

    /// A page of the pairings waiting for approval. Show each one's `code`
    /// next to the short fingerprint of the server's key as this app pinned
    /// it ([`Client::last_spki`]), so that the user compares them with the
    /// console's screen (L-5.7-5).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn admin_pairings(&mut self, list: &AdminList) -> Result<AdminPairings> {
        let call = Self::admin_list("pairings", "/admin/pairings", list);
        let reply = self.send(&call)?;
        document(&reply.body, "pairings")
    }

    /// Every waiting pairing, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_pairings(&mut self, list: &AdminList) -> Result<Vec<AdminPairing>> {
        self.admin_pages("pairings", list.clone(), Self::admin_pairings, |p| {
            (p.items, p.next)
        })
    }

    /// Approves a waiting pairing, with what it grants (L-5.7-4).
    ///
    /// # Errors
    ///
    /// When `id`, the account or a scope is not one the protocol allows, or any
    /// error of the exchange.
    pub fn admin_pairing_approve(&mut self, id: &str, approval: &Approval) -> Result<()> {
        check_id(id, "id")?;
        if let Some(user) = &approval.user {
            check_name(user, "user")?;
        }
        if let Some(scopes) = &approval.scopes {
            check_scopes(scopes)?;
        }
        let doc = AdminPairingDecision {
            schema: Some(SCHEMA),
            decision: "approve".to_owned(),
            user: approval.user.clone(),
            scopes: approval.scopes.clone(),
            rating_cap: approval.rating_cap.clone(),
            ..AdminPairingDecision::default()
        };
        let path = format!("/admin/pairings/{}", crate::http::quote(id));
        self.admin_post("pairing decision", &path, json(&doc)?, &[], &[204])
            .map(|_| ())
    }

    /// Refuses a waiting pairing: the device's poll gets `410`.
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn admin_pairing_refuse(&mut self, id: &str) -> Result<()> {
        check_id(id, "id")?;
        let doc = AdminPairingDecision {
            schema: Some(SCHEMA),
            decision: "refuse".to_owned(),
            ..AdminPairingDecision::default()
        };
        let path = format!("/admin/pairings/{}", crate::http::quote(id));
        self.admin_post("pairing decision", &path, json(&doc)?, &[], &[204])
            .map(|_| ())
    }

    // Invitations.

    /// A page of the invitations that can still be redeemed (SPEC.md § 5.5).
    ///
    /// # Errors
    ///
    /// Any error of the exchange.
    pub fn admin_invitations(&mut self, list: &AdminList) -> Result<Invitations> {
        let call = Self::admin_list("invitations", "/admin/invitations", list);
        let reply = self.send(&call)?;
        document(&reply.body, "invitations")
    }

    /// Every invitation, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_invitations(&mut self, list: &AdminList) -> Result<Vec<Invitation>> {
        self.admin_pages("invitations", list.clone(), Self::admin_invitations, |p| {
            (p.items, p.next)
        })
    }

    /// Makes an invitation: `201` with its `code` and `link`.
    ///
    /// # Errors
    ///
    /// When the invitation breaks a limit, or any error of the exchange.
    pub fn admin_invitation_create(&mut self, invitation: &InvitationCreate) -> Result<Invitation> {
        check_name(&invitation.user, "user")?;
        check_scopes(&invitation.scopes)?;
        if invitation.scopes.is_empty() {
            return Err(Error::field(
                "an invitation grants one scope at least",
                "scopes",
            ));
        }
        if !(1..=100).contains(&invitation.devices) {
            return Err(Error::field(
                "an invitation is for 1 to 100 devices",
                "devices",
            ));
        }
        if invitation.expires.is_empty() {
            return Err(Error::field("expires is a date and time", "expires"));
        }
        if invitation
            .note
            .as_deref()
            .is_some_and(|n| n.len() > crate::limits::NOTE)
        {
            return Err(Error::field("a note is 120 bytes at most", "note"));
        }
        let mut doc = invitation.clone();
        doc.schema = Some(SCHEMA);
        let reply =
            self.admin_post("invitation", "/admin/invitations", json(&doc)?, &[201], &[])?;
        document(&reply.body, "invitation")
    }

    /// Revokes an invitation: its code gives `410`.
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn admin_invitation_revoke(&mut self, id: &str) -> Result<()> {
        check_id(id, "id")?;
        let path = format!("/admin/invitations/{}", crate::http::quote(id));
        self.admin_delete("invitation", &path, Vec::new())
    }

    // Requests (SPEC.md § 11).

    /// A page of every account's requests, newest first, each with its `user`.
    ///
    /// # Errors
    ///
    /// When a filter is not one the protocol allows, or any error of the
    /// exchange.
    pub fn admin_requests(&mut self, options: &AdminRequestsOptions) -> Result<AdminRequests> {
        let mut call = Self::admin_list("requests", "/admin/requests", &options.list);
        if let Some(status) = &options.status {
            if !matches!(status.as_str(), "open" | "done" | "declined") {
                return Err(Error::field("status is open, done or declined", "status"));
            }
            call.query.push(("status".to_owned(), status.clone()));
        }
        if let Some(user) = &options.user {
            check_name(user, "user")?;
            call.query.push(("user".to_owned(), user.clone()));
        }
        if let Some(platform) = &options.platform {
            check_id(platform, "platform")?;
            call.query.push(("platform".to_owned(), platform.clone()));
        }
        let reply = self.send(&call)?;
        document(&reply.body, "requests")
    }

    /// Every request, page by page.
    ///
    /// # Errors
    ///
    /// Any error of the exchange, a cursor given twice, or too many pages.
    pub fn all_admin_requests(
        &mut self,
        options: &AdminRequestsOptions,
    ) -> Result<Vec<TitleRequest>> {
        let base = options.clone();
        self.admin_pages(
            "requests",
            options.list.clone(),
            move |c, l| {
                let mut o = base.clone();
                o.list = l.clone();
                c.admin_requests(&o)
            },
            |p| (p.items, p.next),
        )
    }

    fn admin_decide_request(
        &mut self,
        id: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> Result<TitleRequest> {
        check_id(id, "id")?;
        if reason.is_some_and(|r| r.is_empty() || r.chars().count() > 512) {
            return Err(Error::field("a reason is 1 to 512 characters", "reason"));
        }
        let doc = AdminRequestDecision {
            schema: Some(SCHEMA),
            decision: decision.to_owned(),
            reason: reason.map(str::to_owned),
            ..AdminRequestDecision::default()
        };
        let path = format!("/admin/requests/{}", crate::http::quote(id));
        let reply = self.admin_post("request decision", &path, json(&doc)?, &[200], &[])?;
        document(&reply.body, "request decision")
    }

    /// Declines an open request, with the words its requester will read; `409`
    /// once it is decided.
    ///
    /// # Errors
    ///
    /// When `id` is not an id or the reason is too long, or any error of the
    /// exchange.
    pub fn admin_request_decline(
        &mut self,
        id: &str,
        reason: Option<&str>,
    ) -> Result<TitleRequest> {
        self.admin_decide_request(id, "decline", reason)
    }

    /// Marks an open request done; `409` once it is decided.
    ///
    /// # Errors
    ///
    /// When `id` is not an id, or any error of the exchange.
    pub fn admin_request_done(&mut self, id: &str) -> Result<TitleRequest> {
        self.admin_decide_request(id, "done", None)
    }
}
