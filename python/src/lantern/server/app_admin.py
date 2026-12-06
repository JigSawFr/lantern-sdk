"""Pairing and administration (SPEC.md § 5): the routes `LanternApp` mounts for them."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from lantern import signatures as sig
from lantern._base import SCHEMA, DocumentError, JSONObject
from lantern._generated.models import (
    AdminPairingDecision,
    AdminUserCreate,
    AdminUserUpdate,
    InvitationCreate,
    PairingRequest,
)
from lantern.limits import NAME, NOTE, printable
from lantern.server.accounts import (
    ACCOUNT_NAME,
    SCOPES,
    AccountError,
    Device,
    Invitation,
    ordered_scopes,
    parse_time,
    utc,
)
from lantern.server.app_base import AppBase
from lantern.server.app_common import INVITATION_DAYS, INVITATIONS_LIMIT, _cap, _device_key, _no_content
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    caching_headers,
    json_response,
    not_found,
    read_document,
)
from lantern.server.library import Account
from lantern.server.pairing import slow_down


class AdminRoutes(AppBase):
    """The routes of Pairing and administration (SPEC.md § 5)."""

    # Pairing (SPEC.md § 5.2, § 5.4, § 5.5).

    def verify_url(self, request: ServerRequest) -> str:
        if "://" in self.verify:
            return self.verify
        try:
            return request.origin(self.scheme) + self.verify
        except ValueError:
            raise bad_request("No Host this server can read.") from None

    def h_pair_start(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        assert self.accounts is not None
        raw = read_document(request)
        try:
            doc = PairingRequest.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"A pairing request is {{schema, device, scopes, key?, invitation?}}: {e}") from None
        device = doc.device.strip()
        if not device or printable(device, NAME) != device:
            raise bad_request("device is the device's name, 512 bytes at most, without control characters.")
        known = ordered_scopes(doc.scopes)
        if not known:
            raise bad_request("scopes names none of " + ", ".join(SCOPES) + ".")
        key = None
        if doc.key is not None:
            key = _device_key(doc.key.alg, doc.key.public_key)
        elif self.bound_only:
            raise ProblemError(
                400,
                "key_required",
                "This server binds every token to a device key: send one (key: {alg: ed25519, public_key}).",
                title="Device key required",
            )
        wait = self.pair_limiter.hit(request.remote)
        if wait:
            raise slow_down(wait, "Too many pairing requests from this address.")
        invitation: Invitation | None = None
        if doc.invitation is not None:
            wait = self.attempts.wait(request.remote)
            if wait:
                raise slow_down(wait, "Too many attempts at invitations from this address.")
            invitation = self.accounts.redeem(doc.invitation)
            if invitation is None:
                self.attempts.record(request.remote)
                raise ProblemError(
                    410, "gone", "This invitation is unknown, expired, revoked or used up.", title="Invitation gone"
                )
        entry = self.desk.start(device, known, key, waiting=invitation is None)
        if invitation is not None:  # approved at once, as the invitation says (SPEC.md § 5.5)
            self.desk.approve(entry, invitation.user, invitation.scopes, invitation.rating_cap, invitation.id)
        verify = self.verify_url(request)
        complete = verify + ("&" if "?" in verify else "?") + "code=" + entry.code
        response = json_response(
            request,
            {
                "schema": SCHEMA,
                "code": entry.code,
                "verify": verify,
                "verify_complete": complete,
                "poll": f"{self.base}/v1/pairing/{entry.poll}",
                "interval": entry.interval,
                "expires": self.desk.expires,
            },
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    def h_pair_poll(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        entry = self.desk.peek(args[0])
        if entry is not None and entry.key is not None:  # a pairing with a key polls signed by it (SPEC.md § 5.4)
            self.verify_signature(request, entry.key, with_token=False)
        doc = self.desk.poll(args[0])
        if doc is None:
            waiting = ServerResponse(202, caching_headers(request))
            waiting.headers["Cache-Control"] = "no-store"
            waiting.headers["Content-Length"] = "0"
            return waiting
        response = json_response(request, doc)
        response.headers["Cache-Control"] = "no-store"
        return response

    # Administration (SPEC.md § 5.7).

    def _user_doc(self, name: str) -> JSONObject:
        assert self.accounts is not None
        user = self.accounts.user(name)
        if user is None:
            raise not_found("No such account.")
        doc: JSONObject = {
            "name": user.name,
            "state": "frozen" if user.state == "frozen" else "active",
            "scopes": list(user.scopes),
            "devices": len(self.accounts.devices(user.name)),
            "created": user.created,
        }
        return doc

    @staticmethod
    def _scopes(values: Sequence[str] | None, what: str = "scopes") -> tuple[str, ...]:
        if values is None or any(v not in SCOPES for v in values) or len(set(values)) != len(values):
            raise bad_request(f"{what} is a list of scopes: " + ", ".join(SCOPES) + ".")
        return ordered_scopes(values)

    def h_admin_users(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method != "POST":
            docs = [self._user_doc(u.name) for u in self.accounts.users()]
            return self._admin_page(request, docs, self.cursors.scope("admin-users"), lambda d: (str(d["name"]),))
        raw = read_document(request)
        if "password" in raw:
            raise bad_request("An account made here has no password (SPEC.md § 5.7).")
        try:
            doc = AdminUserCreate.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"An account is {{schema, name, scopes, state?}}: {e}") from None
        state = doc.state or "active"
        if not ACCOUNT_NAME.match(doc.name) or state not in ("active", "frozen"):
            raise bad_request("name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.")
        try:
            self.accounts.create_user(doc.name, self._scopes(doc.scopes), state)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        return json_response(request, {"schema": SCHEMA, **self._user_doc(doc.name)}, 201)

    def h_admin_user(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method == "DELETE":
            return self.delete_user(request, account, args[0])
        try:
            doc = AdminUserUpdate.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A change is {{schema, state?, scopes?}}: {e}") from None
        if doc.state is None and doc.scopes is None:
            raise bad_request("Give state (active or frozen), scopes, or both.")
        if doc.state is not None and doc.state not in ("active", "frozen"):
            raise bad_request("state is active or frozen.")
        scopes = None if doc.scopes is None else self._scopes(doc.scopes)
        try:
            self.accounts.update_user(args[0], state=doc.state, scopes=scopes)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        return json_response(request, {"schema": SCHEMA, **self._user_doc(args[0])})

    def delete_account(self, name: str) -> None:
        """Deletes an account and what is kept for it (SPEC.md § 5.7): its devices, invitations, pairings not yet
        collected, save backups, requests and sync data go at once, and its streams end at their next wake. For a
        server's own pages; the administration API's DELETE does the same after its checks. AccountError 404 for an
        unknown account, 409 for one the store will not delete."""
        assert self.accounts is not None
        self.accounts.delete_user(name)
        if self.desk is not None:
            self.desk.forget_user(name)
        if self.sync is not None:
            self.sync.forget(name)
        if self.saves is not None:
            with self._saves_lock:
                self.saves.forget(name)
        if self.requests is not None:
            with self._requests_lock:
                self.requests.forget(name)
        if self.hub is not None:
            self.hub.wake()

    def delete_user(self, request: ServerRequest, account: Account, name: str) -> ServerResponse:
        """DELETE an account (SPEC.md § 5.7): confirmed by its name (400 otherwise), never the caller's own
        (409); its devices, invitations, pairings not yet collected, save backups, requests and sync data
        go at once, and its streams end at their next wake (L-5.7-6, L-5.7-7, L-18.1-8)."""
        assert self.accounts is not None
        if self.accounts.user(name) is None:
            raise not_found("No such account.")
        if request.query.get("confirm") != name:
            raise bad_request("confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).")
        if name == account.name:
            raise ProblemError(409, "conflict", "An admin does not delete the account they use.")
        try:
            self.delete_account(name)
        except AccountError as e:
            raise ProblemError(e.status, e.code, e.detail) from None
        return _no_content(request)

    @staticmethod
    def device_doc(device: Device) -> JSONObject:
        """A device as the administration API shows it: never its token, nor the token's hash."""
        doc: JSONObject = {
            "id": device.id,
            "user": device.user,
            "device": device.device,
            "scopes": list(device.scopes),
            "created": device.created,
            "bound": device.bound,
        }
        if device.key is not None:
            doc["key"] = sig.short_fingerprint(device.key)
        if device.rating_cap is not None:
            doc["rating_cap"] = device.rating_cap.to_json()
        for k, v in (("invitation", device.invitation), ("expires", device.expires), ("last_used", device.last_used)):
            if v is not None:
                doc[k] = v
        return doc

    def h_admin_devices(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        user = request.query.get("user")
        docs = [self.device_doc(d) for d in self.accounts.devices(user)]
        return self._admin_page(
            request,
            docs,
            self.cursors.scope("admin-devices", user),
            lambda d: (str(d["user"]), str(d["created"]), str(d["id"])),
        )

    def h_admin_device(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if not self.accounts.revoke(args[0]):
            raise not_found("No such device.")
        return _no_content(request)

    def h_admin_pairings(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        docs: list[JSONObject] = []
        for e in self.desk.waiting():
            doc: JSONObject = {
                "id": e.id,
                "code": e.code,
                "device": e.device,
                "scopes": list(e.scopes),
                "created": e.created,
                "expires": e.expires,
            }
            if e.key is not None:
                doc["key"] = sig.short_fingerprint(e.key)
            docs.append(doc)
        return self._admin_page(
            request, docs, self.cursors.scope("admin-pairings"), lambda d: (str(d["created"]), str(d["id"]))
        )

    def h_admin_pairing(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.desk is not None
        assert self.accounts is not None
        try:
            doc = AdminPairingDecision.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A decision is {{schema, decision, user?, scopes?, rating_cap?}}: {e}") from None
        entry = self.desk.by_id(args[0])
        if entry is None:
            raise not_found("No such pairing waiting: approved, refused or expired.")
        if doc.decision == "refuse":
            self.desk.refuse(entry)
            return _no_content(request)
        if doc.decision != "approve":
            raise bad_request("decision is approve or refuse.")
        name = doc.user or account.name
        if name is None or self.accounts.user(name) is None:
            raise bad_request(f"No account named {str(name)[:64]}.")
        scopes = None if doc.scopes is None else self._scopes(doc.scopes)
        self.desk.approve(entry, name, scopes, _cap(doc.rating_cap))
        return _no_content(request)

    def invitation_doc(self, request: ServerRequest, inv: Invitation) -> JSONObject:
        verify = self.verify_url(request)
        query = f"invitation={inv.code}" + (f"&spki={self.spki.lower()}" if self.spki else "")
        doc: JSONObject = {
            "id": inv.id,
            "code": inv.code,
            "link": verify + ("&" if "?" in verify else "?") + query,
            "user": inv.user,
            "scopes": list(inv.scopes),
            "expires": inv.expires,
            "devices": inv.devices,
            "used": inv.used,
            "created": inv.created,
        }
        if inv.rating_cap is not None:
            doc["rating_cap"] = inv.rating_cap.to_json()
        if inv.note is not None:
            doc["note"] = inv.note
        return doc

    def h_admin_invitations(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if request.method != "POST":
            docs = [self.invitation_doc(request, i) for i in self.accounts.invitations()]
            return self._admin_page(
                request, docs, self.cursors.scope("admin-invitations"), lambda d: (str(d["created"]), str(d["id"]))
            )
        try:
            doc = InvitationCreate.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"An invitation is {{schema, user, scopes, expires, devices, …}}: {e}") from None
        user = self.accounts.user(doc.user)
        if user is None:
            raise bad_request("user is the account the devices join, which exists.")
        scopes = self._scopes(doc.scopes)
        if not scopes or any(x not in user.scopes for x in scopes):
            raise bad_request("scopes are some of the account's own (SPEC.md § 5.5).")
        expires = parse_time(doc.expires)
        now = datetime.now(UTC)
        if expires is None or not now < expires <= now + timedelta(days=INVITATION_DAYS):
            raise bad_request(f"expires is an RFC 3339 time in the next {INVITATION_DAYS} days (SPEC.md § 5.5).")
        if not 1 <= doc.devices <= 100:
            raise bad_request("devices is how many devices may redeem it, 1 to 100.")
        if doc.note is not None and (printable(doc.note, NOTE) != doc.note or "\n" in doc.note):
            raise bad_request("note: 120 bytes at most, without control characters.")
        if len(self.accounts.invitations()) >= INVITATIONS_LIMIT:
            raise slow_down(3600, f"At most {INVITATIONS_LIMIT} invitations at once.")
        inv = self.accounts.create_invitation(
            user.name, scopes, utc(expires), doc.devices, rating_cap=_cap(doc.rating_cap), note=doc.note
        )
        return json_response(request, {"schema": SCHEMA, **self.invitation_doc(request, inv)}, 201)

    def h_admin_invitation(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.accounts is not None
        if not self.accounts.revoke_invitation(args[0]):
            raise not_found("No such invitation.")
        return _no_content(request)
