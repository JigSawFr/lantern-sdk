"""Requests (SPEC.md § 11): the routes `LanternApp` mounts for them."""

from __future__ import annotations

from collections.abc import Sequence

from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    AdminRequestDecision,
    RequestCreate,
)
from lantern.profiles import title_id_ok
from lantern.server.accounts import (
    utc,
)
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
from lantern.server.http import (
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
    read_document,
)
from lantern.server.library import Account
from lantern.server.pairing import slow_down
from lantern.server.title_requests import OPEN_LIMIT, STATUSES, StoredRequest, new_request_id
from lantern.vocabulary import (
    PLATFORM,
)


class RequestRoutes(AppBase):
    """The routes of Requests (SPEC.md § 11)."""

    # Requests (SPEC.md § 11).

    def _title_name(self, platform: str, title_id: str) -> str | None:
        """A title's name, from the library's titles, else its apps."""
        if "titles" in self.library.families:
            for t in self.library.titles(()):
                if (t.platform, t.title_id) == (platform, title_id):
                    return t.name
        if "library" in self.library.families:
            for a in self.library.apps():
                if (a.platform, a.title_id) == (platform, title_id) and a.name:
                    return a.name
        return None

    def h_requests(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        owner = self.owner(account)
        if request.method != "POST":
            platform = platform_of(request)
            with self._requests_lock:
                mine = [r for r in self._request_store().requests(owner) if platform is None or r.platform == platform]
            mine.sort(key=lambda r: (r.created, r.id), reverse=True)
            listed: list[JSONValue] = [r.to_json() for r in mine]
            return json_response(request, {"schema": SCHEMA, "requests": listed})
        try:
            doc = RequestCreate.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A request is {{schema, platform?, title_id}}: {e}") from None
        platform = doc.platform if doc.platform is not None else platform_of(request, required=True)
        assert platform is not None
        if not PLATFORM.match(platform):
            raise bad_request("platform is a platform's name (SPEC.md § 4.3).")
        if not title_id_ok(platform, doc.title_id):
            raise bad_request(f"title_id is not a title id of {platform}.")
        store = self._request_store()
        with self._requests_lock:
            mine = store.requests(owner)
            same = next(
                (r for r in mine if r.status == "open" and (r.platform, r.title_id) == (platform, doc.title_id)), None
            )
            if same is not None:
                return json_response(request, {"schema": SCHEMA, **same.to_json()}, 200)
            if sum(r.status == "open" for r in mine) >= OPEN_LIMIT:
                raise slow_down(3600, f"At most {OPEN_LIMIT} open requests per account.")
            made = StoredRequest(
                id=new_request_id(),
                user=owner,
                platform=platform,
                title_id=doc.title_id,
                status="open",
                created=utc(),
                name=self._title_name(platform, doc.title_id),
            )
            store.add(made)
        self._request_event(made)
        return json_response(request, {"schema": SCHEMA, **made.to_json()}, 201)

    def h_request_delete(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        with self._requests_lock:
            gone = self._request_store().remove(self.owner(account), args[0])
        if gone is None:
            raise not_found("No such request of this account.")
        self._request_event(gone, deleted=True)
        return _no_content(request)

    def h_admin_requests(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        status, user = request.query.get("status"), request.query.get("user")
        if status is not None and status not in STATUSES:
            raise bad_request("status is open, done or declined.")
        platform = platform_of(request)
        docs: list[JSONObject] = []
        for r in self.all_requests():
            if (status, user, platform) == (None, None, None) or (
                status in (None, r.status) and user in (None, r.user) and platform in (None, r.platform)
            ):
                docs.append({**r.to_json(), "user": r.user})
        return self._admin_page(
            request,
            docs,
            self.cursors.scope("admin-requests", status, user, platform),
            lambda d: (str(d["created"]), str(d["id"])),
        )

    def h_admin_request(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        try:
            doc = AdminRequestDecision.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"A decision is {{schema, decision, reason?}}: {e}") from None
        if doc.decision not in ("decline", "done") or (doc.reason is not None and doc.decision != "decline"):
            raise bad_request("decision is decline (with a reason, if any) or done; a reason goes with decline only.")
        if doc.reason is not None and not 1 <= len(doc.reason.encode()) <= 512:
            raise bad_request("reason is 1 to 512 bytes.")
        found = self.answer_request(args[0], "declined" if doc.decision == "decline" else "done", doc.reason)
        if found is None:
            raise not_found("No such request.")
        return json_response(request, {"schema": SCHEMA, **found.to_json(), "user": found.user})

    def all_requests(self) -> list[StoredRequest]:
        """Every account's requests, newest first: what a server's own administration pages show."""
        with self._requests_lock:
            found = self._request_store().requests()
        return sorted(found, key=lambda r: (r.created, r.id), reverse=True)
