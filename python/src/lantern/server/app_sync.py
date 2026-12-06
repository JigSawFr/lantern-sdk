"""Sync (SPEC.md § 20): the routes `LanternApp` mounts for them."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from lantern import schema
from lantern import sync as syncing
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    SyncWrite,
)
from lantern.server.app_base import AppBase
from lantern.server.app_common import _no_content
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    read_document,
)
from lantern.server.library import Account
from lantern.server.paging import SortKey
from lantern.vocabulary import (
    CORE_ID,
    PLATFORM,
    decimal_text,
)


class SyncRoutes(AppBase):
    """The routes of Sync (SPEC.md § 20)."""

    # Sync (SPEC.md § 20).

    @staticmethod
    def _collection(name: str) -> str:
        if name not in syncing.COLLECTIONS:
            raise not_found("No such collection: " + ", ".join(syncing.COLLECTIONS) + ".")
        return name

    def _sync_event(self, account: Account, collection: str, rev: int) -> None:
        self.emit("sync", {"schema": SCHEMA, "collection": collection, "rev": rev}, user=self.owner(account))

    def h_sync_overview(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.sync is not None
        assert account.name is not None
        generation, collections = self.sync.overview(account.name)
        doc: JSONObject = {
            "schema": SCHEMA,
            "generation": generation,
            "collections": {k: {"rev": rev, "items": n} for k, (rev, n) in collections.items()},
        }
        if account.device is not None and syncing.DEVICE_ID.match(account.device):
            doc["device"] = account.device
        return json_response(request, doc)

    def h_sync_erase(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.sync is not None
        assert account.name is not None
        self.sync.erase(account.name)
        for name in syncing.COLLECTIONS:
            self._sync_event(account, name, 0)
        return _no_content(request)

    def h_sync_read(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.sync is not None
        assert account.name is not None
        name = self._collection(args[0])
        text = request.query.get("since")
        if text is not None and not decimal_text(text):
            raise bad_request("since is a revision, an integer.")
        since = int(text) if text is not None else None
        generation, rev, items = self.sync.read(account.name, name, since)

        def key(i: syncing.Item) -> SortKey:
            return (i.rev or 0, i.key) if since is not None else (i.key,)

        scope = self.cursors.scope("sync", account.name, name, since, generation)
        page = self.cursors.page(items, key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope)
        doc: JSONObject = {
            "schema": SCHEMA,
            "collection": name,
            "generation": generation,
            "rev": rev,
            "items": [i.to_json() for i in page.items],
            "next": page.next,
        }
        return json_response(request, doc)

    def _sync_item(self, account: Account, name: str, raw: JSONValue) -> syncing.Item:
        """An item sent, of its collection's form (SPEC.md § 20.2, § 20.4, L-20.4-6); 403 for another device's
        item of installed (L-20.4-5)."""
        if not isinstance(raw, dict) or not isinstance(raw.get("key"), str) or "rev" in raw:
            raise bad_request("An item is {key, value, updated} or {key, deleted: true, updated} (SPEC.md § 20.2).")
        key, updated = raw["key"], raw.get("updated")
        if syncing.parse_updated(updated) is None:
            raise bad_request("updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.")
        assert isinstance(key, str)
        assert isinstance(updated, str)
        deleted = raw.get("deleted")
        if ("value" in raw) == (deleted is not None) or deleted not in (None, True):
            raise bad_request("An item has a value, or deleted: true, not both.")
        value = raw.get("value")
        if name == "wishes":
            platform, _, title_id = key.partition("/")
            if not PLATFORM.match(platform) or not CORE_ID.match(title_id):
                raise bad_request(f"{key[:80]!r}: a wish's key is <platform>/<title_id> (SPEC.md § 20.2).")
            if value is not None and (
                not isinstance(value, dict)
                or value.get("platform") != platform
                or value.get("title_id") != title_id
                or schema.definition("wish", value)
            ):
                raise bad_request("A wish is {platform, title_id, name?, note?}, those of its key.")
        elif name == "installed":
            if not syncing.DEVICE_ID.match(key):
                raise bad_request("An item of installed is keyed by its device's id, d_….")
            if value is not None and (not isinstance(value, dict) or schema.definition("installed", value)):
                raise bad_request(
                    "installed is {device, platform, apps: [{app_id, version_code}], homebrew: [{id, "
                    "build}]} (SPEC.md § 20.2)."
                )
            if key != account.device:
                raise ProblemError(403, "forbidden", "A device writes its own item of installed only (SPEC.md § 20.4).")
        return syncing.Item(key, updated, value, deleted is True)

    def h_sync_write(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.sync is not None
        assert account.name is not None
        name = self._collection(args[0])
        if request.method == "DELETE":
            self.sync.erase(account.name, name)
            self._sync_event(account, name, 0)
            return _no_content(request)
        raw = read_document(request)
        try:
            doc = SyncWrite.from_json(raw, "the body")
        except DocumentError:
            doc = None
        items = raw.get("items")
        if doc is None or not isinstance(items, list) or not 1 <= len(items) <= syncing.WRITE_LIMIT:
            raise bad_request(f"A write is {{schema, generation, items}}, 1 to {syncing.WRITE_LIMIT} items.")
        checked = [self._sync_item(account, name, i) for i in items]
        if len({i.key for i in checked}) != len(checked):
            raise bad_request("An item's key twice in one write.")
        before = self.sync.overview(account.name)[1][name][0]
        generation, rev, out = self.sync.merge(
            account.name,
            name,
            doc.generation,
            checked,
            if_match=request.header("If-Match"),
            now=datetime.now(UTC),
            skew=self.skew,
        )
        if rev != before:
            self._sync_event(account, name, rev)
        body: JSONObject = {
            "schema": SCHEMA,
            "collection": name,
            "generation": generation,
            "rev": rev,
            "items": [i.to_json() for i in out],
        }
        return json_response(request, body)
