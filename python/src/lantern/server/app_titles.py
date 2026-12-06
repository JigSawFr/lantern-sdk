"""Titles and homebrew (SPEC.md § 7, § 8): the routes `LanternApp` mounts for them."""

from __future__ import annotations

from collections.abc import Sequence

from lantern import ratings
from lantern._base import SCHEMA, DocumentError, JSONObject
from lantern._generated.models import (
    Homebrew,
    HomebrewUpdatesRequest,
    Title,
)
from lantern.limits import TITLES_AT_ONCE
from lantern.server.app_base import AppBase
from lantern.server.app_common import IMMUTABLE, _one
from lantern.server.files import file_response
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    json_response,
    not_found,
    platform_of,
    read_document,
)
from lantern.server.library import Account, MediaSource
from lantern.server.paging import SortKey
from lantern.text import caseless
from lantern.vocabulary import (
    CORE_ID,
    HOMEBREW_ID,
    WORD,
)


class TitleRoutes(AppBase):
    """The routes of Titles and homebrew (SPEC.md § 7, § 8)."""

    # Titles (SPEC.md § 7).

    def _title(self, title: Title) -> JSONObject:
        return title.to_json()

    def h_media(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """An image of a title, on this origin, content-addressed (SPEC.md § 7.1, L-7.1-2): hidden like the
        titles that show it."""
        name = args[0]
        suffix = "/v1/media/" + name
        hide = self.hides(account)
        shown = any(
            not hide(t.platform, t.title_id)
            for t in self.library.titles(())
            for i in [t.icon, t.banner, *(t.screenshots or ())]
            if i is not None and i.url.endswith(suffix)
        )
        file = self.library.media(name) if shown and isinstance(self.library, MediaSource) else None
        if file is None:
            raise not_found("No such image.")
        response = file_response(request, file)
        if response.status in (200, 206, 304):
            response.headers["Cache-Control"] = (
                "private, " if request.header("Authorization") else "public, "
            ) + IMMUTABLE
        return response

    def h_titles(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        ids = [i for i in (request.query.get("ids") or "").split(",") if i]
        if not ids:
            raise bad_request("ids lists the title ids, comma-separated.")
        if len(ids) > TITLES_AT_ONCE:
            raise bad_request(f"At most {TITLES_AT_ONCE} ids at once.")
        if not all(CORE_ID.match(i) for i in ids):
            raise bad_request("A title id is 1 to 128 letters, digits, '.', '_' and '-'.")
        wanted = set(ids)
        hide = self.hides(account)
        titles = sorted(
            (
                t
                for t in self.library.titles(request.languages)
                if t.title_id in wanted
                and (platform is None or t.platform == platform)
                and not hide(t.platform, t.title_id)
            ),
            key=lambda t: (t.platform, t.title_id),
        )
        known = {t.title_id for t in titles}
        return json_response(
            request,
            {
                "schema": SCHEMA,
                "titles": [self._title(t) for t in titles],
                "unknown": [i for i in dict.fromkeys(ids) if i not in known],
            },
        )

    def h_title(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        hide = self.hides(account)
        found = [
            t
            for t in self.library.titles(request.languages)
            if t.title_id == args[0]
            and (platform is None or t.platform == platform)
            and not hide(t.platform, t.title_id)
        ]
        title = _one(found, "title")
        return json_response(request, {"schema": SCHEMA, **self._title(title)})

    def h_title_changes(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        journal = self.library.journal()
        since = request.query.get("since")
        if journal is None:
            if since is not None:
                raise ProblemError(410, "gone", "This server keeps no journal: read the titles again.")
            return json_response(
                request,
                {"schema": SCHEMA, "titles": [], "removed": [], "since": self.since.give("t", "", 0), "more": False},
            )
        current = journal.position()
        token = self.since.give("t", journal.epoch, current)
        doc: JSONObject = {"schema": SCHEMA, "titles": [], "removed": [], "since": token, "more": False}
        if since is not None:
            after = self.since.position("t", since, journal.epoch, journal.oldest(), current)
            titles, removed = journal.title_changes(after, platform, request.languages)
            hide = self.hides(account)
            doc["titles"] = [self._title(t) for t in titles if not hide(t.platform, t.title_id)]
            doc["removed"] = [r.to_json() for r in removed]
        return json_response(request, doc)

    # Homebrew (SPEC.md § 8).

    @staticmethod
    def listed(entry: Homebrew) -> JSONObject:
        """An entry as a listing shows it: without its manifests (SPEC.md § 8.2)."""
        doc = entry.to_json()
        for key in ("package", "packages"):
            value = doc.get(key)
            if isinstance(value, dict):
                value.pop("manifest", None)
            elif isinstance(value, list):
                for p in value:
                    if isinstance(p, dict):
                        p.pop("manifest", None)
        return doc

    @staticmethod
    def homebrew_key(e: Homebrew) -> SortKey:
        return (caseless(e.name), e.platform, e.id)

    def h_homebrew_list(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        q = request.query
        text, kind, genre = q.get("q"), q.get("kind"), q.get("genre")
        if kind is not None and not WORD.match(kind):
            raise bad_request("kind is a lower-case word, such as app, game, port or tool.")
        if genre is not None and not WORD.match(genre):
            raise bad_request("genre is a lower-case word, such as adventure or puzzle.")
        if (q.get("sort") or "name") != "name":
            raise bad_request("homebrew is sorted by name.")
        entries = [
            e
            for e in self.library.homebrew(request.languages)
            if not ratings.hidden(e.ratings, account.rating_cap)
            and (platform is None or e.platform == platform)
            and (kind is None or e.effective_kind == kind)
            and (genre is None or genre in (e.genres or ()))
            and (not text or caseless(text) in caseless(e.name))
        ]
        scope = self.cursors.scope("homebrew", platform, text, kind, genre)
        page = self.cursors.page(
            entries, self.homebrew_key, size=self._size(request), cursor=q.get("cursor"), scope=scope
        )
        return json_response(
            request,
            {"schema": SCHEMA, "items": [self.listed(e) for e in page.items], "total": page.total, "next": page.next},
        )

    def h_homebrew_entry(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        if not HOMEBREW_ID.match(args[0]):
            raise not_found("No such homebrew.")
        found = [
            e
            for e in self.library.homebrew(request.languages)
            if e.id == args[0]
            and (platform is None or e.platform == platform)
            and not ratings.hidden(e.ratings, account.rating_cap)
        ]
        entry = _one(found, "homebrew")
        return json_response(request, {"schema": SCHEMA, **entry.to_json()})

    def h_homebrew_updates(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        try:
            doc = HomebrewUpdatesRequest.from_json(read_document(request), "the body")
        except DocumentError as e:
            raise bad_request(f"installed is a list of {{id, build}}: {e}") from None
        platform = platform_of(request, required=True)
        if any(not HOMEBREW_ID.match(i.id) or i.build < 0 for i in doc.installed):
            raise bad_request("installed is a list of {id, build}.")
        builds: dict[str, int] = {}
        for i in doc.installed:
            builds[i.id] = max(builds.get(i.id, -1), i.build)
        newer = [
            e
            for e in self.library.homebrew(request.languages)
            if e.platform == platform
            and e.id in builds
            and e.build > builds[e.id]
            and not ratings.hidden(e.ratings, account.rating_cap)
        ]
        scope = self.cursors.scope("updates", platform, sorted(builds.items()))
        page = self.cursors.page(
            newer, self.homebrew_key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope
        )
        return json_response(
            request,
            {"schema": SCHEMA, "items": [self.listed(e) for e in page.items], "total": page.total, "next": page.next},
        )
