"""Cheats and sections (SPEC.md § 6.5, § 10): the routes `LanternApp` mounts for them."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import cast

from lantern._base import SCHEMA, DocumentError, JSONValue
from lantern._generated.models import (
    CheatSet,
    CheatWrite,
)
from lantern.limits import CHEAT_SET, NOTE, STRING_CAPS, printable
from lantern.profiles import profile, title_id_ok
from lantern.server.app_base import AppBase
from lantern.server.app_common import CHEAT_BODY, CHEAT_HEX_FORMATS, CHEAT_LINE, CHEAT_SOURCE, _cheat_key, _no_content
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
from lantern.server.library import Account, CheatWriter, SectionSource
from lantern.vocabulary import (
    BUILD_ID,
    CORE_ID,
    PLATFORM,
)


class CheatRoutes(AppBase):
    """The routes of Cheats and sections (SPEC.md § 6.5, § 10)."""

    # Cheats (SPEC.md § 10).

    def h_cheats(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        title_id, build_id = request.query.get("title_id"), request.query.get("build_id")
        if title_id is not None and not CORE_ID.match(title_id):
            raise bad_request("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
        if build_id is not None and not BUILD_ID.match(build_id):
            raise bad_request("build_id is 1 to 64 letters, digits, '.', '_' and '-'.")
        hide = self.hides(account)
        sets: list[CheatSet] = [
            c
            for c in self.library.cheats()
            if not hide(c.platform, c.title_id)
            and (platform is None or c.platform == platform)
            and (title_id is None or c.title_id == title_id)
            and (build_id is None or c.build_id == build_id)
        ]
        sets.sort(key=lambda c: (c.platform, c.title_id, c.build_id or "", (c.source or "").casefold(), c.id))
        return json_response(request, {"schema": SCHEMA, "cheats": [c.to_json() for c in sets]})

    def h_cheat_text(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        hide = self.hides(account)
        found = [
            c
            for c in self.library.cheats()
            if c.id == args[0] and (platform is None or c.platform == platform) and not hide(c.platform, c.title_id)
        ]
        file = self.library.cheat_file(args[0]) if found else None
        if file is None:
            raise not_found("No such cheat set.")
        return file_response(request, file)

    # Sections (SPEC.md § 6.5).

    def h_sections(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        source = cast("SectionSource", self.library)
        hide = self.hides(account)
        apps = {a.id: a for a in self.library.apps()}
        shelves: list[JSONValue] = []
        for section in source.sections(request.languages):
            ids: list[JSONValue] = [
                i
                for i in dict.fromkeys(section.apps)
                if i in apps
                and (platform is None or apps[i].platform == platform)
                and not hide(apps[i].platform, apps[i].title_id)
            ]
            if ids:  # a shelf of nothing this caller sees is left out
                shelves.append({"id": section.id, "title": section.title, "apps": ids})
        return json_response(request, {"schema": SCHEMA, "sections": shelves})

    # Cheats, written (SPEC.md § 10).

    def _cheat_fields(self, request: ServerRequest) -> CheatWrite:
        """A cheat set to write, checked (SPEC.md § 10, § 13, Annex A): its platform, title and build in the
        profile's forms, its source and note, its text within 1 MiB and in the platform's format."""
        try:
            # A set's text is bounded by § 13's cheat set, 1 MiB, not a string field's 4 KiB: checked below (413).
            raw = read_document(request, limit=CHEAT_BODY, caps={**STRING_CAPS, "text": CHEAT_BODY})
            doc = CheatWrite.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"A cheat set is {{schema, platform, title_id, build_id, text, …}}: {e}") from None
        platform = doc.platform
        if not PLATFORM.match(platform):
            raise bad_request("platform is a platform's name (SPEC.md § 4.3).")
        prof = profile(platform)
        if prof is not None and prof.cheats is None:
            raise bad_request(f"{platform} has no cheats (Annex A).")
        if not title_id_ok(platform, doc.title_id):
            raise bad_request(f"title_id is not a title id of {platform}.")
        pattern = prof.cheats.build_id if prof is not None and prof.cheats is not None else None
        if pattern is not None and (doc.build_id is None or not pattern.match(doc.build_id)):
            raise bad_request(f"build_id is the game's build, in {platform}'s form (Annex A).")
        if doc.build_id is not None and not BUILD_ID.match(doc.build_id):
            raise bad_request("build_id is 1 to 64 letters, digits, '.', '_' and '-'.")
        doc.source = doc.source if doc.source is not None else "Lantern"
        if not CHEAT_SOURCE.match(doc.source):
            raise bad_request("source is 1 to 64 letters, digits, spaces and . ' ( ) -, a letter or a digit first.")
        if doc.note is not None and (printable(doc.note, NOTE) != doc.note or "\n" in doc.note):
            raise bad_request("note: 120 bytes at most, without control characters.")
        if len(doc.text.encode()) > CHEAT_SET:
            raise ProblemError(413, "too_large", f"A cheat set is {CHEAT_SET} bytes at most (SPEC.md § 13).")
        if any((ord(c) < 32 and c not in "\t\r\n") or ord(c) == 127 for c in doc.text):
            raise bad_request("text has a control character.")
        fmt = prof.cheats.format if prof is not None and prof.cheats is not None else None
        if fmt in CHEAT_HEX_FORMATS:
            bad = next((n for n, line in enumerate(doc.text.splitlines(), 1) if not CHEAT_LINE.match(line)), None)
            if bad is not None:
                raise bad_request(f"line {bad} is neither a [name] nor words of 8 hex digits ({fmt}, Annex A).")
        elif fmt == "json":
            try:
                json.loads(doc.text)
            except ValueError:
                raise bad_request("text is a set in JSON (Annex A).") from None
        return doc

    def _writer(self) -> CheatWriter:
        return cast("CheatWriter", self.library)

    def h_cheat_post(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        doc = self._cheat_fields(request)
        if self.hides(account)(doc.platform, doc.title_id):
            raise not_found("No such title on this server.")
        assert doc.source is not None
        key = (doc.platform, doc.title_id, doc.build_id, doc.source)
        with self._cheats_lock:
            same = next((c for c in self.library.cheats() if _cheat_key(c) == key), None)
            if same is not None:
                raise ProblemError(409, "conflict", f"This set exists, {same.id}: PUT replaces it (SPEC.md § 10).")
            made = self._writer().write_cheat(
                platform=doc.platform,
                title_id=doc.title_id,
                build_id=doc.build_id,
                source=doc.source,
                note=doc.note,
                text=doc.text,
            )
        return json_response(request, {"schema": SCHEMA, **made.to_json()}, 201)

    def h_cheat_write(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        hide = self.hides(account)
        with self._cheats_lock:
            found = next(
                (
                    c
                    for c in self.library.cheats()
                    if c.id == args[0]
                    and (platform is None or c.platform == platform)
                    and not hide(c.platform, c.title_id)
                ),
                None,
            )
            if found is None:
                raise not_found("No such cheat set.")
            if request.method == "DELETE":
                self._writer().delete_cheat(found.id)
                return _no_content(request)
            doc = self._cheat_fields(request)
            if (doc.platform, doc.title_id, doc.build_id, doc.source) != (
                found.platform,
                found.title_id,
                found.build_id,
                found.source,
            ):
                raise bad_request("PUT replaces a set's text and note; its platform, title, build and source stay.")
            assert doc.source is not None
            self._writer().write_cheat(
                platform=doc.platform,
                title_id=doc.title_id,
                build_id=doc.build_id,
                source=doc.source,
                note=doc.note,
                text=doc.text,
                replacing=found.id,
            )
        return _no_content(request)
