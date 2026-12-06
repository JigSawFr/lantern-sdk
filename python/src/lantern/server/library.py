"""What a server's app implements for the toolkit's routes: a `Library`
(its apps, titles, homebrew, cheat sets and files), optionally a `Journal`
of its changes, and an `authenticate` hook. `MemoryLibrary` is a complete
one, held in memory: a reference to read, and the base of tests and demos.

The toolkit checks nothing it is given is served wrong: MemoryLibrary
refuses an app, title, homebrew or cheat set that breaks the schemas or
SPEC.md § 8 (paths, roots, manifests, signatures, ports, requirements).
"""

from __future__ import annotations

import hashlib
import io
import secrets
import threading
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from lantern import chunks as cdc
from lantern import homebrew as hb
from lantern import schema
from lantern._generated.models import (
    App,
    AppIncludes,
    CheatSet,
    ChunksRef,
    Homebrew,
    ManifestEntry,
    Mirror,
    Package,
    RatingCap,
    RemovedTitle,
    Section,
    Title,
)
from lantern.grants import MIRRORS_LIMIT, mirror_ok
from lantern.limits import CHEAT_SET
from lantern.profiles import profile, served
from lantern.server.events import LibraryChange
from lantern.server.files import FileRef
from lantern.server.http import ServerRequest

#: The families a Library may offer, beyond `changes` (which needs a Journal); `sections` needs a
_IMAGE_TYPES = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp", "gif": "image/gif"}

#: SectionSource, and `deltas` (SPEC.md § 22) a `chunk_index()` (ChunkSource).
LIBRARY_FAMILIES = ("library", "titles", "homebrew", "cheats", "sections")
#: The sizes of the files a MemoryLibrary cuts into chunks when asked to (SPEC.md § 22): a smaller one gains
#: nothing, a larger one takes this pure Python too long to cut.
DELTAS_MIN = 128 << 10
DELTAS_MAX = 64 << 20


@dataclass(frozen=True)
class Account:
    """The caller, as `authenticate` (or the server's Accounts) resolves it:
    its state (`active` or `frozen`), its scopes (SPEC.md § 4.2) and the name
    the handshake shows; `key`, the device key its token is bound to (32
    bytes: LanternApp then checks the request's signature, SPEC.md § 5.4);
    `rating_cap`, the cap its token carries (§ 5.6); `device`, its device's
    id (§ 5.7), and `device_name`, the name its device paired with (which a
    save backup shows, § 9.1)."""

    scopes: frozenset[str] = frozenset()
    state: str = "active"
    name: str | None = None
    key: bytes | None = None
    rating_cap: RatingCap | None = None
    device: str | None = None
    device_name: str | None = None

    @property
    def bound(self) -> bool:
        return self.key is not None


#: Resolves a request's credentials (its Authorization) to an account, or None
#: when they are not valid ones. LanternApp checks the signature of a request
#: whose account has a `key`.
Authenticate = Callable[[ServerRequest], Account | None]


class Journal(Protocol):
    """A library's change journal, for /v1/changes and /v1/titles/changes
    (SPEC.md § 6.4, § 7.3). Positions grow with each change; `epoch` changes
    when the journal starts over (a token of another epoch is too old)."""

    @property
    def epoch(self) -> str: ...

    def position(self) -> int: ...

    def oldest(self) -> int:
        """The oldest position the journal still answers from."""
        ...

    def app_changes(self, after: int, platform: str | None) -> tuple[list[App], list[str]]:
        """The apps added since `after` and still there, and the ids of those removed."""
        ...

    def title_changes(
        self, after: int, platform: str | None, languages: Sequence[str]
    ) -> tuple[list[Title], list[RemovedTitle]]: ...


class Library(Protocol):
    """What a server serves. Every method is called per request: return what
    is there now (a database query, a scan kept in memory…)."""

    #: The families offered, among library, titles, homebrew and cheats.
    families: frozenset[str]

    def apps(self) -> Iterable[App]: ...

    def titles(self, languages: Sequence[str]) -> Iterable[Title]:
        """Every title, its texts in the best of `languages` it has."""
        ...

    def homebrew(self, languages: Sequence[str]) -> Iterable[Homebrew]:
        """Every entry, with its manifests (the toolkit leaves them out of listings)."""
        ...

    def cheats(self) -> Iterable[CheatSet]: ...

    def file(self, file_id: str) -> FileRef | None:
        """The file of <base>/v1/files/{file_id}: an app's or a homebrew package's."""
        ...

    def cheat_file(self, cheat_id: str) -> FileRef | None:
        """A cheat set's text."""
        ...

    def journal(self) -> Journal | None:
        """The change journal, or None: then the family `changes` is not offered, and
        /v1/titles/changes answers 410 to any token."""
        ...


@runtime_checkable
class SectionSource(Protocol):
    """A Library that curates shelves (SPEC.md § 6.5): the family `sections`, when it is among its
    `families`."""

    def sections(self, languages: Sequence[str]) -> Iterable[Section]:
        """Every shelf, its title in the best of `languages` it has; LanternApp leaves out the apps a caller
        does not see (another platform, a rating cap) and the shelves left empty."""
        ...


@runtime_checkable
class ChunkSource(Protocol):
    """A library that gives chunk indexes (SPEC.md § 22): put "deltas" among its `families`, and set `chunks`
    (cdc.ref() of the index's bytes, whose `url` is `<base>/v1/chunks/sha256/<hex>`) on each app and package
    it cuts. LanternApp serves the index at that route to whoever may read the file."""

    def chunk_index(self, sha256: str) -> bytes | None:
        """The canonical bytes (SPEC.md § 2.3, § 22.1) of the chunk index of the file whose SHA-256 is
        `sha256`, or None for a file it did not cut."""
        ...


@runtime_checkable
class MediaSource(Protocol):
    """A library that serves its titles' images on its own origin (SPEC.md § 7.1, L-7.1-2): give an image's
    `url` as `<base>/v1/media/<sha256>.<ext>` (its `sha256` set), and LanternApp serves that name for a year,
    immutable, to whoever may see a title that shows it."""

    def media(self, name: str) -> FileRef | None:
        """The image named `<sha256>.<ext>`, or None."""
        ...


@runtime_checkable
class CheatWriter(Protocol):
    """A Library whose cheat sets clients may write, with the scope cheats.write (SPEC.md § 10). LanternApp
    checks what is written (the platform's format, the limits, a set that exists) before it calls these."""

    def write_cheat(
        self,
        *,
        platform: str,
        title_id: str,
        build_id: str | None,
        source: str,
        note: str | None,
        text: str,
        replacing: str | None = None,
    ) -> CheatSet:
        """A new set, or the set `replacing` with this text and note, under the same id."""
        ...

    def delete_cheat(self, cheat_id: str) -> bool:
        """Removes a set; False when there is none of that id."""
        ...


_CUT: dict[str, bytes] = {}
_CUT_LOCK = threading.Lock()


def cut_before(file: FileRef) -> bytes:
    """The canonical chunk index of a file (SPEC.md § 22.1), made once for each SHA-256 in this process (the
    last 64 are kept): cutting is the slow part of adding a file."""
    with _CUT_LOCK:
        raw = _CUT.get(file.sha256)
    if raw is None:
        data = file.data if file.data is not None else Path(file.path).read_bytes()
        if len(data) != file.size:
            raise ValueError(f"{file.path}: not the {file.size} bytes it was hashed with")
        _, raw = cdc.build_index(data)
        with _CUT_LOCK:
            _CUT[file.sha256] = raw
            while len(_CUT) > 64:
                _CUT.pop(next(iter(_CUT)))
    return raw


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def zip_manifest(data: bytes) -> list[ManifestEntry]:
    """An archive's manifest (SPEC.md § 8.2): each of its files at "/" + its name. Each file is hashed as it is
    decompressed, a block at a time: the largest file is never held whole."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        out = []
        for i in z.infolist():
            if i.is_dir():
                continue
            digest = hashlib.sha256()
            with z.open(i) as member:
                while block := member.read(1 << 20):
                    digest.update(block)
            out.append(ManifestEntry(path="/" + i.filename, size=i.file_size, sha256=digest.hexdigest()))
        return out


def check_homebrew(entry: Homebrew) -> list[str]:
    """Every reason a server must not serve `entry`: its schema, its
    manifests (paths, digest, the profile's roots), its signatures, its port's
    data and its requirements' shapes."""
    problems = [f"schema: {p}" for p in schema.definition("homebrew", entry.to_json())]
    packages = [entry.package, *(entry.packages or [])]
    for p in packages:
        problems += hb.manifest_problems(hb.manifest_of(p))
        if hb.manifest_sha256(hb.manifest_of(p)) != p.manifest_sha256:
            problems.append("manifest_sha256 is not the digest of the manifest")
        if not hb.arch_ok(p, entry.platform):
            problems.append(f"arch {p.arch!r} on {entry.platform}")
        if profile(entry.platform) is not None and not problems:
            try:
                hb.install_plan(entry, p)
            except hb.Refused as e:
                problems.append(str(e))
        if entry.signature is not None and hb.verify_signature(entry, p) is not True:
            problems.append("a signature that does not verify")
    problems += hb.port_problems(entry)
    problems += hb.requires_problems(entry)
    return problems


class ChangeLog(Protocol):
    """The log a `MemoryLibrary` records its changes in: `MemoryJournal`, or `SqliteJournal` to keep them."""

    epoch: str

    @property
    def seq(self) -> int: ...

    @property
    def floor(self) -> int: ...

    def record(self, kind: str, key: str, platform: str) -> None: ...

    def since(self, after: int, kinds: tuple[str, ...], platform: str | None) -> list[tuple[str, str]]: ...


class MemoryJournal:
    """A journal kept in memory, of the last `keep` changes."""

    def __init__(self, keep: int = 10000) -> None:
        self.epoch = secrets.token_hex(4)
        self.keep = keep
        self.events: list[tuple[int, str, str, str]] = []  # (position, kind, key, platform)
        self.seq = 0
        self.floor = 0

    def record(self, kind: str, key: str, platform: str) -> None:
        self.seq += 1
        self.events.append((self.seq, kind, key, platform))
        if len(self.events) > self.keep:
            dropped = self.events[: len(self.events) - self.keep]
            self.events = self.events[len(dropped) :]
            self.floor = dropped[-1][0]

    def since(self, after: int, kinds: tuple[str, ...], platform: str | None) -> list[tuple[str, str]]:
        return [
            (kind, key)
            for n, kind, key, p in self.events
            if n > after and kind in kinds and (platform is None or p == platform)
        ]


class MemoryLibrary:
    """A Library held in memory, with its journal. Files are served from
    their path, or from memory when given as bytes.

        lib = MemoryLibrary(base="/api/lantern")
        lib.add_app_file("games/frost.nsp", platform="switch", title_id="0100ABCD00010000", …)
    """

    def __init__(
        self,
        *,
        base: str = "/api/lantern",
        families: Iterable[str] = LIBRARY_FAMILIES,
        journal: bool | ChangeLog = True,
        deltas: tuple[int, int] | None = None,
    ) -> None:
        """`deltas`: (min, max), the sizes in bytes of the files cut into chunks for differential updates
        (SPEC.md § 22; `DELTAS_MIN` and `DELTAS_MAX` are the reference server's); each app and package of such a
        size carries `chunks`, and the family `deltas` is offered. None: no file is cut."""
        self.base = base.rstrip("/")
        self.deltas = deltas
        self.families = frozenset(families) | ({"deltas"} if deltas is not None else frozenset())
        self._indexes: dict[str, bytes] = {}
        self._apps: dict[str, App] = {}
        self._titles: dict[tuple[str, str], Title] = {}
        self._homebrew: dict[tuple[str, str], Homebrew] = {}
        self._cheats: dict[str, CheatSet] = {}
        self._files: dict[str, FileRef] = {}
        self._cheat_files: dict[str, FileRef] = {}
        self._media: dict[str, FileRef] = {}
        self._sections: dict[str, Section] = {}
        self._journal: ChangeLog | None = (
            journal if not isinstance(journal, bool) else (MemoryJournal() if journal else None)
        )
        self._lock = threading.RLock()
        self._listeners: list[Callable[[LibraryChange], object]] = []

    def subscribe(self, listener: Callable[[LibraryChange], object]) -> None:
        """Calls `listener` with each change of the library (LanternApp sends the event `library` of it,
        SPEC.md § 18.2)."""
        self._listeners.append(listener)

    def _changed(self, change: LibraryChange) -> None:
        for listener in list(self._listeners):
            listener(change)

    # Adding and removing.

    def file_url(self, file_id: str) -> str:
        return f"{self.base}/v1/files/{file_id}"

    def add_file(self, file: FileRef) -> str:
        """Serve a file under a new, unguessable id; its URL (SPEC.md § 6.6)."""
        file_id = "f_" + secrets.token_urlsafe(12)
        with self._lock:
            self._files[file_id] = file
        return self.file_url(file_id)

    def _served(self, platform: str, what: str) -> None:
        if not served(platform):
            raise ValueError(f"{what}: nothing is served of platform {platform}, which installs nothing (Annex A.7)")

    def _cut(self, file: FileRef) -> ChunksRef | None:
        """The `chunks` of a file this library cuts (SPEC.md § 22.1), its index kept; None for a file it does not."""
        if self.deltas is None or not self.deltas[0] <= file.size <= self.deltas[1] or cdc.size_for(file.size) is None:
            return None
        raw = cut_before(file)
        with self._lock:
            self._indexes[file.sha256] = raw
        return ChunksRef.from_json(cdc.ref(f"{self.base}/v1/chunks/sha256/{file.sha256}", raw))

    def chunk_index(self, sha256: str) -> bytes | None:
        with self._lock:
            return self._indexes.get(sha256)

    def add_app(self, app: App, file: FileRef | None = None) -> App:
        """Serve an app (its `file` URL one of this library's when `file` is given)."""
        self._served(app.platform, f"app {app.id}")
        if file is not None:
            if (file.size, file.sha256) != (app.size, app.sha256):
                raise ValueError(f"app {app.id}: its size and sha256 are not its file's")
            app.file = self.add_file(file)
            if app.chunks is None:
                app.chunks = self._cut(file)
        problems = schema.definition("app", app.to_json())
        if problems:
            raise ValueError(f"app {app.id}: " + "; ".join(problems[:3]))
        with self._lock:
            self._apps[app.id] = app
            if self._journal is not None:
                self._journal.record("added", app.id, app.platform)
            self._changed(LibraryChange("apps", app.platform, app.title_id))
        return app

    def add_app_file(
        self,
        path: str | Path | None = None,
        *,
        data: bytes | None = None,
        platform: str,
        title_id: str,
        app_id: str,
        type: str,
        version_code: int,
        name: str,
        format: str,
        version_name: str | None = None,
        added: str | None = None,
        mirrors: Sequence[str] = (),
        requires: Sequence[str] = (),
        includes: Sequence[tuple[str, int]] = (),
    ) -> App:
        """An app from a file (hashed now) or bytes, given its identity (SPEC.md § 6.1), and the other
        addresses of its exact bytes, `mirrors` (§ 19.2: HTTPS, or HTTP at a private network's address).

        `requires`: the tokens a device must provide to use the package (at most 8, a-z, 0-9 and -, listed once
        each), `includes`: the (app_id, version_code) of the versions it contains (at most 16). The same game may
        be added several times, as variants: the same app_id and version_code, another format or requires."""
        tokens = list(dict.fromkeys(requires))
        if len(mirrors) > MIRRORS_LIMIT or not all(mirror_ok(m) for m in mirrors):
            raise ValueError(f"mirrors: {MIRRORS_LIMIT} at most, HTTPS or HTTP on a private network (SPEC.md § 19.2)")
        if (path is None) == (data is None):
            raise ValueError("a path or data")
        file = FileRef.of(path) if path is not None else FileRef.of_bytes(data or b"")
        app = App(
            id="a_" + secrets.token_urlsafe(9),
            platform=platform,
            title_id=title_id,
            app_id=app_id,
            type=type,
            version_code=version_code,
            version_name=version_name,
            name=name,
            size=file.size,
            format=format,
            sha256=file.sha256,
            added=added or now(),
            file="",
            mirrors=[Mirror(url=m) for m in mirrors] or None,
            requires=tokens or None,
            includes=[AppIncludes(app_id=a, version_code=v) for a, v in includes] or None,
        )
        return self.add_app(app, file)

    def remove_app(self, app_id: str) -> None:
        with self._lock:
            app = self._apps.pop(app_id, None)
            if app is not None and self._journal is not None:
                self._journal.record("removed", app_id, app.platform)
            if app is not None:
                live = {a.sha256 for a in self._apps.values()} | {
                    p.sha256 for e in self._homebrew.values() for p in [e.package, *(e.packages or [])]
                }
                self._indexes = {k: v for k, v in self._indexes.items() if k in live}
                self._changed(LibraryChange("apps", app.platform, app.title_id))

    def add_title(self, title: Title) -> Title:
        self._served(title.platform, f"title {title.title_id}")
        title.schema = None
        problems = schema.definition("title", title.to_json())
        if problems:
            raise ValueError(f"title {title.platform}/{title.title_id}: " + "; ".join(problems[:3]))
        with self._lock:
            self._titles[(title.platform, title.title_id)] = title
            if self._journal is not None:
                self._journal.record("title", f"{title.platform}/{title.title_id}", title.platform)
            self._changed(LibraryChange("titles", title.platform, title.title_id))
        return title

    def remove_title(self, platform: str, title_id: str) -> None:
        with self._lock:
            if self._titles.pop((platform, title_id), None) is not None:
                if self._journal is not None:
                    self._journal.record("title", f"{platform}/{title_id}", platform)
                self._changed(LibraryChange("titles", platform, title_id))

    def add_homebrew(self, entry: Homebrew, files: dict[str, FileRef] | None = None) -> Homebrew:
        """Serve a homebrew entry. `files` maps each package's `file` to the
        file it serves, which is checked against the package and given a
        URL of this library. Refused (ValueError) when check_homebrew() finds
        a reason, or a file is not its package's."""
        self._served(entry.platform, f"homebrew {entry.id}")
        for p in [entry.package, *(entry.packages or [])]:
            file = (files or {}).get(p.file)
            if file is not None:
                if (file.size, file.sha256) != (p.size, p.sha256):
                    raise ValueError(f"homebrew {entry.id}: {p.file} is not its package's file")
                p.file = self.add_file(file)
                if p.chunks is None:
                    p.chunks = self._cut(file)
        entry.schema = None
        problems = check_homebrew(entry)
        if problems:
            raise ValueError(f"homebrew {entry.platform}/{entry.id}: " + "; ".join(problems[:3]))
        with self._lock:
            self._homebrew[(entry.platform, entry.id)] = entry
            self._changed(LibraryChange("homebrew", entry.platform, ratings=tuple(entry.ratings or ())))
        return entry

    def add_cheat(
        self,
        *,
        platform: str,
        title_id: str,
        text: str,
        source: str,
        build_id: str | None = None,
        note: str | None = None,
        updated: str | None = None,
    ) -> CheatSet:
        """A cheat set from its text (SPEC.md § 10)."""
        return self._put_cheat(
            "cs_" + secrets.token_urlsafe(9),
            platform=platform,
            title_id=title_id,
            text=text,
            source=source,
            build_id=build_id,
            note=note,
            updated=updated or now(),
        )

    def _put_cheat(
        self,
        cheat_id: str,
        *,
        platform: str,
        title_id: str,
        text: str,
        source: str,
        build_id: str | None,
        note: str | None,
        updated: str,
    ) -> CheatSet:
        self._served(platform, "cheat set")
        data = text.encode()
        if len(data) > CHEAT_SET:
            raise ValueError(f"a cheat set is {CHEAT_SET} bytes at most")
        file = FileRef.of_bytes(data, "text/plain; charset=utf-8")
        cheat = CheatSet(
            id=cheat_id,
            platform=platform,
            title_id=title_id,
            build_id=build_id,
            source=source,
            note=note,
            updated=updated,
            size=file.size,
            sha256=file.sha256,
        )
        problems = schema.definition("cheat_set", cheat.to_json())
        if problems:
            raise ValueError("cheat set: " + "; ".join(problems[:3]))
        with self._lock:
            self._cheats[cheat.id] = cheat
            self._cheat_files[cheat.id] = file
            self._changed(LibraryChange("cheats", cheat.platform, cheat.title_id))
        return cheat

    def write_cheat(
        self,
        *,
        platform: str,
        title_id: str,
        build_id: str | None,
        source: str,
        note: str | None,
        text: str,
        replacing: str | None = None,
    ) -> CheatSet:
        """A set written by a client (SPEC.md § 10): new, or replacing the set of that id."""
        cheat_id = replacing or "cs_" + secrets.token_urlsafe(9)
        return self._put_cheat(
            cheat_id,
            platform=platform,
            title_id=title_id,
            text=text,
            source=source,
            build_id=build_id,
            note=note,
            updated=now(),
        )

    def delete_cheat(self, cheat_id: str) -> bool:
        with self._lock:
            cheat = self._cheats.pop(cheat_id, None)
            self._cheat_files.pop(cheat_id, None)
            if cheat is not None:
                self._changed(LibraryChange("cheats", cheat.platform, cheat.title_id))
            return cheat is not None

    def add_section(self, section_id: str, title: str, apps: Sequence[str]) -> Section:
        """A shelf the server curates (SPEC.md § 6.5): its id, its title, the ids of its apps in order.
        Adding one of an id that exists replaces it."""
        section = Section(id=section_id, title=title, apps=list(apps))
        problems = schema.validate("sections", {"schema": 1, "sections": [section.to_json()]})
        if problems:
            raise ValueError(f"section {section_id}: " + "; ".join(problems[:3]))
        with self._lock:
            self._sections[section_id] = section
        return section

    def remove_section(self, section_id: str) -> None:
        with self._lock:
            self._sections.pop(section_id, None)

    # Library.

    def apps(self) -> list[App]:
        with self._lock:
            return list(self._apps.values())

    def titles(self, languages: Sequence[str]) -> list[Title]:
        with self._lock:
            return list(self._titles.values())

    def homebrew(self, languages: Sequence[str]) -> list[Homebrew]:
        with self._lock:
            return list(self._homebrew.values())

    def cheats(self) -> list[CheatSet]:
        with self._lock:
            return list(self._cheats.values())

    def sections(self, languages: Sequence[str]) -> list[Section]:
        with self._lock:
            return list(self._sections.values())

    def file(self, file_id: str) -> FileRef | None:
        with self._lock:
            return self._files.get(file_id)

    def cheat_file(self, cheat_id: str) -> FileRef | None:
        with self._lock:
            return self._cheat_files.get(cheat_id)

    def media(self, name: str) -> FileRef | None:
        with self._lock:
            return self._media.get(name)

    def add_media(self, image: FileRef, extension: str) -> str:
        """Serve an image on this library's origin; returns its name, `<sha256>.<extension>`: the `url` of
        a title's image is `<base>/v1/media/<name>`, with `sha256` set (SPEC.md § 7.1)."""
        if image.content_type not in _IMAGE_TYPES.values() or _IMAGE_TYPES.get(extension) != image.content_type:
            raise ValueError("an image is a png, jpg, webp or gif, its extension saying which")
        name = f"{image.sha256}.{extension}"
        with self._lock:
            self._media[name] = image
        return name

    def journal(self) -> Journal | None:
        return self if self._journal is not None else None

    # Journal.

    @property
    def epoch(self) -> str:
        return self._journal.epoch if self._journal is not None else ""

    def position(self) -> int:
        return self._journal.seq if self._journal is not None else 0

    def oldest(self) -> int:
        return self._journal.floor if self._journal is not None else 0

    def app_changes(self, after: int, platform: str | None) -> tuple[list[App], list[str]]:
        with self._lock:
            events = self._journal.since(after, ("added", "removed"), platform) if self._journal else []
            added = list(dict.fromkeys(k for kind, k in events if kind == "added" and k in self._apps))
            removed = sorted({k for kind, k in events if kind == "removed" and k not in self._apps})
            return [self._apps[a] for a in added], removed

    def title_changes(
        self, after: int, platform: str | None, languages: Sequence[str]
    ) -> tuple[list[Title], list[RemovedTitle]]:
        with self._lock:
            keys = sorted({k for _, k in (self._journal.since(after, ("title",), platform) if self._journal else [])})
            changed, removed = [], []
            for key in keys:
                p, _, tid = key.partition("/")
                if (p, tid) in self._titles:
                    changed.append(self._titles[(p, tid)])
                else:
                    removed.append(RemovedTitle(platform=p, title_id=tid))
            return changed, removed


def make_package(
    data: bytes, fmt: str, *, platform: str, homebrew_id: str, file_name: str = "", arch: list[str] | None = None
) -> tuple[Package, FileRef]:
    """A homebrew's package from its file's bytes, and the file to serve:
    an archive's manifest read from it, a single file's path given by the
    profile (Annex A), none for a format the platform's installer installs
    (whose manifest is empty). Only an archive carries `manifest`.
    Its `file` is a placeholder that MemoryLibrary.add_homebrew() replaces:
    pass {package.file: file} as its `files`."""
    ref = FileRef.of_bytes(data)
    placeholder = f"sha256:{ref.sha256}"
    if fmt == "zip":
        manifest = zip_manifest(data)
        return Package(
            format="zip",
            file=placeholder,
            size=ref.size,
            sha256=ref.sha256,
            manifest_sha256=hb.manifest_sha256(manifest),
            manifest=manifest,
            arch=arch,
        ), ref
    prof = profile(platform)
    path = prof.single_file_path(fmt, homebrew_id, file_name) if prof is not None else None
    entries = [ManifestEntry(path=path, size=ref.size, sha256=ref.sha256)] if path is not None else []
    return Package(
        format=fmt,
        file=placeholder,
        size=ref.size,
        sha256=ref.sha256,
        manifest_sha256=hb.manifest_sha256(entries),
        path=path,
        arch=arch,
    ), ref
