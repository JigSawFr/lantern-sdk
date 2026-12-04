"""Events kept in a SQLite file shared by the processes of a server (SPEC.md § 18): what `EventHub` is, for a server
that runs as several processes (workers of a WSGI or ASGI server) over one library.

    hub = SqliteEventHub("/var/lib/shelf/events.db")
    app = LanternApp(library, accounts=accounts, secret=SECRET, events=hub)    # the same in each process

An event emitted by one process is read by the streams and long polls of all of them: the positions are the
file's, the `epoch` stays the same for the life of the file (so an event id given by one process holds for another,
and across a restart), and a process waiting for an event looks at the file every `poll` seconds. Only the last
`keep` events are kept; `floor` is the position below which they are gone. An open stream stays with the process
that answers it, and `stop()` ends only that process's streams. The processes give the same `secret` to LanternApp,
or one's `since` tokens are refused by the others.

The change journal (`SqliteJournal`) is another thing: it answers `/v1/changes` for the library's own changes, and
holds neither the events of requests, saves, pairings and sync, nor a wake for a stream.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from collections.abc import Callable, Sequence

from lantern._base import JSONObject
from lantern._generated.models import Rating
from lantern.server._sqlite import SqliteFile, StoreSchemaError
from lantern.server.events import EventHub, LibraryChange, Recorded

__all__ = ["SCHEMA", "EventsSchemaError", "SqliteEventHub"]

#: The schema this version writes (SQLite's `user_version`).
SCHEMA = 1

EventsSchemaError = StoreSchemaError

_TABLES = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    id TEXT NOT NULL,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    scope TEXT,
    user TEXT,
    platform TEXT,
    title_id TEXT,
    changes TEXT NOT NULL
)
"""


def _changes(changes: Sequence[LibraryChange]) -> str:
    return json.dumps(
        [
            {
                "family": c.family,
                "platform": c.platform,
                "title_id": c.title_id,
                "ratings": None
                if c.ratings is None
                else [{"system": r.system, "rating": r.rating, "extra": r.extra} for r in c.ratings],
            }
            for c in changes
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )


def _library_changes(text: str) -> tuple[LibraryChange, ...]:
    return tuple(
        LibraryChange(
            c["family"],
            c["platform"],
            c.get("title_id"),
            None
            if c.get("ratings") is None
            else tuple(
                Rating(system=r["system"], rating=r["rating"], extra=r.get("extra") or {}) for r in c["ratings"]
            ),
        )
        for c in json.loads(text)
    )


class SqliteEventHub(EventHub):
    """The same hub as `EventHub` (`epoch`, `seq`, `floor`, `emit`, `after`, `wait`, the streams' slots), in a SQLite
    file the processes of a server share."""

    def __init__(self, path: str | os.PathLike[str], keep: int = 10000, poll: float = 0.2) -> None:
        if keep < 1:
            raise ValueError("keep is 1 or more")
        if poll <= 0:
            raise ValueError("poll is above 0")
        self.keep, self.poll = keep, poll
        self._file = SqliteFile(path, what="events", schema=SCHEMA, tables=_TABLES, sentinel="meta")
        with self._file.transaction() as db:
            db.execute("INSERT OR IGNORE INTO meta VALUES ('epoch', ?)", (secrets.token_hex(4),))
            db.execute("INSERT OR IGNORE INTO meta VALUES ('seq', '0')")
            db.execute("INSERT OR IGNORE INTO meta VALUES ('floor', '0')")
            self.epoch = str(db.execute("SELECT value FROM meta WHERE key = 'epoch'").fetchone()[0])
        self._open_streams()

    def _meta(self, key: str) -> int:
        with self._file.lock:
            return int(self._file.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()[0])

    @property
    def seq(self) -> int:
        return self._meta("seq")

    @property
    def floor(self) -> int:
        return self._meta("floor")

    def emit(
        self,
        event: str,
        data: JSONObject,
        token_of: Callable[[int], str],
        *,
        scope: str | None = None,
        user: str | None = None,
        platform: str | None = None,
        title_id: str | None = None,
        changes: Sequence[LibraryChange] = (),
    ) -> Recorded:
        with self._file.transaction() as db:
            seq = int(db.execute("SELECT value FROM meta WHERE key = 'seq'").fetchone()[0]) + 1
            found = Recorded(seq, token_of(seq), event, data, scope, user, platform, title_id, tuple(changes))
            db.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    found.id,
                    event,
                    json.dumps(data, ensure_ascii=False, separators=(",", ":")),
                    scope,
                    user,
                    platform,
                    title_id,
                    _changes(changes),
                ),
            )
            db.execute("UPDATE meta SET value = ? WHERE key = 'seq'", (str(seq),))
            if seq > self.keep:
                cut = seq - self.keep
                db.execute("DELETE FROM events WHERE position <= ?", (cut,))
                db.execute("UPDATE meta SET value = ? WHERE key = 'floor'", (str(cut),))
        self.wake()
        return found

    def after(self, seq: int) -> list[Recorded]:
        with self._file.lock:
            rows = self._file.db.execute(
                "SELECT position, id, event, data, scope, user, platform, title_id, changes "
                "FROM events WHERE position > ? ORDER BY position",
                (seq,),
            ).fetchall()
        return [
            Recorded(int(r[0]), r[1], r[2], json.loads(r[3]), r[4], r[5], r[6], r[7], _library_changes(r[8]))
            for r in rows
        ]

    def wait(self, seq: int, timeout: float) -> None:
        """Waits at most `timeout` seconds for an event after `seq` (of this process, at once; of another,
        within `poll`), or a wake."""
        end = time.monotonic() + timeout
        with self.changed:
            while self.seq <= seq and not self.stopping.is_set():
                left = end - time.monotonic()
                if left <= 0:
                    return
                self.changed.wait(min(left, self.poll))

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> SqliteEventHub:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
