#!/usr/bin/env python3
"""Reads and writes the SQLite files of the server stores, with the Python library's own stores, for the
TypeScript library's test that the same file opens on both sides (test/integration/sqlite-cross.test.ts).

    python3 test/fixtures/sqlite_cross.py read  accounts|journal|requests|sync PATH
    python3 test/fixtures/sqlite_cross.py write accounts|journal|requests|sync PATH

`read` prints one JSON document of what the store holds; `write` fills the file with the data the TypeScript
test expects to read. Every name, key and game in it is fictional.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPOSITORY / "python" / "src"))

from lantern._generated.models import RatingCap  # noqa: E402
from lantern.server.sqlite_accounts import SqliteAccounts  # noqa: E402
from lantern.server.sqlite_journal import SqliteJournal  # noqa: E402
from lantern.server.sqlite_requests import SqliteRequests  # noqa: E402
from lantern.server.sqlite_sync import SqliteSync  # noqa: E402
from lantern.server.title_requests import StoredRequest  # noqa: E402
from lantern.sync import Item  # noqa: E402

KEY = bytes([107]) * 32
LATER = "2099-01-01T00:00:00Z"
NOW = datetime(2026, 11, 7, 12, 0, tzinfo=UTC)


def cap(value: RatingCap | None) -> object:
    return None if value is None else value.to_json()


def read_accounts(path: str) -> object:
    with SqliteAccounts(path) as accounts:
        return {
            "users": [
                {"name": u.name, "scopes": list(u.scopes), "state": u.state, "rating_cap": cap(u.rating_cap)}
                for u in accounts.users()
            ],
            "devices": [
                {
                    "id": d.id,
                    "user": d.user,
                    "device": d.device,
                    "scopes": list(d.scopes),
                    "key": None if d.key is None else d.key.hex(),
                    "rating_cap": cap(d.rating_cap),
                    "suspended": d.suspended,
                    "token_hash": d.token_hash,
                }
                for d in accounts.devices()
            ],
            "invitations": [
                {"user": i.user, "scopes": list(i.scopes), "devices": i.devices, "rating_cap": cap(i.rating_cap), "note": i.note}
                for i in accounts.invitations()
            ],
        }


def write_accounts(path: str) -> None:
    with SqliteAccounts(path) as accounts:
        accounts.create_user("lea", ["saves", "library"])
        accounts.update_user("lea", rating_cap=RatingCap(age=7, unrated="hide"))
        accounts.create_user("ada", ["library"], "frozen")
        accounts.issue("lea", "console", ["library", "saves"], key=KEY, rating_cap=RatingCap(age=12))
        _, other = accounts.issue("ada", "tablet", ["library"])
        accounts.update_device(other.id, suspended=True, device="tablet 2")
        accounts.create_invitation("lea", ["library"], LATER, 2, rating_cap=RatingCap(age=10), note="for Noor")


def read_journal(path: str) -> object:
    with SqliteJournal(path) as journal:
        return {
            "seq": journal.seq,
            "floor": journal.floor,
            "changes": journal.since(0, ("added", "title"), None),
            "switch": journal.since(0, ("added", "title"), "switch"),
        }


def write_journal(path: str) -> None:
    with SqliteJournal(path, keep=10) as journal:
        journal.record("added", "a1", "switch")
        journal.record("title", "switch/0100", "switch")
        journal.record("added", "a2", "ps5")


def read_requests(path: str) -> object:
    with SqliteRequests(path) as store:
        return [r.to_json() | {"user": r.user} for r in store.requests()]


def write_requests(path: str) -> None:
    with SqliteRequests(path) as store:
        store.add(StoredRequest("r1", "lea", "switch", "0100000000000001", "open", "2026-11-07T11:00:00Z", name="Frostline"))
        store.add(StoredRequest("r2", "ada", "ps5", "CUSA00001", "open", "2026-11-07T11:30:00Z"))
        store.set_status("r2", "declined", reason="not this year", updated="2026-11-07T11:45:00Z")


def read_sync(path: str) -> object:
    with SqliteSync(path) as store:
        generation, collections = store.overview("mira")
        _, rev, items = store.read("mira", "wishes", None)
        return {
            "generation": generation,
            "collections": {k: list(v) for k, v in collections.items() if v != (0, 0)},
            "rev": rev,
            "items": [{"key": i.key, "value": i.value, "updated": i.updated, "rev": i.rev} for i in items],
        }


def write_sync(path: str) -> None:
    with SqliteSync(path) as store:
        generation, _ = store.overview("mira")
        store.merge(
            "mira",
            "wishes",
            generation,
            [Item("a", "2026-11-07T11:00:00.000Z", {"x": [1, 2]}), Item("b", "2026-11-07T11:00:00.000Z", 1)],
            if_match=None,
            now=NOW,
            skew=300,
        )


READ = {"accounts": read_accounts, "journal": read_journal, "requests": read_requests, "sync": read_sync}
WRITE = {"accounts": write_accounts, "journal": write_journal, "requests": write_requests, "sync": write_sync}

if __name__ == "__main__":
    action, kind, path = sys.argv[1:4]
    if action == "read":
        print(json.dumps(READ[kind](path)))
    else:
        WRITE[kind](path)
