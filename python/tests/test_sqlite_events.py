"""SqliteEventHub keeps what EventHub does, and is one hub for the processes of a server."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from lantern._generated.models import Rating
from lantern.server import LanternApp, MemoryLibrary
from lantern.server.events import EventHub, LibraryChange
from lantern.server.sqlite_events import SqliteEventHub
from lantern.uid import new_uid


def token(seq: int) -> str:
    return f"t{seq}"


@pytest.fixture(params=["memory", "sqlite"])
def hub(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[EventHub]:
    if request.param == "memory":
        yield EventHub(keep=3)
    else:
        with SqliteEventHub(tmp_path / "events.db", keep=3) as h:
            yield h


def test_events_are_recorded_and_read_after_a_position(hub: EventHub) -> None:
    rating = Rating(system="esrb", rating="E")
    change = LibraryChange("titles", "switch", "0100", (rating,))
    hub.emit("request", {"schema": 1, "n": 1}, token, scope="requests", user="ann", platform="switch", title_id="0100")
    hub.emit("library", {"schema": 1}, token, scope="library", changes=[change])
    assert hub.seq == 2 and hub.floor == 0
    first, second = hub.after(0)
    assert (first.seq, first.id, first.event, first.data) == (1, "t1", "request", {"schema": 1, "n": 1})
    assert (first.scope, first.user, first.platform, first.title_id) == ("requests", "ann", "switch", "0100")
    assert second.changes == (change,)
    assert [e.seq for e in hub.after(1)] == [2]


def test_the_oldest_are_forgotten(hub: EventHub) -> None:
    for n in range(5):
        hub.emit("sync", {"n": n}, token, scope="sync.read")
    assert hub.seq == 5 and hub.floor == 2
    assert [e.seq for e in hub.after(0)] == [3, 4, 5]


def test_wait_returns_at_the_timeout_and_at_an_event(hub: EventHub) -> None:
    started = time.monotonic()
    hub.wait(0, 0.1)
    assert 0.05 <= time.monotonic() - started < 2
    threading.Timer(0.1, lambda: hub.emit("sync", {}, token)).start()
    started = time.monotonic()
    hub.wait(0, 5)
    assert time.monotonic() - started < 2 and hub.seq == 1


def test_streams_slots(hub: EventHub) -> None:
    assert hub.take_stream("k", 1) and not hub.take_stream("k", 1) and hub.streams == 1
    hub.release_stream("k")
    assert hub.streams == 0


def test_two_processes_share_one_hub(tmp_path: Path) -> None:
    """Two hubs on one file (as two processes have): an event of one is read, and waited for, by the other."""
    path = tmp_path / "events.db"
    with SqliteEventHub(path, poll=0.02) as one, SqliteEventHub(path, poll=0.02) as other:
        assert one.epoch == other.epoch
        threading.Timer(0.1, lambda: one.emit("request", {"a": 1}, token, scope="requests")).start()
        started = time.monotonic()
        other.wait(0, 5)
        assert time.monotonic() - started < 2
        assert other.seq == 1 and [e.data for e in other.after(0)] == [{"a": 1}]
        other.emit("save", {"b": 2}, token, scope="saves")
        assert [e.seq for e in one.after(1)] == [2]


def test_the_epoch_and_positions_survive_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    with SqliteEventHub(path) as first:
        first.emit("sync", {}, token)
        epoch = first.epoch
    with SqliteEventHub(path) as again:
        assert again.epoch == epoch and again.seq == 1
        again.emit("sync", {}, token)
        assert again.seq == 2


def test_a_file_of_a_newer_schema_is_left_as_it_is(tmp_path: Path) -> None:
    import sqlite3

    from lantern.server.sqlite_events import EventsSchemaError

    path = tmp_path / "events.db"
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(EventsSchemaError):
        SqliteEventHub(path)
    db = sqlite3.connect(path)
    assert db.execute("PRAGMA user_version").fetchone()[0] == 99
    db.close()


def test_an_app_takes_a_shared_hub_and_both_see_an_event(tmp_path: Path) -> None:
    path = tmp_path / "events.db"
    with SqliteEventHub(path) as a, SqliteEventHub(path) as b:
        one = LanternApp(MemoryLibrary(), uid=new_uid(), name="Shelf", events=a, secret=b"s" * 32)
        two = LanternApp(MemoryLibrary(), uid=new_uid(), name="Shelf", events=b, secret=b"s" * 32)
        assert one.hub is a and two.hub is b
        one.emit("request", {"schema": 1})
        assert two.hub.seq == 1 and two.hub.after(0)[0].event == "request"
