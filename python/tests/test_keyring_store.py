"""KeyringServerStore: the servers a client paired with, in a system keyring (a fake one here)."""

from __future__ import annotations

import json

import pytest

from lantern.keyring_store import SERVICE, KeyringServerStore, StoreUnavailable
from lantern.pinning import ServerRecord
from lantern.store import NewerOnDisk


class PasswordDeleteError(Exception):
    """The error `keyring` raises for an entry that is not there."""


class FakeKeyring:
    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}
        self.broken = False

    def get_password(self, service: str, username: str) -> str | None:
        if self.broken:
            raise RuntimeError("no backend")
        return self.entries.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        if self.broken:
            raise RuntimeError("no backend")
        self.entries[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        if (service, username) not in self.entries:
            raise PasswordDeleteError("not found")
        del self.entries[(service, username)]


def record(uid: str = "11111111-2222-4333-8444-555555555555", **fields: object) -> ServerRecord:
    return ServerRecord(uid=uid, url="https://shelf.example.org/", token="et_secret", name="Shelf", **fields)  # type: ignore[arg-type]


def test_a_server_is_kept_listed_and_forgotten() -> None:
    ring = FakeKeyring()
    store = KeyringServerStore(keyring=ring)
    assert store.servers() == [] and store.server("x") is None
    first, second = record(key="c2VlZA==", bound=True), record("22222222-2222-4333-8444-555555555555")
    store.save(first)
    store.save(second)
    store.save(first)  # the same server again: one entry, one line of the index
    assert [r.uid for r in store.servers()] == [first.uid, second.uid]
    assert store.server(first.uid) == first and store.server(first.uid).key == "c2VlZA=="  # type: ignore[union-attr]
    assert {service for service, _ in ring.entries} == {SERVICE}
    store.forget(first.uid)
    store.forget(first.uid)  # already gone: no failure
    assert [r.uid for r in store.servers()] == [second.uid]
    assert store.server(first.uid) is None


def test_a_newer_schema_reads_as_absent_and_is_never_written_over() -> None:
    ring = FakeKeyring()
    store = KeyringServerStore(keyring=ring)
    uid = record().uid
    ring.entries[(SERVICE, f"server:{uid}")] = json.dumps({"schema": 2, "server": record().to_json()})
    assert store.server(uid) is None
    with pytest.raises(NewerOnDisk):
        store.save(record())
    assert json.loads(ring.entries[(SERVICE, f"server:{uid}")])["schema"] == 2


def test_unknown_keys_are_kept_and_junk_is_absent() -> None:
    ring = FakeKeyring()
    store = KeyringServerStore(keyring=ring)
    uid = record().uid
    ring.entries[(SERVICE, f"server:{uid}")] = json.dumps({"schema": 1, "server": record().to_json(), "later": [1]})
    store.save(record(spki="ab" * 32))
    kept = json.loads(ring.entries[(SERVICE, f"server:{uid}")])
    assert kept["later"] == [1] and kept["server"]["spki"] == "ab" * 32
    ring.entries[(SERVICE, f"server:{uid}")] = "not json"
    assert store.server(uid) is None
    ring.entries[(SERVICE, "index")] = json.dumps({"schema": 1, "uids": [uid, 7]})
    assert store.servers() == []


def test_a_keyring_that_fails_is_a_store_unavailable() -> None:
    ring = FakeKeyring()
    store = KeyringServerStore(keyring=ring)
    ring.broken = True
    for call in (lambda: store.server("x"), store.servers, lambda: store.save(record()), lambda: store.forget("x")):
        with pytest.raises(StoreUnavailable):
            call()


def test_the_package_missing_is_said(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "keyring", None)  # import raises ImportError
    with pytest.raises(StoreUnavailable, match="the keyring is not installed"):
        KeyringServerStore()
