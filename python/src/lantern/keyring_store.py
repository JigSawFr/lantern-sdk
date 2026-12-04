"""A `ServerStore` in the system's keyring (SPEC.md § 5.4, L-5.4-5: a device key is kept where the system protects
keys, when it has such a place): the Keychain of macOS, the Credential Manager of Windows, the Secret Service of
Linux desktops, through the `keyring` package (`pip install "lantern-protocol[keyring]"`; the core needs none).

    from lantern.keyring_store import KeyringServerStore
    store = KeyringServerStore()                      # service "lantern-protocol"
    client = lantern.LanternClient.pair(link, "My console", ["library"], store=store)

Each server is one entry (its record as JSON, token and device key included, `schema` 1); an entry of the same
service named `index` lists their uids, since a keyring cannot list its entries. The `schema` rule of the other
stores holds: an entry of a newer schema reads as absent and is never written over (NewerOnDisk), and the keys this
version does not know are kept when it writes again. A headless machine without a backend makes `keyring` raise
`KeyringError`; it is raised from here as `StoreUnavailable`, and nothing falls back to a file silently.
"""

from __future__ import annotations

import importlib
import json
import threading
from typing import Any, Protocol

from lantern._base import SCHEMA, JSONObject, JSONValue, LanternError
from lantern.pinning import ServerRecord
from lantern.store import NewerOnDisk

__all__ = ["KeyringServerStore", "StoreUnavailable"]

SERVICE = "lantern-protocol"
INDEX = "index"
PREFIX = "server:"


class StoreUnavailable(LanternError):
    """The system has no keyring to keep the servers in (a headless machine, a locked or missing backend)."""


class Keyring(Protocol):
    """What this store needs of the `keyring` module (a test gives a fake one)."""

    def get_password(self, service: str, username: str) -> str | None: ...

    def set_password(self, service: str, username: str, password: str) -> None: ...

    def delete_password(self, service: str, username: str) -> None: ...


def _module() -> Any:
    try:
        return importlib.import_module("keyring")
    except ImportError as e:
        raise StoreUnavailable('the keyring is not installed: pip install "lantern-protocol[keyring]"') from e


class KeyringServerStore:
    """The servers a client paired with, in the system's keyring. `keyring`: the module to use (the `keyring`
    package by default); `service`: the name the entries are kept under."""

    def __init__(self, *, service: str = SERVICE, keyring: Keyring | None = None) -> None:
        self.service = service
        self._keyring: Keyring = keyring if keyring is not None else _module()
        self._lock = threading.Lock()

    def _get(self, name: str) -> JSONObject | None:
        try:
            text = self._keyring.get_password(self.service, name)
        except Exception as e:
            raise StoreUnavailable(f"the keyring does not answer: {e}") from e
        if not text:
            return None
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        if not isinstance(doc, dict) or not isinstance(doc.get("schema"), int) or doc["schema"] > SCHEMA:
            return None  # unreadable, or a newer schema: read as absent
        return doc

    def _put(self, name: str, doc: JSONObject) -> None:
        try:
            raw = self._keyring.get_password(self.service, name)
            current = json.loads(raw) if raw else None
        except ValueError:
            current = None
        except Exception as e:
            raise StoreUnavailable(f"the keyring does not answer: {e}") from e
        if isinstance(current, dict):
            schema = current.get("schema")
            if isinstance(schema, int) and schema > SCHEMA:
                raise NewerOnDisk(f"keyring entry {name!r}: schema {schema}, newer than {SCHEMA}: left as it is")
            doc = {**{k: v for k, v in current.items() if k not in doc}, **doc}
        doc.setdefault("schema", SCHEMA)
        try:
            self._keyring.set_password(self.service, name, json.dumps(doc, separators=(",", ":")))
        except Exception as e:
            raise StoreUnavailable(f"the keyring refused the entry: {e}") from e

    def _uids(self) -> list[str]:
        index = self._get(INDEX)
        uids = index.get("uids") if index else None
        return [u for u in uids if isinstance(u, str)] if isinstance(uids, list) else []

    def server(self, uid: str) -> ServerRecord | None:
        with self._lock:
            doc = self._get(PREFIX + uid)
        record = ServerRecord.from_json(doc.get("server") if doc else None)
        return record if record is not None and record.uid == uid else None

    def servers(self) -> list[ServerRecord]:
        with self._lock:
            docs = [self._get(PREFIX + uid) for uid in self._uids()]
        found = [ServerRecord.from_json(d.get("server") if d else None) for d in docs]
        return [r for r in found if r is not None]

    def save(self, record: ServerRecord) -> None:
        value: JSONValue = record.to_json()
        with self._lock:
            self._put(PREFIX + record.uid, {"schema": SCHEMA, "server": value})
            uids = self._uids()
            if record.uid not in uids:
                self._put(INDEX, {"schema": SCHEMA, "uids": [*uids, record.uid]})

    def forget(self, uid: str) -> None:
        with self._lock:
            uids = self._uids()
            if uid in uids:
                self._put(INDEX, {"schema": SCHEMA, "uids": [u for u in uids if u != uid]})
            try:
                self._keyring.delete_password(self.service, PREFIX + uid)
            except Exception as e:
                if type(e).__name__ != "PasswordDeleteError":
                    raise StoreUnavailable(f"the keyring refused to forget the entry: {e}") from e
