"""The server toolkit's limits and durability: what a hostile or merely busy client must not be able to
exhaust, and what a crash must not lose. Each test names the finding it closes."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from demo import DEMO_KEY, DEMO_TOKEN, build_library, demo_accounts, make_lantern
from lantern import signatures as sig
from lantern import store
from lantern.http import Headers
from lantern.server import FileSaveStore, LanternApp, SaveLimits, ServerRequest, ServerResponse, SqliteSync
from lantern.server.pairing import Limiter
from test_server import BASE
from test_server_auth import HOST
from test_server_auth import call as signed
from test_server_auth import doc as document

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
TITLE = "0500ABCDEF120000"


def lantern(**options: Any) -> LanternApp:
    return make_lantern(build_library(), accounts=demo_accounts(), **options)


def open_upload(app: LanternApp, data: bytes, *, status: int = 201) -> dict[str, Any]:
    opened = signed(
        app, "POST", f"{BASE}/saves/{TITLE}/uploads", token=DEMO_TOKEN, key=DEMO_KEY, Lantern_Platform="switch",
        body={"schema": 1, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
    )  # fmt: skip
    assert opened.status == status, opened.body
    out: dict[str, Any] = document(opened)
    return out


def patch(app: LanternApp, address: str, offset: int, data: bytes) -> ServerResponse:
    path = address[address.index("/api") :] if "/api" in address else address
    headers = Headers(
        {
            "Host": HOST,
            "Authorization": f"Bearer {DEMO_TOKEN}",
            "Content-Type": "application/offset+octet-stream",
            "Upload-Offset": str(offset),
        }
    )
    sig.sign_request(DEMO_KEY, "PATCH", f"https://{HOST}{path}", headers, data or None)
    return app.handle(ServerRequest("PATCH", path, {}, headers, data, scheme="https", target=path, remote="192.0.2.7"))


# A finished upload's SHA-256 is computed outside the saves' lock (A6: it held every other save request).


def test_the_digest_of_a_finished_upload_is_not_computed_under_the_saves_lock() -> None:
    app = lantern()
    try:
        data = b"PK\x03\x04" + bytes(range(256)) * 8
        upload = open_upload(app, data)
        free: list[bool] = []
        store_ = app.saves
        assert store_ is not None
        real = store_.upload_digest

        def watched(upload_id: str) -> tuple[str, bytes]:
            def probe() -> None:
                got = app._saves_lock.acquire(timeout=2)
                free.append(got)
                if got:
                    app._saves_lock.release()

            t = threading.Thread(target=probe)
            t.start()
            t.join()
            return real(upload_id)

        store_.upload_digest = watched  # type: ignore[method-assign]
        done = patch(app, upload["upload"], 0, data)
        assert done.status == 201, done.body
        assert free == [True]
    finally:
        app.shutdown()


def test_a_finished_upload_abandoned_meanwhile_is_gone_not_a_crash() -> None:
    app = lantern()
    try:
        data = b"PK\x03\x04" + bytes(64)
        upload = open_upload(app, data)
        store_ = app.saves
        assert store_ is not None
        real = store_.upload_digest

        def abandoned(upload_id: str) -> tuple[str, bytes]:
            store_.abandon(upload_id)  # the owner's DELETE, between the last chunk and its digest
            return real(upload_id)

        store_.upload_digest = abandoned  # type: ignore[method-assign]
        done = patch(app, upload["upload"], 0, data)
        assert done.status == 404, done.body
    finally:
        app.shutdown()


# Uploads open at once per account are capped (A6, T2: nothing bounded the disk they could take).


def test_the_open_uploads_of_an_account_are_capped() -> None:
    app = lantern(save_limits=SaveLimits(uploads=2))
    try:
        first = open_upload(app, b"a" * 10)
        open_upload(app, b"b" * 10)
        refused = signed(
            app, "POST", f"{BASE}/saves/{TITLE}/uploads", token=DEMO_TOKEN, key=DEMO_KEY, Lantern_Platform="switch",
            body={"schema": 1, "size": 10, "sha256": "0" * 64},
        )  # fmt: skip
        assert refused.status == 429
        assert document(refused)["code"] == "slow_down"
        assert "Retry-After" in refused.headers
        gone = signed(app, "DELETE", first["upload"], token=DEMO_TOKEN, key=DEMO_KEY)
        assert gone.status == 204
        open_upload(app, b"c" * 10)
    finally:
        app.shutdown()


def test_the_expired_uploads_do_not_count_against_the_cap(tmp_path: Path) -> None:
    app = lantern(save_limits=SaveLimits(uploads=1), saves=FileSaveStore(tmp_path / "saves"))
    try:
        open_upload(app, b"a" * 10)
        store_ = app.saves
        assert store_ is not None
        for s in store_.uploads():  # it expired
            raw = store_._sessions()[s.id]  # type: ignore[attr-defined]
            raw["expires"] = (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        open_upload(app, b"b" * 10)
    finally:
        app.shutdown()


def test_the_cap_is_at_least_one() -> None:
    with pytest.raises(ValueError):
        SaveLimits(uploads=0)


# The limiter's table is bounded (A6, T4: it grew with the addresses and was swept whole on each call).


def test_the_limiter_forgets_the_oldest_addresses_past_its_cap() -> None:
    now = [0.0]
    limiter = Limiter(2, 60.0, clock=lambda: now[0], keys=100)
    for i in range(1000):
        limiter.hit(f"198.51.100.{i}")
        now[0] += 0.001
    assert len(limiter) <= 100
    limiter.hit("203.0.113.9")
    limiter.hit("203.0.113.9")
    assert limiter.wait("203.0.113.9") > 0  # still limits an address it keeps


def test_the_limiter_does_not_sweep_its_table_on_every_call() -> None:
    now = [0.0]
    limiter = Limiter(1, 60.0, clock=lambda: now[0], keys=50_000)
    for i in range(5000):
        limiter.hit(f"k{i}")
    start = time.perf_counter()
    for i in range(2000):
        limiter.wait(f"k{i % 5000}")
    assert time.perf_counter() - start < 1.0


# SQLite: the WAL's usual setting, and a read that does not take the write lock (A6).


def test_a_file_has_synchronous_normal(tmp_path: Path) -> None:
    from lantern.server._sqlite import SqliteFile

    f = SqliteFile(tmp_path / "x.db", what="test", schema=1, tables="CREATE TABLE t (a)", sentinel="t")
    try:
        assert f.db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert f.db.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
    finally:
        f.close()


def test_a_sync_read_does_not_wait_for_a_writer(tmp_path: Path) -> None:
    path = tmp_path / "sync.db"
    sync = SqliteSync(path)
    try:
        sync.overview("mira")  # the account and its collections exist
        other = sqlite3.connect(path, isolation_level=None)
        other.execute("BEGIN IMMEDIATE")  # another writer holds the write lock
        try:
            result: list[Any] = []
            t = threading.Thread(target=lambda: result.append(sync.read("mira", "wishes", None)))
            t.start()
            t.join(2)
            assert not t.is_alive(), "the read waited for the writer"
            assert result and result[0][1] == 0
        finally:
            other.execute("ROLLBACK")
            other.close()
    finally:
        sync.close()


# Files are synced before they replace the old ones (A6, T5).


@pytest.fixture
def fsyncs(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []
    real = os.fsync

    def counting(fd: int) -> None:
        calls.append(fd)
        real(fd)

    monkeypatch.setattr(os, "fsync", counting)
    return calls


def test_a_document_is_synced_before_it_replaces_the_old_one(tmp_path: Path, fsyncs: list[int]) -> None:
    store.save_document(tmp_path / "doc.json", {"schema": 1, "a": 1})
    assert fsyncs


def test_the_saves_index_and_archives_are_synced(tmp_path: Path, fsyncs: list[int]) -> None:
    app = lantern(saves=FileSaveStore(tmp_path / "saves"))
    try:
        data = b"PK\x03\x04" + bytes(32)
        open_upload(app, data)
        assert fsyncs  # the index naming the new upload
        before = len(fsyncs)
        upload = open_upload(app, data)
        done = patch(app, upload["upload"], 0, data)
        assert done.status == 201, done.body
        assert len(fsyncs) > before
    finally:
        app.shutdown()


@posix_only
def test_a_secret_is_written_by_a_name_not_guessed(tmp_path: Path) -> None:
    from lantern.server import SecretsFile

    path = tmp_path / "secrets.json"
    decoy = tmp_path / "decoy"
    decoy.write_text("keep me")
    (tmp_path / "secrets.json.tmp").symlink_to(decoy)  # a planted name
    SecretsFile(path).get("k", 16)
    assert decoy.read_text() == "keep me"
    assert path.stat().st_mode & 0o777 == 0o600


# The address of a client behind a reverse proxy (A6, T4: the key was the socket's, the proxy's).


def test_the_forwarded_address_is_believed_only_from_a_trusted_proxy() -> None:
    from lantern.server.proxies import TrustedProxies

    trusted = TrustedProxies(["10.0.0.0/8", "::1"])
    assert trusted.client("10.1.2.3", "198.51.100.4") == "198.51.100.4"
    assert trusted.client("192.0.2.9", "198.51.100.4") == "192.0.2.9"  # not a proxy: its header is a client's
    assert trusted.client("10.1.2.3", None) == "10.1.2.3"
    assert TrustedProxies().client("10.1.2.3", "198.51.100.4") == "10.1.2.3"  # none named: none believed


def test_the_client_is_the_rightmost_address_no_trusted_proxy_owns() -> None:
    from lantern.server.proxies import TrustedProxies

    trusted = TrustedProxies(["10.0.0.0/8"])
    # a client may write anything on the left; what the proxies appended is on the right
    assert trusted.client("10.0.0.1", "203.0.113.200, 198.51.100.4, 10.0.0.2") == "198.51.100.4"
    assert trusted.client("10.0.0.1", "10.0.0.2, 10.0.0.3") == "10.0.0.1"
    assert trusted.client("10.0.0.1", "garbage") == "10.0.0.1"
    assert trusted.client("10.0.0.1", "198.51.100.4:5000") == "198.51.100.4"
    assert trusted.client("10.0.0.1", "[2001:db8::7]:443") == "2001:db8::7"
    assert trusted.client("::ffff:10.0.0.1", "198.51.100.4") == "198.51.100.4"  # IPv4 in IPv6


def test_the_adapters_key_a_client_by_its_forwarded_address() -> None:
    flask = pytest.importorskip("flask")

    from lantern.server.proxies import TrustedProxies

    seen: list[str] = []
    app = lantern()
    real = app.handle

    def handle(request: ServerRequest) -> ServerResponse:
        seen.append(request.remote)
        return real(request)

    app.handle = handle  # type: ignore[method-assign]
    from lantern.server.flask import init_app

    flask_app = flask.Flask("t")
    init_app(flask_app, app, trusted_proxies=["127.0.0.0/8"])
    with flask_app.test_client() as c:
        c.get(
            "/.well-known/lantern",
            headers={"X-Forwarded-For": "198.51.100.4"},
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
        )
        c.get(
            "/.well-known/lantern",
            headers={"X-Forwarded-For": "198.51.100.4"},
            environ_base={"REMOTE_ADDR": "192.0.2.50"},
        )
    assert seen == ["198.51.100.4", "192.0.2.50"]
    app.shutdown()
    assert TrustedProxies(["127.0.0.0/8"])


# A decrypted save is the user's plaintext (A6, A15: e2e.py).


@posix_only
def test_a_decrypted_archive_is_private_and_a_planted_part_file_is_not_followed(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from lantern import e2e

    key = e2e.SaveKey.generate()
    backup = tmp_path / "save.lne"
    backup.write_bytes(e2e.encrypt(key, b"PK\x03\x04 the player's save"))
    decoy = tmp_path / "decoy"
    decoy.write_text("keep me")
    (tmp_path / "back.zip.part").symlink_to(decoy)
    out = e2e.decrypt_file(key, backup, tmp_path / "back.zip")
    assert out.read_bytes() == b"PK\x03\x04 the player's save"
    assert out.stat().st_mode & 0o777 == 0o600
    assert decoy.read_text() == "keep me"
