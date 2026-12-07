"""Audit B, slice B1 (Python): unreadable files are not written over, secrets are drawn once across processes,
codes and numbers are ASCII, the forwarded address is the whole header, IPv4 in IPv6 is an IPv4 address."""

from __future__ import annotations

import multiprocessing
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from lantern import pinning, store
from lantern import signatures as sig
from lantern.errors import _seconds
from lantern.grants import is_private
from lantern.http import is_loopback
from lantern.server.accounts import MemoryAccounts, typed_code
from lantern.server.pairing import PairingDesk
from lantern.server.proxies import TrustedProxies
from lantern.server.secrets_file import SecretsFile
from lantern.server.sqlite_accounts import SqliteAccounts


# PY-1: a file that cannot be read is not the same as no file.
@pytest.mark.parametrize("content", ["not json", "[1]", '{"no": "schema"}', ""])
def test_an_unreadable_file_is_never_written_over(tmp_path: Path, content: str) -> None:
    path = tmp_path / "state.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(store.NewerOnDisk):
        store.save_document(path, {"schema": 1, "pins": {}})
    assert path.read_text(encoding="utf-8") == content


def test_pins_in_an_unreadable_file_are_not_taken_for_none(tmp_path: Path) -> None:
    path = tmp_path / "pins.json"
    path.write_text("{corrupt", encoding="utf-8")
    pins = pinning.FileKeyPins(path)
    with pytest.raises(store.NewerOnDisk):
        pins.pinned("switch", "org.example.frostline")
    with pytest.raises(store.NewerOnDisk):
        pins.pin("switch", "org.example.frostline", "k")
    assert path.read_text(encoding="utf-8") == "{corrupt"


def test_servers_in_an_unreadable_file_are_not_taken_for_none(tmp_path: Path) -> None:
    path = tmp_path / "servers.json"
    path.write_text("{corrupt", encoding="utf-8")
    servers = pinning.FileServerStore(path)
    with pytest.raises(store.NewerOnDisk):
        servers.servers()
    assert path.read_text(encoding="utf-8") == "{corrupt"


def test_an_absent_file_is_still_absent(tmp_path: Path) -> None:
    assert pinning.FileKeyPins(tmp_path / "none.json").pinned("switch", "x") is None
    assert pinning.FileServerStore(tmp_path / "none2.json").servers() == []


# PY-2: two processes drawing the same secret get the same bytes.
def _draw(path: str, queue: multiprocessing.Queue) -> None:  # type: ignore[type-arg]
    queue.put(SecretsFile(path).get("cursor").hex())


@pytest.mark.skipif(os.name == "nt", reason="posix locks")
def test_two_workers_draw_one_secret(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    for round_ in range(5):
        path = str(tmp_path / f"secrets{round_}.json")
        queue = ctx.Queue()
        procs = [ctx.Process(target=_draw, args=(path, queue)) for _ in range(6)]
        for p in procs:
            p.start()
        got = {queue.get(timeout=20) for _ in procs}
        for p in procs:
            p.join()
        assert len(got) == 1
        assert SecretsFile(path).get("cursor").hex() in got


# PY-3: a code with a non-ASCII character is a wrong code, not a 500.
@pytest.mark.parametrize("make", [lambda p: MemoryAccounts(), lambda p: SqliteAccounts(p / "a.db")])
def test_redeeming_a_non_ascii_code_is_a_miss(tmp_path: Path, make: object) -> None:
    accounts = make(tmp_path)  # type: ignore[operator]
    assert accounts.redeem("é") is None
    assert accounts.redeem("\u017f\u017f\u017f\u017f-\u017f\u017f\u017f\u017f") is None


def test_the_pairing_desk_does_not_fold_long_s() -> None:
    assert typed_code("\u017f") != typed_code("s")
    assert typed_code(" ab-cd ") == "ABCD"
    desk = PairingDesk(MemoryAccounts())
    assert desk.by_code("é") is None


# PY-4: numbers are ASCII digits, and few enough for int().
def test_an_endless_or_odd_number_is_not_a_crash() -> None:
    assert _seconds("²") is None
    assert _seconds("9" * 5000) is None
    assert _seconds("30") == 30


def test_a_range_of_thousands_of_digits_is_ignored() -> None:
    from lantern.server.files import parse_range

    assert parse_range("bytes=" + "1" * 5000 + "-", 100) is None
    assert parse_range("bytes=٣-", 100) is None  # an Arabic-Indic digit
    assert parse_range("bytes=2-5", 100) == (2, 5)


def test_the_client_reads_odd_lengths_as_unknown() -> None:
    from lantern.client.core import _upload_state
    from lantern.errors import UnexpectedResponse

    assert _upload_state(200, {"Upload-Offset": "5", "Upload-Length": "9" * 5000}).length is None  # type: ignore[arg-type]
    with pytest.raises(UnexpectedResponse):
        _upload_state(200, {"Upload-Offset": "²"})  # type: ignore[arg-type]
    with pytest.raises(UnexpectedResponse):
        _upload_state(200, {"Upload-Offset": "9" * 5000})  # type: ignore[arg-type]


# PY-5: the adapters read every X-Forwarded-For line.
def test_the_adapters_join_the_forwarded_lines() -> None:
    flask = pytest.importorskip("flask")
    from lantern.server.flask import init_app
    from test_hardening import lantern

    seen: list[str] = []
    app = lantern()
    real = app.handle

    def handle(request: object) -> object:
        seen.append(request.remote)  # type: ignore[attr-defined]
        return real(request)  # type: ignore[arg-type]

    app.handle = handle  # type: ignore[method-assign,assignment]
    flask_app = flask.Flask("t")
    init_app(flask_app, app, trusted_proxies=["127.0.0.0/8"])
    with flask_app.test_client() as c:
        c.get(
            "/.well-known/lantern",
            headers=[("X-Forwarded-For", "203.0.113.9"), ("X-Forwarded-For", "198.51.100.4")],
            environ_base={"REMOTE_ADDR": "127.0.0.1"},
        )
    assert seen == ["198.51.100.4"]
    app.shutdown()


def test_fastapi_joins_the_forwarded_lines() -> None:
    starlette = pytest.importorskip("starlette.datastructures")
    from lantern.server.fastapi import _remote

    class Req:
        client = starlette.Address("127.0.0.1", 1)
        headers = starlette.Headers(raw=[(b"x-forwarded-for", b"203.0.113.9"), (b"x-forwarded-for", b"198.51.100.4")])

    assert _remote(Req(), TrustedProxies(["127.0.0.0/8"])) == "198.51.100.4"  # type: ignore[arg-type]


# PY-6: ::ffff:192.168.1.5 is 192.168.1.5.
@pytest.mark.parametrize("host", ["::ffff:192.168.1.5", "::ffff:10.0.0.2", "::ffff:127.0.0.1", "[::ffff:172.16.0.1]"])
def test_an_ipv4_mapped_address_is_private_as_its_ipv4(host: str) -> None:
    assert is_private(host)


def test_an_ipv4_mapped_public_address_is_not_private() -> None:
    assert not is_private("::ffff:198.51.100.4")


def test_an_ipv4_mapped_loopback_is_loopback() -> None:
    assert is_loopback("::ffff:127.0.0.1")
    assert not is_loopback("::ffff:198.51.100.4")


# Nonces: one key, or one network, cannot fill the cache for everyone.
def _fill(
    cache: sig.NonceCache, count: int, *, key: str | Callable[[int], str] = "a" * 43, group: str | None = None
) -> int:
    """How many nonces were taken before the cache said full (count when it never did)."""
    for i in range(count):
        try:
            cache.take(key(i) if callable(key) else key, f"n{i}", group)
        except sig.NonceCacheFull:
            return i
    return count


def test_one_key_cannot_fill_the_nonce_cache() -> None:
    cache = sig.NonceCache(keep=100, limit=100, clock=lambda: 0.0)
    assert 0 < _fill(cache, 100) < 100
    assert cache.take("b" * 43, "n-other")  # another key still gets in


def test_one_network_cannot_fill_the_nonce_cache() -> None:
    cache = sig.NonceCache(keep=100, limit=100, clock=lambda: 0.0)
    assert 0 < _fill(cache, 100, key=lambda i: f"{i:043d}", group="2001:db8:0:1::") < 100
    assert cache.take("z" * 43, "n", group="2001:db8:0:2::")


def test_the_quotas_free_with_the_nonces() -> None:
    now = [0.0]
    cache = sig.NonceCache(keep=10, limit=100, clock=lambda: now[0])
    assert _fill(cache, 100) < 100
    now[0] = 11.0
    assert cache.take("a" * 43, "again")


def test_the_forwarded_group_is_a_slash_64() -> None:
    from lantern.signatures import address_group

    assert address_group("2001:db8:0:1:aaaa:bbbb:cccc:dddd") == address_group("2001:db8:0:1::1")
    assert address_group("2001:db8:0:1::1") != address_group("2001:db8:0:2::1")
    assert address_group("192.0.2.7") == "192.0.2.7"
    assert address_group("::ffff:192.0.2.7") == "192.0.2.7"
    assert address_group("not an address") == "not an address"


# PAR-1 (Python side): a link at the SQLite file's name is not followed.
@pytest.mark.skipif(os.name == "nt", reason="symbolic links")
def test_a_link_at_the_sqlite_name_is_refused(tmp_path: Path) -> None:
    from lantern.server import SqliteSync

    target = tmp_path / "elsewhere.db"
    target.write_bytes(b"")
    link = tmp_path / "accounts.db"
    link.symlink_to(target)
    with pytest.raises(OSError, match="link"):
        SqliteAccounts(link)
    dangling = tmp_path / "sync.db"
    dangling.symlink_to(tmp_path / "planted.db")
    with pytest.raises(OSError, match="link"):
        SqliteSync(dangling)
    assert not (tmp_path / "planted.db").exists()
