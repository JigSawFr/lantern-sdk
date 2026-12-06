"""Audit A15: identifiers end at the end of the string, a cheat line is read in linear time, numbers are ASCII."""

from __future__ import annotations

import time

import pytest

from lantern import peer
from lantern.chunks import _HEX
from lantern.http import Headers
from lantern.profiles import title_id_ok
from lantern.server.accounts import ACCOUNT_NAME
from lantern.server.app_common import CHEAT_LINE, CHEAT_SOURCE, KEY_ID, ORIGIN
from lantern.server.http import ServerResponse
from lantern.server.saves import SAVE_ID, SLOT, UPLOAD_ID
from lantern.vocabulary import PLATFORM, SHA256, WORD, decimal_text


@pytest.mark.parametrize(
    ("pattern", "good"),
    [
        (PLATFORM, "switch"),
        (WORD, "word"),
        (SHA256, "a" * 64),
        (_HEX, "a" * 64),
        (ACCOUNT_NAME, "lea"),
        (SLOT, "slot-1"),
        (SAVE_ID, "s_abc"),
        (UPLOAD_ID, "u_abc"),
        (KEY_ID, "0123456789abcdef"),
        (CHEAT_SOURCE, "Lea"),
        (ORIGIN, "https://example.org"),
    ],
)
def test_an_identifier_does_not_take_a_trailing_newline(pattern: object, good: str) -> None:
    assert pattern.match(good)  # type: ignore[attr-defined]
    assert not pattern.match(good + "\n")  # type: ignore[attr-defined]


def test_a_title_id_does_not_take_a_trailing_newline() -> None:
    assert title_id_ok("switch", "0100ABCD00010000")
    assert not title_id_ok("switch", "0100ABCD00010000\n")


def test_a_line_of_spaces_then_a_letter_is_refused_in_linear_time() -> None:
    line = " " * 200_000 + "x"
    start = time.perf_counter()
    assert CHEAT_LINE.match(line) is None
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("line", ["", "   ", "[Cheat name]", "{Master}  ", "04000000 00000000 12345678", "  [a]  "])
def test_a_cheat_line_still_matches(line: str) -> None:
    assert CHEAT_LINE.match(line)


@pytest.mark.parametrize("line", ["x", "[a] x", "0400000", "04000000 zz", "[a][b]"])
def test_a_cheat_line_still_refuses(line: str) -> None:
    assert CHEAT_LINE.match(line) is None


@pytest.mark.parametrize("text", ["²", "٣", "", "-1", "1 ", "9" * 19, "1.5"])
def test_decimal_text_refuses_what_is_not_a_short_ascii_number(text: str) -> None:
    assert not decimal_text(text)


@pytest.mark.parametrize("text", ["0", "42", "9" * 18])
def test_decimal_text_takes_a_short_ascii_number(text: str) -> None:
    assert decimal_text(text)


def test_a_download_cut_before_its_body_starts_frees_its_slot() -> None:
    freed: list[int] = []
    sent = peer._Releasing(ServerResponse(200, Headers(), b"x"), lambda: freed.append(1))
    sent.release()
    sent.release()
    assert freed == [1]
    list(sent.iter_body())
    assert freed == [1]


# A15-h: the rest of the Python audit.


def test_relative_refuses_a_newline_and_what_hides_after_it() -> None:
    from lantern.static import RELATIVE

    assert RELATIVE.match("a/b.txt")
    for bad in ("a\n../b", "a\n..", "a/..\nb", "..\n", "a\n"[:-1] + "/../x"):
        assert not RELATIVE.match(bad), bad


def test_origin_refuses_a_url_the_parsers_read_differently() -> None:
    from lantern.http import origin, plain_http_allowed

    assert not plain_http_allowed("http://evil.example\\@127.0.0.1/")
    assert not plain_http_allowed("http://127.0.0.1\\@evil.example/")
    for bad in ("https://a\nb/", "https://a b/", "https://a\x00b/"):
        with pytest.raises(ValueError):
            origin(bad)
    assert origin("https://Example.org/x") == ("https", "example.org", 443)


def test_dnssd_advertisements_are_bounded() -> None:
    from lantern.discovery import from_txt, peer_from_txt

    ok = {b"uid": b"u" * 64, b"path": b"/lantern", b"v": b"1"}
    assert from_txt("192.168.1.2", 8443, ok, "n") is not None
    assert from_txt("192.168.1.2", 8443, {**ok, b"uid": b"u" * 65}, "n") is None
    for path in (b"/a/../b", b"/..", b"/a%2e%2e/b", b"/a%2fb"):
        assert from_txt("192.168.1.2", 8443, {**ok, b"path": path}, "n") is None
    peer = {b"servers": b"abc", b"path": b"/p", b"v": b"1", b"tls": b"0"}
    assert peer_from_txt("192.168.1.2", 8443, peer, "n") is not None
    assert peer_from_txt("192.168.1.2", 8443, {**peer, b"path": b"/../x"}, "n") is None


def test_gather_stops_at_a_maximum_of_replies(monkeypatch: pytest.MonkeyPatch) -> None:
    import select as select_module

    from lantern import discovery

    class Sock:
        n = 0

        def setsockopt(self, *a: object) -> None: ...
        def sendto(self, *a: object) -> None: ...
        def close(self) -> None: ...

        def recvfrom(self, n: int) -> tuple[bytes, tuple[str, int]]:
            self.n += 1
            return b"x", (f"10.0.{self.n // 256}.{self.n % 256}", 1)

    monkeypatch.setattr(select_module, "select", lambda r, w, x, t: (r, [], []))
    got = discovery._gather(
        b"q",
        ["10.0.0.255"],
        port=1,
        timeout=5.0,
        socket_factory=Sock,  # type: ignore[arg-type]
        read=lambda d, a: a,
    )
    assert len(got) == discovery.MAX_REPLIES


def test_a_grant_is_not_sent_to_a_public_peer() -> None:
    from types import SimpleNamespace

    from lantern.client.shared import peer_sources
    from lantern.discovery import FoundPeer

    def peer(address: str) -> FoundPeer:
        return FoundPeer(address, 8443, "/p", True, "u", "n", 1, ("s",))

    file = SimpleNamespace(sha256="a" * 64)
    grant = SimpleNamespace(grant="G")
    got = peer_sources(file, [peer("203.0.113.9"), peer("192.168.1.9")], grant)  # type: ignore[arg-type]
    assert [s.url for s in got] == [peer("192.168.1.9").blob_url("a" * 64)]
