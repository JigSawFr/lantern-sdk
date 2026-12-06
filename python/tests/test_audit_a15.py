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
