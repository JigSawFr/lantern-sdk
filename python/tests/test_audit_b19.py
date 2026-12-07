"""The audit's B19 slice: the durations a server dictates are bounded. A pairing code whose `interval` is
above the 60 seconds of SPEC.md § 5.2 is refused, and the `retry` of an event stream (the field, or a
shutdown's) is held within one second and five minutes, as the Go client does."""

import json

import pytest

from lantern import DocumentError
from lantern._generated.models import PairingCode
from lantern.client.auth import check_pairing_code
from lantern.client.streams import _State

ROOT = "https://lantern.example.org"


def code(interval: int) -> PairingCode:
    return PairingCode(
        schema=1,
        code="ABCD-EFGH",
        verify=f"{ROOT}/pair",
        verify_complete=f"{ROOT}/pair?code=ABCD-EFGH",
        poll="/v1/pairing/p_1",
        interval=interval,
        expires=600,
    )


def test_pairing_interval_is_one_to_sixty_seconds() -> None:
    check_pairing_code(code(60), ROOT)
    for bad in (0, 61, 2**31):
        with pytest.raises(DocumentError, match="interval"):
            check_pairing_code(code(bad), ROOT)


def retry_after(text: bytes) -> float:
    state = _State(None)
    state.take(text)
    state.dropped()
    return state.wait


def test_a_huge_retry_is_held_at_five_minutes() -> None:
    assert retry_after(b"retry: 999999999\n\n") == 300.0


def test_a_retry_of_zero_is_held_at_one_second() -> None:
    assert retry_after(b"retry: 0\n\n") == 1.0


def test_an_ordinary_retry_is_kept() -> None:
    assert retry_after(b"retry: 7000\n\n") == 7.0


def test_a_shutdowns_retry_is_held_at_five_minutes() -> None:
    state = _State(None)
    data = json.dumps({"schema": 1, "retry": 999999}).encode()
    assert state.take(b"id: s_1\nevent: shutdown\ndata: " + data + b"\n\n")
    assert state.wait == 300.0
