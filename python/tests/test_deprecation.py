"""A server marks the routes it deprecates (SPEC.md § 3.4): Deprecation, Sunset and Link on every answer."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from demo import build_library, demo_accounts, make_lantern
from lantern.server import Deprecated, LanternApp
from test_server_auth import BASE, call

SINCE = datetime(2026, 12, 1, tzinfo=UTC)
SUNSET = datetime(2027, 8, 1, tzinfo=UTC)
LINK = "https://shelf.example.org/migrating"


def app(deprecated: dict[str, Deprecated] | None = None) -> LanternApp:
    return make_lantern(build_library(), accounts=demo_accounts(), deprecated=deprecated)


def test_a_deprecated_route_says_so_on_every_answer() -> None:
    server = app({"/v1/apps": Deprecated(SINCE, SUNSET, LINK)})
    answer = call(server, "GET", BASE + "/apps")
    assert answer.headers["Deprecation"] == f"@{int(SINCE.timestamp())}"
    assert answer.headers["Sunset"] == "Sun, 01 Aug 2027 00:00:00 GMT"
    assert answer.headers["Link"] == f'<{LINK}>; rel="deprecation"'
    # An error of the route carries it too (L-3.4-1: every response), and what lies under the route.
    missing = call(server, "GET", BASE + "/apps/0100NOPE00000000")
    assert "Deprecation" in missing.headers
    # Another route does not.
    assert "Deprecation" not in call(server, "GET", BASE + "/titles/0100AAAA00000000").headers
    assert "Deprecation" not in call(server, "GET", BASE).headers


def test_the_longest_match_wins() -> None:
    server = app({"/v1/apps": Deprecated(SINCE), "/v1/apps/0100ABCD00010000": Deprecated(SINCE, SUNSET, LINK)})
    assert "Sunset" not in call(server, "GET", BASE + "/apps").headers  # no date known yet (a SHOULD)
    assert "Sunset" in call(server, "GET", BASE + "/apps/0100ABCD00010000").headers


@pytest.mark.parametrize(
    "bad",
    [
        {"since": datetime(2026, 12, 1)},  # naive
        {"since": SINCE, "sunset": datetime(2027, 1, 1)},  # naive
        {"since": SUNSET, "sunset": SINCE},  # before
        {"since": SINCE, "link": "http://shelf.example.org/x"},  # not https
    ],
)
def test_a_bad_deprecation_is_refused(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        Deprecated(**bad)


@pytest.mark.parametrize("key", ["/apps", "/v1/apps/", "/v1/apps?x=1"])
def test_a_bad_route_is_refused(key: str) -> None:
    with pytest.raises(ValueError):
        app({key: Deprecated(SINCE)})
