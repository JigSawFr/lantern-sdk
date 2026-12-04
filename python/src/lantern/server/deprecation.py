"""Routes a server has deprecated (SPEC.md § 3.4): `Deprecation`, `Sunset` and `Link` on every answer of one.

    LanternApp(..., deprecated={"/v1/legacy-list": Deprecated(since=datetime(2026, 12, 1, tzinfo=UTC),
                                                              sunset=datetime(2027, 8, 1, tzinfo=UTC))})

The key is a path below the app's base (`/v1/...`): it covers that route and what lies under it. The text's duty is
to send `Deprecation` on every answer of a deprecated route (L-3.4-1), `Sunset` once the date is known (L-3.4-2),
and to go on answering until that date (L-3.4-3): the app does the first two, the server's author the third.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import format_datetime
from urllib.parse import urlsplit

from lantern.http import Headers

__all__ = ["Deprecated", "check_deprecated", "mark_deprecated"]


@dataclass(frozen=True)
class Deprecated:
    """A deprecation: since when (an aware datetime), until when it may be served (`sunset`, aware, not before
    `since`), and a page that says what replaces it (`link`, an https URL: `Link: <...>; rel="deprecation"`)."""

    since: datetime
    sunset: datetime | None = None
    link: str | None = None

    def __post_init__(self) -> None:
        if self.since.tzinfo is None or (self.sunset is not None and self.sunset.tzinfo is None):
            raise ValueError("since and sunset are aware datetimes (give a time zone)")
        if self.sunset is not None and self.sunset < self.since:
            raise ValueError("sunset is not before since")
        if self.link is not None and (urlsplit(self.link).scheme != "https" or not urlsplit(self.link).netloc):
            raise ValueError("link is an https URL")

    def headers(self) -> dict[str, str]:
        found = {"Deprecation": f"@{int(self.since.timestamp())}"}  # a Structured Fields date (RFC 9745)
        if self.sunset is not None:
            found["Sunset"] = format_datetime(self.sunset.astimezone(UTC), usegmt=True)  # an HTTP date (RFC 8594)
        if self.link is not None:
            found["Link"] = f'<{self.link}>; rel="deprecation"'
        return found


def check_deprecated(deprecated: dict[str, Deprecated]) -> dict[str, Deprecated]:
    """`deprecated` with its keys checked: paths below the base, `/v1/...`, without a trailing slash."""
    for key in deprecated:
        if not key.startswith("/v1") or key.endswith("/") or "?" in key or "#" in key:
            raise ValueError(f"deprecated: {key!r} is a path below the base such as /v1/apps, without a trailing /")
    return dict(deprecated)


def mark_deprecated(deprecated: dict[str, Deprecated], base: str, path: str, headers: Headers) -> None:
    """Puts the headers of the longest deprecation that covers `path` on `headers` (an existing `Link` is kept)."""
    if not deprecated or not path.startswith(base + "/"):
        return
    below = path[len(base) :]
    found = [k for k in deprecated if below == k or below.startswith(k + "/")]
    if not found:
        return
    for name, value in deprecated[max(found, key=len)].headers().items():
        if name == "Link" and (existing := headers.get("Link")):
            headers[name] = f"{existing}, {value}"
        else:
            headers[name] = value
