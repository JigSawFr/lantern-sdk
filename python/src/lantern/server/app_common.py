"""What the routes of `LanternApp` share: its constants, its route table and a few helpers."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from typing import TypeVar

from lantern import ed25519, ratings
from lantern._generated.models import (
    CheatSet,
    RatingCap,
)
from lantern.digest import digest_sha256, sha256_hex
from lantern.server.http import (
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    caching_headers,
    not_found,
)
from lantern.server.library import Account

#: The scope each family needs (SPEC.md § 4.2); pairing needs none.
SCOPE_OF = {
    "library": "library",
    "titles": "library",
    "changes": "library",
    "homebrew": "library",
    "sections": "library",
    "cheats": "cheats",
    "cheats.write": "cheats.write",
    "saves": "saves",
    "encrypted_saves": "saves",
    "requests": "requests",
    "admin": "admin",
    "peers": "library",
    "deltas": "library",
    "sync": "sync.read",
    "sync.write": "sync.write",
}
#: How long an invitation may live (SPEC.md § 5.5), and how many may wait at once.
INVITATION_DAYS = 30
INVITATIONS_LIMIT = 1000
APP_SORTS = ("name", "added", "release")
#: Browsers (SPEC.md § 2.5): what a preflight may ask for, and what a page may read of an answer.
CORS_METHODS = "GET, HEAD, POST, PUT, PATCH, DELETE"
CORS_HEADERS = (
    "Authorization",
    "Content-Type",
    "Content-Digest",
    "Signature",
    "Signature-Input",
    "Accept-Schema",
    "Lantern-Platform",
    "Lantern-Save-Kind",
    "Lantern-Save-Slot",
    "Lantern-Game-Version",
    "Lantern-Profile",
    "Lantern-Note",
    "Lantern-Save-Encryption",
    "Upload-Offset",
    "If-Match",
    "If-None-Match",
    "If-Range",
    "Range",
    "Last-Event-ID",
)
CORS_EXPOSED = (
    "Date",
    "ETag",
    "Content-Range",
    "Accept-Ranges",
    "Repr-Digest",
    "Retry-After",
    "WWW-Authenticate",
    "Accept-Signature",
    "Upload-Offset",
    "Upload-Length",
    "Lantern-Chunk-Size",
    "Allow",
    "Deprecation",
    "Sunset",
    "Link",
)
CORS_MAX_AGE = 600
#: What an address names by a SHA-256 never changes (SPEC.md § 14, L-14-5).
IMMUTABLE = "max-age=31536000, immutable"
#: The shortest `max-age` of Strict-Transport-Security (SPEC.md § 2, L-2-11): six months.
HSTS_MIN = 15552000
#: An origin as a browser writes it: a scheme, a host and a port, without a path.
ORIGIN = re.compile(r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?\Z|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?\Z")
#: A cheat set's document: its text (1 MiB at most), escaped in JSON.
CHEAT_BODY = 3 << 20
#: A cheat set's source (SPEC.md § 10): a name of 1 to 64 letters, digits, spaces and . ' ( ) -.
CHEAT_SOURCE = re.compile(r"^[^\W_](?:[^\W_]|[ .'()-]){0,63}(?<! )\Z")
#: A line of a cheat set in Atmosphère's or Luma3DS's format: a [name], a {master}, or hex words (Annex A).
CHEAT_LINE = re.compile(r"^\s*(?:(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)\s*)?\Z")
CHEAT_HEX_FORMATS = ("atmosphere", "gateshark")
#: A key id of lantern-save-e2e-1 (SPEC.md § 9.4).
KEY_ID = re.compile(r"^[0-9a-f]{16}\Z")
T = TypeVar("T")
#: The families that keep an account's own data: never offered without a token.
ACCOUNT_FAMILIES = ("admin", "sync", "sync.write", "saves", "encrypted_saves", "requests")
Handler = Callable[[ServerRequest, Account, Sequence[str]], ServerResponse]


@dataclass(frozen=True)
class Route:
    pattern: tuple[str, ...]
    methods: tuple[str, ...]
    family: str
    handler: str


ROUTES = (
    Route(("apps",), ("GET", "HEAD"), "library", "apps"),
    Route(("apps", "missing"), ("POST",), "library", "missing"),
    Route(("files", "{}"), ("GET", "HEAD"), "library", "file"),
    Route(("changes",), ("GET", "HEAD"), "changes", "changes"),  # with wait, a long poll: family events
    Route(("events",), ("GET",), "events", "events"),
    Route(("grants", "sha256", "{}"), ("GET", "HEAD"), "peers", "grant"),
    Route(("chunks", "sha256", "{}"), ("GET", "HEAD"), "deltas", "chunk_index"),
    Route(("sync",), ("GET", "HEAD"), "sync", "sync_overview"),
    Route(("sync",), ("DELETE",), "sync.write", "sync_erase"),
    Route(("sync", "{}"), ("GET", "HEAD"), "sync", "sync_read"),
    Route(("sync", "{}"), ("PATCH", "DELETE"), "sync.write", "sync_write"),
    Route(("media", "{}"), ("GET", "HEAD"), "titles", "media"),
    Route(("titles",), ("GET", "HEAD"), "titles", "titles"),
    Route(("titles", "changes"), ("GET", "HEAD"), "titles", "title_changes"),
    Route(("titles", "{}"), ("GET", "HEAD"), "titles", "title"),
    Route(("homebrew",), ("GET", "HEAD"), "homebrew", "homebrew_list"),
    Route(("homebrew", "updates"), ("POST",), "homebrew", "homebrew_updates"),
    Route(("homebrew", "{}"), ("GET", "HEAD"), "homebrew", "homebrew_entry"),
    Route(("sections",), ("GET", "HEAD"), "sections", "sections"),
    Route(("cheats",), ("GET", "HEAD"), "cheats", "cheats"),
    Route(("cheats",), ("POST",), "cheats.write", "cheat_post"),
    Route(("cheats", "{}"), ("GET", "HEAD"), "cheats", "cheat_text"),
    Route(("cheats", "{}"), ("PUT", "DELETE"), "cheats.write", "cheat_write"),
    Route(("saves",), ("GET", "HEAD"), "saves", "saves"),
    Route(("saves", "{}"), ("POST",), "saves", "save_post"),
    Route(("saves", "{}", "uploads"), ("POST",), "saves", "upload_open"),
    Route(("saves", "{}", "{}"), ("GET", "HEAD", "DELETE"), "saves", "save_one"),
    Route(("uploads", "{}"), ("HEAD", "PATCH", "DELETE"), "saves", "upload"),
    Route(("requests",), ("GET", "HEAD", "POST"), "requests", "requests"),
    Route(("requests", "{}"), ("DELETE",), "requests", "request_delete"),
    Route(("pairing",), ("POST",), "pairing", "pair_start"),
    Route(("pairing", "{}"), ("GET",), "pairing", "pair_poll"),
    Route(("admin", "users"), ("GET", "HEAD", "POST"), "admin", "admin_users"),
    Route(("admin", "users", "{}"), ("PATCH", "DELETE"), "admin", "admin_user"),
    Route(("admin", "devices"), ("GET", "HEAD"), "admin", "admin_devices"),
    Route(("admin", "devices", "{}"), ("DELETE",), "admin", "admin_device"),
    Route(("admin", "pairings"), ("GET", "HEAD"), "admin", "admin_pairings"),
    Route(("admin", "pairings", "{}"), ("POST",), "admin", "admin_pairing"),
    Route(("admin", "requests"), ("GET", "HEAD"), "admin", "admin_requests"),
    Route(("admin", "requests", "{}"), ("POST",), "admin", "admin_request"),
    Route(("admin", "invitations"), ("GET", "HEAD", "POST"), "admin", "admin_invitations"),
    Route(("admin", "invitations", "{}"), ("DELETE",), "admin", "admin_invitation"),
)


def _epoch(text: str | None) -> int | None:
    if not text:
        return None
    try:
        return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def _ordinal(text: str | None) -> int | None:
    if not text:
        return None
    try:
        return date.fromisoformat(text).toordinal()
    except ValueError:
        return None


def _cheat_key(c: CheatSet) -> tuple[str, str, str | None, str | None]:
    """What makes a cheat set the same as another (SPEC.md § 10): its platform, title, build and source."""
    return (c.platform, c.title_id, c.build_id, c.source)


def _no_content(request: ServerRequest) -> ServerResponse:
    headers = caching_headers(request)
    return ServerResponse(204, headers)


def _cap(cap: RatingCap | None) -> RatingCap | None:
    if cap is None:
        return None
    problem = ratings.cap_problem(cap)
    if problem:
        raise bad_request(problem + " (SPEC.md § 5.6).")
    return cap


def _device_key(alg: str, public_key: str) -> bytes:
    """A device's public key from a pairing request (SPEC.md § 5.4): 400 unless it is an Ed25519 key that
    decodes canonically and is not of small order (L-5.4-12)."""
    try:
        public = base64.b64decode(public_key, validate=True)
    except (binascii.Error, ValueError):
        public = b""
    if alg != "ed25519" or not ed25519.is_public_key(public):
        raise bad_request("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.")
    return public


def check_content_digest(request: ServerRequest) -> None:
    """A body against its Content-Digest (RFC 9530): 400 when it is not one this server reads, 422
    `digest_mismatch` when the body does not match it."""
    header = request.header("Content-Digest")
    if header is None:
        return
    announced = digest_sha256(header)
    if announced is None:
        raise bad_request("Content-Digest gives no sha-256 this server reads.")
    if announced != sha256_hex(request.body):
        raise ProblemError(
            422, "digest_mismatch", "The body does not match its Content-Digest.", title="Digest mismatch"
        )


def _one(found: list[T], what: str) -> T:
    """The one item found by id; 400 when several platforms have it (SPEC.md § 4.3)."""
    if not found:
        raise not_found(f"No such {what} on this server.")
    if len(found) > 1:
        raise bad_request("Several platforms have it: name one (Lantern-Platform).")
    return found[0]
