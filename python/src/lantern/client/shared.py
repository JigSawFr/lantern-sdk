"""What the synchronous and the asynchronous clients decide the same way, without reading or writing
anything: which sources a file is asked of, the request sent to one, how an upload goes on, what a
failed delta says. Each client keeps the I/O (a thread for the async one) and calls these for the rest."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

from lantern._generated.models import App, Encryption, Grant, Handshake, Package, Upload, UploadRequest
from lantern.chunks import Piece, Refused
from lantern.client.core import RESUME_CHUNK, UploadState
from lantern.client.delta import DeltaReport, range_headers
from lantern.client.transport import Request
from lantern.discovery import FoundPeer
from lantern.errors import (
    DocumentError,
    InsecureTransport,
    IntegrityError,
    ProblemError,
    TransportError,
    UnexpectedResponse,
)
from lantern.grants import is_private, plain_http_to
from lantern.http import Headers
from lantern.limits import UPLOAD_CHUNK

# A source that fails with one of these is left for the next (L-19.1-3, L-22.3-4).
SOURCE_FAILURES = (IntegrityError, TransportError, UnexpectedResponse, DocumentError, ProblemError)

MAX_MIRRORS = 8
MAX_PEERS = 2


class Source(NamedTuple):
    """Where bytes are asked of. `peer` is False for a mirror, True for a peer and None for the server
    itself (which gets the client's credentials; a mirror or a peer gets none)."""

    url: str
    peer: bool | None
    headers: dict[str, str]


def mirror_sources(file: App | Package, mirrors: bool) -> list[Source]:
    """The mirrors of `file`, at most 8, plain HTTP only to a private network (L-19.2-1, L-19.4-6)."""
    if not mirrors:
        return []
    return [Source(m.url, False, {}) for m in (file.mirrors or [])[:MAX_MIRRORS] if plain_http_to(m.url)]


def peers_to_ask(hello: Handshake | None, peers: Sequence[FoundPeer]) -> list[FoundPeer]:
    """The peers that serve this server's library, at most 2 (L-19.5-2)."""
    return [p for p in peers if hello is None or hello.uid in p.servers][:MAX_PEERS]


def peer_sources(file: App | Package, chosen: Sequence[FoundPeer], grant: Grant | None) -> list[Source]:
    """The chosen peers with the grant asked for once, none when the server gave none (L-19.1-2)."""
    if grant is None:
        return []
    # A peer is on the LAN (§ 19.5): the grant is not sent to a public address an advertisement names.
    urls = [peer.blob_url(file.sha256) for peer in chosen if is_private(peer.address)]
    return [Source(url, True, {"Lantern-Grant": grant.grant}) for url in urls if plain_http_to(url)]


def side_request(user_agent: str, url: str, headers: dict[str, str], *, base: dict[str, str]) -> Request:
    """A bare GET to a mirror or a peer: no credential, no signature; `base` first, then `headers`."""
    if not plain_http_to(url):
        raise InsecureTransport(f"{url}: plain HTTP only to a private network's address (SPEC.md § 19.2)")
    h = Headers({"User-Agent": user_agent, **base})
    for k, v in headers.items():
        h[k] = v
    return Request("GET", url, h)


def range_request(user_agent: str, url: str, headers: dict[str, str], start: int, end: int) -> Request:
    """A bare GET of the bytes `start` to `end` of the file at a mirror or a peer."""
    return side_request(user_agent, url, headers, base=range_headers(start, end))


def whole_request(user_agent: str, url: str, headers: dict[str, str]) -> Request:
    """A bare GET of a whole file at a mirror or a peer, not compressed."""
    return side_request(user_agent, url, headers, base={"Accept": "*/*", "Accept-Encoding": "identity"})


def group_window(rest: Sequence[Piece]) -> tuple[int, int]:
    """The first and the last byte of the pieces `rest` holds."""
    return rest[0].offset, rest[-1].offset + rest[-1].length - 1


class Span:
    """The bytes of a range as they come: no more than asked for, no fewer at the end (L-22.3-3)."""

    def __init__(self, url: str, start: int, end: int) -> None:
        self.url, self.asked, self.got = url, end - start + 1, 0

    def add(self, chunk: bytes) -> None:
        self.got += len(chunk)
        if self.got > self.asked:
            raise Refused(f"{self.url}: more than the {self.asked} bytes asked for")

    def finish(self) -> None:
        if self.got != self.asked:
            raise Refused(f"{self.url}: {self.got} of the {self.asked} bytes asked for")


def part_path(dest: str | Path) -> Path:
    """`dest` + ".part", where a file is kept until it is whole and right."""
    target = Path(dest)
    return target.with_name(target.name + ".part")


def download_headers(offset: int) -> dict[str, str]:
    """The headers of a download from the server, with a Range when `offset` bytes are already there."""
    return {"Accept": "*/*"} | ({"Range": f"bytes={offset}-"} if offset else {})


def delta_skip_reason(file: App | Package) -> str:
    """Why a differential download is not tried (L-22.3-4): no index, else no seed."""
    return "the file has no chunk index" if file.chunks is None else "no seed"


def delta_failure(e: Exception) -> DeltaReport:
    """The report of a differential download that failed, before the whole file is read instead."""
    return DeltaReport(reason=f"{type(e).__name__}: {str(e)[:160]}")


def upload_request(
    size: int,
    sha256: str,
    *,
    kind: str | None,
    slot: str | None,
    game_version_code: int | None,
    profile: str | None,
    note: str | None,
    encryption: Encryption | None = None,
) -> UploadRequest:
    """The body that opens a resumable upload of a save (SPEC.md § 9.3)."""
    return UploadRequest(
        schema=1,
        size=size,
        sha256=sha256,
        kind=kind,
        slot=slot,
        game_version_code=game_version_code,
        profile=profile,
        note=note,
        encryption=encryption,
    )


def _chunk_size(chunk_size: int) -> int:
    if chunk_size < 1:
        raise UnexpectedResponse("upload: a chunk_size under 1")
    if chunk_size > UPLOAD_CHUNK:
        raise UnexpectedResponse(f"upload: a chunk_size over {UPLOAD_CHUNK} bytes")
    return chunk_size


def opened_upload(upload: Upload) -> tuple[str, int, int]:
    """The address, the chunk size and the offset of an upload just opened."""
    return upload.upload, _chunk_size(upload.chunk_size), upload.offset


def resumed_upload(state: UploadState) -> tuple[int, int]:
    """The offset and the chunk size of an upload HEAD answered for: its Lantern-Chunk-Size
    (L-9.3-3), else a megabyte."""
    return state.offset, _chunk_size(state.chunk_size or RESUME_CHUNK)


def next_offset(result: int, offset: int, size: int) -> int:
    """Where the server says the upload stands after the chunk sent at `offset`."""
    if not offset < result <= size:
        raise UnexpectedResponse(f"upload: the server's offset {result}, after {offset} of {size}")
    return result
