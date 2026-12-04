"""A LAN server's self-signed certificate that has expired (SPEC.md § 5.3): the key is what is pinned, so a
pinned client keeps talking to it, over `httpx` as over the standard library, and a wrong key is still refused."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
httpx = pytest.importorskip("httpx")

from hostile_server import make_certificate, server_context, spki_of  # noqa: E402
from lantern.client.httpx_transport import AsyncHttpxTransport, HttpxTransport  # noqa: E402
from lantern.client.stdlib import StdlibTransport  # noqa: E402
from lantern.client.transport import Request  # noqa: E402
from lantern.errors import PinMismatch  # noqa: E402
from lantern.http import Headers  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def expired_server() -> Iterator[tuple[str, str]]:
    """An HTTPS server whose certificate ended yesterday: its URL and the SHA-256 of its key."""
    cert, key = make_certificate(expired=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.handle_error = lambda *_: None  # type: ignore[method-assign]  # the pin's first look hangs up before it asks
    server.socket = server_context(cert, key).wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}/", spki_of(cert)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def _get(url: str) -> Request:
    return Request("GET", url, Headers([]), None)


def test_httpx_keeps_talking_to_a_pinned_server_whose_certificate_expired(expired_server: tuple[str, str]) -> None:
    url, pin = expired_server
    transport = HttpxTransport(pin=pin)
    try:
        response = transport.send(_get(url), timeout=5)
        assert response.status == 200
        response.close()
    finally:
        transport.close()


def test_httpx_async_keeps_talking_to_a_pinned_server_whose_certificate_expired(
    expired_server: tuple[str, str],
) -> None:
    url, pin = expired_server

    async def run() -> int:
        transport = AsyncHttpxTransport(pin=pin)
        try:
            response = await transport.send(_get(url), timeout=5)
            await response.close()
            return int(response.status)
        finally:
            await transport.close()

    assert asyncio.run(run()) == 200


def test_the_standard_library_transport_does_too(expired_server: tuple[str, str]) -> None:
    url, pin = expired_server
    response = StdlibTransport(pin=pin).send(_get(url), timeout=5)
    assert response.status == 200
    response.close()


def test_a_wrong_key_is_still_refused_over_httpx(expired_server: tuple[str, str]) -> None:
    url, _ = expired_server
    transport = HttpxTransport(pin="0" * 64)
    try:
        with pytest.raises(PinMismatch):
            transport.send(_get(url), timeout=5)
    finally:
        transport.close()


def test_without_a_pin_an_expired_certificate_is_not_trusted(expired_server: tuple[str, str], tmp_path: Path) -> None:
    """The pin is what vouches for the key: no pin, no CA, and the expired certificate is refused."""
    url, _ = expired_server
    from lantern.errors import TransportError

    transport = HttpxTransport()
    try:
        with pytest.raises(TransportError):
            transport.send(_get(url), timeout=5)
    finally:
        transport.close()
