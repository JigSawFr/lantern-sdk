"""[L-21.3-3] What an address is: a server, a static library, or neither."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from demo import build_library, make_lantern, serve
from lantern import static
from lantern.errors import InsecureTransport
from lantern.static import FoundServer, FoundStatic, StaticLibrary, find_library

UID = "6f1c2a8e-2b1d-4c3e-9f00-112233445566"


class Origin:
    """A loopback origin: the static library's files under /shelf/, and a settable /.well-known/lantern."""

    def __init__(self, root: Path) -> None:
        self.well_known: bytes | None = None
        self.status = 200
        origin = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                if path == "/.well-known/lantern":
                    body = origin.well_known
                    if origin.status != 200:
                        self.send_response(origin.status)
                        self.end_headers()
                        return
                else:
                    file = root / path.removeprefix("/shelf/") if path.startswith("/shelf/") else None
                    body = file.read_bytes() if file is not None and file.is_file() else None
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")  # read as JSON whatever its type (L-21.3-1)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def origin(tmp_path: Path) -> Iterator[Origin]:
    out = tmp_path / "lib"
    static.export(build_library(), out, uid=UID, name="Demo")
    o = Origin(out)
    try:
        yield o
    finally:
        o.close()


def _server_hello(out: Path) -> bytes:
    hello = json.loads((out / "lantern.json").read_bytes())
    del hello["static"]
    return json.dumps({**hello, "base": "/lantern"}).encode()


def test_nothing_at_the_origin_is_the_addresss_lantern_json(origin: Origin) -> None:
    found = find_library(f"{origin.url}/shelf/")
    assert isinstance(found, FoundStatic)
    assert found.root == f"{origin.url}/shelf/"
    assert isinstance(found.library, StaticLibrary)
    assert found.library.hello is not None and found.library.hello.static is not None
    found.library.close()


@pytest.mark.parametrize("bad", [b"not json", b"[]", b'{"schema": 999999}'])
def test_a_document_that_cannot_be_read_is_passed_over(origin: Origin, bad: bytes) -> None:
    origin.well_known = bad
    assert isinstance(find_library(f"{origin.url}/shelf/"), FoundStatic)
    assert find_library(f"{origin.url}/nothing/") is None


def test_an_error_at_the_well_known_address_is_passed_over(origin: Origin) -> None:
    origin.status = 500
    assert isinstance(find_library(f"{origin.url}/shelf/"), FoundStatic)


def test_a_static_handshake_there_never_makes_the_origin_a_library(origin: Origin, tmp_path: Path) -> None:
    origin.well_known = (tmp_path / "lib" / "lantern.json").read_bytes()
    assert isinstance(find_library(f"{origin.url}/shelf/"), FoundStatic)
    assert find_library(f"{origin.url}/nothing/") is None
    assert find_library(origin.url) is None


def test_a_server_handshake_there_is_the_server_of_that_origin(origin: Origin, tmp_path: Path) -> None:
    origin.well_known = _server_hello(tmp_path / "lib")
    found = find_library(f"{origin.url}/shelf/")
    assert isinstance(found, FoundServer)
    assert found.root == origin.url
    assert found.handshake.static is None and found.handshake.base == "/lantern"


def test_a_running_server() -> None:
    pytest.importorskip("flask")
    with serve("flask", make_lantern()) as url:
        found = find_library(url)
        assert isinstance(found, FoundServer)
        assert found.root == url.rstrip("/")


def test_plain_http_beyond_loopback_is_refused() -> None:
    with pytest.raises(InsecureTransport):
        find_library("http://192.0.2.1/shelf/")


@pytest.mark.parametrize("address", ["/media/usb/library", "file:///media/usb/library", "ftp://example.org/x", ""])
def test_an_address_without_an_origin_is_refused(address: str) -> None:
    with pytest.raises(ValueError, match="http"):
        find_library(address)
