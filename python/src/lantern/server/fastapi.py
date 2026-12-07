"""Lantern in a FastAPI (or Starlette) app (the `fastapi` extra).

    from fastapi import FastAPI
    from lantern.server.app import LanternApp
    from lantern.server.fastapi import include

    app = FastAPI()
    include(app, LanternApp(library, uid=SERVER_UID, name="Living room shelf"))

The toolkit's handlers are synchronous (a Library may read a database or a
disk): they run in Starlette's thread pool, and files are streamed from it.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterable, Iterator

from fastapi import FastAPI
from starlette.concurrency import iterate_in_threadpool, run_in_threadpool
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

from lantern.http import Headers
from lantern.server.app import LanternApp
from lantern.server.http import BODY_LIMIT, ProblemError, ServerRequest, ServerResponse, problem_response
from lantern.server.proxies import TrustedProxies
from lantern.vocabulary import decimal_text

METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
_WITH_BODY = ("POST", "PUT", "PATCH")
#: A body above the limit is still read, and dropped, up to this: the client then gets its 413.
DRAIN = 4 << 20


async def to_request(
    req: Request, body_limit: int = BODY_LIMIT, proxies: TrustedProxies | None = None
) -> ServerRequest | ServerResponse:
    """The toolkit's request from Starlette's, its body read up to `body_limit`
    (a response, 413, when it is larger). `proxies`: see `include`."""
    query = {k: req.query_params.getlist(k)[-1] for k in req.query_params}
    raw_path = req.scope.get("raw_path") or req.url.path.encode()
    raw_query = req.scope.get("query_string") or b""
    target = raw_path.decode("latin-1") + (f"?{raw_query.decode('latin-1')}" if raw_query else "")
    out = ServerRequest(
        req.method,
        req.url.path,
        query,
        Headers(req.headers.items()),
        scheme=req.url.scheme,
        target=target,
        remote=_remote(req, proxies),
    )
    if req.method in _WITH_BODY:
        too_large = problem_response(out, ProblemError(413, "too_large", f"At most {body_limit} bytes here."))
        length = req.headers.get("content-length")
        if length is not None and decimal_text(length) and int(length) > max(body_limit, DRAIN):
            return too_large  # too much to read: the connection is closed
        data = bytearray()
        seen = 0
        async for chunk in req.stream():
            seen += len(chunk)
            if seen <= body_limit:
                data += chunk
            elif seen > max(body_limit, DRAIN):
                return too_large
        if seen > body_limit:
            return too_large  # read to its end, so that the client gets the answer rather than a reset
        out.body = bytes(data)
    return out


def _remote(req: Request, proxies: TrustedProxies | None) -> str:
    remote = req.client.host if req.client else ""
    return proxies.client(remote, ", ".join(req.headers.getlist("x-forwarded-for")) or None) if proxies else remote


def to_response(resp: ServerResponse) -> Response:
    headers = dict(resp.headers.items())
    if isinstance(resp.body, bytes):
        return Response(resp.body, status_code=resp.status, headers=headers)
    if resp.streaming:
        return StreamingResponse(_stream(resp), status_code=resp.status, headers=headers)
    return StreamingResponse(iterate_in_threadpool(iter(resp.body)), status_code=resp.status, headers=headers)


def _next(iterator: Iterator[bytes]) -> bytes | None:
    return next(iterator, None)


async def _stream(resp: ServerResponse) -> AsyncIterator[bytes]:
    """A streaming body (an event stream), each piece sent as it comes; closed whatever ends it: its end, or
    the client leaving (a write that fails, or a cancellation), which frees its slot at once."""
    iterator = resp.iter_body()
    try:
        while (chunk := await run_in_threadpool(_next, iterator)) is not None:
            yield chunk
    finally:
        resp.close()


def include(
    app: FastAPI, lantern: LanternApp, *, body_limit: int | None = None, trusted_proxies: Iterable[str] = ()
) -> None:
    """Serve `lantern`'s routes from `app` (left out of its OpenAPI schema). `body_limit`: the largest body
    read, by default the app's own (`lantern.body_limit`: a request document, a cheat set, a save sent in one
    request or a chunk). `trusted_proxies`: the networks of the reverse proxies in front of the server
    (`["10.0.0.0/8"]`); the limiters then key a client by its `X-Forwarded-For` address, as far as these
    proxies vouch for it (`lantern.server.proxies`). By default, none: the socket's address is the client's."""
    limit = lantern.body_limit if body_limit is None else body_limit
    proxies = TrustedProxies(trusted_proxies)

    async def endpoint(request: Request) -> Response:
        converted = await to_request(request, limit, proxies)
        if isinstance(converted, ServerResponse):
            return to_response(converted)
        return to_response(await run_in_threadpool(lantern.handle, converted))

    paths = ["/.well-known/lantern", lantern.base + "/v1", lantern.base + "/v1/{rest:path}"]
    if lantern.verify_path is not None and lantern.pair_page is None:
        paths.append(lantern.verify_path)
    for path in paths:
        app.add_api_route(path, endpoint, methods=METHODS, include_in_schema=False)
