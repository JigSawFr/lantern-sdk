"""The core of `LanternApp`: dispatch, authentication, the handshake, the library, events and grants."""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import re
import secrets
import threading
import time
import traceback
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from urllib.parse import parse_qsl

from lantern import ed25519, ratings
from lantern import signatures as sig
from lantern._base import SCHEMA, DocumentError, JSONObject, JSONValue
from lantern._generated.models import (
    App,
    MissingRequest,
    Rating,
)
from lantern.grants import LIFETIME_LIMIT, make_grant
from lantern.http import Headers
from lantern.limits import WORDS
from lantern.missing import missing
from lantern.profiles import served
from lantern.server.accounts import (
    Accounts,
    utc,
)
from lantern.server.app_common import (
    ACCOUNT_FAMILIES,
    APP_SORTS,
    CHEAT_BODY,
    CORS_EXPOSED,
    CORS_HEADERS,
    CORS_MAX_AGE,
    CORS_METHODS,
    HSTS_MIN,
    IMMUTABLE,
    ORIGIN,
    ROUTES,
    SCOPE_OF,
    Handler,
    Route,
    _epoch,
    _ordinal,
    check_content_digest,
)
from lantern.server.deprecation import Deprecated, check_deprecated, mark_deprecated
from lantern.server.events import EVENT_SCOPES, EventHub, EventStreamBody, LibraryChange, Recorded
from lantern.server.files import file_response
from lantern.server.http import (
    BODY_LIMIT,
    ProblemError,
    ServerRequest,
    ServerResponse,
    bad_request,
    html_response,
    json_bytes_response,
    json_response,
    method_not_allowed,
    not_found,
    platform_of,
    problem_response,
    read_document,
    unauthorized,
)
from lantern.server.library import Account, Authenticate, CheatWriter, ChunkSource, Library, SectionSource
from lantern.server.paging import Cursors, Sealer, SinceTokens, SortKey, page_size
from lantern.server.pairing import Limiter, PairingDesk, Pending, approval_page, slow_down
from lantern.server.saves import (
    SaveLimits,
    SaveStore,
)
from lantern.server.sync import SyncStore
from lantern.server.title_requests import RequestStore, StoredRequest
from lantern.spki import short as spki_short
from lantern.text import caseless
from lantern.uid import check_uid
from lantern.vocabulary import (
    CORE_ID,
    FAMILIES,
    FORMAT_WORD,
    REQUIRES_TOKEN,
    SHA256,
    WORD,
    decimal_text,
)


class AppBase:
    """The state and the core routes of `LanternApp` (see its documentation); the route families are mixins over it."""

    def __init__(
        self,
        library: Library,
        *,
        uid: str,
        name: str,
        base: str = "/api/lantern",
        software: tuple[str, str] | None = None,
        motd: str | None = None,
        authenticate: Authenticate | None = None,
        public: bool = True,
        anonymous_scopes: Sequence[str] = ("library", "cheats"),
        page_limit: int = 500,
        default_page_size: int = 100,
        secret: bytes | None = None,
        cursor_lifetime: float = 3600.0,
        platforms: Sequence[str] | None = None,
        accounts: Accounts | None = None,
        bound_only: bool = False,
        skew: int = sig.SKEW,
        verify: str = "/pair",
        spki: str | None = None,
        token_lifetime: float | None = None,
        scheme: str | None = None,
        pair_page: Callable[[ServerRequest], ServerResponse] | None = None,
        events: bool | EventHub = True,
        heartbeat: int = 15,
        event_streams: int = 2,
        wait_limit: int = 60,
        stream_probe: float = 1.0,
        stream_lifetime: float = 3600.0,
        grant_seed: bytes | None = None,
        grant_lifetime: int = 600,
        sync: SyncStore | None = None,
        saves: SaveStore | None = None,
        save_limits: SaveLimits | None = None,
        encrypted_saves: bool = True,
        requests: RequestStore | None = None,
        cheat_writes: bool = True,
        cors_origins: Iterable[str] = (),
        hsts: bool = False,
        hsts_max_age: int = 31536000,
        deprecated: Mapping[str, Deprecated] | None = None,
    ) -> None:
        check_uid(uid)
        if not hsts_max_age >= HSTS_MIN:
            raise ValueError("hsts_max_age is 15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)")
        if not sig.SKEW_RANGE[0] <= skew <= sig.SKEW_RANGE[1]:
            raise ValueError("skew is 60 to 900 seconds (SPEC.md § 5.4)")
        if accounts is not None and authenticate is not None:
            raise ValueError("accounts or authenticate, not both")
        if not base.startswith("/"):
            raise ValueError("base is a path, such as /api/lantern")
        if not 1 <= page_limit <= 1000:
            raise ValueError("page_limit is 1 to 1000 (SPEC.md § 13)")
        if not (5 <= heartbeat <= 60 and event_streams >= 1 and 30 <= wait_limit <= 300):
            raise ValueError("heartbeat is 5 to 60 s, event_streams 1 or more, wait_limit 30 to 300 s (SPEC.md § 18.4)")
        if grant_seed is not None and len(grant_seed) != 32:
            raise ValueError("grant_seed is an Ed25519 seed of 32 bytes")
        if not 1 <= grant_lifetime <= LIFETIME_LIMIT:
            raise ValueError("grant_lifetime is 1 to 900 seconds (SPEC.md § 19.3)")
        origins = frozenset(cors_origins)
        if bad := sorted(o for o in origins if o != "*" and not ORIGIN.match(o)):
            raise ValueError(f"cors_origins: {bad[0]!r} is not an origin (https://app.example.org) or *")
        if platforms is not None and (unserved := [p for p in platforms if not served(p)]):
            raise ValueError(f"platforms: nothing is served of {unserved[0]}, which installs nothing (Annex A.7)")
        self.cors_origins = origins
        self.hsts, self.hsts_max_age = hsts, hsts_max_age
        self.deprecated = check_deprecated(dict(deprecated or {}))
        self.library, self.uid, self.name, self.base = library, uid, name, base.rstrip("/")
        self.software, self.motd = software, motd
        self.authenticate, self.public = authenticate, public
        self.anonymous_scopes = frozenset(anonymous_scopes)
        self.page_limit, self.default_page_size = page_limit, default_page_size
        sealer = Sealer(secret or secrets.token_bytes(32))
        self.cursors = Cursors(sealer, cursor_lifetime)
        self.since = SinceTokens(sealer)
        self.fixed_platforms = list(platforms) if platforms is not None else None
        self.on_error: Callable[[BaseException], object] = traceback.print_exception
        self.accounts, self.bound_only, self.skew = accounts, bound_only, skew
        self.verify, self.spki, self.scheme = verify, spki, scheme
        self.pair_page = pair_page
        self.nonces = sig.NonceCache(2 * skew)
        self.desk = (
            PairingDesk(accounts, lifetime=token_lifetime, announce=self._announce_pairing)
            if accounts is not None
            else None
        )
        self.hub = events if isinstance(events, EventHub) else (EventHub() if events else None)
        self.heartbeat, self.event_streams, self.wait_limit = heartbeat, event_streams, wait_limit
        self.stream_probe, self.stream_lifetime = stream_probe, stream_lifetime
        self.grant_seed, self.grant_lifetime = grant_seed, grant_lifetime
        self.grant_public = ed25519.public_key(grant_seed) if grant_seed is not None else None
        self.sync = sync
        self.saves, self.save_limits = saves, save_limits or SaveLimits()
        self.encrypted_saves = encrypted_saves
        self.requests, self.cheat_writes = requests, cheat_writes
        self._saves_lock = threading.RLock()
        self._requests_lock = threading.RLock()
        self._cheats_lock = threading.RLock()
        subscribe = getattr(library, "subscribe", None)
        if callable(subscribe) and (self.hub is not None or requests is not None):
            subscribe(self._library_change)
        self.pair_limiter = Limiter(30, 60.0)  # pairing requests per address, as the reference server
        self.attempts = Limiter(10, 600.0)  # wrong invitation codes per address

    # Dispatch.

    def handle(self, request: ServerRequest) -> ServerResponse:
        """The answer to `request`: never raises (a failure of the server answers 500 `internal`)."""
        try:
            if request.method == "OPTIONS" and self.cors_route(request.path):
                response = self.preflight(request)
            else:
                response = self.route(request)
        except ProblemError as e:
            response = problem_response(request, e)
        except Exception as e:  # noqa: BLE001 - any failure of the server answers 500 (SPEC.md § 12)
            self.on_error(e)
            response = problem_response(request, ProblemError(500, "internal", "The server failed; try again later."))
        mark_deprecated(self.deprecated, self.base, request.path, response.headers)
        return self.with_hsts(request, self.with_cors(request, response))

    def with_hsts(self, request: ServerRequest, response: ServerResponse) -> ServerResponse:
        """`Strict-Transport-Security` (L-2-11) on an answer that went over TLS, or when the app is told it is
        served over HTTPS (`hsts=True`: behind a proxy that ends TLS); never over plain HTTP otherwise."""
        if self.hsts or request.scheme == "https":
            response.headers["Strict-Transport-Security"] = f"max-age={self.hsts_max_age}"
        return response

    # Browsers (SPEC.md § 2.5).

    def cors_route(self, path: str) -> bool:
        """Whether `path` is a route of the text: the handshake, or any below <base>."""
        return path == "/.well-known/lantern" or path.startswith(self.base + "/")

    def cors_allow(self, request: ServerRequest) -> str | None:
        """The Access-Control-Allow-Origin of this request: "*", or its Origin when the server allows it; None
        when it does not (or the request has no Origin, or is not to a route of the text)."""
        origin = (request.header("Origin") or "").strip()
        if not self.cors_origins or not origin or not self.cors_route(request.path):
            return None
        if "*" in self.cors_origins:
            return "*"
        return origin if origin in self.cors_origins else None

    def preflight(self, request: ServerRequest) -> ServerResponse:
        """A browser's preflight (SPEC.md § 2.5, L-2.5-3): 204 with what a page may send, on any route and
        without a token. An OPTIONS that is not one, or of an origin not allowed, is a method no route takes."""
        if self.cors_allow(request) is None or not request.header("Access-Control-Request-Method"):
            raise method_not_allowed(CORS_METHODS.split(", "))
        asked = [h.strip() for h in (request.header("Access-Control-Request-Headers") or "").split(",") if h.strip()]
        known = {h.lower(): h for h in CORS_HEADERS}
        allowed = [known[h.lower()] for h in asked if h.lower() in known] or list(CORS_HEADERS)
        headers = Headers(
            {
                "Access-Control-Allow-Methods": CORS_METHODS,
                "Access-Control-Allow-Headers": ", ".join(allowed),
                "Access-Control-Max-Age": str(CORS_MAX_AGE),
                "Cache-Control": "no-store",
                "Vary": "Access-Control-Request-Headers",
                "Content-Length": "0",
            }
        )
        if (request.header("Access-Control-Request-Private-Network") or "").strip().lower() == "true":
            headers["Access-Control-Allow-Private-Network"] = "true"
        return ServerResponse(204, headers)

    def with_cors(self, request: ServerRequest, response: ServerResponse) -> ServerResponse:
        """`response` with the headers of an origin the server allows (L-2.5-2), errors included: the origin
        (or *) allowed, the headers a page reads, and Vary: Origin when the answer depends on it. Never a
        credential: no Access-Control-Allow-Credentials (L-2.5-5)."""
        allow = self.cors_allow(request)
        if allow is not None:
            response.headers["Access-Control-Allow-Origin"] = allow
            if not (response.status == 204 and request.method == "OPTIONS"):
                response.headers["Access-Control-Expose-Headers"] = ", ".join(CORS_EXPOSED)
        if self.cors_origins and "*" not in self.cors_origins and self.cors_route(request.path):
            vary = response.headers.get("Vary")
            if vary is None:
                response.headers["Vary"] = "Origin"
            elif "origin" not in {v.strip().lower() for v in vary.split(",")}:
                response.headers["Vary"] = vary + ", Origin"
        return response

    def owns(self, path: str) -> bool:
        """Whether `path` is one of Lantern's: the handshake, below <base>/v1/, or the approval page."""
        return (
            path == "/.well-known/lantern"
            or path == self.base + "/v1"
            or path.startswith(self.base + "/v1/")
            or (path == self.verify_path and self.verify_path is not None)
        )

    @property
    def verify_path(self) -> str | None:
        """The approval page's path, when it is on this server and LanternApp pairs."""
        return self.verify if self.accounts is not None and self.verify.startswith("/") else None

    def approval(self, request: ServerRequest) -> ServerResponse:
        """The approval page (SPEC.md § 5.2, § 5.3): the server's own, or one that shows the code asked
        and the short fingerprint of the server's key, and approves nothing."""
        if self.pair_page is not None:
            return self.pair_page(request)
        if request.method not in ("GET", "HEAD"):
            raise method_not_allowed(["GET", "HEAD"])
        code = (request.query.get("code") or request.query.get("invitation") or "")[:64]
        page = approval_page(
            fingerprint=spki_short(self.spki) if self.spki else None,
            code=code,
            message="Sign in on this server to approve a device: an administrator approves it from an admin app.",
            action=self.verify,
        )
        return html_response(request, page)

    @staticmethod
    def _plain_query(request: ServerRequest) -> ServerRequest:
        """The query as SPEC.md § 2.4 reads it: a parameter given twice is 400, an empty value is absent.
        The target stays as sent (a signature covers it)."""
        if "?" in request.target:
            names = [k for k, _ in parse_qsl(request.target.partition("?")[2], keep_blank_values=True)]
            if len(names) != len(set(names)):
                raise bad_request("Each query parameter is given once.")
        if any(v == "" for v in request.query.values()):
            return dataclasses.replace(request, query={k: v for k, v in request.query.items() if v != ""})
        return request

    def route(self, request: ServerRequest) -> ServerResponse:
        request = self._plain_query(request)
        path = request.path
        if self.verify_path is not None and path == self.verify_path:
            return self.approval(request)
        if path in ("/.well-known/lantern", self.base + "/v1", self.base + "/v1/"):
            account = self.account(request)
            self.check_signature(request, account)
            if request.method not in ("GET", "HEAD"):
                raise method_not_allowed(["GET", "HEAD"])
            return json_response(request, self.handshake(account))
        prefix = self.base + "/v1/"
        if not path.startswith(prefix):
            raise not_found("No such route on this server.")
        segments = path[len(prefix) :].split("/")
        matched = [
            (route, [s for p, s in zip(route.pattern, segments, strict=True) if p == "{}"])
            for route in ROUTES
            if len(route.pattern) == len(segments)
            and all(p == s or (p == "{}" and s) for p, s in zip(route.pattern, segments, strict=True))
        ]
        if not matched:
            raise not_found("No such route on this server.")
        # A literal segment beats a wildcard one: GET /homebrew/updates is the POST route's, not an entry named
        # "updates", so it answers 405 (SPEC.md § 2.4) rather than 404.
        literal = max(sum(p != "{}" for p in r.pattern) for r, _ in matched)
        matched = [(r, a) for r, a in matched if sum(p != "{}" for p in r.pattern) == literal]
        if not any(self.offered(self._family(r, request)) for r, _ in matched):
            raise not_found("This server does not offer it.")
        account = self.account(request)
        self.check_signature(request, account)
        # A method of a family the server does not offer (writing cheat sets) is one the route does not take.
        offered = [(r, a) for r, a in matched if self.offered(self._family(r, request))]
        chosen = next(((r, a) for r, a in offered if request.method in r.methods), None)
        if chosen is None:
            raise method_not_allowed(list(dict.fromkeys(m for r, _ in offered for m in r.methods)))
        route, args = chosen
        self.allow(account, self._family(route, request))
        handler: Handler = getattr(self, "h_" + route.handler)
        return handler(request, account, args)

    @staticmethod
    def _family(route: Route, request: ServerRequest) -> str:
        """The family a request is of: changes with `wait` is a long poll of events (SPEC.md § 18.3)."""
        if route.handler == "changes" and "wait" in request.query:
            return "events"
        return route.family

    # Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

    def account(self, request: ServerRequest) -> Account:
        header = request.header("Authorization")
        if not header:
            return Account(scopes=self.anonymous_scopes if self.public else frozenset(), state="anonymous")
        scheme, _, value = header.strip().partition(" ")
        if scheme.lower() != "bearer" or not value.strip():
            raise unauthorized("Send a token: Authorization: Bearer <token>.")
        if self.accounts is not None:
            account = self.account_of(value.strip())
        else:
            account = self.authenticate(request) if self.authenticate is not None else None
        if account is None:
            raise unauthorized("Unknown, revoked or expired token.", invalid_token=True)
        return account

    def account_of(self, token: str) -> Account | None:
        """The caller of a token the server issued: its device's scopes, cut back to its account's."""
        assert self.accounts is not None
        device = self.accounts.device_of(token)
        user = self.accounts.user(device.user) if device is not None else None
        if device is None or user is None:
            return None
        return Account(
            scopes=frozenset(s for s in device.scopes if s in user.scopes),
            state="frozen" if user.state == "frozen" or device.suspended else "active",
            name=user.name,
            key=device.key,
            rating_cap=ratings.stricter(device.rating_cap, user.rating_cap),
            device=device.id,
            device_name=device.device,
        )

    # Signed requests (SPEC.md § 5.4).

    def signature_problem(
        self, request: ServerRequest, code: str, detail: str, with_token: bool, key_id: str | None
    ) -> ProblemError:
        titles = {
            "signature_required": "Signature required",
            "signature_invalid": "Signature invalid",
            "signature_expired": "Signature expired",
            "signature_replayed": "Signature replayed",
        }
        challenge = 'Bearer realm="lantern"' + (', error="invalid_token"' if with_token else "")
        headers = {
            "WWW-Authenticate": challenge,
            "Accept-Signature": sig.accept_signature(with_token, bool(request.body), key_id),
        }
        return ProblemError(401, code, detail, title=titles[code], headers=headers)

    def verify_signature(self, request: ServerRequest, public: bytes, *, with_token: bool) -> None:
        """Checks the request's signature by `public`, or raises its 401; then its body against its
        Content-Digest (422 `digest_mismatch`)."""
        try:
            uri = request.target_uri(self.scheme)
        except ValueError:
            raise bad_request("No Host this server can read.") from None
        try:
            sig.verify_request(
                request.method,
                uri,
                request.headers,
                public,
                with_token=with_token,
                with_body=bool(request.body),
                nonces=self.nonces,
                skew=self.skew,
                group=sig.address_group(request.remote) if request.remote else None,
            )
        except sig.Refused as e:
            raise self.signature_problem(request, e.code, e.detail, with_token, sig.keyid(public)) from None
        except sig.NonceCacheFull:
            raise slow_down(1, "Too many signed requests are being tracked; try again in a moment.") from None
        if request.body:
            check_content_digest(request)

    def check_signature(self, request: ServerRequest, account: Account) -> None:
        if account.key is not None:
            self.verify_signature(request, account.key, with_token=True)
        elif self.bound_only and account.state != "anonymous":
            raise self.signature_problem(
                request,
                "signature_required",
                "This server takes only tokens bound to a device key: pair this device again, with a key.",
                True,
                None,
            )

    def offered(self, family: str) -> bool:
        if family in ("pairing", "signatures"):
            return self.accounts is not None
        if family == "admin":
            return self.accounts is not None
        if family == "changes":
            return "library" in self.library.families and self.library.journal() is not None
        if family == "events":
            return self.hub is not None
        if family == "peers":
            return self.grant_seed is not None and "library" in self.library.families
        if family in ("sync", "sync.write"):
            return self.sync is not None
        if family == "saves":
            return self.saves is not None
        if family == "encrypted_saves":
            return self.saves is not None and self.encrypted_saves
        if family == "requests":
            return self.requests is not None
        if family == "sections":
            return "sections" in self.library.families and isinstance(self.library, SectionSource)
        if family == "cheats.write":
            return "cheats" in self.library.families and self.cheat_writes and isinstance(self.library, CheatWriter)
        return family in self.library.families

    def allow(self, account: Account, family: str) -> None:
        if not self.offered(family):
            raise not_found("This server does not offer it.")
        if family == "pairing":  # whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
            return
        if account.state == "anonymous" and (not self.public or family in ACCOUNT_FAMILIES):
            raise unauthorized("This server asks for a token.")
        if account.state == "frozen":
            raise ProblemError(403, "account_frozen", "This account may do nothing for now.", title="Account frozen")
        if family == "events":  # SPEC.md § 18: offered to whoever may read one kind of event
            if not set(EVENT_SCOPES.values()) & account.scopes:
                raise ProblemError(403, "forbidden", "This account may read no event.")
            return
        if SCOPE_OF[family] not in account.scopes:
            raise ProblemError(403, "forbidden", f"This account lacks the scope {SCOPE_OF[family]}.")

    def features(self, account: Account) -> dict[str, int]:
        out = {}
        for family in FAMILIES:
            try:
                if family not in SCOPE_OF and family != "events":
                    raise not_found()
                self.allow(account, family)
                out[family] = SCHEMA
            except ProblemError:
                out[family] = 0
        # The same for every caller (SPEC.md § 4.2): whoever reaches the server may pair, with a key.
        out["pairing"] = out["signatures"] = SCHEMA if self.accounts is not None else 0
        return out

    def platforms(self) -> list[str]:
        """The platforms the server has something for (SPEC.md § 4.2)."""
        if self.fixed_platforms is not None:
            return sorted(set(self.fixed_platforms))
        found: set[str] = set()
        lib = self.library
        if "library" in lib.families:
            found |= {a.platform for a in lib.apps()}
        if "titles" in lib.families:
            found |= {t.platform for t in lib.titles(())}
        if "homebrew" in lib.families:
            found |= {h.platform for h in lib.homebrew(())}
        if "cheats" in lib.families:
            found |= {c.platform for c in lib.cheats()}
        return sorted(p for p in found if served(p))

    def handshake(self, account: Account) -> JSONObject:
        """The handshake document (SPEC.md § 4.2) for `account`."""
        scopes: list[JSONValue] = [*sorted(account.scopes)]
        acc: JSONObject = {"state": account.state, "scopes": scopes}
        if account.name:
            acc["name"] = account.name
        if account.state != "anonymous":
            acc["bound"] = account.bound
        if account.rating_cap is not None:
            acc["rating_cap"] = account.rating_cap.to_json()
        doc: JSONObject = {"schema": SCHEMA, "uid": self.uid, "name": self.name}
        if self.software:
            doc["software"] = {"name": self.software[0], "version": self.software[1]}
        platforms: list[JSONValue] = list(self.platforms())
        doc.update({"base": self.base, "versions": [1], "platforms": platforms})
        if self.motd:
            doc["motd"] = self.motd
        if self.motd:
            doc["language"] = "en"
        features: JSONObject = dict(self.features(account))
        doc.update({"account": acc, "features": features})
        if features["signatures"]:
            doc["auth"] = {"bearer_only": not self.bound_only, "skew": self.skew}
        if self.grant_public is not None and self.offered("peers"):  # the same for every caller (L-19.3-3)
            doc["peers"] = {"key": base64.b64encode(self.grant_public).decode(), "grant_lifetime": self.grant_lifetime}
        limits: JSONObject = {"page_size": self.page_limit}
        if self.hub is not None:
            limits.update(heartbeat=self.heartbeat, event_streams=self.event_streams, wait=self.wait_limit)
        if self.sync is not None:
            limits["sync_items"] = self.sync.limit
        if self.saves is not None:
            limits.update(
                save_body=self.save_limits.body,
                save_size=self.save_limits.size,
                saves_kept_per_title=self.save_limits.kept,
            )
        doc["limits"] = limits
        return doc

    # Rating caps (SPEC.md § 5.6).

    def hides(self, account: Account) -> Callable[[str, str], bool]:
        """Whether the caller's rating cap hides the title (platform, title_id), its apps and cheat sets."""
        cap = account.rating_cap
        if cap is None:
            return lambda platform, title_id: False
        rated: dict[tuple[str, str], list[Rating]] = {}
        if "titles" in self.library.families:
            rated = {(t.platform, t.title_id): list(t.ratings or ()) for t in self.library.titles(())}
        return lambda platform, title_id: ratings.hidden(rated.get((platform, title_id), []), cap)

    def file_hidden(self, account: Account, file_id: str) -> bool:
        """Whether the file is a hidden app's or a hidden homebrew's (SPEC.md § 5.6)."""
        if account.rating_cap is None:
            return False
        hide = self.hides(account)
        tail = "/files/" + file_id
        for a in self.library.apps():
            if a.file.endswith(tail) and hide(a.platform, a.title_id):
                return True
        if "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                files = [p.file for p in [e.package, *(e.packages or [])]]
                if any(f.endswith(tail) for f in files) and ratings.hidden(e.ratings, account.rating_cap):
                    return True
        return False

    # Library (SPEC.md § 6).

    def _size(self, request: ServerRequest) -> int:
        return page_size(request.query.get("page_size"), self.default_page_size, self.page_limit)

    def app_key(self, sort: str, releases: dict[tuple[str, str], int]) -> Callable[[App], SortKey]:
        if sort == "added":
            return lambda a: (-(_epoch(a.added) or 0), a.id)
        if sort == "release":

            def release(a: App) -> SortKey:
                day = releases.get((a.platform, a.title_id))
                return (0, -day, a.id) if day is not None else (1, 0, a.id)

            return release
        return lambda a: (caseless(a.name or ""), a.id)

    def releases(self) -> dict[tuple[str, str], int]:
        if "titles" not in self.library.families:
            return {}
        out = {}
        for t in self.library.titles(()):
            day = _ordinal(t.release)
            if day is not None:
                out[(t.platform, t.title_id)] = day
        return out

    def _sort(self, request: ServerRequest) -> str:
        sort = request.query.get("sort") or "name"
        if sort not in APP_SORTS:
            raise bad_request("sort is " + ", ".join(APP_SORTS) + ".")
        return sort

    def _apps_page(self, request: ServerRequest, apps: list[App], scope: str, sort: str) -> ServerResponse:
        key = self.app_key(sort, self.releases() if sort == "release" else {})
        page = self.cursors.page(apps, key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope)
        return json_response(
            request,
            {"schema": SCHEMA, "items": [a.to_json() for a in page.items], "total": page.total, "next": page.next},
        )

    def h_apps(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        platform = platform_of(request)
        q = request.query
        kind, title_id, text = q.get("type"), q.get("title_id"), q.get("q")
        if kind is not None and not WORD.match(kind):
            raise bad_request("type is a lower-case word, such as base, update or dlc.")
        if title_id is not None and not CORE_ID.match(title_id):
            raise bad_request("title_id is 1 to 128 letters, digits, '.', '_' and '-'.")
        fmt = q.get("format")  # a format no app has gives an empty list, never an error (L-6.2-7)
        sort = self._sort(request)
        hide = self.hides(account)
        apps = [
            a
            for a in self.library.apps()
            if not hide(a.platform, a.title_id)
            and (platform is None or a.platform == platform)
            and (kind is None or a.type == kind)
            and (fmt is None or a.format == fmt)
            and (title_id is None or a.title_id == title_id)
            and (not text or caseless(text) in caseless(a.name or ""))
        ]
        scope = self.cursors.scope("apps", platform, kind, fmt, title_id, text, sort)
        return self._apps_page(request, apps, scope, sort)

    @staticmethod
    def _words(doc: JSONObject, name: str, pattern: re.Pattern[str]) -> set[str] | None:
        """The words of an optional array of a missing request (`formats`, `satisfies`: SPEC.md § 6.3): None when
        absent; 400 when it is not an array of at most 16 words of `pattern`. An empty array is a filter."""
        if name not in doc:
            return None
        words = doc[name]
        if not (
            isinstance(words, list)
            and len(words) <= WORDS
            and all(isinstance(w, str) and pattern.fullmatch(w) for w in words)
        ):
            raise bad_request(f"{name} is an array of at most {WORDS} words of the form {pattern.pattern}.")
        return {w for w in words if isinstance(w, str)}

    def h_missing(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        raw = read_document(request)
        formats = self._words(raw, "formats", FORMAT_WORD)
        satisfies = self._words(raw, "satisfies", REQUIRES_TOKEN)
        try:
            doc = MissingRequest.from_json(raw, "the body")
        except DocumentError as e:
            raise bad_request(f"installed is a list of {{app_id, version_code}}, want a list: {e}") from None
        platform = platform_of(request, required=True)
        assert platform is not None
        if any(not CORE_ID.match(i.app_id) or i.version_code < 0 for i in doc.installed):
            raise bad_request("installed is a list of {app_id, version_code}.")
        if not doc.want or any(w not in ("base", "update", "dlc") for w in doc.want):
            raise bad_request("want lists base, update or dlc.")
        sort = self._sort(request)
        hide = self.hides(account)
        found = missing(
            [a for a in self.library.apps() if a.platform == platform and not hide(a.platform, a.title_id)],
            platform,
            [(i.app_id, i.version_code) for i in doc.installed],
            set(doc.want),
            formats=formats,
            satisfies=satisfies,
        )
        scope = self.cursors.scope(
            "missing",
            platform,
            sorted((i.app_id, i.version_code) for i in doc.installed),
            sorted(set(doc.want)),
            None if formats is None else sorted(formats),
            None if satisfies is None else sorted(satisfies),
            sort,
        )
        return self._apps_page(request, found, scope, sort)

    def h_file(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        file = self.library.file(args[0])
        if file is None or self.file_hidden(account, args[0]):
            raise not_found("No such file; read the app again.")
        return file_response(request, file)

    def changes_token(self) -> str:
        """The token of now (SPEC.md § 6.4): the journal's position, and the events' when there are."""
        journal = self.library.journal()
        epoch, position = (journal.epoch, journal.position()) if journal is not None else ("", 0)
        return self.since.give("s", epoch, position, (self.hub.epoch, self.hub.seq) if self.hub else None)

    def _token_at(self, seq: int) -> str:
        """An event's id: a token of /v1/changes at the journal's position now (L-18.1-1)."""
        journal = self.library.journal()
        epoch, position = (journal.epoch, journal.position()) if journal is not None else ("", 0)
        assert self.hub is not None
        return self.since.give("s", epoch, position, (self.hub.epoch, seq))

    def _app_changes(
        self, account: Account, since: str, platform: str | None
    ) -> tuple[list[JSONValue], list[JSONValue]]:
        journal = self.library.journal()
        if journal is None or not self._may(account, "changes"):
            return [], []
        after = self.since.position("s", since, journal.epoch, journal.oldest(), journal.position())
        added, removed = journal.app_changes(after, platform)
        hide = self.hides(account)
        return [a.to_json() for a in added if not hide(a.platform, a.title_id)], list(removed)

    def h_changes(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        if "wait" in request.query:
            return self.long_poll(request, account)
        journal = self.library.journal()
        if journal is None:
            raise not_found("This server does not offer it.")
        platform = platform_of(request)
        token = self.changes_token()
        since = request.query.get("since")
        if since is None:
            return json_response(request, {"schema": SCHEMA, "added": [], "removed": [], "since": token})
        shown, gone_ids = self._app_changes(account, since, platform)
        return json_response(request, {"schema": SCHEMA, "added": shown, "removed": gone_ids, "since": token})

    # Events (SPEC.md § 18).

    def _may(self, account: Account, family: str) -> bool:
        try:
            self.allow(account, family)
        except ProblemError:
            return False
        return True

    def emit(
        self,
        event: str,
        data: JSONObject,
        *,
        user: str | None = None,
        platform: str | None = None,
        title_id: str | None = None,
    ) -> Recorded | None:
        """Sends an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) to the streams
        that may see it: of its scope, of `user`'s account, of `platform`, within their rating cap for
        `title_id`. None when the server offers no events."""
        if self.hub is None:
            return None
        return self.hub.emit(
            event, data, self._token_at, scope=EVENT_SCOPES.get(event), user=user, platform=platform, title_id=title_id
        )

    def library_changed(self, changes: Sequence[LibraryChange]) -> None:
        """The library changed (MemoryLibrary says so by itself): the event `library`, each caller told only
        of the families and platforms of which it sees a change (L-18.2-1)."""
        if self.hub is None or not changes:
            return
        self.hub.emit("library", {"schema": SCHEMA}, self._token_at, scope="library", changes=changes)

    def _announce_pairing(self, entry: Pending) -> None:
        doc: JSONObject = {
            "schema": SCHEMA,
            "id": entry.id,
            "code": entry.code,
            "device": entry.device,
            "expires": entry.expires,
        }
        if entry.key is not None:
            doc["key"] = sig.short_fingerprint(entry.key)
        self.emit("pairing", doc)

    def shutdown(self) -> None:
        """The server stops on purpose: every stream gets `shutdown` and ends (L-18.2-2)."""
        if self.hub is not None:
            self.hub.stop()

    def visible(self, account: Account, platform: str | None, rec: Recorded) -> JSONObject | None:
        """The data of an event for this caller, or None when it may not see it (SPEC.md § 18.2): of its
        scopes and account, of its platform when it named one, within its rating cap."""
        if rec.event in ("ready", "shutdown"):
            return rec.data
        # The event `request` also goes to the scope admin, whoever's request it is (SPEC.md § 11, L-11-6).
        admin_sees = rec.event == "request" and "admin" in account.scopes
        if rec.scope is None or (rec.scope not in account.scopes and not admin_sees):
            return None
        if rec.event == "library":
            hide = self.hides(account) if account.rating_cap is not None else None
            families, platforms = set(), set()
            for c in rec.changes:
                if platform is not None and c.platform != platform:
                    continue
                if account.rating_cap is not None and c.ratings is not None:
                    hidden = ratings.hidden(list(c.ratings), account.rating_cap)
                else:
                    hidden = hide is not None and c.title_id is not None and hide(c.platform, c.title_id)
                if not hidden:
                    families.add(c.family)
                    platforms.add(c.platform)
            if not families:
                return None
            fams: list[JSONValue] = [*sorted(families)]
            plats: list[JSONValue] = [*sorted(platforms)]
            return {"schema": SCHEMA, "families": fams, "platforms": plats}
        if rec.user is not None and rec.user != self.owner(account) and not admin_sees:
            return None
        if platform is not None and rec.platform not in (None, platform):
            return None
        capped = rec.title_id is not None and rec.platform is not None and account.rating_cap is not None
        if capped and self.hides(account)(str(rec.platform), str(rec.title_id)):
            return None
        return rec.data

    def _event_start(self, since: str | None) -> int:
        """The event a stream or a long poll starts after: `since`'s, or now's; 400 for a token never given,
        410 for one too old (L-18.1-4)."""
        assert self.hub is not None
        if since is None:
            return self.hub.seq
        found = self.since.events("s", since)
        if found is None or found[0] != self.hub.epoch or found[1] < self.hub.floor:
            raise ProblemError(
                410, "gone", "This event id is too old for this server: read again, then connect without one."
            )
        if found[1] > self.hub.seq:
            raise bad_request("Unknown event id: one this server never gave.")
        return found[1]

    @staticmethod
    def _stream_key(request: ServerRequest) -> str:
        header = request.header("Authorization")
        return "t:" + hashlib.sha256(header.encode()).hexdigest() if header else "a:" + request.remote

    def long_poll(self, request: ServerRequest, account: Account) -> ServerResponse:
        assert self.hub is not None
        wait, since = request.query.get("wait") or "", request.query.get("since")
        if not decimal_text(wait) or since is None:
            raise bad_request("wait is a number of seconds, from 0, with since (SPEC.md § 18.3).")
        platform = platform_of(request)
        start = self._event_start(since)
        deadline = time.monotonic() + min(int(wait), self.wait_limit)
        hub = self.hub
        # A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
        key = "p:" + self._stream_key(request)
        if not hub.take_stream(key, self.event_streams):
            raise slow_down(self.heartbeat, f"At most {self.event_streams} event streams at once (SPEC.md § 18.4).")
        try:
            while True:
                examined = hub.seq
                found: list[JSONValue] = []
                for e in hub.after(start):
                    if e.seq > examined:
                        break
                    data = self.visible(account, platform, e)
                    if data is not None and e.event not in ("ready", "shutdown"):
                        found.append({"id": e.id, "event": e.event, "data": data})
                left = deadline - time.monotonic()
                if found or left <= 0 or hub.stopping.is_set():
                    break
                hub.wait(examined, min(left, 1.0))
        finally:
            hub.release_stream(key)
        added, removed = self._app_changes(account, since, platform)
        doc: JSONObject = {
            "schema": SCHEMA,
            "added": added,
            "removed": removed,
            "since": self._token_at(examined),
            "events": found,
        }
        response = json_response(request, doc)
        response.headers["Cache-Control"] = "no-store"
        return response

    def h_events(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.hub is not None
        hub = self.hub
        platform = platform_of(request)
        since = request.query.get("since") or (request.header("Last-Event-ID") or "").strip() or None
        start = self._event_start(since)
        ready = since if since is not None else self._token_at(start)
        key = self._stream_key(request)
        if not hub.take_stream(key, self.event_streams):
            raise slow_down(self.heartbeat, f"At most {self.event_streams} event streams at once (SPEC.md § 18.4).")

        def alive() -> bool:
            try:
                now = self.account(request)
            except ProblemError:
                return False
            return now.state != "frozen"

        body = EventStreamBody(
            hub,
            start=start,
            ready_id=ready,
            visible=lambda rec: self.visible(account, platform, rec),
            alive=alive,
            release=lambda: hub.release_stream(key),
            shutdown_id=lambda: self._token_at(hub.seq),
            heartbeat=self.heartbeat,
            probe=self.stream_probe,
            lifetime=self.stream_lifetime,
        )
        headers = Headers(
            {
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
                "Vary": "Authorization, Lantern-Platform",
            }
        )
        return ServerResponse(200, headers, body)

    # Grants (SPEC.md § 19.3).

    def h_grant(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        assert self.grant_seed is not None
        sha = args[0]
        if not SHA256.match(sha):
            raise not_found("A file is named by its SHA-256, lower-case hex.")
        platform = platform_of(request)
        hide = self.hides(account)
        size = next(
            (
                a.size
                for a in self.library.apps()
                if a.sha256 == sha and (platform is None or a.platform == platform) and not hide(a.platform, a.title_id)
            ),
            None,
        )
        if size is None and "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                if (platform is None or e.platform == platform) and not ratings.hidden(e.ratings, account.rating_cap):
                    size = next((p.size for p in [e.package, *(e.packages or [])] if p.sha256 == sha), size)
        if size is None:
            raise not_found("No such file for this caller.")
        exp = int(time.time()) + self.grant_lifetime
        doc: JSONObject = {
            "schema": SCHEMA,
            "sha256": sha,
            "size": size,
            "grant": make_grant(self.grant_seed, self.uid, sha, size, exp),
            "expires": utc(datetime.fromtimestamp(exp, UTC)),
        }
        response = json_response(request, doc)
        response.headers["Cache-Control"] = "no-store"
        return response

    # Differential updates (SPEC.md § 22).

    def h_chunk_index(self, request: ServerRequest, account: Account, args: Sequence[str]) -> ServerResponse:
        """The chunk index of a file the caller may read: the bytes its app or package gives `chunks` for
        (L-22.1-2); 404 otherwise, as for a file the server does not have."""
        sha = args[0]
        if not SHA256.match(sha):
            raise not_found("A file is named by its SHA-256, lower-case hex.")
        platform = platform_of(request)
        hide = self.hides(account)
        found = any(
            a.sha256 == sha
            and a.chunks is not None
            and (platform is None or a.platform == platform)
            and not hide(a.platform, a.title_id)
            for a in self.library.apps()
        )
        if not found and "homebrew" in self.library.families:
            for e in self.library.homebrew(()):
                if (platform is None or e.platform == platform) and not ratings.hidden(e.ratings, account.rating_cap):
                    found = found or any(
                        p.sha256 == sha and p.chunks is not None for p in [e.package, *(e.packages or [])]
                    )
        raw = self.library.chunk_index(sha) if found and isinstance(self.library, ChunkSource) else None
        if raw is None:
            raise not_found("This file has no chunk index: read it whole.")
        response = json_bytes_response(request, raw)
        if response.status in (200, 304):
            # What an address names by a SHA-256 never changes (SPEC.md § 14, L-14-5).
            response.headers["Cache-Control"] = (
                "private, " if request.header("Authorization") else "public, "
            ) + IMMUTABLE
        return response

    @property
    def body_limit(self) -> int:
        """The largest body an adapter reads for this app: a request document's, a cheat set's, a save sent in
        one request or an upload's chunk."""
        limit = BODY_LIMIT
        if self.saves is not None:
            limit = max(limit, self.save_limits.body, self.save_limits.chunk)
        if self.offered("cheats.write"):
            limit = max(limit, CHEAT_BODY)
        return limit

    @staticmethod
    def owner(account: Account) -> str:
        """Whose data a caller reads and writes: its account's name, else its device's id."""
        return account.name if account.name is not None else "device:" + (account.device or "")

    def _library_change(self, change: LibraryChange) -> None:
        """The library changed: the event `library` (SPEC.md § 18.2), and the open requests of a title whose
        app just arrived are done (§ 11)."""
        self.library_changed([change])
        if self.requests is None or change.family != "apps" or change.title_id is None:
            return
        with self._requests_lock:
            waiting = [
                r
                for r in self.requests.requests()
                if r.status == "open" and (r.platform, r.title_id) == (change.platform, change.title_id)
            ]
        if waiting and any((a.platform, a.title_id) == (change.platform, change.title_id) for a in self.library.apps()):
            for r in waiting:
                with contextlib.suppress(ProblemError):  # decided by an admin meanwhile: final (L-11-3)
                    self.answer_request(r.id, "done")

    def _admin_page(
        self, request: ServerRequest, docs: list[JSONObject], scope: str, key: Callable[[JSONObject], SortKey]
    ) -> ServerResponse:
        page = self.cursors.page(docs, key, size=self._size(request), cursor=request.query.get("cursor"), scope=scope)
        items: list[JSONValue] = list(page.items)
        return json_response(request, {"schema": SCHEMA, "items": items, "total": page.total, "next": page.next})

    def _request_store(self) -> RequestStore:
        assert self.requests is not None
        return self.requests

    def _request_event(self, r: StoredRequest, *, deleted: bool = False) -> None:
        """The event `request` (SPEC.md § 18.2): the account's devices of its platform learn of it."""
        data: JSONObject = {"schema": SCHEMA, "id": r.id, "platform": r.platform, "title_id": r.title_id}
        if deleted:
            data["deleted"] = True
        else:
            data["status"] = r.status
        self.emit("request", data, user=r.user, platform=r.platform, title_id=r.title_id)

    def answer_request(self, request_id: str, status: str, reason: str | None = None) -> StoredRequest | None:
        """Decides an open request: `done`, or `declined` with a `reason` for its requester (SPEC.md § 11).
        `done` and `declined` are final (L-11-3): a request no longer open raises ProblemError 409 `conflict`.
        The account's devices and the admins' get its event (§ 18.2). None when there is none."""
        if status not in ("done", "declined"):
            raise ValueError("status is done or declined")
        store = self._request_store()
        with self._requests_lock:
            before = next((r for r in store.requests() if r.id == request_id), None)
            if before is None:
                return None
            if before.status != "open":
                raise ProblemError(409, "conflict", f"The request is {before.status}: it is final.")
            after = store.set_status(request_id, status, reason=reason, updated=utc())
        if after is not None:
            self._request_event(after)
        return after
