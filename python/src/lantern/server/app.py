"""The reference routes of Lantern, over a Library: what a server author
mounts in an existing app (lantern.server.flask, lantern.server.fastapi) to
serve Lantern.

    app = LanternApp(library, uid="6f1c2a8e-…", name="Living room shelf", accounts=MemoryAccounts(…))
    response = app.handle(ServerRequest("GET", "/api/lantern/v1/apps", …))

It answers the handshake (at /.well-known/lantern and <base>/v1/), the
families library (apps, what is missing, files), changes (with a journal),
sections (with a library that curates them), titles, homebrew and cheats
(reading them, and writing them with the scope cheats.write); save backups
(with a save store, § 9: in one request and by resumable upload), and
encrypted ones kept as sent (§ 9.4); requests (with a request store, § 11);
events (a stream and long polling, § 18), grants for peers (with a grant
key, § 19.3), sync (with a sync store, § 20) and chunk indexes (with a library
that cuts files, § 22); answers a browser's page of the origins it allows
(§ 2.5); and refuses the others with 404 (their features are 0).

Who calls is decided one of two ways:

- with `accounts` (an Accounts store, such as MemoryAccounts), LanternApp
  issues the tokens itself: pairing (§ 5.2) with or without a device key,
  signed requests checked with a replay cache and a skew (§ 5.4),
  invitations (§ 5.5), rating caps (§ 5.6) and the administration API
  (§ 5.7). The server's approval page is its own (`approval_page()` is a
  start): it calls `desk.by_code()` and `desk.approve()`;
- with an `authenticate` hook, the server resolves its own tokens to an
  Account; one with a `key` is still checked for its signature.
"""

from __future__ import annotations

from lantern.server.app_admin import AdminRoutes
from lantern.server.app_base import AppBase
from lantern.server.app_cheats import CheatRoutes
from lantern.server.app_common import ROUTES, SCOPE_OF, Route, check_content_digest
from lantern.server.app_requests import RequestRoutes
from lantern.server.app_saves import SaveRoutes
from lantern.server.app_sync import SyncRoutes
from lantern.server.app_titles import TitleRoutes

__all__ = ["ROUTES", "SCOPE_OF", "LanternApp", "Route", "check_content_digest"]


class LanternApp(TitleRoutes, CheatRoutes, SaveRoutes, SyncRoutes, RequestRoutes, AdminRoutes, AppBase):
    """Lantern's read routes over a `library`.

    - `uid`: the server's UUID, which never changes; `name`: what clients show.
    - `accounts`: the server's accounts, devices and invitations; with it,
      LanternApp pairs devices and issues, checks and revokes their tokens
      (features pairing, signatures and admin). `bound_only`: issue and take
      only tokens bound to a device key (SPEC.md § 5.4). `skew`: auth.skew,
      60 to 900 seconds. `verify`: the server's approval page (a path on its
      origin, or an absolute URL), `/pair` by default. `spki`: the SHA-256 of
      the server's TLS key, which invitation links carry when no CA vouches
      for it (§ 5.5). `token_lifetime`: seconds a new token lives (none: until
      revoked). `scheme`: the scheme clients reach the server by, when a proxy
      in front of it changes it (a signature covers it). `pair_page`: the
      server's approval page at `verify` (signing the user in, then
      `desk.approve()`); without it, LanternApp serves a page that shows the
      code and the key's fingerprint and approves nothing (approval then goes
      through the administration API).
    - `authenticate`: without `accounts`, resolves a request's
      `Authorization` to an Account, or None when it is not a valid one (401).
      A request without credentials is anonymous: it gets `anonymous_scopes`
      on a `public` server, nothing on a private one.
    - `secret`: seals cursors and since tokens; give the same one to every
      process of the server, and keep it across restarts, or the tokens they
      gave are refused.
    - `events`: offer the family events (SPEC.md § 18): a stream at
      <base>/v1/events, and long polls with changes?wait=; `heartbeat`,
      `event_streams` and `wait_limit` are the handshake's limits.heartbeat,
      .event_streams and .wait. An open stream is held by the process that
      answers it. The events are kept in memory, in this process: with several processes, give them all one
      `SqliteEventHub` (and the same `secret`) as `events`, and an event emitted by one reaches the streams and
      long polls of the others. `stream_probe`: how often an idle
      stream writes a blank line, to learn that its client left.
      `library_changed()` and `emit()` send events of the server's own.
    - `grant_seed`: the 32-byte seed of the server's grant key (SPEC.md
      § 19.3), which offers the family peers: grants for the files of the
      library, valid `grant_lifetime` seconds. Keep it, and keep it for
      grants alone: peers know its public key from the handshake.
    - `sync`: a SyncStore (MemorySync is one), which offers the family sync
      (SPEC.md § 20) to the accounts with sync.read and sync.write.
    - `saves`: a SaveStore (MemorySaveStore, FileSaveStore), which offers
      save backups (SPEC.md § 9) to the accounts with the scope saves, within
      `save_limits`; `encrypted_saves`: keep backups encrypted on the device
      as they come (§ 9.4), which the server never decrypts.
    - `requests`: a RequestStore (MemoryRequests), which offers requests
      (SPEC.md § 11) to the accounts with the scope requests;
      `answer_request()` decides one: done or declined.
    - `cheat_writes`: with a library that writes cheat sets (a CheatWriter,
      as MemoryLibrary is), take them from the accounts with cheats.write
      (SPEC.md § 10); without, writing answers 405.
    - `cors_origins`: the origins whose pages may read this server (SPEC.md § 2.5: "https://app.example.org"),
      or "*" for every one; none by default. An allowed origin gets Access-Control-Allow-Origin (with Vary:
      Origin) and Access-Control-Expose-Headers on every answer, errors included, and its preflights are
      answered 204 without a token. No cookie is ever read or set, and Access-Control-Allow-Credentials is
      never sent.
    - `deprecated`: routes going away, by path below the base (`/v1/...`) and `Deprecated(since, sunset, link)`: their
      answers, errors included, carry `Deprecation`, `Sunset` and `Link` (SPEC.md § 3.4, L-3.4-1, L-3.4-2).
    - `hsts`, `hsts_max_age`: Strict-Transport-Security (SPEC.md § 2, L-2-11) is sent on every answer that came over
      HTTPS (the request's scheme); `hsts=True` sends it also when TLS ends before the app (a proxy), `hsts_max_age`
      being 15552000 seconds or more (a year by default). Never over plain HTTP otherwise.
    - `uid` must be a random UUID of version 4 or 7 in lower case (§ 4.2, L-4.2-9); anything else is a ValueError.
    - A library that offers "deltas" (a ChunkSource, as MemoryLibrary(deltas=…) is) gives the chunk indexes
      of its files (SPEC.md § 22) at <base>/v1/chunks/sha256/{hex}.
    """
