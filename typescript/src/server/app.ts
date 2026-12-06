import { AppAdmin } from "./app_admin.ts";
import { CHEAT_BODY, checkContentDigest, type LanternAppOptions } from "./app_common.ts";

export { CHEAT_BODY, checkContentDigest, type LanternAppOptions };
/**
 * The reference routes of Lantern, over a Library: what a server author mounts
 * in an existing app (node:http through `nodeHandler()`, or any framework of
 * web Requests through `fetchHandler()`) to serve Lantern.
 *
 *     const app = new LanternApp(library, { uid: "6f1c2a8e-…", name: "Living room shelf", accounts });
 *     const response = await app.handle(ServerRequest.fromTarget("GET", "/api/lantern/v1/apps", …));
 *
 * It answers the handshake (at /.well-known/lantern and <base>/v1/), the
 * families library (apps, what is missing, files), changes (with a journal),
 * sections, titles, homebrew, cheats (reading, and writing over a Library
 * that writes), save backups (§ 9, over a SaveStore: in one request and
 * resumable, encrypted ones kept as sent), requests (§ 11, over a
 * RequestStore), events (a stream and long polls, § 18), peers (grants
 * signed by the server's own key, § 19.3), sync (§ 20, over a SyncStore) and
 * deltas (chunk indexes, § 22, over a Library that gives `chunks()`). For a
 * browser's page (§ 2.5) it answers preflights and adds the CORS headers for
 * the origins `corsOrigins` names.
 * A family it is not given is refused with 404 (its feature is 0). Who calls
 * is decided one of two ways:
 *
 * - with `accounts` (MemoryAccounts, or one over the server's database),
 *   LanternApp issues the tokens itself: pairing (§ 5.2) with or without a
 *   device key, signed requests checked with a replay cache and a skew (§ 5.4),
 *   invitations (§ 5.5), rating caps (§ 5.6) and the administration API (§ 5.7),
 *   deleting accounts included;
 * - with an `authenticate` hook, the server resolves its own tokens to an
 *   Account; one with a `key` is still checked for its signature.
 *
 * Its counterpart in Python is python/src/lantern/server/app.py's LanternApp.
 */

export class LanternApp extends AppAdmin {}
