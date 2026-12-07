import { createHash } from "node:crypto";
import { SCHEMA } from "../base.ts";
import { toBase64 } from "../bytes.ts";
import * as ed25519 from "../ed25519.ts";
import type { Rating } from "../generated/models.ts";
import * as ratings from "../ratings.ts";
import * as sig from "../signatures.ts";
import { short } from "../spki.ts";
import { FAMILIES } from "../vocabulary.ts";
import type { Accounts } from "./accounts.ts";
import {
  ACCOUNT_FAMILIES,
  CHEAT_BODY,
  CORS_EXPOSED,
  CORS_HEADERS,
  CORS_MAX_AGE,
  CORS_METHODS,
  checkContentDigest,
  type Handler,
  type LanternAppOptions,
  ORIGIN,
  ROUTES,
  type Route,
  SCOPE_OF,
  type Streams,
  trimSlashes,
} from "./app_common.ts";
import { checkDeprecated, type Deprecated, markDeprecated } from "./deprecation.ts";
import { type Audience, EVENT_SCOPES, EventHub, type HubEvent, type LibraryChange, sseEvent } from "./events.ts";
import {
  BODY_LIMIT,
  badRequest,
  checkUid,
  emptyResponse,
  HSTS,
  HttpProblem,
  htmlResponse,
  jsonResponse,
  methodNotAllowed,
  notFound,
  platformOf,
  problemResponse,
  ServerRequest,
  type ServerResponse,
  type StreamBody,
  unauthorized,
} from "./http.ts";
import type { Account, Authenticate, Library } from "./library.ts";
import { Cursors, pageSize, Sealer, SinceTokens, type SortKey } from "./paging.ts";
import { approvalPage, Limiter, PairingDesk, slowDown } from "./pairing.ts";
import { MemoryRequestStore, type RequestStore } from "./requests.ts";
import { MemorySaveStore, type SaveStore } from "./saves.ts";
import { MemorySyncStore, type SyncStore } from "./sync.ts";

/** The core of the server's routes: the state, events, dispatch, who calls and the handshake. Composed with the other families into LanternApp (app.ts). */
export abstract class AppBase {
  readonly library: Library;
  readonly uid: string;
  readonly name: string;
  readonly base: string;
  readonly software: [string, string] | undefined;
  readonly motd: string | undefined;
  readonly authenticate: Authenticate | undefined;
  readonly public: boolean;
  readonly anonymousScopes: ReadonlySet<string>;
  readonly pageLimit: number;
  readonly defaultPageSize: number;
  readonly cursors: Cursors;
  readonly since: SinceTokens;
  readonly fixedPlatforms: readonly string[] | undefined;
  readonly accounts: Accounts | undefined;
  readonly boundOnly: boolean;
  readonly skew: number;
  readonly verify: string;
  readonly spki: string | undefined;
  readonly scheme: string | undefined;
  readonly hsts: boolean;
  readonly pairPage: LanternAppOptions["pairPage"];
  readonly nonces: sig.NonceCache;
  readonly desk: PairingDesk | undefined;
  /** Pairing requests per address. */
  readonly pairLimiter = new Limiter(30, 60);
  /** Wrong invitation codes per address. */
  readonly attempts = new Limiter(10, 600);
  /** The journal of events, when the family `events` is on. */
  readonly hub: EventHub | undefined;
  readonly streams: Streams;
  readonly syncStore: SyncStore | undefined;
  readonly syncItems: number;
  readonly grantLifetime: number;
  readonly saveStore: SaveStore | undefined;
  readonly saveBody: number;
  readonly saveSize: number;
  readonly saveChunk: number;
  readonly savesKept: number;
  readonly encryptedSaves: boolean;
  readonly requestStore: RequestStore | undefined;
  /** The origins whose pages may read this server (SPEC.md § 2.5), `*` for every one. */
  readonly corsOrigins: ReadonlySet<string>;
  /** The routes going away (SPEC.md § 3.4), by path below the base. */
  readonly deprecated: ReadonlyMap<string, Deprecated>;
  protected readonly grantKey: Promise<ed25519.KeyPair> | undefined;
  protected readonly open = new Map<string, number>();
  onError: (error: unknown) => void;

  constructor(library: Library, options: LanternAppOptions) {
    const skew = options.skew ?? sig.SKEW;
    if (skew < sig.SKEW_RANGE[0] || skew > sig.SKEW_RANGE[1])
      throw new RangeError("skew is 60 to 900 seconds (SPEC.md § 5.4)");
    if (options.accounts !== undefined && options.authenticate !== undefined)
      throw new TypeError("accounts or authenticate, not both");
    const base = options.base ?? "/api/lantern";
    if (!base.startsWith("/")) throw new RangeError("base is a path, such as /api/lantern");
    const pageLimit = options.pageLimit ?? 500;
    if (pageLimit < 1 || pageLimit > 1000) throw new RangeError("pageLimit is 1 to 1000 (SPEC.md § 13)");
    this.library = library;
    this.uid = checkUid(options.uid);
    this.name = options.name;
    this.base = trimSlashes(base);
    this.software = options.software;
    this.motd = options.motd;
    this.authenticate = options.authenticate;
    this.public = options.public ?? true;
    this.anonymousScopes = new Set(options.anonymousScopes ?? ["library", "cheats"]);
    this.pageLimit = pageLimit;
    this.defaultPageSize = options.defaultPageSize ?? 100;
    const sealer = new Sealer(options.secret);
    this.cursors = new Cursors(sealer, options.cursorLifetime ?? 3600);
    this.since = new SinceTokens(sealer);
    this.fixedPlatforms = options.platforms;
    this.accounts = options.accounts;
    this.boundOnly = options.boundOnly ?? false;
    this.skew = skew;
    this.verify = options.verify ?? "/pair";
    this.spki = options.spki?.toLowerCase();
    this.scheme = options.scheme;
    this.hsts = options.hsts ?? options.scheme === "https";
    this.pairPage = options.pairPage;
    this.nonces = new sig.NonceCache(2 * skew, 200_000, undefined, 20_000);
    this.desk =
      options.accounts !== undefined
        ? new PairingDesk(
            options.accounts,
            options.tokenLifetime !== undefined ? { lifetime: options.tokenLifetime } : {},
          )
        : undefined;
    this.onError = options.onError ?? ((e) => console.error(e));
    const ev = options.events === false ? undefined : (options.events ?? {});
    this.streams = {
      heartbeat: ev?.heartbeat ?? 15,
      streams: ev?.streams ?? 2,
      wait: ev?.wait ?? 60,
      retry: ev?.retry ?? 5000,
      maxSeconds: ev?.maxSeconds ?? 3600,
    };
    const st = this.streams;
    if (st.heartbeat < 5 || st.heartbeat > 60) throw new RangeError("heartbeat is 5 to 60 seconds (SPEC.md § 18.4)");
    if (st.wait < 30 || st.wait > 300) throw new RangeError("wait is 30 to 300 seconds (SPEC.md § 18.4)");
    if (!Number.isInteger(st.streams) || st.streams < 1) throw new RangeError("streams is 1 or more");
    this.hub = ev !== undefined ? (ev.hub ?? new EventHub()) : undefined;
    this.syncStore = options.sync === true ? new MemorySyncStore() : options.sync;
    this.syncItems = options.syncItems ?? 10000;
    if (this.syncItems < 1 || this.syncItems > 100000) throw new RangeError("syncItems is 1 to 100,000 (SPEC.md § 13)");
    this.grantLifetime = options.peers?.lifetime ?? 600;
    if (this.grantLifetime < 1 || this.grantLifetime > 900)
      throw new RangeError("a grant lives 900 seconds at most (SPEC.md § 19.3)");
    this.grantKey =
      options.peers !== undefined
        ? options.peers.seed !== undefined
          ? ed25519.fromSeed(options.peers.seed)
          : ed25519.generate()
        : undefined;
    this.grantKey?.catch(() => undefined);
    this.saveStore = options.saves === true ? new MemorySaveStore() : options.saves;
    this.saveSize = options.saveSize ?? 1 << 30;
    this.saveBody = options.saveBody ?? Math.min(4 << 20, this.saveSize);
    this.saveChunk = options.saveChunk ?? 1 << 20;
    this.savesKept = options.savesKept ?? 10;
    for (const [what, n] of [
      ["saveBody", this.saveBody],
      ["saveSize", this.saveSize],
      ["saveChunk", this.saveChunk],
      ["savesKept", this.savesKept],
    ] as const) {
      if (!Number.isSafeInteger(n) || n < 1) throw new RangeError(`${what} is a whole number from 1`);
    }
    if (this.saveBody > this.saveSize) throw new RangeError("saveBody is at most saveSize (SPEC.md § 9.2)");
    this.encryptedSaves = options.encryptedSaves ?? true;
    this.requestStore = options.requests === true ? new MemoryRequestStore() : options.requests;
    for (const origin of options.corsOrigins ?? []) {
      if (origin !== "*" && !ORIGIN.test(origin))
        throw new RangeError(
          `${JSON.stringify(origin.slice(0, 80))} is not an origin: a scheme, a host and a port, or *`,
        );
    }
    this.corsOrigins = new Set(options.corsOrigins ?? []);
    this.deprecated = checkDeprecated(options.deprecated ?? {});
    if (this.hub !== undefined || this.requestStore !== undefined)
      library.subscribe?.((changes) => void this.libraryChanged(changes).catch((e) => this.onError(e)));
  }

  /**
   * The largest request body the adapters read (beyond it, 413): a request
   * document's, a cheat set's when the library writes them, a backup's in one
   * request and an upload's chunk when saves are on.
   */
  get bodyLimit(): number {
    let limit = BODY_LIMIT;
    if (this.library.writeCheat !== undefined) limit = Math.max(limit, CHEAT_BODY);
    if (this.saveStore !== undefined) limit = Math.max(limit, this.saveBody, this.saveChunk);
    return limit + 1024;
  }

  // Events (SPEC.md § 18).

  protected async position(): Promise<number> {
    const journal = this.library.journal();
    return journal !== undefined ? await journal.position() : 0;
  }

  /**
   * Records an event of the server's own (a request done, a backup kept): each
   * caller gets it when its scopes, account and platform allow (§ 18.2).
   * Its scope is its type's (EVENT_SCOPES) unless `audience.scope` says.
   */
  async emit(event: string, data: Record<string, unknown>, audience: Audience = {}): Promise<void> {
    if (this.hub === undefined) return;
    this.hub.emit(event, data, audience, [], await this.position());
  }

  /**
   * What changed in the library (the event `library`): a Library with
   * subscribe() tells it by itself. An open request whose title now has apps
   * is done (SPEC.md § 11).
   */
  async libraryChanged(changes: readonly LibraryChange[]): Promise<void> {
    if (changes.length === 0) return;
    if (this.hub !== undefined) this.hub.emit("library", {}, {}, [...changes], await this.position());
    if (this.requestStore !== undefined) await this.settleRequests(changes);
  }

  /** The server stops: every stream gets `shutdown` and ends (§ 18.2, L-18.2-2). */
  shutdown(retry = 30): void {
    this.hub?.shutdown(retry);
  }

  /** A token of /v1/changes and of events: the journal's position and the event's place. */
  protected token(seq: number, position: number): string {
    const journal = this.library.journal();
    return this.since.sealer.seal("s", { e: journal?.epoch ?? "", n: position, h: this.hub?.epoch ?? "", v: seq });
  }

  /** The event a stream or a long poll starts after: `since`'s, or now's; 400 for one never given, 410 too old. */
  protected eventStart(since: string | undefined): number {
    const hub = this.hub as EventHub;
    if (since === undefined) return hub.seq;
    let payload: unknown;
    try {
      payload = this.since.sealer.open("s", since);
    } catch {
      throw badRequest("Unknown event id: one this server never gave.");
    }
    const p = payload as Record<string, unknown> | null;
    const v = typeof p === "object" && p !== null ? p["v"] : undefined;
    if (typeof v !== "number" || !Number.isInteger(v)) throw badRequest("Unknown event id.");
    if (p?.["h"] !== hub.epoch || v < hub.floor)
      throw new HttpProblem(410, "gone", "This id is too old: read again, then connect without it.");
    if (v > hub.seq) throw badRequest("Unknown event id.");
    return v;
  }

  /** The events after `after` this caller may see (§ 18.2), each with its data for it. */
  protected async visible(
    account: Account,
    platform: string | undefined,
    after: number,
  ): Promise<[HubEvent, Record<string, unknown>][]> {
    const hub = this.hub as EventHub;
    const out: [HubEvent, Record<string, unknown>][] = [];
    let hide: ((platform: string, titleId: string) => boolean) | undefined;
    for (const e of hub.after(after)) {
      if (e.event === "shutdown" || e.event === "ready") continue;
      const scope = e.audience.scope ?? EVENT_SCOPES[e.event];
      // The event `request` also goes to the scope admin, whoever's request it is (SPEC.md § 11, L-11-6).
      const adminSees = e.event === "request" && account.scopes.has("admin");
      if (scope === undefined || !(account.scopes.has(scope) || adminSees) || account.state === "frozen") continue;
      if (e.audience.user !== undefined && e.audience.user !== account.name && !adminSees) continue;
      if (platform !== undefined && e.audience.platform !== undefined && e.audience.platform !== platform) continue;
      if (account.ratingCap !== undefined && e.audience.titleId !== undefined && e.audience.platform !== undefined) {
        hide ??= await this.hides(account);
        if (hide(e.audience.platform, e.audience.titleId)) continue;
      }
      if (e.event === "library") {
        const families = new Set<string>();
        const platforms = new Set<string>();
        for (const c of e.changes) {
          if (platform !== undefined && c.platform !== platform) continue;
          if (account.ratingCap !== undefined) {
            hide ??= await this.hides(account);
            if (c.titleId !== undefined && hide(c.platform, c.titleId)) continue;
            if (c.ratings !== undefined && ratings.hidden(c.ratings as Rating[], account.ratingCap)) continue;
          }
          families.add(c.family);
          platforms.add(c.platform);
        }
        if (families.size === 0) continue;
        out.push([e, { schema: SCHEMA, families: [...families].sort(), platforms: [...platforms].sort() }]);
        continue;
      }
      out.push([e, e.data]);
    }
    return out;
  }

  /** Whether a stream's caller may still read events (§ 18.1, L-18.1-8): its token not revoked, its account not frozen nor gone. */
  protected async stillAllowed(request: ServerRequest): Promise<Account | undefined> {
    try {
      const account = await this.account(request);
      this.allow(account, "events");
      return account;
    } catch {
      return undefined;
    }
  }

  /** What a caller's event slots are counted against: its token (a hash of the header) or its address. */
  protected slotKey(request: ServerRequest): string {
    const authorization = request.header("Authorization");
    return authorization ? `t:${createHash("sha256").update(authorization).digest("hex")}` : `a:${request.remote}`;
  }

  /**
   * A slot of `key`, for a stream or a waiting long poll (SPEC.md § 18.4): 429 beyond `limits.event_streams`.
   * Returns what frees it, once whatever the number of calls.
   */
  protected takeSlot(key: string): () => void {
    const held = this.open.get(key) ?? 0;
    if (held >= this.streams.streams)
      throw slowDown(
        Math.min(this.streams.heartbeat, 5),
        `At most ${this.streams.streams} event streams at once for a token (SPEC.md § 18.4).`,
      );
    this.open.set(key, held + 1);
    let released = false;
    return (): void => {
      if (released) return;
      released = true;
      const n = (this.open.get(key) ?? 1) - 1;
      if (n <= 0) this.open.delete(key);
      else this.open.set(key, n);
    };
  }

  async hEvents(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const hub = this.hub as EventHub;
    const platform = platformOf(request);
    const since = request.query.get("since") || request.header("Last-Event-ID")?.trim() || undefined;
    let last = this.eventStart(since);
    const key = this.slotKey(request);
    const release = this.takeSlot(key);
    const abort = new AbortController();
    const encoder = new TextEncoder();
    const startPosition = await this.position();
    const app = this;
    let caller = account;
    async function* stream(): AsyncGenerator<Uint8Array> {
      try {
        yield encoder.encode(`retry: ${app.streams.retry}

`);
        const readyAt = hub.after(last - 1).find((e) => e.seq === last)?.position ?? startPosition;
        yield encoder.encode(sseEvent(app.token(last, readyAt), "ready", { schema: SCHEMA }));
        const ends = Date.now() + app.streams.maxSeconds * 1000;
        let beat = Date.now();
        while (!abort.signal.aborted) {
          const top = hub.seq;
          for (const [e, data] of await app.visible(caller, platform, last)) {
            if (e.seq > top) break;
            yield encoder.encode(sseEvent(app.token(e.seq, e.position), e.event, data));
            beat = Date.now();
          }
          last = top;
          if (hub.stopping) {
            const end = hub
              .after(0)
              .filter((e) => e.event === "shutdown")
              .at(-1);
            yield encoder.encode(
              sseEvent(
                app.token(end?.seq ?? hub.seq, end?.position ?? 0),
                "shutdown",
                end?.data ?? { schema: SCHEMA, retry: 30 },
              ),
            );
            return;
          }
          const still = await app.stillAllowed(request);
          if (still === undefined) return;
          caller = still;
          if (Date.now() - beat >= app.streams.heartbeat * 1000) {
            yield encoder.encode(": heartbeat\n\n");
            beat = Date.now();
          }
          if (Date.now() >= ends) return;
          await hub.wait(Math.max(50, app.streams.heartbeat * 1000 - (Date.now() - beat)), abort.signal);
        }
      } finally {
        release();
      }
    }
    const headers = new Headers({
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
      Vary: "Authorization, Lantern-Platform",
    });
    const body: StreamBody = {
      stream: stream(),
      cancel: () => {
        abort.abort();
        release();
      },
    };
    return { status: 200, headers, body };
  }

  // Dispatch.

  /**
   * The answer to `request`: never throws (a failure of the server answers 500 `internal`). To an origin the
   * server allows it carries the CORS headers, errors included (SPEC.md § 2.5, L-2.5-2).
   */
  async handle(request: ServerRequest): Promise<ServerResponse> {
    let response: ServerResponse;
    try {
      response =
        request.method === "OPTIONS" && this.cors(request) !== undefined
          ? this.preflight(request)
          : await this.route(request);
    } catch (e) {
      if (e instanceof HttpProblem) response = problemResponse(request, e);
      else {
        this.onError(e);
        response = problemResponse(request, new HttpProblem(500, "internal", "The server failed; try again later."));
      }
    }
    markDeprecated(this.deprecated, this.base, request.path, response.headers);
    if (this.hsts) response.headers.set("Strict-Transport-Security", HSTS);
    return this.withCors(request, response);
  }

  // Browsers (SPEC.md § 2.5).

  /**
   * The Access-Control-Allow-Origin of this request: `*` or its Origin when the server allows it; undefined when it
   * does not, the request has none, or it is not to one of Lantern's routes (the handshake, or below <base>).
   */
  protected cors(request: ServerRequest): string | undefined {
    const origin = request.header("Origin")?.trim() ?? "";
    const path = request.path;
    if (
      this.corsOrigins.size === 0 ||
      origin === "" ||
      !(path === "/.well-known/lantern" || path.startsWith(`${this.base}/`))
    )
      return undefined;
    if (this.corsOrigins.has("*")) return "*";
    return this.corsOrigins.has(origin) ? origin : undefined;
  }

  /**
   * A browser's preflight: 204, without a token, naming what the page may send. An OPTIONS that is not one of an
   * origin the server allows is a method no route takes (405).
   */
  protected preflight(request: ServerRequest): ServerResponse {
    if (!request.header("Access-Control-Request-Method")) throw methodNotAllowed(CORS_METHODS.split(", "));
    const asked = (request.header("Access-Control-Request-Headers") ?? "")
      .split(",")
      .map((h) => h.trim())
      .filter((h) => h !== "");
    const known = new Map(CORS_HEADERS.map((h) => [h.toLowerCase(), h]));
    const allowed = asked.map((h) => known.get(h.toLowerCase())).filter((h): h is string => h !== undefined);
    const response = emptyResponse(request, 204);
    response.headers.set("Access-Control-Allow-Methods", CORS_METHODS);
    response.headers.set("Access-Control-Allow-Headers", (allowed.length > 0 ? allowed : CORS_HEADERS).join(", "));
    response.headers.set("Access-Control-Max-Age", String(CORS_MAX_AGE));
    response.headers.set("Cache-Control", "no-store");
    if (request.header("Access-Control-Request-Private-Network")?.trim().toLowerCase() === "true")
      response.headers.set("Access-Control-Allow-Private-Network", "true");
    return response;
  }

  /** `response` with the headers a page of an allowed origin needs (SPEC.md § 2.5); never Allow-Credentials. */
  withCors(request: ServerRequest, response: ServerResponse): ServerResponse {
    if (this.corsOrigins.size === 0) return response;
    const allowed = this.cors(request);
    if (allowed !== undefined) {
      response.headers.set("Access-Control-Allow-Origin", allowed);
      if (!(request.method === "OPTIONS" && response.status === 204))
        response.headers.set("Access-Control-Expose-Headers", CORS_EXPOSED);
    }
    if (!this.corsOrigins.has("*")) {
      const vary = response.headers.get("Vary") ?? "";
      if (!/(^|,\s*)origin\s*(,|$)/i.test(vary))
        response.headers.set("Vary", vary === "" ? "Origin" : `${vary}, Origin`);
    }
    return response;
  }

  /** Whether `path` is one of Lantern's: the handshake, below <base>/v1/, or the approval page. */
  owns(path: string): boolean {
    return (
      path === "/.well-known/lantern" ||
      path === `${this.base}/v1` ||
      path.startsWith(`${this.base}/v1/`) ||
      (this.verifyPath !== undefined && path === this.verifyPath)
    );
  }

  /** The approval page's path, when it is on this server and LanternApp pairs. */
  get verifyPath(): string | undefined {
    return this.accounts !== undefined && this.verify.startsWith("/") ? this.verify : undefined;
  }

  async approval(request: ServerRequest): Promise<ServerResponse> {
    if (this.pairPage !== undefined) return this.pairPage(request);
    if (request.method !== "GET" && request.method !== "HEAD") throw methodNotAllowed(["GET", "HEAD"]);
    const code = (request.query.get("code") || request.query.get("invitation") || "").slice(0, 64);
    const page = approvalPage({
      fingerprint: this.spki !== undefined ? short(this.spki) : undefined,
      code,
      message: "Sign in on this server to approve a device: an administrator approves it from an admin app.",
      action: this.verify,
    });
    return htmlResponse(request, page);
  }

  /**
   * The query as SPEC.md § 2.4 reads it: a parameter given twice is 400, an empty value is absent. The target
   * stays as sent (a signature covers it).
   */
  private plainQuery(request: ServerRequest): ServerRequest {
    const q = request.target.indexOf("?");
    if (q >= 0) {
      const seen = new Set<string>();
      for (const [name] of new URLSearchParams(request.target.slice(q + 1))) {
        if (seen.has(name)) throw badRequest("Each query parameter is given once.");
        seen.add(name);
      }
    }
    const kept = [...request.query].filter(([, v]) => v !== "");
    if (kept.length === request.query.size) return request;
    return new ServerRequest({
      method: request.method,
      path: request.path,
      query: kept,
      headers: request.headers,
      body: request.body,
      scheme: request.scheme,
      target: request.target,
      remote: request.remote,
    });
  }

  async route(original: ServerRequest): Promise<ServerResponse> {
    const request = this.plainQuery(original);
    const path = request.path;
    if (this.verifyPath !== undefined && path === this.verifyPath) return this.approval(request);
    if (path === "/.well-known/lantern" || path === `${this.base}/v1` || path === `${this.base}/v1/`) {
      const account = await this.account(request);
      await this.checkSignature(request, account);
      if (request.method !== "GET" && request.method !== "HEAD") throw methodNotAllowed(["GET", "HEAD"]);
      return jsonResponse(request, await this.handshake(account));
    }
    const prefix = `${this.base}/v1/`;
    if (!path.startsWith(prefix)) throw notFound("No such route on this server.");
    const segments = path.slice(prefix.length).split("/");
    let matched = ROUTES.filter(
      (r) =>
        r.pattern.length === segments.length &&
        r.pattern.every((p, i) => p === segments[i] || (p === "{}" && segments[i] !== "")),
    ).map((r) => ({ route: r, args: segments.filter((_, i) => r.pattern[i] === "{}") }));
    if (matched.length === 0) throw notFound("No such route on this server.");
    matched = matched.filter((m) => this.offered(m.route.family));
    if (matched.length === 0) throw notFound("This server does not offer it.");
    // A literal segment beats a wildcard one: GET /homebrew/updates is the POST route's (405), not an entry named
    // "updates" (404).
    const literal = (m: { route: Route }) => m.route.pattern.filter((p) => p !== "{}").length;
    const best = Math.max(...matched.map(literal));
    matched = matched.filter((m) => literal(m) === best);
    const account = await this.account(request);
    await this.checkSignature(request, account);
    const chosen = matched.find((m) => m.route.methods.includes(request.method));
    if (chosen === undefined) throw methodNotAllowed([...new Set(matched.flatMap((m) => m.route.methods))]);
    this.allow(account, chosen.route.family);
    const handler = (this as unknown as Record<string, Handler | undefined>)[chosen.route.handler] as Handler;
    return handler.call(this, request, account, chosen.args);
  }

  // Who calls, and what they may do (SPEC.md § 4.2, § 5.1).

  async account(request: ServerRequest): Promise<Account> {
    const header = request.header("Authorization");
    if (!header) return { scopes: this.public ? this.anonymousScopes : new Set(), state: "anonymous" };
    const space = header.trim().indexOf(" ");
    const scheme = space < 0 ? header.trim() : header.trim().slice(0, space);
    const value =
      space < 0
        ? ""
        : header
            .trim()
            .slice(space + 1)
            .trim();
    if (scheme.toLowerCase() !== "bearer" || !value) throw unauthorized("Send a token: Authorization: Bearer <token>.");
    const account = this.accounts !== undefined ? await this.accountOf(value) : await this.authenticate?.(request);
    if (account === undefined) throw unauthorized("Unknown, revoked or expired token.", true);
    return account;
  }

  /** The caller of a token the server issued: its device's scopes, cut back to its account's. */
  async accountOf(token: string): Promise<Account | undefined> {
    if (this.accounts === undefined) return undefined;
    const device = await this.accounts.deviceOf(token);
    const user = device !== undefined ? await this.accounts.user(device.user) : undefined;
    if (device === undefined || user === undefined) return undefined;
    const account: Account = {
      scopes: new Set(device.scopes.filter((s) => user.scopes.includes(s))),
      state: user.state === "frozen" || device.suspended === true ? "frozen" : "active",
      name: user.name,
      device: device.id,
    };
    if (device.key !== undefined) account.key = device.key;
    const cap = ratings.stricter(device.ratingCap, user.ratingCap);
    if (cap !== undefined) account.ratingCap = cap;
    account.deviceName = device.device;
    return account;
  }

  // Signed requests (SPEC.md § 5.4).

  signatureProblem(
    request: ServerRequest,
    code: sig.RefusalCode,
    detail: string,
    withToken: boolean,
    keyId?: string,
  ): HttpProblem {
    const titles: Record<sig.RefusalCode, string> = {
      signature_required: "Signature required",
      signature_invalid: "Signature invalid",
      signature_expired: "Signature expired",
      signature_replayed: "Signature replayed",
    };
    return new HttpProblem(401, code, detail, {
      title: titles[code],
      headers: {
        "WWW-Authenticate": `Bearer realm="lantern"${withToken ? ', error="invalid_token"' : ""}`,
        "Accept-Signature": sig.acceptSignature(withToken, request.body.length > 0, keyId),
      },
    });
  }

  /** Checks the request's signature by `publicKey`, or throws its 401; then its body against its Content-Digest. */
  async verifySignature(request: ServerRequest, publicKey: Uint8Array, withToken: boolean): Promise<void> {
    let uri: string;
    try {
      uri = request.targetUri(this.scheme);
    } catch {
      throw badRequest("No Host this server can read.");
    }
    try {
      await sig.verifyRequest(request.method, uri, request.headers, publicKey, {
        withToken,
        withBody: request.body.length > 0,
        nonces: this.nonces,
        skew: this.skew,
      });
    } catch (e) {
      if (e instanceof sig.Refused)
        throw this.signatureProblem(request, e.code, e.detail, withToken, sig.keyid(publicKey));
      if (e instanceof sig.NonceCacheFull)
        throw slowDown(1, "Too many signed requests are being tracked; try again in a moment.");
      throw e;
    }
    if (request.body.length > 0) checkContentDigest(request);
  }

  async checkSignature(request: ServerRequest, account: Account): Promise<void> {
    if (account.key !== undefined) await this.verifySignature(request, account.key, true);
    else if (this.boundOnly && account.state !== "anonymous") {
      throw this.signatureProblem(
        request,
        "signature_required",
        "This server takes only tokens bound to a device key: pair this device again, with a key.",
        true,
      );
    }
  }

  offered(family: string): boolean {
    if (family === "changes|events") return this.offered("changes") || this.offered("events");
    if (family === "events") return this.hub !== undefined;
    if (family === "peers") return this.grantKey !== undefined && this.library.families.has("library");
    if (family === "sync") return this.syncStore !== undefined;
    if (family === "saves") return this.saveStore !== undefined && this.saveStore.available !== false;
    if (family === "encrypted_saves") return this.encryptedSaves && this.offered("saves");
    if (family === "requests") return this.requestStore !== undefined;
    if (family === "deltas") return this.library.families.has("deltas") && this.library.chunks !== undefined;
    if (family === "sections") return this.library.families.has("sections") && this.library.sections !== undefined;
    if (family === "pairing" || family === "signatures" || family === "admin") return this.accounts !== undefined;
    if (family === "changes") return this.library.families.has("library") && this.library.journal() !== undefined;
    return this.library.families.has(family);
  }

  allow(account: Account, family: string): void {
    if (family === "changes|events") {
      try {
        this.allow(account, "changes");
      } catch (e) {
        if (!(e instanceof HttpProblem)) throw e;
        this.allow(account, "events");
      }
      return;
    }
    if (!this.offered(family)) throw notFound("This server does not offer it.");
    if (family === "pairing") return; // whoever reaches the server may ask to pair (SPEC.md § 4.2, § 5.2)
    if (account.state === "anonymous" && (!this.public || ACCOUNT_FAMILIES.has(family)))
      throw unauthorized("This server asks for a token.");
    if (account.state === "frozen")
      throw new HttpProblem(403, "account_frozen", "This account may do nothing for now.", { title: "Account frozen" });
    if (family === "events") {
      // Offered to whoever may read one kind of event (SPEC.md § 18.2).
      if (![...new Set(Object.values(EVENT_SCOPES))].some((s) => account.scopes.has(s)))
        throw new HttpProblem(403, "forbidden", "This account may read no event.");
      return;
    }
    const scope = SCOPE_OF[family];
    if (scope === undefined || !account.scopes.has(scope))
      throw new HttpProblem(403, "forbidden", `This account lacks the scope ${scope}.`);
  }

  features(account: Account): Record<string, number> {
    const out: Record<string, number> = {};
    for (const family of FAMILIES) {
      try {
        if (!(family in SCOPE_OF) && family !== "events") throw notFound();
        this.allow(account, family);
        out[family] = SCHEMA;
      } catch (e) {
        if (!(e instanceof HttpProblem)) throw e;
        out[family] = 0;
      }
    }
    // The same for every caller (SPEC.md § 4.2): whoever reaches the server may pair, with a key.
    out["pairing"] = out["signatures"] = this.accounts !== undefined ? SCHEMA : 0;
    return out;
  }

  /** The platforms the server has something for (SPEC.md § 4.2). */
  async platforms(): Promise<string[]> {
    if (this.fixedPlatforms !== undefined) return [...new Set(this.fixedPlatforms)].filter((p) => p !== "web").sort();
    const found = new Set<string>();
    const lib = this.library;
    if (lib.families.has("library")) for (const a of await lib.apps()) found.add(a.platform);
    if (lib.families.has("titles")) for (const t of await lib.titles([])) found.add(t.platform);
    if (lib.families.has("homebrew")) for (const h of await lib.homebrew([])) found.add(h.platform);
    if (lib.families.has("cheats")) for (const c of await lib.cheats()) found.add(c.platform);
    found.delete("web"); // a browser has nothing to install (Annex A.7, L-A.7-1)
    return [...found].sort();
  }

  /** The handshake document (SPEC.md § 4.2) for `account`. */
  async handshake(account: Account): Promise<Record<string, unknown>> {
    const acc: Record<string, unknown> = { state: account.state, scopes: [...account.scopes].sort() };
    if (account.name) acc["name"] = account.name;
    if (account.state !== "anonymous") acc["bound"] = account.key !== undefined;
    if (account.ratingCap !== undefined) acc["rating_cap"] = account.ratingCap;
    const doc: Record<string, unknown> = { schema: SCHEMA, uid: this.uid, name: this.name };
    if (this.software) doc["software"] = { name: this.software[0], version: this.software[1] };
    doc["base"] = this.base;
    doc["versions"] = [1];
    doc["platforms"] = await this.platforms();
    if (this.motd) {
      doc["motd"] = this.motd;
      doc["language"] = "en";
    }
    const features = this.features(account);
    doc["account"] = acc;
    doc["features"] = features;
    if (features["signatures"]) doc["auth"] = { bearer_only: !this.boundOnly, skew: this.skew };
    if (features["peers"] && this.grantKey !== undefined) {
      doc["peers"] = { key: toBase64((await this.grantKey).publicKey), grant_lifetime: this.grantLifetime };
    }
    const limits: Record<string, number> = { page_size: this.pageLimit };
    if (features["events"]) {
      limits["heartbeat"] = this.streams.heartbeat;
      limits["event_streams"] = this.streams.streams;
      limits["wait"] = this.streams.wait;
    }
    if (features["sync"]) limits["sync_items"] = this.syncItems;
    if (features["saves"]) {
      limits["save_body"] = this.saveBody;
      limits["save_size"] = this.saveSize;
      limits["saves_kept_per_title"] = this.savesKept;
    }
    doc["limits"] = limits;
    return doc;
  }

  // Rating caps (SPEC.md § 5.6).

  /** Whether the caller's rating cap hides the title (platform, title_id), its apps and cheat sets. */
  async hides(account: Account): Promise<(platform: string, titleId: string) => boolean> {
    const capOf = account.ratingCap;
    if (capOf === undefined) return () => false;
    const rated = new Map<string, readonly Rating[]>();
    if (this.library.families.has("titles")) {
      for (const t of await this.library.titles([])) rated.set(`${t.platform}/${t.title_id}`, t.ratings ?? []);
    }
    return (platform, titleId) => ratings.hidden(rated.get(`${platform}/${titleId}`) ?? [], capOf);
  }

  /** Whether the file is a hidden app's or a hidden homebrew's (SPEC.md § 5.6). */
  async fileHidden(account: Account, fileId: string): Promise<boolean> {
    if (account.ratingCap === undefined) return false;
    const hide = await this.hides(account);
    const tail = `/files/${fileId}`;
    for (const a of await this.library.apps()) if (a.file.endsWith(tail) && hide(a.platform, a.title_id)) return true;
    if (this.library.families.has("homebrew")) {
      for (const e of await this.library.homebrew([])) {
        const files = [e.package, ...(e.packages ?? [])].map((p) => p.file);
        if (files.some((f) => f.endsWith(tail)) && ratings.hidden(e.ratings, account.ratingCap)) return true;
      }
    }
    return false;
  }

  // Shared by the families.

  /** The account a backup or request is kept for: 403 for a caller without one. */
  static owner(account: Account): string {
    if (account.name === undefined)
      throw new HttpProblem(403, "forbidden", "This is kept per account: this caller has none.");
    return account.name;
  }

  protected size(request: ServerRequest): number {
    return pageSize(request.query.get("page_size"), this.defaultPageSize, this.pageLimit);
  }
  protected adminPage(
    request: ServerRequest,
    docs: Record<string, unknown>[],
    scope: string,
    key: (d: Record<string, unknown>) => SortKey,
  ): ServerResponse {
    const page = this.cursors.page(docs, key, {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    return jsonResponse(request, { schema: SCHEMA, items: page.items, total: page.total, next: page.next });
  }

  /** Open requests whose title now has apps in the library are done (SPEC.md § 11). */
  protected abstract settleRequests(changes: readonly LibraryChange[]): Promise<void>;
}
