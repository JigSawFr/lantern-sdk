import { DocumentError, LanternError, SCHEMA } from "../base.ts";
import { schemaOf } from "../documents.ts";
import {
  InsecureTransport,
  NewerSchema,
  problemError,
  SignatureExpired,
  SignatureReplayed,
  UnexpectedResponse,
  Unsupported,
} from "../errors.ts";
import type { Handshake, RatingCap } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { JSON_TYPE, mediaType, origin, PLATFORM_HEADER, plainHttpAllowed, quote, splitZone } from "../http.ts";
import { JSON_DOCUMENT, loadJson, printable } from "../limits.ts";
import type { ServerRecord } from "../pinning.ts";
import { type HasherFactory, sha256Factory } from "../sha256.ts";
import { DeviceKey, SKEW } from "../signatures.ts";
import type { SyncState } from "../sync.ts";
import { isPlatform } from "../vocabulary.ts";
import {
  ACCEPT_SCHEMA,
  type Call,
  type ClientOptions,
  type Deprecation,
  ERROR_BODY,
  reject,
  trimSlashes,
  USER_AGENT,
} from "./client_common.ts";
import {
  BearerToken,
  DeviceSigner,
  FetchTransport,
  Pipeline,
  type RequestSigner,
  readBody,
  type Transport,
  type TransportRequest,
} from "./transport.ts";

/** The state, the plumbing of every call and the handshake. Composed with the other families into LanternClient (client.ts). */
export abstract class ClientBase {
  readonly root: string;
  /** The zone of a link-local address the server was given with (`[fe80::1%25eth0]`), which `root` cannot hold. */
  readonly zone: string | undefined;
  /** Whether the platform goes in the query (Annex A.7), not in a header. */
  readonly platformInQuery: boolean;
  readonly userAgent: string;
  readonly transport: Transport;
  readonly timeout: number;
  readonly hash: HasherFactory;
  platform: string | undefined;
  acceptLanguage: string | undefined;
  base: string | undefined;
  /** The last handshake read. */
  hello: Handshake | undefined;
  /** Seconds to add to this device's clock to read the server's (SPEC.md § 5.4, Annex B.9). */
  clockOffset = 0;
  /** The fingerprint of the key of the last TLS connection, when the transport said. */
  lastSpki: string | undefined;
  /** What the server said is deprecated (SPEC.md § 3.4), once each. */
  readonly deprecations: Deprecation[] = [];
  /** The address of the last upload left unfinished, to resume (uploadSave(…, { resume })). */
  lastUpload: string | undefined;
  readonly pipeline: Pipeline;
  protected readonly elsewhere: (options: { verify: boolean }) => Transport;
  protected sync: SyncState | undefined;
  protected readonly extractable: boolean;
  protected readonly onDeprecation: (d: Deprecation) => void;
  protected _key: DeviceKey | undefined;

  constructor(url: string, options: ClientOptions = {}) {
    const { url: bare, zone } = splitZone(url.includes("://") ? url : `https://${url}`);
    const full = bare;
    this.zone = zone;
    if (!plainHttpAllowed(full))
      throw new InsecureTransport(`${full}: plain HTTP is allowed only to a loopback address (SPEC.md § 2)`);
    if (options.token !== undefined && options.credentials !== undefined)
      throw new TypeError("token or credentials, not both");
    if (options.key !== undefined && options.signer !== undefined) throw new TypeError("key or signer, not both");
    if (options.transport !== undefined && (options.pin !== undefined || options.verify === false)) {
      throw new TypeError("pin and verify make the default transport: set them on the transport given");
    }
    const parsed = new URL(full);
    this.root = `${parsed.protocol}//${parsed.host}`;
    const userAgent = options.userAgent ?? USER_AGENT;
    const [name = ""] = userAgent.split("/");
    if (!userAgent.includes("/") || name === "" || name.includes(" "))
      throw new RangeError("User-Agent is <Name>/<version> (SPEC.md § 2)");
    this.userAgent = userAgent;
    if (options.platform !== undefined && !isPlatform(options.platform))
      throw new RangeError(`${options.platform} is not a platform's name`);
    this.platform = options.platform;
    this.platformInQuery = options.platformInQuery ?? false;
    this.acceptLanguage = options.acceptLanguage;
    this.base = options.base !== undefined ? ClientBase.checkBase(options.base) : undefined;
    this.timeout = options.timeout ?? 30;
    this.hash = options.hash ?? sha256Factory;
    this.extractable = options.extractableKeys ?? false;
    this.onDeprecation =
      options.onDeprecation ??
      ((d) =>
        console.warn(
          `lantern: ${d.what} is deprecated since ${d.since}, sunset ${d.sunset ?? "unknown"} ${d.link ?? ""}`,
        ));
    if (options.transport !== undefined) this.transport = options.transport;
    else if (options.pin !== undefined || options.verify === false) {
      if (options.transportFactory === undefined) {
        throw new Unsupported(
          "pinning a key needs a transport that can: NodeTransport (lantern-protocol/node); a browser trusts its CA store alone",
        );
      }
      this.transport = options.transportFactory({
        ...(options.pin !== undefined ? { pin: options.pin } : {}),
        verify: options.verify ?? true,
      });
    } else this.transport = options.transportFactory?.({ verify: true }) ?? new FetchTransport();
    this.elsewhere = options.elsewhere ?? (() => new FetchTransport());
    if (zone !== undefined) {
      if (this.transport.useZone === undefined)
        throw new Unsupported(
          `${url}: an address with a zone needs a transport that can connect to one: NodeTransport (lantern-protocol/node)`,
        );
      this.transport.useZone(parsed.hostname, zone);
    }
    const credentials = options.token !== undefined ? new BearerToken(options.token) : options.credentials;
    this.pipeline = new Pipeline(origin(full), credentials, options.signer);
    if (options.key !== undefined) this.setToken(options.token, options.key);
  }

  /**
   * A client of a server the device paired with: its token, signed with its
   * device key when bound, over its pinned key when no CA vouches for it
   * (SPEC.md § 5.3, § 5.4). `key` is the device key when the record does not
   * hold its seed (a CryptoKey kept in IndexedDB).
   */
  static async paired<C extends ClientBase>(
    this: new (
      url: string,
      options?: ClientOptions,
    ) => C,
    record: ServerRecord,
    options: ClientOptions = {},
  ): Promise<C> {
    const key = options.key ?? (record.key !== undefined ? await DeviceKey.fromBase64(record.key) : undefined);
    const extra: ClientOptions = {};
    if (record.spki !== undefined && options.transport === undefined) extra.pin = record.spki;
    if (key !== undefined) extra.key = key;
    return new this(record.url, { ...options, ...extra, token: record.token });
  }

  static checkBase(base: string): string {
    if (!base.startsWith("/") || base.startsWith("//") || base.includes("?") || base.includes("#")) {
      throw new DocumentError(`base ${JSON.stringify(base.slice(0, 80))} is not a path on the server's origin`);
    }
    return trimSlashes(base);
  }

  /** Set or clear the token of later calls, and the device key it is bound to. */
  setToken(token: string | undefined, key?: DeviceKey): void {
    if (token !== undefined) this.pipeline.credentials = new BearerToken(token);
    else if (key === undefined) this.pipeline.credentials = undefined;
    this._key = key;
    this.pipeline.signer = key !== undefined ? new DeviceSigner(key, () => this.now()) : undefined;
  }

  /** The device key requests are signed with, if any. */
  get key(): DeviceKey | undefined {
    return this._key;
  }

  /** The rating cap the token carries, as the last handshake showed it (SPEC.md § 5.6). */
  get ratingCap(): RatingCap | undefined {
    return this.hello?.account.rating_cap;
  }

  async close(): Promise<void> {
    await this.transport.close?.();
  }

  /** The time to sign with: this device's clock, corrected by its offset to the server's. */
  now(): number {
    return Date.now() / 1000 + this.clockOffset;
  }

  // Plumbing.

  /** The server's address as a record keeps it: its root, with its zone (RFC 6874) when it has one. */
  serverUrl(): string {
    if (this.zone === undefined) return `${this.root}/`;
    const close = this.root.indexOf("]"); // the end of the IPv6 host, the one place the zone goes
    return `${this.root.slice(0, close)}%25${this.zone}${this.root.slice(close)}/`;
  }

  /** An absolute URL for a path or URL a document gave (`file`, `poll`…), on the server's origin unless it names another. */
  url(path: string): string {
    // A space or a control character (CR, LF, NUL, DEL) would end the request line it goes into, and `URL` would
    // drop a CR or LF without a word: refused as it is.
    if ([...path].some((ch) => ch <= " " || ch === "\u007f"))
      throw new UnexpectedResponse(`an address the server gave is malformed: ${JSON.stringify(path.slice(0, 100))}`);
    return new URL(path, `${this.root}/`).toString();
  }

  /** An address a document gave, made absolute: it must be on the server's origin. */
  onOrigin(address: string, what: string): string {
    const url = this.url(address);
    let same = false;
    try {
      const o = origin(url);
      same =
        o.scheme === this.pipeline.server.scheme &&
        o.host === this.pipeline.server.host &&
        o.port === this.pipeline.server.port;
    } catch {
      same = false;
    }
    if (!same)
      throw new UnexpectedResponse(`${what}: ${JSON.stringify(address.slice(0, 100))} is not on the server's origin`);
    return url;
  }

  v1(path: string): string {
    if (this.base === undefined) throw new LanternError("no base yet: read the handshake first");
    return `${this.root}${this.base}/v1${path}`;
  }

  protected async ensureBase(): Promise<void> {
    if (this.base === undefined) await this.handshake();
  }

  /** A request, its headers set, then its credentials and signature (for the server's origin only). */
  async prepare(
    method: string,
    url: string,
    options: {
      body?: object;
      raw?: Uint8Array;
      headers?: Record<string, string>;
      anonymous?: boolean;
      signer?: RequestSigner;
    } = {},
  ): Promise<TransportRequest> {
    if (!plainHttpAllowed(url))
      throw new InsecureTransport(`${url}: plain HTTP is allowed only to a loopback address (SPEC.md § 2)`);
    const h = new Headers({
      "User-Agent": this.userAgent,
      Accept: JSON_TYPE,
      "Accept-Encoding": "identity",
      "Accept-Schema": ACCEPT_SCHEMA,
    });
    if (this.acceptLanguage) h.set("Accept-Language", this.acceptLanguage);
    if (this.platform && !this.platformInQuery) h.set(PLATFORM_HEADER, this.platform);
    const target =
      this.platform && this.platformInQuery && this.namesPlatform(url)
        ? `${url}${url.includes("?") ? "&" : "?"}platform=${quote(this.platform)}`
        : url;
    let raw = options.raw;
    if (options.body !== undefined) {
      raw = new TextEncoder().encode(JSON.stringify(options.body));
      h.set("Content-Type", JSON_TYPE);
    }
    for (const [k, v] of Object.entries(options.headers ?? {})) h.set(k, v);
    const request: TransportRequest = { method, url: target, headers: h, body: raw };
    if (options.anonymous || options.signer !== undefined) {
      const pipeline = new Pipeline(
        this.pipeline.server,
        options.anonymous ? undefined : this.pipeline.credentials,
        options.signer,
      );
      return pipeline.prepare(request);
    }
    return this.pipeline.prepare(request);
  }

  /** Whether `url` is a route of this server that takes `?platform=` and does not have it yet (not a file). */
  protected namesPlatform(url: string): boolean {
    if (!url.startsWith(`${this.root}${this.base ?? ""}/v1/`) || url.includes("/files/")) return false;
    const query = url.includes("?") ? url.slice(url.indexOf("?") + 1) : "";
    return !query.split("&").some((p) => p.startsWith("platform="));
  }

  protected note(what: string, headers: Headers): void {
    const since = headers.get("Deprecation");
    if (!since) return;
    const links = (headers.get("Link") ?? "").split(",").filter((p) => p.includes('rel="deprecation"'));
    const link = links[0]?.split(";")[0]?.trim().replace(/^<|>$/g, "");
    const sunset = headers.get("Sunset");
    const found: Deprecation = {
      what,
      since: printable(since, 64),
      sunset: sunset ? printable(sunset, 64) : undefined,
      link: link || undefined,
    };
    if (!this.deprecations.some((d) => d.what === found.what && d.since === found.since && d.sunset === found.sunset)) {
      this.deprecations.push(found);
      this.onDeprecation(found);
    }
  }

  protected serverOffset(headers: Headers): number | undefined {
    const value = headers.get("Date");
    if (!value) return undefined;
    const when = Date.parse(value);
    return Number.isNaN(when) ? undefined : when / 1000 - Date.now() / 1000;
  }

  /** Takes the offset of the server's Date after a 401 signature_expired (SPEC.md § 5.4); false when it changes nothing. */
  adjustClock(headers: Headers): boolean {
    const offset = this.serverOffset(headers);
    if (offset === undefined || Math.abs(offset - this.clockOffset) < 1) return false;
    this.clockOffset = offset;
    return true;
  }

  skew(): number {
    return this.hello?.auth?.skew ?? SKEW;
  }

  protected error(what: string, status: number, headers: Headers, body: Uint8Array): LanternError {
    if (status >= 300 && status < 400)
      return new UnexpectedResponse(`${what}: a redirect (${status}), which Lantern never sends`, status);
    if (status >= 400) return problemError(status, body, headers);
    return new UnexpectedResponse(`${what}: status ${status}`, status);
  }

  protected async send<T>(call: Call<T>): Promise<T> {
    if (!call.wellKnown && call.url === undefined && this.base === undefined) await this.handshake();
    let url = call.url ?? (call.wellKnown ? `${this.root}/.well-known/lantern` : this.v1(call.path ?? ""));
    if (call.query !== undefined && call.query.length > 0) {
      url += `?${call.query.map(([k, v]) => `${quote(k)}=${quote(v).replaceAll("%2C", ",")}`).join("&")}`;
    }
    for (let attempt = 0; ; attempt++) {
      const options: Parameters<ClientBase["prepare"]>[2] = {};
      if (call.body !== undefined) options.body = call.body;
      if (call.raw !== undefined) options.raw = call.raw;
      if (call.headers !== undefined) options.headers = call.headers;
      if (call.anonymous) options.anonymous = true;
      if (call.signer !== undefined) options.signer = call.signer;
      const request = await this.prepare(call.method, url, options);
      const response = await this.transport.send(request, { timeout: call.timeout ?? this.timeout });
      this.lastSpki = response.spki;
      try {
        return await this.finish(call, response.status, response.headers, async (ok) => {
          if (ok) return readBody(response, JSON_DOCUMENT, call.what);
          try {
            return await readBody(response, ERROR_BODY, call.what);
          } catch (e) {
            if (e instanceof DocumentError) return new Uint8Array();
            throw e;
          }
        });
      } catch (e) {
        if (!(e instanceof LanternError) || attempt > 0 || !request.headers.has("Signature")) throw e;
        if (e instanceof SignatureExpired) {
          if (!this.adjustClock(e.headers)) throw e;
        } else if (!(e instanceof SignatureReplayed)) throw e;
      } finally {
        await response.cancel();
      }
    }
  }

  protected async finish<T>(
    call: Call<T>,
    status: number,
    headers: Headers,
    body: (ok: boolean) => Promise<Uint8Array>,
  ): Promise<T> {
    this.note(call.what, headers);
    if ((call.statuses ?? [200]).includes(status)) {
      if (mediaType(headers.get("Content-Type")) !== JSON_TYPE) {
        throw new UnexpectedResponse(
          `${call.what}: Content-Type ${JSON.stringify(headers.get("Content-Type"))}, not JSON`,
          status,
        );
      }
      const doc = loadJson(await body(true), { where: call.what });
      const schema = schemaOf(doc, call.what);
      if (schema > SCHEMA) throw new NewerSchema(call.what, schema);
      if (call.read === undefined) return reject();
      const result = call.read(doc, call.what);
      if (call.wellKnown) {
        this.hello = this.acceptHandshake(result as Handshake);
        this.observeClock(headers);
      }
      return result;
    }
    if (call.emptyStatuses?.includes(status) && call.empty !== undefined) return call.empty(status, headers);
    throw this.error(call.what, status, headers, await body(false));
  }

  protected acceptHandshake(hello: Handshake): Handshake {
    if (!hello.versions.includes(1)) throw new LanternError("the server does not serve version 1 of the protocol");
    if (this.base === undefined) this.base = ClientBase.checkBase(hello.base);
    return hello;
  }

  /** After the handshake (Annex B.9): a clock off by half the server's window or more signs with the server's time. */
  protected observeClock(headers: Headers): void {
    const offset = this.serverOffset(headers);
    if (offset !== undefined && Math.abs(offset - this.clockOffset) >= this.skew() / 2) this.clockOffset = offset;
  }

  protected async *pages<P, I>(
    call: Call<P>,
    items: (page: P) => I[],
    next: (page: P) => string | null | undefined,
  ): AsyncGenerator<I> {
    const seen = new Set<string>();
    let current = call;
    for (;;) {
      const page = await this.send(current);
      yield* items(page);
      const following = next(page);
      if (following === null || following === undefined) return;
      if (seen.has(following)) throw new UnexpectedResponse(`${call.what}: the server gave the same cursor twice`);
      seen.add(following);
      current = {
        ...current,
        query: [...(current.query ?? []).filter(([k]) => k !== "cursor"), ["cursor", following]],
      };
    }
  }

  protected needsPlatform(platform: string | undefined, what: string): void {
    if (platform === undefined && this.platform === undefined)
      throw new RangeError(`${what} needs a platform (SPEC.md § 4.3)`);
  }

  // The handshake (SPEC.md § 4.2).

  /** GET /.well-known/lantern: the server, the caller's account and what it is offered. */
  handshake(): Promise<Handshake> {
    return this.send({ method: "GET", what: "handshake", wellKnown: true, read: models.readHandshake });
  }

  /** Whether the server offers `family` to this caller, in a schema this library reads (the handshake read first if need be). */
  async offers(family: string): Promise<boolean> {
    const hello = this.hello ?? (await this.handshake());
    const level = (hello.features as Record<string, unknown>)[family];
    return typeof level === "number" && level > 0 && level <= SCHEMA;
  }
}
