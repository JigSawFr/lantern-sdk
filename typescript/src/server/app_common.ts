import { createHash } from "node:crypto";
import { DocumentError } from "../base.ts";
import { fromBase64 } from "../bytes.ts";
import { digestSha256 } from "../digest.ts";
import * as e2e from "../e2e.ts";
import * as ed25519 from "../ed25519.ts";
import type { Encryption, RatingCap } from "../generated/models.ts";
import { printable } from "../limits.ts";
import type { Check } from "../model.ts";
import * as ratings from "../ratings.ts";
import { WORDS_MAX } from "../variants.ts";
import type { Accounts } from "./accounts.ts";
import type { Deprecated } from "./deprecation.ts";
import type { EventHub } from "./events.ts";
import { badRequest, HttpProblem, notFound, type ServerRequest, type ServerResponse } from "./http.ts";
import type { Account, Authenticate } from "./library.ts";
import type { RequestStore } from "./requests.ts";
import type { SaveStore } from "./saves.ts";
import type { SyncStore } from "./sync.ts";

export const SCOPE_OF: Readonly<Record<string, string>> = {
  library: "library",
  titles: "library",
  changes: "library",
  sections: "library",
  homebrew: "library",
  deltas: "library",
  cheats: "cheats",
  saves: "saves",
  encrypted_saves: "saves",
  requests: "requests",
  admin: "admin",
  peers: "library",
  sync: "sync.read",
};
/** Browsers (SPEC.md § 2.5): an origin's form, what a preflight may ask for and what a page may read of an answer. */
export const ORIGIN = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$/;
export const CORS_METHODS = "GET, HEAD, POST, PUT, PATCH, DELETE";
export const CORS_HEADERS = [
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
];
export const CORS_EXPOSED = [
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
].join(", ");
export const CORS_MAX_AGE = 600;
/** How long an invitation may live (SPEC.md § 5.5), and how many may wait at once. */
export const INVITATION_DAYS = 30;
export const INVITATIONS_LIMIT = 1000;
export const APP_SORTS = ["name", "added", "release"];
/** The families kept per account: never offered without a token. */
export const ACCOUNT_FAMILIES = new Set(["admin", "sync", "saves", "encrypted_saves", "requests"]);
/** Save kinds (SPEC.md § 9.1), and a slot's form. */
export const SAVE_KINDS = ["account", "device", "bcat", "cache", "other"];
export const SLOT = /^[A-Za-z0-9._-]{1,64}$/;
/** An upload's life, and how many an account may have open at once. */
export const UPLOAD_HOURS = 24;
export const UPLOADS_OPEN = 16;
/** Open requests an account may have at once. */
export const REQUESTS_OPEN = 1000;
/** A cheat set's document: its text (1 MiB at most, SPEC.md § 13), escaped in JSON. */
export const CHEAT_BODY = 3 << 20;
/** A cheat set's source: letters and digits, spaces and . ' ( ) -, a letter or a digit first, none last. */
export const CHEAT_SOURCE = /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}]|[ .'()-]){0,63}(?<! )$/u;
/** A line of Atmosphère's and Luma3DS's cheat formats (Annex A.1, A.2): a [name], a {master}, or words of 8 hex digits. */
export const CHEAT_LINE = /^\s*(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)?\s*$/;
export const CHEAT_HEX = ["switch", "3ds"];

export type Handler = (request: ServerRequest, account: Account, args: string[]) => Promise<ServerResponse>;

export interface Route {
  pattern: string[];
  methods: string[];
  family: string;
  handler: string;
}

export const ROUTES: Route[] = [
  { pattern: ["apps"], methods: ["GET", "HEAD"], family: "library", handler: "hApps" },
  { pattern: ["apps", "missing"], methods: ["POST"], family: "library", handler: "hMissing" },
  { pattern: ["files", "{}"], methods: ["GET", "HEAD"], family: "library", handler: "hFile" },
  { pattern: ["changes"], methods: ["GET", "HEAD"], family: "changes|events", handler: "hChanges" },
  { pattern: ["events"], methods: ["GET"], family: "events", handler: "hEvents" },
  { pattern: ["grants", "sha256", "{}"], methods: ["GET", "HEAD"], family: "peers", handler: "hGrant" },
  { pattern: ["chunks", "sha256", "{}"], methods: ["GET", "HEAD"], family: "deltas", handler: "hChunks" },
  { pattern: ["sync"], methods: ["GET", "HEAD", "DELETE"], family: "sync", handler: "hSync" },
  { pattern: ["sync", "{}"], methods: ["GET", "HEAD", "PATCH", "DELETE"], family: "sync", handler: "hSyncCollection" },
  { pattern: ["media", "{}"], methods: ["GET", "HEAD"], family: "titles", handler: "hMedia" },
  { pattern: ["titles"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitles" },
  { pattern: ["titles", "changes"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitleChanges" },
  { pattern: ["titles", "{}"], methods: ["GET", "HEAD"], family: "titles", handler: "hTitle" },
  { pattern: ["homebrew"], methods: ["GET", "HEAD"], family: "homebrew", handler: "hHomebrewList" },
  { pattern: ["homebrew", "updates"], methods: ["POST"], family: "homebrew", handler: "hHomebrewUpdates" },
  { pattern: ["homebrew", "{}"], methods: ["GET", "HEAD"], family: "homebrew", handler: "hHomebrewEntry" },
  { pattern: ["sections"], methods: ["GET", "HEAD"], family: "sections", handler: "hSections" },
  { pattern: ["cheats"], methods: ["GET", "HEAD"], family: "cheats", handler: "hCheats" },
  { pattern: ["cheats"], methods: ["POST"], family: "cheats", handler: "hCheatPost" },
  { pattern: ["cheats", "{}"], methods: ["GET", "HEAD"], family: "cheats", handler: "hCheatText" },
  { pattern: ["cheats", "{}"], methods: ["PUT", "DELETE"], family: "cheats", handler: "hCheatWrite" },
  { pattern: ["saves"], methods: ["GET", "HEAD"], family: "saves", handler: "hSaves" },
  { pattern: ["saves", "{}"], methods: ["POST"], family: "saves", handler: "hSavePost" },
  { pattern: ["saves", "{}", "uploads"], methods: ["POST"], family: "saves", handler: "hUploadOpen" },
  { pattern: ["saves", "{}", "{}"], methods: ["GET", "HEAD", "DELETE"], family: "saves", handler: "hSave" },
  { pattern: ["uploads", "{}"], methods: ["HEAD", "PATCH", "DELETE"], family: "saves", handler: "hUpload" },
  { pattern: ["requests"], methods: ["GET", "HEAD", "POST"], family: "requests", handler: "hRequests" },
  { pattern: ["requests", "{}"], methods: ["DELETE"], family: "requests", handler: "hRequest" },
  { pattern: ["pairing"], methods: ["POST"], family: "pairing", handler: "hPairStart" },
  { pattern: ["pairing", "{}"], methods: ["GET"], family: "pairing", handler: "hPairPoll" },
  { pattern: ["admin", "users"], methods: ["GET", "HEAD", "POST"], family: "admin", handler: "hAdminUsers" },
  { pattern: ["admin", "users", "{}"], methods: ["PATCH", "DELETE"], family: "admin", handler: "hAdminUser" },
  { pattern: ["admin", "devices"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminDevices" },
  { pattern: ["admin", "devices", "{}"], methods: ["DELETE"], family: "admin", handler: "hAdminDevice" },
  { pattern: ["admin", "pairings"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminPairings" },
  { pattern: ["admin", "pairings", "{}"], methods: ["POST"], family: "admin", handler: "hAdminPairing" },
  { pattern: ["admin", "requests"], methods: ["GET", "HEAD"], family: "admin", handler: "hAdminRequests" },
  { pattern: ["admin", "requests", "{}"], methods: ["POST"], family: "admin", handler: "hAdminRequest" },
  {
    pattern: ["admin", "invitations"],
    methods: ["GET", "HEAD", "POST"],
    family: "admin",
    handler: "hAdminInvitations",
  },
  { pattern: ["admin", "invitations", "{}"], methods: ["DELETE"], family: "admin", handler: "hAdminInvitation" },
];

export function epoch(text: string | undefined): number | undefined {
  const t = text !== undefined ? Date.parse(text) : Number.NaN;
  return Number.isNaN(t) ? undefined : Math.trunc(t / 1000);
}

export function dayOf(text: string | undefined): number | undefined {
  if (text === undefined || !/^\d{4}-\d{2}-\d{2}$/.test(text)) return undefined;
  const t = Date.parse(`${text}T00:00:00Z`);
  return Number.isNaN(t) ? undefined : Math.trunc(t / 86400000);
}

export function fold(text: string | undefined): string {
  return (text ?? "").toLowerCase();
}

export function parse<T>(check: Check<T>, doc: unknown, what: string): T {
  try {
    return check(doc, "the body");
  } catch (e) {
    if (e instanceof DocumentError) throw badRequest(`${what}: ${e.message}`);
    throw e;
  }
}

/** An optional array of a request, as a list of words of `pattern`: undefined when absent; 400 above 16 words or on a bad one (SPEC.md § 6.3). */
export function wordList(words: string[] | undefined, name: string, pattern: RegExp): string[] | undefined {
  if (words === undefined) return undefined;
  if (words.length > WORDS_MAX || words.some((w) => !pattern.test(w)))
    throw badRequest(`${name} is an array of at most ${WORDS_MAX} words of the form ${pattern.source}.`);
  return words;
}

export function one<T>(found: T[], what: string): T {
  const [first] = found;
  if (first === undefined) throw notFound(`No such ${what} on this server.`);
  if (found.length > 1) throw badRequest("Several platforms have it: name one (Lantern-Platform).");
  return first;
}

export function cap(value: RatingCap | undefined): RatingCap | undefined {
  if (value === undefined) return undefined;
  const problem = ratings.capProblem(value);
  if (problem !== undefined) throw badRequest(`${problem} (SPEC.md § 5.6).`);
  return value;
}

/** A device's public key from a pairing request (SPEC.md § 5.4): 400 unless it decodes canonically and is not of small order. */
export function deviceKey(alg: string, publicKey: string): Uint8Array {
  const raw = fromBase64(publicKey) ?? new Uint8Array();
  if (alg !== "ed25519" || !ed25519.isPublicKey(raw)) {
    throw badRequest("key is {alg: ed25519, public_key: the 32 bytes of an Ed25519 key, base64}.");
  }
  return raw;
}

/** Text of a header in UTF-8, percent-encoded (SPEC.md § 9.2), within `limit` bytes and without control characters. */
export function headerText(request: ServerRequest, name: string, limit: number): string | undefined {
  const raw = request.header(name);
  if (raw === undefined) return undefined;
  let value: string;
  try {
    value = decodeURIComponent(raw.trim());
  } catch {
    throw badRequest(`${name} is UTF-8, percent-encoded.`);
  }
  if (!plain(value, limit)) throw badRequest(`${name}: ${limit} bytes at most, without control characters.`);
  return value || undefined;
}

/** Whether `text` is within `limit` UTF-8 bytes, on one line, without control characters. */
export function plain(text: string, limit: number): boolean {
  return printable(text, limit) === text && !text.includes("\n");
}

/** A backup's encryption (SPEC.md § 9.4): {scheme lantern-save-e2e-1, key_id}; 400 otherwise. */
export function encryptionOf(value: { scheme?: unknown; key_id?: unknown }): Encryption {
  if (value.scheme !== e2e.SCHEME || typeof value.key_id !== "string" || !e2e.KEY_ID.test(value.key_id))
    throw badRequest(`encryption is {scheme: ${e2e.SCHEME}, key_id: 16 lower-case hex digits} (SPEC.md § 9.4).`);
  return { scheme: e2e.SCHEME, key_id: value.key_id };
}

/** Lantern-Save-Encryption: lantern-save-e2e-1; key_id=<16 hex> (SPEC.md § 9.4). */
export function encryptionHeader(header: string): Encryption {
  const [scheme = "", ...params] = header.split(";");
  let keyId: string | undefined;
  for (const p of params) {
    const eq = p.indexOf("=");
    if (eq > 0 && p.slice(0, eq).trim() === "key_id") keyId = p.slice(eq + 1).trim();
  }
  return encryptionOf({ scheme: scheme.trim(), key_id: keyId });
}

/** The bytes a backup begins with: a zip's (in clear), or lantern-save-e2e-1's header and key id (SPEC.md § 9.4). */
export function archiveStarts(start: Uint8Array, encryption: Encryption | undefined, whole: boolean): boolean {
  const same = (expected: Uint8Array): boolean => {
    const n = whole ? expected.length : Math.min(expected.length, start.length);
    return start.length >= n && expected.subarray(0, n).every((b, i) => start[i] === b);
  };
  if (encryption !== undefined) {
    const expected = new Uint8Array(16);
    expected.set(e2e.MAGIC);
    expected.set(Buffer.from(encryption.key_id, "hex"), 8);
    return same(expected);
  }
  return same(new Uint8Array([0x50, 0x4b, 3, 4])) || same(new Uint8Array([0x50, 0x4b, 5, 6]));
}

/** A body against its Content-Digest (RFC 9530): 400 when it is not one this server reads, 422 `digest_mismatch` when it does not match. */
export function checkContentDigest(request: ServerRequest): void {
  const header = request.header("Content-Digest");
  if (header === undefined) return;
  const announced = digestSha256(header);
  if (announced === undefined) throw badRequest("Content-Digest gives no sha-256 this server reads.");
  if (announced !== createHash("sha256").update(request.body).digest("hex")) {
    throw new HttpProblem(422, "digest_mismatch", "The body does not match its Content-Digest.", {
      title: "Digest mismatch",
    });
  }
}

export interface LanternAppOptions {
  /** The server's UUID, which never changes. */
  uid: string;
  /** What clients show. */
  name: string;
  base?: string;
  software?: [string, string];
  motd?: string;
  /** Without `accounts`: resolves a request's Authorization to an Account, or undefined (401). */
  authenticate?: Authenticate;
  /** Whether a caller without credentials gets `anonymousScopes` (true) or nothing (false). */
  public?: boolean;
  anonymousScopes?: readonly string[];
  /** limits.page_size, 1 to 1000 (SPEC.md § 13). */
  pageLimit?: number;
  defaultPageSize?: number;
  /** Seals cursors and since tokens: the same for every process of the server, kept across restarts. */
  secret?: Uint8Array;
  cursorLifetime?: number;
  /** The platforms of the handshake, when the library should not decide them. */
  platforms?: readonly string[];
  /** The server's accounts, devices and invitations: LanternApp pairs devices and issues their tokens. */
  accounts?: Accounts;
  /** Issue and take only tokens bound to a device key (SPEC.md § 5.4). */
  boundOnly?: boolean;
  /** auth.skew, 60 to 900 seconds. */
  skew?: number;
  /** The server's approval page (a path on its origin, or an absolute URL), `/pair` by default. */
  verify?: string;
  /** The SHA-256 of the server's TLS key (hex), which invitation links carry when no CA vouches for it (§ 5.5). */
  spki?: string;
  /** Seconds a new token lives (none: until revoked). */
  tokenLifetime?: number;
  /** The scheme clients reach the server by, when a proxy in front of it changes it (a signature covers it). */
  scheme?: string;
  /**
   * Send `Strict-Transport-Security: max-age=31536000` (SPEC.md § 2, L-2-11). Off by default: tell the app it is
   * served over HTTPS (true, or `scheme: "https"`), as when a proxy ends TLS in front of it. `listen()` and
   * `nodeHandler()` add it to answers on a TLS socket by themselves.
   */
  hsts?: boolean;
  /** The server's approval page at `verify` (signing the user in, then `app.desk.approve()`). */
  pairPage?: (request: ServerRequest) => Promise<ServerResponse> | ServerResponse;
  /** Where a failure of the server goes (console.error by default); it answers 500 `internal`. */
  onError?: (error: unknown) => void;
  /**
   * Events (SPEC.md § 18), on by default: `heartbeat` (5 to 60 seconds, 15 by
   * default), `streams` a token holds at once (2), the longest `wait` of a long
   * poll (30 to 300, 60), `retry` (ms, 5000) and a stream's longest life
   * (`maxSeconds`, an hour). false turns the family off. `hub`: the journal of
   * events, in memory by default (`SqliteEventHub` of `lantern-protocol/node`
   * shares one between the processes of a server).
   */
  events?:
    | false
    | { hub?: EventHub; heartbeat?: number; streams?: number; wait?: number; retry?: number; maxSeconds?: number };
  /**
   * Grants (SPEC.md § 19.3): the seed (32 bytes) of the server's grant key,
   * kept with its secrets (a new key when absent, its grants then void at a
   * restart), and a grant's lifetime (at most 900 seconds; 600). Without it,
   * the family `peers` is off.
   */
  peers?: { seed?: Uint8Array; lifetime?: number };
  /** Sync (SPEC.md § 20): where it is kept (true: MemorySyncStore), and limits.sync_items (10,000). */
  sync?: SyncStore | true;
  syncItems?: number;
  /**
   * Save backups (SPEC.md § 9): where they are kept (true: MemorySaveStore;
   * FileSaveStore keeps them in a folder). Without it, the family `saves` is off.
   */
  saves?: SaveStore | true;
  /** limits.save_body, the largest backup sent in one request (4 MiB). */
  saveBody?: number;
  /** limits.save_size, the largest backup (1 GiB). */
  saveSize?: number;
  /** An upload's chunk_size (1 MiB). */
  saveChunk?: number;
  /** limits.saves_kept_per_title (10): beyond it, the oldest backups of a title are dropped. */
  savesKept?: number;
  /** Encrypted backups (SPEC.md § 9.4), kept as sent: on with saves, unless false. */
  encryptedSaves?: boolean;
  /** Requests (SPEC.md § 11): where they are kept (true: MemoryRequestStore). Without it, the family is off. */
  requests?: RequestStore | true;
  /**
   * Browsers (SPEC.md § 2.5): the origins whose pages may read this server (`https://app.example.org`: a scheme,
   * a host and a port, no path), or `["*"]` for every one. None by default: no origin is allowed until the owner
   * names it. Credentials never go in a cookie, and `Access-Control-Allow-Credentials` is never sent.
   */
  corsOrigins?: readonly string[];
  /**
   * Routes going away, by path below the base (`/v1/...`) and `Deprecated`: their answers, errors included,
   * carry `Deprecation`, `Sunset` and `Link` (SPEC.md § 3.4, L-3.4-1, L-3.4-2).
   */
  deprecated?: Readonly<Record<string, Deprecated>>;
}

/** What a stream counts, and a stream's account checked again at each wake. */
export interface Streams {
  heartbeat: number;
  streams: number;
  wait: number;
  retry: number;
  maxSeconds: number;
}

/** `text` without the slashes that end it (a loop: a regular expression on `/+$` is quadratic on a run of slashes). */
export function trimSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === "/") end--;
  return text.slice(0, end);
}
