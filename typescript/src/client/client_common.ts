import { SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import type * as chunks from "../chunks.ts";
import { UnexpectedResponse } from "../errors.ts";
import type { App, ChunksRef, Encryption } from "../generated/models.ts";
import { quote } from "../http.ts";
import type { Check } from "../model.ts";
import type { Peer } from "../peers.ts";
import type { HasherFactory } from "../sha256.ts";
import type { DeviceKey } from "../signatures.ts";
import { WORDS_MAX } from "../variants.ts";
import { FAMILIES, isPlatform } from "../vocabulary.ts";
import type { DeltaReport } from "./delta.ts";
import type { Credentials, RequestSigner, Transport } from "./transport.ts";

export const VERSION = "0.5.0"; // x-release-please-version (the SDK's one version: RELEASING.md)
export const USER_AGENT = `LanternTypeScript/${VERSION}`;
export const ERROR_BODY = 1 << 16;
export const MISSING_WANTS = ["base", "update", "dlc"] as const;
/** The `schema` this library reads, per family (sent as Accept-Schema, SPEC.md § 3.2). */
export const ACCEPT_SCHEMA = FAMILIES.map((f) => `${f}=${SCHEMA}`).join(", ");

/** A route or schema a server said is going away (SPEC.md § 3.4). */
export interface Deprecation {
  what: string;
  /** `Deprecation`: a Structured Fields date such as `@1793318400`. */
  since: string;
  sunset: string | undefined;
  link: string | undefined;
}

/** Makes the transport of a client that asked to pin a key, or to read one no CA vouches for. */
export type TransportFactory = (options: { pin?: string; verify: boolean }) => Transport;

export interface ClientOptions {
  /** `<Name>/<version>` (SPEC.md § 2); a browser sends its own whatever this says. */
  userAgent?: string;
  /** Sent as Lantern-Platform on every call (SPEC.md § 4.3). */
  platform?: string;
  /**
   * Name the platform with `?platform=` on the server's routes instead of the Lantern-Platform header, as a client
   * in a browser does (Annex A.7, L-4.3-5): the header would need a preflight before every read (SPEC.md § 2.5).
   */
  platformInQuery?: boolean;
  /** `Authorization: Bearer`, sent to the server's origin only. */
  token?: string;
  /** The device key the token is bound to: every request is then signed (SPEC.md § 5.4). */
  key?: DeviceKey;
  credentials?: Credentials;
  signer?: RequestSigner;
  transport?: Transport;
  /** A LAN server's key (SHA-256 of its SPKI, hex), pinned: needs a transport that can (NodeTransport). */
  pin?: string;
  /** false: talk to a server no CA vouches for, reading its key's fingerprint to pin it (needs NodeTransport). */
  verify?: boolean;
  /** Makes the transport for `pin` and `verify`; the `node` entry's client gives NodeTransport. */
  transportFactory?: TransportFactory;
  acceptLanguage?: string;
  /** The base path, when the handshake should not decide it. */
  base?: string;
  /** Seconds to wait for an answer, then between two chunks of its body. */
  timeout?: number;
  /** The SHA-256 downloads and uploads are hashed with (the `node` entry plugs node:crypto in). */
  hash?: HasherFactory;
  /** Make device keys extractable at pairing, so that a store can keep their seed (Node does; a browser keeps the CryptoKey). */
  extractableKeys?: boolean;
  /** Called once per deprecation a server announces (SPEC.md § 3.4); console.warn by default. */
  onDeprecation?: (deprecation: Deprecation) => void;
  /**
   * The transport of mirrors and peers (SPEC.md § 19), never the server's
   * pinned one: FetchTransport by default; the `node` entry's gives a
   * NodeTransport, which also reaches a peer's HTTPS that nobody pins.
   */
  elsewhere?: (options: { verify: boolean }) => Transport;
}

/** One request below <base>/v1 (or the handshake, or an address a document gave), and how its answer reads. */
export interface Call<T> {
  method: string;
  what: string;
  path?: string;
  url?: string;
  wellKnown?: boolean;
  query?: [string, string][];
  body?: object;
  raw?: Uint8Array;
  headers?: Record<string, string>;
  read?: Check<T>;
  statuses?: readonly number[];
  emptyStatuses?: readonly number[];
  empty?: (status: number, headers: Headers) => T;
  anonymous?: boolean;
  signer?: RequestSigner;
  /** Seconds to wait for the answer, when not the client's (a long poll). */
  timeout?: number;
}

export interface ListOptions {
  platform?: string;
  pageSize?: number;
  cursor?: string;
}

export interface AppsOptions extends ListOptions {
  type?: string;
  titleId?: string;
  q?: string;
  sort?: "name" | "added" | "release";
  /** Only the apps of this package format (SPEC.md § 6.2, L-6.2-7): a format no app has gives an empty list. */
  format?: string;
}

/**
 * What the device can install (SPEC.md § 6.3, L-6.3-3): `formats`, the package formats it reads, and `satisfies`, the
 * `requires` tokens it provides. Each is at most 16 words; absent, it filters nothing; empty, it leaves out everything
 * it can (an empty `satisfies` still passes the apps with no `requires`). installDecision() is the client's own check
 * of an app it is offered (L-6.1-3, L-6.1-4, L-6.1-5).
 */
export interface MissingOptions extends ListOptions {
  formats?: readonly string[] | undefined;
  satisfies?: readonly string[] | undefined;
}

export interface HomebrewOptions extends ListOptions {
  q?: string;
  kind?: string;
  genre?: string;
}

/** A file that may carry a chunk index (an app, a homebrew package). */
export type DeltaFileArg = { sha256: string; size: number; chunks?: ChunksRef | undefined };
export type RangeReader = { read: chunks.ReadRange; close(): Promise<void> };

export interface DownloadOptions {
  sha256: string;
  size: number;
  /** Go on from what the sink holds (true by default). */
  resume?: boolean;
  progress?: (done: number, total: number) => void;
}

export interface SaveOptions {
  /** A backup encrypted on the device (SPEC.md § 9.4): its scheme and key id, sent in clear. */
  encryption?: Encryption;
  kind?: string;
  slot?: string;
  gameVersionCode?: number;
  profile?: string;
  note?: string;
  platform?: string;
}

/** Where else a file may come from (SPEC.md § 19): its mirrors, peers that hold it; the server last. */
export interface SourceOptions {
  /** Try the file's mirrors first (false by default). */
  mirrors?: boolean;
  /** Peers to ask first, with a grant of the server (at most 2 are read from). */
  peers?: readonly Peer[];
  /** Told where the file came from, and why each source before it was passed by. */
  onSource?: (source: "peer" | "mirror" | "server", url: string, passed: { url: string; error: unknown }[]) => void;
}

/** Differential updates (SPEC.md § 22): the seeds' use, and what it saved. */
export interface DeltaOptions extends SourceOptions {
  progress?: (done: number, total: number) => void;
  /** Told what a delta download saved: bytes reused, bytes read, ranges asked for. Not called when the file was read whole. */
  onDelta?: (report: DeltaReport) => void;
}

export interface UploadOptions extends SaveOptions {
  /** The address of an upload opened before: it goes on from where HEAD says. */
  resume?: string;
  progress?: (done: number, total: number) => void;
}

export function platformQuery(platform: string | undefined): [string, string][] {
  if (platform === undefined) return [];
  if (!isPlatform(platform)) throw new RangeError(`${platform} is not a platform's name`);
  return [["platform", platform]];
}

/** `formats` or `satisfies` of a missing request: nothing when absent, else at most 16 words of `pattern` (SPEC.md § 6.3). */
export function words(name: string, list: readonly string[] | undefined, pattern: RegExp): Record<string, string[]> {
  if (list === undefined) return {};
  if (list.length > WORDS_MAX || list.some((w) => !pattern.test(w)))
    throw new RangeError(`${name} is at most ${WORDS_MAX} words of the form ${pattern.source}`);
  return { [name]: [...list] };
}

export function listing(
  pageSize: number | undefined,
  cursor: string | undefined,
  filters: Record<string, string | undefined> = {},
): [string, string][] {
  const out: [string, string][] = [];
  for (const [k, v] of Object.entries(filters)) if (v !== undefined) out.push([k, v]);
  if (pageSize !== undefined) {
    if (!Number.isInteger(pageSize) || pageSize < 1) throw new RangeError("pageSize is 1 or more");
    out.push(["page_size", String(pageSize)]);
  }
  if (cursor !== undefined) out.push(["cursor", cursor]);
  return out;
}

export function segment(value: string): string {
  if (!value || value.length > 128) throw new RangeError("an id is 1 to 128 characters");
  return quote(value);
}

/** Whether `text` has a control character (C0, or DEL). */
export function hasControl(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 32 || c === 127) return true;
  }
  return false;
}

export function headerText(value: string, limit: number, what: string): string {
  if (utf8Length(value) > limit || hasControl(value)) {
    throw new RangeError(`${what}: at most ${limit} bytes, without control characters`);
  }
  return quote(value);
}

export function asciiWord(value: string, what: string): string {
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(value)) throw new RangeError(`${what}: 1 to 64 letters, digits, '.', '_' and '-'`);
  return value;
}

export function uploadOffset(status: number, headers: Headers): number {
  const value = headers.get("Upload-Offset")?.trim() ?? "";
  if (!/^\d{1,15}$/.test(value)) throw new UnexpectedResponse(`status ${status} without an Upload-Offset`, status);
  return Number(value);
}

export function reject(): never {
  throw new UnexpectedResponse("a document where the protocol gives none");
}

/** The apps that fit in `free` bytes, and those that do not (SPEC.md § 6.3): each by its `installed_size`, or its `size`. */
export function whatFits(apps: Iterable<App>, free: number): [App[], App[]] {
  const fit: App[] = [];
  const tooBig: App[] = [];
  for (const app of apps) ((app.installed_size ?? app.size) <= free ? fit : tooBig).push(app);
  return [fit, tooBig];
}

/** `text` without the slashes that end it (a loop: a regular expression on `/+$` is quadratic on a run of slashes). */
export function trimSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === "/") end--;
  return text.slice(0, end);
}
