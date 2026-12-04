/**
 * Routes a server has deprecated (SPEC.md § 3.4): `Deprecation`, `Sunset` and `Link` on every answer of one.
 *
 *     new LanternApp(library, { …, deprecated: { "/v1/legacy-list": new Deprecated({ since: new Date("2026-12-01"),
 *                                                                                   sunset: new Date("2027-08-01") }) } })
 *
 * A server that deprecates a route MUST send `Deprecation` on every answer of it (L-3.4-1) and SHOULD send `Sunset`
 * once the date is known (L-3.4-2). Answering until the `Sunset` (L-3.4-3) is the server's own duty.
 */

export interface DeprecatedOptions {
  /** Since when the route is deprecated. */
  since: Date;
  /** Until when it may be served, once known; not before `since`. */
  sunset?: Date | undefined;
  /** An https page that says what replaces it: `Link: <…>; rel="deprecation"`. */
  link?: string | undefined;
}

/** A deprecation: since when, until when (`sunset`) and a page that says what replaces the route (`link`). */
export class Deprecated {
  readonly since: Date;
  readonly sunset: Date | undefined;
  readonly link: string | undefined;

  constructor(options: DeprecatedOptions) {
    const { since, sunset, link } = options;
    if (!(since instanceof Date) || Number.isNaN(since.getTime())) throw new TypeError("since is a valid Date");
    if (sunset !== undefined && (!(sunset instanceof Date) || Number.isNaN(sunset.getTime())))
      throw new TypeError("sunset is a valid Date");
    if (sunset !== undefined && sunset.getTime() < since.getTime()) throw new RangeError("sunset is not before since");
    if (link !== undefined && !link.startsWith("https://")) throw new RangeError("link is an https URL");
    this.since = since;
    this.sunset = sunset;
    this.link = link;
  }

  /** The headers of a deprecated route's answer. */
  headers(): Record<string, string> {
    // `Deprecation` is a Structured Fields date (RFC 9745), `Sunset` an HTTP date (RFC 8594).
    const found: Record<string, string> = { Deprecation: `@${Math.floor(this.since.getTime() / 1000)}` };
    if (this.sunset !== undefined) found["Sunset"] = this.sunset.toUTCString();
    if (this.link !== undefined) found["Link"] = `<${this.link}>; rel="deprecation"`;
    return found;
  }
}

/** `deprecated` with its keys checked: paths below the base, `/v1/...`, without a trailing slash. */
export function checkDeprecated(deprecated: Readonly<Record<string, Deprecated>>): Map<string, Deprecated> {
  const found = new Map<string, Deprecated>();
  for (const [key, value] of Object.entries(deprecated)) {
    if (!key.startsWith("/v1/") || key.endsWith("/") || /[?#]/.test(key))
      throw new RangeError(`deprecated: "${key}" is a path below the base such as /v1/apps, without a trailing /`);
    found.set(key, value);
  }
  return found;
}

/** Puts the headers of the longest deprecation that covers `path` on `headers` (an existing `Link` is kept). */
export function markDeprecated(
  deprecated: ReadonlyMap<string, Deprecated>,
  base: string,
  path: string,
  headers: Headers,
): void {
  if (deprecated.size === 0 || !path.startsWith(`${base}/`)) return;
  const below = path.slice(base.length);
  let best: string | undefined;
  for (const key of deprecated.keys())
    if ((below === key || below.startsWith(`${key}/`)) && (best === undefined || key.length > best.length)) best = key;
  if (best === undefined) return;
  for (const [name, value] of Object.entries((deprecated.get(best) as Deprecated).headers())) {
    const existing = name === "Link" ? headers.get("Link") : null;
    headers.set(name, existing ? `${existing}, ${value}` : value);
  }
}
