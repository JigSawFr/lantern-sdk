import { SCHEMA } from "../base.ts";
import type * as ed25519 from "../ed25519.ts";
import type { App } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { missing } from "../missing.ts";
import { signGrant } from "../peers.ts";
import * as ratings from "../ratings.ts";
import { caseless } from "../text.ts";
import { FORMAT_WORD, REQUIRES_TOKEN } from "../variants.ts";
import { CORE_ID, SHA256_HEX, WORD } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { AppBase } from "./app_base.ts";
import { APP_SORTS, dayOf, epoch, parse, wordList } from "./app_common.ts";
import type { EventHub, HubEvent } from "./events.ts";
import { fileResponse } from "./files.ts";
import {
  badRequest,
  HttpProblem,
  jsonResponse,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account, Library } from "./library.ts";
import type { SortKey } from "./paging.ts";

/** The library routes (SPEC.md § 6), grants (§ 19.3) and chunk indexes (§ 22). */
export abstract class AppLibrary extends AppBase {
  // Library (SPEC.md § 6).

  protected appKey(sort: string, releases: ReadonlyMap<string, number>): (a: App) => SortKey {
    if (sort === "added") return (a) => [-(epoch(a.added) ?? 0), a.id];
    if (sort === "release") {
      return (a) => {
        const day = releases.get(`${a.platform}/${a.title_id}`);
        return day !== undefined ? [0, -day, a.id] : [1, 0, a.id];
      };
    }
    return (a) => [caseless(a.name), a.id];
  }

  protected async releases(): Promise<Map<string, number>> {
    const out = new Map<string, number>();
    if (!this.library.families.has("titles")) return out;
    for (const t of await this.library.titles([])) {
      const day = dayOf(t.release);
      if (day !== undefined) out.set(`${t.platform}/${t.title_id}`, day);
    }
    return out;
  }

  protected sort(request: ServerRequest): string {
    const sort = request.query.get("sort") || "name";
    if (!APP_SORTS.includes(sort)) throw badRequest(`sort is ${APP_SORTS.join(", ")}.`);
    return sort;
  }

  protected async appsPage(request: ServerRequest, apps: App[], scope: string, sort: string): Promise<ServerResponse> {
    const key = this.appKey(sort, sort === "release" ? await this.releases() : new Map());
    const page = this.cursors.page(apps, key, {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    return jsonResponse(request, { schema: SCHEMA, items: page.items, total: page.total, next: page.next });
  }

  async hApps(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const kind = request.query.get("type");
    const titleId = request.query.get("title_id");
    const text = request.query.get("q");
    if (kind !== undefined && !WORD.test(kind))
      throw badRequest("type is a lower-case word, such as base, update or dlc.");
    if (titleId !== undefined && !CORE_ID.test(titleId))
      throw badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.");
    const format = request.query.get("format"); // a format no app has gives an empty list, never an error (L-6.2-7)
    const sort = this.sort(request);
    const hide = await this.hides(account);
    const apps = (await this.library.apps()).filter(
      (a) =>
        !hide(a.platform, a.title_id) &&
        (platform === undefined || a.platform === platform) &&
        (kind === undefined || a.type === kind) &&
        (titleId === undefined || a.title_id === titleId) &&
        (format === undefined || a.format === format) &&
        (!text || caseless(a.name).includes(caseless(text))),
    );
    return this.appsPage(request, apps, this.cursors.scope("apps", platform, kind, format, titleId, text, sort), sort);
  }

  async hMissing(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const doc = parse(
      models.readMissingRequest,
      readDocument(request),
      "installed is a list of {app_id, version_code}, want a list",
    );
    const platform = platformOf(request, true) as string;
    if (doc.installed.some((i) => !CORE_ID.test(i.app_id) || i.version_code < 0))
      throw badRequest("installed is a list of {app_id, version_code}.");
    if (doc.want.length === 0 || doc.want.some((w) => !["base", "update", "dlc"].includes(w)))
      throw badRequest("want lists base, update or dlc.");
    const formats = wordList(doc.formats, "formats", FORMAT_WORD);
    const satisfies = wordList(doc.satisfies, "satisfies", REQUIRES_TOKEN);
    const sort = this.sort(request);
    const hide = await this.hides(account);
    const pairs = doc.installed.map((i): [string, number] => [i.app_id, i.version_code]);
    const found = missing(
      (await this.library.apps()).filter((a) => a.platform === platform && !hide(a.platform, a.title_id)),
      platform,
      pairs,
      new Set(doc.want),
      { formats, satisfies },
    );
    const scope = this.cursors.scope(
      "missing",
      platform,
      [...pairs].sort(),
      [...new Set(doc.want)].sort(),
      formats === undefined ? null : [...new Set(formats)].sort(),
      satisfies === undefined ? null : [...new Set(satisfies)].sort(),
      sort,
    );
    return this.appsPage(request, found, scope, sort);
  }

  async hFile(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const id = args[0] ?? "";
    const file = await this.library.file(id);
    if (file === undefined || (await this.fileHidden(account, id))) throw notFound("No such file; read the app again.");
    return fileResponse(request, file);
  }

  async hChanges(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const wait = request.query.get("wait");
    if (wait !== undefined) return this.longPoll(request, account, wait);
    this.allow(account, "changes");
    const journal = this.library.journal() as NonNullable<ReturnType<Library["journal"]>>;
    const platform = platformOf(request);
    const current = await journal.position();
    const token = this.token(this.hub?.seq ?? 0, current);
    const since = request.query.get("since");
    if (since === undefined) return jsonResponse(request, { schema: SCHEMA, added: [], removed: [], since: token });
    const after = this.since.position("s", since, journal.epoch, await journal.oldest(), current);
    const [added, removed] = await journal.appChanges(after, platform);
    const hide = await this.hides(account);
    return jsonResponse(request, {
      schema: SCHEMA,
      added: added.filter((a) => !hide(a.platform, a.title_id)),
      removed,
      since: token,
    });
  }

  /** A long poll (SPEC.md § 18.3): the events after `since` the caller may see, as soon as one comes or `wait` ran out. */
  protected async longPoll(request: ServerRequest, account: Account, wait: string): Promise<ServerResponse> {
    this.allow(account, "events");
    const hub = this.hub as EventHub;
    const since = request.query.get("since");
    if (since === undefined || !/^\d{1,9}$/.test(wait))
      throw badRequest("wait is a whole number of seconds, from 0, with since (SPEC.md § 18.3).");
    const platform = platformOf(request);
    const start = this.eventStart(since);
    const deadline = Date.now() + Math.min(Number(wait), this.streams.wait) * 1000;
    let found: [HubEvent, Record<string, unknown>][] = [];
    let top = hub.seq;
    // A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
    const release = this.takeSlot(`p:${this.slotKey(request)}`);
    try {
      for (;;) {
        top = hub.seq;
        found = (await this.visible(account, platform, start)).filter(([e]) => e.seq <= top);
        const left = deadline - Date.now();
        if (found.length > 0 || left <= 0 || hub.stopping) break;
        await hub.wait(left);
      }
    } finally {
      release();
    }
    const doc: Record<string, unknown> = { schema: SCHEMA, added: [], removed: [] };
    const journal = this.library.journal();
    let position = await this.position();
    let changesAllowed = false;
    try {
      this.allow(account, "changes");
      changesAllowed = journal !== undefined;
    } catch (e) {
      if (!(e instanceof HttpProblem)) throw e;
    }
    if (changesAllowed && journal !== undefined) {
      const opened = this.since.sealer.open("s", since) as Record<string, unknown>;
      const n = typeof opened["n"] === "number" ? opened["n"] : 0;
      if (opened["e"] === journal.epoch && n >= (await journal.oldest()) && n <= position) {
        const [added, removed] = await journal.appChanges(n, platform);
        const hide = await this.hides(account);
        doc["added"] = added.filter((a) => !hide(a.platform, a.title_id));
        doc["removed"] = removed;
      }
    }
    const lastFound = found.at(-1)?.[0];
    if (lastFound !== undefined) position = lastFound.position;
    doc["since"] = this.token(lastFound?.seq ?? top, position);
    doc["events"] = found.map(([e, data]) => ({ id: this.token(e.seq, e.position), event: e.event, data }));
    const response = jsonResponse(request, doc);
    response.headers.set("Cache-Control", "no-store");
    response.headers.delete("ETag");
    return response;
  }

  // Grants (SPEC.md § 19.3).

  /**
   * The size of the app's or homebrew package's file of this SHA-256 that the caller may read (of its platform,
   * within its rating cap: SPEC.md § 5.6); undefined as for a file the server does not have.
   */
  protected async visibleFile(request: ServerRequest, account: Account, sha: string): Promise<number | undefined> {
    if (!SHA256_HEX.test(sha)) return undefined;
    const platform = platformOf(request);
    const hide = await this.hides(account);
    for (const a of await this.library.apps()) {
      if (a.sha256 === sha && (platform === undefined || a.platform === platform) && !hide(a.platform, a.title_id))
        return a.size;
    }
    if (this.library.families.has("homebrew")) {
      for (const e of await this.library.homebrew(request.languages)) {
        if ((platform !== undefined && e.platform !== platform) || ratings.hidden(e.ratings, account.ratingCap))
          continue;
        const p = [e.package, ...(e.packages ?? [])].find((x) => x.sha256 === sha);
        if (p !== undefined) return p.size;
      }
    }
    return undefined;
  }

  async hGrant(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const sha = args[0] ?? "";
    if (!SHA256_HEX.test(sha)) throw notFound("No such file on this server.");
    const size = await this.visibleFile(request, account, sha);
    if (size === undefined) throw notFound("No such file on this server, or not for this caller.");
    const key = await (this.grantKey as Promise<ed25519.KeyPair>);
    const exp = Math.trunc(Date.now() / 1000) + this.grantLifetime;
    const grant = await signGrant(key.privateKey, this.uid, sha, size, exp);
    const response = jsonResponse(request, {
      schema: SCHEMA,
      sha256: sha,
      size,
      grant,
      expires: utc(new Date(exp * 1000)),
    });
    response.headers.set("Cache-Control", "no-store");
    response.headers.delete("ETag");
    return response;
  }

  // Differential updates (SPEC.md § 22).

  /**
   * The chunk index of a file the caller may read, its bytes as kept: those whose size and SHA-256 its app's or
   * package's `chunks` gives (SPEC.md § 22.1, L-22.1-2). 404 for any other, as for a file the server does not have.
   */
  async hChunks(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const sha = args[0] ?? "";
    if (!SHA256_HEX.test(sha)) throw notFound("A file is named by its SHA-256, lower-case hex.");
    if ((await this.visibleFile(request, account, sha)) === undefined)
      throw notFound("No such file on this server, or not for this caller.");
    const raw = await (this.library.chunks as NonNullable<Library["chunks"]>)(sha);
    if (raw === undefined) throw notFound("This file has no chunk index: read it whole.");
    // Private when the caller's grants decide who may read it (L-14-5).
    return jsonResponse(request, undefined, 200, raw, true);
  }
}
