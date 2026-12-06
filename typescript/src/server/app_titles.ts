import { SCHEMA } from "../base.ts";
import type { Homebrew, Title } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { effectiveKind } from "../homebrew.ts";
import { TITLES_AT_ONCE } from "../limits.ts";
import * as ratings from "../ratings.ts";
import { caseless } from "../text.ts";
import { CORE_ID, HOMEBREW_ID, WORD } from "../vocabulary.ts";
import { one, parse } from "./app_common.ts";
import { AppSync } from "./app_sync.ts";
import { fileResponse } from "./files.ts";
import {
  badRequest,
  HttpProblem,
  IMMUTABLE,
  jsonResponse,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import type { SortKey } from "./paging.ts";

/** The titles and homebrew routes (SPEC.md § 7, § 8). */
export abstract class AppTitles extends AppSync {
  // Titles (SPEC.md § 7).

  /** An image of a title, on this origin, content-addressed (SPEC.md § 7.1, L-7.1-2): hidden like the titles that show it. */
  async hMedia(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const name = args[0] ?? "";
    const suffix = `/v1/media/${name}`;
    const hide = await this.hides(account);
    const shown = (await this.library.titles([])).some(
      (t) =>
        !hide(t.platform, t.title_id) &&
        [t.icon, t.banner, ...(t.screenshots ?? [])].some((i) => i?.url.endsWith(suffix)),
    );
    const file = shown && this.library.media !== undefined ? await this.library.media(name) : undefined;
    if (file === undefined) throw notFound("No such image.");
    const response = fileResponse(request, file);
    if (response.status === 200 || response.status === 206 || response.status === 304)
      response.headers.set("Cache-Control", `${request.header("Authorization") ? "private" : "public"}, ${IMMUTABLE}`);
    return response;
  }

  async hTitles(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const ids = (request.query.get("ids") ?? "").split(",").filter(Boolean);
    if (ids.length === 0) throw badRequest("ids lists the title ids, comma-separated.");
    if (ids.length > TITLES_AT_ONCE) throw badRequest(`At most ${TITLES_AT_ONCE} ids at once.`);
    if (!ids.every((i) => CORE_ID.test(i)))
      throw badRequest("A title id is 1 to 128 letters, digits, '.', '_' and '-'.");
    const wanted = new Set(ids);
    const hide = await this.hides(account);
    const titles = (await this.library.titles(request.languages))
      .filter(
        (t) =>
          wanted.has(t.title_id) &&
          (platform === undefined || t.platform === platform) &&
          !hide(t.platform, t.title_id),
      )
      .sort((a, b) => (a.platform + "/" + a.title_id < b.platform + "/" + b.title_id ? -1 : 1));
    const known = new Set(titles.map((t) => t.title_id));
    return jsonResponse(request, { schema: SCHEMA, titles, unknown: [...new Set(ids)].filter((i) => !known.has(i)) });
  }

  async hTitle(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const platform = platformOf(request);
    const hide = await this.hides(account);
    const found = (await this.library.titles(request.languages)).filter(
      (t) =>
        t.title_id === args[0] && (platform === undefined || t.platform === platform) && !hide(t.platform, t.title_id),
    );
    const title: Title = one(found, "title");
    return jsonResponse(request, { schema: SCHEMA, ...title });
  }

  async hTitleChanges(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const journal = this.library.journal();
    const since = request.query.get("since");
    if (journal === undefined) {
      if (since !== undefined)
        throw new HttpProblem(410, "gone", "This server keeps no journal: read the titles again.");
      return jsonResponse(request, {
        schema: SCHEMA,
        titles: [],
        removed: [],
        since: this.since.give("t", "", 0),
        more: false,
      });
    }
    const current = await journal.position();
    const token = this.since.give("t", journal.epoch, current);
    const doc: Record<string, unknown> = { schema: SCHEMA, titles: [], removed: [], since: token, more: false };
    if (since !== undefined) {
      const after = this.since.position("t", since, journal.epoch, await journal.oldest(), current);
      const [titles, removed] = await journal.titleChanges(after, platform, request.languages);
      const hide = await this.hides(account);
      doc["titles"] = titles.filter((t) => !hide(t.platform, t.title_id));
      doc["removed"] = removed;
    }
    return jsonResponse(request, doc);
  }

  // Homebrew (SPEC.md § 8).

  /** An entry as a listing shows it: without its manifests (SPEC.md § 8.2). */
  static listed(entry: Homebrew): Record<string, unknown> {
    const strip = (p: object): object => {
      const { manifest: _manifest, ...rest } = p as { manifest?: unknown };
      return rest;
    };
    const out: Record<string, unknown> = { ...entry, package: strip(entry.package) };
    if (entry.packages !== undefined) out["packages"] = entry.packages.map(strip);
    return out;
  }

  static homebrewKey(e: Homebrew): SortKey {
    return [caseless(e.name), e.platform, e.id];
  }

  async hHomebrewList(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const text = request.query.get("q");
    const kind = request.query.get("kind");
    const genre = request.query.get("genre");
    if (kind !== undefined && !WORD.test(kind))
      throw badRequest("kind is a lower-case word, such as app, game, port or tool.");
    if (genre !== undefined && !WORD.test(genre))
      throw badRequest("genre is a lower-case word, such as adventure or puzzle.");
    if ((request.query.get("sort") || "name") !== "name") throw badRequest("homebrew is sorted by name.");
    const entries = (await this.library.homebrew(request.languages)).filter(
      (e) =>
        !ratings.hidden(e.ratings, account.ratingCap) &&
        (platform === undefined || e.platform === platform) &&
        (kind === undefined || effectiveKind(e) === kind) &&
        (genre === undefined || (e.genres ?? []).includes(genre)) &&
        (!text || caseless(e.name).includes(caseless(text))),
    );
    const scope = this.cursors.scope("homebrew", platform, text, kind, genre);
    const page = this.cursors.page(entries, AppTitles.homebrewKey, {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    return jsonResponse(request, {
      schema: SCHEMA,
      items: page.items.map(AppTitles.listed),
      total: page.total,
      next: page.next,
    });
  }

  async hHomebrewEntry(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const platform = platformOf(request);
    const id = args[0] ?? "";
    if (!HOMEBREW_ID.test(id)) throw notFound("No such homebrew.");
    const found = (await this.library.homebrew(request.languages)).filter(
      (e) =>
        e.id === id &&
        (platform === undefined || e.platform === platform) &&
        !ratings.hidden(e.ratings, account.ratingCap),
    );
    const entry: Homebrew = one(found, "homebrew");
    return jsonResponse(request, { schema: SCHEMA, ...entry });
  }

  async hHomebrewUpdates(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const doc = parse(models.readHomebrewUpdatesRequest, readDocument(request), "installed is a list of {id, build}");
    const platform = platformOf(request, true);
    if (doc.installed.some((i) => !HOMEBREW_ID.test(i.id) || i.build < 0))
      throw badRequest("installed is a list of {id, build}.");
    const builds = new Map<string, number>();
    for (const i of doc.installed) builds.set(i.id, Math.max(builds.get(i.id) ?? -1, i.build));
    const newer = (await this.library.homebrew(request.languages)).filter(
      (e) =>
        e.platform === platform &&
        builds.has(e.id) &&
        e.build > (builds.get(e.id) ?? 0) &&
        !ratings.hidden(e.ratings, account.ratingCap),
    );
    const scope = this.cursors.scope("updates", platform, [...builds.entries()].sort());
    const page = this.cursors.page(newer, AppTitles.homebrewKey, {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope,
    });
    return jsonResponse(request, {
      schema: SCHEMA,
      items: page.items.map(AppTitles.listed),
      total: page.total,
      next: page.next,
    });
  }
}
