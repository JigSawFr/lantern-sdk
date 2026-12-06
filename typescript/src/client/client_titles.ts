import { SCHEMA } from "../base.ts";
import type { Homebrew, HomebrewPage, Title, TitleChanges, Titles } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { quote } from "../http.ts";
import { TITLES_AT_ONCE } from "../limits.ts";
import { CORE_ID, HOMEBREW_ID } from "../vocabulary.ts";
import { type Call, type HomebrewOptions, type ListOptions, listing, platformQuery } from "./client_common.ts";
import { ClientLibrary } from "./client_library.ts";

/** Titles (SPEC.md § 7) and homebrew (SPEC.md § 8). */
export abstract class ClientTitles extends ClientLibrary {
  // Titles (SPEC.md § 7).

  title(titleId: string, options: { platform?: string } = {}): Promise<Title> {
    if (!CORE_ID.test(titleId) || titleId === "changes") throw new RangeError(`${titleId} is not a title id`);
    return this.send({
      method: "GET",
      path: `/titles/${quote(titleId)}`,
      what: "title",
      query: platformQuery(options.platform),
      read: models.readTitle,
    });
  }

  /** Many titles at once: asked for by 100 at most per request, and put together. */
  async titles(ids: Iterable<string>, options: { platform?: string } = {}): Promise<Titles> {
    const unique = [...new Set(ids)];
    const bad = unique.find((i) => !CORE_ID.test(i));
    if (bad !== undefined) throw new RangeError(`${bad} is not a title id`);
    const out: Titles = { schema: SCHEMA, titles: [], unknown: [] };
    for (let i = 0; i < unique.length; i += TITLES_AT_ONCE) {
      const part = unique.slice(i, i + TITLES_AT_ONCE);
      const got = await this.send<Titles>({
        method: "GET",
        path: "/titles",
        what: "titles",
        query: [["ids", part.join(",")], ...platformQuery(options.platform)],
        read: models.readTitles,
      });
      out.titles.push(...got.titles);
      out.unknown.push(...got.unknown);
    }
    return out;
  }

  titleChanges(since?: string, options: { platform?: string } = {}): Promise<TitleChanges> {
    const query = [
      ...platformQuery(options.platform),
      ...(since !== undefined ? ([["since", since]] as [string, string][]) : []),
    ];
    return this.send({
      method: "GET",
      path: "/titles/changes",
      what: "title changes",
      query,
      read: models.readTitleChanges,
    });
  }

  /** Title changes until `more` is false; the last one's `since` is the next token. */
  async *iterTitleChanges(since?: string, options: { platform?: string } = {}): AsyncGenerator<TitleChanges> {
    let token = since;
    for (;;) {
      const changes = await this.titleChanges(token, options);
      yield changes;
      if (!changes.more || changes.since === token) return;
      token = changes.since;
    }
  }

  // Homebrew (SPEC.md § 8).

  protected _homebrew(o: HomebrewOptions): Call<HomebrewPage> {
    const query = [
      ...platformQuery(o.platform),
      ...listing(o.pageSize, o.cursor, { q: o.q, kind: o.kind, genre: o.genre }),
    ];
    return { method: "GET", path: "/homebrew", what: "homebrew", query, read: models.readHomebrewPage };
  }

  /** One page of entries, without their manifests (read an entry for them). */
  homebrew(options: HomebrewOptions = {}): Promise<HomebrewPage> {
    return this.send(this._homebrew(options));
  }

  iterHomebrew(options: Omit<HomebrewOptions, "cursor"> = {}): AsyncGenerator<Homebrew> {
    return this.pages(
      this._homebrew(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /** An entry, with its manifests. */
  homebrewEntry(id: string, options: { platform?: string } = {}): Promise<Homebrew> {
    if (!HOMEBREW_ID.test(id)) throw new RangeError(`${id} is not a homebrew id`);
    return this.send({
      method: "GET",
      path: `/homebrew/${quote(id)}`,
      what: "homebrew entry",
      query: platformQuery(options.platform),
      read: models.readHomebrew,
    });
  }

  protected updates(
    installed: Iterable<[string, number] | models.InstalledHomebrew>,
    o: ListOptions,
  ): Call<HomebrewPage> {
    this.needsPlatform(o.platform, "homebrew updates");
    const items = [...installed].map((i) => (Array.isArray(i) ? { id: i[0], build: i[1] } : i));
    return {
      method: "POST",
      path: "/homebrew/updates",
      what: "homebrew updates",
      query: [...platformQuery(o.platform), ...listing(o.pageSize, o.cursor)],
      body: { schema: SCHEMA, installed: items },
      read: models.readHomebrewPage,
    };
  }

  /** The entries newer than what is installed: `installed` as [id, build]. */
  homebrewUpdates(
    installed: Iterable<[string, number] | models.InstalledHomebrew>,
    options: ListOptions = {},
  ): Promise<HomebrewPage> {
    return this.send(this.updates(installed, options));
  }

  iterHomebrewUpdates(
    installed: Iterable<[string, number] | models.InstalledHomebrew>,
    options: Omit<ListOptions, "cursor"> = {},
  ): AsyncGenerator<Homebrew> {
    return this.pages(
      this.updates([...installed], options),
      (p) => p.items,
      (p) => p.next,
    );
  }
}
