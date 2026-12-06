import { SCHEMA } from "../base.ts";
import type { App, AppsPage, Changes, Sections } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { FORMAT_WORD, REQUIRES_TOKEN } from "../variants.ts";
import {
  type AppsOptions,
  type Call,
  listing,
  MISSING_WANTS,
  type MissingOptions,
  platformQuery,
  words,
} from "./client_common.ts";
import { ClientFiles } from "./client_files.ts";

/** The library routes (SPEC.md § 6). */
export abstract class ClientLibrary extends ClientFiles {
  // Library (SPEC.md § 6).

  protected _apps(o: AppsOptions): Call<AppsPage> {
    if (o.sort !== undefined && !["name", "added", "release"].includes(o.sort))
      throw new RangeError("sort is name, added or release");
    const query = [
      ...platformQuery(o.platform),
      ...listing(o.pageSize, o.cursor, { type: o.type, title_id: o.titleId, q: o.q, sort: o.sort, format: o.format }),
    ];
    return { method: "GET", path: "/apps", what: "apps", query, read: models.readAppsPage };
  }

  /** One page of apps; `next` is the cursor of the following page. */
  apps(options: AppsOptions = {}): Promise<AppsPage> {
    return this.send(this._apps(options));
  }

  /** Every app, page by page. An expired cursor throws Gone: read the list again from its start. */
  iterApps(options: Omit<AppsOptions, "cursor"> = {}): AsyncGenerator<App> {
    return this.pages(
      this._apps(options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  protected _missing(
    installed: Iterable<[string, number] | models.InstalledApp>,
    want: Iterable<string>,
    o: MissingOptions,
  ): Call<AppsPage> {
    this.needsPlatform(o.platform, "what is missing");
    const wants = [...new Set(want)];
    if (wants.length === 0 || wants.some((w) => !(MISSING_WANTS as readonly string[]).includes(w)))
      throw new RangeError("want lists base, update or dlc");
    const items = [...installed].map((i) => (Array.isArray(i) ? { app_id: i[0], version_code: i[1] } : i));
    return {
      method: "POST",
      path: "/apps/missing",
      what: "missing",
      query: [...platformQuery(o.platform), ...listing(o.pageSize, o.cursor)],
      body: {
        schema: SCHEMA,
        installed: items,
        want: wants,
        ...words("formats", o.formats, FORMAT_WORD),
        ...words("satisfies", o.satisfies, REQUIRES_TOKEN),
      },
      read: models.readAppsPage,
    };
  }

  /** What the device is missing (SPEC.md § 6.3): `installed` as [app_id, version_code]. */
  missing(
    installed: Iterable<[string, number] | models.InstalledApp>,
    want: Iterable<string> = ["update", "dlc"],
    options: MissingOptions = {},
  ): Promise<AppsPage> {
    return this.send(this._missing(installed, want, options));
  }

  iterMissing(
    installed: Iterable<[string, number] | models.InstalledApp>,
    want: Iterable<string> = ["update", "dlc"],
    options: Omit<MissingOptions, "cursor"> = {},
  ): AsyncGenerator<App> {
    return this.pages(
      this._missing([...installed], want, options),
      (p) => p.items,
      (p) => p.next,
    );
  }

  /** The apps added and removed since a token (none, and the current token, without one). A token too old throws Gone. */
  changes(since?: string, options: { platform?: string } = {}): Promise<Changes> {
    const query = [
      ...platformQuery(options.platform),
      ...(since !== undefined ? ([["since", since]] as [string, string][]) : []),
    ];
    return this.send({ method: "GET", path: "/changes", what: "changes", query, read: models.readChanges });
  }

  sections(options: { platform?: string } = {}): Promise<Sections> {
    return this.send({
      method: "GET",
      path: "/sections",
      what: "sections",
      query: platformQuery(options.platform),
      read: models.readSections,
    });
  }
}
