import { SCHEMA } from "../base.ts";
import * as models from "../generated/models.ts";
import { definition } from "../schema.ts";
import { COLLECTIONS, syncTime, WRITE_LIMIT } from "../sync.ts";
import { CORE_ID, isPlatform } from "../vocabulary.ts";
import { parse } from "./app_common.ts";
import { AppLibrary } from "./app_library.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  notFound,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import { publicItem, type SentItem, type SyncStore } from "./sync.ts";

/** The sync routes (SPEC.md § 20). */
export abstract class AppSync extends AppLibrary {
  // Sync (SPEC.md § 20).

  protected syncUser(account: Account, write: boolean): string {
    if (write && !account.scopes.has("sync.write"))
      throw new HttpProblem(403, "forbidden", "This account lacks the scope sync.write.");
    if (account.name === undefined)
      throw new HttpProblem(403, "forbidden", "Sync is kept per account: this caller has none.");
    return account.name;
  }

  async hSync(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const store = this.syncStore as SyncStore;
    if (request.method === "DELETE") {
      const user = this.syncUser(account, true);
      await store.erase(user);
      for (const c of COLLECTIONS) await this.emit("sync", { collection: c, rev: 0 }, { user });
      return emptyResponse(request);
    }
    const user = this.syncUser(account, false);
    const { generation, collections } = await store.overview(user, COLLECTIONS);
    const doc: Record<string, unknown> = { schema: SCHEMA, generation };
    if (account.device !== undefined) doc["device"] = account.device;
    doc["collections"] = collections;
    const response = jsonResponse(request, doc);
    response.headers.set("Cache-Control", "private, no-store");
    return response;
  }

  /** An item sent, of its collection's form (SPEC.md § 20.2, § 20.4): 400 otherwise, 403 for another device's. */
  protected syncItem(collection: string, item: models.SyncItem, account: Account): SentItem {
    if (syncTime(item.updated) === undefined)
      throw badRequest("updated is a UTC time to the millisecond, such as 2026-10-30T09:12:03.250Z.");
    const deleted = item.deleted === true;
    if (deleted === "value" in item || (item.deleted !== undefined && item.deleted !== true))
      throw badRequest("An item has a value, or deleted: true, not both.");
    if (collection === "wishes") {
      const slash = item.key.indexOf("/");
      const platform = item.key.slice(0, slash);
      const titleId = item.key.slice(slash + 1);
      if (slash < 1 || !isPlatform(platform) || !CORE_ID.test(titleId))
        throw badRequest("A wish's key is <platform>/<title_id>.");
      if (!deleted) {
        const v = item.value as Record<string, unknown>;
        if (definition("wish", v).length > 0 || v["platform"] !== platform || v["title_id"] !== titleId)
          throw badRequest("A wish is {platform, title_id, name?, note?}, of its key.");
      }
    } else {
      if (!/^d_[A-Za-z0-9_-]{1,64}$/.test(item.key)) throw badRequest("An installed item's key is a device's id, d_….");
      if (item.key !== account.device)
        throw new HttpProblem(403, "forbidden", "A device writes its own item of installed only (SPEC.md § 20.4).");
      if (!deleted && definition("installed", item.value).length > 0)
        throw badRequest("An installed item is {device, platform, apps, homebrew}.");
    }
    const out: SentItem = { key: item.key, updated: item.updated };
    if (deleted) out.deleted = true;
    else out.value = item.value;
    return out;
  }

  async hSyncCollection(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const store = this.syncStore as SyncStore;
    const collection = args[0] ?? "";
    if (!(COLLECTIONS as readonly string[]).includes(collection)) throw notFound("No such collection.");
    if (request.method === "DELETE") {
      const user = this.syncUser(account, true);
      await store.erase(user, collection);
      await this.emit("sync", { collection, rev: 0 }, { user });
      return emptyResponse(request);
    }
    if (request.method === "PATCH") {
      const user = this.syncUser(account, true);
      const raw = readDocument(request);
      if (Array.isArray(raw["items"]) && raw["items"].length > WRITE_LIMIT)
        throw new HttpProblem(413, "too_large", `A write holds ${WRITE_LIMIT} items at most (SPEC.md § 13).`);
      const doc = parse(models.readSyncWrite, raw, "A write is {schema, generation, items}");
      if (doc.items.length === 0) throw badRequest("items lists the items written.");
      if (new Set(doc.items.map((i) => i.key)).size !== doc.items.length) throw badRequest("Each key once in a write.");
      const items = doc.items.map((i) => this.syncItem(collection, i, account));
      const options: { ifMatch?: string; now: number; skew: number; limit: number } = {
        now: Date.now(),
        skew: this.skew,
        limit: this.syncItems,
      };
      const ifMatch = request.header("If-Match");
      if (ifMatch !== undefined) options.ifMatch = ifMatch;
      const before = (await store.overview(user, [collection])).collections[collection]?.rev ?? 0;
      const kept = await store.merge(user, collection, doc.generation, items, options);
      if (kept.rev !== before) await this.emit("sync", { collection, rev: kept.rev }, { user });
      return jsonResponse(request, {
        schema: SCHEMA,
        collection,
        generation: kept.generation,
        rev: kept.rev,
        items: kept.items.map(publicItem),
      });
    }
    const user = this.syncUser(account, false);
    const sinceText = request.query.get("since");
    if (sinceText !== undefined && !/^\d{1,15}$/.test(sinceText)) throw badRequest("since is a revision, an integer.");
    const read = await store.read(user, collection, sinceText !== undefined ? Number(sinceText) : undefined);
    const page = this.cursors.page(read.items, (i) => [i.rev, i.key], {
      size: this.size(request),
      cursor: request.query.get("cursor"),
      scope: this.cursors.scope("sync", user, collection, sinceText),
    });
    const response = jsonResponse(request, {
      schema: SCHEMA,
      collection,
      generation: read.generation,
      rev: read.rev,
      items: page.items.map(publicItem),
      next: page.next,
    });
    response.headers.set("Cache-Control", "private, no-store");
    return response;
  }
}
