import { SCHEMA } from "../base.ts";
import { BadRequest, Conflict, Gone, UnexpectedResponse } from "../errors.ts";
import type { Sync, SyncCollection, SyncItem } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import {
  COLLECTIONS,
  ConsentRequired,
  GenerationChanged,
  readSyncState,
  type SyncState,
  ifMatch as syncIfMatch,
  WRITE_LIMIT,
} from "../sync.ts";
import { segment } from "./client_common.ts";
import { ClientDeltas } from "./client_deltas.ts";

/** Sync (SPEC.md § 20). */
export abstract class ClientSync extends ClientDeltas {
  // Sync (SPEC.md § 20).

  /**
   * What the user agreed to (SPEC.md § 20.1): the app asks its user, saying
   * which collections go to which server, then sets it here. Nothing of
   * `<base>/v1/sync` is read or written before, nor any collection the user
   * did not agree to by name (L-20.1-2). `undefined` (or no collection) turns
   * sync off: nothing more is sent (L-20.1-3). The state is the app's to keep
   * (`syncState`), per console profile and per server.
   */
  setSyncConsent(state: SyncState | undefined): void {
    if (state !== undefined && readSyncState(state) === undefined) throw new RangeError("not a sync state");
    this.sync = state;
  }

  /** The sync state as it stands (revisions read, generation kept), to keep for the next run. */
  get syncState(): SyncState | undefined {
    return this.sync;
  }

  protected consent(collection?: string): SyncState {
    const state = this.sync;
    if (state === undefined || state.consent.length === 0)
      throw new ConsentRequired(collection ?? "", "sync is off: ask the user first (SPEC.md § 20.1)");
    if (collection !== undefined && !state.consent.includes(collection))
      throw new ConsentRequired(collection, `the user did not agree to sync ${collection} (SPEC.md § 20.1)`);
    return state;
  }

  /** A generation other than the one kept: drop the copy, turn sync off, and say so (L-20.3-2). */
  protected generation(state: SyncState, generation: string): void {
    if (state.generation === undefined) {
      state.generation = generation;
      return;
    }
    if (state.generation === generation) return;
    const kept = state.generation;
    state.consent = [];
    state.revs = {};
    delete state.generation;
    throw new GenerationChanged(kept, generation);
  }

  /** GET <base>/v1/sync: the account's collections, and this device's id (its key in `installed`). */
  async syncOverview(): Promise<Sync> {
    const state = this.consent();
    const doc = await this.send({ method: "GET", path: "/sync", what: "sync", read: models.readSync });
    this.generation(state, doc.generation);
    return doc;
  }

  /**
   * A collection's items (SPEC.md § 20.3): those changed since the revision
   * last read, deletions included, or the whole collection the first time,
   * and after a 410 (deletions dropped that far back). The revision is kept.
   */
  async syncPull(collection: string, options: { whole?: boolean } = {}): Promise<SyncCollection> {
    const state = this.consent(collection);
    const since = options.whole ? undefined : state.revs[collection];
    const read = async (from: number | undefined): Promise<SyncCollection> => {
      const items: SyncItem[] = [];
      let first: SyncCollection | undefined;
      let cursor: string | undefined;
      const seen = new Set<string>();
      for (;;) {
        const query: [string, string][] = [];
        if (from !== undefined) query.push(["since", String(from)]);
        if (cursor !== undefined) query.push(["cursor", cursor]);
        const page = await this.send({
          method: "GET",
          path: `/sync/${segment(collection)}`,
          what: "sync collection",
          query,
          read: models.readSyncCollection,
        });
        this.generation(state, page.generation);
        first ??= page;
        items.push(...page.items);
        if (page.next === null || page.next === undefined) break;
        if (seen.has(page.next)) throw new UnexpectedResponse("sync: the server gave the same cursor twice");
        seen.add(page.next);
        cursor = page.next;
      }
      return { ...(first as SyncCollection), items, next: null };
    };
    let doc: SyncCollection;
    try {
      doc = await read(since);
    } catch (e) {
      // 410: deletions dropped that far back; 400: a revision of another generation. Read it whole.
      if (!(e instanceof Gone || e instanceof BadRequest) || since === undefined) throw e;
      doc = await read(undefined);
    }
    state.revs[collection] = Math.max(doc.rev, ...doc.items.map((i) => i.rev ?? 0));
    return doc;
  }

  /**
   * Items written (SPEC.md § 20.4), each as the server then keeps it. With
   * `whole` (items written from the whole collection as last read), the write
   * is all or nothing: If-Match, and PreconditionFailed (412) when the
   * collection changed since; else the server merges item by item. A
   * Conflict (409) means the data was deleted since: sync goes off.
   */
  async syncPush(
    collection: string,
    items: readonly SyncItem[],
    options: { whole?: boolean } = {},
  ): Promise<SyncCollection> {
    const state = this.consent(collection);
    if (items.length === 0 || items.length > WRITE_LIMIT)
      throw new RangeError(`a write holds 1 to ${WRITE_LIMIT} items (SPEC.md § 13)`);
    if (state.generation === undefined) await this.syncOverview();
    const generation = state.generation as string;
    const headers: Record<string, string> = {};
    if (options.whole) {
      const rev = state.revs[collection];
      if (rev === undefined) throw new RangeError("a write of the whole collection follows a read of it");
      headers["If-Match"] = syncIfMatch(generation, rev);
    }
    const sent = items.map((i) => {
      const out: Record<string, unknown> = { key: i.key, updated: i.updated };
      if (i.deleted === true) out["deleted"] = true;
      else out["value"] = i.value;
      return out;
    });
    let doc: SyncCollection;
    try {
      doc = await this.send({
        method: "PATCH",
        path: `/sync/${segment(collection)}`,
        what: "sync write",
        body: { schema: SCHEMA, generation, items: sent },
        headers,
        read: models.readSyncCollection,
      });
    } catch (e) {
      if (e instanceof Conflict) {
        state.consent = [];
        state.revs = {};
        delete state.generation;
        throw new GenerationChanged(generation, "?");
      }
      throw e;
    }
    this.generation(state, doc.generation);
    if (options.whole) state.revs[collection] = doc.rev;
    return doc;
  }

  /**
   * Deletes what the server keeps of a collection, or of every one (SPEC.md
   * § 20.5): what a client offers when its user turns sync off. The server
   * gives a new generation: the state forgets the one it kept.
   */
  async syncErase(collection?: string): Promise<void> {
    const state = this.sync;
    if (state === undefined)
      throw new ConsentRequired(collection ?? "", "no sync state: nothing of the user's to erase");
    if (
      collection !== undefined &&
      !(COLLECTIONS as readonly string[]).includes(collection) &&
      !/^[a-z][a-z0-9_]{0,31}$/.test(collection)
    )
      throw new RangeError("a collection is a lower-case word");
    await this.ensureBase();
    await this.delete(this.v1(collection !== undefined ? `/sync/${segment(collection)}` : "/sync"), "sync");
    delete state.generation;
    if (collection !== undefined) delete state.revs[collection];
    else state.revs = {};
  }
}
