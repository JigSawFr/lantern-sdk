/**
 * Sync data kept in a SQLite file (SPEC.md § 20): what `MemorySyncStore` is, surviving a restart.
 *
 * The same rules: items merged one by one by § 20.4's rule, a revision per collection, deletions kept `retention`
 * (30 days at least, § 20.5), and a `generation` that changes only when the data is erased.
 */

import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import { toBase64Url } from "../bytes.ts";
import { HttpProblem } from "../server/http.ts";
import type { SentItem, StoredItem, SyncStore } from "../server/sync.ts";
import { merge, TOMBSTONE_DAYS } from "../sync.ts";
import { SqliteFile, type SqlRow } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const SYNC_SCHEMA = 1;

const TABLES = `
CREATE TABLE accounts (user TEXT PRIMARY KEY, generation TEXT NOT NULL);
CREATE TABLE collections (
    user TEXT NOT NULL,
    name TEXT NOT NULL,
    rev INTEGER NOT NULL,
    floor INTEGER NOT NULL,
    PRIMARY KEY (user, name)
);
CREATE TABLE items (
    user TEXT NOT NULL,
    collection TEXT NOT NULL,
    key TEXT NOT NULL,
    updated TEXT NOT NULL,
    value TEXT,
    deleted INTEGER NOT NULL,
    rev INTEGER NOT NULL,
    kept TEXT NOT NULL,
    PRIMARY KEY (user, collection, key)
)`;

const ITEM = "key, updated, value, deleted, rev, kept";

const newGeneration = (): string => `g_${toBase64Url(randomBytes(9))}`;

function item(row: SqlRow): StoredItem {
  const out: StoredItem = {
    key: String(row["key"]),
    updated: String(row["updated"]),
    rev: Number(row["rev"]),
    kept: Date.parse(String(row["kept"])),
  };
  if (Number(row["deleted"]) === 1) out.deleted = true;
  else out.value = typeof row["value"] === "string" ? JSON.parse(row["value"]) : undefined;
  return out;
}

/** The same sync data as `MemorySyncStore`, in a SQLite file. */
export class SqliteSyncStore implements SyncStore {
  /** Milliseconds a deletion is kept: 30 days at least (§ 20.5). */
  readonly retention: number;
  readonly clock: () => number;
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string, options: { retentionDays?: number; clock?: () => number } = {}) {
    const days = options.retentionDays ?? TOMBSTONE_DAYS;
    if (days < TOMBSTONE_DAYS) throw new RangeError(`deletions are kept ${TOMBSTONE_DAYS} days at least`);
    this.retention = days * 86400000;
    this.clock = options.clock ?? Date.now;
    this.#file = new SqliteFile(path, { what: "sync", schema: SYNC_SCHEMA, tables: TABLES, sentinel: "accounts" });
  }

  #generation(db: DatabaseSync, user: string): string {
    const row = db.prepare("SELECT generation FROM accounts WHERE user = ?").get(user);
    if (row !== undefined) return String(row["generation"]);
    const generation = newGeneration();
    db.prepare("INSERT INTO accounts VALUES (?, ?)").run(user, generation);
    return generation;
  }

  /** The collection's revision and floor, the deletions past their retention dropped first. */
  #collection(db: DatabaseSync, user: string, name: string): [number, number] {
    db.prepare("INSERT OR IGNORE INTO collections VALUES (?, ?, 0, 0)").run(user, name);
    const cutoff = new Date(this.clock() - this.retention).toISOString();
    const gone = db
      .prepare("SELECT MAX(rev) AS gone FROM items WHERE user = ? AND collection = ? AND deleted = 1 AND kept < ?")
      .get(user, name, cutoff)?.["gone"];
    if (gone !== null && gone !== undefined) {
      db.prepare("DELETE FROM items WHERE user = ? AND collection = ? AND deleted = 1 AND kept < ?").run(
        user,
        name,
        cutoff,
      );
      db.prepare("UPDATE collections SET floor = MAX(floor, ?) WHERE user = ? AND name = ?").run(
        Number(gone),
        user,
        name,
      );
    }
    const row = db.prepare("SELECT rev, floor FROM collections WHERE user = ? AND name = ?").get(user, name) as SqlRow;
    return [Number(row["rev"]), Number(row["floor"])];
  }

  overview(
    user: string,
    collections: readonly string[],
  ): { generation: string; collections: Record<string, { rev: number; items: number }> } {
    return this.#file.transaction((db) => {
      const out: Record<string, { rev: number; items: number }> = {};
      for (const name of collections) {
        const [rev] = this.#collection(db, user, name);
        const live = db
          .prepare("SELECT COUNT(*) AS n FROM items WHERE user = ? AND collection = ? AND deleted = 0")
          .get(user, name)?.["n"];
        out[name] = { rev, items: Number(live) };
      }
      return { generation: this.#generation(db, user), collections: out };
    });
  }

  read(
    user: string,
    collection: string,
    since: number | undefined,
  ): { generation: string; rev: number; items: StoredItem[] } {
    return this.#file.transaction((db) => {
      const generation = this.#generation(db, user);
      const [rev, floor] = this.#collection(db, user, collection);
      const base = `SELECT ${ITEM} FROM items WHERE user = ? AND collection = ?`;
      let rows: SqlRow[];
      if (since === undefined) rows = db.prepare(`${base} AND deleted = 0 ORDER BY rev`).all(user, collection);
      else {
        if (since > rev)
          throw new HttpProblem(400, "bad_request", "This revision was never given: read the collection whole.");
        if (since < floor) throw new HttpProblem(410, "gone", "Its deletions are gone: read the collection whole.");
        rows = db.prepare(`${base} AND rev > ? ORDER BY rev`).all(user, collection, since);
      }
      return { generation, rev, items: rows.map(item) };
    });
  }

  merge(
    user: string,
    collection: string,
    generation: string,
    items: readonly SentItem[],
    options: { ifMatch?: string; now: number; skew: number; limit: number },
  ): { generation: string; rev: number; items: StoredItem[] } {
    return this.#file.transaction((db) => {
      const have = this.#generation(db, user);
      let [rev] = this.#collection(db, user, collection);
      if (generation !== have)
        throw new HttpProblem(
          409,
          "conflict",
          "This sync data was deleted since: ask the user again (SPEC.md § 20.3).",
        );
      if (options.ifMatch !== undefined && options.ifMatch.trim() !== `"${have}-${rev}"`)
        throw new HttpProblem(412, "precondition_failed", "The collection changed since it was read: read it again.", {
          title: "Precondition failed",
        });
      const known = new Set(
        db
          .prepare("SELECT key FROM items WHERE user = ? AND collection = ?")
          .all(user, collection)
          .map((r) => String(r["key"])),
      );
      const fresh = new Set(items.map((i) => i.key).filter((k) => !known.has(k))).size;
      if (known.size + fresh > options.limit)
        throw new HttpProblem(413, "too_large", `A collection holds ${options.limit} items at most here.`);
      const out: StoredItem[] = [];
      for (const sent of items) {
        const row = db
          .prepare(`SELECT ${ITEM} FROM items WHERE user = ? AND collection = ? AND key = ?`)
          .get(user, collection, sent.key);
        const stored = row === undefined ? undefined : item(row);
        const [kept, replaced] = merge<SentItem | StoredItem>(stored, sent, options.now, options.skew);
        if (!replaced) {
          out.push(stored as StoredItem);
          continue;
        }
        rev++;
        const next: StoredItem = { key: sent.key, updated: kept.updated, rev, kept: options.now };
        if (sent.deleted === true) next.deleted = true;
        else next.value = sent.value;
        db.prepare(
          `INSERT INTO items (user, collection, key, updated, value, deleted, rev, kept) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(user, collection, key) DO UPDATE SET updated = excluded.updated, value = excluded.value,
             deleted = excluded.deleted, rev = excluded.rev, kept = excluded.kept`,
        ).run(
          user,
          collection,
          next.key,
          next.updated,
          next.deleted === true ? null : JSON.stringify(next.value ?? null),
          next.deleted === true ? 1 : 0,
          rev,
          new Date(options.now).toISOString(),
        );
        out.push(next);
      }
      db.prepare("UPDATE collections SET rev = ? WHERE user = ? AND name = ?").run(rev, user, collection);
      return { generation: have, rev, items: out };
    });
  }

  erase(user: string, collection?: string): void {
    this.#file.transaction((db) => {
      this.#generation(db, user);
      if (collection === undefined) {
        db.prepare("DELETE FROM items WHERE user = ?").run(user);
        db.prepare("DELETE FROM collections WHERE user = ?").run(user);
      } else {
        db.prepare("DELETE FROM items WHERE user = ? AND collection = ?").run(user, collection);
        db.prepare("DELETE FROM collections WHERE user = ? AND name = ?").run(user, collection);
      }
      db.prepare("UPDATE accounts SET generation = ? WHERE user = ?").run(newGeneration(), user);
    });
  }

  forget(user: string): void {
    this.#file.transaction((db) => {
      for (const table of ["items", "collections", "accounts"])
        db.prepare(`DELETE FROM ${table} WHERE user = ?`).run(user);
    });
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
