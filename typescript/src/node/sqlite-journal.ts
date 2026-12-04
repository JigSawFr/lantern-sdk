/**
 * A change journal kept in a SQLite file (SPEC.md § 6.4, § 7.3): what `MemoryJournal` is, surviving a restart.
 *
 * A library that is a database of its own records each change here (`new MemoryLibrary({ journal })`) and
 * answers /v1/changes from `since`: the positions keep growing across restarts, and the `epoch` stays the same
 * for the life of the file, so a client's `since` token stays good. Only the last `keep` changes are kept;
 * `floor` is the position below which they are gone.
 */

import { randomBytes } from "node:crypto";
import { toBase64Url } from "../bytes.ts";
import type { ChangeLog } from "../server/library.ts";
import { SqliteFile, type SqlValue } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const JOURNAL_SCHEMA = 1;

const TABLES = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL,
    platform TEXT NOT NULL
)`;

/** The same journal as `MemoryJournal` (`epoch`, `seq`, `floor`, `record`, `since`), in a SQLite file. */
export class SqliteJournal implements ChangeLog {
  readonly epoch: string;
  readonly keep: number;
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string, keep = 10000) {
    if (!Number.isInteger(keep) || keep < 1) throw new RangeError("keep is 1 or more");
    this.keep = keep;
    this.#file = new SqliteFile(path, { what: "journal", schema: JOURNAL_SCHEMA, tables: TABLES, sentinel: "meta" });
    this.epoch = this.#file.transaction((db) => {
      db.prepare("INSERT OR IGNORE INTO meta VALUES ('epoch', ?)").run(toBase64Url(randomBytes(4)));
      db.exec("INSERT OR IGNORE INTO meta VALUES ('seq', '0')");
      db.exec("INSERT OR IGNORE INTO meta VALUES ('floor', '0')");
      return String(db.prepare("SELECT value FROM meta WHERE key = 'epoch'").get()?.["value"]);
    });
  }

  #meta(key: string): number {
    return Number(this.#file.db.prepare("SELECT value FROM meta WHERE key = ?").get(key)?.["value"] ?? 0);
  }

  /** The position of the last change. */
  get seq(): number {
    return this.#meta("seq");
  }

  /** The position below which the changes are gone. */
  get floor(): number {
    return this.#meta("floor");
  }

  record(kind: string, key: string, platform: string): void {
    this.#file.transaction((db) => {
      const seq = Number(db.prepare("SELECT value FROM meta WHERE key = 'seq'").get()?.["value"]) + 1;
      db.prepare("INSERT INTO events VALUES (?, ?, ?, ?)").run(seq, kind, key, platform);
      db.prepare("UPDATE meta SET value = ? WHERE key = 'seq'").run(String(seq));
      if (seq > this.keep) {
        const cut = seq - this.keep;
        db.prepare("DELETE FROM events WHERE position <= ?").run(cut);
        db.prepare("UPDATE meta SET value = ? WHERE key = 'floor'").run(String(cut));
      }
    });
  }

  since(after: number, kinds: readonly string[], platform: string | undefined): [string, string][] {
    if (kinds.length === 0) return [];
    let sql = `SELECT kind, key FROM events WHERE position > ? AND kind IN (${kinds.map(() => "?").join(",")})`;
    const args: SqlValue[] = [after, ...kinds];
    if (platform !== undefined) {
      sql += " AND platform = ?";
      args.push(platform);
    }
    return this.#file.db
      .prepare(`${sql} ORDER BY position`)
      .all(...args)
      .map((r) => [String(r["kind"]), String(r["key"])]);
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
