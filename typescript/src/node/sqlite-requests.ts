/** Requests for games kept in a SQLite file (SPEC.md § 11): what `MemoryRequestStore` is, surviving a restart. */

import type { RequestStatus, RequestStore, StoredRequest } from "../server/requests.ts";
import { SqliteFile, type SqlRow, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const REQUESTS_SCHEMA = 1;

const TABLES = `
CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    user TEXT NOT NULL,
    platform TEXT NOT NULL,
    title_id TEXT NOT NULL,
    status TEXT NOT NULL,
    created TEXT NOT NULL,
    name TEXT,
    updated TEXT,
    reason TEXT
);
CREATE INDEX requests_by_user ON requests(user)`;

const COLUMNS = "id, user, platform, title_id, status, created, name, updated, reason";

function request(row: SqlRow): StoredRequest {
  const out: StoredRequest = {
    id: String(row["id"]),
    user: String(row["user"]),
    platform: String(row["platform"]),
    title_id: String(row["title_id"]),
    status: String(row["status"]) as RequestStatus,
    created: String(row["created"]),
  };
  const updated = text(row["updated"]);
  const reason = text(row["reason"]);
  if (updated !== undefined) out.updated = updated;
  if (reason !== undefined) out.reason = reason;
  return out;
}

/** The same requests as `MemoryRequestStore`, in a SQLite file. */
export class SqliteRequestStore implements RequestStore {
  readonly #file: SqliteFile;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "requests",
      schema: REQUESTS_SCHEMA,
      tables: TABLES,
      sentinel: "requests",
    });
  }

  requests(user?: string): StoredRequest[] {
    const sql = `SELECT ${COLUMNS} FROM requests`;
    const rows =
      user === undefined
        ? this.#file.db.prepare(`${sql} ORDER BY rowid`).all()
        : this.#file.db.prepare(`${sql} WHERE user = ? ORDER BY rowid`).all(user);
    return rows.map(request);
  }

  add(r: StoredRequest): void {
    this.#file.transaction((db) =>
      db
        .prepare(
          `INSERT INTO requests (id, user, platform, title_id, status, created, updated, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET user = excluded.user, platform = excluded.platform,
             title_id = excluded.title_id, status = excluded.status, created = excluded.created,
             updated = excluded.updated, reason = excluded.reason`,
        )
        .run(r.id, r.user, r.platform, r.title_id, r.status, r.created, r.updated ?? null, r.reason ?? null),
    );
  }

  setStatus(
    id: string,
    status: RequestStatus,
    change: { reason?: string; updated?: string } = {},
  ): StoredRequest | undefined {
    return this.#file.transaction((db) => {
      const have = db.prepare(`SELECT ${COLUMNS} FROM requests WHERE id = ?`).get(id);
      if (have === undefined) return undefined;
      db.prepare("UPDATE requests SET status = ?, reason = ?, updated = ? WHERE id = ?").run(
        status,
        change.reason ?? null,
        change.updated ?? text(have["updated"]) ?? null,
        id,
      );
      return request(db.prepare(`SELECT ${COLUMNS} FROM requests WHERE id = ?`).get(id) as SqlRow);
    });
  }

  remove(id: string): StoredRequest | undefined {
    return this.#file.transaction((db) => {
      const have = db.prepare(`SELECT ${COLUMNS} FROM requests WHERE id = ?`).get(id);
      if (have === undefined) return undefined;
      db.prepare("DELETE FROM requests WHERE id = ?").run(id);
      return request(have);
    });
  }

  forget(user: string): void {
    this.#file.transaction((db) => db.prepare("DELETE FROM requests WHERE user = ?").run(user));
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
