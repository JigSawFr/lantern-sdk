/**
 * The SQLite file the servers' stores share the handling of (`node:sqlite`, Node 22.18 or later): private on
 * creation, versioned by `user_version` (the `schema` rule), one write transaction at a time. Internal to
 * `lantern-protocol/node`; the layouts are those of the Python stores, so a file is the same on both sides.
 */

import { closeSync, constants, lstatSync, openSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { LanternError } from "../base.ts";

/** The file was written by a newer version (its `schema` is above this one's): it is left as it is. */
export class StoreSchemaError extends LanternError {
  override name = "StoreSchemaError";
}

/** A value SQLite binds. */
export type SqlValue = string | number | bigint | null | Uint8Array;
/** A row as `node:sqlite` gives it. */
export type SqlRow = Record<string, unknown>;

export interface SqliteFileOptions {
  /** What the file keeps, for the message of a refusal ("accounts", "journal"…). */
  what: string;
  /** The schema this version writes. */
  schema: number;
  /** The statements of the schema, separated by `;`. */
  tables: string;
  /** A table of the schema: a file that has it is not created again. */
  sentinel: string;
  /** Takes up a file of an older schema (1 to `schema` - 1) in the transaction that opens it. */
  upgrade?: (db: DatabaseSync, from: number) => void;
}

/**
 * Makes the file readable by its owner alone when it is not there; one that is there is left as it is, but a
 * link in its place is refused: SQLite would open (and create) what the link points to.
 */
function createPrivate(path: string): void {
  try {
    closeSync(
      openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600),
    );
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    if (lstatSync(path).isSymbolicLink())
      throw new LanternError(`${path} is a link: a store's file is not opened through one`);
  }
}

/** One SQLite file of a store. `path` is the file (created readable by its owner alone) or ":memory:". */
export class SqliteFile {
  readonly db: DatabaseSync;

  constructor(path: string, options: SqliteFileOptions) {
    if (path !== ":memory:") createPrivate(path);
    // Loaded here, not at import: node:sqlite warns that it is experimental when it loads, and only a server that
    // keeps a store in a file should hear it.
    const sqlite = process.getBuiltinModule("node:sqlite");
    if (sqlite === undefined) throw new LanternError("node:sqlite is not in this Node: 22.18 or later is needed");
    this.db = new sqlite.DatabaseSync(path);
    try {
      const version = Number(this.db.prepare("PRAGMA user_version").get()?.["user_version"] ?? 0);
      if (version > options.schema)
        throw new StoreSchemaError(
          `This ${options.what} file is of schema ${version}, newer than the ${options.schema} this version knows: it is left as it is.`,
        );
      this.db.exec("PRAGMA busy_timeout = 5000");
      this.db.exec("PRAGMA journal_mode = WAL");
      this.db.exec("PRAGMA synchronous = NORMAL"); // safe in WAL, and the setting of the Python stores
      if (version < options.schema) {
        this.transaction((db) => {
          if (version === 0) {
            if (db.prepare("SELECT 1 FROM sqlite_master WHERE name = ?").get(options.sentinel) === undefined)
              for (const statement of options.tables.split(";")) if (statement.trim() !== "") db.exec(statement);
          } else options.upgrade?.(db, version);
          db.exec(`PRAGMA user_version = ${options.schema}`);
        });
      }
    } catch (e) {
      this.db.close();
      throw e;
    }
  }

  /** Everything `work` does, or nothing: a write transaction taken at once (the work is synchronous). */
  transaction<T>(work: (db: DatabaseSync) => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = work(this.db);
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  close(): void {
    if (this.db.isOpen) this.db.close();
  }
}

/** The text of a nullable column, or undefined. */
export function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}
