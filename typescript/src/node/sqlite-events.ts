/**
 * Events kept in a SQLite file shared by the processes of a server (SPEC.md § 18): what `EventHub` is, for a
 * server that runs as several processes (workers) over one library.
 *
 *     const hub = new SqliteEventHub("/var/lib/shelf/events.db");
 *     const app = new LanternApp(library, { accounts, secret, events: { hub } });   // the same file in each process
 *
 * An event emitted by one process is read by the streams and long polls of all of them: the positions are the
 * file's, the `epoch` stays the same for the life of the file (so an event id given by one process holds for
 * another, and across a restart), and a process waiting for an event looks at the file every `poll`
 * milliseconds. Only the last `limit` events are kept; `floor` is the position below which they are gone. An open
 * stream stays with the process that answers it, and `shutdown()` ends only that process's streams. The
 * processes give the same `secret` to LanternApp, or one's `since` tokens are refused by the others.
 *
 * The change journal (`SqliteJournal`) is another thing: it answers /v1/changes for the library's own changes,
 * and holds neither the events of requests, saves, pairings and sync, nor a wake for a stream.
 */

import { randomBytes } from "node:crypto";
import { toBase64Url } from "../bytes.ts";
import { type Audience, EventHub, type HubEvent, type LibraryChange } from "../server/events.ts";
import { SqliteFile, type SqlRow } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const EVENTS_SCHEMA = 1;

const TABLES = `
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events (
    position INTEGER PRIMARY KEY,
    event TEXT NOT NULL,
    data TEXT NOT NULL,
    audience TEXT NOT NULL,
    changes TEXT NOT NULL,
    journal INTEGER NOT NULL
)`;

function hubEvent(row: SqlRow): HubEvent {
  return {
    seq: Number(row["position"]),
    event: String(row["event"]),
    data: JSON.parse(String(row["data"])) as Record<string, unknown>,
    audience: JSON.parse(String(row["audience"])) as Audience,
    changes: JSON.parse(String(row["changes"])) as LibraryChange[],
    position: Number(row["journal"]),
  };
}

/** The same hub as `EventHub` (`epoch`, `seq`, `floor`, `emit`, `after`, `wait`), in a SQLite file. */
export class SqliteEventHub extends EventHub {
  /** Milliseconds between two looks at the file of a process that waits. */
  readonly poll: number;
  readonly #file: SqliteFile;
  readonly #epoch: string;

  /** `path` is the file (created readable by its owner alone) or ":memory:"; StoreSchemaError for a newer one. */
  constructor(path: string, options: { keep?: number; poll?: number } = {}) {
    const keep = options.keep ?? 10000;
    const poll = options.poll ?? 200;
    if (!Number.isInteger(keep) || keep < 1) throw new RangeError("keep is 1 or more");
    if (!(poll > 0)) throw new RangeError("poll is above 0");
    super(keep);
    this.poll = poll;
    this.#file = new SqliteFile(path, { what: "events", schema: EVENTS_SCHEMA, tables: TABLES, sentinel: "meta" });
    this.#epoch = this.#file.transaction((db) => {
      db.prepare("INSERT OR IGNORE INTO meta VALUES ('epoch', ?)").run(toBase64Url(randomBytes(6)));
      db.exec("INSERT OR IGNORE INTO meta VALUES ('seq', '0')");
      db.exec("INSERT OR IGNORE INTO meta VALUES ('floor', '0')");
      return String(db.prepare("SELECT value FROM meta WHERE key = 'epoch'").get()?.["value"]);
    });
  }

  override get epoch(): string {
    return this.#epoch;
  }

  #meta(key: string): number {
    return Number(this.#file.db.prepare("SELECT value FROM meta WHERE key = ?").get(key)?.["value"] ?? 0);
  }

  override get seq(): number {
    return this.#meta("seq");
  }

  override get floor(): number {
    return this.#meta("floor");
  }

  override emit(
    event: string,
    data: Record<string, unknown>,
    audience: Audience = {},
    changes: LibraryChange[] = [],
    position = 0,
  ): number {
    const seq = this.#file.transaction((db) => {
      const next = Number(db.prepare("SELECT value FROM meta WHERE key = 'seq'").get()?.["value"]) + 1;
      db.prepare("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)").run(
        next,
        event,
        JSON.stringify({ schema: 1, ...data }),
        JSON.stringify(audience),
        JSON.stringify(changes),
        position,
      );
      db.prepare("UPDATE meta SET value = ? WHERE key = 'seq'").run(String(next));
      if (next > this.limit) {
        const cut = next - this.limit;
        db.prepare("DELETE FROM events WHERE position <= ?").run(cut);
        db.prepare("UPDATE meta SET value = ? WHERE key = 'floor'").run(String(cut));
      }
      return next;
    });
    this.wake();
    return seq;
  }

  override after(seq: number): HubEvent[] {
    return this.#file.db.prepare("SELECT * FROM events WHERE position > ? ORDER BY position").all(seq).map(hubEvent);
  }

  /** Waits for an event after the one now (of this process, at once; of another, within `poll`), a wake, `ms` or `signal`. */
  override async wait(ms: number, signal?: AbortSignal): Promise<void> {
    this.#woken = false;
    const seq = this.seq;
    const end = Date.now() + Math.max(0, ms);
    for (;;) {
      const left = end - Date.now();
      if (left <= 0 || signal?.aborted || this.stopping || this.seq !== seq) return;
      await super.wait(Math.min(left, this.poll), signal);
      if (this.#woken) {
        this.#woken = false;
        return;
      }
    }
  }

  #woken = false;

  /** Wakes this process's streams and long polls. */
  override wake(): void {
    this.#woken = true;
    super.wake();
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }
}
