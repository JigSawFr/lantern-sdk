/**
 * Accounts, devices and invitations kept in a SQLite file (SPEC.md § 5.1, § 5.5, § 5.7): the `Accounts` of a
 * server that must remember its pairings, `MemoryAccounts` in one file that survives a restart.
 *
 *     const accounts = new SqliteAccounts("/var/lib/shelf/accounts.db");
 *     const app = new LanternApp(library, { accounts, secret });
 *
 * What is kept is what `MemoryAccounts` keeps: a token's hash only (never the token), the device's public key,
 * the scopes approved, its rating cap and its invitation. An invitation's code is kept as it was shown, since
 * the administration API shows it again; the file is created readable by its owner alone for that reason.
 *
 * The file carries its `schema` as SQLite's `user_version`. A file of a newer schema is not opened
 * (StoreSchemaError) and nothing is written to it; a column or a table this version does not know is left as it
 * is. The layout is the Python store's: the same file opens on both sides.
 */

import type { DatabaseSync } from "node:sqlite";
import type { RatingCap } from "../generated/models.ts";
import {
  ACCOUNT_NAME,
  AccountError,
  type Accounts,
  type Device,
  type DeviceChange,
  INVITATION_SYMBOLS,
  type Invitation,
  type IssueOptions,
  live,
  newCode,
  newDeviceId,
  newId,
  newToken,
  orderedScopes,
  redeemable,
  sameCode,
  tokenHash,
  typedCode,
  type User,
  type UserChange,
  utc,
} from "../server/accounts.ts";
import { SqliteFile, type SqlRow, text } from "./sqlite.ts";

/** The schema this version writes (SQLite's `user_version`). */
export const ACCOUNTS_SCHEMA = 2;

const TABLES = `
CREATE TABLE users (
    name TEXT PRIMARY KEY,
    scopes TEXT NOT NULL,
    state TEXT NOT NULL,
    created TEXT NOT NULL,
    rating_cap TEXT
);
CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    device TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created TEXT NOT NULL,
    key BLOB,
    rating_cap TEXT,
    invitation TEXT,
    expires TEXT,
    last_used TEXT,
    suspended INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX devices_by_user ON devices(user);
CREATE TABLE invitations (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    user TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    scopes TEXT NOT NULL,
    expires TEXT NOT NULL,
    devices INTEGER NOT NULL,
    used INTEGER NOT NULL,
    rating_cap TEXT,
    note TEXT,
    created TEXT NOT NULL
)`;

const USER = "name, scopes, state, created, rating_cap";
const DEVICE = "id, token_hash, user, device, scopes, created, key, rating_cap, invitation, expires, suspended";
const INVITATION = "id, code, user, scopes, expires, devices, used, rating_cap, note, created";

const capText = (cap: RatingCap | undefined): string | null => (cap === undefined ? null : JSON.stringify(cap));
const capOf = (value: unknown): RatingCap | undefined =>
  typeof value === "string" ? (JSON.parse(value) as RatingCap) : undefined;
const list = (value: unknown): string[] => JSON.parse(String(value)) as string[];

function user(row: SqlRow): User {
  const out: User = {
    name: String(row["name"]),
    scopes: list(row["scopes"]),
    state: row["state"] === "frozen" ? "frozen" : "active",
    created: String(row["created"]),
  };
  const cap = capOf(row["rating_cap"]);
  if (cap !== undefined) out.ratingCap = cap;
  return out;
}

function device(row: SqlRow): Device {
  const out: Device = {
    id: String(row["id"]),
    tokenHash: String(row["token_hash"]),
    user: String(row["user"]),
    device: String(row["device"]),
    scopes: list(row["scopes"]),
    created: String(row["created"]),
  };
  if (row["key"] instanceof Uint8Array) out.key = new Uint8Array(row["key"]);
  const cap = capOf(row["rating_cap"]);
  if (cap !== undefined) out.ratingCap = cap;
  const invitation = text(row["invitation"]);
  if (invitation !== undefined) out.invitation = invitation;
  const expires = text(row["expires"]);
  if (expires !== undefined) out.expires = expires;
  if (Number(row["suspended"]) === 1) out.suspended = true;
  return out;
}

function invitation(row: SqlRow): Invitation {
  const out: Invitation = {
    id: String(row["id"]),
    code: String(row["code"]),
    user: String(row["user"]),
    scopes: list(row["scopes"]),
    expires: String(row["expires"]),
    devices: Number(row["devices"]),
    used: Number(row["used"]),
    created: String(row["created"]),
  };
  const cap = capOf(row["rating_cap"]);
  if (cap !== undefined) out.ratingCap = cap;
  const note = text(row["note"]);
  if (note !== undefined) out.note = note;
  return out;
}

/**
 * Accounts, devices and invitations in a SQLite file. `path` is the file (created, readable by its owner alone,
 * when it is not there) or ":memory:". One process owns a file at a time for the locks of `LanternApp` to mean
 * anything; SQLite itself serialises writers of several processes.
 */
export class SqliteAccounts implements Accounts {
  readonly #file: SqliteFile;

  constructor(path: string) {
    this.#file = new SqliteFile(path, {
      what: "accounts",
      schema: ACCOUNTS_SCHEMA,
      tables: TABLES,
      sentinel: "users",
      // Taking up a file of schema 1 (before an account had a rating cap and a device a suspension), as the
      // Python store does. Goes when no schema 1 file is left to open (plans/lantern/sdk-parite.md).
      upgrade: (db, from) => {
        if (from === 1) {
          addColumn(db, "users", "rating_cap", "TEXT");
          addColumn(db, "devices", "suspended", "INTEGER NOT NULL DEFAULT 0");
        }
      },
    });
  }

  close(): void {
    this.#file.close();
  }

  [Symbol.dispose](): void {
    this.close();
  }

  // Accounts.

  user(name: string): User | undefined {
    const row = this.#file.db.prepare(`SELECT ${USER} FROM users WHERE name = ?`).get(name);
    return row === undefined ? undefined : user(row);
  }

  users(): User[] {
    return this.#file.db.prepare(`SELECT ${USER} FROM users ORDER BY name`).all().map(user);
  }

  createUser(name: string, scopes: readonly string[], state: "active" | "frozen" = "active"): User {
    if (!ACCOUNT_NAME.test(name))
      throw new AccountError(400, "bad_request", "name is 1 to 64 letters, digits, '.', '_' and '-'.");
    const created: User = { name, scopes: orderedScopes(scopes), state, created: utc() };
    return this.#file.transaction((db) => {
      if (db.prepare("SELECT 1 FROM users WHERE name = ?").get(name) !== undefined)
        throw new AccountError(409, "conflict", `An account named ${name} exists.`);
      db.prepare("INSERT INTO users (name, scopes, state, created) VALUES (?, ?, ?, ?)").run(
        name,
        JSON.stringify(created.scopes),
        state,
        created.created,
      );
      return created;
    });
  }

  updateUser(name: string, change: UserChange): User {
    return this.#file.transaction((db) => {
      const row = db.prepare(`SELECT ${USER} FROM users WHERE name = ?`).get(name);
      if (row === undefined) throw new AccountError(404, "not_found", "No such account.");
      const found = user(row);
      if (change.state !== undefined) found.state = change.state;
      if (change.ratingCap === null) delete found.ratingCap;
      else if (change.ratingCap !== undefined) found.ratingCap = change.ratingCap;
      if (change.scopes !== undefined) {
        found.scopes = orderedScopes(change.scopes);
        // Its devices' scopes are cut back with its own.
        for (const d of db.prepare("SELECT id, scopes FROM devices WHERE user = ?").all(name))
          db.prepare("UPDATE devices SET scopes = ? WHERE id = ?").run(
            JSON.stringify(list(d["scopes"]).filter((s) => found.scopes.includes(s))),
            String(d["id"]),
          );
      }
      db.prepare("UPDATE users SET scopes = ?, state = ?, rating_cap = ? WHERE name = ?").run(
        JSON.stringify(found.scopes),
        found.state,
        capText(found.ratingCap),
        name,
      );
      return found;
    });
  }

  deleteUser(name: string): boolean {
    // Its devices and invitations go with it (ON DELETE CASCADE).
    return this.#file.transaction((db) => Number(db.prepare("DELETE FROM users WHERE name = ?").run(name).changes) > 0);
  }

  // Devices.

  deviceOf(token: string): Device | undefined {
    const row = this.#file.db.prepare(`SELECT ${DEVICE} FROM devices WHERE token_hash = ?`).get(tokenHash(token));
    if (row === undefined) return undefined;
    const found = device(row);
    return live(found) ? found : undefined;
  }

  issue(user: string, device: string, scopes: readonly string[], options: IssueOptions = {}): [string, Device] {
    const token = newToken();
    const record = this.#keep(token, user, device, scopes, options, true);
    return [token, record];
  }

  /** Keeps a token the server did not issue here (a demo's, or one moved from another store): its hash. */
  addToken(token: string, user: string, device: string, scopes: readonly string[], options: IssueOptions = {}): Device {
    return this.#keep(token, user, device, scopes, options, false);
  }

  #keep(
    token: string,
    userName: string,
    deviceName: string,
    scopes: readonly string[],
    options: IssueOptions,
    issued: boolean,
  ): Device {
    const record: Device = {
      id: newDeviceId(),
      tokenHash: tokenHash(token),
      user: userName,
      device: deviceName,
      scopes: orderedScopes(scopes),
      created: utc(),
    };
    if (options.key !== undefined) record.key = options.key;
    if (options.ratingCap !== undefined) record.ratingCap = options.ratingCap;
    if (issued) {
      if (options.lifetime) record.expires = utc(new Date(Date.now() + options.lifetime * 1000));
      if (options.invitation !== undefined) record.invitation = options.invitation;
    }
    this.#file.transaction((db) =>
      db
        .prepare(`INSERT INTO devices (${DEVICE}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`)
        .run(
          record.id,
          record.tokenHash,
          record.user,
          record.device,
          JSON.stringify(record.scopes),
          record.created,
          record.key ?? null,
          capText(record.ratingCap),
          record.invitation ?? null,
          record.expires ?? null,
        ),
    );
    return record;
  }

  devices(userName?: string): Device[] {
    const sql = `SELECT ${DEVICE} FROM devices`;
    const rows =
      userName === undefined
        ? this.#file.db.prepare(sql).all()
        : this.#file.db.prepare(`${sql} WHERE user = ?`).all(userName);
    return rows
      .map(device)
      .filter((d) => live(d))
      .sort((a, b) => (a.user + a.created + a.id < b.user + b.created + b.id ? -1 : 1));
  }

  updateDevice(deviceId: string, change: DeviceChange): Device {
    return this.#file.transaction((db) => {
      const row = db.prepare(`SELECT ${DEVICE} FROM devices WHERE id = ?`).get(deviceId);
      if (row === undefined) throw new AccountError(404, "not_found", "No such device.");
      const record = device(row);
      if (change.device !== undefined) record.device = change.device;
      if (change.scopes !== undefined) record.scopes = record.scopes.filter((s) => change.scopes?.includes(s));
      if (change.ratingCap === null) delete record.ratingCap;
      else if (change.ratingCap !== undefined) record.ratingCap = change.ratingCap;
      if (change.suspended !== undefined) {
        if (change.suspended) record.suspended = true;
        else delete record.suspended;
      }
      db.prepare("UPDATE devices SET device = ?, scopes = ?, rating_cap = ?, suspended = ? WHERE id = ?").run(
        record.device,
        JSON.stringify(record.scopes),
        capText(record.ratingCap),
        record.suspended === true ? 1 : 0,
        deviceId,
      );
      return record;
    });
  }

  revoke(deviceId: string): boolean {
    return this.#file.transaction(
      (db) => Number(db.prepare("DELETE FROM devices WHERE id = ?").run(deviceId).changes) > 0,
    );
  }

  // Invitations.

  createInvitation(
    userName: string,
    scopes: readonly string[],
    expires: string,
    devices: number,
    options: { ratingCap?: RatingCap; note?: string } = {},
  ): Invitation {
    return this.#file.transaction((db) => {
      const codes = new Set(
        db
          .prepare("SELECT code FROM invitations")
          .all()
          .map((r) => typedCode(String(r["code"]))),
      );
      let code = newCode(INVITATION_SYMBOLS);
      while (codes.has(typedCode(code))) code = newCode(INVITATION_SYMBOLS);
      const inv: Invitation = {
        id: newId("i_"),
        code,
        user: userName,
        scopes: orderedScopes(scopes),
        expires,
        devices,
        used: 0,
        created: utc(),
      };
      if (options.ratingCap !== undefined) inv.ratingCap = options.ratingCap;
      if (options.note !== undefined) inv.note = options.note;
      db.prepare(`INSERT INTO invitations (${INVITATION}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
        inv.id,
        inv.code,
        inv.user,
        JSON.stringify(inv.scopes),
        inv.expires,
        inv.devices,
        inv.used,
        capText(inv.ratingCap),
        inv.note ?? null,
        inv.created,
      );
      return inv;
    });
  }

  invitations(): Invitation[] {
    return this.#file.db
      .prepare(`SELECT ${INVITATION} FROM invitations`)
      .all()
      .map(invitation)
      .filter((i) => redeemable(i))
      .sort((a, b) => (a.created + a.id < b.created + b.id ? -1 : 1));
  }

  revokeInvitation(invitationId: string): boolean {
    return this.#file.transaction(
      (db) => Number(db.prepare("DELETE FROM invitations WHERE id = ?").run(invitationId).changes) > 0,
    );
  }

  redeem(code: string): Invitation | undefined {
    return this.#file.transaction((db) => {
      for (const row of db.prepare(`SELECT ${INVITATION} FROM invitations`).all()) {
        const inv = invitation(row);
        if (!sameCode(inv.code, code)) continue;
        if (!redeemable(inv)) return undefined;
        db.prepare("UPDATE invitations SET used = used + 1 WHERE id = ?").run(inv.id);
        return { ...inv, used: inv.used + 1 };
      }
      return undefined;
    });
  }
}

function addColumn(db: DatabaseSync, table: string, column: string, definition: string): void {
  const names = new Set(
    db
      .prepare(`PRAGMA table_info(${table})`)
      .all()
      .map((r) => String(r["name"])),
  );
  if (!names.has(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}
