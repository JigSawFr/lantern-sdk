/**
 * The stores a server keeps in SQLite files (`lantern-protocol/node`): each behaves as its memory counterpart
 * does (one contract, run on both), and what only a file adds: it survives a restart, is private, refuses a
 * newer schema and leaves what it does not know alone. Same contract as the Python stores' tests.
 */

import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, describe, test } from "node:test";
import {
  SqliteAccounts,
  SqliteEventHub,
  SqliteJournal,
  SqliteRequestStore,
  SqliteSyncStore,
  StoreSchemaError,
} from "../../src/node/index.ts";
import {
  type Accounts,
  EventHub,
  HttpProblem,
  type LanternApp,
  MemoryAccounts,
  MemoryJournal,
  MemoryLibrary,
  MemoryRequestStore,
  MemorySyncStore,
  type RequestStore,
  ServerRequest,
  type StoredRequest,
  type SyncStore,
  tokenHash,
  typedCode,
} from "../../src/server/index.ts";
import { makeLantern } from "../demo.ts";

const folder = mkdtempSync(join(tmpdir(), "lantern-sqlite-"));
after(() => {
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch {
    // Windows refuses to delete a file a store of a test left open; the system's temporary folder is cleaned anyway.
  }
});
let counter = 0;
const file = (name = "store"): string => join(folder, `${name}-${++counter}.db`);
const posix = process.platform === "win32" ? { skip: "POSIX file modes" } : {};

const later = (seconds: number): string => new Date(Date.now() + seconds * 1000).toISOString().replace(/\.\d+Z$/, "Z");

/** Opens a raw connection, for what the stores must leave alone. */
function raw<T>(path: string, work: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(path);
  try {
    return work(db);
  } finally {
    db.close();
  }
}

function problem(status: number, work: () => unknown): void {
  assert.throws(work, (e) => e instanceof HttpProblem && e.status === status);
}

// The stores' contracts: each runs on the memory store and on the file.

const accountStores: [string, () => Accounts][] = [
  ["memory", () => new MemoryAccounts()],
  ["sqlite", () => new SqliteAccounts(file("accounts"))],
];

for (const [kind, make] of accountStores) {
  describe(`Accounts (${kind})`, () => {
    test("accounts", async () => {
      const accounts = make();
      const created = await accounts.createUser("lea", ["saves", "library"]);
      assert.deepEqual(created.scopes, ["library", "saves"]); // in the handshake's order
      assert.deepEqual(await accounts.user("lea"), created);
      assert.equal(await accounts.user("nobody"), undefined);
      await accounts.createUser("ada", ["library"]);
      assert.deepEqual(
        (await accounts.users()).map((u) => u.name),
        ["ada", "lea"],
      );
      await assert.rejects(async () => accounts.createUser("lea", ["library"]), { status: 409 });
      for (const bad of ["", "a b", "x".repeat(65), "é"])
        await assert.rejects(async () => accounts.createUser(bad, ["library"]), { status: 400 });
    });

    test("updating an account cuts its devices back", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library", "saves", "cheats"]);
      const [, device] = await accounts.issue("lea", "console", ["library", "saves", "cheats"]);
      const frozen = await accounts.updateUser("lea", { state: "frozen" });
      assert.equal(frozen.state, "frozen");
      assert.deepEqual(frozen.scopes, ["library", "saves", "cheats"]);
      assert.deepEqual(await accounts.user("lea"), frozen);
      await accounts.updateUser("lea", { scopes: ["library"] });
      const [only] = await accounts.devices("lea");
      assert.deepEqual(only?.scopes, ["library"]);
      assert.equal(only?.id, device.id);
      await assert.rejects(async () => accounts.updateUser("nobody", { state: "frozen" }), { status: 404 });
    });

    test("an account has a rating cap", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      assert.equal((await accounts.user("lea"))?.ratingCap, undefined);
      const capped = await accounts.updateUser("lea", { ratingCap: { age: 7, unrated: "hide" } });
      assert.deepEqual(capped.ratingCap, { age: 7, unrated: "hide" });
      const kept = await accounts.updateUser("lea", { state: "frozen" }); // not named: left as it is
      assert.deepEqual(kept.ratingCap, capped.ratingCap);
      assert.equal(kept.state, "frozen");
      assert.deepEqual((await accounts.user("lea"))?.ratingCap, capped.ratingCap);
      const cleared = await accounts.updateUser("lea", { ratingCap: null });
      assert.equal(cleared.ratingCap, undefined);
      assert.equal(cleared.state, "frozen");
      assert.equal((await accounts.createUser("ada", ["library"])).ratingCap, undefined);
      await assert.rejects(async () => accounts.updateUser("nobody", { ratingCap: { age: 7 } }), { status: 404 });
    });

    test("changing a device", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library", "saves", "cheats"]);
      await accounts.createUser("ada", ["library"]);
      const key = new Uint8Array(32).fill(107);
      const [token, device] = await accounts.issue("lea", "console", ["library", "saves"], {
        key,
        ratingCap: { age: 12 },
      });
      const [, other] = await accounts.issue("ada", "other", ["library"]);
      assert.notEqual(device.suspended, true);
      const renamed = await accounts.updateDevice(device.id, { device: "Salon" });
      assert.equal(renamed.device, "Salon");
      assert.deepEqual(renamed.scopes, ["library", "saves"]);
      const held = await accounts.updateDevice(device.id, { suspended: true });
      assert.equal(held.suspended, true);
      assert.equal(held.device, "Salon");
      const found = await accounts.deviceOf(token); // still paired: the token, its key and its id are the same
      assert.equal(found?.suspended, true);
      assert.equal(found?.id, device.id);
      assert.deepEqual(found?.key, key);
      assert.deepEqual(found?.ratingCap, { age: 12 });
      const cut = await accounts.updateDevice(device.id, { scopes: ["library", "cheats"] }); // only what it has
      assert.deepEqual(cut.scopes, ["library"]);
      assert.deepEqual((await accounts.updateDevice(device.id, { ratingCap: { age: 7 } })).ratingCap, { age: 7 });
      assert.equal((await accounts.updateDevice(device.id, { ratingCap: null })).ratingCap, undefined);
      const lifted = await accounts.updateDevice(device.id, { suspended: false });
      assert.notEqual(lifted.suspended, true);
      assert.deepEqual(lifted.scopes, ["library"]);
      assert.equal(lifted.device, "Salon");
      const [ada] = await accounts.devices("ada");
      assert.equal(ada?.id, other.id);
      assert.equal(ada?.device, "other");
      await assert.rejects(async () => accounts.updateDevice("d_0000000000000000", { device: "x" }), { status: 404 });
      assert.equal(await accounts.revoke(device.id), true);
      await assert.rejects(async () => accounts.updateDevice(device.id, { suspended: true }), { status: 404 });
    });

    test("deleting an account takes its devices and invitations", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      await accounts.createUser("ada", ["library"]);
      const [token] = await accounts.issue("lea", "console", ["library"]);
      await accounts.issue("ada", "other", ["library"]);
      const mine = await accounts.createInvitation("lea", ["library"], later(3600), 2);
      await accounts.createInvitation("ada", ["library"], later(3600), 2);
      assert.equal(await accounts.deleteUser?.("lea"), true);
      assert.equal(await accounts.user("lea"), undefined);
      assert.equal(await accounts.deviceOf(token), undefined);
      assert.deepEqual(
        (await accounts.devices()).map((d) => d.user),
        ["ada"],
      );
      assert.equal(await accounts.redeem(mine.code), undefined);
      assert.deepEqual(
        (await accounts.invitations()).map((i) => i.user),
        ["ada"],
      );
      assert.equal(await accounts.deleteUser?.("lea"), false);
    });

    test("tokens", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library", "saves"]);
      const key = new Uint8Array(32).fill(107);
      const [token, device] = await accounts.issue("lea", "console", ["saves", "library"], {
        key,
        ratingCap: { age: 12 },
      });
      assert.equal(device.tokenHash, tokenHash(token));
      assert.ok(device.id.startsWith("d_"));
      const found = await accounts.deviceOf(token);
      assert.deepEqual(found?.scopes, ["library", "saves"]);
      assert.deepEqual(found?.key, key);
      assert.equal(found?.ratingCap?.age, 12);
      assert.equal(await accounts.deviceOf(`${token}x`), undefined);
      assert.equal(await accounts.revoke(device.id), true);
      assert.equal(await accounts.revoke(device.id), false);
      assert.equal(await accounts.deviceOf(token), undefined);
    });

    test("a token expires", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      const [live] = await accounts.issue("lea", "console", ["library"], { lifetime: 3600 });
      const [dead, record] = await accounts.issue("lea", "old", ["library"], { lifetime: -3600 });
      assert.ok((await accounts.deviceOf(live)) !== undefined);
      assert.equal(await accounts.deviceOf(dead), undefined);
      assert.ok(!(await accounts.devices()).some((d) => d.id === record.id));
    });

    test("invitations", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      const inv = await accounts.createInvitation("lea", ["library"], later(3600), 2, {
        ratingCap: { age: 7 },
        note: "for Sam",
      });
      assert.equal(inv.code.replaceAll("-", "").length, 16);
      assert.equal(inv.note, "for Sam");
      assert.deepEqual(
        (await accounts.invitations()).map((i) => i.id),
        [inv.id],
      );
      const first = await accounts.redeem(` ${inv.code.toLowerCase().replaceAll("-", " ")} `); // as a person typed it
      assert.equal(first?.used, 1);
      assert.equal(first?.ratingCap?.age, 7);
      assert.equal((await accounts.redeem(inv.code))?.used, 2);
      assert.equal(await accounts.redeem(inv.code), undefined); // two devices, used up
      assert.deepEqual(await accounts.invitations(), []);
      assert.equal(await accounts.redeem("AAAA-BBBB-CCCC-DDDD"), undefined);
    });

    test("an expired invitation is not redeemed, a revoked one neither", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      const old = await accounts.createInvitation("lea", ["library"], later(-1), 1);
      assert.equal(await accounts.redeem(old.code), undefined);
      assert.deepEqual(await accounts.invitations(), []);
      const inv = await accounts.createInvitation("lea", ["library"], later(3600), 1);
      assert.equal(await accounts.revokeInvitation(inv.id), true);
      assert.equal(await accounts.revokeInvitation(inv.id), false);
      assert.equal(await accounts.redeem(inv.code), undefined);
    });

    test("codes are distinct", async () => {
      const accounts = make();
      await accounts.createUser("lea", ["library"]);
      const codes = new Set<string>();
      for (let i = 0; i < 50; i++)
        codes.add(typedCode((await accounts.createInvitation("lea", ["library"], later(3600), 1)).code));
      assert.equal(codes.size, 50);
    });
  });
}

describe("SqliteAccounts, what a file adds", () => {
  test("it survives a restart", async () => {
    const path = file("accounts");
    const first = new SqliteAccounts(path);
    first.createUser("lea", ["library", "saves"]);
    const [token, device] = first.issue("lea", "console", ["library"], {
      key: new Uint8Array(32).fill(7),
      ratingCap: { age: 12 },
    });
    const inv = first.createInvitation("lea", ["library"], later(3600), 2, { note: "n" });
    first.redeem(inv.code);
    first.close();

    const second = new SqliteAccounts(path);
    assert.ok(second.user("lea") !== undefined);
    assert.deepEqual(second.deviceOf(token), device);
    assert.deepEqual(
      second.invitations().map((i) => [i.id, i.used]),
      [[inv.id, 1]],
    );
    second.close();
  });

  test("the token itself is not kept", () => {
    const path = file("accounts");
    const store = new SqliteAccounts(path);
    store.createUser("lea", ["library"]);
    const [token] = store.issue("lea", "console", ["library"]);
    store.close();
    raw(path, (db) => db.exec("PRAGMA wal_checkpoint(TRUNCATE)"));
    const bytes = raw(path, (db) => JSON.stringify(db.prepare("SELECT * FROM devices").all()));
    assert.ok(!bytes.includes(token));
  });

  test("the file is private", posix, () => {
    const path = file("accounts");
    new SqliteAccounts(path).close();
    assert.equal(statSync(path).mode & 0o777, 0o600);
  });

  test("a file that is there keeps its mode", posix, () => {
    const path = file("accounts");
    new SqliteAccounts(path).close();
    chmodSync(path, 0o640);
    new SqliteAccounts(path).close();
    assert.equal(statSync(path).mode & 0o777, 0o640);
  });

  test("a schema 1 file is taken up", () => {
    const path = file("accounts");
    new SqliteAccounts(path).close();
    raw(path, (db) => {
      db.exec("ALTER TABLE users DROP COLUMN rating_cap");
      db.exec("ALTER TABLE devices DROP COLUMN suspended");
      db.exec("PRAGMA user_version = 1");
    });
    const store = new SqliteAccounts(path);
    store.createUser("lea", ["library"]);
    store.close();
    const names = raw(path, (db) => ({
      users: db
        .prepare("PRAGMA table_info(users)")
        .all()
        .map((r) => r["name"]),
      devices: db
        .prepare("PRAGMA table_info(devices)")
        .all()
        .map((r) => r["name"]),
      version: db.prepare("PRAGMA user_version").get()?.["user_version"],
    }));
    assert.ok(names.users.includes("rating_cap") && names.devices.includes("suspended"));
    assert.equal(names.version, 2);
  });

  test("a newer schema is refused and left alone", () => {
    const path = file("accounts");
    new SqliteAccounts(path).close();
    raw(path, (db) => db.exec("PRAGMA user_version = 99"));
    assert.throws(() => new SqliteAccounts(path), StoreSchemaError);
    assert.equal(
      raw(path, (db) => db.prepare("PRAGMA user_version").get()?.["user_version"]),
      99,
    );
  });

  test("what it does not know is left alone", () => {
    const path = file("accounts");
    const store = new SqliteAccounts(path);
    store.createUser("lea", ["library"]);
    store.close();
    raw(path, (db) => {
      db.exec("ALTER TABLE users ADD COLUMN nickname TEXT");
      db.exec("UPDATE users SET nickname = 'Le' WHERE name = 'lea'");
      db.exec("CREATE TABLE audit (what TEXT)");
    });
    const again = new SqliteAccounts(path);
    assert.ok(again.user("lea") !== undefined);
    again.updateUser("lea", { state: "frozen" });
    again.createUser("ada", ["library"]);
    again.close();
    raw(path, (db) => {
      assert.equal(db.prepare("SELECT nickname FROM users WHERE name = 'lea'").get()?.["nickname"], "Le");
      assert.equal(db.prepare("SELECT count(*) AS n FROM audit").get()?.["n"], 0);
    });
  });

  test("two stores on one file see each other", () => {
    const path = file("accounts");
    const one = new SqliteAccounts(path);
    const two = new SqliteAccounts(path);
    one.createUser("lea", ["library"]);
    const [token] = one.issue("lea", "console", ["library"]);
    assert.ok(two.user("lea") !== undefined && two.deviceOf(token) !== undefined);
    one.close();
    two.close();
  });

  test("in memory", () => {
    const store = new SqliteAccounts(":memory:");
    store.createUser("lea", ["library"]);
    assert.ok(store.user("lea") !== undefined);
    store.close();
  });

  test("a failed change leaves nothing", () => {
    const store = new SqliteAccounts(file("accounts"));
    assert.throws(() => store.issue("nobody", "console", ["library"])); // the account is not there: a foreign key refuses it
    assert.deepEqual(store.devices(), []);
    store.createUser("lea", ["library"]); // and the store still works
    store.close();
  });

  test("the administration API over a file, across a restart", async () => {
    const path = file("accounts");
    const ADMIN = "et_sqlite-admin-0123456789abcdef0123456789ab";
    const serve = async (accounts: SqliteAccounts): Promise<LanternApp> => {
      if (accounts.user("mira") === undefined) {
        accounts.createUser("mira", ["library", "admin"]);
        accounts.addToken(ADMIN, "mira", "Mira's console", ["library", "admin"]);
      }
      return makeLantern({ accounts });
    };
    const ask = async (app: LanternApp, method: string, target: string, token?: string, json?: unknown) => {
      const headers: Record<string, string> = { Host: "shelf.example.org" };
      if (token !== undefined) headers["Authorization"] = `Bearer ${token}`;
      let body = new Uint8Array();
      if (json !== undefined) {
        body = new TextEncoder().encode(JSON.stringify(json));
        headers["Content-Type"] = "application/json";
      }
      const r = await app.handle(
        ServerRequest.fromTarget(method, `/api/lantern/v1/${target}`, { headers, body, scheme: "https" }),
      );
      return {
        status: r.status,
        json: r.body instanceof Uint8Array && r.body.length > 0 ? JSON.parse(new TextDecoder().decode(r.body)) : {},
      };
    };
    const first = new SqliteAccounts(path);
    const made = await ask(await serve(first), "POST", "admin/users", ADMIN, {
      schema: 1,
      name: "ines",
      scopes: ["library"],
    });
    assert.equal(made.status, 201);
    first.close();

    const second = new SqliteAccounts(path); // a new process, the same file
    const restarted = await serve(second);
    const users = await ask(restarted, "GET", "admin/users", ADMIN);
    assert.deepEqual((users.json.items as { name: string }[]).map((u) => u.name).sort(), ["ines", "mira"]);
    assert.equal((await ask(restarted, "GET", "admin/users")).status, 401); // still no anonymous access
    second.close();
  });
});

// Journal.

const journals: [string, () => MemoryJournal | SqliteJournal][] = [
  ["memory", () => new MemoryJournal(3)],
  ["sqlite", () => new SqliteJournal(file("journal"), 3)],
];

for (const [kind, make] of journals) {
  describe(`ChangeLog (${kind})`, () => {
    test("records and answers", () => {
      const journal = make();
      journal.record("added", "a1", "switch");
      journal.record("title", "switch/0100", "switch");
      journal.record("added", "a2", "ps5");
      assert.equal(journal.seq, 3);
      assert.equal(journal.floor, 0);
      assert.deepEqual(journal.since(0, ["added"], undefined), [
        ["added", "a1"],
        ["added", "a2"],
      ]);
      assert.deepEqual(journal.since(0, ["added", "title"], "switch"), [
        ["added", "a1"],
        ["title", "switch/0100"],
      ]);
      assert.deepEqual(journal.since(1, ["added"], undefined), [["added", "a2"]]);
    });

    test("forgets the oldest", () => {
      const journal = make();
      for (let n = 0; n < 5; n++) journal.record("added", `a${n}`, "switch");
      assert.equal(journal.seq, 5);
      assert.equal(journal.floor, 2);
      assert.deepEqual(
        journal.since(0, ["added"], undefined).map(([, k]) => k),
        ["a2", "a3", "a4"],
      );
    });
  });
}

describe("SqliteJournal, what a file adds", () => {
  test("it survives a restart", () => {
    const path = file("journal");
    const first = new SqliteJournal(path, 3);
    first.record("added", "a1", "switch");
    first.record("added", "a2", "switch");
    const epoch = first.epoch;
    first.close();
    const again = new SqliteJournal(path, 3);
    assert.equal(again.epoch, epoch);
    assert.equal(again.seq, 2);
    again.record("added", "a3", "switch");
    assert.equal(again.seq, 3);
    assert.deepEqual(
      again.since(1, ["added"], undefined).map(([, k]) => k),
      ["a2", "a3"],
    );
    again.close();
  });

  test("two journals have two epochs", () => {
    const [a, b] = [new SqliteJournal(file("journal")), new SqliteJournal(file("journal"))];
    assert.notEqual(a.epoch, b.epoch);
    a.close();
    b.close();
  });

  test("a library records in it", () => {
    const log = new SqliteJournal(file("journal"));
    const lib = new MemoryLibrary({ journal: log });
    lib.addTitle({ platform: "switch", title_id: "0100ABCD00010000", name: "Frost" });
    assert.equal(lib.position(), 1);
    assert.equal(lib.epoch, log.epoch);
    const [changed, removed] = lib.titleChanges(0, undefined);
    assert.deepEqual(
      changed.map((t) => t.title_id),
      ["0100ABCD00010000"],
    );
    assert.deepEqual(removed, []);
    log.close();
  });

  test("a keep below 1 is refused", () => {
    assert.throws(() => new SqliteJournal(":memory:", 0), RangeError);
  });

  test("a newer journal is left alone", () => {
    const path = file("journal");
    new SqliteJournal(path).close();
    raw(path, (db) => db.exec("PRAGMA user_version = 99"));
    assert.throws(() => new SqliteJournal(path), StoreSchemaError);
    assert.equal(
      raw(path, (db) => db.prepare("PRAGMA user_version").get()?.["user_version"]),
      99,
    );
  });

  test("the file is private", posix, () => {
    const path = file("journal");
    new SqliteJournal(path).close();
    assert.equal(statSync(path).mode & 0o777, 0o600);
  });
});

// Requests.

const request = (id: string, user = "mira", status: StoredRequest["status"] = "open"): StoredRequest => ({
  id,
  user,
  platform: "switch",
  title_id: "0100ABCD00010000",
  status,
  created: "2026-11-07T10:00:00.000Z",
});

const requestStores: [string, () => RequestStore][] = [
  ["memory", () => new MemoryRequestStore()],
  ["sqlite", () => new SqliteRequestStore(file("requests"))],
];

for (const [kind, make] of requestStores) {
  describe(`RequestStore (${kind})`, () => {
    test("add and list, per account", async () => {
      const store = make();
      await store.add(request("r_1"));
      await store.add(request("r_2", "noe"));
      await store.add(request("r_3"));
      assert.deepEqual(
        (await store.requests()).map((r) => r.id),
        ["r_1", "r_2", "r_3"],
      );
      assert.deepEqual(
        (await store.requests("mira")).map((r) => r.id),
        ["r_1", "r_3"],
      );
      assert.deepEqual(await store.requests("nobody"), []);
    });

    test("a request changes status", async () => {
      const store = make();
      await store.add(request("r_1"));
      const done = await store.setStatus("r_1", "declined", { reason: "No.", updated: "2026-11-07T11:00:00.000Z" });
      assert.equal(done?.status, "declined");
      assert.equal(done?.reason, "No.");
      assert.equal(done?.updated, "2026-11-07T11:00:00.000Z");
      assert.equal(done?.user, "mira");
      assert.deepEqual((await store.requests())[0], done);
      const again = await store.setStatus("r_1", "done"); // no reason now, `updated` as it was
      assert.equal(again?.reason, undefined);
      assert.equal(again?.updated, "2026-11-07T11:00:00.000Z");
      assert.equal(await store.setStatus("r_9", "done"), undefined);
    });

    test("a request is removed", async () => {
      const store = make();
      await store.add(request("r_1"));
      const removed = await store.remove("r_1");
      assert.equal(removed?.id, "r_1");
      assert.deepEqual(await store.requests(), []);
      assert.equal(await store.remove("r_1"), undefined);
    });

    test("forgetting an account", async () => {
      const store = make();
      await store.add(request("r_1"));
      await store.add(request("r_2", "noe"));
      await store.forget("mira");
      assert.deepEqual(
        (await store.requests()).map((r) => r.id),
        ["r_2"],
      );
      await store.forget("mira"); // nothing left: no error
    });
  });
}

describe("SqliteRequestStore, what a file adds", () => {
  test("it survives a restart", () => {
    const path = file("requests");
    const first = new SqliteRequestStore(path);
    first.add(request("r_1"));
    first.setStatus("r_1", "done", { updated: "2026-11-07T11:00:00.000Z" });
    first.close();
    const again = new SqliteRequestStore(path);
    const [kept] = again.requests();
    assert.equal(kept?.status, "done");
    assert.equal(kept?.updated, "2026-11-07T11:00:00.000Z");
    again.close();
  });

  test("a newer file is left alone", () => {
    const path = file("requests");
    new SqliteRequestStore(path).close();
    raw(path, (db) => db.exec("PRAGMA user_version = 99"));
    assert.throws(() => new SqliteRequestStore(path), StoreSchemaError);
  });
});

// Sync.

const NOW = Date.parse("2026-11-07T12:00:00Z");
const syncStores: [string, (options?: { retentionDays?: number; clock?: () => number }) => SyncStore][] = [
  ["memory", (o) => new MemorySyncStore(o)],
  ["sqlite", (o) => new SqliteSyncStore(file("sync"), o)],
];

const item = (key: string, value: unknown = 1, updated = "2026-11-07T11:00:00.000Z", deleted = false) =>
  deleted ? { key, deleted: true as const, updated } : { key, value, updated };

const merging = async (s: SyncStore, items: ReturnType<typeof item>[], generation?: string, now = NOW) =>
  s.merge("mira", "wishes", generation ?? (await s.overview("mira", ["wishes"])).generation, items, {
    now,
    skew: 300,
    limit: 3,
  });

for (const [kind, build] of syncStores) {
  // The store's clock is pinned to the test's day: the 30-day retention must not follow the real one.
  const make = (o: { retentionDays?: number; clock?: () => number } = {}) => build({ clock: () => NOW, ...o });
  describe(`SyncStore (${kind})`, () => {
    test("merges and reads", async () => {
      const store = make();
      const { generation, rev, items } = await merging(store, [item("a"), item("b", { x: [1, 2] })]);
      assert.equal(rev, 2);
      assert.deepEqual(
        items.map((i) => i.rev),
        [1, 2],
      );
      const got = await store.read("mira", "wishes", undefined);
      assert.equal(got.generation, generation);
      assert.equal(got.rev, 2);
      assert.deepEqual(
        got.items.map((i) => [i.key, i.value]),
        [
          ["a", 1],
          ["b", { x: [1, 2] }],
        ],
      );
      assert.deepEqual(
        (await store.read("mira", "wishes", 1)).items.map((i) => i.key),
        ["b"],
      );
    });

    test("last writer wins", async () => {
      const store = make();
      await merging(store, [item("a", 1, "2026-11-07T11:00:00.000Z")]);
      let out = await merging(store, [item("a", 0, "2026-11-07T10:00:00.000Z")]);
      assert.equal(out.rev, 1);
      assert.equal(out.items[0]?.value, 1);
      out = await merging(store, [item("a", 2, "2026-11-07T11:30:00.000Z")]);
      assert.equal(out.rev, 2);
      assert.equal(out.items[0]?.value, 2);
    });

    test("keeps deletions for a reader since", async () => {
      const store = make();
      await merging(store, [item("a"), item("b")]);
      await merging(store, [item("a", undefined, "2026-11-07T11:30:00.000Z", true)]);
      assert.deepEqual(
        (await store.read("mira", "wishes", undefined)).items.map((i) => i.key),
        ["b"],
      );
      const since = (await store.read("mira", "wishes", 2)).items;
      assert.deepEqual(
        since.map((i) => [i.key, i.deleted]),
        [["a", true]],
      );
      assert.deepEqual((await store.overview("mira", ["wishes"])).collections["wishes"], { rev: 3, items: 1 });
    });

    test("refuses a revision never given", async () => {
      const store = make();
      await merging(store, [item("a")]);
      await assert.rejects(async () => store.read("mira", "wishes", 9), { status: 400 });
    });

    test("conflicts", async () => {
      const store = make();
      const { generation } = await merging(store, [item("a")]);
      await assert.rejects(async () => merging(store, [item("b")], "g_other"), { status: 409 });
      await assert.rejects(
        async () =>
          store.merge("mira", "wishes", generation, [item("b")], { ifMatch: '"nope"', now: NOW, skew: 300, limit: 3 }),
        { status: 412 },
      );
      await store.merge("mira", "wishes", generation, [item("b")], {
        ifMatch: `"${generation}-1"`,
        now: NOW,
        skew: 300,
        limit: 3,
      });
    });

    test("limit", async () => {
      const store = make();
      await merging(store, [item("a"), item("b"), item("c")]);
      await assert.rejects(async () => merging(store, [item("d")]), { status: 413 });
      await merging(store, [item("a", 5, "2026-11-07T11:30:00.000Z")]);
    });

    test("a failed merge changes nothing", async () => {
      const store = make();
      await merging(store, [item("a"), item("b"), item("c")]);
      await assert.rejects(async () => merging(store, [item("a", 9, "2026-11-07T11:30:00.000Z"), item("d")]), {
        status: 413,
      });
      const got = await store.read("mira", "wishes", undefined);
      assert.equal(got.rev, 3);
      assert.equal(got.items.find((i) => i.key === "a")?.value, 1);
    });

    test("erase changes the generation", async () => {
      const store = make();
      const { generation } = await merging(store, [item("a")]);
      await store.erase("mira", "wishes");
      const fresh = (await store.overview("mira", ["wishes"])).generation;
      assert.notEqual(fresh, generation);
      assert.deepEqual((await store.read("mira", "wishes", undefined)).items, []);
      await merging(store, [item("a")], fresh);
      await store.erase("mira");
      const again = (await store.overview("mira", ["wishes"])).generation;
      assert.notEqual(again, fresh);
    });

    test("forget", async () => {
      const store = make();
      const { generation } = await merging(store, [item("a")]);
      await store.forget("mira");
      const seen = await store.overview("mira", ["wishes"]);
      assert.notEqual(seen.generation, generation);
      assert.deepEqual(seen.collections["wishes"], { rev: 0, items: 0 });
    });

    test("drops old deletions and says gone", async () => {
      // Deletions are kept 30 days at least: the clock is the thing that moves.
      let clock = NOW;
      const store = make({ clock: () => clock });
      const { generation } = await merging(store, [item("a"), item("b")]);
      await merging(store, [item("a", undefined, "2026-11-07T11:30:00.000Z", true)]);
      clock = NOW + 31 * 86400000;
      await store.merge("mira", "wishes", generation, [], { now: clock, skew: 300, limit: 3 });
      await assert.rejects(async () => store.read("mira", "wishes", 0), { status: 410 });
      assert.deepEqual((await store.read("mira", "wishes", 3)).items, []);
    });

    test("deletions are kept 30 days at least", () => {
      assert.throws(() => make({ retentionDays: 29 }), RangeError);
    });
  });
}

describe("SqliteSyncStore, what a file adds", () => {
  test("it survives a restart", () => {
    const path = file("sync");
    const first = new SqliteSyncStore(path);
    const { generation } = first.overview("mira", ["wishes"]);
    first.merge("mira", "wishes", generation, [item("a", { k: "v" })], { now: NOW, skew: 300, limit: 10 });
    first.close();
    const again = new SqliteSyncStore(path);
    const got = again.read("mira", "wishes", undefined);
    assert.equal(got.generation, generation);
    assert.equal(got.rev, 1);
    assert.deepEqual(got.items[0]?.value, { k: "v" });
    assert.equal(got.items[0]?.kept, NOW);
    again.close();
  });

  test("a value that is null or false is kept as it is", () => {
    const store = new SqliteSyncStore(":memory:");
    const { generation } = store.overview("mira", ["wishes"]);
    store.merge("mira", "wishes", generation, [item("n", null), item("f", false), item("z", 0)], {
      now: NOW,
      skew: 300,
      limit: 10,
    });
    assert.deepEqual(
      store.read("mira", "wishes", undefined).items.map((i) => i.value),
      [null, false, 0],
    );
    store.close();
  });

  test("a newer file is left alone", () => {
    const path = file("sync");
    new SqliteSyncStore(path).close();
    raw(path, (db) => db.exec("PRAGMA user_version = 99"));
    assert.throws(() => new SqliteSyncStore(path), StoreSchemaError);
    assert.equal(
      raw(path, (db) => db.prepare("PRAGMA user_version").get()?.["user_version"]),
      99,
    );
  });

  test("a revision never given and a generation are problems of HTTP", () => {
    const store = new SqliteSyncStore(":memory:");
    problem(400, () => store.read("mira", "wishes", 9));
    store.close();
  });
});

// Events.

describe("SqliteEventHub", () => {
  test("emits, answers and forgets the oldest, as EventHub does", () => {
    for (const hub of [new EventHub(3), new SqliteEventHub(file("events"), { keep: 3 })]) {
      for (let n = 1; n <= 5; n++) hub.emit("save", { n }, { user: "mira", platform: "switch" }, [], n * 10);
      assert.equal(hub.seq, 5);
      assert.equal(hub.floor, 2);
      const kept = hub.after(0);
      assert.deepEqual(
        kept.map((e) => [e.seq, e.data["n"], e.position]),
        [
          [3, 3, 30],
          [4, 4, 40],
          [5, 5, 50],
        ],
      );
      assert.deepEqual(kept[0]?.audience, { user: "mira", platform: "switch" });
      assert.equal(kept[0]?.data["schema"], 1);
      assert.deepEqual(
        hub.after(4).map((e) => e.seq),
        [5],
      );
    }
  });

  test("library changes and what a stream needs to resume survive a restart", () => {
    const path = file("events");
    const first = new SqliteEventHub(path);
    first.emit(
      "library",
      {},
      {},
      [{ family: "apps", platform: "switch", titleId: "0100", ratings: [{ system: "pegi", rating: "7" }] }],
      4,
    );
    const epoch = first.epoch;
    first.close();
    const again = new SqliteEventHub(path);
    assert.equal(again.epoch, epoch);
    assert.equal(again.seq, 1);
    assert.deepEqual(again.after(0)[0]?.changes, [
      { family: "apps", platform: "switch", titleId: "0100", ratings: [{ system: "pegi", rating: "7" }] },
    ]);
    assert.equal(again.emit("request", { id: "r" }), 2);
    again.close();
  });

  test("two hubs on one file see each other's events, and a waiting one is woken within `poll`", async () => {
    const path = file("events");
    const one = new SqliteEventHub(path, { poll: 20 });
    const two = new SqliteEventHub(path, { poll: 20 });
    assert.equal(one.epoch, two.epoch);
    const waiting = two.wait(5000);
    setTimeout(() => one.emit("request", { id: "r_1" }, { user: "mira" }), 50);
    const started = Date.now();
    await waiting;
    assert.ok(Date.now() - started < 2000, "woken by the other's event");
    assert.deepEqual(
      two.after(0).map((e) => [e.seq, e.event]),
      [[1, "request"]],
    );
    one.close();
    two.close();
  });

  test("a wait ends at once for this process's own event, and at its limit when nothing comes", async () => {
    const hub = new SqliteEventHub(file("events"), { poll: 20 });
    const waiting = hub.wait(5000);
    hub.emit("save", {});
    const started = Date.now();
    await waiting;
    assert.ok(Date.now() - started < 1000);
    const idle = Date.now();
    await hub.wait(100);
    assert.ok(Date.now() - idle >= 90);
    hub.close();
  });

  test("a shutdown ends this process's waits only", async () => {
    const path = file("events");
    const one = new SqliteEventHub(path, { poll: 20 });
    const two = new SqliteEventHub(path, { poll: 20 });
    one.shutdown(1);
    assert.equal(one.stopping, true);
    assert.equal(two.stopping, false);
    await one.wait(5000); // returns at once
    one.close();
    two.close();
  });

  test("a keep below 1 or a poll of 0 is refused", () => {
    assert.throws(() => new SqliteEventHub(":memory:", { keep: 0 }), RangeError);
    assert.throws(() => new SqliteEventHub(":memory:", { poll: 0 }), RangeError);
  });

  test("a newer file is left alone", () => {
    const path = file("events");
    new SqliteEventHub(path).close();
    raw(path, (db) => db.exec("PRAGMA user_version = 99"));
    assert.throws(() => new SqliteEventHub(path), StoreSchemaError);
  });

  test("an event of one server reaches the long poll of another over one file", async () => {
    const path = file("events");
    const secret = new Uint8Array(32).fill(9);
    const TOKEN = "et_sqlite-events-0123456789abcdef0123456789a";
    const serve = async (hub: SqliteEventHub): Promise<LanternApp> => {
      const accounts = new MemoryAccounts([{ name: "lea", scopes: ["library", "requests"] }]);
      accounts.addToken(TOKEN, "lea", "Lea's Switch", ["library", "requests"]);
      return makeLantern({ accounts, secret, events: { hub, heartbeat: 5 } });
    };
    const ask = async (app: LanternApp, method: string, target: string, json?: unknown) => {
      const headers: Record<string, string> = {
        Host: "shelf.example.org",
        Authorization: `Bearer ${TOKEN}`,
        "Lantern-Platform": "switch",
      };
      let body = new Uint8Array();
      if (json !== undefined) {
        body = new TextEncoder().encode(JSON.stringify(json));
        headers["Content-Type"] = "application/json";
      }
      const r = await app.handle(
        ServerRequest.fromTarget(method, `/api/lantern/v1/${target}`, { headers, body, scheme: "https" }),
      );
      return {
        status: r.status,
        json: r.body instanceof Uint8Array && r.body.length > 0 ? JSON.parse(new TextDecoder().decode(r.body)) : {},
      };
    };
    const [hubA, hubB] = [new SqliteEventHub(path, { poll: 20 }), new SqliteEventHub(path, { poll: 20 })];
    const [a, b] = [await serve(hubA), await serve(hubB)];
    const start = (await ask(b, "GET", "changes")).json.since as string; // an id given by B…
    const made = await ask(a, "POST", "requests", { schema: 1, title_id: "0500AB12CD010000" }); // …an event made by A
    assert.equal(made.status, 201);
    const got = await ask(b, "GET", `changes?since=${encodeURIComponent(start)}&wait=0`); // …read by B
    assert.equal(got.status, 200);
    assert.deepEqual(
      (got.json.events as { event: string }[]).map((e) => e.event),
      ["request"],
    );
    hubA.close();
    hubB.close();
  });
});
