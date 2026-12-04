/**
 * The same SQLite file opens on both sides: what the TypeScript stores of `lantern-protocol/node` write, the
 * Python library's stores read as it is, and the other way round (accounts, journal, requests, sync). The
 * Python side is test/fixtures/sqlite_cross.py, which uses the stores of python/src/lantern/server.
 * `SqliteEventHub`'s table is TypeScript's own, and has no Python side to read.
 */

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { promisify } from "node:util";
import { SqliteAccounts, SqliteJournal, SqliteRequestStore, SqliteSyncStore } from "../../src/node/index.ts";
import { PACKAGE, PYTHON } from "../helpers.ts";

const run = promisify(execFile);
const FIXTURE = join(PACKAGE, "test", "fixtures", "sqlite_cross.py");
const folder = mkdtempSync(join(tmpdir(), "lantern-cross-"));
after(() => {
  try {
    rmSync(folder, { recursive: true, force: true });
  } catch {
    // A file a store left open on Windows; the system's temporary folder is cleaned anyway.
  }
});
let counter = 0;
const file = (name: string): string => join(folder, `${name}-${++counter}.db`);

async function python(action: "read" | "write", kind: string, path: string): Promise<unknown> {
  const { stdout } = await run(PYTHON, [FIXTURE, action, kind, path], { env: { ...process.env, PYTHONUTF8: "1" } });
  return action === "read" ? JSON.parse(stdout) : undefined;
}

const KEY = new Uint8Array(32).fill(107);
const LATER = "2099-01-01T00:00:00Z";
const NOW = Date.parse("2026-11-07T12:00:00Z");

describe("a file of the TypeScript stores is read by Python's", () => {
  test("accounts: caps, suspension, keys and invitations", async () => {
    const path = file("accounts");
    const accounts = new SqliteAccounts(path);
    accounts.createUser("lea", ["saves", "library"]);
    accounts.updateUser("lea", { ratingCap: { age: 7, unrated: "hide" } });
    accounts.createUser("ada", ["library"], "frozen");
    accounts.issue("lea", "console", ["library", "saves"], { key: KEY, ratingCap: { age: 12 } });
    const [, other] = accounts.issue("ada", "tablet", ["library"]);
    accounts.updateDevice(other.id, { suspended: true, device: "tablet 2" });
    accounts.createInvitation("lea", ["library"], LATER, 2, { ratingCap: { age: 10 }, note: "for Noor" });
    const hashes = new Map(accounts.devices().map((d) => [d.user, d.tokenHash]));
    accounts.close();
    const seen = (await python("read", "accounts", path)) as Record<string, Record<string, unknown>[]>;
    assert.deepEqual(seen["users"], [
      { name: "ada", scopes: ["library"], state: "frozen", rating_cap: null },
      { name: "lea", scopes: ["library", "saves"], state: "active", rating_cap: { age: 7, unrated: "hide" } },
    ]);
    const devices = (seen["devices"] ?? []).map(({ id: _id, ...rest }) => rest);
    assert.deepEqual(devices, [
      {
        user: "ada",
        device: "tablet 2",
        scopes: ["library"],
        key: null,
        rating_cap: null,
        suspended: true,
        token_hash: hashes.get("ada"),
      },
      {
        user: "lea",
        device: "console",
        scopes: ["library", "saves"],
        key: "6b".repeat(32),
        rating_cap: { age: 12 },
        suspended: false,
        token_hash: hashes.get("lea"),
      },
    ]);
    assert.deepEqual(seen["invitations"], [
      { user: "lea", scopes: ["library"], devices: 2, rating_cap: { age: 10 }, note: "for Noor" },
    ]);
  });

  test("the journal", async () => {
    const path = file("journal");
    const journal = new SqliteJournal(path, 10);
    journal.record("added", "a1", "switch");
    journal.record("title", "switch/0100", "switch");
    journal.record("added", "a2", "ps5");
    journal.close();
    assert.deepEqual(await python("read", "journal", path), {
      seq: 3,
      floor: 0,
      changes: [
        ["added", "a1"],
        ["title", "switch/0100"],
        ["added", "a2"],
      ],
      switch: [
        ["added", "a1"],
        ["title", "switch/0100"],
      ],
    });
  });

  test("requests", async () => {
    const path = file("requests");
    const store = new SqliteRequestStore(path);
    store.add({
      id: "r1",
      user: "lea",
      platform: "switch",
      title_id: "0100000000000001",
      status: "open",
      created: "2026-11-07T11:00:00Z",
    });
    store.add({
      id: "r2",
      user: "ada",
      platform: "ps5",
      title_id: "CUSA00001",
      status: "open",
      created: "2026-11-07T11:30:00Z",
    });
    store.setStatus("r2", "declined", { reason: "not this year", updated: "2026-11-07T11:45:00Z" });
    store.close();
    const seen = (await python("read", "requests", path)) as Record<string, unknown>[];
    assert.deepEqual(
      seen.map((r) => [r["id"], r["user"], r["status"], r["reason"] ?? null, r["updated"]]),
      [
        ["r1", "lea", "open", null, "2026-11-07T11:00:00Z"],
        ["r2", "ada", "declined", "not this year", "2026-11-07T11:45:00Z"],
      ],
    );
  });

  test("sync", async () => {
    const path = file("sync");
    const store = new SqliteSyncStore(path);
    const { generation } = await store.overview("mira", ["wishes"]);
    await store.merge(
      "mira",
      "wishes",
      generation,
      [
        { key: "a", value: { x: [1, 2] }, updated: "2026-11-07T11:00:00.000Z" },
        { key: "b", value: 1, updated: "2026-11-07T11:00:00.000Z" },
      ],
      { now: NOW, skew: 300, limit: 100 },
    );
    store.close();
    assert.deepEqual(await python("read", "sync", path), {
      generation,
      collections: { wishes: [2, 2] },
      rev: 2,
      items: [
        { key: "a", value: { x: [1, 2] }, updated: "2026-11-07T11:00:00.000Z", rev: 1 },
        { key: "b", value: 1, updated: "2026-11-07T11:00:00.000Z", rev: 2 },
      ],
    });
  });
});

describe("a file of Python's stores is read by the TypeScript ones", () => {
  test("accounts: caps, suspension, keys and invitations", async () => {
    const path = file("accounts");
    await python("write", "accounts", path);
    const accounts = new SqliteAccounts(path);
    try {
      assert.deepEqual(
        accounts.users().map((u) => [u.name, u.state, u.ratingCap ?? null]),
        [
          ["ada", "frozen", null],
          ["lea", "active", { age: 7, unrated: "hide" }],
        ],
      );
      const [tablet, console_] = accounts.devices();
      assert.equal(tablet?.device, "tablet 2");
      assert.equal(tablet?.suspended, true);
      assert.equal(console_?.suspended, undefined);
      assert.deepEqual(console_?.ratingCap, { age: 12 });
      assert.deepEqual(console_?.key, KEY);
      assert.deepEqual(console_?.scopes, ["library", "saves"]);
      const [invitation] = accounts.invitations();
      assert.deepEqual(
        [invitation?.user, invitation?.devices, invitation?.ratingCap, invitation?.note],
        ["lea", 2, { age: 10 }, "for Noor"],
      );
      // What the TypeScript store changes, the Python one keeps reading as it is
      accounts.updateDevice(tablet?.id ?? "", { suspended: false });
      accounts.updateUser("lea", { ratingCap: null });
    } finally {
      accounts.close();
    }
    const seen = (await python("read", "accounts", path)) as Record<string, Record<string, unknown>[]>;
    assert.equal(seen["users"]?.[1]?.["rating_cap"], null);
    assert.equal(seen["devices"]?.[0]?.["suspended"], false);
  });

  test("the journal", async () => {
    const path = file("journal");
    await python("write", "journal", path);
    const journal = new SqliteJournal(path, 10);
    try {
      assert.equal(journal.seq, 3);
      assert.deepEqual(journal.since(0, ["added", "title"], "switch"), [
        ["added", "a1"],
        ["title", "switch/0100"],
      ]);
      journal.record("added", "a3", "switch");
    } finally {
      journal.close();
    }
    assert.equal(((await python("read", "journal", path)) as { seq: number }).seq, 4);
  });

  test("requests", async () => {
    const path = file("requests");
    await python("write", "requests", path);
    const store = new SqliteRequestStore(path);
    try {
      assert.deepEqual(
        store.requests().map((r) => [r.id, r.user, r.status, r.reason ?? null]),
        [
          ["r1", "lea", "open", null],
          ["r2", "ada", "declined", "not this year"],
        ],
      );
    } finally {
      store.close();
    }
  });

  test("sync", async () => {
    const path = file("sync");
    await python("write", "sync", path);
    const store = new SqliteSyncStore(path);
    try {
      const got = await store.read("mira", "wishes", undefined);
      assert.equal(got.rev, 2);
      assert.deepEqual(
        got.items.map((i) => [i.key, i.value, i.rev]),
        [
          ["a", { x: [1, 2] }, 1],
          ["b", 1, 2],
        ],
      );
      assert.deepEqual((await store.overview("mira", ["wishes"])).collections["wishes"], { rev: 2, items: 2 });
    } finally {
      store.close();
    }
  });
});
