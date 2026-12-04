/**
 * An account's rating cap and a device's suspension (SPEC.md § 5.1, § 5.6, § 5.7): what a token's caller is
 * once its account and its device are both read, and `ratings.stricter`, the cap that holds both.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { hidden, stricter } from "../../src/ratings.ts";
import { LanternApp, MemoryAccounts, MemoryLibrary } from "../../src/server/index.ts";

import { UID } from "../demo.ts";

describe("ratings.stricter", () => {
  test("no cap is the other", () => {
    const cap = { age: 12 };
    assert.equal(stricter(undefined, undefined), undefined);
    assert.equal(stricter(cap, undefined), cap);
    assert.equal(stricter(undefined, cap), cap);
  });

  test("the lower age wins, whichever way it is written", () => {
    assert.deepEqual(stricter({ age: 12 }, { age: 7 }), { age: 7 });
    assert.deepEqual(stricter({ age: 7 }, { age: 12 }), { age: 7 });
    assert.deepEqual(stricter({ system: "PEGI", rating: "12" }, { age: 16 }), { system: "PEGI", rating: "12" });
    assert.deepEqual(stricter({ system: "ESRB", rating: "E" }, { age: 10 }), { system: "ESRB", rating: "E" });
  });

  test("a cap the table cannot read is never loosened", () => {
    const unreadable = { system: "NOPE", rating: "X" };
    assert.deepEqual(stricter(unreadable, { age: 3 }), unreadable);
    assert.deepEqual(stricter({ age: 3 }, unreadable), unreadable);
  });

  test("hiding the unrated wins", () => {
    const both = stricter({ age: 7 }, { age: 12, unrated: "hide" });
    assert.deepEqual(both, { age: 7, unrated: "hide" });
    assert.equal(hidden(undefined, both), true);
    assert.equal(hidden(undefined, { age: 7 }), false);
    assert.deepEqual(stricter({ age: 12, unrated: "hide" }, { age: 7 }), { age: 7, unrated: "hide" });
  });
});

describe("the caller of a token", () => {
  async function app(): Promise<{ app: LanternApp; accounts: MemoryAccounts; token: string; id: string }> {
    const accounts = new MemoryAccounts([{ name: "lea", scopes: ["library", "saves"] }]);
    const [token, device] = accounts.issue("lea", "console", ["library", "saves"], { ratingCap: { age: 12 } });
    return {
      app: new LanternApp(new MemoryLibrary(), { uid: UID, name: "Shelf", accounts }),
      accounts,
      token,
      id: device.id,
    };
  }

  test("holds the stricter of its device's cap and its account's", async () => {
    const { app: a, accounts, token } = await app();
    assert.deepEqual((await a.accountOf(token))?.ratingCap, { age: 12 });
    accounts.updateUser("lea", { ratingCap: { age: 7, unrated: "hide" } });
    assert.deepEqual((await a.accountOf(token))?.ratingCap, { age: 7, unrated: "hide" });
    accounts.updateUser("lea", { ratingCap: { age: 16 } });
    assert.deepEqual((await a.accountOf(token))?.ratingCap, { age: 12 }); // the device's, the stricter
    accounts.updateUser("lea", { ratingCap: null });
    assert.deepEqual((await a.accountOf(token))?.ratingCap, { age: 12 });
  });

  test("a suspended device is answered as a frozen account, until it is lifted", async () => {
    const { app: a, accounts, token, id } = await app();
    assert.equal((await a.accountOf(token))?.state, "active");
    accounts.updateDevice(id, { suspended: true });
    assert.equal((await a.accountOf(token))?.state, "frozen");
    accounts.updateDevice(id, { suspended: false });
    assert.equal((await a.accountOf(token))?.state, "active");
    accounts.updateUser("lea", { state: "frozen" });
    assert.equal((await a.accountOf(token))?.state, "frozen");
  });
});
