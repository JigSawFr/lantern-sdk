/** KeyringServerStore: the servers a client paired with, in a system keyring (a fake one here). */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  KEYRING_SERVICE,
  type Keyring,
  KeyringServerStore,
  NewerOnDisk,
  StoreUnavailable,
} from "../../src/node/index.ts";
import type { ServerRecord } from "../../src/pinning.ts";

class FakeKeyring implements Keyring {
  entries = new Map<string, string>();
  broken = false;
  #key = (service: string, username: string) => `${service}\n${username}`;
  async getPassword(service: string, username: string): Promise<string | null> {
    if (this.broken) throw new Error("no backend");
    return this.entries.get(this.#key(service, username)) ?? null;
  }
  async setPassword(service: string, username: string, password: string): Promise<void> {
    if (this.broken) throw new Error("no backend");
    this.entries.set(this.#key(service, username), password);
  }
  async deletePassword(service: string, username: string): Promise<void> {
    this.entries.delete(this.#key(service, username));
  }
}

function record(uid = "11111111-2222-4333-8444-555555555555", extra: Partial<ServerRecord> = {}): ServerRecord {
  return {
    uid,
    url: "https://shelf.example.org/",
    token: "et_secret",
    name: "Shelf",
    scopes: [],
    bound: false,
    paired: "",
    ...extra,
  };
}

describe("KeyringServerStore", () => {
  test("a server is kept, listed and forgotten", async () => {
    const ring = new FakeKeyring();
    const store = new KeyringServerStore(ring);
    assert.deepEqual(await store.servers(), []);
    assert.equal(await store.server("x"), undefined);
    const first = record(undefined, { key: "c2VlZA==", bound: true });
    const second = record("22222222-2222-4333-8444-555555555555");
    await store.save(first);
    await store.save(second);
    await store.save(first); // the same server again: one entry, one line of the index
    assert.deepEqual(
      (await store.servers()).map((r) => r.uid),
      [first.uid, second.uid],
    );
    assert.equal((await store.server(first.uid))?.key, "c2VlZA==");
    assert.ok([...ring.entries.keys()].every((k) => k.startsWith(`${KEYRING_SERVICE}\n`)));
    await store.forget(first.uid);
    await store.forget(first.uid); // already gone: no failure
    assert.deepEqual(
      (await store.servers()).map((r) => r.uid),
      [second.uid],
    );
    assert.equal(await store.server(first.uid), undefined);
  });

  test("a newer schema reads as absent and is never written over", async () => {
    const ring = new FakeKeyring();
    const store = new KeyringServerStore(ring);
    const r = record();
    ring.entries.set(`${KEYRING_SERVICE}\nserver:${r.uid}`, JSON.stringify({ schema: 99, server: r, future: true }));
    assert.equal(await store.server(r.uid), undefined);
    await assert.rejects(store.save(r), NewerOnDisk);
    assert.ok(ring.entries.get(`${KEYRING_SERVICE}\nserver:${r.uid}`)?.includes('"future":true'));
  });

  test("keys this version does not know are kept when it writes again", async () => {
    const ring = new FakeKeyring();
    const store = new KeyringServerStore(ring);
    const r = record();
    ring.entries.set(`${KEYRING_SERVICE}\nserver:${r.uid}`, JSON.stringify({ schema: 1, server: r, "x-note": "kept" }));
    await store.save({ ...r, token: "et_new" });
    const doc = JSON.parse(ring.entries.get(`${KEYRING_SERVICE}\nserver:${r.uid}`) as string);
    assert.equal(doc["x-note"], "kept");
    assert.equal(doc.server.token, "et_new");
  });

  test("an unreadable entry reads as absent; a keyring that fails is StoreUnavailable, never a file", async () => {
    const ring = new FakeKeyring();
    const store = new KeyringServerStore(ring, { service: "other" });
    ring.entries.set("other\nserver:u", "not json");
    assert.equal(await store.server("u"), undefined);
    ring.broken = true;
    await assert.rejects(store.servers(), StoreUnavailable);
    await assert.rejects(store.save(record()), StoreUnavailable);
  });
});
