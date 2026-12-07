/**
 * The second audit's TypeScript slice (B2): a download slot and a file
 * descriptor are given back when the client goes; a connection that never
 * answers is cut; the limiters and the nonce cache are bounded per key; a
 * file kept by the `schema` rule that cannot be read is not taken for an
 * absent one.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import * as net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { after, describe, test } from "node:test";
import { FileKeyPins, loadDocument, NewerOnDisk, NodeTransport, saveDocument } from "../../src/node/index.ts";
import { SqliteFile } from "../../src/node/sqlite.ts";
import { fetchHandler, sendFile } from "../../src/server/adapters.ts";
import type { LanternApp } from "../../src/server/app.ts";
import { Limiter } from "../../src/server/pairing.ts";
import * as sig from "../../src/signatures.ts";

const folder = mkdtempSync(join(tmpdir(), "lantern-b2-"));
after(() => rmSync(folder, { recursive: true, force: true }));

function openDescriptors(path: string): number {
  let n = 0;
  for (const fd of readdirSync("/proc/self/fd")) {
    try {
      if (readlinkSync(`/proc/self/fd/${fd}`) === path) n++;
    } catch {
      // closed meanwhile
    }
  }
  return n;
}

const settle = (ms = 50): Promise<void> => new Promise((r) => setTimeout(r, ms));

describe("TS-1, TS-2: a file sent to a client that goes", () => {
  test("a response already closed gives its slot back at once", async () => {
    const path = join(folder, "small.bin");
    writeFileSync(path, "hello");
    const res = new PassThrough();
    res.destroy();
    await settle();
    let released = 0;
    sendFile(res as never, { path, start: 0, length: 5 }, () => released++);
    await settle();
    assert.equal(released, 1);
  });

  test("a client that cuts mid-file closes the descriptor and gives the slot back", async (t) => {
    if (process.platform !== "linux") return t.skip("reads /proc/self/fd");
    const path = join(folder, "big.bin");
    writeFileSync(path, Buffer.alloc(8 * 1024 * 1024, 7));
    // A sink that takes nothing until it is destroyed: the file's stream stays open behind it.
    const res = new Writable({ highWaterMark: 1, write() {} });
    let released = 0;
    sendFile(res as never, { path, start: 0, length: 8 * 1024 * 1024 }, () => released++);
    await settle(100);
    assert.equal(openDescriptors(path), 1);
    res.destroy();
    await settle(100);
    assert.equal(openDescriptors(path), 0);
    assert.equal(released, 1);
  });
});

describe("TS-3: a connection that never answers", () => {
  test("a TLS handshake that never comes is cut at the connection timeout", async () => {
    const held: net.Socket[] = [];
    const silent = net.createServer((socket) => held.push(socket)); // accepts, says nothing
    await new Promise<void>((r) => silent.listen(0, "127.0.0.1", () => r()));
    const port = (silent.address() as net.AddressInfo).port;
    const transport = new NodeTransport({ connectTimeout: 300 });
    try {
      const started = Date.now();
      await assert.rejects(
        transport.send({ method: "GET", url: `https://127.0.0.1:${port}/`, headers: new Headers() }, { timeout: 60 }),
        /connect|handshake|timed out/i,
      );
      assert.ok(Date.now() - started < 5000);
    } finally {
      transport.close();
      for (const socket of held) socket.destroy();
      silent.close();
    }
  });
});

describe("TS-4: the limiters", () => {
  test("a limiter holds at most `maxKeys` keys, live ones included", () => {
    const limiter = new Limiter(5, 600, () => 1, 100);
    for (let i = 0; i < 1000; i++) limiter.hit(`10.0.${i >> 8}.${i & 255}`);
    assert.ok(limiter.size <= 100, `size ${limiter.size}`);
  });

  test("an IPv6 address counts by its /64", () => {
    const limiter = new Limiter(2, 600, () => 1);
    assert.equal(limiter.hit("2001:db8:1:2:aaaa::1"), 0);
    assert.equal(limiter.hit("2001:DB8:1:2:bbbb:0:0:2"), 0);
    assert.ok(limiter.hit("2001:db8:1:2::3") > 0);
    assert.equal(limiter.hit("2001:db8:1:3::1"), 0); // another /64
    assert.equal(limiter.hit("::ffff:192.168.1.5"), 0);
    assert.equal(limiter.hit("192.168.1.5"), 0);
    assert.ok(limiter.hit("192.168.1.5") > 0); // the mapped form and the plain one are the same address
  });

  test("a fetch handler without `remote` warns once that its callers share a limit", async () => {
    const seen: string[] = [];
    const on = (w: Error): void => {
      if (w.name === "LanternWarning") seen.push(w.message);
    };
    process.on("warning", on);
    fetchHandler({ bodyLimit: 10 } as unknown as LanternApp);
    fetchHandler({ bodyLimit: 10 } as unknown as LanternApp, { remote: () => "10.0.0.1" });
    await settle();
    process.off("warning", on);
    assert.equal(seen.length, 1);
    assert.match(seen[0] ?? "", /remote/);
  });
});

describe("nonces per key", () => {
  test("one key cannot fill the cache for the others", () => {
    let now = 0;
    const cache = new sig.NonceCache(10, 100, () => now, 3);
    for (const n of ["1", "2", "3"]) assert.ok(cache.take("a", n));
    assert.throws(() => cache.take("a", "4"), sig.NonceCacheFull);
    assert.ok(cache.take("b", "1")); // another key still has room
    assert.ok(!cache.take("a", "1")); // and a nonce taken is never taken twice
    now = 11;
    assert.ok(cache.take("a", "4")); // the window is over: the quota is back
  });
});

describe("PY-1: a file that cannot be read is not an absent one", () => {
  test("an unreadable or corrupt file is neither read as empty nor written over", async () => {
    for (const [name, text] of [
      ["garbage.json", "{not json"],
      ["empty.json", ""],
      ["noschema.json", '{"pins": {"switch/org.example.a": "k"}}'],
      ["list.json", "[]"],
    ] as const) {
      const path = join(folder, name);
      writeFileSync(path, text);
      await assert.rejects(loadDocument(path), NewerOnDisk, name);
      await assert.rejects(saveDocument(path, { schema: 1, pins: {} }), NewerOnDisk, name);
      const pins = new FileKeyPins(path);
      await assert.rejects(pins.pinned("switch", "org.example.a"), NewerOnDisk, name);
      await assert.rejects(pins.pin("switch", "org.example.a", "x"), NewerOnDisk, name);
      assert.equal(readFileSync(path, "utf8"), text, name);
    }
  });
});

describe("PAR-1: the SQLite files", () => {
  test("a store syncs `NORMAL` in WAL, as the Python one does", () => {
    const file = new SqliteFile(join(folder, "sync.db"), {
      what: "test",
      schema: 1,
      sentinel: "t",
      tables: "CREATE TABLE t (a INTEGER)",
    });
    try {
      assert.equal(Number(file.db.prepare("PRAGMA synchronous").get()?.["synchronous"]), 1);
    } finally {
      file.close();
    }
  });
});
