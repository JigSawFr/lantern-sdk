/**
 * How the Node entry writes files: a part never follows a link planted at its name, a file that is
 * published was synced and renamed from a name nobody could guess, and what holds a secret is the owner's.
 */

import assert from "node:assert/strict";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";
import { commitPart, openPart, writeFileAtomic } from "../../src/node/fsafe.ts";
import { FileSink } from "../../src/node/index.ts";
import { SqliteFile } from "../../src/node/sqlite.ts";

const dir = mkdtempSync(join(tmpdir(), "lantern-writes-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const posix = process.platform !== "win32";

describe("part files", { skip: !posix }, () => {
  test("openPart refuses a link at the part's name and leaves its target alone", async () => {
    const victim = join(dir, "victim");
    writeFileSync(victim, "keep");
    const part = join(dir, "linked.part");
    symlinkSync(victim, part);
    await assert.rejects(openPart(part, { truncate: true }));
    assert.equal(readFileSync(victim, "utf8"), "keep");
  });

  test("a FileSink does not append through a link", async () => {
    const victim = join(dir, "victim2");
    writeFileSync(victim, "keep");
    const dest = join(dir, "game.bin");
    symlinkSync(victim, `${dest}.part`);
    const sink = new FileSink(dest);
    await assert.rejects(sink.append(new Uint8Array([1, 2, 3])));
    assert.equal(readFileSync(victim, "utf8"), "keep");
  });

  test("a part is the owner's alone, and commitPart renames it", async () => {
    const part = join(dir, "own.part");
    const handle = await openPart(part, { truncate: true });
    await handle.write("data");
    assert.equal(statSync(part).mode & 0o077, 0);
    await commitPart(handle, part, join(dir, "own"));
    assert.equal(readFileSync(join(dir, "own"), "utf8"), "data");
    assert.equal(existsSync(part), false);
  });

  test("a resumed part keeps its bytes", async () => {
    const part = join(dir, "resume.part");
    writeFileSync(part, "0123");
    const handle = await openPart(part, { append: true });
    await handle.write("45");
    await handle.close();
    assert.equal(readFileSync(part, "utf8"), "012345");
  });
});

describe("whole files", () => {
  test("writeFileAtomic replaces, in the mode asked, and leaves no temporary file", async () => {
    const sub = join(dir, "atomic");
    await writeFileAtomic(join(sub, "f"), "one", 0o600);
    await writeFileAtomic(join(sub, "f"), "two", 0o600);
    assert.equal(readFileSync(join(sub, "f"), "utf8"), "two");
    assert.deepEqual(readdirSync(sub), ["f"]);
    if (posix) assert.equal(statSync(join(sub, "f")).mode & 0o077, 0);
  });

  test("writeFileAtomic does not write through a link at the file's name", { skip: !posix }, async () => {
    const victim = join(dir, "victim3");
    writeFileSync(victim, "keep");
    const target = join(dir, "published");
    symlinkSync(victim, target);
    await writeFileAtomic(target, "new", 0o644);
    assert.equal(readFileSync(victim, "utf8"), "keep");
    assert.equal(readFileSync(target, "utf8"), "new");
  });

  test("a SQLite file is not created through a link", { skip: !posix }, () => {
    const victim = join(dir, "victim4");
    const path = join(dir, "store.db");
    symlinkSync(victim, path);
    assert.throws(() => new SqliteFile(path, { what: "test", schema: 1, tables: "CREATE TABLE t(a)", sentinel: "t" }));
    assert.equal(existsSync(victim), false);
  });
});
