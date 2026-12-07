/**
 * The static generator does not erase what is not an earlier export's, and leaves no half-copied file
 * (audit B14).
 */

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { writeStatic } from "../../src/node/index.ts";
import type { StaticInput } from "../../src/node/static.ts";

const UID = "u_AAAAAAAAAAAAAAAAAAAAAA";
const empty = (): StaticInput => ({
  uid: UID,
  name: "Guard",
  platforms: ["switch"],
  apps: [],
  titles: [],
  homebrew: [],
  cheats: [],
  copy: async () => undefined,
  cheatText: async () => undefined,
});

describe("static export guard", () => {
  test("a v1/ that is not an earlier export's is left as it is", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lantern-guard-"));
    try {
      mkdirSync(join(dir, "v1"));
      writeFileSync(join(dir, "v1", "mine.txt"), "mine");
      await assert.rejects(() => writeStatic(empty(), dir), /not an earlier export/);
      assert.equal(readFileSync(join(dir, "v1", "mine.txt"), "utf8"), "mine");
      assert.equal(existsSync(join(dir, "lantern.json")), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("an earlier export is replaced, and its keys the writer does not know are kept", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lantern-guard-"));
    try {
      await writeStatic(empty(), dir);
      const first = JSON.parse(readFileSync(join(dir, "lantern.json"), "utf8"));
      first.future_key = { a: 1 };
      writeFileSync(join(dir, "lantern.json"), JSON.stringify(first));
      writeFileSync(join(dir, "v1", "stale.json"), "{}");
      await writeStatic(empty(), dir);
      assert.equal(existsSync(join(dir, "v1", "stale.json")), false);
      assert.deepEqual(JSON.parse(readFileSync(join(dir, "lantern.json"), "utf8")).future_key, { a: 1 });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a lantern.json of a newer schema stops the export, nothing erased", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lantern-guard-"));
    try {
      await writeStatic(empty(), dir);
      const raw = JSON.parse(readFileSync(join(dir, "lantern.json"), "utf8"));
      raw.schema = raw.schema + 1;
      writeFileSync(join(dir, "lantern.json"), JSON.stringify(raw));
      writeFileSync(join(dir, "v1", "keep.json"), "{}");
      await assert.rejects(() => writeStatic(empty(), dir), /newer/i);
      assert.equal(existsSync(join(dir, "v1", "keep.json")), true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a failed export leaves the earlier one whole", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lantern-guard-"));
    try {
      await writeStatic(empty(), dir);
      const before = readdirSync(join(dir, "v1")).sort();
      const bad = empty();
      bad.platforms = ["switch"];
      bad.cheats = [{ id: "c_x", platform: "switch", title_id: "0100000000000000" } as never];
      bad.cheatText = async () => {
        throw new Error("boom");
      };
      await assert.rejects(() => writeStatic(bad, dir), /boom/);
      assert.deepEqual(readdirSync(join(dir, "v1")).sort(), before);
      assert.equal(
        readdirSync(dir).some((n) => n.startsWith(".v1-")),
        false,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
