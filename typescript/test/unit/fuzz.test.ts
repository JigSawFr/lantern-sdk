/**
 * Seeded fuzzing of what reads bytes from a peer: a JSON document, a Range header, a relative path. The same
 * targets as the Go library's Fuzz* tests, without a fuzzing engine: a fixed seed and a mutation of known inputs,
 * so a failure repeats.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalBytes, DocumentError } from "../../src/index.ts";
import { loadJson } from "../../src/limits.ts";
import { parseRange } from "../../src/server/files.ts";
import { relativeOk } from "../../src/static.ts";

const ROUNDS = 4000;
const enc = new TextEncoder();
const JSON_SEEDS = ["{}", '[1,2.5,"x",null,true]', '{"a":{"b":[{}]}}', '{"a":"😀"}', "9007199254740991", '"\\ud800"'];
const RANGE_SEEDS = [
  "bytes=0-0",
  "bytes=5-",
  "bytes=-5",
  "bytes=0-9,20-29",
  "bytes=9-0",
  "items=1-2",
  "bytes=",
  "bytes=-0",
];
const PATH_SEEDS = ["v1/blobs/sha256/ab", "../x", "/x", "a:b", "a/../b", "a\\b", "a?b", "a#b", "", "é/ü", "a/./b"];
const SPLICES = ["{", "}", "[", "]", '"', "\\u", "1e400", "-0", "ÿ", "\\ud800", "\n", "\u0000"];

/** xorshift32: the same sequence on every run. */
function prng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s;
  };
}

function mutate(next: () => number, seed: string): string {
  let text = seed;
  for (let n = next() % 5; n > 0; n--) {
    const at = next() % (text.length + 1);
    switch (next() % 4) {
      case 0:
        text = text.slice(0, at) + String.fromCharCode(next() % 256) + text.slice(at + 1);
        break;
      case 1:
        text = text.slice(0, at) + String.fromCharCode(next() % 256) + text.slice(at);
        break;
      case 2:
        text = text.slice(0, at) + text.slice(at + 1 + (next() % 3));
        break;
      default:
        text = text.slice(0, at) + SPLICES[next() % SPLICES.length] + text.slice(at);
    }
  }
  return text;
}

test("loadJson is a document or a DocumentError", () => {
  const next = prng(0x4c414e54);
  for (let i = 0; i < ROUNDS; i++) {
    const raw = enc.encode(mutate(next, JSON_SEEDS[next() % JSON_SEEDS.length] as string));
    let value: ReturnType<typeof loadJson>;
    try {
      value = loadJson(raw);
    } catch (e) {
      assert.ok(e instanceof DocumentError, `${String(e)} is not a DocumentError`);
      continue;
    }
    // A loaded value has a canonical form, which loads again and is stable.
    const first = canonicalBytes(value);
    let again: ReturnType<typeof loadJson>;
    try {
      again = loadJson(first);
    } catch (e) {
      assert.ok(
        e instanceof DocumentError && /2\*\*53|2\^53/.test(e.message),
        `${new TextDecoder().decode(first)}: ${String(e)}`,
      );
      continue;
    }
    assert.deepEqual(canonicalBytes(again), first);
  }
});

test("a number beyond a double is not a document", () => {
  for (const raw of ["1e400", "-1e400", '{"a":[1e999]}']) assert.throws(() => loadJson(raw), DocumentError, raw);
});

test("parseRange stays inside the file", () => {
  const next = prng(7);
  for (let i = 0; i < ROUNDS; i++) {
    const header = mutate(next, RANGE_SEEDS[next() % RANGE_SEEDS.length] as string);
    const size = [0, 1, 10, 2 ** 31][next() % 4] as number;
    const got = parseRange(header, size);
    if (Array.isArray(got)) {
      const [first, last] = got;
      assert.ok(first >= 0 && first <= last && last < size, `${JSON.stringify(header)} of ${size}: ${got}`);
    } else assert.ok(got === undefined || got === "unsatisfiable");
  }
});

test("relativeOk never names another address", () => {
  const next = prng(11);
  for (let i = 0; i < ROUNDS; i++) {
    const path = mutate(next, PATH_SEEDS[next() % PATH_SEEDS.length] as string);
    if (!relativeOk(path)) continue;
    assert.ok(!path.startsWith("/") && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(path), path);
    assert.ok(!path.split("/").includes(".."), path);
    assert.ok(![...path].some((c) => "\\?#\x7f".includes(c) || c.charCodeAt(0) < 32), JSON.stringify(path));
  }
});
