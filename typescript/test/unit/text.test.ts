/** Names as SPEC.md § 2.3 compares them. */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { caseless } from "../../src/text.ts";

describe("caseless", () => {
  test("É and é, ß and ss are the same name", () => {
    assert.equal(caseless("Éclat"), caseless("éCLAT"));
    assert.equal(caseless("Straße"), caseless("STRASSE"));
    assert.equal(caseless("é"), caseless("é"));
  });

  test("an accented name is ordered among its base letters, not after z", () => {
    const names = ["Zephyr", "Éclat du Verger", "Frostline", "Ärger"];
    const sorted = [...names].sort((a, b) => (caseless(a) < caseless(b) ? -1 : 1));
    assert.deepEqual(sorted, ["Ärger", "Éclat du Verger", "Frostline", "Zephyr"]);
  });

  test("no name is the empty key", () => {
    assert.equal(caseless(undefined), "");
  });
});
