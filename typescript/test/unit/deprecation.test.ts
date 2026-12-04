/** A server marks the routes it deprecates (SPEC.md § 3.4): Deprecation, Sunset and Link on every answer. */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { checkDeprecated, markDeprecated } from "../../src/server/deprecation.ts";
import { Deprecated, type LanternApp, ServerRequest } from "../../src/server/index.ts";
import { BASE, makeLantern } from "../demo.ts";

const SINCE = new Date("2026-12-01T00:00:00Z");
const SUNSET = new Date("2027-08-01T00:00:00Z");
const LINK = "https://shelf.example.org/migrating";

async function app(deprecated: Record<string, Deprecated>): Promise<LanternApp> {
  return makeLantern({ deprecated });
}

async function get(server: LanternApp, path: string): Promise<Headers> {
  return (await server.handle(ServerRequest.fromTarget("GET", path))).headers;
}

describe("deprecated routes", () => {
  test("a deprecated route says so on every answer, errors included", async () => {
    const server = await app({ "/v1/apps": new Deprecated({ since: SINCE, sunset: SUNSET, link: LINK }) });
    try {
      const headers = await get(server, `${BASE}/v1/apps`);
      assert.equal(headers.get("Deprecation"), `@${SINCE.getTime() / 1000}`);
      assert.equal(headers.get("Sunset"), "Sun, 01 Aug 2027 00:00:00 GMT");
      assert.equal(headers.get("Link"), `<${LINK}>; rel="deprecation"`);
      assert.ok((await get(server, `${BASE}/v1/apps/0100NOPE00000000`)).has("Deprecation"));
      assert.ok(!(await get(server, `${BASE}/v1/titles/0100AAAA00000000`)).has("Deprecation"));
      assert.ok(!(await get(server, `${BASE}/v1`)).has("Deprecation"));
    } finally {
      server.shutdown(1);
    }
  });

  test("the longest match wins, and Sunset waits for a date", async () => {
    const server = await app({
      "/v1/apps": new Deprecated({ since: SINCE }),
      "/v1/apps/0100ABCD00010000": new Deprecated({ since: SINCE, sunset: SUNSET, link: LINK }),
    });
    try {
      assert.ok(!(await get(server, `${BASE}/v1/apps`)).has("Sunset"));
      assert.ok((await get(server, `${BASE}/v1/apps/0100ABCD00010000`)).has("Sunset"));
    } finally {
      server.shutdown(1);
    }
  });

  test("an existing Link is kept", () => {
    const headers = new Headers({ Link: '<https://x.example.org/a>; rel="next"' });
    const found = checkDeprecated({ "/v1/apps": new Deprecated({ since: SINCE, link: LINK }) });
    markDeprecated(found, "/api/lantern", "/api/lantern/v1/apps", headers);
    assert.equal(headers.get("Link"), `<https://x.example.org/a>; rel="next", <${LINK}>; rel="deprecation"`);
  });

  test("a bad deprecation or route is refused", async () => {
    assert.throws(() => new Deprecated({ since: new Date("nope") }), TypeError);
    assert.throws(() => new Deprecated({ since: SUNSET, sunset: SINCE }), RangeError);
    assert.throws(() => new Deprecated({ since: SINCE, link: "http://shelf.example.org/x" }), RangeError);
    for (const key of ["/apps", "/v1/apps/", "/v1/apps?x=1"])
      await assert.rejects(app({ [key]: new Deprecated({ since: SINCE }) }), RangeError);
  });
});
