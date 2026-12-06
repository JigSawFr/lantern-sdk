/**
 * fetchHandler() inside a real Hono application (SPEC.md § 2): the framework's
 * own Request, routing and Response, not a node:http bridge. The client reads
 * the demo through Hono's fetch() with no socket, and a write keeps its body.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Hono } from "hono";
import { FetchTransport, LanternClient } from "../../src/index.ts";
import { fetchHandler } from "../../src/server/index.ts";
import { DEMO_TOKEN, makeLantern } from "../demo.ts";
import { AGENT } from "../helpers.ts";

describe("fetchHandler() under Hono", () => {
  test("the client reads the library and the handshake through the framework", async () => {
    const lantern = await makeLantern({}, {});
    const shelf = new Hono();
    shelf.all("/*", (c) => fetchHandler(lantern, { remote: () => "127.0.0.1" })(c.req.raw));
    const client = new LanternClient("https://shelf.example.org/api/lantern", {
      userAgent: AGENT,
      platform: "switch",
      transport: new FetchTransport({ fetch: (url, init) => Promise.resolve(shelf.request(String(url), init)) }),
    });
    try {
      const hello = await client.handshake();
      assert.equal(hello.account.state, "anonymous");
      assert.ok((hello.features["library"] ?? 0) > 0);
      const names: string[] = [];
      for await (const app of client.iterApps({ platform: "switch" })) names.push(app.app_id);
      assert.ok(names.length > 0);
      // A route Hono does not know is Hono's 404; one below the base is Lantern's problem document.
      assert.equal((await shelf.request("https://shelf.example.org/api/lantern/v1/nothing")).status, 404);
    } finally {
      lantern.shutdown(1);
    }
  });

  test("a body above the limit is refused with a problem document, as over node:http", async () => {
    const lantern = await makeLantern({}, {});
    const shelf = new Hono();
    shelf.all("/*", (c) => fetchHandler(lantern, { bodyLimit: 16, remote: () => "127.0.0.1" })(c.req.raw));
    try {
      const answer = await shelf.request("https://shelf.example.org/api/lantern/v1/requests", {
        method: "POST",
        headers: { Authorization: `Bearer ${DEMO_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ schema: 1, app_id: "0100AB1200010000", platform: "switch", padding: "x".repeat(100) }),
      });
      assert.equal(answer.status, 413);
      assert.match(answer.headers.get("Content-Type") ?? "", /problem\+json/);
    } finally {
      lantern.shutdown(1);
    }
  });

  test("a body with no Content-Length is cut at the limit, not read whole", async () => {
    const lantern = await makeLantern({}, {});
    const handle = fetchHandler(lantern, { bodyLimit: 16, remote: () => "127.0.0.1" });
    let pulled = 0;
    const chunk = new Uint8Array(8).fill(120);
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        if (pulled > 1000) controller.close();
        else controller.enqueue(chunk);
      },
    });
    try {
      const answer = await handle(
        new Request("https://shelf.example.org/api/lantern/v1/requests", {
          method: "POST",
          headers: { Authorization: `Bearer ${DEMO_TOKEN}`, "Content-Type": "application/json" },
          body,
          duplex: "half",
        } as RequestInit),
      );
      assert.equal(answer.status, 413);
      // The 16 bytes of the limit and the chunk that crossed it, not the 1000 the source had.
      assert.ok(pulled < 20, `read ${pulled} chunks`);
    } finally {
      lantern.shutdown(1);
    }
  });
});
