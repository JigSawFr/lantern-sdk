/**
 * A link-local address with a zone (RFC 6874) as a server's address: `[fe80::1%25eth0]` is no URL of
 * Node's, so the client cuts the zone off and hands it to a transport that can connect over it.
 */

import assert from "node:assert/strict";
import { createServer } from "node:net";
import { describe, test } from "node:test";
import { splitZone } from "../../src/http.ts";
import { LanternClient, Unsupported } from "../../src/index.ts";
import { NodeLanternClient, NodeTransport } from "../../src/node/index.ts";
import { listen } from "../../src/server/index.ts";
import { makeLantern } from "../demo.ts";
import { AGENT } from "../helpers.ts";

async function hasIPv6Loopback(): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = createServer();
    probe.once("error", () => resolve(false));
    probe.listen(0, "::1", () => probe.close(() => resolve(true)));
  });
}

describe("splitZone", () => {
  test("cuts the zone off, escaped or not", () => {
    assert.deepEqual(splitZone("https://[fe80::1%25eth0]:8443/x"), { url: "https://[fe80::1]:8443/x", zone: "eth0" });
    assert.deepEqual(splitZone("http://[fe80::1%eth0]/"), { url: "http://[fe80::1]/", zone: "eth0" });
    assert.deepEqual(splitZone("HTTPS://user@[fe80::a:b%254]/"), { url: "HTTPS://user@[fe80::a:b]/", zone: "4" });
  });

  test("leaves what has none as it is", () => {
    for (const url of [
      "https://[2001:db8::1]:8443/",
      "https://shelf.example.org/%25x",
      "http://127.0.0.1:80/",
      "shelf",
    ])
      assert.deepEqual(splitZone(url), { url });
  });

  test("a zone of other characters is refused", () => {
    assert.throws(() => splitZone("http://[fe80::1%25a/b]/"), TypeError);
    assert.throws(() => splitZone("http://[fe80::1%25]/"), TypeError);
    assert.throws(() => splitZone(`http://[fe80::1%25${"x".repeat(65)}]/`), TypeError);
  });
});

describe("a client of an address with a zone", () => {
  test("a transport that cannot connect over a zone is refused at once", () => {
    assert.throws(() => new LanternClient("https://[fe80::1%25eth0]:8443/"), Unsupported);
  });

  test("keeps the zone for the record, and out of every URL it builds", () => {
    const client = new NodeLanternClient("https://[fe80::1%25eth0]:8443/", { userAgent: AGENT });
    assert.equal(client.zone, "eth0");
    assert.equal(client.root, "https://[fe80::1]:8443");
    assert.equal(client.serverUrl(), "https://[fe80::1%25eth0]:8443/");
    assert.equal(client.url("/v1/titles"), "https://[fe80::1]:8443/v1/titles");
    assert.equal(
      new NodeLanternClient("https://shelf.example.org/", { userAgent: AGENT }).serverUrl(),
      "https://shelf.example.org/",
    );
  });

  test("reads a server over a zone", async (t) => {
    if (!(await hasIPv6Loopback())) return t.skip("no IPv6 on this host");
    const app = await makeLantern();
    const served = await listen(app, { host: "::1" });
    const client = new NodeLanternClient(served.url.replace("[::1]", "[::1%25lo]"), { userAgent: AGENT });
    try {
      assert.equal(client.zone, "lo");
      assert.equal(
        (await client.handshake()).uid,
        (await new NodeLanternClient(served.url, { userAgent: AGENT }).handshake()).uid,
      );
    } finally {
      await client.close();
      app.shutdown(1);
      await served.close();
    }
  });

  test("NodeTransport sends a Host header without the zone", async (t) => {
    if (!(await hasIPv6Loopback())) return t.skip("no IPv6 on this host");
    const app = await makeLantern();
    const served = await listen(app, { host: "::1" });
    const port = new URL(served.url).port;
    const transport = new NodeTransport();
    transport.useZone("[::1]", "lo");
    try {
      const res = await transport.send(
        {
          method: "GET",
          url: `http://[::1]:${port}/.well-known/lantern`,
          headers: new Headers({ "user-agent": AGENT }),
        },
        { timeout: 5 },
      );
      assert.equal(res.status, 200);
      await res.cancel();
    } finally {
      transport.close();
      app.shutdown(1);
      await served.close();
    }
  });
});
