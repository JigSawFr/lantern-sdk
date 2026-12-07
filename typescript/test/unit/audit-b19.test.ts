/**
 * The audit's B19 slice: the durations a server dictates are bounded. A
 * pairing code whose `interval` is above the 60 seconds of § 5.2 is refused
 * (a huge one would silence the poll for good), and the `retry` of an event
 * stream (the field, or a shutdown's) is held within one second and five
 * minutes, as the Go client does.
 */

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { TransportResponse } from "../../src/client/transport.ts";
import type { PairingCode } from "../../src/generated/models.ts";
import { checkPairingCode, EventStream } from "../../src/index.ts";

const code = (interval: number): PairingCode => ({
  schema: 1,
  code: "ABCD-EFGH",
  verify: "https://lantern.example.org/pair",
  verify_complete: "https://lantern.example.org/pair?code=ABCD-EFGH",
  poll: "/v1/pairing/p_1",
  interval,
  expires: 600,
});

describe("B19: the pairing interval", () => {
  test("60 seconds is the most (SPEC.md § 5.2)", () => {
    checkPairingCode(code(60), "https://lantern.example.org");
    assert.throws(() => checkPairingCode(code(61), "https://lantern.example.org"), /interval/);
    assert.throws(() => checkPairingCode(code(2 ** 31), "https://lantern.example.org"), /interval/);
    assert.throws(() => checkPairingCode(code(0), "https://lantern.example.org"), /interval/);
  });
});

function response(text: string): TransportResponse {
  return {
    status: 200,
    headers: new Headers({ "content-type": "text/event-stream" }),
    async *body() {
      yield new TextEncoder().encode(text);
    },
    async cancel() {},
  };
}

/** Reads a stream that ends after `text`, and the wait (in seconds) it announces before connecting again. */
async function waitAfter(text: string): Promise<number> {
  let waited = -1;
  const stream = new EventStream(async () => response(text), {
    onReconnect: (_error, seconds) => {
      waited = seconds;
      void stream.close();
    },
  });
  for await (const _event of stream) {
    // drain
  }
  return waited;
}

describe("B19: the retry of an event stream", () => {
  test("a huge retry is held at five minutes", async () => {
    assert.equal(await waitAfter("retry: 999999999\n\n"), 300);
  });
  test("a retry of zero is held at one second", async () => {
    assert.equal(await waitAfter("retry: 0\n\n"), 1);
  });
  test("a shutdown's retry is held at five minutes too", async () => {
    const text = 'id: s_1\nevent: shutdown\ndata: {"schema":1,"retry":999999}\n\n';
    assert.equal(await waitAfter(text), 300);
  });
  test("an ordinary retry is kept", async () => {
    assert.equal(await waitAfter("retry: 7000\n\n"), 7);
  });
});
