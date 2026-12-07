/** Probing for an instance's name before announcing it (RFC 6762 § 8.1, § 9). */

import assert from "node:assert/strict";
import * as dgram from "node:dgram";
import { describe, test } from "node:test";
import { dnssd } from "../../src/index.ts";
import { DnssdAdvertiser } from "../../src/server/index.ts";

const UID = "6f1c2a8e-0000-4000-8000-000000000002";
const ad: dnssd.Advertised = {
  service: dnssd.SERVER_SERVICE,
  instance: "Living room shelf",
  host: "shelf.local.",
  port: 8443,
  txt: { uid: UID, path: "/api/lantern", v: "1" },
  addresses: ["192.168.1.20"],
};

function answer(from: Partial<dnssd.Advertised>, ttl = 120): Uint8Array {
  const r = dnssd.advertisedRecords({ ...ad, ...from }, ttl);
  return dnssd.respond(0, [r.ptr, r.srv, r.txt, ...r.a]);
}

describe("probe", () => {
  test("asks for the instance's name, any type, a unicast answer, with its records as the proposal", () => {
    const query = dnssd.readQuery(dnssd.probe(ad));
    assert.ok(query);
    assert.equal(query.questions.length, 1);
    assert.deepEqual(query.questions[0], {
      name: "living room shelf._lantern._tcp.local",
      type: dnssd.ANY,
      unicast: true,
    });
    const message = dnssd.probe(ad);
    assert.equal(new DataView(message.buffer, message.byteOffset).getUint16(8), 2); // the authority: SRV and TXT
  });
});

describe("conflictsWith", () => {
  test("what says the same is no conflict: itself looped back, or a twin", () => {
    assert.equal(dnssd.conflictsWith(ad, answer({})), false);
    assert.equal(dnssd.conflictsWith(ad, answer({ addresses: ["10.0.0.9"] })), false); // addresses are the host's
  });

  test("another port, another host or other TXT pairs is another holder of the name", () => {
    assert.equal(dnssd.conflictsWith(ad, answer({ port: 9443 })), true);
    assert.equal(dnssd.conflictsWith(ad, answer({ host: "other.local." })), true);
    assert.equal(dnssd.conflictsWith(ad, answer({ txt: { uid: "x", path: "/", v: "1" } })), true);
    assert.equal(dnssd.conflictsWith(ad, answer({ txt: { uid: UID, path: "/api/lantern" } })), true);
  });

  test("a TXT value that is not UTF-8 is a conflict, not a crash", () => {
    const message = answer({});
    const at = Buffer.from(message).indexOf(Buffer.from(`uid=${UID}`));
    assert.ok(at > 0);
    message[at + 4] = 0xff; // the first byte of the uid
    assert.equal(dnssd.conflictsWith(ad, message), true);
  });

  test("a goodbye, another name, a query and noise are no conflict", () => {
    assert.equal(dnssd.conflictsWith(ad, answer({ port: 9443 }, 0)), false);
    assert.equal(dnssd.conflictsWith(ad, answer({ instance: "Kitchen shelf", port: 9443 })), false);
    assert.equal(dnssd.conflictsWith(ad, dnssd.probe({ ...ad, port: 9443 })), false);
    assert.equal(dnssd.conflictsWith(ad, Uint8Array.of(1, 2, 3)), false);
  });
});

describe("an advertiser probes", () => {
  async function freePort(): Promise<number> {
    const socket = dgram.createSocket("udp4");
    await new Promise<void>((resolve) => socket.bind(0, "127.0.0.1", resolve));
    const { port } = socket.address();
    await new Promise<void>((resolve) => socket.close(() => resolve()));
    return port;
  }

  // The group is the loopback address of the test's port: what the advertiser sends comes back to itself, and
  // what the test sends there is what a neighbour on the network would.
  const options = (port: number, probe: { interval: number; renames?: number }) =>
    ({
      service: dnssd.SERVER_SERVICE,
      name: "Living room shelf",
      port: 8443,
      txt: { uid: UID, path: "/api/lantern", v: "1" },
      addresses: ["127.0.0.1"],
      ipVersion: "v4",
      mdnsPort: port,
      host: "127.0.0.1",
      address: "127.0.0.1",
      probe,
    }) as const;

  /** Another holder of "Living room shelf", answering at the advertiser's port while it starts. */
  async function neighbour(port: number, names: string[]): Promise<() => void> {
    const socket = dgram.createSocket("udp4");
    const send = (): void => {
      for (const instance of names) {
        const r = dnssd.advertisedRecords({ ...ad, instance, port: 9999, host: "neighbour.local." }, 120);
        socket.send(dnssd.respond(0, [r.srv, r.txt]), port, "127.0.0.1", () => undefined);
      }
    };
    const timer = setInterval(send, 15);
    return () => {
      clearInterval(timer);
      socket.close();
    };
  }

  test("a free name is kept", async () => {
    const advert = await DnssdAdvertiser.start(options(await freePort(), { interval: 30 }));
    try {
      assert.equal(advert.advertised.instance, "Living room shelf");
    } finally {
      await advert.stop();
    }
  });

  test("a name another answers for becomes `Name (2)`", async () => {
    const port = await freePort();
    const stop = await neighbour(port, ["Living room shelf"]);
    const advert = await DnssdAdvertiser.start(options(port, { interval: 40 }));
    stop();
    try {
      assert.equal(advert.advertised.instance, "Living room shelf (2)");
    } finally {
      await advert.stop();
    }
  });

  test("and the next one, when that is taken too", async () => {
    const port = await freePort();
    const stop = await neighbour(port, ["Living room shelf", "Living room shelf (2)"]);
    const advert = await DnssdAdvertiser.start(options(port, { interval: 40 }));
    stop();
    try {
      assert.equal(advert.advertised.instance, "Living room shelf (3)");
    } finally {
      await advert.stop();
    }
  });

  test("it gives up after `renames` names, and says so", async () => {
    const port = await freePort();
    const stop = await neighbour(port, ["Living room shelf", "Living room shelf (2)"]);
    try {
      await assert.rejects(DnssdAdvertiser.start(options(port, { interval: 40, renames: 1 })), /name is taken/);
    } finally {
      stop();
    }
  });

  test("`probe: false` announces at once, whoever holds the name", async () => {
    const port = await freePort();
    const stop = await neighbour(port, ["Living room shelf"]);
    const advert = await DnssdAdvertiser.start({ ...options(port, { interval: 40 }), probe: false });
    stop();
    try {
      assert.equal(advert.advertised.instance, "Living room shelf");
    } finally {
      await advert.stop();
    }
  });
});
