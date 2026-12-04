/**
 * DNS-SD over IPv6 (SPEC.md § 4.1, § 19.5). Multicast cannot be tested in CI
 * (no second host, and often no IPv6 stack): what is tested here is the logic
 * (addresses, zones, versions, the fallback to IPv4), the responder's answers
 * read back by the client's own reading, and both over loopback, on IPv4 and,
 * where the host has it, on IPv6.
 */

import assert from "node:assert/strict";
import * as dgram from "node:dgram";
import { describe, test } from "node:test";
import { discovery, dnssd, peers } from "../../src/index.ts";
import { browseDnssd, browseDnssdPeers } from "../../src/node/index.ts";
import { openSocket } from "../../src/node/multicast.ts";
import { advertiseDnssd, DnssdAdvertiser, instanceLabel, localAddresses, PeerServer } from "../../src/server/index.ts";
import { makeLantern } from "../demo.ts";

const UID = "6f1c2a8e-0000-4000-8000-000000000001";
const V4 = "192.0.2.10";
const V6 = "2001:db8::10";
const LINK = "fe80::1";

/** What a server of this host's name says of itself. */
function server(addresses: string[]): dnssd.Advertised {
  return {
    service: dnssd.SERVER_SERVICE,
    instance: "Living room shelf",
    host: "shelf.local.",
    port: 8443,
    txt: { uid: UID, path: "/api/lantern", v: "1" },
    addresses,
  };
}

/** The answer a responder gives to the question of a client, as the client reads it. */
function asked(ad: dnssd.Advertised, service = ad.service, type = dnssd.PTR): Uint8Array {
  const query = dnssd.readQuery(dnssd.question(service, type));
  assert.ok(query);
  const records = query.questions.flatMap((q) => dnssd.answerTo(ad, q));
  return dnssd.respond(0, records);
}

const hasV6 = await openSocket("v6", "::1", 0).then(
  (s) => {
    s?.close();
    return true;
  },
  () => false,
);

describe("an address in a URL (RFC 6874)", () => {
  test("IPv6 in brackets, a zone as %25", () => {
    assert.equal(discovery.urlHost("192.0.2.10"), "192.0.2.10");
    assert.equal(discovery.urlHost("2001:db8::10"), "[2001:db8::10]");
    assert.equal(discovery.urlHost("fe80::1%eth0"), "[fe80::1%25eth0]");
    assert.equal(discovery.urlHost("fe80::1%en 0"), "[fe80::1%25en%200]");
  });

  test("what a server, a reply and a peer give as `url`", () => {
    const txt = new Map([
      ["uid", new TextEncoder().encode(UID)],
      ["path", new TextEncoder().encode("/api/lantern")],
      ["v", new TextEncoder().encode("1")],
    ]);
    assert.equal(dnssd.fromTxt("fe80::1%eth0", 8443, txt, "Shelf")?.url, "https://[fe80::1%25eth0]:8443/");
    assert.equal(dnssd.fromTxt("fe80::1%eth0", 443, txt, "Shelf")?.url, "https://[fe80::1%25eth0]/");
    assert.equal(peers.peerUrl("fe80::2%3", 9000, "/p", false), "http://[fe80::2%253]:9000/p");
    assert.equal(peers.peerUrl("fe80::2%3", 9000, "/p/", true), "https://[fe80::2%253]:9000/p");
  });
});

describe("the addresses of an advertisement", () => {
  test("packed, IPv4 and IPv6, a zone dropped", () => {
    assert.deepEqual([...dnssd.packAddress(V4)], [192, 0, 2, 10]);
    assert.deepEqual([...dnssd.packAddress(V6)], [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10]);
    assert.deepEqual(dnssd.packAddress("fe80::1%eth0"), dnssd.packAddress("fe80::1"));
    assert.deepEqual([...dnssd.packAddress("::")], new Array(16).fill(0));
    assert.deepEqual([...dnssd.packAddress("::1")], [...new Array(15).fill(0), 1]);
    assert.deepEqual([...dnssd.packAddress("::ffff:192.0.2.1").subarray(10)], [0xff, 0xff, 192, 0, 2, 1]);
    assert.equal(dnssd.ipv6(dnssd.packAddress("2001:0db8:0:0:0:0:0:10")), V6);
  });

  test("what is not an address is a RangeError", () => {
    for (const bad of [
      "not an address",
      "",
      "192.0.2",
      "256.0.0.1",
      "1:2:3",
      "1::2::3",
      "12345::",
      "::g",
      "1:2:3:4:5:6:7:8:9",
    ])
      assert.throws(() => dnssd.packAddress(bad), RangeError, bad);
  });
});

describe("what a responder answers, as a client reads it", () => {
  test("a dual-stack server is found on both families, once for each address", () => {
    const seen = new dnssd.Browse(dnssd.SERVER_SERVICE);
    seen.add(asked(server([V4, V6])), "192.168.1.20");
    assert.deepEqual(
      seen.servers().map((s) => [s.address, s.url]),
      [
        [V4, "https://192.0.2.10:8443/"],
        [V6, "https://[2001:db8::10]:8443/"],
      ],
    );
    assert.deepEqual(new Set(seen.servers().map((s) => s.uid)), new Set([UID]));
    assert.equal(seen.servers()[0]?.name, "Living room shelf");
  });

  test("ipVersion says which addresses count", () => {
    const answer = asked(server([V4, V6]));
    const read = (ipVersion: dnssd.IpVersion): string[] => {
      const seen = new dnssd.Browse(dnssd.SERVER_SERVICE, ipVersion);
      seen.add(answer, "192.168.1.20");
      return seen.servers().map((s) => s.address);
    };
    assert.deepEqual(read("all"), [V4, V6]);
    assert.deepEqual(read("v4"), [V4]);
    assert.deepEqual(read("v6"), [V6]);
  });

  test("a link-local address comes with the zone of the address the answer came from", () => {
    const seen = new dnssd.Browse(dnssd.SERVER_SERVICE);
    seen.add(asked(server([LINK, V6])), "fe80::dead:beef%eth0");
    assert.deepEqual(
      seen.servers().map((s) => [s.address, s.url]),
      [
        ["fe80::1%eth0", "https://[fe80::1%25eth0]:8443/"],
        [V6, "https://[2001:db8::10]:8443/"],
      ],
    );
    // With no zone to give, the address stays as the record says
    const plain = new dnssd.Browse(dnssd.SERVER_SERVICE);
    plain.add(asked(server([LINK])), "fe80::dead:beef");
    assert.equal(plain.servers()[0]?.address, LINK);
  });

  test("with no address of its own, the one the answer came from stands for it, if its version counts", () => {
    const records = dnssd.advertisedRecords(server([]), 120);
    const answer = dnssd.respond(0, [records.ptr, records.srv, records.txt]);
    const v6 = new dnssd.Browse(dnssd.SERVER_SERVICE, "v6");
    v6.add(answer, "192.168.1.20");
    assert.deepEqual(v6.servers(), []);
    v6.add(answer, "fe80::7%eth0");
    assert.deepEqual(
      v6.servers().map((s) => s.address),
      ["fe80::7%eth0"],
    );
  });

  test("a peer is found on each of its addresses", () => {
    const ad: dnssd.Advertised = {
      service: dnssd.PEER_SERVICE,
      instance: "Den console",
      host: "den.local.",
      port: 47116,
      txt: { servers: UID, path: "/peer", v: "1", tls: "1" },
      addresses: ["192.168.1.30", "fd00::30"],
    };
    const seen = new dnssd.Browse(dnssd.PEER_SERVICE);
    seen.add(asked(ad), "192.168.1.30");
    assert.deepEqual(
      seen.peers().map((p) => p.url),
      ["https://192.168.1.30:47116/peer", "https://[fd00::30]:47116/peer"],
    );
  });

  test("an instance, a host and a service are asked as RFC 6763 has it", () => {
    const ad = server([V4, V6]);
    const answer = (name: string, type: number): number => {
      const query = dnssd.readQuery(dnssd.question(name, type));
      return query?.questions.flatMap((q) => dnssd.answerTo(ad, q)).length ?? -1;
    };
    assert.equal(answer("_lantern._tcp.local.", dnssd.PTR), 5); // PTR, SRV, TXT, A, AAAA
    assert.equal(answer("Living room shelf._lantern._tcp.local.", dnssd.ANY), 4); // SRV, TXT and the addresses
    assert.equal(answer("shelf.local.", 28), 1); // AAAA
    assert.equal(answer("shelf.local.", 1), 1); // A
    assert.equal(answer("shelf.local.", dnssd.ANY), 2);
    assert.equal(answer("another.local.", dnssd.ANY), 0);
    assert.equal(answer("_lantern-peer._tcp.local.", dnssd.PTR), 0);
    assert.equal(answer("SHELF.LOCAL.", 1), 1); // DNS names are not case-sensitive
  });

  test("a goodbye says TTL 0, and what is written must fit", () => {
    const records = dnssd.advertisedRecords(server([V4]), 0);
    const seen = new dnssd.Browse(dnssd.SERVER_SERVICE);
    seen.add(dnssd.respond(0, [records.ptr, records.srv, records.txt, ...records.a]), "192.168.1.20");
    assert.deepEqual(seen.servers(), []);
    assert.throws(() => dnssd.advertisedRecords({ ...server([V4]), instance: "x".repeat(64) }, 1), RangeError);
    assert.throws(() => dnssd.advertisedRecords({ ...server([V4]), txt: { k: "v".repeat(255) } }, 1), RangeError);
    assert.throws(() => dnssd.advertisedRecords(server(["nope"]), 1), RangeError);
  });

  test("a query that is not one, or is cut, is no question", () => {
    assert.equal(dnssd.readQuery(asked(server([V4]))), undefined); // a response
    assert.equal(dnssd.readQuery(Uint8Array.of(1, 2, 3)), undefined);
    const whole = dnssd.question("_lantern._tcp.local.", dnssd.PTR);
    for (let cut = 0; cut < whole.length; cut++) assert.doesNotThrow(() => dnssd.readQuery(whole.subarray(0, cut)));
  });
});

describe("the label of an instance", () => {
  test("letters, digits, spaces and hyphens, at most 63 bytes", () => {
    assert.equal(instanceLabel("Lea's Switch", "Lantern"), "Lea-s Switch");
    assert.equal(instanceLabel("Salon é", "Lantern"), "Salon é");
    assert.equal(instanceLabel("", "Lantern"), "Lantern");
    assert.ok(new TextEncoder().encode(instanceLabel("é".repeat(60), "Lantern")).length <= 63);
  });
});

describe("a browse over IPv4 and IPv6", () => {
  test("ipVersion is checked", async () => {
    await assert.rejects(browseDnssd({ ipVersion: "v5" as never, timeout: 0.1 }), RangeError);
  });

  test("a host with no IPv6 stack goes on with IPv4 on `all`, and fails on `v6`", { skip: hasV6 }, async () => {
    const found = await browseDnssd({ address: "127.0.0.1", port: 1, timeout: 0.1 });
    assert.deepEqual(found, []);
    await assert.rejects(browseDnssd({ ipVersion: "v6", port: 1, timeout: 0.1 }));
  });
});

describe("an advertisement, found over loopback", () => {
  /** A free UDP port: bound, and let go. */
  async function freePort(): Promise<number> {
    const socket = await openSocket("v4", "127.0.0.1", 0);
    const port = socket?.address().port ?? 0;
    socket?.close();
    return port;
  }

  const loopback = { host: "127.0.0.1", host6: "::1", multicast: false } as const;

  test("a server, over IPv4, with both families of addresses", async () => {
    const app = await makeLantern();
    const port = await freePort();
    const advert = await advertiseDnssd(app, {
      httpsPort: 8443,
      addresses: [V4, V6],
      mdnsPort: port,
      ...loopback,
    });
    try {
      // On a host with no IPv6 stack, `all` goes on with IPv4 alone
      assert.deepEqual(advert.families, hasV6 ? ["v4", "v6"] : ["v4"]);
      assert.deepEqual(advert.advertised.addresses, [V4, V6]);
      const options = { address: "127.0.0.1", port, timeout: 0.4 };
      const both = await browseDnssd({ ...options, ipVersion: "v4" });
      // `v4` keeps the IPv4 addresses of the answer
      assert.deepEqual(
        both.map((s) => [s.uid, s.address, s.port, s.base, s.versions]),
        [[app.uid, V4, 8443, app.base, [1]]],
      );
      const all = await browseDnssd({ ...options, ipVersion: "all" });
      assert.deepEqual(
        all.map((s) => s.address),
        [V4, V6],
      );
    } finally {
      await advert.stop();
    }
  });

  test("a peer, with the TXT keys of § 19.5", async () => {
    const peer = new PeerServer({ files: new Map(), keys: { [UID]: new Uint8Array(32) }, name: "Den console" });
    assert.throws(() => peer.advertiseDnssd(), RangeError); // not listening
    const listening = await peer.listen();
    const port = await freePort();
    const advert = await peer.advertiseDnssd({
      addresses: ["127.0.0.1"],
      ipVersion: "v4",
      mdnsPort: port,
      ...loopback,
    });
    try {
      const found = await browseDnssdPeers({
        address: "127.0.0.1",
        port,
        timeout: 0.4,
        ipVersion: "v4",
        server: UID,
      });
      assert.equal(found.length, 1);
      assert.equal(found[0]?.name, "Den console");
      assert.equal(found[0]?.port, listening.port);
      assert.equal(found[0]?.tls, false);
      assert.deepEqual(found[0]?.servers, [UID]);
      assert.equal(found[0]?.url, `http://127.0.0.1:${listening.port}/lantern`);
    } finally {
      await advert.stop();
      await listening.close();
    }
  });

  test("`v4` advertises no IPv6 address, and the label and the addresses are what it says", async () => {
    const port = await freePort();
    const advert = await DnssdAdvertiser.start({
      service: dnssd.SERVER_SERVICE,
      name: "Living room shelf",
      port: 8443,
      txt: { uid: UID, path: "/api/lantern", v: "1" },
      addresses: [V4, V6],
      ipVersion: "v4",
      mdnsPort: port,
      ...loopback,
    });
    try {
      assert.deepEqual(advert.advertised.addresses, [V4]);
      assert.equal(advert.advertised.instance, "Living room shelf");
    } finally {
      await advert.stop();
    }
  });

  test("a question from a port of its own is a legacy unicast one: answered to the sender, with its ID and the question, a short TTL (RFC 6762 § 6.7)", async () => {
    const port = await freePort();
    const advert = await DnssdAdvertiser.start({
      service: dnssd.SERVER_SERVICE,
      name: "Living room shelf",
      port: 8443,
      txt: { uid: UID, path: "/api/lantern", v: "1" },
      addresses: [V4],
      ipVersion: "v4",
      mdnsPort: port,
      ...loopback,
    });
    const client = dgram.createSocket("udp4");
    try {
      const reply = new Promise<Buffer>((resolve) => client.once("message", resolve));
      client.send(dnssd.question(dnssd.SERVER_SERVICE, dnssd.PTR, 7), port, "127.0.0.1");
      const message = await reply;
      assert.equal(message.readUInt16BE(0), 7); // the query's ID
      assert.equal(message.readUInt16BE(4), 1); // the question, repeated
      const records = dnssd.readMessage(new Uint8Array(message));
      assert.ok(records && records.length >= 4);
      assert.ok(records.every((r) => r.ttl <= 10));
      // A question for something else, and noise, get nothing
      const silent = new Promise<boolean>((resolve) => {
        client.once("message", () => resolve(false));
        setTimeout(() => resolve(true), 200);
      });
      client.send(dnssd.question("_other._tcp.local.", dnssd.PTR), port, "127.0.0.1");
      client.send(Uint8Array.of(1, 2, 3), port, "127.0.0.1");
      assert.equal(await silent, true);
    } finally {
      client.close();
      await advert.stop();
    }
  });

  test("a server on IPv6 loopback, where the host has IPv6", { skip: !hasV6 }, async () => {
    const app = await makeLantern();
    const port = await freePort();
    const advert = await advertiseDnssd(app, {
      httpsPort: 8443,
      addresses: [V4, V6],
      ipVersion: "v6",
      mdnsPort: port,
      ...loopback,
    });
    try {
      assert.deepEqual(advert.families, ["v6"]);
      const found = await browseDnssd({ address6: "::1", port, timeout: 0.4, ipVersion: "v6" });
      assert.deepEqual(
        found.map((s) => [s.address, s.url]),
        [[V6, "https://[2001:db8::10]:8443/"]],
      );
    } finally {
      await advert.stop();
    }
  });

  test("the device's own addresses are those of local networks, none of loopback", () => {
    for (const a of localAddresses("all")) assert.ok(!a.startsWith("127.") && a !== "::1", a);
    for (const a of localAddresses("v6")) assert.ok(a.includes(":"), a);
    for (const a of localAddresses("v4")) assert.ok(!a.includes(":"), a);
  });
});
