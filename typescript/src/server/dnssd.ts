/**
 * DNS-SD on the server's side (RFC 6763, SPEC.md § 4.1 and § 19.5): a
 * responder of multicast DNS (RFC 6762) that advertises a service, with no
 * dependency.
 *
 *     const advert = await advertiseDnssd(app, { httpsPort: 443 });
 *     …
 *     await advert.stop();
 *
 * It answers on IPv4 and on IPv6 (`ipVersion`: `"all"` by default, which goes
 * on with IPv4 alone on a host with no IPv6 stack; `"v4"`; `"v6"`), with every
 * address of the device that is on a local network (or the `addresses` given),
 * so that a dual-stack server is found on both families. It announces itself
 * when it starts and says goodbye when it stops (RFC 6762 § 8.3, § 10.1), and
 * answers a question on the group, a question that wants a unicast answer
 * (§ 5.4) and a question from a port that is not 5353 (§ 6.7). It does not
 * probe for a name taken by another (§ 8.1), nor keep the answers a querier
 * knows already (§ 7.1): an instance's label is the app's own name, which a
 * device shares with no other of its kind.
 */

import type * as dgram from "node:dgram";
import { networkInterfaces, hostname as osHostname } from "node:os";
import {
  type Advertised,
  advertisedRecords,
  answerTo,
  type IpVersion,
  MDNS_ADDRESS,
  MDNS_ADDRESS6,
  MDNS_PORT,
  readQuery,
  respond,
  SERVER_SERVICE,
  takes,
} from "../dnssd.ts";
import { clip } from "../limits.ts";
import { families, linkLocalZones, openSocket, sendTo, type Zone } from "../node/multicast.ts";
import type { LanternApp } from "./app.ts";
import { isLocalAddress } from "./discovery.ts";

/** What an advertisement takes. */
export interface DnssdOptions {
  /** The service type: `_lantern._tcp.local.` or `_lantern-peer._tcp.local.`. */
  service: string;
  /** The instance's name, as people read it. */
  name: string;
  port: number;
  /** The TXT pairs. */
  txt: Record<string, string>;
  /** The addresses to advertise, IPv4 and IPv6 alike (a zone is dropped); by default, the device's on local networks. */
  addresses?: readonly string[];
  /** `"all"` (the default), `"v4"` or `"v6"`. */
  ipVersion?: IpVersion;
  /** The host's name; by default the device's own. */
  hostname?: string;
  /** How long an answer is good for, in seconds (120). */
  ttl?: number;
  /** Where to listen (RFC 6762's 5353, `0.0.0.0` and `::`), and the groups; a test moves them. */
  mdnsPort?: number;
  host?: string;
  host6?: string;
  address?: string;
  address6?: string;
  /** Join the groups, announce and say goodbye (the default); `false` answers what comes to the socket, and nothing else. */
  multicast?: boolean;
}

/** An instance's label (at most 63 bytes): the name, with what is neither a letter, a digit, a space nor a hyphen written `-`. */
export function instanceLabel(name: string, fallback: string): string {
  const label = clip(name.replace(/[^\p{L}\p{N} -]/gu, "-"), 63).trim();
  return label === "" ? fallback : label;
}

function hostLabel(name: string): string {
  const mapped = (name.split(".")[0] ?? "").replace(/[^A-Za-z0-9-]/g, "-");
  // Hyphens trimmed by hand: a regular expression on a name of the device's own is no need
  let start = 0;
  let end = mapped.length;
  while (start < end && mapped[start] === "-") start++;
  while (end > start && mapped[end - 1] === "-") end--;
  const label = clip(mapped.slice(start, end), 63);
  return label === "" ? "lantern" : label;
}

/** The addresses of the device a service is advertised at: those on local networks, not loopback, that `ipVersion` takes. */
export function localAddresses(ipVersion: IpVersion = "all"): string[] {
  const out = new Set<string>();
  for (const list of Object.values(networkInterfaces())) {
    for (const entry of list ?? []) {
      if (!entry.internal && isLocalAddress(entry.address) && takes(ipVersion, entry.address)) out.add(entry.address);
    }
  }
  return [...out];
}

/** A responder advertising one service instance. */
export class DnssdAdvertiser {
  readonly advertised: Advertised;
  readonly ipVersion: IpVersion;
  readonly #sockets: { family: "v4" | "v6"; socket: dgram.Socket }[];
  readonly #zones: Zone[];
  readonly #ttl: number;
  readonly #mdnsPort: number;
  readonly #groups: { v4: string; v6: string };
  readonly #multicast: boolean;
  #timer: NodeJS.Timeout | undefined;
  #stopped = false;

  private constructor(
    advertised: Advertised,
    ipVersion: IpVersion,
    sockets: { family: "v4" | "v6"; socket: dgram.Socket }[],
    options: DnssdOptions,
  ) {
    this.advertised = advertised;
    this.ipVersion = ipVersion;
    this.#sockets = sockets;
    this.#zones = linkLocalZones();
    this.#ttl = options.ttl ?? 120;
    this.#mdnsPort = options.mdnsPort ?? MDNS_PORT;
    this.#groups = { v4: options.address ?? MDNS_ADDRESS, v6: options.address6 ?? MDNS_ADDRESS6 };
    this.#multicast = options.multicast ?? true;
  }

  /** The families it listens on: IPv4 alone on a host with no IPv6 stack, when `ipVersion` is `"all"`. */
  get families(): ("v4" | "v6")[] {
    return this.#sockets.map((s) => s.family);
  }

  static async start(options: DnssdOptions): Promise<DnssdAdvertiser> {
    const ipVersion = options.ipVersion ?? "all";
    const addresses = (options.addresses ?? localAddresses(ipVersion)).filter((a) => takes(ipVersion, a));
    const advertised: Advertised = {
      service: options.service,
      instance: instanceLabel(options.name, "Lantern"),
      host: `${hostLabel(options.hostname ?? osHostname())}.local.`,
      port: options.port,
      txt: options.txt,
      addresses,
    };
    // Checks what it will write before any socket is opened
    advertisedRecords(advertised, 0);
    const multicast = options.multicast ?? true;
    const port = options.mdnsPort ?? MDNS_PORT;
    const opened: { family: "v4" | "v6"; socket: dgram.Socket }[] = [];
    try {
      for (const family of families(ipVersion)) {
        const host = family === "v4" ? (options.host ?? "0.0.0.0") : (options.host6 ?? "::");
        const socket = await openSocket(family, host, port, { reuseAddr: true, optional: ipVersion === "all" });
        if (socket !== undefined) opened.push({ family, socket });
      }
    } catch (error) {
      for (const { socket } of opened) socket.close();
      throw error;
    }
    const advertiser = new DnssdAdvertiser(advertised, ipVersion, opened, options);
    if (multicast) advertiser.#join();
    for (const { socket } of opened) socket.on("message", (data, remote) => advertiser.#answer(socket, data, remote));
    if (multicast) await advertiser.#announce();
    return advertiser;
  }

  #join(): void {
    for (const { family, socket } of this.#sockets) {
      try {
        socket.setMulticastTTL(255);
        socket.setMulticastLoopback(true);
        if (family === "v4") socket.addMembership(this.#groups.v4);
        else if (this.#zones.length === 0) socket.addMembership(this.#groups.v6);
        else for (const z of this.#zones) socket.addMembership(this.#groups.v6, `${z.address}%${z.name}`);
      } catch {
        // An interface that takes no group is not the others lost
      }
    }
  }

  #send(socket: dgram.Socket, family: "v4" | "v6", message: Uint8Array, zones?: readonly Zone[]): Promise<void> {
    return sendTo(socket, message, this.#mdnsPort, this.#groups[family], zones ?? this.#zones).catch(() => undefined);
  }

  #answer(socket: dgram.Socket, data: Buffer, remote: dgram.RemoteInfo): void {
    if (this.#stopped) return;
    const query = readQuery(new Uint8Array(data));
    if (query === undefined) return;
    const legacy = remote.port !== this.#mdnsPort;
    const ttl = legacy ? Math.min(this.#ttl, 10) : this.#ttl;
    const seen = new Set<string>();
    const records: number[][] = [];
    let unicast = legacy;
    for (const q of query.questions) {
      const answers = answerTo(this.advertised, q, ttl);
      if (answers.length > 0 && q.unicast) unicast = true;
      for (const r of answers) {
        const id = r.join(",");
        if (!seen.has(id)) {
          seen.add(id);
          records.push(r);
        }
      }
    }
    if (records.length === 0) return;
    if (unicast) {
      // A legacy unicast answer repeats the question and the query's ID (RFC 6762 § 6.7)
      const message = legacy ? respond(query.id, records, query.section) : respond(0, records);
      socket.send(message, remote.port, remote.address, () => undefined);
      return;
    }
    const family = this.#sockets.find((s) => s.socket === socket)?.family ?? "v4";
    const zone = remote.address.split("%")[1];
    const zones = zone === undefined ? undefined : this.#zones.filter((z) => z.name === zone);
    void this.#send(socket, family, respond(0, records), zones);
  }

  /** The unsolicited answer of RFC 6762 § 8.3 (or its goodbye, `ttl` 0, § 10.1) on every socket. */
  async #unsolicited(ttl: number): Promise<void> {
    const r = advertisedRecords(this.advertised, ttl);
    const message = respond(0, [r.ptr, r.srv, r.txt, ...r.a, ...r.aaaa]);
    await Promise.all(this.#sockets.map(({ socket, family }) => this.#send(socket, family, message)));
  }

  async #announce(): Promise<void> {
    await this.#unsolicited(this.#ttl);
    // Twice, a second apart (§ 8.3), for a network that loses a datagram
    this.#timer = setTimeout(() => void this.#unsolicited(this.#ttl), 1000);
    this.#timer.unref();
  }

  /** Says goodbye (when it announced itself) and closes its sockets. */
  async stop(): Promise<void> {
    if (this.#stopped) return;
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    if (this.#multicast) await this.#unsolicited(0);
    this.#stopped = true;
    await Promise.all(this.#sockets.map(({ socket }) => new Promise<void>((resolve) => socket.close(() => resolve()))));
  }
}

/**
 * Advertises a server as `_lantern._tcp` (L-4.1-4): the TXT keys `uid`, `path`
 * and `v`, at the addresses of the device on local networks, IPv4 and IPv6, or
 * at `addresses`.
 */
export function advertiseDnssd(
  app: LanternApp,
  options: Omit<DnssdOptions, "service" | "name" | "port" | "txt"> & { httpsPort: number },
): Promise<DnssdAdvertiser> {
  const { httpsPort, ...rest } = options;
  return DnssdAdvertiser.start({
    ...rest,
    service: SERVER_SERVICE,
    name: app.name,
    port: httpsPort,
    txt: { uid: app.uid, path: app.base, v: "1" },
  });
}
