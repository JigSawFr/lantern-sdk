/**
 * What multicast DNS needs of the host (RFC 6762): the interfaces IPv6 link-local
 * multicast goes through, and a UDP socket on one family. `ipVersion` is
 * `"all"` (the default: a host with no IPv6 stack goes on with IPv4), `"v4"` or
 * `"v6"` (a host with no IPv6 stack is an error).
 */

import * as dgram from "node:dgram";
import { networkInterfaces } from "node:os";
import type { IpVersion } from "../dnssd.ts";

/** A network interface of the host with an IPv6 link-local address: where `ff02::fb` goes (`eth0`, with that address). */
export interface Zone {
  name: string;
  address: string;
}

/** The interfaces that are up, not loopback, and have an IPv6 link-local address. */
export function linkLocalZones(): Zone[] {
  const zones: Zone[] = [];
  for (const [name, list] of Object.entries(networkInterfaces())) {
    for (const entry of list ?? []) {
      if (entry.family === "IPv6" && !entry.internal && /^fe[89ab][0-9a-f]:/i.test(entry.address))
        zones.push({ name, address: entry.address });
    }
  }
  return zones;
}

/** Whether a group is IPv6 link-local multicast (`ff02::…`), which a zone must go with. */
export function isLinkLocalGroup(group: string): boolean {
  return /^ff02:/i.test(group) && !group.includes("%");
}

/** The versions `ipVersion` asks for. */
export function families(ipVersion: IpVersion): ("v4" | "v6")[] {
  if (ipVersion !== "all" && ipVersion !== "v4" && ipVersion !== "v6")
    throw new RangeError(`ipVersion is "all", "v4" or "v6", not ${String(ipVersion)}`);
  return ipVersion === "all" ? ["v4", "v6"] : [ipVersion];
}

/**
 * A socket bound on `host` and `port`, for `family`. A host with no IPv6 stack
 * (the bind or the socket fails with EAFNOSUPPORT, EADDRNOTAVAIL, EPROTONOSUPPORT or
 * EINVAL) gives undefined for `"v6"` when `optional`, so IPv4 alone goes on.
 */
export async function openSocket(
  family: "v4" | "v6",
  host: string | undefined,
  port: number,
  options: { reuseAddr?: boolean; optional?: boolean } = {},
): Promise<dgram.Socket | undefined> {
  const socket = dgram.createSocket({
    type: family === "v4" ? "udp4" : "udp6",
    reuseAddr: options.reuseAddr ?? false,
    ipv6Only: family === "v6",
  });
  try {
    await new Promise<void>((resolve, reject) => {
      socket.once("error", reject);
      socket.bind(port, host, () => {
        socket.off("error", reject);
        // A later error (a route that goes away) is a datagram lost, not a crash
        socket.on("error", () => undefined);
        resolve();
      });
    });
  } catch (error) {
    socket.close();
    if (family === "v6" && options.optional === true && missingStack(error)) return undefined;
    throw error;
  }
  return socket;
}

/** Whether `error` says the host has no IPv6 (or none there). */
export function missingStack(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return (
    code === "EAFNOSUPPORT" ||
    code === "EADDRNOTAVAIL" ||
    code === "EPROTONOSUPPORT" ||
    code === "EINVAL" ||
    code === "ENOTSUP"
  );
}

/** Sends `message` to `port` of `group`; an IPv6 link-local group goes out of each interface in `zones` (`ff02::fb%eth0`). */
export async function sendTo(
  socket: dgram.Socket,
  message: Uint8Array,
  port: number,
  group: string,
  zones: readonly Zone[] = [],
): Promise<void> {
  const targets = isLinkLocalGroup(group) && zones.length > 0 ? zones.map((z) => `${group}%${z.name}`) : [group];
  const results = await Promise.allSettled(
    targets.map(
      (target) =>
        new Promise<void>((resolve, reject) => socket.send(message, port, target, (e) => (e ? reject(e) : resolve()))),
    ),
  );
  const failed = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
  // One interface that cannot send is not the question lost
  if (failed.length === results.length && failed[0] !== undefined) throw failed[0].reason;
}
