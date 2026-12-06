import { SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import { Gone, SlowDown } from "../errors.ts";
import type { PairingCode, PairingToken } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import type { ServerRecord, ServerStore } from "../pinning.ts";
import { DeviceKey } from "../signatures.ts";
import type { Call, ClientOptions } from "./client_common.ts";
import { ClientTitles } from "./client_titles.ts";
import { checkPairingCode, invitationLink, Pairing } from "./pairing.ts";
import { DeviceSigner } from "./transport.ts";

/** Pairing (SPEC.md § 5.2 to § 5.5). */
export abstract class ClientPairing extends ClientTitles {
  // Pairing (SPEC.md § 5.2 to § 5.5).

  /**
   * Asks to pair: makes a device key (`key: true`, a new one; a DeviceKey given;
   * or false for a bearer-only token), sends it with the device's name, the
   * scopes asked for and an invitation's code when there is one, and gives what
   * the device shows. The key of the server's connection is pinned from then on
   * when no CA vouched for it.
   */
  async pair(
    device: string,
    scopes: readonly string[],
    options: { key?: DeviceKey | boolean; invitation?: string } = {},
  ): Promise<Pairing> {
    if (this.hello === undefined) await this.handshake();
    if (!device.trim() || utf8Length(device) > 512)
      throw new RangeError("device is the device's name, 512 bytes at most");
    if (scopes.length === 0) throw new RangeError("ask for one scope at least");
    const want = options.key ?? true;
    const key =
      want === true ? await DeviceKey.generate({ extractable: this.extractable }) : want === false ? undefined : want;
    const body: Record<string, unknown> = { schema: SCHEMA, device, scopes: [...new Set(scopes)] };
    if (key !== undefined) body["key"] = key.document();
    if (options.invitation !== undefined) body["invitation"] = options.invitation;
    const doc = await this.send<PairingCode>({
      method: "POST",
      path: "/pairing",
      what: "pairing",
      body,
      anonymous: true,
      read: models.readPairingCode,
    });
    checkPairingCode(doc, this.root);
    const spki = this.lastSpki;
    if (spki !== undefined) this.transport.pinSeen?.(spki);
    return new Pairing(doc, key, spki, this.onOrigin(doc.poll, "pairing poll"));
  }

  /** One poll: the token's document once approved (the client then uses it), undefined while waiting; Gone when refused, expired or collected. */
  async pollPairing(pairing: Pairing): Promise<PairingToken | undefined> {
    const signer = pairing.key !== undefined ? new DeviceSigner(pairing.key, () => this.now()) : undefined;
    const call: Call<PairingToken | undefined> = {
      method: "GET",
      what: "pairing poll",
      url: this.onOrigin(pairing.pollUrl, "pairing poll"),
      read: models.readPairingToken,
      emptyStatuses: [202],
      empty: () => undefined,
      anonymous: true,
    };
    if (signer !== undefined) call.signer = signer;
    const token = await this.send(call);
    if (token !== undefined) this.setToken(token.token, token.bound !== false ? pairing.key : undefined);
    return token;
  }

  /**
   * Polls every `interval` until the user approves (or refuses: Gone), within the
   * code's life; then keeps the server in `store` and gives its record. A 429
   * slows the polls down (RFC 8628 § 3.5).
   */
  async waitForPairing(
    pairing: Pairing,
    options: { store?: ServerStore; sleep?: (seconds: number) => Promise<void> } = {},
  ): Promise<ServerRecord> {
    const sleep = options.sleep ?? ((s: number) => new Promise<void>((r) => setTimeout(r, s * 1000)));
    let interval = pairing.interval;
    for (;;) {
      if (pairing.expired) throw new Gone(410);
      let token: PairingToken | undefined;
      try {
        token = await this.pollPairing(pairing);
      } catch (e) {
        if (!(e instanceof SlowDown)) throw e;
        interval = Math.max(interval + 5, e.retryAfter ?? 0);
      }
      if (token !== undefined) {
        const hello = await this.handshake();
        const record: ServerRecord = {
          uid: hello.uid,
          url: this.serverUrl(),
          token: token.token,
          name: hello.name,
          scopes: [...token.scopes],
          bound: token.bound !== false && pairing.key !== undefined,
          paired: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        };
        if (pairing.spki !== undefined) record.spki = pairing.spki;
        if (pairing.key !== undefined && token.bound !== false && pairing.key.extractable)
          record.key = await pairing.key.seedBase64();
        if (token.rating_cap !== undefined) record.rating_cap = { ...token.rating_cap } as never;
        await options.store?.save(record);
        return record;
      }
      await sleep(interval);
    }
  }

  /**
   * Redeems an invitation's link (SPEC.md § 5.5): the key it names is pinned
   * without asking the user, and the pairing is approved at once.
   */
  static async fromInvitation<C extends ClientPairing>(
    this: new (
      url: string,
      options?: ClientOptions,
    ) => C,
    link: string,
    device: string,
    scopes: readonly string[],
    options: ClientOptions & { store?: ServerStore } = {},
  ): Promise<[C, ServerRecord]> {
    const found = invitationLink(link);
    const { store, ...rest } = options;
    const client = new this(
      found.url,
      found.spki !== undefined && rest.transport === undefined ? { ...rest, pin: found.spki } : rest,
    );
    const pairing = await client.pair(device, scopes, { invitation: found.code });
    const record = await client.waitForPairing(pairing, {
      ...(store !== undefined ? { store } : {}),
      sleep: (s) => new Promise((r) => setTimeout(r, Math.min(s, 1) * 1000)),
    });
    return [client, record];
  }
}
