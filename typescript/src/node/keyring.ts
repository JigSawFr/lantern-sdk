/**
 * A `ServerStore` in the system's keyring (SPEC.md § 5.4, L-5.4-5: a device key is kept where the system protects
 * keys, when it has such a place): the Keychain of macOS, the Credential Manager of Windows, the Secret Service of
 * Linux desktops, through the optional `@napi-rs/keyring` package (`npm install @napi-rs/keyring`; this library
 * does not depend on it).
 *
 *     import { KeyringServerStore } from "lantern-protocol/node";
 *     const store = await KeyringServerStore.open();        // service "lantern-protocol"
 *     const client = await LanternClient.pair(link, "My console", ["library"], { store });
 *
 * Each server is one entry (its record as JSON, token and device key included, `schema` 1); an entry of the same
 * service named `index` lists their uids, since a keyring cannot list its entries. The `schema` rule of the other
 * stores holds: an entry of a newer schema reads as absent and is never written over (NewerOnDisk), and the keys
 * this version does not know are kept when it writes again. A machine without a backend makes the keyring throw;
 * it is thrown from here as `StoreUnavailable`, and nothing falls back to a file silently.
 */

import { isObject, type JSONObject, LanternError, SCHEMA } from "../base.ts";
import { readServerRecord, type ServerRecord, type ServerStore } from "../pinning.ts";
import { NewerOnDisk } from "./index.ts";

export const KEYRING_SERVICE = "lantern-protocol";
const INDEX = "index";
const PREFIX = "server:";

/** The system has no keyring to keep the servers in (no backend, a locked or missing one, the package absent). */
export class StoreUnavailable extends LanternError {
  override name = "StoreUnavailable";
}

/** What this store needs of a keyring (a test gives a fake one). `deletePassword` is not an error when the entry is absent. */
export interface Keyring {
  getPassword(service: string, username: string): Promise<string | null | undefined>;
  setPassword(service: string, username: string, password: string): Promise<void>;
  deletePassword(service: string, username: string): Promise<void>;
}

interface NapiEntry {
  getPassword(): Promise<string | null>;
  setPassword(password: string): Promise<void>;
  deletePassword(): Promise<boolean>;
}
interface NapiModule {
  AsyncEntry: new (service: string, username: string) => NapiEntry;
}

/** The `@napi-rs/keyring` package as a `Keyring`; StoreUnavailable when it is not installed. */
export async function systemKeyring(): Promise<Keyring> {
  const name = "@napi-rs/keyring"; // a variable: the package is optional, the compiler must not look for it
  let mod: NapiModule;
  try {
    mod = (await import(name)) as NapiModule;
  } catch (e) {
    throw new StoreUnavailable("the keyring is not installed: npm install @napi-rs/keyring", { cause: e });
  }
  return {
    getPassword: (service, username) => new mod.AsyncEntry(service, username).getPassword(),
    setPassword: (service, username, password) => new mod.AsyncEntry(service, username).setPassword(password),
    async deletePassword(service, username) {
      await new mod.AsyncEntry(service, username).deletePassword();
    },
  };
}

/** The servers a client paired with, in the system's keyring. */
export class KeyringServerStore implements ServerStore {
  readonly service: string;
  readonly #keyring: Keyring;
  #queue: Promise<unknown> = Promise.resolve();

  /** `keyring`: the keyring to use; `service`: the name the entries are kept under. See `open()` for the system's. */
  constructor(keyring: Keyring, options: { service?: string } = {}) {
    this.#keyring = keyring;
    this.service = options.service ?? KEYRING_SERVICE;
  }

  /** A store in the system's keyring (`@napi-rs/keyring`); StoreUnavailable when there is none. */
  static async open(options: { service?: string } = {}): Promise<KeyringServerStore> {
    return new KeyringServerStore(await systemKeyring(), options);
  }

  async #read(name: string): Promise<JSONObject | undefined> {
    let text: string | null | undefined;
    try {
      text = await this.#keyring.getPassword(this.service, name);
    } catch (e) {
      throw new StoreUnavailable(`the keyring does not answer: ${(e as Error).message}`, { cause: e });
    }
    if (!text) return undefined;
    try {
      const doc: unknown = JSON.parse(text);
      return isObject(doc) ? (doc as JSONObject) : undefined;
    } catch {
      return undefined;
    }
  }

  /** The entry's document; undefined when it is absent, unreadable, or of a newer schema than this one. */
  async #get(name: string): Promise<JSONObject | undefined> {
    const doc = await this.#read(name);
    const schema = doc?.["schema"];
    return doc !== undefined &&
      typeof schema === "number" &&
      Number.isInteger(schema) &&
      schema >= 1 &&
      schema <= SCHEMA
      ? doc
      : undefined;
  }

  async #put(name: string, document: JSONObject): Promise<void> {
    const current = await this.#read(name);
    let out: JSONObject = { ...document };
    if (current !== undefined) {
      const schema = current["schema"];
      if (typeof schema === "number" && schema > SCHEMA)
        throw new NewerOnDisk(`keyring entry "${name}": schema ${schema}, newer than ${SCHEMA}: left as it is`);
      out = { ...Object.fromEntries(Object.entries(current).filter(([k]) => !(k in document))), ...document };
    }
    if (!("schema" in out)) out = { schema: SCHEMA, ...out };
    try {
      await this.#keyring.setPassword(this.service, name, JSON.stringify(out));
    } catch (e) {
      throw new StoreUnavailable(`the keyring refused the entry: ${(e as Error).message}`, { cause: e });
    }
  }

  async #uids(): Promise<string[]> {
    const uids = (await this.#get(INDEX))?.["uids"];
    return Array.isArray(uids) ? uids.filter((u): u is string => typeof u === "string") : [];
  }

  /** One write at a time: the index and the entries change together. */
  #serial<T>(work: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(work);
    this.#queue = run.catch(() => undefined);
    return run;
  }

  async server(uid: string): Promise<ServerRecord | undefined> {
    const record = readServerRecord((await this.#get(PREFIX + uid))?.["server"]);
    return record !== undefined && record.uid === uid ? record : undefined;
  }

  async servers(): Promise<ServerRecord[]> {
    const found: ServerRecord[] = [];
    for (const uid of await this.#uids()) {
      const record = await this.server(uid);
      if (record !== undefined) found.push(record);
    }
    return found;
  }

  save(record: ServerRecord): Promise<void> {
    return this.#serial(async () => {
      await this.#put(PREFIX + record.uid, { schema: SCHEMA, server: record as unknown as JSONObject });
      const uids = await this.#uids();
      if (!uids.includes(record.uid)) await this.#put(INDEX, { schema: SCHEMA, uids: [...uids, record.uid] });
    });
  }

  forget(uid: string): Promise<void> {
    return this.#serial(async () => {
      const uids = await this.#uids();
      if (uids.includes(uid)) await this.#put(INDEX, { schema: SCHEMA, uids: uids.filter((u) => u !== uid) });
      try {
        await this.#keyring.deletePassword(this.service, PREFIX + uid);
      } catch (e) {
        throw new StoreUnavailable(`the keyring refused to forget the entry: ${(e as Error).message}`, { cause: e });
      }
    });
  }
}
