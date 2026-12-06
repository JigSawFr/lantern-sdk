import { randomBytes } from "node:crypto";
import { SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import * as models from "../generated/models.ts";
import { titleIdOk } from "../profiles.ts";
import { isPlatform } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { AppBase } from "./app_base.ts";
import { parse, REQUESTS_OPEN } from "./app_common.ts";
import { AppSaves } from "./app_saves.ts";
import type { LibraryChange } from "./events.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account } from "./library.ts";
import { slowDown } from "./pairing.ts";
import { REQUEST_STATUSES, type RequestStatus, type RequestStore, type StoredRequest } from "./requests.ts";

/** The request routes (SPEC.md § 11). */
export abstract class AppRequests extends AppSaves {
  // Requests (SPEC.md § 11).

  protected get requests(): RequestStore {
    return this.requestStore as RequestStore;
  }

  /** A request as listed: its title's name when the library has it and the caller sees it (§ 5.6). */
  protected async requestDocs(
    account: Account,
    requests: readonly StoredRequest[],
  ): Promise<Record<string, unknown>[]> {
    const names = new Map<string, string>();
    if (this.library.families.has("titles"))
      for (const t of await this.library.titles([])) names.set(`${t.platform}/${t.title_id}`, t.name);
    for (const a of await this.library.apps())
      if (a.type === "base" && a.name !== undefined && !names.has(`${a.platform}/${a.title_id}`))
        names.set(`${a.platform}/${a.title_id}`, a.name);
    const hide = await this.hides(account);
    return requests.map((r) => {
      const doc: Record<string, unknown> = { id: r.id, platform: r.platform, title_id: r.title_id };
      const name = names.get(`${r.platform}/${r.title_id}`);
      if (name !== undefined && !hide(r.platform, r.title_id)) doc["name"] = name;
      doc["status"] = r.status;
      doc["created"] = r.created;
      doc["updated"] = r.updated ?? r.created;
      if (r.reason !== undefined && r.status === "declined") doc["reason"] = r.reason;
      return doc;
    });
  }

  /** The event `request` (SPEC.md § 18.2): to the account's devices, of the request's platform. */
  protected async requestEvent(r: StoredRequest, deleted = false): Promise<void> {
    const data: Record<string, unknown> = { id: r.id, platform: r.platform, title_id: r.title_id };
    if (deleted) data["deleted"] = true;
    else data["status"] = r.status;
    await this.emit("request", data, { user: r.user, platform: r.platform });
  }

  async hRequests(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    if (request.method !== "POST") {
      const platform = platformOf(request);
      const mine = (await this.requests.requests(user))
        .filter((r) => platform === undefined || r.platform === platform)
        .reverse()
        .sort((a, b) => (a.created === b.created ? 0 : a.created < b.created ? 1 : -1));
      return jsonResponse(request, { schema: SCHEMA, requests: await this.requestDocs(account, mine) });
    }
    const doc = parse(models.readRequestCreate, readDocument(request), "A request is {schema, platform?, title_id}");
    const platform = doc.platform ?? (platformOf(request, true) as string);
    if (!isPlatform(platform)) throw badRequest("platform is a platform's name (SPEC.md § 4.3).");
    if (!titleIdOk(platform, doc.title_id)) throw badRequest(`title_id is not a title id of ${platform}.`);
    const mine = await this.requests.requests(user);
    const open = mine.filter((r) => r.status === "open");
    const same = open.find((r) => r.platform === platform && r.title_id === doc.title_id);
    if (same !== undefined) {
      const [existing] = await this.requestDocs(account, [same]);
      return jsonResponse(request, { schema: SCHEMA, ...existing });
    }
    if (open.length >= REQUESTS_OPEN) throw slowDown(3600, `At most ${REQUESTS_OPEN} open requests per account.`);
    const made: StoredRequest = {
      id: `r_${randomBytes(9).toString("base64url")}`,
      user,
      platform,
      title_id: doc.title_id,
      status: "open",
      created: utc(),
    };
    await this.requests.add(made);
    await this.requestEvent(made);
    const [created] = await this.requestDocs(account, [made]);
    return jsonResponse(request, { schema: SCHEMA, ...created }, 201);
  }

  async hRequest(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const id = args[0] ?? "";
    // Another account's request answers as an unknown one (SPEC.md § 11, L-11-2).
    const mine = (await this.requests.requests(user)).find((r) => r.id === id);
    if (mine === undefined || (await this.requests.remove(id)) === undefined)
      throw notFound("No such request of this account.");
    await this.requestEvent(mine, true);
    return emptyResponse(request);
  }

  /**
   * Decides an open request, as the server decides (SPEC.md § 11): `done` when the title came, or `declined`
   * with a `reason` for its requester. `done` and `declined` are final (L-11-3): a request no longer open is a 409
   * `conflict`. Its account's devices and the admins get the event `request`. False when there is no such request.
   */
  async setRequestStatus(id: string, status: RequestStatus, reason?: string): Promise<boolean> {
    if (this.requestStore === undefined) throw new TypeError("this server keeps no requests");
    if (status !== "done" && status !== "declined") throw new RangeError("status is done or declined");
    const before = (await this.requestStore.requests()).find((r) => r.id === id);
    if (before === undefined) return false;
    if (before.status !== "open")
      throw new HttpProblem(409, "conflict", `The request is ${before.status}: it is final.`);
    const change = reason === undefined ? { updated: utc() } : { updated: utc(), reason };
    const after = await this.requestStore.setStatus(id, status, change);
    if (after === undefined) return false;
    await this.requestEvent(after);
    return true;
  }

  async hAdminRequests(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const status = request.query.get("status");
    const user = request.query.get("user");
    if (status !== undefined && !(REQUEST_STATUSES as readonly string[]).includes(status))
      throw badRequest("status is open, done or declined.");
    const platform = platformOf(request);
    const found = (await this.requests.requests())
      .filter(
        (r) =>
          (status === undefined || r.status === status) &&
          (user === undefined || r.user === user) &&
          (platform === undefined || r.platform === platform),
      )
      .sort((a, b) => (a.created === b.created ? 0 : a.created < b.created ? 1 : -1));
    const shown = await this.requestDocs(account, found);
    const docs = shown.map((d, i) => ({ ...d, user: (found[i] as StoredRequest).user }));
    return this.adminPage(request, docs, this.cursors.scope("admin-requests", status, user, platform), (d) => [
      String(d["created"]),
      String(d["id"]),
    ]);
  }

  async hAdminRequest(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const doc = parse(
      models.readAdminRequestDecision,
      readDocument(request),
      "A decision is {schema, decision, reason?}",
    );
    if (doc.decision !== "decline" && doc.decision !== "done")
      throw badRequest("decision is decline (with a reason, if any) or done.");
    if (doc.reason !== undefined && doc.decision !== "decline") throw badRequest("A reason goes with decline only.");
    if (doc.reason !== undefined && (utf8Length(doc.reason) < 1 || utf8Length(doc.reason) > 512))
      throw badRequest("reason is 1 to 512 bytes.");
    const id = args[0] ?? "";
    if (!(await this.setRequestStatus(id, doc.decision === "decline" ? "declined" : "done", doc.reason)))
      throw notFound("No such request.");
    const now = (await this.requests.requests()).find((r) => r.id === id) as StoredRequest;
    const [shown] = await this.requestDocs(account, [now]);
    return jsonResponse(request, { schema: SCHEMA, ...shown, user: now.user });
  }

  /** Open requests whose title now has apps in the library are done (SPEC.md § 11). */
  protected async settleRequests(changes: readonly LibraryChange[]): Promise<void> {
    const touched = new Set(
      changes.filter((c) => c.family === "apps" && c.titleId !== undefined).map((c) => `${c.platform}/${c.titleId}`),
    );
    if (touched.size === 0) return;
    const open = (await this.requests.requests()).filter(
      (r) => r.status === "open" && touched.has(`${r.platform}/${r.title_id}`),
    );
    if (open.length === 0) return;
    const present = new Set((await this.library.apps()).map((a) => `${a.platform}/${a.title_id}`));
    for (const r of open)
      if (present.has(`${r.platform}/${r.title_id}`))
        await this.setRequestStatus(r.id, "done").catch((e: unknown) => {
          if (!(e instanceof HttpProblem && e.status === 409)) throw e; // decided by an admin meanwhile: final
        });
  }
}
