import { SCHEMA } from "../base.ts";
import type { TitleRequest, TitleRequests } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { CORE_ID, isPlatform } from "../vocabulary.ts";
import { ClientCheats } from "./client_cheats.ts";
import { platformQuery, segment } from "./client_common.ts";

/** Requests (SPEC.md § 11). */
export abstract class ClientRequests extends ClientCheats {
  // Requests (SPEC.md § 11).

  requests(options: { platform?: string } = {}): Promise<TitleRequests> {
    return this.send({
      method: "GET",
      path: "/requests",
      what: "requests",
      query: platformQuery(options.platform),
      read: models.readTitleRequests,
    });
  }

  /** Asks for a title: the new request, or the open one for the same title. */
  requestTitle(titleId: string, options: { platform?: string } = {}): Promise<TitleRequest> {
    if (!CORE_ID.test(titleId)) throw new RangeError(`${titleId} is not a title id`);
    const body: Record<string, unknown> = { schema: SCHEMA, title_id: titleId };
    if (options.platform !== undefined) {
      if (!isPlatform(options.platform)) throw new RangeError(`${options.platform} is not a platform's name`);
      body["platform"] = options.platform;
    }
    return this.send({
      method: "POST",
      path: "/requests",
      what: "request",
      body,
      statuses: [200, 201],
      read: models.readTitleRequest,
    });
  }

  async withdrawRequest(requestId: string): Promise<void> {
    await this.ensureBase();
    await this.delete(this.v1(`/requests/${segment(requestId)}`), "request");
  }
}
