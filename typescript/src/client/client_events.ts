import { DocumentError, SCHEMA } from "../base.ts";
import { SignatureExpired, SignatureReplayed, UnexpectedResponse } from "../errors.ts";
import { EVENT_TYPES, type ServerEvent } from "../events.ts";
import type { Changes } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { mediaType, quote } from "../http.ts";
import { ClientAdmin } from "./client_admin.ts";
import { ERROR_BODY, platformQuery } from "./client_common.ts";
import { EventStream, type EventStreamOptions } from "./events.ts";
import { readBody } from "./transport.ts";

/** Events (SPEC.md § 18). */
export abstract class ClientEvents extends ClientAdmin {
  // Events (SPEC.md § 18).

  protected heartbeat(): number {
    const beat = this.hello?.limits?.heartbeat;
    return typeof beat === "number" && beat >= 5 && beat <= 60 ? beat : 60;
  }

  /**
   * The event stream (SPEC.md § 18.1), read over this client's transport
   * (fetch() in a browser: EventSource cannot send a token nor a signature),
   * opened again as it ends, after `retry`, with Last-Event-ID. Iterate it;
   * keep `stream.lastId` to resume after a restart (`since`). A Gone means
   * the id is too old: read the library again, then open one without `since`.
   */
  async events(options: EventStreamOptions & { platform?: string } = {}): Promise<EventStream> {
    await this.ensureBase();
    if (this.hello === undefined) await this.handshake();
    const query = platformQuery(options.platform);
    const url =
      this.v1("/events") + (query.length > 0 ? `?${query.map(([k, v]) => `${k}=${quote(v)}`).join("&")}` : "");
    const connect = async (lastId: string | undefined) => {
      for (let attempt = 0; ; attempt++) {
        const headers: Record<string, string> = { Accept: "text/event-stream", "Cache-Control": "no-store" };
        if (lastId !== undefined) headers["Last-Event-ID"] = lastId;
        const request = await this.prepare("GET", url, { headers });
        // Nothing for twice limits.heartbeat: the stream is dead, connect again (§ 18.1).
        const response = await this.transport.send(request, { timeout: 2 * this.heartbeat() + 1 });
        this.lastSpki = response.spki;
        const type = mediaType(response.headers.get("Content-Type"));
        if (response.status === 200 && type === "text/event-stream") {
          if (response.headers.get("Content-Encoding")) {
            await response.cancel();
            throw new UnexpectedResponse("events: a stream with a Content-Encoding (SPEC.md § 18.1)", 200);
          }
          return response;
        }
        let body: Uint8Array = new Uint8Array();
        try {
          body = await readBody(response, ERROR_BODY, "events");
        } catch (e) {
          if (!(e instanceof DocumentError)) throw e;
        } finally {
          await response.cancel();
        }
        const error = this.error("events", response.status, response.headers, body);
        if (attempt === 0 && error instanceof SignatureExpired && this.adjustClock(error.headers)) continue;
        if (attempt === 0 && error instanceof SignatureReplayed) continue;
        throw error;
      }
    };
    const streamOptions: EventStreamOptions = {};
    if (options.since !== undefined) streamOptions.since = options.since;
    if (options.tries !== undefined) streamOptions.tries = options.tries;
    if (options.onReconnect !== undefined) streamOptions.onReconnect = options.onReconnect;
    return new EventStream(connect, streamOptions);
  }

  /**
   * A long poll (SPEC.md § 18.3): the changes and events after `since`, as
   * soon as one comes, or `wait` seconds later (lowered to limits.wait by the
   * server). Events of a type or schema this library does not read are left
   * out. Ask again at once with the answer's `since`.
   */
  async poll(
    since: string,
    wait: number,
    options: { platform?: string } = {},
  ): Promise<Omit<Changes, "events"> & { events: ServerEvent[] }> {
    if (!Number.isInteger(wait) || wait < 0) throw new RangeError("wait is a whole number of seconds, from 0");
    const query: [string, string][] = [...platformQuery(options.platform), ["since", since], ["wait", String(wait)]];
    const doc = await this.send({
      method: "GET",
      path: "/changes",
      what: "changes",
      query,
      read: models.readChanges,
      timeout: this.timeout + wait,
    });
    const events: ServerEvent[] = [];
    for (const e of doc.events ?? []) {
      if (!(EVENT_TYPES as readonly string[]).includes(e.event)) continue;
      if (e.data.schema > SCHEMA) continue;
      events.push(e as unknown as ServerEvent);
    }
    return { ...doc, events };
  }
}
