/**
 * LanternApp served: on node:http (`nodeHandler()`, or `listen()` for a whole
 * server), and through any framework of web Requests and Responses
 * (`fetchHandler()`: Hono, Deno, Bun, a service worker…).
 *
 *     import { createServer } from "node:http";
 *     createServer(nodeHandler(app)).listen(8080);
 *
 *     // Hono:
 *     const lantern = fetchHandler(app);
 *     hono.all("*", (c) => lantern(c.req.raw));
 */

import { createReadStream } from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import { pipeline, Readable } from "node:stream";
import type { SecureContextOptions, TLSSocket } from "node:tls";
import type { LanternApp } from "./app.ts";
import {
  type FileBody,
  HSTS,
  HttpProblem,
  isStream,
  problemResponse,
  ServerRequest,
  type ServerResponse,
} from "./http.ts";

export interface AdapterOptions {
  /** The largest body read; above it the request is answered 413 (its body not read further). */
  bodyLimit?: number;
  /** The scheme clients reach the server by, when a proxy in front of it ends TLS. */
  scheme?: string;
  /** On a TLS socket, send `Strict-Transport-Security` (SPEC.md § 2, L-2-11): true by default; false to leave it to a proxy. */
  hsts?: boolean;
}

/** A node:http request handler that answers every request with `app` (a route that is not Lantern's answers 404). */
export function nodeHandler(
  app: LanternApp,
  options: AdapterOptions & { fallback?: (req: http.IncomingMessage, res: http.ServerResponse) => void } = {},
): (req: http.IncomingMessage, res: http.ServerResponse) => void {
  const limit = options.bodyLimit ?? app.bodyLimit;
  return (req, res) => {
    const target = req.url ?? "/";
    const path = target.split("?")[0] ?? "/";
    if (options.fallback !== undefined && !app.owns(safeDecode(path))) {
      options.fallback(req, res);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let answered = false;
    const reply = (body: Uint8Array, refuse: boolean): void => {
      if (answered) return;
      answered = true;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        for (const one of Array.isArray(v) ? v : [v]) headers.append(k, one);
      }
      const scheme = options.scheme ?? ((req.socket as TLSSocket).encrypted ? "https" : "http");
      const request = ServerRequest.fromTarget(req.method ?? "GET", target, {
        headers,
        body,
        scheme,
        remote: req.socket.remoteAddress ?? "",
      });
      const answer: Promise<ServerResponse> = refuse
        ? Promise.resolve(
            app.withCors(
              request,
              problemResponse(request, new HttpProblem(413, "too_large", `At most ${limit} bytes here.`)),
            ),
          )
        : app.handle(request);
      answer.then(
        (response) => {
          if ((req.socket as TLSSocket).encrypted && options.hsts !== false)
            response.headers.set("Strict-Transport-Security", HSTS);
          send(res, response);
        },
        () => res.destroy(),
      );
    };
    // A declared length above the limit is refused at once; an undeclared or false one, when the limit is crossed.
    // The rest of the body is read and dropped, not kept: closing on a client still sending resets its connection
    // before it reads the answer (seen on Windows), and requestTimeout bounds how long a slow one can hold on.
    if (Number(req.headers["content-length"] ?? 0) > limit) {
      reply(new Uint8Array(), true);
      req.resume();
      return;
    }
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        chunks.length = 0;
        reply(new Uint8Array(), true);
      } else if (!answered) chunks.push(chunk);
    });
    req.on("error", () => res.destroy());
    req.on("end", () => reply(Buffer.concat(chunks), false));
  };
}

/** Reads a web stream to its end, or gives undefined (and cancels it) as soon as it holds more than `limit` bytes. */
async function readUpTo(
  stream: ReadableStream<Uint8Array>,
  limit: number,
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  const reader = stream.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
    parts.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function safeDecode(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

function send(res: http.ServerResponse, response: ServerResponse): void {
  res.statusCode = response.status;
  response.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  const body = response.body;
  if (body instanceof Uint8Array) {
    res.end(body.length > 0 ? body : undefined);
    return;
  }
  if (isStream(body)) {
    // Each chunk at once (an event stream, SPEC.md § 18.1): no buffering, and its end when the client goes.
    res.socket?.setNoDelay(true);
    res.flushHeaders();
    let gone = false;
    res.on("close", () => {
      gone = true;
      body.cancel();
    });
    (async () => {
      try {
        for await (const chunk of body.stream) {
          if (gone) break;
          if (!res.write(chunk)) {
            // A client that closes while the buffer is full never drains: stop waiting then.
            await new Promise<void>((r) => {
              const done = (): void => {
                res.off("drain", done);
                res.off("close", done);
                r();
              };
              res.once("drain", done);
              res.once("close", done);
            });
          }
        }
      } finally {
        res.end();
      }
    })().catch(() => res.destroy());
    return;
  }
  sendFile(res, body);
}

/**
 * Sends `length` bytes of a file from `start`. The file is closed when the client goes (a pipeline destroys
 * the stream with its destination, which `pipe()` does not), and `release()` runs once the response is over,
 * even one already closed when this is called (its "close" event is then past).
 */
export function sendFile(res: http.ServerResponse, body: FileBody, release?: () => void): void {
  if (release !== undefined) {
    if (res.destroyed) release();
    else res.once("close", release);
  }
  if (res.destroyed) return;
  const stream = createReadStream(body.path, { start: body.start, end: body.start + body.length - 1 });
  pipeline(stream, res, () => {
    if (!res.destroyed && !res.writableEnded) res.destroy();
  });
}

/** Serves `app` alone on node:http, on loopback by default; resolves once it listens, with its URL and a close(). */
export async function listen(
  app: LanternApp,
  options: AdapterOptions & {
    port?: number;
    /** Milliseconds to receive the request headers (15 000 by default). */
    headersTimeout?: number;
    /** Milliseconds to receive a whole request, body included (300 000 by default): a body sent drop by drop is cut. */
    requestTimeout?: number;
    /** The most connections at once (no limit by default). */
    maxConnections?: number;
    host?: string;
    /** key, cert… : serves TLS itself, never older than TLS 1.2 (SPEC.md § 2, L-2-10, RFC 8996). */
    tls?: SecureContextOptions;
  } = {},
): Promise<{ url: string; server: http.Server; close(): Promise<void> }> {
  const handler = nodeHandler(app, options);
  const server: http.Server =
    options.tls === undefined
      ? http.createServer(handler)
      : https.createServer({ ...options.tls, minVersion: "TLSv1.2" }, handler);
  server.keepAliveTimeout = 5000;
  // A body or a header sent drop by drop must not hold a connection for ever (Node's defaults, kept explicit).
  server.headersTimeout = options.headersTimeout ?? 15_000;
  server.requestTimeout = options.requestTimeout ?? 300_000;
  if (options.maxConnections !== undefined) server.maxConnections = options.maxConnections;
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, options.host ?? "127.0.0.1", () => resolve());
  });
  const address = server.address() as AddressInfo;
  const host = address.family === "IPv6" ? `[${address.address}]` : address.address;
  return {
    url: `${options.tls === undefined ? "http" : "https"}://${host}:${address.port}/`,
    server,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

/**
 * A handler of web Requests (the Fetch API's), for Hono and its kind. The
 * request target a signature covers is the URL's path and query as the
 * framework gives them; `remote` gives the caller's address (for the limits of
 * pairing), when the framework knows it.
 */
export function fetchHandler(
  app: LanternApp,
  options: AdapterOptions & { remote?: (request: Request) => string | undefined } = {},
): (request: Request) => Promise<Response> {
  const limit = options.bodyLimit ?? app.bodyLimit;
  // Without it every caller has the address "", and the limits of pairing are shared by all of them.
  if (options.remote === undefined)
    process.emitWarning(
      "fetchHandler() without `remote`: callers cannot be told apart, so they share the limits of pairing; give it the caller's address.",
      { type: "LanternWarning", code: "LANTERN_NO_REMOTE" },
    );
  return async (request) => {
    const url = new URL(request.url);
    const target = url.pathname + url.search;
    let body = new Uint8Array();
    let tooLarge = Number(request.headers.get("Content-Length") ?? 0) > limit;
    if (!tooLarge && request.body !== null) {
      // Counted as it comes: a chunked body or a false Content-Length is cut at the limit, not read whole first.
      const read = await readUpTo(request.body, limit);
      tooLarge = read === undefined;
      if (read !== undefined) body = read;
    }
    const headers = new Headers(request.headers);
    if (!headers.has("Host")) headers.set("Host", url.host);
    const lantern = ServerRequest.fromTarget(request.method, target, {
      headers,
      body: tooLarge ? new Uint8Array() : body,
      scheme: options.scheme ?? url.protocol.slice(0, -1),
      remote: options.remote?.(request) ?? "",
    });
    const response = tooLarge
      ? app.withCors(
          lantern,
          problemResponse(lantern, new HttpProblem(413, "too_large", `At most ${limit} bytes here.`)),
        )
      : await app.handle(lantern);
    if (!response.headers.has("Date")) response.headers.set("Date", new Date().toUTCString());
    const out = response.body;
    if (out instanceof Uint8Array) {
      const init: ResponseInit = { status: response.status, headers: response.headers };
      return new Response(
        out.length > 0 && response.status !== 204 && response.status !== 304 ? (out as BodyInit) : null,
        init,
      );
    }
    if (isStream(out)) {
      const iterator = out.stream[Symbol.asyncIterator]();
      const stream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          try {
            const next = await iterator.next();
            if (next.done) controller.close();
            else controller.enqueue(next.value);
          } catch (e) {
            controller.error(e);
          }
        },
        cancel() {
          out.cancel();
          void iterator.return?.();
        },
      });
      return new Response(stream, { status: response.status, headers: response.headers });
    }
    const stream = Readable.toWeb(
      createReadStream(out.path, { start: out.start, end: out.start + out.length - 1 }),
    ) as ReadableStream<Uint8Array>;
    return new Response(stream, { status: response.status, headers: response.headers });
  };
}
