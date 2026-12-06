import { DocumentError, LanternError } from "../base.ts";
import type { Hasher } from "../sha256.ts";
import { ClientBase } from "./client_base.ts";
import { type DownloadOptions, ERROR_BODY } from "./client_common.ts";
import { type DownloadSink, MemorySink, Verifier } from "./download.ts";
import { readBody } from "./transport.ts";

/** Files (SPEC.md § 6.6). */
export abstract class ClientFiles extends ClientBase {
  // Files (SPEC.md § 6.6).

  /** A small file, whole in memory, checked against its SHA-256 and size. */
  async fetchFile(url: string, file: { sha256: string; size: number }): Promise<Uint8Array> {
    const sink = new MemorySink();
    await this.download(url, sink, { ...file, resume: false });
    return sink.bytes();
  }

  /**
   * Downloads a file into `sink`: resumed with a Range from what it already
   * holds, hashed as it arrives, and committed only once its size and SHA-256
   * are right. A file that is not throws IntegrityError, and the sink is reset;
   * a cut connection throws TransportError and keeps what arrived for the next try.
   */
  async download(url: string, sink: DownloadSink, options: DownloadOptions): Promise<void> {
    const verifier = new Verifier(options.sha256, options.size, url);
    const resume = options.resume ?? true;
    for (let tries = 0; tries < 3; tries++) {
      let offset = resume ? await sink.heldSize() : 0;
      if (!resume || offset > options.size) {
        await sink.reset();
        offset = 0;
      }
      let hasher: Hasher = this.hash();
      if (offset > 0) for await (const chunk of sink.held()) hasher.update(chunk);
      if (offset === options.size) {
        try {
          verifier.finish(hasher);
        } catch {
          await sink.reset();
          continue;
        }
        await sink.commit();
        return;
      }
      const headers: Record<string, string> = { Accept: "*/*" };
      if (offset > 0) headers["Range"] = `bytes=${offset}-`;
      const request = await this.prepare("GET", this.url(url), { headers });
      const response = await this.transport.send(request, { timeout: this.timeout });
      this.lastSpki = response.spki;
      try {
        if (response.status === 416 && offset > 0) {
          await sink.reset();
          continue;
        }
        if (response.status !== 200 && response.status !== 206) {
          let body: Uint8Array = new Uint8Array();
          try {
            body = await readBody(response, ERROR_BODY, url);
          } catch (e) {
            if (!(e instanceof DocumentError)) throw e;
          }
          throw this.error(url, response.status, response.headers, body);
        }
        const start = verifier.start(response.status, response.headers, offset);
        if (start === 0 && offset > 0) {
          await sink.reset();
          hasher = this.hash();
        }
        try {
          for await (const chunk of response.body()) {
            verifier.feed(hasher, chunk);
            await sink.append(chunk);
            options.progress?.(hasher.size, options.size);
          }
          verifier.finish(hasher);
        } catch (e) {
          if (!(e instanceof Error) || e.name !== "TransportError") await sink.reset();
          throw e;
        }
      } catch (e) {
        if (e instanceof Error && (e.name === "UnexpectedResponse" || e.name === "IntegrityError")) await sink.reset();
        throw e;
      } finally {
        await response.cancel();
      }
      await sink.commit();
      return;
    }
    throw new LanternError(`${url}: the download could not be resumed`);
  }

  /** An app's file, checked against its sha256 (SPEC.md § 6.1, § 6.6). */
}
