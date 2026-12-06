import { DocumentError, LanternError } from "../base.ts";
import * as chunks from "../chunks.ts";
import { digestSha256 } from "../digest.ts";
import { IntegrityError, NewerSchema, ProblemError, UnexpectedResponse } from "../errors.ts";
import type { App, ChunksRef, Package } from "../generated/models.ts";
import { JSON_TYPE } from "../http.ts";
import { blobUrl, GRANT_HEADER, peerOnLan, usableMirrors } from "../peers.ts";
import {
  type DeltaFileArg,
  type DeltaOptions,
  ERROR_BODY,
  type RangeReader,
  type SourceOptions,
} from "./client_common.ts";
import { ClientPeers } from "./client_peers.ts";
import { type DeltaReport, deltaDownload } from "./delta.ts";
import type { DownloadSink } from "./download.ts";
import { readBody, type TransportRequest, type TransportResponse } from "./transport.ts";

/** Differential updates (SPEC.md § 22). */
export abstract class ClientDeltas extends ClientPeers {
  // Differential updates (SPEC.md § 22).

  /**
   * The bytes of a file's chunk index, read at `file.chunks.url` (a route of this server) and checked before
   * anything else (SPEC.md § 22.3, L-22.3-1): their size and SHA-256 those `chunks` gives, a schema this library
   * reads, a chunker it knows, the file's own sha256 and size, chunks of the right sizes. Undefined when the file
   * carries none or the index cannot be used (the whole file is then read, L-22.3-4); LanternError for a server
   * that fails.
   */
  async chunkIndexBytes(file: DeltaFileArg): Promise<Uint8Array | undefined> {
    return (await this._chunkIndex(file))?.raw;
  }

  /** A file's chunk index, checked (see chunkIndexBytes()); undefined when it has none or cannot be used. */
  async chunkIndex(file: DeltaFileArg): Promise<chunks.ChunkList | undefined> {
    return (await this._chunkIndex(file))?.index;
  }

  protected async _chunkIndex(file: DeltaFileArg): Promise<{ raw: Uint8Array; index: chunks.ChunkList } | undefined> {
    const ref = file.chunks;
    if (ref === undefined) return undefined;
    try {
      const raw = await this.readIndex(ref);
      return { raw, index: chunks.readChunkIndex(raw, ref, file.sha256, file.size, { hash: this.hash }) };
    } catch (e) {
      if (e instanceof chunks.UnusableIndex || e instanceof NewerSchema) return undefined;
      if (e instanceof ProblemError && e.status === 404) return undefined;
      throw e;
    }
  }

  protected async readIndex(ref: ChunksRef): Promise<Uint8Array> {
    const url = this.onOrigin(ref.url, "chunk index");
    if (!Number.isInteger(ref.size) || ref.size < 0 || ref.size > chunks.INDEX_LIMIT)
      throw new chunks.UnusableIndex(`an index of ${ref.size} bytes`);
    const request = await this.prepare("GET", url, { headers: { Accept: JSON_TYPE } });
    const response = await this.transport.send(request, { timeout: this.timeout });
    this.lastSpki = response.spki;
    try {
      if (response.status !== 200) {
        let body: Uint8Array = new Uint8Array();
        try {
          body = await readBody(response, ERROR_BODY, url);
        } catch (e) {
          if (!(e instanceof DocumentError)) throw e;
        }
        throw this.error(url, response.status, response.headers, body);
      }
      // Never more than the document says it is (L-22.3-3): a longer answer is not the index.
      return await readBody(response, ref.size, url);
    } finally {
      await response.cancel();
    }
  }

  /** One range of a file from `send`'s source: a 206 whose Content-Range is that range, and exactly its bytes. */
  protected async fetchRange(
    send: (request: TransportRequest) => Promise<TransportResponse>,
    request: TransportRequest,
    file: { sha256: string; size: number },
    start: number,
    end: number,
  ): Promise<Uint8Array> {
    const url = request.url;
    request.headers.set("Range", `bytes=${start}-${end}`);
    const response = await send(request);
    try {
      if (response.status !== 206) {
        // A 200 means the source ignores ranges: its body is not read.
        if (response.status === 200) throw new UnexpectedResponse(`${url}: the range was not honoured`, 200);
        let body: Uint8Array = new Uint8Array();
        try {
          body = await readBody(response, ERROR_BODY, url);
        } catch (e) {
          if (!(e instanceof DocumentError)) throw e;
        }
        throw this.error(url, response.status, response.headers, body);
      }
      const digest = digestSha256(response.headers.get("Repr-Digest"));
      if (digest !== undefined && digest !== file.sha256)
        throw new IntegrityError(`${url}: the source's Repr-Digest is ${digest}, the document says ${file.sha256}`);
      const m = /^\s*bytes\s+(\d+)-(\d+)\/(\d+)\s*$/.exec(response.headers.get("Content-Range") ?? "");
      if (m === null || Number(m[1]) !== start || Number(m[2]) !== end || Number(m[3]) !== file.size)
        throw new UnexpectedResponse(
          `${url}: Content-Range ${JSON.stringify(response.headers.get("Content-Range"))}, asked bytes ${start}-${end}/${file.size}`,
          206,
        );
      const data = await readBody(response, end - start + 1, url);
      if (data.length !== end - start + 1)
        throw new IntegrityError(`${url}: ${data.length} bytes for the range ${start}-${end}`);
      return data;
    } finally {
      await response.cancel();
    }
  }

  /**
   * A reader of ranges of `file` over its sources, in the order downloadFile() tries them: peers holding it
   * (with a grant), its mirrors, then this server. A source that fails is passed by for the following ranges.
   * `close()` closes the transports it opened.
   */
  protected async rangeReader(
    file: { file: string; sha256: string; size: number; mirrors?: readonly { url: string }[] | undefined },
    options: SourceOptions,
  ): Promise<RangeReader> {
    type Source = { read: chunks.ReadRange; close?: () => Promise<void> };
    const sources: Source[] = [];
    const elsewhere = (url: string, verify: boolean, extra: Record<string, string> = {}): Source => {
      const transport = this.elsewhere({ verify });
      return {
        read: (start, end) =>
          this.fetchRange(
            (r) => transport.send(r, { timeout: this.timeout }),
            this.elsewhereRequest("GET", url, extra),
            file,
            start,
            end,
          ),
        close: async () => transport.close?.(),
      };
    };
    if (options.peers !== undefined && options.peers.length > 0) {
      const hello = this.hello ?? (await this.handshake());
      const asked = options.peers.filter((p) => p.servers.includes(hello.uid) && peerOnLan(p)).slice(0, 2);
      if (asked.length > 0) {
        try {
          const granted = (await this.grant(file.sha256)).grant;
          for (const peer of asked)
            sources.push(elsewhere(blobUrl(peer.url, file.sha256), false, { [GRANT_HEADER]: granted }));
        } catch (e) {
          if (!(e instanceof LanternError)) throw e; // no grant: the server serves the ranges
        }
      }
    }
    if (options.mirrors) for (const url of usableMirrors(file)) sources.push(elsewhere(url, true));
    const server = this.url(file.file);
    sources.push({
      read: async (start, end) =>
        this.fetchRange(
          async (r) => {
            const response = await this.transport.send(r, { timeout: this.timeout });
            this.lastSpki = response.spki;
            return response;
          },
          await this.prepare("GET", server, { headers: { Accept: "*/*" } }),
          file,
          start,
          end,
        ),
    });
    let first = 0;
    return {
      read: async (start, end) => {
        let failure: unknown;
        for (let i = first; i < sources.length; i++) {
          try {
            return await (sources[i] as Source).read(start, end);
          } catch (e) {
            failure = e;
            first = Math.min(i + 1, sources.length - 1); // the server is never passed by
          }
        }
        throw failure;
      },
      close: async () => {
        for (const s of sources) await s.close?.();
      },
    };
  }

  /**
   * A file of the library into `sink` with the bytes the caller holds (its `seeds`: an older version, say), and
   * only the rest read (SPEC.md § 22.3): the file's chunk index is read and checked, each chunk of it found in a
   * seed is taken from there, the others are read as ranges from peers, mirrors and the server, each checked by
   * its SHA-256, then the whole file by its own, before it is committed. Nothing more than the file's size is
   * written nor more than each range asked for read. On any failure (no index, an index or a chunk that does not
   * check, a source that cannot give ranges) or when no chunk is found in the seeds, the file is read whole by
   * downloadFile(), as without the family (L-22.3-4). `onDelta` is told what a delta download saved.
   *
   * What the sink holds of a download cut before (a `FileSink`'s `.part`, or the `.seed` of a resume cut in turn)
   * counts as one more seed: the chunks already there are taken from it, not read again, each still checked by
   * its SHA-256, so a stale or foreign part is harmless; it lets a retry with no `seeds` resume (the report's
   * `resumed` says how much).
   */
  async downloadWithSeeds(
    file: {
      file: string;
      sha256: string;
      size: number;
      chunks?: ChunksRef | undefined;
      mirrors?: readonly { url: string }[] | undefined;
    },
    sink: DownloadSink,
    seeds: readonly Uint8Array[],
    options: DeltaOptions = {},
  ): Promise<void> {
    const { onDelta, ...rest } = options;
    if (file.chunks !== undefined) {
      let reader: RangeReader | undefined;
      let report: DeltaReport | undefined;
      try {
        report = await deltaDownload({
          file,
          seeds,
          sink,
          hash: this.hash,
          progress: options.progress,
          readIndex: async (ref) => {
            const hello = this.hello ?? (await this.handshake());
            if (hello.features["deltas"] === 0) return undefined; // the server withdrew the family
            return (await this._chunkIndex({ ...file, chunks: ref }))?.raw;
          },
          readRange: async (start, end) => {
            reader ??= await this.rangeReader(file, rest);
            return reader.read(start, end);
          },
        });
      } finally {
        await reader?.close();
      }
      if (report !== undefined) {
        onDelta?.(report);
        return;
      }
      // With seeds of the caller's the file is read from the start, as before; without, what a cut download left
      // in the sink (untouched by the delta) is resumed by downloadFile() as it would be without this family.
      if (seeds.length > 0) await sink.reset();
    }
    await this.downloadFile(file, sink, rest);
  }

  /** An app's file with the bytes the caller holds (see downloadWithSeeds()). */
  downloadAppWithSeeds(app: App, sink: DownloadSink, seeds: readonly Uint8Array[], options: DeltaOptions = {}) {
    return this.downloadWithSeeds(app, sink, seeds, options);
  }

  /** A homebrew package's file with the bytes the caller holds (see downloadWithSeeds()). */
  downloadPackageWithSeeds(p: Package, sink: DownloadSink, seeds: readonly Uint8Array[], options: DeltaOptions = {}) {
    return this.downloadWithSeeds(p, sink, seeds, options);
  }
}
