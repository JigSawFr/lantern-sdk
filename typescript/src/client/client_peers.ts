import { LanternError } from "../base.ts";
import { IntegrityError, UnexpectedResponse, Unsupported } from "../errors.ts";
import type { App, Grant, Package } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import {
  blobUrl,
  GRANT_HEADER,
  type GrantPayload,
  grantKey,
  type Peer,
  peerOnLan,
  usableMirrors,
  verifyGrant,
} from "../peers.ts";
import type { DownloadOptions, SourceOptions } from "./client_common.ts";
import { ClientEvents } from "./client_events.ts";
import { type DownloadSink, Verifier } from "./download.ts";
import type { TransportRequest } from "./transport.ts";

/** Grants, mirrors and peers (SPEC.md § 19). */
export abstract class ClientPeers extends ClientEvents {
  // Grants, mirrors and peers (SPEC.md § 19).

  /**
   * A grant for the file whose SHA-256 is `sha256` (SPEC.md § 19.3), checked
   * before it goes to any peer: it names that file and this server's uid, it
   * is not expired, and it verifies by the handshake's `peers.key`. One that
   * does not throws IntegrityError: a peer would refuse it too.
   */
  async grant(sha256: string): Promise<Grant & { payload: GrantPayload }> {
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new RangeError("sha256 is 64 lower-case hex digits");
    const hello = this.hello ?? (await this.handshake());
    const key = grantKey(hello.peers);
    if (key === undefined) throw new Unsupported("this server gives no grants (no peers.key in its handshake)");
    const doc = await this.send({
      method: "GET",
      path: `/grants/sha256/${sha256}`,
      what: "grant",
      read: models.readGrant,
    });
    const payload = await verifyGrant(doc.grant, { [hello.uid]: key }, this.now());
    if (payload === undefined || payload.sha256 !== sha256 || doc.sha256 !== sha256 || payload.size !== doc.size) {
      throw new IntegrityError(
        `grant for ${sha256.slice(0, 12)}…: it does not verify by peers.key, names another file or server, or expired`,
      );
    }
    return { ...doc, payload };
  }

  /**
   * Whether a peer holds a file (SPEC.md § 19.5): HEAD with its grant; a hint,
   * as any answer of a peer. No credential of the server goes to it (L-19.1-2).
   */
  async peerHolds(peer: Peer, sha256: string, grant: string): Promise<boolean> {
    if (!peerOnLan(peer)) return false; // the grant goes to no public address
    const transport = this.elsewhere({ verify: false });
    const request = this.elsewhereRequest("HEAD", blobUrl(peer.url, sha256), { [GRANT_HEADER]: grant });
    const response = await transport.send(request, { timeout: Math.min(this.timeout, 10) });
    try {
      return response.status === 200;
    } finally {
      await response.cancel();
      await transport.close?.();
    }
  }

  /** A request to a mirror or a peer: nothing of the server's, no credential, no signature. */
  protected elsewhereRequest(method: string, url: string, extra: Record<string, string> = {}): TransportRequest {
    const headers = new Headers({ "User-Agent": this.userAgent, Accept: "*/*", "Accept-Encoding": "identity" });
    for (const [k, v] of Object.entries(extra)) headers.set(k, v);
    return { method, url, headers };
  }

  /**
   * A file from a mirror or a peer into `sink`, checked as from the server:
   * more bytes than its size stop the reading (L-19.1-3), and nothing it says
   * decides anything; IntegrityError (and the sink emptied) when it is not the file.
   */
  protected async downloadElsewhere(
    url: string,
    sink: DownloadSink,
    file: { sha256: string; size: number },
    options: { verify: boolean; headers?: Record<string, string>; progress?: DownloadOptions["progress"] },
  ): Promise<void> {
    const verifier = new Verifier(file.sha256, file.size, url);
    await sink.reset();
    const transport = this.elsewhere({ verify: options.verify });
    try {
      const response = await transport.send(this.elsewhereRequest("GET", url, options.headers), {
        timeout: this.timeout,
      });
      try {
        if (response.status !== 200) throw new UnexpectedResponse(`${url}: status ${response.status}`, response.status);
        verifier.start(200, response.headers, 0);
        const hasher = this.hash();
        for await (const chunk of response.body()) {
          verifier.feed(hasher, chunk);
          await sink.append(chunk);
          options.progress?.(hasher.size, file.size);
        }
        verifier.finish(hasher);
      } finally {
        await response.cancel();
      }
    } catch (e) {
      await sink.reset();
      throw e;
    } finally {
      await transport.close?.();
    }
    await sink.commit();
  }

  /**
   * A file of the library (an app's, a package's) into `sink`: from peers
   * holding it (with a grant), then its mirrors, then the server, each checked
   * by the file's size and SHA-256 before anything is kept (SPEC.md § 19.1);
   * a source that fails is passed by, and the server is the last.
   */
  async downloadFile(
    file: { file: string; sha256: string; size: number; mirrors?: readonly { url: string }[] | undefined },
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    const passed: { url: string; error: unknown }[] = [];
    const progress = options.progress !== undefined ? { progress: options.progress } : {};
    if (options.peers !== undefined && options.peers.length > 0) {
      const hello = this.hello ?? (await this.handshake());
      const asked = options.peers.filter((p) => p.servers.includes(hello.uid) && peerOnLan(p)).slice(0, 2);
      if (asked.length > 0) {
        let granted: string | undefined;
        try {
          granted = (await this.grant(file.sha256)).grant;
        } catch (e) {
          // No grant, or one that does not verify (IntegrityError): it goes to no peer; the server serves the file.
          if (!(e instanceof LanternError)) throw e;
          passed.push({ url: this.v1(`/grants/sha256/${file.sha256}`), error: e });
        }
        for (const peer of granted !== undefined ? asked : []) {
          const url = blobUrl(peer.url, file.sha256);
          try {
            await this.downloadElsewhere(url, sink, file, {
              verify: false,
              headers: { [GRANT_HEADER]: granted as string },
              ...progress,
            });
            options.onSource?.("peer", url, passed);
            return;
          } catch (e) {
            if (!(e instanceof LanternError)) throw e;
            passed.push({ url, error: e });
          }
        }
      }
    }
    if (options.mirrors) {
      for (const url of usableMirrors(file)) {
        try {
          await this.downloadElsewhere(url, sink, file, { verify: true, ...progress });
          options.onSource?.("mirror", url, passed);
          return;
        } catch (e) {
          if (!(e instanceof LanternError)) throw e;
          passed.push({ url, error: e });
        }
      }
    }
    if (passed.length > 0) await sink.reset();
    const { peers: _p, mirrors: _m, onSource: _o, ...rest } = options;
    await this.download(file.file, sink, { ...rest, sha256: file.sha256, size: file.size });
    options.onSource?.("server", this.url(file.file), passed);
  }

  downloadApp(
    app: App,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(app, sink, options);
  }

  /** A homebrew package, checked against its sha256 (SPEC.md § 8.2). */
  downloadPackage(
    p: Package,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> & SourceOptions = {},
  ): Promise<void> {
    return this.downloadFile(p, sink, options);
  }
}
