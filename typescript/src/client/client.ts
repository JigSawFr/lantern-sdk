import { ClientSync } from "./client_sync.ts";

export {
  type AppsOptions,
  type ClientOptions,
  type DeltaOptions,
  type Deprecation,
  type DownloadOptions,
  type HomebrewOptions,
  hasControl,
  type ListOptions,
  type MissingOptions,
  type SaveOptions,
  type SourceOptions,
  type TransportFactory,
  type UploadOptions,
  VERSION,
  whatFits,
} from "./client_common.ts";

/**
 * The client of one Lantern server: every route of draft 0.11, in a browser and
 * in Node, over a Transport (fetch() by default).
 *
 *     const client = new LanternClient("https://shelf.example.org/", { platform: "switch", userAgent: "MyShelf/1.0" });
 *     const hello = await client.handshake();
 *     for await (const app of client.iterApps({ type: "base" })) console.log(app.name);
 *
 * Errors: a server's error answer throws the ProblemError of its status
 * (NotFound, Gone…); a document of a newer schema throws NewerSchema (treat it
 * as absent); a malformed one, DocumentError; a download that is not what its
 * document says, IntegrityError.
 */

export class LanternClient extends ClientSync {}
