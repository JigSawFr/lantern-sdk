import { SCHEMA } from "../base.ts";
import { contentDigest } from "../digest.ts";
import { type EncryptedBackup, encryptionHeader } from "../e2e.ts";
import { UnexpectedResponse } from "../errors.ts";
import type { Save, Saves, Upload } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { quote } from "../http.ts";
import { NOTE, PROFILE, UPLOAD_CHUNK } from "../limits.ts";
import { CORE_ID } from "../vocabulary.ts";
import {
  asciiWord,
  type DownloadOptions,
  headerText,
  listing,
  platformQuery,
  type SaveOptions,
  type UploadOptions,
  uploadOffset,
} from "./client_common.ts";
import { ClientPairing } from "./client_pairing.ts";
import { type DownloadSink, MemorySink, type UploadSource } from "./download.ts";

/** Save backups (SPEC.md § 9, § 9.4). */
export abstract class ClientSaves extends ClientPairing {
  // Saves (SPEC.md § 9).

  /** The account's backups, newest first per title. */
  saves(options: { titleId?: string; platform?: string } = {}): Promise<Saves> {
    const query = [...platformQuery(options.platform), ...listing(undefined, undefined, { title_id: options.titleId })];
    return this.send({ method: "GET", path: "/saves", what: "saves", query, read: models.readSaves });
  }

  protected savePath(titleId: string, saveId?: string): string {
    if (!CORE_ID.test(titleId) || (saveId !== undefined && !CORE_ID.test(saveId))) {
      throw new RangeError("a title id and a save id are 1 to 128 letters, digits, '.', '_' and '-'");
    }
    return `/saves/${quote(titleId)}${saveId !== undefined ? `/${quote(saveId)}` : ""}`;
  }

  /** A save of at most limits.save_body bytes, in one request with its Content-Digest (SPEC.md § 9.2). */
  save(titleId: string, data: Uint8Array, options: SaveOptions = {}): Promise<Save> {
    this.needsPlatform(options.platform, "writing a save");
    const headers: Record<string, string> = {
      "Content-Type": options.encryption !== undefined ? "application/octet-stream" : "application/zip",
      "Content-Digest": contentDigest(data),
    };
    if (options.encryption !== undefined) headers["Lantern-Save-Encryption"] = encryptionHeader(options.encryption);
    if (options.kind !== undefined) headers["Lantern-Save-Kind"] = asciiWord(options.kind, "kind");
    if (options.slot !== undefined) headers["Lantern-Save-Slot"] = asciiWord(options.slot, "slot");
    if (options.gameVersionCode !== undefined) {
      if (!Number.isInteger(options.gameVersionCode) || options.gameVersionCode < 0)
        throw new RangeError("gameVersionCode is 0 or more");
      headers["Lantern-Game-Version"] = String(options.gameVersionCode);
    }
    if (options.profile !== undefined) headers["Lantern-Profile"] = headerText(options.profile, PROFILE, "profile");
    if (options.note !== undefined) headers["Lantern-Note"] = headerText(options.note, NOTE, "note");
    return this.send({
      method: "POST",
      path: this.savePath(titleId),
      what: "save",
      query: platformQuery(options.platform),
      raw: data,
      headers,
      statuses: [201],
      read: models.readSave,
    });
  }

  protected async sha256Of(source: UploadSource): Promise<string> {
    const h = this.hash();
    for (let at = 0; at < source.size; at += 1 << 20)
      h.update(await source.read(at, Math.min(1 << 20, source.size - at)));
    return [...h.digest()].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  protected chunk(upload: string, offset: number, chunk: Uint8Array): Promise<number | Save> {
    return this.send<number | Save>({
      method: "PATCH",
      what: "upload chunk",
      url: this.onOrigin(upload, "upload"),
      raw: chunk,
      headers: {
        "Content-Type": "application/offset+octet-stream",
        "Upload-Offset": String(offset),
        "Content-Digest": contentDigest(chunk),
      },
      statuses: [201],
      read: models.readSave,
      emptyStatuses: [204],
      empty: uploadOffset,
    });
  }

  /**
   * A save of any size, by resumable upload (SPEC.md § 9.3): opened, then sent in
   * chunks of the server's `chunk_size`, each with its Content-Digest; `resume`
   * is the address of an upload opened before, which goes on from where HEAD
   * says. A lost connection throws TransportError: call again with the same
   * `resume` (`client.lastUpload`).
   */
  async uploadSave(titleId: string, source: UploadSource, options: UploadOptions = {}): Promise<Save> {
    let address: string;
    let chunkSize: number;
    let offset: number;
    if (options.resume === undefined) {
      this.needsPlatform(options.platform, "writing a save");
      const body: Record<string, unknown> = { schema: SCHEMA, size: source.size, sha256: await this.sha256Of(source) };
      if (options.kind !== undefined) body["kind"] = options.kind;
      if (options.slot !== undefined) body["slot"] = options.slot;
      if (options.gameVersionCode !== undefined) body["game_version_code"] = options.gameVersionCode;
      if (options.profile !== undefined) body["profile"] = options.profile;
      if (options.note !== undefined) body["note"] = options.note;
      if (options.encryption !== undefined) {
        encryptionHeader(options.encryption); // of this scheme, or a RangeError
        body["encryption"] = { scheme: options.encryption.scheme, key_id: options.encryption.key_id };
      }
      const upload = await this.send<Upload>({
        method: "POST",
        path: `${this.savePath(titleId)}/uploads`,
        what: "upload",
        query: platformQuery(options.platform),
        body,
        statuses: [201],
        read: models.readUpload,
      });
      address = upload.upload;
      chunkSize = upload.chunk_size;
      offset = upload.offset;
    } else {
      address = options.resume;
      let kept: number | undefined;
      [offset, , kept] = await this.uploadOffset(address);
      // The upload's own chunk_size, which HEAD gives (L-9.3-3): chunks the server takes; 1 MiB for a server that does not say.
      chunkSize = kept ?? 1 << 20;
    }
    if (!(chunkSize >= 1)) throw new UnexpectedResponse("upload: a chunk_size under 1");
    if (chunkSize > UPLOAD_CHUNK) throw new UnexpectedResponse(`upload: a chunk_size over ${UPLOAD_CHUNK} bytes`);
    this.lastUpload = address;
    for (;;) {
      const chunk = await source.read(offset, Math.min(chunkSize, source.size - offset));
      const result = await this.chunk(address, offset, chunk);
      if (typeof result !== "number") {
        this.lastUpload = undefined;
        options.progress?.(source.size, source.size);
        return result;
      }
      if (!(offset < result && result <= source.size)) {
        throw new UnexpectedResponse(`upload: the server's offset ${result}, after ${offset} of ${source.size}`);
      }
      offset = result;
      options.progress?.(offset, source.size);
    }
  }

  /**
   * Where an upload stands (HEAD, SPEC.md § 9.3): its Upload-Offset, its Upload-Length and its
   * Lantern-Chunk-Size (the upload's `chunk_size`, L-9.3-3), the last two undefined when the server omits them.
   */
  uploadOffset(upload: string): Promise<[number, number | undefined, number | undefined]> {
    return this.send<[number, number | undefined, number | undefined]>({
      method: "HEAD",
      what: "upload state",
      url: this.onOrigin(upload, "upload"),
      statuses: [],
      emptyStatuses: [200, 204],
      empty: (status, headers) => {
        const length = headers.get("Upload-Length")?.trim() ?? "";
        const chunk = headers.get("Lantern-Chunk-Size")?.trim() ?? "";
        return [
          uploadOffset(status, headers),
          /^\d{1,15}$/.test(length) ? Number(length) : undefined,
          /^\d{1,15}$/.test(chunk) && Number(chunk) >= 1 ? Number(chunk) : undefined,
        ];
      },
    });
  }

  protected delete(url: string, what: string): Promise<void> {
    return this.send<void>({
      method: "DELETE",
      what,
      url: this.onOrigin(url, what),
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    });
  }

  abandonUpload(upload: string): Promise<void> {
    return this.delete(upload, "upload");
  }

  /** A backup's archive, checked against its sha256, into `sink`. */
  async downloadSave(
    save: Save,
    sink: DownloadSink,
    options: Omit<DownloadOptions, "sha256" | "size"> = {},
  ): Promise<void> {
    await this.ensureBase();
    await this.download(this.v1(this.savePath(save.title_id, save.save_id)), sink, {
      ...options,
      sha256: save.sha256,
      size: save.size,
    });
  }

  async deleteSave(save: Save): Promise<void> {
    await this.ensureBase();
    await this.delete(this.v1(this.savePath(save.title_id, save.save_id)), "save");
  }

  // End-to-end encrypted saves (SPEC.md § 9.4).

  /**
   * An encrypted backup (an EncryptedBackup made with the user's save key),
   * by resumable upload: its bytes are encrypted again chunk by chunk as the
   * upload reads them, the same each time, never kept (L-9.4-3). Its
   * `encryption` (scheme and key id) goes in clear; nothing of the key does.
   * Wipe the backup once this resolves or is given up.
   */
  uploadEncryptedSave(titleId: string, backup: EncryptedBackup, options: UploadOptions = {}): Promise<Save> {
    return this.uploadSave(titleId, backup, { ...options, encryption: backup.encryption });
  }

  /** An encrypted backup's bytes, checked against its sha256, in memory: decrypt them with e2e.decryptBytes(). */
  async fetchSave(save: Save): Promise<Uint8Array> {
    const sink = new MemorySink();
    await this.downloadSave(save, sink, { resume: false });
    return sink.bytes();
  }
}
