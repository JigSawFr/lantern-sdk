import { createHash, randomBytes } from "node:crypto";
import { SCHEMA } from "../base.ts";
import type { Encryption, Save } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { NOTE, PROFILE } from "../limits.ts";
import { profile, titleIdOk } from "../profiles.ts";
import { CORE_ID, SHA256_HEX } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { AppBase } from "./app_base.ts";
import { AppCheats } from "./app_cheats.ts";
import {
  archiveStarts,
  checkContentDigest,
  encryptionHeader,
  encryptionOf,
  headerText,
  parse,
  plain,
  SAVE_KINDS,
  SLOT,
  UPLOAD_HOURS,
  UPLOADS_OPEN,
} from "./app_common.ts";
import { fileResponse } from "./files.ts";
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
import type { SaveFields, SaveStore } from "./saves.ts";

/** The save backup routes (SPEC.md § 9). */
export abstract class AppSaves extends AppCheats {
  // Save backups (SPEC.md § 9).

  protected get saves(): SaveStore {
    return this.saveStore as SaveStore;
  }

  /** A backup's platform (one is needed, SPEC.md § 9.1) and title id, of that platform's form. */
  static saveTarget(request: ServerRequest, titleId: string): string {
    const platform = platformOf(request, true) as string;
    if (!titleIdOk(platform, titleId)) throw badRequest(`${titleId.slice(0, 128)} is not a title id of ${platform}.`);
    return platform;
  }

  /** What a backup is sent with, checked (SPEC.md § 9.1, § 9.4, § 13). */
  protected saveFields(
    account: Account,
    platform: string,
    titleId: string,
    given: {
      kind?: string | undefined;
      slot?: string | undefined;
      version?: number | undefined;
      profile?: string | undefined;
      note?: string | undefined;
      encryption?: Encryption | undefined;
    },
  ): SaveFields {
    const kinds = profile(platform)?.saveKinds ?? [];
    if (
      given.kind !== undefined &&
      (!SAVE_KINDS.includes(given.kind) || (kinds.length > 0 && !kinds.includes(given.kind)))
    )
      throw badRequest(
        `kind is one of ${(kinds.length > 0 ? kinds : SAVE_KINDS).join(", ")} (SPEC.md § 9.1, Annex A).`,
      );
    if (given.slot !== undefined && !SLOT.test(given.slot))
      throw badRequest("slot is 1 to 64 letters, digits, '.', '_' and '-'.");
    if (given.version !== undefined && (!Number.isSafeInteger(given.version) || given.version < 0))
      throw badRequest("game_version_code is a whole number from 0.");
    if (given.profile !== undefined && !plain(given.profile, PROFILE))
      throw badRequest("profile: 64 bytes at most, without control characters.");
    if (given.note !== undefined && !plain(given.note, NOTE))
      throw badRequest("note: 120 bytes at most, without control characters.");
    if (given.encryption !== undefined && !this.offered("encrypted_saves"))
      throw badRequest("This server keeps no encrypted backup (SPEC.md § 9.4).");
    const fields: SaveFields = { platform, title_id: titleId };
    if (given.slot) fields.slot = given.slot;
    if (given.kind !== undefined) fields.kind = given.kind;
    if (given.version !== undefined) fields.game_version_code = given.version;
    if (given.profile) fields.profile = given.profile;
    if (given.note) fields.note = given.note;
    if (account.deviceName !== undefined) fields.device = account.deviceName;
    if (given.encryption !== undefined) fields.encryption = given.encryption;
    return fields;
  }

  /** A new backup's entry (SPEC.md § 9.1), its fields in the order the specification gives them. */
  static saveEntry(fields: SaveFields, size: number, sha256: string): Save {
    const { platform, title_id, ...rest } = fields;
    const save: Save = {
      platform,
      title_id,
      save_id: `s_${randomBytes(12).toString("base64url")}`,
      created: utc(),
      size,
      sha256,
    };
    for (const k of ["slot", "kind", "game_version_code", "profile", "note", "device", "encryption"] as const) {
      if (rest[k] !== undefined) (save as unknown as Record<string, unknown>)[k] = rest[k];
    }
    return save;
  }

  /** A backup kept: the oldest of its title beyond limits.saves_kept_per_title dropped, and its event (§ 18.2). */
  protected async saved(user: string, save: Save): Promise<void> {
    const same = (await this.saves.saves(user)).filter(
      (s) => s.platform === save.platform && s.title_id === save.title_id,
    );
    for (const old of same.slice(0, Math.max(0, same.length - this.savesKept)))
      await this.saves.delete(user, old.save_id);
    const data: Record<string, unknown> = {
      platform: save.platform,
      title_id: save.title_id,
      save_id: save.save_id,
      created: save.created,
    };
    if (save.device !== undefined) data["device"] = save.device;
    await this.emit("save", data, { user, platform: save.platform });
  }

  async hSaves(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const platform = platformOf(request);
    const titleId = request.query.get("title_id");
    if (titleId !== undefined && !CORE_ID.test(titleId))
      throw badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.");
    const all = await this.saves.saves(user);
    const order = new Map(all.map((s, i) => [s, i]));
    const saves = all
      .filter(
        (s) => (platform === undefined || s.platform === platform) && (titleId === undefined || s.title_id === titleId),
      )
      .sort((a, b) => {
        const ka = `${a.platform}\u0000${a.title_id}`;
        const kb = `${b.platform}\u0000${b.title_id}`;
        if (ka !== kb) return ka < kb ? -1 : 1;
        // Newest first per title (SPEC.md § 9.1, L-9.1-1).
        if (a.created !== b.created) return a.created < b.created ? 1 : -1;
        return (order.get(b) ?? 0) - (order.get(a) ?? 0);
      });
    const response = jsonResponse(request, { schema: SCHEMA, saves });
    response.headers.set("Cache-Control", "private, no-cache");
    return response;
  }

  async hSavePost(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const titleId = args[0] ?? "";
    const platform = AppSaves.saveTarget(request, titleId);
    if (request.body.length > this.saveBody)
      throw new HttpProblem(
        413,
        "too_large",
        `A backup in one request is ${this.saveBody} bytes at most: upload it (§ 9.3).`,
      );
    if (request.header("Content-Digest") === undefined)
      throw badRequest("Content-Digest: sha-256=:<base64>: is required (SPEC.md § 9.2).");
    const version = request.header("Lantern-Game-Version")?.trim();
    if (version !== undefined && !/^\d{1,15}$/.test(version)) throw badRequest("Lantern-Game-Version is an integer.");
    const encryption = request.header("Lantern-Save-Encryption");
    const fields = this.saveFields(account, platform, titleId, {
      kind: request.header("Lantern-Save-Kind")?.trim(),
      slot: request.header("Lantern-Save-Slot")?.trim(),
      version: version !== undefined ? Number(version) : undefined,
      profile: headerText(request, "Lantern-Profile", PROFILE),
      note: headerText(request, "Lantern-Note", NOTE),
      encryption: encryption !== undefined ? encryptionHeader(encryption) : undefined,
    });
    checkContentDigest(request);
    if (!archiveStarts(request.body, fields.encryption, true)) {
      throw badRequest(
        fields.encryption !== undefined
          ? "An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4)."
          : "A backup is a zip archive (SPEC.md § 9.1).",
      );
    }
    const save = AppSaves.saveEntry(
      fields,
      request.body.length,
      createHash("sha256").update(request.body).digest("hex"),
    );
    await this.saves.add(user, save, request.body);
    await this.saved(user, save);
    return jsonResponse(request, { schema: SCHEMA, ...save }, 201);
  }

  async hUploadOpen(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const doc = parse(models.readUploadRequest, readDocument(request), "An upload is {schema, size, sha256, …}");
    const titleId = args[0] ?? "";
    const platform = AppSaves.saveTarget(request, titleId);
    if (!Number.isSafeInteger(doc.size) || doc.size < 1 || !SHA256_HEX.test(doc.sha256))
      throw badRequest("size is a whole number from 1, and sha256 a lower-case hex SHA-256.");
    if (doc.size > this.saveSize)
      throw new HttpProblem(413, "too_large", `A backup is ${this.saveSize} bytes at most here (limits.save_size).`);
    const fields = this.saveFields(account, platform, titleId, {
      kind: doc.kind,
      slot: doc.slot,
      version: doc.game_version_code,
      profile: doc.profile,
      note: doc.note,
      encryption: doc.encryption !== undefined ? encryptionOf(doc.encryption) : undefined,
    });
    if ((await this.saves.uploads(user)).length >= UPLOADS_OPEN)
      throw slowDown(3600, `At most ${UPLOADS_OPEN} uploads open at once: finish or abandon one.`);
    const id = `u_${randomBytes(18).toString("base64url")}`;
    const expires = utc(new Date(Date.now() + UPLOAD_HOURS * 3600000));
    await this.saves.open({ id, user, fields, size: doc.size, sha256: doc.sha256, offset: 0, expires });
    const upload = `${this.base}/v1/uploads/${id}`;
    const response = jsonResponse(
      request,
      { schema: SCHEMA, upload, chunk_size: this.saveChunk, offset: 0, expires },
      201,
    );
    response.headers.set("Location", upload);
    response.headers.set("Cache-Control", "no-store");
    return response;
  }

  async hUpload(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const id = args[0] ?? "";
    const store = this.saves;
    const upload = await store.upload(id);
    // Only the account that opened an upload sees it (SPEC.md § 9.3).
    if (upload === undefined || upload.user !== user)
      throw notFound("No such upload: it finished, expired or was abandoned.");
    if (!(Date.parse(upload.expires) > Date.now())) {
      await store.abandon(id);
      throw new HttpProblem(410, "gone", "This upload expired: open another.");
    }
    const answer = (status: number, offset: number): ServerResponse => {
      const response = emptyResponse(request, status);
      response.headers.set("Upload-Offset", String(offset));
      response.headers.set("Cache-Control", "no-store");
      return response;
    };
    if (request.method === "HEAD") {
      const response = answer(204, upload.offset);
      response.headers.set("Upload-Length", String(upload.size));
      response.headers.set("Lantern-Chunk-Size", String(this.saveChunk)); // the upload's chunk_size (L-9.3-3)
      return response;
    }
    if (request.method === "DELETE") {
      await store.abandon(id);
      return emptyResponse(request);
    }
    if (
      (request.header("Content-Type") ?? "").split(";")[0]?.trim().toLowerCase() !== "application/offset+octet-stream"
    )
      throw badRequest("A chunk is application/offset+octet-stream (SPEC.md § 9.3).");
    const offsetText = request.header("Upload-Offset")?.trim() ?? "";
    if (!/^\d{1,15}$/.test(offsetText)) throw badRequest("Upload-Offset is the chunk's offset, an integer.");
    const chunk = request.body;
    if (chunk.length > this.saveChunk)
      throw new HttpProblem(413, "too_large", `A chunk is ${this.saveChunk} bytes at most (chunk_size).`);
    if (Number(offsetText) !== upload.offset) {
      throw new HttpProblem(409, "conflict", `This upload is at ${upload.offset}.`, {
        headers: { "Upload-Offset": String(upload.offset) },
      });
    }
    checkContentDigest(request); // a chunk that does not match its digest is not kept (422)
    if (upload.offset + chunk.length > upload.size)
      throw badRequest(`This chunk goes past the upload's size, ${upload.size} bytes.`);
    if (upload.offset === 0 && !archiveStarts(chunk, upload.fields.encryption, false)) {
      await store.abandon(id);
      throw badRequest(
        upload.fields.encryption !== undefined
          ? "An encrypted backup begins with LTNE2E01 and its key id (SPEC.md § 9.4); the upload was abandoned."
          : "A backup is a zip archive (SPEC.md § 9.1); the upload was abandoned.",
      );
    }
    const at = chunk.length > 0 ? await store.append(id, chunk) : upload.offset;
    if (at < upload.size) return answer(204, at);
    // The chunk that reaches the size ends the upload: the whole archive's SHA-256, checked (L-9.3-4).
    const save = AppSaves.saveEntry(upload.fields, upload.size, upload.sha256);
    if (!(await store.finish(id, save))) {
      throw new HttpProblem(
        422,
        "digest_mismatch",
        "The backup's SHA-256 is not the one announced: it was discarded.",
        {
          title: "Digest mismatch",
        },
      );
    }
    await this.saved(user, save);
    const response = jsonResponse(request, { schema: SCHEMA, ...save }, 201);
    response.headers.set("Upload-Offset", String(at));
    return response;
  }

  async hSave(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const user = AppBase.owner(account);
    const [titleId = "", saveId = ""] = args;
    const platform = platformOf(request);
    const save = (await this.saves.saves(user)).find(
      (s) => s.save_id === saveId && s.title_id === titleId && (platform === undefined || s.platform === platform),
    );
    if (save === undefined) throw notFound("No such backup.");
    if (request.method === "DELETE") {
      await this.saves.delete(user, saveId);
      return emptyResponse(request);
    }
    const file = await this.saves.file(user, saveId);
    if (file === undefined) throw notFound("No such backup.");
    return fileResponse(request, file);
  }
}
