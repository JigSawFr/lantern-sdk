import { DocumentError, SCHEMA } from "../base.ts";
import { utf8Length } from "../bytes.ts";
import type { CheatSet, CheatSets } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { CHEAT_SET } from "../limits.ts";
import { BUILD_ID, CORE_ID, isPlatform } from "../vocabulary.ts";
import { listing, platformQuery, segment } from "./client_common.ts";
import { ClientSaves } from "./client_saves.ts";

/** Cheats (SPEC.md § 10). */
export abstract class ClientCheats extends ClientSaves {
  // Cheats (SPEC.md § 10).

  cheats(options: { titleId?: string; buildId?: string; platform?: string } = {}): Promise<CheatSets> {
    const query = [
      ...platformQuery(options.platform),
      ...listing(undefined, undefined, { title_id: options.titleId, build_id: options.buildId }),
    ];
    return this.send({ method: "GET", path: "/cheats", what: "cheats", query, read: models.readCheatSets });
  }

  /** A set's text, checked against its size and SHA-256 (1 MiB at most). */
  async cheatText(cheat: CheatSet): Promise<string> {
    if (cheat.size > CHEAT_SET)
      throw new DocumentError(`cheat set ${cheat.id}: ${cheat.size} bytes, above ${CHEAT_SET}`);
    await this.ensureBase();
    const data = await this.fetchFile(this.v1(`/cheats/${segment(cheat.id)}`), {
      sha256: cheat.sha256,
      size: cheat.size,
    });
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(data);
    } catch {
      throw new DocumentError(`cheat set ${cheat.id}: not UTF-8 text`);
    }
  }

  // Cheats, written (SPEC.md § 10).

  protected cheatWrite(
    platform: string,
    titleId: string,
    text: string,
    o: { buildId?: string; source?: string; note?: string },
  ): object {
    if (!isPlatform(platform) || !CORE_ID.test(titleId)) throw new RangeError("a platform's name and a title id");
    if (o.buildId !== undefined && !BUILD_ID.test(o.buildId))
      throw new RangeError("buildId is 1 to 64 letters, digits, '.', '_' and '-'");
    if (utf8Length(text) > CHEAT_SET) throw new RangeError(`a cheat set is ${CHEAT_SET} bytes at most`);
    const doc: Record<string, unknown> = { schema: SCHEMA, platform, title_id: titleId };
    if (o.buildId !== undefined) doc["build_id"] = o.buildId;
    if (o.source !== undefined) doc["source"] = o.source;
    if (o.note !== undefined) doc["note"] = o.note;
    doc["text"] = text;
    return doc;
  }

  /** A new set (scope cheats.write): the set; Conflict when the same one exists (replace it). */
  createCheat(
    platform: string,
    titleId: string,
    text: string,
    options: { buildId?: string; source?: string; note?: string } = {},
  ): Promise<CheatSet> {
    const body = this.cheatWrite(platform, titleId, text, options);
    return this.send({
      method: "POST",
      path: "/cheats",
      what: "cheat set",
      body,
      statuses: [201],
      read: models.readCheatSet,
    });
  }

  replaceCheat(
    cheatId: string,
    platform: string,
    titleId: string,
    text: string,
    options: { buildId?: string; source?: string; note?: string } = {},
  ): Promise<void> {
    const body = this.cheatWrite(platform, titleId, text, options);
    return this.send<void>({
      method: "PUT",
      path: `/cheats/${segment(cheatId)}`,
      what: "cheat set",
      body,
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    });
  }

  async deleteCheat(cheatId: string): Promise<void> {
    await this.ensureBase();
    await this.delete(this.v1(`/cheats/${segment(cheatId)}`), "cheat set");
  }
}
