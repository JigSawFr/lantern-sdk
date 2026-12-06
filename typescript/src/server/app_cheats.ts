import { SCHEMA } from "../base.ts";
import type { CheatSet } from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { CHEAT_SET, NOTE } from "../limits.ts";
import { profile, titleIdOk } from "../profiles.ts";
import { BUILD_ID, CORE_ID, isPlatform } from "../vocabulary.ts";
import { utc } from "./accounts.ts";
import { CHEAT_BODY, CHEAT_HEX, CHEAT_LINE, CHEAT_SOURCE, fold, parse, plain } from "./app_common.ts";
import { AppTitles } from "./app_titles.ts";
import { fileResponse } from "./files.ts";
import {
  badRequest,
  emptyResponse,
  HttpProblem,
  jsonResponse,
  methodNotAllowed,
  notFound,
  platformOf,
  readDocument,
  type ServerRequest,
  type ServerResponse,
} from "./http.ts";
import type { Account, CheatInit, Library } from "./library.ts";

/** The cheats and sections routes (SPEC.md § 10, § 6.5). */
export abstract class AppCheats extends AppTitles {
  // Cheats (SPEC.md § 10).

  async hCheats(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const titleId = request.query.get("title_id");
    const buildId = request.query.get("build_id");
    if (titleId !== undefined && !CORE_ID.test(titleId))
      throw badRequest("title_id is 1 to 128 letters, digits, '.', '_' and '-'.");
    if (buildId !== undefined && !BUILD_ID.test(buildId))
      throw badRequest("build_id is 1 to 64 letters, digits, '.', '_' and '-'.");
    const hide = await this.hides(account);
    const key = (c: CheatSet): string =>
      [c.platform, c.title_id, c.build_id ?? "", fold(c.source), c.id].join("\u0000");
    const sets = (await this.library.cheats())
      .filter(
        (c) =>
          !hide(c.platform, c.title_id) &&
          (platform === undefined || c.platform === platform) &&
          (titleId === undefined || c.title_id === titleId) &&
          (buildId === undefined || c.build_id === buildId),
      )
      .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
    return jsonResponse(request, { schema: SCHEMA, cheats: sets });
  }

  async hCheatText(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const platform = platformOf(request);
    const hide = await this.hides(account);
    const found = (await this.library.cheats()).filter(
      (c) => c.id === args[0] && (platform === undefined || c.platform === platform) && !hide(c.platform, c.title_id),
    );
    const file = found.length > 0 ? await this.library.cheatFile(args[0] ?? "") : undefined;
    if (file === undefined) throw notFound("No such cheat set.");
    return fileResponse(request, file);
  }

  /** A cheat set to write (SPEC.md § 10), checked: its place, source, note, size and format (Annex A). */
  protected cheatInit(request: ServerRequest): CheatInit {
    const doc = parse(
      models.readCheatWrite,
      readDocument(request, CHEAT_BODY, { text: CHEAT_BODY }), // a set's text is 1 MiB at most (§ 13), not 4 KiB
      "A cheat set is {schema, platform, title_id, build_id?, source?, note?, text}",
    );
    const platform = doc.platform;
    if (!isPlatform(platform)) throw badRequest("platform is a platform's name (SPEC.md § 4.3).");
    const prof = profile(platform);
    if (prof !== undefined && prof.cheats === undefined) throw badRequest(`${platform} has no cheats (Annex A).`);
    if (!titleIdOk(platform, doc.title_id)) throw badRequest(`title_id is not a title id of ${platform}.`);
    const buildForm = prof?.cheats?.buildId;
    if (buildForm !== undefined && (doc.build_id === undefined || !buildForm.test(doc.build_id)))
      throw badRequest(`build_id is the game's build, in ${platform}'s form (Annex A).`);
    if (doc.build_id !== undefined && !BUILD_ID.test(doc.build_id))
      throw badRequest("build_id is 1 to 64 letters, digits, '.', '_' and '-'.");
    const source = doc.source ?? "Lantern";
    if (!CHEAT_SOURCE.test(source))
      throw badRequest("source is 1 to 64 letters, digits, spaces and . ' ( ) -, a letter or a digit first.");
    if (doc.note !== undefined && !plain(doc.note, NOTE))
      throw badRequest("note: 120 bytes at most, without control characters.");
    if (Buffer.byteLength(doc.text) > CHEAT_SET)
      throw new HttpProblem(413, "too_large", `A cheat set is ${CHEAT_SET} bytes at most (SPEC.md § 13).`);
    // biome-ignore lint/suspicious/noControlCharactersInRegex: control characters are what it finds
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(doc.text))
      throw badRequest("text has a control character.");
    if (CHEAT_HEX.includes(platform)) {
      const lines = doc.text.split(/\r\n|\r|\n/);
      const bad = lines.findIndex((line) => !CHEAT_LINE.test(line));
      if (bad >= 0) throw badRequest(`line ${bad + 1} is neither a [name] nor words of 8 hex digits (Annex A).`);
    }
    const init: CheatInit = { platform, title_id: doc.title_id, source, text: doc.text, updated: utc() };
    if (doc.build_id !== undefined) init.build_id = doc.build_id;
    if (doc.note !== undefined) init.note = doc.note;
    return init;
  }

  /** The library's writes (405 without them, SPEC.md § 10), for a caller with cheats.write (403 otherwise). */
  protected cheatWriter(account: Account): Required<Pick<Library, "writeCheat" | "deleteCheat">> {
    const { writeCheat, deleteCheat } = this.library;
    if (writeCheat === undefined || deleteCheat === undefined) throw methodNotAllowed(["GET", "HEAD"]);
    if (!account.scopes.has("cheats.write"))
      throw new HttpProblem(403, "forbidden", "This account lacks the scope cheats.write.");
    return { writeCheat: writeCheat.bind(this.library), deleteCheat: deleteCheat.bind(this.library) };
  }

  static sameCheat(c: CheatSet, init: CheatInit): boolean {
    return (
      c.platform === init.platform &&
      c.title_id === init.title_id &&
      (c.build_id ?? "") === (init.build_id ?? "") &&
      fold(c.source) === fold(init.source)
    );
  }

  /** A library that does not tell its changes itself gets them told (the event `library`, SPEC.md § 18.2). */
  protected async cheatsChanged(...sets: CheatSet[]): Promise<void> {
    if (this.library.subscribe !== undefined) return;
    await this.libraryChanged(sets.map((c) => ({ family: "cheats", platform: c.platform, titleId: c.title_id })));
  }

  async hCheatPost(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const writer = this.cheatWriter(account);
    const init = this.cheatInit(request);
    const hide = await this.hides(account);
    if (hide(init.platform, init.title_id))
      throw new HttpProblem(403, "forbidden", "This device's rating cap does not let it write that title's cheats.");
    if ((await this.library.cheats()).some((c) => AppCheats.sameCheat(c, init)))
      throw new HttpProblem(
        409,
        "conflict",
        "A set of that platform, title, build and source exists: PUT replaces it.",
      );
    const cheat = await writer.writeCheat(init);
    await this.cheatsChanged(cheat);
    return jsonResponse(request, { schema: SCHEMA, ...cheat }, 201);
  }

  async hCheatWrite(request: ServerRequest, account: Account, args: string[]): Promise<ServerResponse> {
    const writer = this.cheatWriter(account);
    const id = args[0] ?? "";
    const platform = platformOf(request);
    const hide = await this.hides(account);
    const sets = await this.library.cheats();
    const set = sets.find(
      (c) => c.id === id && (platform === undefined || c.platform === platform) && !hide(c.platform, c.title_id),
    );
    if (set === undefined) throw notFound("No such cheat set.");
    if (request.method === "DELETE") {
      if (!(await writer.deleteCheat(id))) throw notFound("No such cheat set.");
      await this.cheatsChanged(set);
      return emptyResponse(request);
    }
    const init = this.cheatInit(request);
    if (hide(init.platform, init.title_id))
      throw new HttpProblem(403, "forbidden", "This device's rating cap does not let it write that title's cheats.");
    if (sets.some((c) => c.id !== id && AppCheats.sameCheat(c, init)))
      throw new HttpProblem(409, "conflict", "Another set has that platform, title, build and source.");
    const cheat = await writer.writeCheat(init, id);
    await this.cheatsChanged(set, cheat);
    return emptyResponse(request);
  }

  // Sections (SPEC.md § 6.5).

  async hSections(request: ServerRequest, account: Account): Promise<ServerResponse> {
    const platform = platformOf(request);
    const hide = await this.hides(account);
    const apps = new Map((await this.library.apps()).map((a) => [a.id, a]));
    const sections: Record<string, unknown>[] = [];
    for (const section of (await this.library.sections?.(request.languages)) ?? []) {
      // Only the apps the caller sees, of its platform: a shelf left empty by that is left out.
      const ids = section.apps.filter((id) => {
        const a = apps.get(id);
        return a !== undefined && (platform === undefined || a.platform === platform) && !hide(a.platform, a.title_id);
      });
      if (ids.length === 0 && section.apps.length > 0) continue;
      sections.push({ id: section.id, title: section.title, apps: ids });
    }
    return jsonResponse(request, { schema: SCHEMA, sections });
  }
}
