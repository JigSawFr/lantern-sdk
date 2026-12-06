/**
 * Files written the way the SDK means them: a part that never follows a link planted at its name, a file
 * that is published only once synced, from a temporary name nobody can guess, and the folder synced after.
 */

import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { type FileHandle, mkdir, open, rename, unlink } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

// Zero where the system has no such flag (Windows): the other protections stay.
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/**
 * Opens the part of a download for writing, made with `mode` (the owner's alone by default). A link or any
 * file that is not a regular one at its name is refused (a planted link would redirect the write); `truncate`
 * empties it, `append` keeps its bytes and writes after them. The folder is made when it is missing.
 */
export async function openPart(
  path: string,
  options: { mode?: number; truncate?: boolean; append?: boolean } = {},
): Promise<FileHandle> {
  await mkdir(dirname(path), { recursive: true });
  const flags =
    constants.O_WRONLY |
    constants.O_CREAT |
    NOFOLLOW |
    (options.truncate === true ? constants.O_TRUNC : 0) |
    (options.append === true ? constants.O_APPEND : 0);
  const handle = await open(path, flags, options.mode ?? 0o600);
  if (!(await handle.stat()).isFile()) {
    await handle.close();
    throw new Error(`${path} is not a regular file`);
  }
  return handle;
}

/** Syncs a folder, best effort: a system that cannot open one for it (Windows) is let be. */
export async function syncFolder(path: string): Promise<void> {
  try {
    const handle = await open(path, "r");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    // not supported here
  }
}

/** Makes `handle` durable, closes it and renames `part` to `dest`, then syncs the folder of `dest`. */
export async function commitPart(handle: FileHandle, part: string, dest: string): Promise<void> {
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
  await rename(part, dest);
  await syncFolder(dirname(dest));
}

/**
 * Writes `data` at `path` through a temporary file of an unguessable name in its folder (made new, never
 * through a link), synced, then renamed over it: a reader sees the old file or the new one. A link at `path`
 * itself is replaced, not followed.
 */
export async function writeFileAtomic(path: string, data: string | Uint8Array, mode = 0o600): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const tmp = join(dirname(path), `.${basename(path)}.${randomBytes(6).toString("hex")}.tmp`);
  const handle = await open(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, mode);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } catch (e) {
    await handle.close().catch(() => undefined);
    await unlink(tmp).catch(() => undefined);
    throw e;
  }
  await handle.close();
  try {
    await rename(tmp, path);
  } catch (e) {
    await unlink(tmp).catch(() => undefined);
    throw e;
  }
  await syncFolder(dirname(path));
}
