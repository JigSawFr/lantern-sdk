// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Files written the way the package means them (dart:io only): a part that is
// never opened through a link planted at its name, a file that is published
// only once it is on disk, from a name nobody can guess. dart:io has no call
// for a file's mode: what a file made here gets is the process's umask.

import 'dart:io';
import 'dart:math';

final Random _random = Random.secure();

/// Refuses a link, or a folder, at [path]: a write through a link would go
/// to what the link points to.
Future<void> refuseLink(String path) async {
  final type = await FileSystemEntity.type(path, followLinks: false);
  if (type == FileSystemEntityType.link ||
      type == FileSystemEntityType.directory) {
    throw FileSystemException(
      'is a link or a folder: not written through',
      path,
    );
  }
}

/// Opens the part of a download for appending, after [refuseLink].
Future<IOSink> openPart(File part) async {
  await refuseLink(part.path);
  return part.openWrite(mode: FileMode.append);
}

/// Makes what [part] holds durable (an fsync), then renames it to [dest].
Future<void> commitPart(File part, String dest) async {
  await refuseLink(part.path);
  final file = await part.open(mode: FileMode.append);
  try {
    await file.flush();
  } finally {
    await file.close();
  }
  await part.rename(dest);
}

/// Writes [bytes] at [target] through a temporary file of an unguessable name
/// beside it, synced, then renamed over it: a reader sees the old file or the
/// new one. A link at [target] is replaced, not followed.
Future<void> writeAtomic(File target, List<int> bytes) async {
  await target.parent.create(recursive: true);
  final name = target.uri.pathSegments.last;
  final suffix = List.generate(
    12,
    (_) => _random.nextInt(16).toRadixString(16),
  ).join();
  final temporary = File('${target.parent.path}/.$name.$suffix.tmp');
  await refuseLink(temporary.path);
  try {
    final file = await temporary.open(mode: FileMode.writeOnly);
    try {
      await file.writeFrom(bytes);
      await file.flush();
    } finally {
      await file.close();
    }
    await temporary.rename(target.path);
  } catch (_) {
    if (await temporary.exists()) {
      await temporary.delete();
    }
    rethrow;
  }
}

/// A sink on a file made new at [target]: what is there is deleted first (a
/// link is deleted, not what it points to).
Future<IOSink> createReplacing(File target) async {
  final type = await FileSystemEntity.type(target.path, followLinks: false);
  if (type == FileSystemEntityType.directory) {
    throw FileSystemException('is a folder', target.path);
  }
  if (type != FileSystemEntityType.notFound) {
    await target.delete();
  }
  // Exclusive: a file or a link that appears between the delete and here makes
  // this throw instead of being written through
  await target.create(exclusive: true);
  return target.openWrite(mode: FileMode.writeOnlyAppend);
}
