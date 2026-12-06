// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server serves: a [LanternLibrary] of apps and their files, and one
/// held in memory for demos, tests and small servers.
library;

import 'dart:io' as io;
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show Sha256Sink, sha256Hex;
import '../generated/models.dart';
import '../limits.dart' as limits;
import '../profiles.dart' show titleIdOk;
import '../signatures.dart' show toBase64Url;
import '../variants.dart' show includesMax, requiresMax;
import '../vocabulary.dart' as vocabulary;
import 'problem.dart';
import 'time.dart';

/// A file a library serves: its size, its SHA-256 (which a server never
/// computes while it answers) and a way to read the bytes of a range.
final class LibraryFile {
  /// The size in bytes.
  final int size;

  /// The SHA-256 of the whole file, 64 lower-case hex digits.
  final String sha256;

  /// The media type; `application/octet-stream` when empty.
  final String contentType;

  /// The bytes from [start] up to, not including, `end`.
  final Stream<List<int>> Function(int start, int end) open;

  /// A file.
  const LibraryFile({
    required this.size,
    required this.sha256,
    required this.open,
    this.contentType = '',
  });

  /// A file held in memory.
  factory LibraryFile.fromBytes(List<int> data, {String contentType = ''}) {
    final bytes = Uint8List.fromList(data);
    return LibraryFile(
      size: bytes.length,
      sha256: sha256Hex(bytes),
      contentType: contentType,
      open: (start, end) => Stream.value(bytes.sublist(start, end)),
    );
  }

  /// A file on disk, hashed now by reading it once.
  static Future<LibraryFile> fromPath(
    String path, {
    String contentType = '',
  }) async {
    final file = io.File(path);
    final digest = await _hash(file);
    return LibraryFile(
      size: await file.length(),
      sha256: digest,
      contentType: contentType,
      open: file.openRead,
    );
  }

  /// The strong `ETag` of the file: the first 128 bits of its SHA-256.
  String get etag => '"${sha256.substring(0, 32)}"';
}

Future<String> _hash(io.File file) async {
  final sink = Sha256Sink();
  await for (final chunk in file.openRead()) {
    sink.add(chunk);
  }
  return sink.closeHex();
}

/// What a server serves. A library is asked for what it has when a request
/// needs it; it answers, or throws a [ServerProblem] to answer with it. Any
/// other error is a 500, told to `ServerOptions.onError`.
abstract class LanternLibrary {
  /// A library.
  const LanternLibrary();

  /// The apps, their `file` the path of their bytes (`<base>/v1/files/<id>`) or
  /// an id alone, which the server completes.
  Future<List<App>> apps();

  /// The bytes of the file named by [id].
  Future<LibraryFile> file(String id);

  /// Whether the library has the family (`titles`, `homebrew`…): none yet here.
  bool offers(String family) => false;
}

/// The path of a file's bytes under [base].
String filePath(String base, String id) => '$base/v1/files/$id';

String _randomId(Entropy entropy, String prefix, int count) {
  final raw = Uint8List(count);
  entropy(raw);
  return '$prefix${toBase64Url(raw)}';
}

void _checkApp(App app) {
  if ((app.requires?.length ?? 0) > requiresMax ||
      (app.includes?.length ?? 0) > includesMax) {
    throw ArgumentError(
      'an app has $requiresMax requires at most and $includesMax includes',
    );
  }
  final long = [app.name, app.versionName].whereType<String>().any(
    (text) => limits.utf8Length(text) > limits.stringBytes,
  );
  if (long || limits.utf8Length(app.format) > limits.pathPartBytes) {
    throw ArgumentError('a name or a version name is 4096 bytes at most');
  }
  if (app.versionCode < 0) {
    throw ArgumentError('version_code is not negative');
  }
}

App _rebuilt(
  App a, {
  String? id,
  int? size,
  String? sha256,
  String? file,
  String? added,
}) => App(
  id: id ?? a.id,
  platform: a.platform,
  titleId: a.titleId,
  appId: a.appId,
  type: a.type,
  versionCode: a.versionCode,
  versionName: a.versionName,
  name: a.name,
  size: size ?? a.size,
  format: a.format,
  requires: a.requires,
  includes: a.includes,
  sha256: sha256 ?? a.sha256,
  added: added ?? a.added,
  file: file ?? a.file,
  atlas: a.atlas,
  installedSize: a.installedSize,
  mirrors: a.mirrors,
  chunks: a.chunks,
  extra: a.extra,
);

/// A library held in memory: apps added one by one with their bytes.
final class MemoryLibrary extends LanternLibrary {
  /// The path every route lives under.
  final String base;
  final Entropy _entropy;
  final int Function() _clock;
  final List<App> _apps = <App>[];
  final Map<String, LibraryFile> _files = <String, LibraryFile>{};

  /// An empty library for a server whose routes live under [base]. [entropy]
  /// draws the ids, [clock] (Unix seconds) dates what is added.
  MemoryLibrary(
    this.base, {
    Entropy entropy = secureEntropy,
    int Function()? clock,
  }) : _entropy = entropy,
       _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch ~/ 1000);

  /// Adds [app] with its [file]: the size, the digest and the path of the file
  /// are the file's; an id is made when [app] has none; `added` is now unless
  /// it is set. Throws an [ArgumentError] for an app SPEC.md does not allow.
  App addApp(App app, LibraryFile file) {
    if (!vocabulary.sha256Form.hasMatch(file.sha256)) {
      throw ArgumentError(
        'a file needs its SHA-256 (hashed before it is listed) and its bytes',
      );
    }
    if (!vocabulary.isPlatform(app.platform) || app.platform == 'web') {
      throw ArgumentError(
        '"${app.platform}" is not a platform a server serves (SPEC.md Annex A.7)',
      );
    }
    for (final id in [app.titleId, app.appId]) {
      if (!vocabulary.coreId.hasMatch(id)) {
        throw ArgumentError(
          '"$id" is not a title or app id: 1 to 128 letters, digits, ".", "_" and "-"',
        );
      }
    }
    if (!titleIdOk(app.platform, app.titleId)) {
      throw ArgumentError('"${app.titleId}" is not a ${app.platform} title id');
    }
    _checkApp(app);
    final fileId = _randomId(_entropy, 'f_', 12);
    final id = app.id.isEmpty ? _randomId(_entropy, 'a_', 9) : app.id;
    if (_apps.any((a) => a.id == id)) {
      throw ArgumentError('the app id $id is taken');
    }
    final added = _rebuilt(
      app,
      id: id,
      size: file.size,
      sha256: file.sha256,
      file: filePath(base, fileId),
      added: app.added ?? formatRfc3339(_clock()),
    );
    _apps.add(added);
    _files[fileId] = file;
    return added;
  }

  /// [addApp] with the bytes in memory.
  App addAppBytes(App app, List<int> data) =>
      addApp(app, LibraryFile.fromBytes(data));

  /// [addApp] with a file on disk.
  Future<App> addAppFile(App app, String path) async =>
      addApp(app, await LibraryFile.fromPath(path));

  /// Removes the app with [id], and its file.
  void removeApp(String id) {
    final at = _apps.indexWhere((a) => a.id == id);
    if (at < 0) {
      return;
    }
    final app = _apps.removeAt(at);
    _files.remove(app.file.split('/').last);
  }

  @override
  Future<List<App>> apps() async => List<App>.of(_apps);

  @override
  Future<LibraryFile> file(String id) async =>
      _files[id] ??
      (throw ServerProblem.notFound('No such file; read the app again.'));
}
