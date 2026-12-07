// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Static libraries (SPEC.md § 21): a library served as files, on a web host or
/// on a storage read with no server at all.
///
/// This holds the layout (each read route's file below the library's root,
/// [Layout]), the rule for the paths its documents hold ([relativeOk]), and
/// [StaticLibrary], which reads one over any [StaticSource]: HTTP(S) over the
/// caller's [Transport] ([TransportSource]), or a folder (`FolderSource`, in
/// `package:lantern_protocol/io.dart`). [findLibrary] tells a server from a
/// static library at an address (L-21.3-3).
///
/// What a static library cannot answer, the reader computes from its pages
/// (§ 21.3): what a device is missing (§ 6.3's rules, L-21.3-2) and the updates
/// of homebrew. Every file it reads is checked by its size and SHA-256, as from
/// a server (L-21.3-1), and its documents are JSON whatever their
/// `Content-Type`. A document of a newer `schema` is a [NewerSchemaException]:
/// treat it as absent, and never write over it.
library;

import 'dart:async';
import 'dart:typed_data';

import 'chunks.dart';
import 'client.dart' show DeltaReport;
import 'digest.dart';
import 'documents.dart';
import 'download.dart';
import 'error.dart';
import 'generated/models.dart';
import 'homebrew.dart' show checkPackage;
import 'http.dart' show contentRange, originOf, plainHttpAllowed;
import 'limits.dart'
    show cheatSet, chunkIndex, clip, jsonDocument, loadJson, pages;
import 'missing.dart';
import 'release.dart';
import 'transport.dart';
import 'vocabulary.dart' show isLowerSha256, isPlatform;

/// The handshake's file (SPEC.md § 21.1).
const String staticHandshake = 'lantern.json';

/// The families a static library cannot offer (SPEC.md § 21.2, L-21.2-1): its
/// handshake gives 0 to each.
const List<String> notStatic = <String>[
  'changes',
  'sections',
  'saves',
  'encrypted_saves',
  'requests',
  'pairing',
  'signatures',
  'admin',
  'events',
  'peers',
  'sync',
];

/// The most a path may hold (SPEC.md § 21.1, L-21.1-2).
const int _pathMax = 4096;

String _segment(String value, String what) {
  if (value.isEmpty ||
      value.contains('/') ||
      value.contains(r'\') ||
      value == '.' ||
      value == '..') {
    throw DocumentException('a $what is needed', 'path');
  }
  return value;
}

int _page(int page) {
  if (page < 1) {
    throw const DocumentException('pages count from 1', 'page');
  }
  return page;
}

String _named(String sha256, String what) {
  if (!isLowerSha256(sha256)) {
    throw DocumentException('$what is named by its SHA-256', 'path');
  }
  return sha256;
}

/// The file of each read route, relative to the root (SPEC.md § 21.1).
///
/// Each throws a [DocumentException] when a part is empty, holds a `/` or a
/// `\`, or is `.` or `..`; for a page below 1; for a file that is not named by
/// a lower-case SHA-256.
abstract final class Layout {
  /// The handshake, `lantern.json`.
  static String handshake() => staticHandshake;

  /// Page [page] (from 1) of a platform's apps.
  static String apps(String platform, int page) =>
      'v1/apps/${_segment(platform, 'platform')}/pages/${_page(page)}.json';

  /// Page [page] (from 1) of a platform's titles.
  static String titles(String platform, int page) =>
      'v1/titles/${_segment(platform, 'platform')}/pages/${_page(page)}.json';

  /// Page [page] (from 1) of a platform's homebrew.
  static String homebrewPage(String platform, int page) =>
      'v1/homebrew/${_segment(platform, 'platform')}/pages/'
      '${_page(page)}.json';

  /// One title.
  static String title(String platform, String titleId) =>
      'v1/titles/${_segment(platform, 'platform')}/'
      '${_segment(titleId, 'title id')}.json';

  /// One homebrew entry, with its manifests.
  static String homebrew(String platform, String id) =>
      'v1/homebrew/${_segment(platform, 'platform')}/'
      '${_segment(id, 'homebrew id')}.json';

  /// A title's cheat sets.
  static String cheats(String platform, String titleId) =>
      'v1/cheats/${_segment(platform, 'platform')}/'
      '${_segment(titleId, 'title id')}.json';

  /// A cheat set's text.
  static String cheatText(String id) =>
      'v1/cheats/${_segment(id, 'cheat set id')}.txt';

  /// A file, named by its SHA-256 (lower-case hex).
  static String blob(String sha256) =>
      'v1/blobs/sha256/${_named(sha256, 'a blob')}';

  /// A file's chunk index, named by the file's SHA-256 (lower-case hex).
  static String chunks(String sha256) =>
      'v1/chunks/sha256/${_named(sha256, 'a chunk index')}.json';
}

bool _asciiAlpha(int c) => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);

bool _schemeChar(int c) =>
    _asciiAlpha(c) ||
    (c >= 0x30 && c <= 0x39) ||
    c == 0x2b ||
    c == 0x2e ||
    c == 0x2d;

/// Whether a document's `file` or image `url` is a path relative to the root
/// (SPEC.md § 21.1, L-21.1-2): no scheme, no leading `/`, no `..` part, no `\`,
/// no control character, no query.
bool relativeOk(String path) {
  if (path.isEmpty ||
      path.runes.length > _pathMax ||
      path.startsWith('/') ||
      path.contains(r'\') ||
      path.contains('?') ||
      path.contains('#')) {
    return false;
  }
  final chars = path.runes.toList();
  if (chars.any((c) => c < 0x20 || c == 0x7f)) {
    return false;
  }
  if (_asciiAlpha(chars.first)) {
    for (final c in chars.skip(1)) {
      if (!_schemeChar(c)) {
        if (c == 0x3a) {
          return false; // a scheme
        }
        break;
      }
    }
  }
  return !path.split('/').contains('..');
}

DocumentException _notBelow(String rel) =>
    DocumentException('${clip(rel, 80)} is not a path below the root', 'path');

/// Where a static library's files are read from: a web host, a folder.
abstract interface class StaticSource {
  /// What it is, for errors.
  String describe();

  /// A file's bytes, [limit] at most; `null` when it is not there.
  ///
  /// Throws a [DocumentException] beyond [limit] or for a path that is not
  /// below the root; a [TransportException] when the read fails.
  Future<Uint8List?> read(String rel, int limit);

  /// A file's bytes as a stream; `null` when it is not there.
  ///
  /// Throws as [read].
  Future<Stream<List<int>>?> open(String rel);

  /// Whether [range] works: a source without it reads a file whole (SPEC.md
  /// § 22.3, L-22.3-4).
  bool get ranges;

  /// The bytes [start] to [end] (inclusive) of a file, exactly those; `null`
  /// when it is not there.
  ///
  /// Throws as [read]; an [UnexpectedResponseException] or a
  /// [DocumentException] when the source gives anything but those bytes.
  Future<Uint8List?> range(String rel, int start, int end);
}

/// A static library over HTTP(S), the requests sent by the caller's
/// [Transport]: HTTPS, or plain HTTP on loopback (SPEC.md § 2, § 21.3). No
/// credential is sent and no redirect is followed; whatever the `Content-Type`,
/// a document is read as JSON. The files are asked for without a content coding
/// (`Accept-Encoding: identity`): a transport that decodes one hands over the
/// bytes decoded, and one that does not gets a file it can check.
final class TransportSource implements StaticSource {
  /// What sends the requests.
  final Transport transport;

  /// The root, ending in `/`.
  final Uri root;

  /// The wait for an answer's headers, and between two reads of its body.
  final Duration timeout;

  /// The `User-Agent` it sends.
  final String userAgent;

  TransportSource._(this.transport, this.root, this.timeout, this.userAgent);

  /// The library at [root] (an address, with or without its last `/`).
  ///
  /// Throws a [DocumentException] when [root] is not an absolute http(s) URL or
  /// has a query; an [InsecureTransportException] for plain HTTP off loopback.
  factory TransportSource(
    Transport transport,
    String root, {
    Duration timeout = const Duration(seconds: 30),
    String userAgent = defaultUserAgent,
  }) {
    originOf(root);
    final Uri url;
    try {
      url = Uri.parse(root);
    } on FormatException {
      throw DocumentException('${clip(root, 100)} is not an address', 'root');
    }
    if (url.hasQuery || url.hasFragment) {
      throw const DocumentException(
        "a static library's root has no query",
        'root',
      );
    }
    if (!plainHttpAllowed(root)) {
      throw InsecureTransportException(
        '${clip(root, 100)}: plain HTTP is allowed only to a loopback address '
        '(SPEC.md § 2)',
      );
    }
    final path = url.path.endsWith('/') ? url.path : '${url.path}/';
    return TransportSource._(
      transport,
      url.replace(path: path),
      timeout,
      userAgent,
    );
  }

  @override
  String describe() => root.toString();

  /// The answer to a GET of [rel] with status [ok]; `null` for a 404 or a 410.
  Future<Response?> _get(String rel, (int, int)? range, int ok) async {
    if (!relativeOk(rel)) {
      throw _notBelow(rel);
    }
    final Uri url;
    try {
      url = root.resolve(rel);
    } on FormatException {
      throw _notBelow(rel);
    }
    final headers = Headers()
      ..set('User-Agent', userAgent)
      ..set('Accept', '*/*')
      ..set('Accept-Encoding', 'identity');
    if (range != null) {
      headers.set('Range', 'bytes=${range.$1}-${range.$2}');
    }
    final response = await transport.send(
      Request(method: 'GET', url: url.toString(), headers: headers),
      timeout: timeout,
    );
    if (response.status == 404 || response.status == 410) {
      await _drain(response);
      return null;
    }
    if (response.status != ok) {
      // A redirect is not followed: a static library's files are not routes
      // (§ 2.4).
      await _drain(response);
      throw UnexpectedResponseException(
        '${clip(rel, 80)}: status ${response.status}',
        response.status,
      );
    }
    final coding = response.headers['Content-Encoding'];
    if (coding != null && coding.trim().toLowerCase() != 'identity') {
      await _drain(response);
      throw UnexpectedResponseException(
        '${clip(rel, 80)}: served with Content-Encoding "${clip(coding, 40)}"',
        response.status,
      );
    }
    return response;
  }

  static Future<void> _drain(Response response) =>
      response.body.drain<void>().onError((_, _) {});

  @override
  Future<Uint8List?> read(String rel, int limit) async {
    final response = await _get(rel, null, 200);
    return response == null ? null : readBody(response.body, limit, rel);
  }

  @override
  Future<Stream<List<int>>?> open(String rel) async =>
      (await _get(rel, null, 200))?.body;

  @override
  bool get ranges => true;

  /// A 206 whose `Content-Range` is the one asked for, read up to its length
  /// and no more (L-22.3-3).
  @override
  Future<Uint8List?> range(String rel, int start, int end) async {
    if (start < 0 || end < start) {
      throw DocumentException('a range that ends before it starts', rel);
    }
    final response = await _get(rel, (start, end), 206);
    if (response == null) {
      return null;
    }
    final given = contentRange(response.headers['Content-Range'] ?? '');
    if (given == null || given.$1 != start || given.$2 != end) {
      await _drain(response);
      throw UnexpectedResponseException(
        '${clip(rel, 80)}: Content-Range is not bytes $start-$end',
        206,
      );
    }
    final length = end - start + 1;
    final Uint8List data;
    try {
      data = await readBody(response.body, length, rel);
    } on DocumentException {
      throw DocumentException('more than the $length bytes asked for');
    }
    if (data.length != length) {
      throw DocumentException('${data.length} bytes for a range of $length');
    }
    return data;
  }
}

/// A document of the library: JSON whatever its type, within SPEC.md § 13's
/// limits, of a `schema` this library reads. `null` when the file is not there.
///
/// Throws a [NewerSchemaException] for a newer `schema` (treat the document as
/// absent); a [DocumentException] for one that is not a [T].
Future<T?> readStaticDocument<T>(
  StaticSource source,
  String rel,
  T Function(Object? data, String where) from,
) async {
  final raw = await source.read(rel, jsonDocument);
  if (raw == null) {
    return null;
  }
  final doc = loadJson(raw, jsonDocument, rel);
  final found = schemaOf(doc, rel);
  if (found > schema) {
    throw NewerSchemaException(rel, found);
  }
  try {
    return from(doc, rel);
  } on FormatException catch (error) {
    throw DocumentException(clip(error.message, 160), rel);
  }
}

/// The most items a listing holds by default, over all its pages.
const int staticItemsMax = 1000000;

/// One page of a listing: its items, and the cursor of the next page.
typedef _Page<I> = (List<I>, String?);

/// A static library read as a client reads a server (SPEC.md § 21.3): its
/// handshake, pages, titles, homebrew and cheat sets, and its files checked by
/// their size and SHA-256.
final class StaticLibrary<S extends StaticSource> {
  /// Where its files are read from.
  final S source;

  /// Its handshake.
  final Handshake handshake;

  /// The most items a listing holds, over all its pages: 10 000 pages are
  /// allowed, and a hostile library would fill each of them.
  final int itemsMax;

  StaticLibrary._(this.source, this.handshake, this.itemsMax);

  /// Reads a static library's `lantern.json`.
  ///
  /// Throws an [UnexpectedResponseException] (404) when there is none; a
  /// [DocumentException] for a handshake without `static` or that does not
  /// follow version 1; a [NewerSchemaException] for a newer one.
  ///
  /// A listing of more than [itemsMax] items, over all its pages, is refused
  /// with a [DocumentException].
  static Future<StaticLibrary<S>> open<S extends StaticSource>(
    S source, {
    int itemsMax = staticItemsMax,
  }) async {
    final hello = await readStaticDocument(
      source,
      staticHandshake,
      Handshake.fromJson,
    );
    if (hello == null) {
      throw UnexpectedResponseException(
        '${source.describe()}: no $staticHandshake',
        404,
      );
    }
    if (hello.static == null) {
      throw const DocumentException(
        'a handshake without static: not a static library',
        staticHandshake,
      );
    }
    if (!hello.versions.contains(1)) {
      throw const DocumentException(
        'the library does not follow version 1 of the protocol',
      );
    }
    return StaticLibrary._(source, hello, itemsMax);
  }

  /// When its files were written: a client reads its pages again when this
  /// changed (§ 21.3).
  String get generated => handshake.static?.generated ?? '';

  /// The platforms it holds.
  List<String> get platforms => handshake.platforms;

  static String _platform(String platform) {
    if (!isPlatform(platform)) {
      throw DocumentException(
        '${clip(platform, 40)} is not a platform\'s name',
        'platform',
      );
    }
    return platform;
  }

  /// Every item of a platform's pages, chained by `next` (§ 21.1).
  Future<List<I>> _listing<L, I>(
    String platform,
    String Function(String platform, int page) path,
    L Function(Object? data, String where) from,
    _Page<I> Function(L page) split,
  ) async {
    final name = _platform(platform);
    final out = <I>[];
    if (!handshake.platforms.contains(name)) {
      return out;
    }
    for (var n = 1; n <= pages; n++) {
      final rel = path(name, n);
      final page = await readStaticDocument(source, rel, from);
      if (page == null) {
        if (n == 1) {
          return out; // a family it does not have
        }
        throw DocumentException(
          'page ${n - 1} points at page $n, which is not there',
          rel,
        );
      }
      final (items, next) = split(page);
      out.addAll(items);
      if (out.length > itemsMax) {
        throw DocumentException('more than $itemsMax items', name);
      }
      if (next == null) {
        return out;
      }
      if (next != '${n + 1}') {
        throw DocumentException(
          'next is "${clip(next, 40)}", not "${n + 1}"',
          rel,
        );
      }
    }
    throw DocumentException('too many pages', name);
  }

  static void _checkFile(String file, String what) {
    if (!relativeOk(file)) {
      throw DocumentException(
        '${clip(file, 80)} is not a path below the root',
        what,
      );
    }
  }

  /// Every app of a platform, in the order of its pages.
  ///
  /// Throws a [DocumentException] for a page that is broken, a chain that is
  /// not `1, 2, 3…` or a `file` that is not below the root.
  Future<List<App>> apps(String platform) async {
    final apps = await _listing<AppsPage, App>(
      platform,
      Layout.apps,
      AppsPage.fromJson,
      (page) => (page.items, page.next),
    );
    for (final app in apps) {
      _checkFile(app.file, 'app ${clip(app.id, 80)}');
    }
    return apps;
  }

  /// Every title of a platform.
  ///
  /// Throws as [apps].
  Future<List<Title>> titles(String platform) => _listing<Titles, Title>(
    platform,
    Layout.titles,
    Titles.fromJson,
    (page) => (page.titles, page.next),
  );

  /// A title, or `null`.
  ///
  /// Throws a [DocumentException] or a [NewerSchemaException] for a file that
  /// cannot be used.
  Future<Title?> title(String platform, String titleId) => readStaticDocument(
    source,
    Layout.title(_platform(platform), titleId),
    Title.fromJson,
  );

  /// Every homebrew entry of a platform, as its listing gives it (without
  /// manifests: see [homebrewEntry]).
  ///
  /// Throws as [apps].
  Future<List<Homebrew>> homebrew(String platform) async {
    final entries = await _listing<HomebrewPage, Homebrew>(
      platform,
      Layout.homebrewPage,
      HomebrewPage.fromJson,
      (page) => (page.items, page.next),
    );
    entries.forEach(_checkEntry);
    return entries;
  }

  static void _checkEntry(Homebrew entry) {
    final what = 'homebrew ${clip(entry.id, 80)}';
    for (final package in [entry.package, ...?entry.packages]) {
      _checkFile(package.file, what);
    }
  }

  /// A homebrew entry, with its manifests, or `null`.
  ///
  /// Throws a [DocumentException] or a [NewerSchemaException] for a file that
  /// cannot be used.
  Future<Homebrew?> homebrewEntry(String platform, String id) async {
    final entry = await readStaticDocument(
      source,
      Layout.homebrew(_platform(platform), id),
      Homebrew.fromJson,
    );
    if (entry != null) {
      _checkEntry(entry);
    }
    return entry;
  }

  /// A title's cheat sets (none when it has no file of them).
  ///
  /// Throws a [DocumentException] or a [NewerSchemaException] for a file that
  /// cannot be used.
  Future<List<CheatSet>> cheats(String platform, String titleId) async {
    final doc = await readStaticDocument(
      source,
      Layout.cheats(_platform(platform), titleId),
      CheatSets.fromJson,
    );
    return doc?.cheats ?? const <CheatSet>[];
  }

  /// A cheat set's text, checked by its size and SHA-256 (1 MiB at most).
  ///
  /// Throws a [DocumentException] for a set above the limit; an
  /// [IntegrityException] when the text is not what the set says.
  Future<Uint8List> cheatText(CheatSet set) async {
    if (set.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    if (set.size > cheatSet) {
      throw const DocumentException('a cheat set is 1 MiB at most', 'size');
    }
    final sink = MemorySink();
    await download(
      Layout.cheatText(set.id),
      Expected(sha256: set.sha256, size: set.size),
      sink,
    );
    return sink.bytes;
  }

  /// What a device of [platform] is missing (SPEC.md § 6.3), computed over the
  /// whole listing as a server would (L-21.3-2): see [missingApps] for [want],
  /// [formats] and [satisfies].
  ///
  /// Throws as [apps].
  Future<List<App>> missing(
    String platform,
    List<InstalledApp> installed,
    List<String> want, {
    List<String>? formats,
    List<String>? satisfies,
  }) async => missingApps(
    await apps(platform),
    platform,
    installed,
    want,
    formats: formats,
    satisfies: satisfies,
  );

  /// The homebrew of [platform] newer than what is installed (SPEC.md § 8.5),
  /// by `build`: [installed] is `(id, build)`; an entry that is not installed
  /// is not an update.
  ///
  /// Throws as [apps].
  Future<List<Homebrew>> homebrewUpdates(
    String platform,
    List<(String, int)> installed,
  ) async {
    final builds = <String, int>{};
    for (final (id, build) in installed) {
      final have = builds[id];
      builds[id] = have == null || build > have ? build : have;
    }
    return [
      for (final entry in await homebrew(platform))
        if ((builds[entry.id] ?? entry.build) < entry.build) entry,
    ];
  }

  /// A file of the library ([file], relative to the root) into [sink], checked
  /// as it arrives: more bytes than its size, or another SHA-256, is an
  /// [IntegrityException] and empties the sink; it is committed only once
  /// whole.
  ///
  /// Throws a [DocumentException] for a path that is not below the root; an
  /// [UnexpectedResponseException] (404) when it is not in the library; an
  /// [IntegrityException]; a [TransportException].
  Future<void> download(
    String file,
    Expected expected,
    DownloadSink sink,
  ) async {
    _checkFile(file, 'file');
    await sink.reset();
    final stream = await source.open(file);
    if (stream == null) {
      throw UnexpectedResponseException(
        '${clip(file, 80)}: not in the library',
        404,
      );
    }
    final hasher = Sha256Sink();
    var size = 0;
    try {
      try {
        await for (final chunk in stream) {
          size += chunk.length;
          if (size > expected.size) {
            throw IntegrityException(
              '$file: more than the ${expected.size} bytes its document says',
            );
          }
          hasher.add(chunk);
          await sink.append(chunk);
        }
      } on LanternException {
        rethrow;
      } on Object catch (error) {
        throw TransportException('$file: the read failed: $error');
      }
      if (size != expected.size) {
        throw IntegrityException(
          '$file: $size bytes, its document says ${expected.size}',
        );
      }
      final got = hasher.closeHex();
      if (got != expected.sha256.toLowerCase()) {
        throw IntegrityException(
          '$file: SHA-256 $got, its document says ${expected.sha256}',
        );
      }
    } on Object {
      await sink.reset();
      rethrow;
    }
    await sink.commit();
  }

  /// An app's file.
  ///
  /// Throws as [download].
  Future<void> downloadApp(App app, DownloadSink sink) {
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return download(
      app.file,
      Expected(sha256: app.sha256, size: app.size),
      sink,
    );
  }

  /// A homebrew package's file, after the checks of the package (manifest,
  /// signature) and before a byte is written.
  ///
  /// Throws a [DocumentException] or an [IntegrityException] from the
  /// package's checks, then as [download].
  Future<void> downloadPackage(
    Homebrew entry,
    Package package,
    DownloadSink sink,
  ) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    await download(
      package.file,
      Expected(sha256: package.sha256, size: package.size),
      sink,
    );
  }

  /// The bytes of the index [chunks] names (SPEC.md § 22.1), read below the
  /// root; `null` when it is not there or cannot be a path or a size.
  Future<Uint8List?> _indexBytes(ChunksRef chunks) async {
    if (chunks.size < 0 ||
        chunks.size > chunkIndex ||
        !relativeOk(chunks.url)) {
      return null;
    }
    return source.read(chunks.url, chunks.size);
  }

  /// A file's chunk index (SPEC.md § 22.1, § 21.1), its path read below the
  /// root and checked as a server's is (L-22.3-1). `null` when the file
  /// carries none, the index is not there or cannot be used.
  ///
  /// Throws a [TransportException] when the read fails.
  Future<ChunkList?> chunkList(
    ChunksRef? chunks,
    String sha256,
    int size,
  ) async {
    if (chunks == null) {
      return null;
    }
    final raw = await _indexBytes(chunks);
    if (raw == null) {
      return null;
    }
    try {
      return readChunkIndex(raw, chunks, sha256, size);
    } on DocumentException {
      return null;
    }
  }

  /// A file with the bytes the caller holds (its [seeds]) and only the rest
  /// read as ranges (SPEC.md § 22.3), when the source gives ranges: the same
  /// checks as a server's download with seeds, and the file read whole, with
  /// `null` given, on any failure (L-22.3-4). Nothing of a failed attempt stays
  /// in the sink.
  ///
  /// Throws as [download], when the whole file is read.
  Future<DeltaReport?> downloadWithSeeds(
    String file,
    ChunksRef? chunks,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    if (chunks != null &&
        seeds.isNotEmpty &&
        source.ranges &&
        relativeOk(file) &&
        handshake.features['deltas'] != 0) {
      try {
        final report = await _deltaAttempt(file, chunks, expected, sink, seeds);
        if (report != null) {
          return report;
        }
      } on Exception {
        // the whole file is read instead (L-22.3-4)
      }
    }
    await download(file, expected, sink);
    return null;
  }

  /// One attempt: `null` when it finds nothing to reuse.
  Future<DeltaReport?> _deltaAttempt(
    String file,
    ChunksRef chunks,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    final index = await chunkList(chunks, expected.sha256, expected.size);
    if (index == null) {
      return null;
    }
    final plan = deltaPlan(index, seeds);
    var reused = 0;
    for (final entry in plan) {
      if (entry.piece.fromSeed) {
        reused += entry.length;
      }
    }
    if (reused == 0) {
      return null;
    }
    await sink.reset();
    var ranges = 0;
    var read = 0;
    try {
      await assemble(
        index,
        seeds,
        plan,
        (start, end) async {
          final data = await source.range(file, start, end);
          if (data == null) {
            throw UnexpectedResponseException(
              '${clip(file, 80)}: not in the library',
              404,
            );
          }
          ranges++;
          read += data.length;
          return data;
        },
        (piece) => sink.append(piece),
        expected.sha256,
        expected.size,
      );
    } on Object {
      await sink.reset();
      rethrow;
    }
    await sink.commit();
    return DeltaReport(
      reused: reused,
      read: read,
      ranges: ranges,
      size: expected.size,
    );
  }

  /// An app's file with the chunks [seeds] hold of an older version (see
  /// [downloadWithSeeds]).
  Future<DeltaReport?> downloadAppWithSeeds(
    App app,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) {
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      app.file,
      app.chunks,
      Expected(sha256: app.sha256, size: app.size),
      sink,
      seeds,
    );
  }

  /// A homebrew package's file with the chunks [seeds] hold of an older
  /// version, after the checks of the package.
  ///
  /// Throws a [DocumentException] or an [IntegrityException] from the
  /// package's checks, then as [downloadWithSeeds].
  Future<DeltaReport?> downloadPackageWithSeeds(
    Homebrew entry,
    Package package,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      package.file,
      package.chunks,
      Expected(sha256: package.sha256, size: package.size),
      sink,
      seeds,
    );
  }
}

/// What an address is (SPEC.md § 21.3, L-21.3-3): a server, or a static
/// library.
sealed class Located {
  const Located();
}

/// The server of the address's origin.
final class LocatedServer extends Located {
  /// The origin: `scheme://authority`.
  final String root;

  /// Its handshake.
  final Handshake handshake;

  /// A server found.
  const LocatedServer(this.root, this.handshake);
}

/// A static library whose root is the address.
final class LocatedStatic extends Located {
  /// The root, ending in `/`.
  final String root;

  /// The library.
  final StaticLibrary<TransportSource> library;

  /// A static library found.
  const LocatedStatic(this.root, this.library);
}

/// What lies at an address, looked for in the order of SPEC.md § 21.3
/// (L-21.3-3): first the origin's `/.well-known/lantern`, where a handshake
/// without `static` is the server of that origin; then `<address>/lantern.json`,
/// where a handshake with `static` is a static library whose root is the
/// address. An error, a document it cannot read (not JSON, a newer `schema`)
/// and a document of the other kind are passed over: a static library's
/// handshake at `/.well-known/lantern` never makes the origin's root a library.
/// `null` when the address is neither. A folder on a storage has no origin:
/// open it with `FolderSource` and [StaticLibrary.open].
///
/// Throws a [DocumentException] for an address that is not an http(s) URL; an
/// [InsecureTransportException] for plain HTTP off loopback.
Future<Located?> findLibrary(
  String address,
  Transport transport, {
  Duration timeout = const Duration(seconds: 30),
}) async {
  originOf(address);
  final Uri url;
  try {
    url = Uri.parse(address);
  } on FormatException {
    throw DocumentException(
      '${clip(address, 100)} is not an address',
      'address',
    );
  }
  final root = TransportSource(transport, address, timeout: timeout);
  final originRoot = url.origin;
  final atOrigin = TransportSource(transport, originRoot, timeout: timeout);
  try {
    final hello = await readStaticDocument(
      atOrigin,
      '.well-known/lantern',
      Handshake.fromJson,
    );
    if (hello != null && hello.static == null) {
      return LocatedServer(originRoot, hello);
    }
  } on LanternException {
    // passed over
  }
  try {
    return LocatedStatic(root.root.toString(), await StaticLibrary.open(root));
  } on LanternException {
    return null;
  }
}
