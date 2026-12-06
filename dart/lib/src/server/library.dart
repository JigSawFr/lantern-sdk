// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a server serves: a [LanternLibrary] of apps and their files, and one
/// held in memory for demos, tests and small servers.
library;

import 'dart:convert' show utf8;
import 'dart:io' as io;
import 'dart:typed_data';

import '../chunks.dart' show buildChunkIndex, chunksRefFor;
import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show Sha256Sink, sha256Hex;
import '../error.dart' show DocumentException;
import '../generated/models.dart';
import '../homebrew.dart' show checkPackage, manifestOf;
import '../limits.dart' as limits;
import '../profiles.dart' show profile, titleIdOk;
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
      open: (start, end) =>
          Stream.value(Uint8List.sublistView(bytes, start, end)),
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

/// Something of a library that changed, for the event `library` (SPEC.md
/// § 18.2): its family (`apps`, `titles`, `sections`, `homebrew` or `cheats`),
/// its platform, and what a rating cap reads it by: the title it is about, or
/// its own ratings (a homebrew entry's).
final class LibraryChange {
  /// `apps`, `titles`, `sections`, `homebrew` or `cheats`.
  final String family;

  /// The platform's name.
  final String platform;

  /// The title it is about, when it is about one.
  final String? titleId;

  /// Its own ratings, when it has them (a homebrew entry).
  final List<Rating>? ratings;

  /// A change of [family] on [platform].
  const LibraryChange(this.family, this.platform, {this.titleId, this.ratings});
}

/// What a library calls at each of its changes ([LanternLibrary.subscribe]).
typedef ChangeListener = void Function(List<LibraryChange> changes);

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

  /// Whether the library has the family `titles`, `homebrew`, `cheats` or
  /// `sections` to serve (SPEC.md § 4.2): the handshake offers a family that it
  /// has, and the routes of one it has not are 404. `changes` is offered when
  /// [journal] gives one.
  bool offers(String family) => false;

  /// The titles it knows (SPEC.md § 7), the best sheet it has for each of the
  /// [languages] asked (`Accept-Language`, best first).
  Future<List<Title>> titles(List<String> languages) async => const <Title>[];

  /// The homebrew it offers (SPEC.md § 8), manifests included: the server
  /// leaves them out of a listing.
  Future<List<Homebrew>> homebrew(List<String> languages) async =>
      const <Homebrew>[];

  /// The cheat sets it holds (SPEC.md § 10).
  Future<List<CheatSet>> cheats() async => const <CheatSet>[];

  /// The text of the cheat set [id].
  Future<LibraryFile> cheatFile(String id) async =>
      throw ServerProblem.notFound('No such cheat set.');

  /// The shelves it curates (SPEC.md § 6.5), each with the ids of its apps in
  /// order.
  Future<List<Section>> sections(List<String> languages) async =>
      const <Section>[];

  /// An image of a title, by the name its `url` ends with
  /// (`<sha256>.<extension>`, SPEC.md § 7.1).
  Future<LibraryFile> media(String name) async =>
      throw ServerProblem.notFound('No such image.');

  /// The journal of its changes, which `changes` and the title changes read;
  /// none by default.
  Journal? get journal => null;

  /// Takes the [listener] to call at each change of the library, for the event
  /// `library` (SPEC.md § 18.2); a library that does not tell its changes
  /// leaves it as it is, and a server then records none.
  void subscribe(ChangeListener listener) {}

  /// The chunk index (SPEC.md § 22.1, the bytes of the document) of the file
  /// with this SHA-256, or `null` when it has none: the family `deltas` is
  /// offered when [offers] says so, and the server answers 404 for a file
  /// without an index.
  Future<Uint8List?> chunks(String sha256) async => null;

  /// Whether clients may write cheat sets (scope `cheats.write`, SPEC.md § 10):
  /// then [writeCheat] and [deleteCheat] are the library's to implement. A
  /// server that does not pair never takes them.
  bool get writesCheats => false;

  /// Keeps a cheat set, new, or replacing the set [replacing] under its own id;
  /// the server has checked the draft (the platform's forms, the size, the
  /// format, that a new set does not exist) and the set it replaces.
  Future<CheatSet> writeCheat(CheatDraft draft, String? replacing) async =>
      throw ServerProblem.methodNotAllowed(const ['GET', 'HEAD']);

  /// Removes the cheat set [id]; false when there is none.
  Future<bool> deleteCheat(String id) async =>
      throw ServerProblem.methodNotAllowed(const ['GET', 'HEAD']);
}

/// A cheat set a client writes (SPEC.md § 10), checked by the server before the
/// library sees it.
final class CheatDraft {
  /// The platform's name.
  final String platform;

  /// The title it is for.
  final String titleId;

  /// The build of the game, in the profile's form, where the platform has one.
  final String? buildId;

  /// Where it comes from (`Lantern` when the client gave none).
  final String source;

  /// A note for people, on one line.
  final String? note;

  /// Its text, in the platform's own format, 1 MiB at most.
  final String text;

  /// A draft of the set of [source] for a title, with its [text].
  const CheatDraft({
    required this.platform,
    required this.titleId,
    this.buildId,
    required this.source,
    this.note,
    required this.text,
  });
}

/// A library's change journal, for `GET <base>/v1/changes` and
/// `GET <base>/v1/titles/changes` (SPEC.md § 6.4, § 7.3). Positions grow with
/// each change; the epoch changes when the journal starts over (a token of
/// another epoch is too old).
abstract interface class Journal {
  /// The journal's epoch.
  String get epoch;

  /// The position of the last change.
  int get position;

  /// The oldest position the journal still answers from.
  int get oldest;

  /// The apps added since [after] and still there, and the ids of those
  /// removed, for [platform] or for every one.
  Future<({List<App> added, List<String> removed})> appChanges(
    int after,
    String? platform,
  );

  /// The titles added or changed since [after], and those removed.
  Future<({List<Title> titles, List<RemovedTitle> removed})> titleChanges(
    int after,
    String? platform,
    List<String> languages,
  );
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
  ChunksRef? chunks,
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
  chunks: chunks ?? a.chunks,
  extra: a.extra,
);

/// A library held in memory: apps added one by one with their bytes.
final class MemoryLibrary extends LanternLibrary implements Journal {
  /// The path every route lives under.
  final String base;
  final Entropy _entropy;
  final int Function() _clock;
  final List<String> _families;
  final List<App> _apps = <App>[];
  final Map<String, LibraryFile> _files = <String, LibraryFile>{};
  final Map<String, Title> _titles = <String, Title>{};
  final Map<String, Homebrew> _homebrew = <String, Homebrew>{};
  final Map<String, CheatSet> _cheats = <String, CheatSet>{};
  final Map<String, LibraryFile> _cheatFiles = <String, LibraryFile>{};
  final List<Section> _sections = <Section>[];
  final Map<String, LibraryFile> _media = <String, LibraryFile>{};
  final List<_Entry> _journal = <_Entry>[];
  final List<ChangeListener> _listeners = <ChangeListener>[];
  final Map<String, Uint8List> _chunks = <String, Uint8List>{};
  final String _epoch;
  int _position = 0;
  int _floor = 0;

  /// An empty library for a server whose routes live under [base]. [entropy]
  /// draws the ids, [clock] (Unix seconds) dates what is added. It offers the
  /// families `titles`, `homebrew`, `cheats` and `sections` unless [families]
  /// names fewer; the journal, which `changes` reads, is always kept.
  MemoryLibrary(
    this.base, {
    Entropy entropy = secureEntropy,
    int Function()? clock,
    List<String> families = memoryFamilies,
  }) : _entropy = entropy,
       _families = [
         for (final f in memoryFamilies)
           if (families.contains(f)) f,
       ],
       _epoch = _randomId(entropy, '', 4),
       _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch ~/ 1000);

  /// The families a [MemoryLibrary] offers unless told otherwise.
  static const List<String> memoryFamilies = <String>[
    'titles',
    'homebrew',
    'cheats',
    'sections',
  ];

  void _announce(LibraryChange change) {
    for (final listener in List<ChangeListener>.of(_listeners)) {
      listener([change]);
    }
  }

  @override
  void subscribe(ChangeListener listener) => _listeners.add(listener);

  /// Keeps the chunk index [index] (SPEC.md § 22.1: the document as served,
  /// from `chunk_index` of the generator) of the file with this [sha256]; the
  /// family `deltas` is then offered. The index is not checked: a client does.
  void addChunks(String sha256, List<int> index) {
    _chunks[sha256] = Uint8List.fromList(index);
  }

  @override
  Future<Uint8List?> chunks(String sha256) async => _chunks[sha256];

  /// Writes the chunk index (SPEC.md § 22.1) of the app with [id]: the file is
  /// cut as `lantern-cdc-1` cuts it (by [chunkerSize], one of the chunker's,
  /// else the smallest that keeps its chunks about 16,384), the app gives its
  /// `chunks`, and the family `deltas` is offered. The app as served is
  /// returned; an empty file has none. Throws an [ArgumentError] for an app the
  /// library does not hold, or a file no index can describe.
  Future<App> addChunkIndex(String id, {int? chunkerSize}) async {
    final at = _apps.indexWhere((a) => a.id == id);
    if (at < 0) {
      throw ArgumentError('no app $id');
    }
    final app = _apps[at];
    final file = _files[app.file.split('/').last];
    if (file == null || file.size == 0) {
      return app;
    }
    final data = BytesBuilder(copy: false);
    await for (final chunk in file.open(0, file.size)) {
      data.add(chunk);
    }
    final bytes = data.takeBytes();
    final Uint8List raw;
    try {
      raw = buildChunkIndex(Uint8List.fromList(bytes), chunkerSize).$2;
    } on DocumentException catch (error) {
      throw ArgumentError(error.message);
    }
    _chunks[app.sha256] = raw;
    final indexed = _rebuilt(
      app,
      chunks: chunksRefFor('$base/v1/chunks/sha256/${app.sha256}', raw),
    );
    _apps[at] = indexed;
    return indexed;
  }

  void _record(_Change kind, String key, String platform) {
    _position++;
    _journal.add(_Entry(_position, kind, key, platform));
    if (_journal.length > _journalKept) {
      final dropped = _journal.length - _journalKept;
      _floor = _journal[dropped - 1].position;
      _journal.removeRange(0, dropped);
    }
  }

  Iterable<_Entry> _since(int after, List<_Change> kinds, String? platform) =>
      _journal.where(
        (e) =>
            e.position > after &&
            kinds.contains(e.kind) &&
            (platform == null || e.platform == platform),
      );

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
    _record(_Change.added, id, added.platform);
    _apps.add(added);
    _files[fileId] = file;
    _announce(LibraryChange('apps', added.platform, titleId: added.titleId));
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
    _record(_Change.removed, app.id, app.platform);
    _announce(LibraryChange('apps', app.platform, titleId: app.titleId));
  }

  /// Adds a title's sheet (SPEC.md § 7.1), or replaces the one of its platform
  /// and id. Throws an [ArgumentError] when it breaks SPEC.md § 7.1 or § 13: a
  /// platform a server does not serve, an id the platform's profile does not
  /// allow, a name that is empty or too long, more than 32 tags or 16
  /// screenshots.
  Title addTitle(Title title) {
    _checkPlatform(title.platform);
    if (!vocabulary.coreId.hasMatch(title.titleId) ||
        !titleIdOk(title.platform, title.titleId)) {
      throw ArgumentError(
        '"${title.titleId}" is not a ${title.platform} title id',
      );
    }
    if (title.name.isEmpty ||
        limits.utf8Length(title.name) > limits.stringBytes) {
      throw ArgumentError("a title's name is 1 to 4096 bytes");
    }
    final tags = title.tags;
    if (tags != null &&
        (tags.length > limits.tags ||
            tags.any((t) => limits.utf8Length(t) > limits.tagBytes))) {
      throw ArgumentError('a title has 32 tags at most, of 64 bytes');
    }
    if ((title.screenshots?.length ?? 0) > 16) {
      throw ArgumentError('a title has 16 screenshots at most');
    }
    final stored = Title.fromJson(title.toJson()..remove('schema'));
    _record(
      _Change.title,
      '${stored.platform}/${stored.titleId}',
      stored.platform,
    );
    _titles['${stored.platform}/${stored.titleId}'] = stored;
    _announce(
      LibraryChange('titles', stored.platform, titleId: stored.titleId),
    );
    return stored;
  }

  /// Removes a title's sheet; nothing for one it does not hold.
  void removeTitle(String platform, String titleId) {
    if (_titles.remove('$platform/$titleId') != null) {
      _record(_Change.title, '$platform/$titleId', platform);
      _announce(LibraryChange('titles', platform, titleId: titleId));
    }
  }

  /// Adds a homebrew entry (SPEC.md § 8), or replaces the one of its platform
  /// and id. [files] gives each package's file under the name the package's
  /// `file` holds (a placeholder); it is checked against the package's size and
  /// SHA-256, and the package's `file` becomes its path on this server. The
  /// entry as served is returned. Throws an [ArgumentError] when the entry
  /// breaks SPEC.md § 8: an id that is not a homebrew's, a manifest with a path
  /// that breaks § 8.2 or lies outside the profile's roots, a digest or a
  /// signature that does not verify, a package without its file or with
  /// another file's size, an `arch` the platform does not have, a `system_id`
  /// another entry of the platform has.
  Future<Homebrew> addHomebrew(
    Homebrew entry,
    Map<String, LibraryFile> files,
  ) async {
    if (!vocabulary.isHomebrewId(entry.id)) {
      throw ArgumentError('"${entry.id}" is not a homebrew id (SPEC.md § 8.1)');
    }
    _checkPlatform(entry.platform);
    final stored = <String, LibraryFile>{};
    Package placed(Package package) {
      final file = files[package.file];
      if (file == null) {
        throw ArgumentError('no file for the package "${package.file}"');
      }
      if (file.size != package.size || file.sha256 != package.sha256) {
        throw ArgumentError('"${package.file}" is not its package\'s file');
      }
      final id = _randomId(_entropy, 'f_', 12);
      stored[id] = file;
      return Package.fromJson(package.toJson()..['file'] = filePath(base, id));
    }

    final own = placed(entry.package);
    final others = [for (final p in entry.packages ?? <Package>[]) placed(p)];
    final json = entry.toJson()
      ..remove('schema')
      ..['package'] = own.toJson();
    if (entry.packages != null) {
      json['packages'] = [for (final p in others) p.toJson()];
    }
    if (entry.updated == null) {
      json['updated'] = formatRfc3339(_clock());
    }
    final placedEntry = Homebrew.fromJson(json);
    await _checkEntry(placedEntry);
    final systemId = placedEntry.systemId;
    if (systemId != null &&
        _homebrew.values.any(
          (h) =>
              h.platform == placedEntry.platform &&
              h.id != placedEntry.id &&
              h.systemId == systemId,
        )) {
      throw ArgumentError(
        'another entry of ${placedEntry.platform} has the system_id $systemId '
        '(SPEC.md § 8.3)',
      );
    }
    final key = '${placedEntry.platform}/${placedEntry.id}';
    final old = _homebrew[key];
    if (old != null) {
      for (final p in [old.package, ...?old.packages]) {
        _files.remove(p.file.split('/').last);
      }
    }
    _homebrew[key] = placedEntry;
    _files.addAll(stored);
    _announce(
      LibraryChange(
        'homebrew',
        placedEntry.platform,
        ratings: placedEntry.ratings,
      ),
    );
    return placedEntry;
  }

  /// Removes a homebrew entry and its files; nothing for one it does not hold.
  void removeHomebrew(String platform, String id) {
    final old = _homebrew.remove('$platform/$id');
    if (old != null) {
      for (final p in [old.package, ...?old.packages]) {
        _files.remove(p.file.split('/').last);
      }
      _announce(LibraryChange('homebrew', platform, ratings: old.ratings));
    }
  }

  /// Adds a cheat set from its text (SPEC.md § 10): the set as listed. Throws
  /// an [ArgumentError] when the platform is not one a server serves, the title
  /// id is not one of it, or the text is beyond 1 MiB.
  CheatSet addCheat(CheatDraft draft) =>
      _putCheat(_randomId(_entropy, 'cs_', 9), draft);

  CheatSet _putCheat(String id, CheatDraft draft) {
    _checkPlatform(draft.platform);
    if (!vocabulary.coreId.hasMatch(draft.titleId) ||
        !titleIdOk(draft.platform, draft.titleId)) {
      throw ArgumentError(
        '"${draft.titleId}" is not a ${draft.platform} title id',
      );
    }
    final bytes = Uint8List.fromList(utf8.encode(draft.text));
    if (bytes.length > limits.cheatSet) {
      throw ArgumentError('a cheat set is ${limits.cheatSet} bytes at most');
    }
    final file = LibraryFile.fromBytes(
      bytes,
      contentType: 'text/plain; charset=utf-8',
    );
    final set = CheatSet(
      id: id,
      platform: draft.platform,
      titleId: draft.titleId,
      buildId: draft.buildId,
      source: draft.source,
      note: draft.note,
      updated: formatRfc3339(_clock()),
      size: file.size,
      sha256: file.sha256,
    );
    _cheats[id] = set;
    _cheatFiles[id] = file;
    _announce(LibraryChange('cheats', set.platform, titleId: set.titleId));
    return set;
  }

  /// Adds a shelf the server curates (SPEC.md § 6.5): its id, its title and the
  /// ids of its apps in order. A shelf of an id it has is replaced.
  Section addSection(String id, String title, List<String> apps) {
    if (!vocabulary.coreId.hasMatch(id) ||
        title.isEmpty ||
        limits.utf8Length(title) > limits.stringBytes) {
      throw ArgumentError(
        'a section has an id (1 to 128 letters, digits, ".", "_", "-") and a '
        'title',
      );
    }
    final section = Section(id: id, title: title, apps: List<String>.of(apps));
    _sections
      ..removeWhere((s) => s.id == id)
      ..add(section);
    _announceSection(apps);
    return section;
  }

  /// Removes a shelf; nothing for one it does not hold.
  void removeSection(String id) {
    final old = _sections.where((s) => s.id == id).toList();
    _sections.removeWhere((s) => s.id == id);
    for (final section in old) {
      _announceSection(section.apps);
    }
  }

  // A shelf changed: for each platform of the apps it lists.
  void _announceSection(List<String> apps) {
    final platforms = <String>{
      for (final a in _apps)
        if (apps.contains(a.id)) a.platform,
    }.toList()..sort();
    for (final platform in platforms) {
      _announce(LibraryChange('sections', platform));
    }
  }

  /// Serves an image on this library's origin (SPEC.md § 7.1): its name is
  /// `<sha256>.<extension>` (png, jpg, webp or gif), and a title's image has
  /// [mediaPath] of it as its `url`, with its `sha256`. Returns the name.
  String addMedia(List<int> data, String extension) {
    final kind = _imageTypes[extension];
    if (kind == null) {
      throw ArgumentError('an image is a png, jpg, webp or gif');
    }
    final file = LibraryFile.fromBytes(data, contentType: kind);
    final name = '${file.sha256}.$extension';
    _media[name] = file;
    return name;
  }

  void _checkPlatform(String platform) {
    if (!vocabulary.isPlatform(platform) || platform == 'web') {
      throw ArgumentError(
        '"$platform" is not a platform a server serves (SPEC.md Annex A.7)',
      );
    }
  }

  @override
  Future<List<App>> apps() async => List<App>.of(_apps);

  @override
  Future<LibraryFile> file(String id) async =>
      _files[id] ??
      (throw ServerProblem.notFound('No such file; read the app again.'));

  @override
  bool offers(String family) =>
      _families.contains(family) || (family == 'deltas' && _chunks.isNotEmpty);

  @override
  Future<List<Title>> titles(List<String> languages) async =>
      List<Title>.of(_titles.values);

  @override
  Future<List<Homebrew>> homebrew(List<String> languages) async =>
      List<Homebrew>.of(_homebrew.values);

  @override
  Future<List<CheatSet>> cheats() async => List<CheatSet>.of(_cheats.values);

  @override
  Future<LibraryFile> cheatFile(String id) async =>
      _cheatFiles[id] ?? (throw ServerProblem.notFound('No such cheat set.'));

  @override
  Future<List<Section>> sections(List<String> languages) async =>
      List<Section>.of(_sections);

  @override
  Future<LibraryFile> media(String name) async =>
      _media[name] ?? (throw ServerProblem.notFound('No such image.'));

  @override
  Journal? get journal => this;

  @override
  bool get writesCheats => true;

  @override
  Future<CheatSet> writeCheat(CheatDraft draft, String? replacing) async =>
      _putCheat(replacing ?? _randomId(_entropy, 'cs_', 9), draft);

  @override
  Future<bool> deleteCheat(String id) async {
    _cheatFiles.remove(id);
    return _cheats.remove(id) != null;
  }

  @override
  String get epoch => _epoch;

  @override
  int get position => _position;

  @override
  int get oldest => _floor;

  @override
  Future<({List<App> added, List<String> removed})> appChanges(
    int after,
    String? platform,
  ) async {
    final events = _since(after, [
      _Change.added,
      _Change.removed,
    ], platform).toList();
    final added = <App>[];
    for (final e in events.where((e) => e.kind == _Change.added)) {
      if (added.every((a) => a.id != e.key)) {
        final app = _apps.where((a) => a.id == e.key);
        if (app.isNotEmpty) {
          added.add(app.first);
        }
      }
    }
    final removed = <String>{
      for (final e in events)
        if (e.kind == _Change.removed && _apps.every((a) => a.id != e.key))
          e.key,
    }.toList()..sort();
    return (added: added, removed: removed);
  }

  @override
  Future<({List<Title> titles, List<RemovedTitle> removed})> titleChanges(
    int after,
    String? platform,
    List<String> languages,
  ) async {
    final keys = <String>{
      for (final e in _since(after, [_Change.title], platform)) e.key,
    }.toList()..sort();
    final changed = <Title>[];
    final removed = <RemovedTitle>[];
    for (final key in keys) {
      final cut = key.indexOf('/');
      final title = _titles[key];
      if (title != null) {
        changed.add(title);
      } else {
        removed.add(
          RemovedTitle(
            platform: cut < 0 ? key : key.substring(0, cut),
            titleId: cut < 0 ? '' : key.substring(cut + 1),
          ),
        );
      }
    }
    return (titles: changed, removed: removed);
  }
}

/// What the journal records: an app added or removed, a title changed or
/// removed.
enum _Change { added, removed, title }

/// A change: its position, what it is, its key (an app's id, or
/// `platform/title_id`) and its platform.
final class _Entry {
  final int position;
  final _Change kind;
  final String key;
  final String platform;
  const _Entry(this.position, this.kind, this.key, this.platform);
}

/// How many changes the journal keeps.
const int _journalKept = 10000;

const Map<String, String> _imageTypes = <String, String>{
  'png': 'image/png',
  'jpg': 'image/jpeg',
  'webp': 'image/webp',
  'gif': 'image/gif',
};

/// The path of the image [name], as a title's `url` gives it (SPEC.md § 7.1).
String mediaPath(String base, String name) => '$base/v1/media/$name';

/// Every way [entry] breaks SPEC.md § 8 for the server: manifests, roots,
/// digests, signatures, arches.
Future<void> _checkEntry(Homebrew entry) async {
  final platform = entry.platform;
  final known = profile(platform);
  if ((entry.packages?.length ?? 0) > limits.packages) {
    throw ArgumentError('an entry has 16 packages at most');
  }
  final roots = <String>[
    if (known != null) ...[
      for (final r in [...known.freeRoots, ...known.consentRoots])
        r.replaceAll('{id}', entry.id),
    ],
  ];
  for (final package in [entry.package, ...?entry.packages]) {
    final listed = manifestOf(package);
    if (known != null) {
      for (final f in listed) {
        final inside = roots.any(
          (r) =>
              f.path.startsWith(r) ||
              (r.endsWith('/') && f.path == r.substring(0, r.length - 1)),
        );
        if (!inside) {
          throw ArgumentError(
            '"${f.path}" lies outside the roots of $platform\'s homebrew '
            '(Annex A)',
          );
        }
      }
    }
    final arch = package.arch;
    if (arch != null) {
      if (known != null && known.arches == null) {
        throw ArgumentError('$platform has one architecture: no arch');
      }
      for (final a in arch) {
        if (!vocabulary.arch.hasMatch(a)) {
          throw ArgumentError('"$a" is not an architecture\'s name');
        }
      }
    }
    try {
      await checkPackage(entry, package);
    } on Object catch (error) {
      throw ArgumentError('$error');
    }
  }
  if ((entry.packages ?? const <Package>[]).any(
    (p) => p.arch == null || (p.signature == null && entry.signature != null),
  )) {
    throw ArgumentError(
      'each package of `packages` has an arch, and a signature when the entry '
      'is signed',
    );
  }
}
