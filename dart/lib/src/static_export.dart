// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The generator of static libraries (SPEC.md § 21): a [LanternLibrary] written
/// as a folder of files that any HTTP server, a USB key or an SD card can
/// hold, as the reference server's export does (`spec/server/static.py`).
///
/// An export replaces the `lantern.json` and `v1/` of an earlier one, and
/// nothing else in its folder; the same library gives the same pages. Its texts
/// are in one language; an image is kept only when external or a path below the
/// root (L-21.1-2).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'digest.dart' show Sha256Sink, sha256Hex;
import 'error.dart' show DocumentException;
import 'generated/models.dart';
import 'homebrew.dart' show caselessKey;
import 'server/library.dart';
import 'static_library.dart';
import 'vocabulary.dart' show families;

/// What a static library is written from: documents, and a way to copy each
/// file, checked.
final class StaticInput {
  /// The library's `uid`.
  final String uid;

  /// Its name.
  final String name;

  /// The software that wrote it, when it says.
  final ({String name, String version})? software;

  /// The platforms.
  final List<String> platforms;

  /// The apps.
  final List<App> apps;

  /// The titles.
  final List<Title> titles;

  /// The homebrew entries, with their manifests.
  final List<Homebrew> homebrew;

  /// The cheat sets.
  final List<CheatSet> cheats;

  /// Writes the file of an app or a package (its `file`, `sha256` and `size`)
  /// to [dest], checked.
  final Future<void> Function(String file, String sha256, int size, File dest)
  copy;

  /// Writes a cheat set's text to [dest].
  final Future<void> Function(CheatSet cheat, File dest) cheatText;

  /// The canonical bytes of the chunk index a file carries (SPEC.md § 22.1):
  /// those whose size and SHA-256 its `chunks` gives. A file whose index is not
  /// at hand is written without `chunks`.
  final Future<Uint8List?> Function(String sha256)? chunkIndex;

  /// An input.
  const StaticInput({
    required this.uid,
    required this.name,
    this.software,
    required this.platforms,
    required this.apps,
    required this.titles,
    required this.homebrew,
    required this.cheats,
    required this.copy,
    required this.cheatText,
    this.chunkIndex,
  });
}

/// What a write made.
typedef StaticSummary = ({
  int documents,
  int files,
  int indexes,
  List<String> platforms,
});

int _compare(List<Object> a, List<Object> b) {
  for (var i = 0; i < a.length || i < b.length; i++) {
    final x = i < a.length ? '${a[i]}' : '';
    final y = i < b.length ? '${b[i]}' : '';
    final c = x.compareTo(y);
    if (c != 0) {
      return c;
    }
  }
  return 0;
}

List<List<T>> _pages<T>(List<T> items, int size) {
  final out = <List<T>>[
    for (var i = 0; i < items.length; i += size)
      items.sublist(i, i + size > items.length ? items.length : i + size),
  ];
  return out.isEmpty ? [<T>[]] : out;
}

Map<String, Object?>? _image(Object? value) {
  if (value is! Map<String, Object?>) {
    return null;
  }
  final url = value['url'];
  return value['external'] == true || (url is String && relativeOk(url))
      ? value
      : null;
}

/// A title's images kept as § 21.1 allows: external, or below the root.
Map<String, Object?> _titleImages(Title title) {
  final out = Map<String, Object?>.of(title.toJson());
  for (final key in ['icon', 'banner']) {
    final kept = _image(out[key]);
    if (kept == null) {
      out.remove(key);
    } else {
      out[key] = kept;
    }
  }
  final shots = out['screenshots'];
  if (shots is List) {
    final kept = [
      for (final s in shots)
        if (_image(s) != null) s,
    ];
    if (kept.isEmpty) {
      out.remove('screenshots');
    } else {
      out['screenshots'] = kept;
    }
  }
  return out;
}

Map<String, Object?> _bare(Map<String, Object?> doc) =>
    Map<String, Object?>.of(doc)..remove('schema');

/// Writes a static library (SPEC.md § 21) into a folder.
final class StaticWriter {
  /// The folder.
  final Directory out;

  /// The items a page holds.
  final int pageSize;

  /// The language of its texts.
  final String language;

  int _documents = 0;
  int _files = 0;
  final Set<String> _written = <String>{};
  final Set<String> _indexes = <String>{};

  /// A writer into [out]; [pageSize] is 1 to 1000.
  StaticWriter(String out, {this.pageSize = 100, this.language = 'en'})
    : out = Directory(out).absolute {
    if (pageSize < 1 || pageSize > 1000) {
      throw RangeError('a page holds 1 to 1000 items');
    }
  }

  File _at(String rel) => File('${out.path}/$rel');

  Future<void> _put(String rel, Map<String, Object?> doc) async {
    final target = _at(rel);
    await target.parent.create(recursive: true);
    await target.writeAsString(jsonEncode(doc));
    _documents++;
  }

  Future<String> _blob(
    String file,
    String sha256,
    int size,
    StaticInput input,
  ) async {
    final rel = Layout.blob(sha256);
    if (_written.add(rel)) {
      final target = _at(rel);
      await target.parent.create(recursive: true);
      await input.copy(file, sha256, size, target);
      _files++;
    }
    return rel;
  }

  /// [doc]'s file and chunk index at their paths (SPEC.md § 22.1, § 21.1): the
  /// index is written once, by its file's SHA-256; `chunks` is left out when
  /// the index is not at hand or is not what `chunks` says.
  Future<Map<String, Object?>> _file(
    Map<String, Object?> doc,
    StaticInput input,
  ) async {
    final sha = doc['sha256']! as String;
    final out = Map<String, Object?>.of(doc);
    out['file'] = await _blob(
      doc['file']! as String,
      sha,
      doc['size']! as int,
      input,
    );
    final ref = doc['chunks'];
    if (ref is! Map<String, Object?>) {
      return out;
    }
    if (!_indexes.contains(sha)) {
      final raw = await input.chunkIndex?.call(sha);
      if (raw == null ||
          raw.length != ref['size'] ||
          sha256Hex(raw) != ref['sha256']) {
        out.remove('chunks');
        return out;
      }
      final target = _at(Layout.chunks(sha));
      await target.parent.create(recursive: true);
      await target.writeAsBytes(raw);
      _indexes.add(sha);
    }
    out['chunks'] = {...ref, 'url': Layout.chunks(sha)};
    return out;
  }

  /// Writes [input]; what it wrote.
  Future<StaticSummary> write(StaticInput input) async {
    await out.create(recursive: true);
    // The earlier export's, replaced whole
    final earlier = Directory('${out.path}/v1');
    if (await earlier.exists()) {
      await earlier.delete(recursive: true);
    }
    final platforms = input.platforms.toSet().toList()..sort();
    for (final p in platforms) {
      final apps = input.apps.where((a) => a.platform == p).toList()
        ..sort(
          (a, b) => _compare(
            [caselessKey(a.name ?? ''), a.id],
            [caselessKey(b.name ?? ''), b.id],
          ),
        );
      final docs = <Map<String, Object?>>[
        for (final a in apps) await _file(_bare(a.toJson()), input),
      ];
      final appPages = _pages(docs, pageSize);
      for (final (i, chunk) in appPages.indexed) {
        await _put(Layout.apps(p, i + 1), {
          'schema': 1,
          'items': chunk,
          'total': docs.length,
          'next': i + 1 < appPages.length ? '${i + 2}' : null,
        });
      }
      final titles = input.titles.where((t) => t.platform == p).toList()
        ..sort(
          (a, b) => _compare(
            [caselessKey(a.name), a.titleId],
            [caselessKey(b.name), b.titleId],
          ),
        );
      final kept = [for (final t in titles) _titleImages(t)];
      for (final (i, t) in titles.indexed) {
        await _put(Layout.title(p, t.titleId), {
          ..._bare(kept[i]),
          'schema': 1,
        });
      }
      final titlePages = _pages(kept, pageSize);
      for (final (i, chunk) in titlePages.indexed) {
        await _put(Layout.titles(p, i + 1), {
          'schema': 1,
          'titles': [for (final t in chunk) _bare(t)],
          'unknown': <String>[],
          'next': i + 1 < titlePages.length ? '${i + 2}' : null,
        });
      }
      final entries = input.homebrew.where((e) => e.platform == p).toList()
        ..sort(
          (a, b) => _compare(
            [caselessKey(a.name), a.id],
            [caselessKey(b.name), b.id],
          ),
        );
      final listed = <Map<String, Object?>>[];
      for (final e in entries) {
        final full = _bare(e.toJson());
        full['package'] = await _file(
          full['package']! as Map<String, Object?>,
          input,
        );
        final more = full['packages'];
        if (more is List) {
          full['packages'] = [
            for (final pkg in more)
              await _file(pkg as Map<String, Object?>, input),
          ];
        }
        await _put(Layout.homebrew(p, e.id), {...full, 'schema': 1});
        Map<String, Object?> strip(Object? pkg) =>
            Map<String, Object?>.of(pkg! as Map<String, Object?>)
              ..remove('manifest');
        final short = Map<String, Object?>.of(full)
          ..['package'] = strip(full['package']);
        if (more is List) {
          short['packages'] = [
            for (final pkg in full['packages']! as List) strip(pkg),
          ];
        }
        listed.add(short);
      }
      final brewPages = _pages(listed, pageSize);
      for (final (i, chunk) in brewPages.indexed) {
        await _put(Layout.homebrewPage(p, i + 1), {
          'schema': 1,
          'items': chunk,
          'total': listed.length,
          'next': i + 1 < brewPages.length ? '${i + 2}' : null,
        });
      }
    }
    final byTitle = <String, List<CheatSet>>{};
    final sets =
        input.cheats.where((c) => platforms.contains(c.platform)).toList()
          ..sort(
            (a, b) => _compare(
              [
                a.platform,
                a.titleId,
                a.buildId ?? '',
                (a.source ?? '').toLowerCase(),
                a.id,
              ],
              [
                b.platform,
                b.titleId,
                b.buildId ?? '',
                (b.source ?? '').toLowerCase(),
                b.id,
              ],
            ),
          );
    for (final c in sets) {
      byTitle.putIfAbsent('${c.platform}/${c.titleId}', () => []).add(c);
      final target = _at(Layout.cheatText(c.id));
      await target.parent.create(recursive: true);
      await input.cheatText(c, target);
      _files++;
    }
    for (final entry in byTitle.entries) {
      final at = entry.key.indexOf('/');
      await _put(
        Layout.cheats(entry.key.substring(0, at), entry.key.substring(at + 1)),
        {
          'schema': 1,
          'cheats': [for (final c in entry.value) c.toJson()],
        },
      );
    }
    final features = <String, int>{for (final f in families) f: 0}
      ..addAll({
        'library': 1,
        'titles': 1,
        'homebrew': 1,
        'cheats': byTitle.isNotEmpty ? 1 : 0,
        'deltas': _indexes.isNotEmpty ? 1 : 0,
      });
    final generated =
        '${DateTime.now().toUtc().toIso8601String().substring(0, 19)}Z';
    final hello = <String, Object?>{
      'schema': 1,
      'uid': input.uid,
      'name': input.name,
      if (input.software != null)
        'software': {
          'name': input.software!.name,
          'version': input.software!.version,
        },
      'base': '.',
      'versions': [1],
      'platforms': platforms,
      'language': language,
      'account': {
        'state': 'anonymous',
        'scopes': byTitle.isNotEmpty ? ['library', 'cheats'] : ['library'],
      },
      'features': features,
      'limits': {'page_size': pageSize},
      'static': {'generated': generated, 'page_size': pageSize},
    };
    // The handshake last, through a temporary file: a reader never sees one
    // before its pages
    final temp = _at('.$staticHandshake.part');
    await temp.writeAsString(jsonEncode(hello));
    await temp.rename(_at(Layout.handshake()).path);
    _documents++;
    return (
      documents: _documents,
      files: _files,
      indexes: _indexes.length,
      platforms: platforms,
    );
  }
}

/// A [LanternLibrary] as a static library's input: its files copied from where
/// they are, checked by their SHA-256.
Future<StaticInput> libraryInput(
  LanternLibrary library, {
  required String uid,
  required String name,
  ({String name, String version})? software,
  String language = 'en',
}) async {
  final languages = [language];
  final apps = await library.apps();
  final titles = library.offers('titles')
      ? await library.titles(languages)
      : <Title>[];
  final homebrew = library.offers('homebrew')
      ? await library.homebrew(languages)
      : <Homebrew>[];
  final cheats = library.offers('cheats')
      ? await library.cheats()
      : <CheatSet>[];
  final platforms = <String>{
    for (final a in apps) a.platform,
    for (final t in titles) t.platform,
    for (final h in homebrew) h.platform,
    for (final c in cheats) c.platform,
  };
  Future<void> write(LibraryFile ref, File dest) async {
    final sink = dest.openWrite();
    final hash = Sha256Sink();
    try {
      await for (final chunk in ref.open(0, ref.size)) {
        hash.add(chunk);
        sink.add(chunk);
      }
    } finally {
      await sink.close();
    }
    if (hash.closeHex() != ref.sha256) {
      throw DocumentException("${dest.path}: not the file's SHA-256", 'file');
    }
  }

  return StaticInput(
    uid: uid,
    name: name,
    software: software,
    platforms: platforms.toList(),
    apps: apps,
    titles: titles,
    homebrew: homebrew,
    cheats: cheats,
    copy: (file, sha256, size, dest) async {
      final id = RegExp(r'/files/([^/?#]+)$').firstMatch(file)?.group(1);
      LibraryFile? ref;
      if (id != null) {
        try {
          ref = await library.file(id);
        } on Object {
          ref = null;
        }
      }
      if (ref == null || ref.sha256 != sha256 || ref.size != size) {
        throw DocumentException('$file: no file of this library', 'file');
      }
      await write(ref, dest);
    },
    cheatText: (cheat, dest) async =>
        write(await library.cheatFile(cheat.id), dest),
    chunkIndex: library.offers('deltas') ? library.chunks : null,
  );
}

/// Writes [library] as a static library into [out] (SPEC.md § 21).
Future<StaticSummary> exportStatic(
  LanternLibrary library,
  String out, {
  required String uid,
  required String name,
  ({String name, String version})? software,
  String language = 'en',
  int pageSize = 100,
}) async => StaticWriter(out, pageSize: pageSize, language: language).write(
  await libraryInput(
    library,
    uid: uid,
    name: name,
    software: software,
    language: language,
  ),
);
