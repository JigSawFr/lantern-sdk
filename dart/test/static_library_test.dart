// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Static libraries (SPEC.md § 21): the layout against the specification's
// vectors, then a library written by the Python generator and read back from a
// folder and over a scripted web host, and what an address is (L-21.3-3).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

Map<String, Object?> vectors() =>
    (jsonDecode(File('../spec/vectors/static-layout.json').readAsStringSync())
            as Map<Object?, Object?>)
        .cast<String, Object?>();

const String titleId = '0100ABCD00010000';
final String sha = 'a' * 64;

Map<String, Object?> handshake({
  Map<String, Object?> extra = const {},
  List<String> platforms = const ['switch'],
}) => {
  'schema': 1,
  'uid': '6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14',
  'name': 'Demo shelf, static',
  'base': '.',
  'versions': [1],
  'platforms': platforms,
  'account': {
    'state': 'anonymous',
    'scopes': ['library', 'cheats'],
  },
  'features': {
    'library': 1,
    'titles': 1,
    'homebrew': 1,
    'cheats': 1,
    'deltas': 1,
    for (final family in notStatic) family: 0,
  },
  'static': {'generated': '2026-12-04T18:00:00Z', 'page_size': 2},
  ...extra,
};

Map<String, Object?> appDoc(
  String id,
  String file, {
  String type = 'base',
  int code = 0,
  String? hash,
  int size = 3,
}) => {
  'id': id,
  'platform': 'switch',
  'title_id': titleId,
  'app_id': type == 'update' ? '0100ABCD00010800' : titleId,
  'type': type,
  'version_code': code,
  'size': size,
  'format': 'nsp',
  'sha256': hash ?? sha,
  'file': file,
};

/// A folder of files, removed with the test.
Directory folder() {
  final dir = Directory.systemTemp.createTempSync('lantern-static-');
  addTearDown(() => dir.deleteSync(recursive: true));
  return dir;
}

void put(Directory dir, String rel, Object content) {
  final file = File('${dir.path}/$rel')..createSync(recursive: true);
  file.writeAsBytesSync(
    content is List<int> ? content : utf8.encode(jsonEncode(content)),
  );
}

/// A web host in memory: the files by path, ranges answered, requests kept.
final class Host implements Transport {
  final Map<String, List<int>> files = {};
  final List<Request> seen = [];
  int status = 200;
  Headers extra = Headers();
  bool ranges = true;
  String? wrongRange;

  @override
  void pinSeen(String spki) {}

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    seen.add(request);
    final path = Uri.parse(request.url).path;
    final body = files[path];
    final headers = Headers.of({'Content-Type': 'text/plain'});
    for (final (k, v) in extra.entries) {
      headers.set(k, v);
    }
    if (body == null) {
      return Response.bytes(404, headers, const []);
    }
    if (status != 200) {
      return Response.bytes(status, headers, const []);
    }
    final range = request.headers['Range'];
    if (range != null && ranges) {
      final m = RegExp(r'^bytes=(\d+)-(\d+)$').firstMatch(range)!;
      final start = int.parse(m.group(1)!);
      final end = int.parse(m.group(2)!);
      headers.set(
        'Content-Range',
        wrongRange ?? 'bytes $start-$end/${body.length}',
      );
      return Response.bytes(206, headers, body.sublist(start, end + 1));
    }
    return Response.bytes(200, headers, body);
  }
}

void main() {
  group('the layout', () {
    test('is the one of the vectors', () {
      final routes = (vectors()['routes']! as List<Object?>)
          .cast<Map<String, Object?>>();
      String digest(Map<String, Object?> route) => RegExp(
        r'[0-9a-f]{64}',
      ).firstMatch(route['file']! as String)!.group(0)!;
      final by = <String, String Function(Map<String, Object?>)>{
        'The handshake': (_) => Layout.handshake(),
        'Apps of the Switch, page 1': (_) => Layout.apps('switch', 1),
        'Apps of the Switch, the page after cursor 2': (_) =>
            Layout.apps('switch', 2),
        'A title': (_) => Layout.title('switch', titleId),
        'Every title of Android, page 1': (_) => Layout.titles('android', 1),
        'Homebrew of Linux, page 1': (_) => Layout.homebrewPage('linux', 1),
        'A homebrew entry': (_) =>
            Layout.homebrew('switch', 'org.example.frostline'),
        "A title's cheat sets": (_) => Layout.cheats('switch', titleId),
        "A cheat set's text": (_) => Layout.cheatText('cs_Jt3Vx0'),
        'A file': (r) => Layout.blob(digest(r)),
        "A file's chunk index": (r) => Layout.chunks(digest(r)),
      };
      for (final route in routes) {
        final name = route['name']! as String;
        final make = by[name];
        expect(make, isNotNull, reason: 'a route without a test: $name');
        expect(make!(route), route['file'], reason: name);
      }
      expect(by.keys, routes.map((r) => r['name']));
    });

    test('says which paths a document may hold', () {
      final paths = (vectors()['paths']! as List<Object?>)
          .cast<Map<String, Object?>>();
      expect(paths, isNotEmpty);
      for (final p in paths) {
        expect(
          relativeOk(p['path']! as String),
          p['accepted'],
          reason: '${p['path']}',
        );
      }
      expect(relativeOk(''), isFalse);
      expect(relativeOk('a' * 4097), isFalse);
      expect(relativeOk('v1/a:b'), isTrue);
      expect(relativeOk('1ab:c'), isTrue);
      // Control characters, as Python refuses them (N13)
      for (final bad in ['a\nb', 'a\u0000b', 'a\x7fb', 'a/b\n', 'a\tb']) {
        expect(relativeOk(bad), isFalse, reason: bad.codeUnits.toString());
      }
      expect(relativeOk('a/..'), isFalse);
      expect(relativeOk('a..b/c'), isTrue);
    });

    test('needs what a route is made of', () {
      for (final bad in <String Function()>[
        () => Layout.apps('', 1),
        () => Layout.apps('a/b', 1),
        () => Layout.apps('..', 1),
        () => Layout.apps(r'a\b', 1),
        () => Layout.apps('switch', 0),
        () => Layout.title('switch', ''),
        () => Layout.title('switch', '.'),
        () => Layout.cheatText('a/b'),
        () => Layout.blob('3a7b'),
        () => Layout.blob('A' * 64),
        () => Layout.chunks('x' * 64),
      ]) {
        expect(bad, throwsA(isA<DocumentException>()));
      }
    });
  });

  group('a library written by the generator', () {
    late Directory dir;
    late StaticLibrary<FolderSource> library;

    setUpAll(() async {
      dir = Directory.systemTemp.createTempSync('lantern-static-gen-');
      final done = await Process.run(
        python!,
        [File('test/support/export_static.py').absolute.path, dir.path],
        environment: {'PYTHONPATH': '../python/src:../python/tests'},
      );
      expect(done.exitCode, 0, reason: '${done.stderr}');
      library = await StaticLibrary.open(FolderSource(dir.path));
    });
    tearDownAll(() => dir.deleteSync(recursive: true));

    Map<String, Object?> json(String rel) =>
        (jsonDecode(File('${dir.path}/$rel').readAsStringSync())
                as Map<Object?, Object?>)
            .cast<String, Object?>();

    test('says what it is', () {
      expect(library.handshake.name, 'Demo shelf');
      expect(library.platforms, containsAll(['switch', 'android']));
      expect(library.generated, isNotEmpty);
      for (final family in notStatic) {
        expect(library.handshake.features[family], 0, reason: family);
      }
    });

    test('is read page by page, as the files hold it', () async {
      final apps = await library.apps('switch');
      final ids = <Object?>[];
      for (var n = 1; ; n++) {
        final page = json('v1/apps/switch/pages/$n.json');
        for (final item in page['items']! as List<Object?>) {
          ids.add((item! as Map<Object?, Object?>)['id']);
        }
        if (page['next'] == null) {
          expect(n, greaterThan(1));
          break;
        }
      }
      expect(apps.map((a) => a.id), ids);
      expect(apps.length, greaterThan(2));
      expect(await library.apps('android'), hasLength(1));
      expect(await library.apps('psp'), isEmpty);
      expect(await library.titles('switch'), isNotEmpty);
      expect(await library.homebrew('switch'), isNotEmpty);
      expect(await library.homebrew('linux'), hasLength(1));
    });

    test('gives a title, a homebrew entry, cheats', () async {
      final title = (await library.titles('switch')).first;
      expect((await library.title('switch', title.titleId))?.name, title.name);
      expect(await library.title('switch', '0100FFFF00000000'), isNull);
      final entry = (await library.homebrew('switch')).first;
      final full = await library.homebrewEntry('switch', entry.id);
      expect(full?.id, entry.id);
      expect(await library.homebrewEntry('switch', 'org.example.none'), isNull);
      final sets = await library.cheats('switch', '0100AB1200010000');
      expect(sets, isNotEmpty);
      for (final set in sets) {
        expect(sha256Hex(await library.cheatText(set)), set.sha256);
      }
      expect(await library.cheats('switch', '0100FFFF00000000'), isEmpty);
    });

    test('puts files in a sink only once they are right', () async {
      for (final app in await library.apps('switch')) {
        final sink = MemorySink();
        await library.downloadApp(app, sink);
        expect(sink.committed, isTrue);
        expect(sha256Hex(sink.bytes), app.sha256);
      }
      final app = (await library.apps('switch')).firstWhere((a) => a.size > 0);
      final wrong = MemorySink();
      await expectLater(
        library.download(
          app.file,
          Expected(sha256: sha256Hex([1]), size: app.size),
          wrong,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(wrong.bytes, isEmpty);
      expect(wrong.committed, isFalse);
      await expectLater(
        library.download(
          app.file,
          Expected(sha256: app.sha256, size: app.size - 1),
          wrong,
        ),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        library.download(
          'v1/blobs/sha256/${sha256Hex([9])}',
          Expected(sha256: sha, size: 1),
          wrong,
        ),
        throwsA(
          isA<UnexpectedResponseException>().having(
            (e) => e.status,
            'status',
            404,
          ),
        ),
      );
    });

    test('says what is missing, as a server would', () async {
      final missing = await library.missing(
        'switch',
        [const InstalledApp(appId: '0100AB1200010000', versionCode: 0)],
        ['update'],
      );
      expect(missing.map((a) => a.versionCode), [131072]);
      expect(
        (await library.missing('switch', const [], [
          'base',
        ])).every((a) => a.type == 'base'),
        isTrue,
      );
      expect(
        await library.missing('switch', const [], ['base'], formats: const []),
        isEmpty,
      );
    });

    test('says which homebrew has an update', () async {
      final entry = (await library.homebrew('switch')).first;
      expect(
        await library.homebrewUpdates('switch', [(entry.id, entry.build - 1)]),
        hasLength(1),
      );
      expect(
        await library.homebrewUpdates('switch', [(entry.id, entry.build)]),
        isEmpty,
      );
      expect(await library.homebrewUpdates('switch', const []), isEmpty);
    });

    test('puts an update together from the older file', () async {
      final apps = await library.apps('switch');
      final newer = apps.firstWhere((a) => a.chunks != null && a.size > 400000);
      final older = apps.firstWhere(
        (a) => a.chunks != null && a.size == 400000,
      );
      final seed = MemorySink();
      await library.downloadApp(older, seed);
      final sink = MemorySink();
      final report = await library.downloadAppWithSeeds(newer, sink, [
        seed.bytes,
      ]);
      expect(report, isNotNull);
      expect(report!.reused, greaterThan(200000));
      expect(report.read, lessThan(report.size ~/ 2));
      expect(report.reused + report.read, report.size);
      expect(sha256Hex(sink.bytes), newer.sha256);
      // Without a seed that shares anything, the whole file is read.
      final other = MemorySink();
      expect(
        await library.downloadAppWithSeeds(newer, other, [
          Uint8List.fromList(List<int>.filled(70000, 7)),
        ]),
        isNull,
      );
      expect(sha256Hex(other.bytes), newer.sha256);
    });

    test('is read over a web host, whatever the Content-Type', () async {
      final host = Host();
      for (final file in dir.listSync(recursive: true).whereType<File>()) {
        final rel = file.path.substring(dir.path.length);
        host.files['/lib$rel'] = file.readAsBytesSync();
      }
      final web = await StaticLibrary.open(
        TransportSource(host, 'http://127.0.0.1:8080/lib'),
      );
      expect(web.source.root.toString(), 'http://127.0.0.1:8080/lib/');
      expect(
        (await web.apps('switch')).map((a) => a.id),
        (await library.apps('switch')).map((a) => a.id),
      );
      for (final request in host.seen) {
        expect(request.method, 'GET');
        expect(request.headers['Accept-Encoding'], 'identity');
        expect(request.headers['Authorization'], isNull);
      }
      // The update, with ranges.
      final apps = await web.apps('switch');
      final newer = apps.firstWhere((a) => a.chunks != null && a.size > 400000);
      final older = apps.firstWhere(
        (a) => a.chunks != null && a.size == 400000,
      );
      final seed = MemorySink();
      await web.downloadApp(older, seed);
      host.seen.clear();
      final sink = MemorySink();
      final report = await web.downloadAppWithSeeds(newer, sink, [seed.bytes]);
      expect(report, isNotNull);
      expect(sha256Hex(sink.bytes), newer.sha256);
      expect(
        host.seen.where((r) => r.headers['Range'] != null),
        hasLength(report!.ranges),
      );
      // A range that is not the one asked for gives the whole file.
      host
        ..wrongRange = 'bytes 0-0/1'
        ..seen.clear();
      final again = MemorySink();
      expect(
        await web.downloadAppWithSeeds(newer, again, [seed.bytes]),
        isNull,
      );
      expect(sha256Hex(again.bytes), newer.sha256);
      // A host that does not give ranges gives the whole file.
      host
        ..wrongRange = null
        ..ranges = false;
      final whole = MemorySink();
      expect(
        await web.downloadAppWithSeeds(newer, whole, [seed.bytes]),
        isNull,
      );
      expect(sha256Hex(whole.bytes), newer.sha256);
    });
  }, skip: skipWithoutPython);

  group('a folder', () {
    test('is read, and what leaves the root is refused', () async {
      final dir = folder();
      put(dir, 'lantern.json', handshake());
      put(dir, 'v1/apps/switch/pages/1.json', {
        'schema': 1,
        'items': [appDoc('a_1', 'v1/blobs/sha256/$sha')],
        'next': null,
      });
      final source = FolderSource(dir.path);
      final library = await StaticLibrary.open(source);
      expect(await library.apps('switch'), hasLength(1));
      expect(await source.read('nothing.json', 100), isNull);
      for (final bad in ['../x', '/etc/passwd', 'a/../../x', r'a\b', 'a?b']) {
        await expectLater(
          source.read(bad, 100),
          throwsA(isA<DocumentException>()),
          reason: bad,
        );
      }
      expect(
        () => FolderSource('${dir.path}/absent'),
        throwsA(isA<TransportException>()),
      );
    });

    test('is read at a range, exactly', () async {
      final dir = folder();
      put(dir, 'v1/blobs/f', List<int>.generate(100, (i) => i));
      final source = FolderSource(dir.path);
      expect(await source.range('v1/blobs/f', 10, 14), [10, 11, 12, 13, 14]);
      expect(await source.range('v1/blobs/none', 0, 1), isNull);
      await expectLater(
        source.range('v1/blobs/f', 98, 101),
        throwsA(isA<DocumentException>()),
      );
      await expectLater(
        source.range('v1/blobs/f', 5, 4),
        throwsA(isA<DocumentException>()),
      );
    });

    test('does not follow a link out of the folder', () async {
      final dir = folder();
      final outside = folder();
      put(outside, 'secret.json', {'schema': 1});
      put(dir, 'ok.json', {'schema': 1});
      Link('${dir.path}/out.json').createSync('${outside.path}/secret.json');
      Link('${dir.path}/in.json').createSync('${dir.path}/ok.json');
      final source = FolderSource(dir.path);
      await expectLater(
        source.read('out.json', 100),
        throwsA(isA<DocumentException>()),
      );
      expect(await source.read('in.json', 100), isNotNull);
    }, skip: Platform.isWindows ? 'links need rights on Windows' : null);

    test('refuses a document beyond the limit', () async {
      final dir = folder();
      put(dir, 'big.json', List<int>.filled(200, 0x20));
      await expectLater(
        FolderSource(dir.path).read('big.json', 100),
        throwsA(isA<DocumentException>()),
      );
    });
  });

  group('what is not a static library', () {
    test('is not opened', () async {
      final dir = folder();
      final source = FolderSource(dir.path);
      await expectLater(
        StaticLibrary.open(source),
        throwsA(
          isA<UnexpectedResponseException>().having(
            (e) => e.status,
            'status',
            404,
          ),
        ),
      );
      put(dir, 'lantern.json', {...handshake()}..remove('static'));
      await expectLater(
        StaticLibrary.open(source),
        throwsA(isA<DocumentException>()),
      );
      put(
        dir,
        'lantern.json',
        handshake(
          extra: {
            'versions': [2],
          },
        ),
      );
      await expectLater(
        StaticLibrary.open(source),
        throwsA(isA<DocumentException>()),
      );
      put(dir, 'lantern.json', '[]'.codeUnits);
      await expectLater(
        StaticLibrary.open(source),
        throwsA(isA<DocumentException>()),
      );
    });

    test(
      'a newer schema is absent, a field it does not know is kept',
      () async {
        final dir = folder();
        put(dir, 'lantern.json', handshake(extra: {'x-future': 1}));
        put(dir, 'v1/apps/switch/pages/1.json', {
          'schema': 2,
          'items': <Object?>[],
        });
        put(dir, 'v1/titles/switch/pages/1.json', {
          'schema': 1,
          'titles': [
            {
              'platform': 'switch',
              'title_id': titleId,
              'name': 'A',
              'x-future': {'a': 1},
            },
          ],
          'unknown': <Object?>[],
          'x-page': true,
        });
        final library = await StaticLibrary.open(FolderSource(dir.path));
        expect(library.handshake.extra['x-future'], 1);
        await expectLater(
          library.apps('switch'),
          throwsA(isA<NewerSchemaException>()),
        );
        final titles = await library.titles('switch');
        expect(titles.single.extra['x-future'], {'a': 1});
        put(dir, 'lantern.json', {...handshake(), 'schema': 2});
        await expectLater(
          StaticLibrary.open(FolderSource(dir.path)),
          throwsA(isA<NewerSchemaException>()),
        );
      },
    );

    test('a listing above the cap on items is refused (N12)', () async {
      final dir = folder();
      put(dir, 'lantern.json', handshake());
      for (var n = 1; n <= 3; n++) {
        put(dir, 'v1/apps/switch/pages/$n.json', {
          'schema': 1,
          'items': [
            appDoc('a_${n}1', 'v1/blobs/sha256/$sha'),
            appDoc('a_${n}2', 'v1/blobs/sha256/$sha'),
          ],
          'next': n < 3 ? '${n + 1}' : null,
        });
      }
      final capped = await StaticLibrary.open(
        FolderSource(dir.path),
        itemsMax: 5,
      );
      await expectLater(
        capped.apps('switch'),
        throwsA(isA<DocumentException>()),
      );
      final roomy = await StaticLibrary.open(
        FolderSource(dir.path),
        itemsMax: 6,
      );
      expect(await roomy.apps('switch'), hasLength(6));
    });

    test('a page chain that is not one is refused', () async {
      final dir = folder();
      put(dir, 'lantern.json', handshake());
      Map<String, Object?> page(String? next, [String id = 'a_1']) => {
        'schema': 1,
        'items': [appDoc(id, 'v1/blobs/sha256/$sha')],
        'next': next,
      };
      final library = await StaticLibrary.open(FolderSource(dir.path));
      put(dir, 'v1/apps/switch/pages/1.json', page('3'));
      await expectLater(
        library.apps('switch'),
        throwsA(isA<DocumentException>()),
      );
      put(dir, 'v1/apps/switch/pages/1.json', page('2'));
      await expectLater(
        library.apps('switch'),
        throwsA(isA<DocumentException>()),
      ); // page 2 is not there
      put(dir, 'v1/apps/switch/pages/2.json', page(null, 'a_2'));
      expect((await library.apps('switch')).map((a) => a.id), ['a_1', 'a_2']);
      await expectLater(
        library.apps('Switch'),
        throwsA(isA<DocumentException>()),
      );
    });

    test(
      'a file that leaves the root is refused, in a listing and a call',
      () async {
        final dir = folder();
        put(dir, 'lantern.json', handshake());
        put(dir, 'v1/apps/switch/pages/1.json', {
          'schema': 1,
          'items': [appDoc('a_1', '../secrets')],
        });
        final library = await StaticLibrary.open(FolderSource(dir.path));
        await expectLater(
          library.apps('switch'),
          throwsA(isA<DocumentException>()),
        );
        for (final file in [
          '/etc/passwd',
          'https://example.org/x',
          'a/../../b',
        ]) {
          await expectLater(
            library.download(
              file,
              Expected(sha256: sha, size: 1),
              MemorySink(),
            ),
            throwsA(isA<DocumentException>()),
            reason: file,
          );
        }
      },
    );

    test('a cheat set is checked by its size and SHA-256', () async {
      final dir = folder();
      put(dir, 'lantern.json', handshake());
      final text = utf8.encode('[Cheat]\n04000000 00000000 1\n');
      put(dir, 'v1/cheats/cs_1.txt', text);
      CheatSet set(int size, String hash) => CheatSet(
        id: 'cs_1',
        platform: 'switch',
        titleId: titleId,
        size: size,
        sha256: hash,
      );
      final library = await StaticLibrary.open(FolderSource(dir.path));
      expect(await library.cheatText(set(text.length, sha256Hex(text))), text);
      await expectLater(
        library.cheatText(set(text.length, sha)),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        library.cheatText(set((1 << 20) + 1, sha)),
        throwsA(isA<DocumentException>()),
      );
      await expectLater(
        library.cheatText(set(-1, sha)),
        throwsA(isA<DocumentException>()),
      );
    });
  });

  group('over a web host', () {
    test(
      'a redirect or an encoding is refused; plain HTTP stays on loopback',
      () async {
        final host = Host();
        host.files['/lib/lantern.json'] = utf8.encode(jsonEncode(handshake()));
        final source = TransportSource(host, 'http://localhost/lib');
        expect(await source.read('lantern.json', 1 << 16), isNotNull);
        host.status = 302;
        await expectLater(
          source.read('lantern.json', 1 << 16),
          throwsA(
            isA<UnexpectedResponseException>().having(
              (e) => e.status,
              'status',
              302,
            ),
          ),
        );
        host
          ..status = 200
          ..extra = Headers.of({'Content-Encoding': 'gzip'});
        await expectLater(
          source.read('lantern.json', 1 << 16),
          throwsA(isA<UnexpectedResponseException>()),
        );
        host.extra = Headers.of({'Content-Encoding': 'identity'});
        expect(await source.read('lantern.json', 1 << 16), isNotNull);
        expect(
          () => TransportSource(host, 'http://example.org/lib'),
          throwsA(isA<InsecureTransportException>()),
        );
        expect(
          () => TransportSource(host, 'https://example.org/lib?x=1'),
          throwsA(isA<DocumentException>()),
        );
        expect(
          () => TransportSource(host, 'ftp://example.org/lib'),
          throwsA(isA<DocumentException>()),
        );
        expect(
          TransportSource(host, 'https://example.org/lib/').root.toString(),
          'https://example.org/lib/',
        );
        await expectLater(
          source.read('../x', 100),
          throwsA(isA<DocumentException>()),
        );
      },
    );

    test('a range is exactly the one asked for', () async {
      final host = Host();
      host.files['/lib/f'] = List<int>.generate(50, (i) => i);
      final source = TransportSource(host, 'http://127.0.0.1/lib');
      expect(await source.range('f', 5, 9), [5, 6, 7, 8, 9]);
      expect(await source.range('none', 0, 1), isNull);
      host.wrongRange = 'bytes 5-8/50';
      await expectLater(
        source.range('f', 5, 9),
        throwsA(isA<UnexpectedResponseException>()),
      );
    });

    test(
      'an address is a server or a static library, looked for in that order',
      () async {
        final host = Host();
        host.files['/lib/lantern.json'] = utf8.encode(jsonEncode(handshake()));
        final nothing = await findLibrary('http://127.0.0.1:9/', host);
        expect(nothing, isNull);
        final found = await findLibrary('http://127.0.0.1:9/lib', host);
        expect(found, isA<LocatedStatic>());
        expect((found! as LocatedStatic).root, 'http://127.0.0.1:9/lib/');
        // A static handshake at the well-known path never makes the origin a library.
        host.files['/.well-known/lantern'] = utf8.encode(
          jsonEncode(handshake()),
        );
        expect(await findLibrary('http://127.0.0.1:9/', host), isNull);
        // A server's handshake there is the server of the origin.
        host.files['/.well-known/lantern'] = utf8.encode(
          jsonEncode({...handshake()}..remove('static')),
        );
        final server = await findLibrary('http://127.0.0.1:9/lib', host);
        expect(server, isA<LocatedServer>());
        expect((server! as LocatedServer).root, 'http://127.0.0.1:9');
        // A document it cannot read is passed over.
        host.files['/.well-known/lantern'] = utf8.encode(
          jsonEncode({...handshake(), 'schema': 2}),
        );
        expect(
          await findLibrary('http://127.0.0.1:9/lib', host),
          isA<LocatedStatic>(),
        );
        await expectLater(
          findLibrary('ftp://example.org/', host),
          throwsA(isA<DocumentException>()),
        );
      },
    );
  });
}
