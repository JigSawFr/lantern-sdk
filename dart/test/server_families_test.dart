// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The server's families beside `library`, over the demo library: `titles`,
// `changes`, `sections`, `homebrew` and `cheats` (SPEC.md §§ 6.4, 6.5, 7, 8,
// 10), what a rating cap leaves out of them, and the Dart client reading them
// back.

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';

const String api = '$demoBase/v1';

const String atmosphere = '[Endless lamp oil]\n04000000 0123ABCD 00000063\n';

Map<String, Object?> cheat(String text, {String source = 'My list'}) => {
  'schema': 1,
  'platform': 'switch',
  'title_id': '0100CD3400020000',
  'build_id': '0123456789ABCDEF',
  'source': source,
  'note': 'Moth wings',
  'text': text,
};

List<Object?> list(Object? value) => value! as List<Object?>;

Map<String, Object?> map(Object? value) =>
    (value! as Map<Object?, Object?>).cast<String, Object?>();

/// A token of [account] with [scopes], and the cap it carries.
String tokenOf(
  Running running,
  String name,
  List<String> scopes, {
  RatingCap? cap,
}) {
  final token = 'tok_$name';
  running.tokens.insert(
    tokenHash(token),
    TokenRecord(
      id: 'd_$name',
      account: 'mila',
      device: name,
      scopes: scopes,
      created: 0,
      ratingCap: cap,
    ),
  );
  return token;
}

Future<Raw> write(
  Running running,
  String method,
  String path,
  String token,
  Object? json,
) => raw(
  running,
  method,
  path,
  headers: {'Authorization': 'Bearer $token'},
  json: json,
);

Future<Map<String, Object?>> get(Running running, String path) async {
  final answer = await raw(running, 'GET', path);
  expect(answer.status, 200, reason: '$path: ${answer.text}');
  return answer.json;
}

void main() {
  late Running running;

  group('a library served to everyone', () {
    setUp(() async => running = await start());
    tearDown(() => running.stop());

    test('titles come one by one and many at once', () async {
      final one = await get(running, '$api/titles/0100AB1200010000');
      expect(one['schema'], 1);
      expect(one['name'], 'Lumen Drift');
      expect(
        (await raw(running, 'GET', '$api/titles/0100FFFF00000000')).status,
        404,
      );
      final many = await get(
        running,
        '$api/titles?ids=0100CD3400020000,nope,0100AB1200010000,nope',
      );
      expect(
        [for (final t in list(many['titles'])) map(t)['title_id']],
        ['0100AB1200010000', '0100CD3400020000'],
      );
      expect(many['unknown'], [
        'nope',
      ], reason: 'an id asked twice is listed once');
      expect((await raw(running, 'GET', '$api/titles')).status, 400);
      final tooMany = List.generate(101, (n) => 't$n').join(',');
      expect(
        (await raw(running, 'GET', '$api/titles?ids=$tooMany')).status,
        400,
      );
      expect((await raw(running, 'GET', '$api/titles?ids=a%20b')).status, 400);
      final other = await get(
        running,
        '$api/titles?ids=0100AB1200010000&platform=android',
      );
      expect(other['unknown'], ['0100AB1200010000']);
    });

    test('an image of a title is served for a year and no other is', () async {
      final title = await get(running, '$api/titles/0100AB1200010000');
      final url = map(title['icon'])['url']! as String;
      expect(url, startsWith('$api/media/'));
      final image = await raw(running, 'GET', url);
      expect(image.status, 200);
      expect(image.headers['content-type'], 'image/png');
      expect(
        image.headers['cache-control'],
        'public, max-age=31536000, immutable',
      );
      final missing = '${'0' * 64}.png';
      expect((await raw(running, 'GET', '$api/media/$missing')).status, 404);
    });

    test('title changes follow the journal by token', () async {
      final start = await get(running, '$api/titles/changes');
      expect(start['titles'], isEmpty);
      expect(start['more'], false);
      final token = start['since']! as String;
      expect(
        (await get(running, '$api/titles/changes?since=$token'))['titles'],
        isEmpty,
        reason: 'nothing changed yet',
      );
    });
  });

  group('the library changes', () {
    late MemoryLibrary library;
    late Running running;

    setUp(() async {
      library = await demoLibrary();
      running = await start(library: library);
    });
    tearDown(() => running.stop());

    test('title changes name what was added and removed', () async {
      final token =
          (await get(running, '$api/titles/changes'))['since']! as String;
      library
        ..addTitle(
          const Title(
            platform: 'switch',
            titleId: '0100EF5600030000',
            name: 'Quiet Tide',
          ),
        )
        ..removeTitle('switch', '0100AA7800040000');
      final changed = await get(running, '$api/titles/changes?since=$token');
      expect(
        map(list(changed['titles']).first)['title_id'],
        '0100EF5600030000',
      );
      expect(changed['removed'], [
        {'platform': 'switch', 'title_id': '0100AA7800040000'},
      ]);
      final next = changed['since']! as String;
      expect(next, isNot(token));
      expect(
        (await get(running, '$api/titles/changes?since=$next'))['titles'],
        isEmpty,
      );
      final android = await get(
        running,
        '$api/titles/changes?since=$token&platform=android',
      );
      expect(android['titles'], isEmpty);
      // A token the server never gave is 400; an app token is no title token.
      expect(
        (await raw(running, 'GET', '$api/titles/changes?since=junk')).status,
        400,
      );
      final apps = (await get(running, '$api/changes'))['since']! as String;
      expect(
        (await raw(running, 'GET', '$api/titles/changes?since=$apps')).status,
        400,
      );
    });

    test('app changes say what was added and removed', () async {
      final start = await get(running, '$api/changes');
      expect(start['added'], isEmpty);
      expect(start['removed'], isEmpty);
      final token = start['since']! as String;
      final before = await get(running, '$api/apps?platform=android');
      final gone = map(list(before['items']).first)['id']! as String;
      final made = library.addAppBytes(
        const App(
          id: '',
          platform: 'switch',
          titleId: '0100EF5600030000',
          appId: '0100EF5600030800',
          type: 'update',
          versionCode: 65536,
          format: 'nsp',
          size: 0,
          sha256: '',
          file: '',
        ),
        List<int>.filled(100, 7),
      );
      library.removeApp(gone);
      final changed = await get(running, '$api/changes?since=$token');
      expect(list(changed['added']), hasLength(1));
      expect(map(list(changed['added']).first)['id'], made.id);
      expect(
        map(list(changed['added']).first)['file'],
        startsWith('$api/files/'),
      );
      expect(changed['removed'], [gone]);
      final android = await get(
        running,
        '$api/changes?since=$token&platform=android',
      );
      expect(android['added'], isEmpty);
      expect(android['removed'], [gone]);
      expect(
        (await raw(running, 'GET', '$api/changes?since=junk')).status,
        400,
      );
    });

    test('apps sort by the release of their title, newest first', () async {
      library.addTitle(
        const Title(
          platform: 'switch',
          titleId: '0100EF5600030000',
          name: 'Quiet Tide',
          release: '2026-01-01',
        ),
      );
      final page = await get(running, '$api/apps?sort=release&page_size=100');
      final ids = [for (final a in list(page['items'])) map(a)['title_id']];
      expect(ids.first, '0100EF5600030000');
      expect(
        ids.last,
        'org.example.lumen',
        reason: 'a title without a release',
      );
    });

    test('a token from another journal is gone', () async {
      final token = (await get(running, '$api/changes'))['since']! as String;
      final again = await start(library: await demoLibrary());
      addTearDown(again.stop);
      // The same secret is not shared: the other server never gave it.
      expect(
        (await raw(again, 'GET', '$api/changes?since=$token')).status,
        400,
      );
    });

    test(
      'sections keep the apps of the platform and drop empty shelves',
      () async {
        final all = await get(running, '$api/sections');
        final shelf = map(list(all['sections']).first);
        expect(shelf['id'], 'new');
        expect(list(shelf['apps']), hasLength(1));
        // Its one app is Android's: a Switch reads no shelf of it.
        expect(
          (await get(running, '$api/sections?platform=switch'))['sections'],
          isEmpty,
        );
        library.addSection('ghosts', 'Ghosts', ['a_nobody']);
        expect(
          list((await get(running, '$api/sections'))['sections']),
          hasLength(1),
        );
      },
    );

    test(
      'a library that offers fewer families answers 404 for the rest',
      () async {
        final bare = await start(
          library: MemoryLibrary(demoBase, families: const ['titles']),
        );
        addTearDown(bare.stop);
        expect((await raw(bare, 'GET', '$api/titles/changes')).status, 200);
        for (final route in ['homebrew', 'cheats', 'sections']) {
          expect(
            (await raw(bare, 'GET', '$api/$route')).status,
            404,
            reason: route,
          );
        }
        final features = map((await get(bare, '$api/'))['features']);
        expect(features['titles'], 1);
        expect(features['homebrew'], 0);
        expect(features['sections'], 0);
      },
    );
  });

  group('homebrew', () {
    setUp(() async => running = await start());
    tearDown(() => running.stop());

    test('lists, filters and says what is newer', () async {
      final list0 = await get(running, '$api/homebrew');
      expect(list0['total'], 3);
      expect(
        [for (final e in list(list0['items'])) map(e)['name']],
        ['lumen clock', 'Lumen Pack', 'Lumen Pad'],
      );
      // A listing has no manifest; the entry's own route has.
      final pack = map(list(list0['items'])[1]);
      expect(map(pack['package']).containsKey('manifest'), isFalse);
      expect(map(pack['package'])['manifest_sha256'], isA<String>());
      final entry = await get(running, '$api/homebrew/org.example.lumenpack');
      expect(list(map(entry['package'])['manifest']), hasLength(2));
      expect(entry['schema'], 1);

      expect((await get(running, '$api/homebrew?kind=overlay'))['total'], 1);
      expect(
        map(
          list(
            (await get(running, '$api/homebrew?genre=puzzle'))['items'],
          ).first,
        )['id'],
        'org.example.lumenpack',
      );
      expect((await get(running, '$api/homebrew?q=PAD'))['total'], 1);
      expect((await get(running, '$api/homebrew?kind=unheard'))['total'], 0);
      expect(
        (await raw(running, 'GET', '$api/homebrew?kind=Not%20a%20word')).status,
        400,
      );
      expect(
        (await raw(running, 'GET', '$api/homebrew/org.example.nothing')).status,
        404,
      );
      expect((await raw(running, 'GET', '$api/homebrew/NotAnId')).status, 404);
      expect(
        (await raw(running, 'GET', '$api/homebrew?sort=added')).status,
        400,
      );

      // Pages by cursor, without a repeat.
      final first = await get(running, '$api/homebrew?page_size=2');
      expect(list(first['items']), hasLength(2));
      final next = first['next']! as String;
      final second = await get(
        running,
        '$api/homebrew?page_size=2&cursor=$next',
      );
      expect(list(second['items']), hasLength(1));
      expect(second['next'], isNull);
      expect(
        (await raw(
          running,
          'GET',
          '$api/homebrew?kind=app&cursor=$next',
        )).status,
        400,
        reason: 'a cursor of another listing',
      );

      // Updates: the entries whose build is above the installed one.
      final body = {
        'schema': 1,
        'installed': [
          {'id': 'org.example.lumenpad', 'build': 1},
          {'id': 'org.example.lumenclock', 'build': 7},
          {'id': 'org.example.unknown', 'build': 0},
        ],
      };
      final updates = await raw(
        running,
        'POST',
        '$api/homebrew/updates?platform=switch',
        json: body,
      );
      expect(updates.status, 200);
      expect(updates.json['total'], 1);
      expect(
        map(list(updates.json['items']).first)['id'],
        'org.example.lumenpad',
      );
      expect(
        (await raw(
          running,
          'POST',
          '$api/homebrew/updates',
          json: body,
        )).status,
        400,
      );
      expect((await raw(running, 'GET', '$api/homebrew/updates')).status, 405);
    });

    test('the Dart client reads what the server serves', () async {
      final client = clientOf(running);
      expect(await client.offers('homebrew'), isTrue);
      final page = await client.homebrewList();
      expect(page.items.map((e) => e.id), contains('org.example.lumenpad'));
      final entry = await client.homebrewEntry('org.example.lumenpack');
      final sink = MemorySink();
      await client.downloadPackage(entry, entry.package, sink);
      expect(sha256Hex(sink.bytes), entry.package.sha256);
      final titles = await client.titles(['0100AB1200010000', 'nope']);
      expect(titles.titles.single.name, 'Lumen Drift');
      expect(titles.unknown, ['nope']);
      final sections = await client.sections();
      expect(sections.sections, isEmpty, reason: 'its app is Android\'s');
      final changes = await client.changes();
      expect(changes.since, isNotEmpty);
    });
  });

  group('a homebrew that breaks the rules is not added', () {
    test('what SPEC.md § 8 refuses', () async {
      final library = await demoLibrary();
      final entry = (await library.homebrew(const [])).first;
      final file = LibraryFile.fromBytes(
        List<int>.filled(entry.package.size, 0),
      );
      Future<void> add(Homebrew e, Map<String, LibraryFile> files) =>
          library.addHomebrew(e, files);
      Homebrew with_(void Function(Map<String, Object?>) change) {
        final json = entry.toJson();
        change(json);
        return Homebrew.fromJson(json);
      }

      // The file is not the package's.
      await expectLater(
        add(with_((j) => map(j['package'])['file'] = 'gone'), {'gone': file}),
        throwsArgumentError,
      );
      // A path outside the profile's roots.
      final outside = LibraryFile.fromBytes(
        blob('outside', entry.package.size),
      );
      final manifest = ManifestEntry(
        path: '/etc/passwd',
        size: outside.size,
        sha256: outside.sha256,
      );
      await expectLater(
        add(
          with_((j) {
            final package = map(j['package']);
            package['file'] = 'package';
            package['sha256'] = outside.sha256;
            package['path'] = '/etc/passwd';
            package['manifest'] = [manifest.toJson()];
            package['manifest_sha256'] = manifestDigest([manifest]);
          }),
          {'package': outside},
        ),
        throwsArgumentError,
      );
      // An id that is no homebrew's.
      await expectLater(
        add(with_((j) => j['id'] = 'Not An Id'), const {}),
        throwsArgumentError,
      );
    });
  });

  group('cheat sets', () {
    setUp(() async => running = await start(pairs: true));
    tearDown(() => running.stop());

    test('are listed, filtered and read as files', () async {
      final token = tokenOf(running, 'reader', ['library']);
      final headers = {'Authorization': 'Bearer $token'};
      Future<Map<String, Object?>> read(String path) async {
        final a = await raw(running, 'GET', path, headers: headers);
        expect(a.status, 200, reason: a.text);
        return a.json;
      }

      final all = await read('$api/cheats');
      expect(list(all['cheats']), hasLength(1));
      final set = map(list(all['cheats']).first);
      expect(set['build_id'], '4A1B2C3D4E5F6071');
      final id = set['id']! as String;
      expect(
        (await read('$api/cheats?title_id=0100CD3400020000'))['cheats'],
        isEmpty,
      );
      expect(
        list(
          (await read(
            '$api/cheats?build_id=4A1B2C3D4E5F6071&platform=switch',
          ))['cheats'],
        ),
        hasLength(1),
      );
      expect(
        (await raw(
          running,
          'GET',
          '$api/cheats?title_id=a%20b',
          headers: headers,
        )).status,
        400,
      );
      final text = await raw(
        running,
        'GET',
        '$api/cheats/$id',
        headers: headers,
      );
      expect(text.status, 200);
      expect(text.headers['repr-digest'], isNotNull);
      expect(text.text, atmosphere);
      expect(
        (await raw(
          running,
          'GET',
          '$api/cheats/cs_nobody',
          headers: headers,
        )).status,
        404,
      );
    });

    test('a server that does not pair takes no write', () async {
      final open = await start();
      addTearDown(open.stop);
      final refused = await raw(
        open,
        'POST',
        '$api/cheats',
        json: cheat(atmosphere),
      );
      expect(refused.status, 405, reason: refused.text);
      expect(refused.headers['allow'], 'GET, HEAD');
      expect((await raw(open, 'GET', '$api/cheats')).status, 200);
    });

    test('are written, replaced and deleted with the scope', () async {
      final writer = tokenOf(running, 'lea', ['library', 'cheats.write']);
      final reader = tokenOf(running, 'kid', ['library']);
      expect(
        (await write(
          running,
          'POST',
          '$api/cheats',
          reader,
          cheat(atmosphere),
        )).status,
        403,
      );
      expect((await raw(running, 'POST', '$api/cheats', json: {})).status, 401);

      final made = await write(
        running,
        'POST',
        '$api/cheats',
        writer,
        cheat(atmosphere),
      );
      expect(made.status, 201, reason: made.text);
      expect(made.json['schema'], 1);
      expect(made.json['source'], 'My list');
      expect(made.json['size'], atmosphere.length);
      final id = made.json['id']! as String;
      final again = await write(
        running,
        'POST',
        '$api/cheats',
        writer,
        cheat(atmosphere),
      );
      expect(again.status, 409);
      expect(again.text, contains(id));

      final url = '$api/cheats/$id';
      const changed = '[Moth wings]\n04000000 0123ABCD 00000064\n';
      expect(
        (await write(running, 'PUT', url, writer, cheat(changed))).status,
        204,
      );
      final read = await raw(
        running,
        'GET',
        url,
        headers: {'Authorization': 'Bearer $writer'},
      );
      expect(read.text, changed);
      // What a PUT keeps cannot change.
      final other = cheat(changed, source: 'Another list');
      expect((await write(running, 'PUT', url, writer, other)).status, 400);
      expect(
        (await write(
          running,
          'PUT',
          '$api/cheats/cs_nobody',
          writer,
          cheat(changed),
        )).status,
        404,
      );
      expect((await write(running, 'DELETE', url, writer, {})).status, 204);
      expect(
        (await raw(
          running,
          'GET',
          url,
          headers: {'Authorization': 'Bearer $writer'},
        )).status,
        404,
      );
    });

    test('that break the rules are refused', () async {
      final writer = tokenOf(running, 'lea', ['library', 'cheats.write']);
      Future<int> post(Map<String, Object?> body) async =>
          (await write(running, 'POST', '$api/cheats', writer, body)).status;
      expect(await post(cheat('not a cheat')), 400);
      // No build on a platform whose cheats need one, or one of another form.
      expect(await post(cheat(atmosphere)..remove('build_id')), 400);
      expect(await post(cheat(atmosphere)..['build_id'] = 'zz'), 400);
      expect(await post(cheat(atmosphere)..['title_id'] = 'nope'), 400);
      expect(await post(cheat(atmosphere)..['source'] = ' bad '), 400);
      expect(await post(cheat(atmosphere)..['note'] = 'two\nlines'), 400);
      expect(await post(cheat('[a]\u0000')), 400);
      // A line of blanks then a stray character is refused at once, not
      // after a quadratic scan that would freeze the server.
      final clock = Stopwatch()..start();
      expect(await post(cheat('[a]\n${' ' * ((1 << 20) - 100)}x\n')), 400);
      expect(clock.elapsed, lessThan(const Duration(seconds: 20)));
      expect(await post(cheat('[big]\n')), 201);
      const line = '04000000 0123ABCD 00000063\n';
      final huge = StringBuffer('[huge]\n');
      while (huge.length <= 1 << 20) {
        huge.write(line);
      }
      final tooBig = await write(
        running,
        'POST',
        '$api/cheats',
        writer,
        cheat(huge.toString(), source: 'Huge'),
      );
      expect(tooBig.status, 413, reason: tooBig.text);
      final exact = StringBuffer('[exact]\n');
      while (exact.length + line.length <= 1 << 20) {
        exact.write(line);
      }
      expect(await post(cheat(exact.toString(), source: 'Exact')), 201);
    });

    test('two writes of one set do not both succeed', () async {
      final writer = tokenOf(running, 'lea', ['library', 'cheats.write']);
      final both = await Future.wait([
        write(running, 'POST', '$api/cheats', writer, cheat(atmosphere)),
        write(running, 'POST', '$api/cheats', writer, cheat(atmosphere)),
      ]);
      expect(both.map((a) => a.status).toList()..sort(), [201, 409]);
    });
  });

  group('a rating cap', () {
    setUp(() async => running = await start(pairs: true));
    tearDown(() => running.stop());

    test('hides the titles above it, their apps, files and cheat sets', () async {
      final cap = tokenOf(running, 'child', [
        'library',
      ], cap: const RatingCap(age: 6));
      final headers = {'Authorization': 'Bearer $cap'};
      Future<Map<String, Object?>> read(String path) async {
        final a = await raw(running, 'GET', path, headers: headers);
        expect(a.status, 200, reason: '$path ${a.text}');
        return a.json;
      }

      // PEGI 7 (Lumen Drift) and ESRB T (Copper Moth) are above 6; PEGI 3 is not.
      final titles = await read(
        '$api/titles?ids=0100AB1200010000,0100CD3400020000,0100AA7800040000',
      );
      expect(
        [for (final t in list(titles['titles'])) map(t)['title_id']],
        ['0100AA7800040000'],
      );
      expect(
        (await raw(
          running,
          'GET',
          '$api/titles/0100AB1200010000',
          headers: headers,
        )).status,
        404,
      );
      final apps = await read('$api/apps?page_size=100');
      expect({
        for (final a in list(apps['items'])) map(a)['title_id'],
      }, isNot(contains('0100AB1200010000')));
      expect((await read('$api/cheats'))['cheats'], isEmpty);
      // The file of a hidden app is not served, and a reader without a cap has it.
      final free = tokenOf(running, 'free', ['library']);
      final everything = await raw(
        running,
        'GET',
        '$api/apps?page_size=100',
        headers: {'Authorization': 'Bearer $free'},
      );
      final hiddenApp = list(
        everything.json['items'],
      ).map(map).firstWhere((a) => a['title_id'] == '0100AB1200010000');
      final path = hiddenApp['file']! as String;
      expect(
        (await raw(
          running,
          'GET',
          path,
          headers: {'Authorization': 'Bearer $free'},
        )).status,
        200,
      );
      expect((await raw(running, 'GET', path, headers: headers)).status, 404);
      // The homebrew has no rating here, so a cap that shows the unrated keeps it.
      expect((await read('$api/homebrew'))['total'], 3);
      final strict = tokenOf(running, 'strict', [
        'library',
      ], cap: const RatingCap(age: 6, unrated: 'hide'));
      final none = await raw(
        running,
        'GET',
        '$api/homebrew',
        headers: {'Authorization': 'Bearer $strict'},
      );
      expect(none.json['total'], 0);
    });
  });

  test('--addr reads an address in brackets', () {
    expect(splitAddress('[::1]:8090'), ('::1', 8090));
    expect(splitAddress('127.0.0.1:8090'), ('127.0.0.1', 8090));
    expect(splitAddress('localhost:1'), ('localhost', 1));
    expect(splitAddress('nowhere'), isNull);
    expect(splitAddress('[::1]:x'), isNull);
  });
}
