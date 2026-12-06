// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Sync (SPEC.md § 20): the times of items, the merge vectors, the state a
// client keeps (absent, newer, with a field it does not know), and the
// syncer over a scripted server.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';

Map<String, Object?> vectors() {
  final file = File('../spec/vectors/sync-merge.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

SyncItem itemOf(Object? raw) {
  final o = (raw! as Map<Object?, Object?>).cast<String, Object?>();
  final deleted = o['deleted'] == true;
  return SyncItem(
    key: 'switch/0100ABCD00010000',
    value: deleted ? null : o['value'],
    deleted: deleted ? true : null,
    updated: o['updated']! as String,
    nulls: !deleted && o['value'] == null ? const {'value'} : const {},
  );
}

String canonicalOf(SyncItem item) => canonicalJson(item.value);

void main() {
  group('the times of items', () {
    test('are read to the millisecond, and written back', () {
      expect(parseSyncTime('1970-01-01T00:00:00Z'), 0);
      expect(parseSyncTime('1970-01-01T00:00:00.001Z'), 1);
      expect(parseSyncTime('1970-01-01T00:00:00.25Z'), 250);
      expect(parseSyncTime('2026-10-30T09:12:03.250Z'), 1793351523250);
      expect(formatSyncTime(1793351523250), '2026-10-30T09:12:03.250Z');
      expect(formatSyncTime(0), '1970-01-01T00:00:00.000Z');
      expect(formatSyncTime(-1), '1969-12-31T23:59:59.999Z');
      for (final ms in [0, 1, 999, 86399999, 951782400000, 4102444800000]) {
        expect(parseSyncTime(formatSyncTime(ms)), ms);
      }
    });

    test('are refused when they are not a UTC time that exists', () {
      for (final bad in [
        '',
        'Z',
        '2026-10-30T09:12:03',
        '2026-10-30T09:12:03+00:00',
        '2026-10-30 09:12:03Z',
        '2026-13-01T00:00:00Z',
        '2026-02-29T00:00:00Z',
        '2026-04-31T00:00:00Z',
        '2026-10-30T24:00:00Z',
        '2026-10-30T09:60:00Z',
        '2026-10-30T09:12:60Z',
        '2026-10-30T09:12:03.Z',
        '2026-10-30T09:12:03.1234Z',
        '2026-10-30T09:12:03,5Z',
        '٢٠٢٦-10-30T09:12:03Z',
        '2026-10-30T09:12:+3Z',
      ]) {
        expect(parseSyncTime(bad), isNull, reason: bad);
      }
      expect(parseSyncTime('2024-02-29T00:00:00Z'), isNotNull);
      expect(parseSyncTime('2000-02-29T00:00:00Z'), isNotNull);
      expect(parseSyncTime('1900-02-29T00:00:00Z'), isNull);
    });
  });

  group('the merge rule', () {
    test('the vectors of the specification', () {
      final file = vectors();
      final now = parseSyncTime(file['server_time']! as String)!;
      final skew = file['skew']! as int;
      for (final c
          in (file['cases']! as List<Object?>).cast<Map<Object?, Object?>>()) {
        final name = '${c['name']}';
        final have = c['have'] == null ? null : itemOf(c['have']);
        final sent = itemOf(c['sent']);
        final (kept, replaced) = syncMerge(have, sent, now, skew);
        final want = itemOf(c['kept']);
        expect(replaced, c['replaced'], reason: name);
        expect(kept.updated, want.updated, reason: name);
        expect(kept.isDeleted, want.isDeleted, reason: name);
        expect(canonicalOf(kept), canonicalOf(want), reason: name);
        final canonicals = c['canonical'];
        if (canonicals is Map<Object?, Object?> && !sent.isDeleted) {
          expect(canonicalOf(sent), canonicals['sent'], reason: name);
        }
      }
    });

    test('converges whatever the order the changes arrive in', () {
      final a = syncValue('k', {'note': 'a'}, 1000);
      final b = syncValue('k', {'note': 'b'}, 1000);
      final gone = syncDeletion('k', 1000);
      final later = syncValue('k', {'note': 'c'}, 2000);
      SyncItem run(List<SyncItem> order) {
        SyncItem? have;
        for (final sent in order) {
          have = syncMerge(have, sent, 10000, 300).$1;
        }
        return have!;
      }

      final results = [
        run([a, b, gone, later]),
        run([later, gone, b, a]),
        run([gone, a, later, b]),
        run([b, later, a, gone]),
      ].map((i) => '${i.updated}|${i.isDeleted}|${canonicalOf(i)}').toSet();
      expect(results, hasLength(1));
      expect(results.single, contains('{"note":"c"}'));
    });

    test('refuses an item whose time is none', () {
      expect(
        () => syncReplaces(null, const SyncItem(key: 'k', updated: 'soon')),
        throwsA(isA<DocumentException>()),
      );
    });

    test('writes what a client sends', () {
      final value = syncValue('switch/0100', {'a': 1}, 0);
      expect(value.toJson(), {
        'key': 'switch/0100',
        'value': {'a': 1},
        'updated': '1970-01-01T00:00:00.000Z',
      });
      expect(syncDeletion('k', 1).toJson(), {
        'key': 'k',
        'deleted': true,
        'updated': '1970-01-01T00:00:00.001Z',
      });
      expect(syncValue('k', null, 0).toJson().containsKey('value'), isTrue);
      expect(ifMatch('g_1', 4), '"g_1-4"');
      expect(wishKey('switch', '0100'), 'switch/0100');
    });
  });

  group('the state a client keeps', () {
    test('starts with sync off, and keeps the consent of each collection', () {
      final state = SyncState.off(shelf, 'lea');
      expect(state.consent, isEmpty);
      expect(state.allows('wishes'), isFalse);
      state
        ..agree('wishes')
        ..agree('wishes');
      expect(state.consent, ['wishes']);
      expect(
        state.allows('installed'),
        isFalse,
        reason: 'one does not cover another',
      );
      state
        ..generation = 'g_1'
        ..revs['wishes'] = 4
        ..turnOff();
      expect(state.consent, isEmpty);
      expect(state.generation, isNull);
      expect(state.revs, isEmpty);
    });

    test('is read back as it was written, with the fields it did not know', () {
      final raw = utf8.encode(
        jsonEncode({
          'schema': 1,
          'server': 'u_1',
          'profile': 'lea',
          'consent': ['wishes'],
          'generation': 'g_2',
          'revs': {'wishes': 7},
          'x-future': {
            'a': [1, 2],
          },
        }),
      );
      final state = SyncState.read(raw)!;
      expect(state.generation, 'g_2');
      expect(state.revs, {'wishes': 7});
      final again =
          jsonDecode(utf8.decode(state.toBytes())) as Map<Object?, Object?>;
      expect(again['x-future'], {
        'a': [1, 2],
      });
      expect(again['revs'], {'wishes': 7});
    });

    test('is absent when there are no bytes, a newer schema, or no state', () {
      expect(SyncState.read(null), isNull);
      expect(SyncState.read(const []), isNull);
      expect(SyncState.read(utf8.encode('{')), isNull);
      expect(SyncState.read(utf8.encode('[1]')), isNull);
      expect(SyncState.read(utf8.encode('{"schema":1}')), isNull);
      expect(
        SyncState.read(
          utf8.encode(
            jsonEncode({
              'schema': 2,
              'server': 'u_1',
              'profile': 'lea',
              'consent': ['wishes'],
              'revs': <String, int>{},
            }),
          ),
        ),
        isNull,
      );
    });

    test('takes a generation of null', () {
      final state = SyncState.read(
        utf8.encode(
          jsonEncode({
            'schema': 1,
            'server': 'u_1',
            'profile': 'lea',
            'consent': <String>[],
            'generation': null,
            'revs': <String, int>{},
          }),
        ),
      );
      expect(state?.generation, isNull);
    });
  });

  group('the syncer, over a scripted server', () {
    late _Account account;
    late Scripted script;
    late Client client;

    setUp(() {
      account = _Account();
      script = Scripted(account.answer);
      client = Client(shelf, script, options());
    });

    SyncState state([List<String> agreed = const ['wishes']]) {
      final s = SyncState.off(hello()['uid']! as String, 'lea');
      agreed.forEach(s.agree);
      return s;
    }

    List<String> syncRequests() => [
      for (final r in script.sent)
        if (r.url.contains('/sync')) '${r.method} ${Uri.parse(r.url).path}',
    ];

    test('sends nothing before the user agreed to the collection', () async {
      final syncer = client.syncer(SyncState.off('u', 'lea'));
      await expectLater(
        syncer.info(),
        throwsA(isA<ConsentRequiredException>()),
      );
      await expectLater(
        syncer.pull('wishes'),
        throwsA(isA<ConsentRequiredException>()),
      );
      await expectLater(
        client.syncer(state(['wishes'])).pull('installed'),
        throwsA(isA<ConsentRequiredException>()),
      );
      await expectLater(
        client.syncer(state()).push('installed', const []),
        throwsA(isA<ConsentRequiredException>()),
      );
      expect(syncRequests(), isEmpty);
    });

    test(
      'reads a whole collection, page by page, without its deletions',
      () async {
        account.items['wishes'] = [
          for (var i = 0; i < 5; i++)
            {
              'key': 'k$i',
              'value': {'n': i},
              'updated': '2026-10-30T09:00:0$i.000Z',
              'rev': i + 1,
            },
          {
            'key': 'gone',
            'deleted': true,
            'updated': '2026-10-30T09:00:09.000Z',
            'rev': 6,
          },
        ];
        account.pageSize = 2;
        final s = state();
        final pull = await client.syncer(s).pull('wishes');
        expect(pull.whole, isTrue);
        expect(pull.items.map((i) => i.key), ['k0', 'k1', 'k2', 'k3', 'k4']);
        expect(pull.rev, 6);
        expect(s.generation, account.generation);
        expect(s.revs['wishes'], 6);
        expect(syncRequests(), hasLength(3));
      },
    );

    test(
      'reads the changes since the revision kept, deletions included',
      () async {
        account.items['wishes'] = [
          {
            'key': 'a',
            'value': 1,
            'updated': '2026-10-30T09:00:00.000Z',
            'rev': 1,
          },
          {
            'key': 'b',
            'deleted': true,
            'updated': '2026-10-30T09:00:01.000Z',
            'rev': 2,
          },
        ];
        final s = state();
        final syncer = client.syncer(s);
        await syncer.pull('wishes');
        final again = await syncer.pull('wishes');
        expect(again.whole, isFalse);
        final last = script.sent.last;
        expect(Uri.parse(last.url).queryParameters['since'], '2');
        account.since = 2;
        account.items['wishes']!.add({
          'key': 'c',
          'deleted': true,
          'updated': '2026-10-30T09:00:02.000Z',
          'rev': 3,
        });
        final changes = await syncer.pull('wishes');
        expect(changes.items.map((i) => i.key), ['c']);
        expect(changes.items.single.isDeleted, isTrue);
      },
    );

    test(
      'reads it whole again when the server no longer has the deletions',
      () async {
        account.items['wishes'] = [
          {
            'key': 'a',
            'value': 1,
            'updated': '2026-10-30T09:00:00.000Z',
            'rev': 3,
          },
          {
            'key': 'b',
            'deleted': true,
            'updated': '2026-10-30T09:00:01.000Z',
            'rev': 4,
          },
        ];
        account.goneBefore = 5;
        final s = state()
          ..generation = account.generation
          ..revs['wishes'] = 1;
        final pull = await client.syncer(s).pull('wishes');
        expect(pull.whole, isTrue);
        expect(pull.items.map((i) => i.key), ['a']);
        expect(s.revs['wishes'], 4);
      },
    );

    test('reads it whole again for a revision the server never gave', () async {
      account.items['wishes'] = [
        {
          'key': 'a',
          'value': 1,
          'updated': '2026-10-30T09:00:00.000Z',
          'rev': 3,
        },
      ];
      account
        ..goneBefore = 99
        ..badRevision = true;
      final s = state()
        ..generation = account.generation
        ..revs['wishes'] = 50;
      final pull = await client.syncer(s).pull('wishes');
      expect(pull.whole, isTrue);
      expect(s.revs['wishes'], 3);
    });

    test(
      'turns sync off when the generation is no longer the one kept',
      () async {
        final s = state()
          ..generation = 'g_old'
          ..revs['wishes'] = 3;
        await expectLater(
          client.syncer(s).pull('wishes'),
          throwsA(
            isA<GenerationChangedException>()
                .having((e) => e.kept, 'kept', 'g_old')
                .having((e) => e.now, 'now', account.generation),
          ),
        );
        expect(s.consent, isEmpty);
        expect(s.generation, isNull);
        expect(s.revs, isEmpty);
      },
    );

    test(
      'refuses a server that loops its cursors, or answers another collection',
      () async {
        account.items['wishes'] = [
          for (var i = 0; i < 4; i++)
            {
              'key': 'k$i',
              'value': 1,
              'updated': '2026-10-30T09:00:00.000Z',
              'rev': i + 1,
            },
        ];
        account.pageSize = 1;
        account.loop = true;
        await expectLater(
          client.syncer(state()).pull('wishes'),
          throwsA(isA<DocumentException>()),
        );
        account.loop = false;
        account.collectionOverride = 'installed';
        await expectLater(
          client.syncer(state()).pull('wishes'),
          throwsA(isA<DocumentException>()),
        );
      },
    );

    test('writes items, and gives them as the server keeps them', () async {
      final s = state();
      final syncer = client.syncer(s);
      await expectLater(
        syncer.push('wishes', [syncValue('a', 1, 0)]),
        throwsA(isA<DocumentException>()),
        reason: 'the collection was not read yet',
      );
      await syncer.pull('wishes');
      final kept = await syncer.push('wishes', [
        syncValue('switch/0100', {'platform': 'switch'}, 1793351523250),
        syncDeletion('switch/0200', 1793351523251),
      ]);
      expect(kept, hasLength(2));
      expect(kept.first.rev, isNotNull);
      final patch = script.sent.last;
      expect(patch.method, 'PATCH');
      expect(patch.headers['Content-Type'], 'application/json');
      expect(patch.headers['If-Match'], isNull);
      final body = jsonDecode(utf8.decode(patch.body)) as Map<Object?, Object?>;
      expect(body['generation'], account.generation);
      expect((body['items']! as List<Object?>).first, isNot(contains('rev')));
    });

    test('writes a whole collection all or nothing, with If-Match', () async {
      final s = state();
      final syncer = client.syncer(s);
      await syncer.pull('wishes');
      await syncer.push('wishes', [syncValue('a', 1, 1000)], whole: true);
      expect(script.sent.last.headers['If-Match'], '"${account.generation}-0"');
      account.precondition = true;
      await expectLater(
        syncer.push('wishes', [syncValue('a', 2, 2000)], whole: true),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.preconditionFailed,
          ),
        ),
      );
      await expectLater(
        syncer.push('wishes', [
          for (var i = 0; i <= syncWriteLimit; i++) syncValue('k$i', i, 1000),
        ], whole: true),
        throwsA(isA<DocumentException>()),
      );
    });

    test('sends a long list a write at a time', () async {
      final s = state();
      final syncer = client.syncer(s);
      await syncer.pull('wishes');
      final kept = await syncer.push('wishes', [
        for (var i = 0; i < syncWriteLimit + 5; i++) syncValue('k$i', i, 1000),
      ]);
      expect(kept, hasLength(syncWriteLimit + 5));
      expect(script.sent.where((r) => r.method == 'PATCH'), hasLength(2));
    });

    test('refuses an item that is not one', () async {
      final s = state();
      final syncer = client.syncer(s);
      await syncer.pull('wishes');
      for (final bad in [
        const SyncItem(key: '', value: 1, updated: '2026-10-30T09:00:00.000Z'),
        const SyncItem(key: 'k', updated: '2026-10-30T09:00:00.000Z'),
        const SyncItem(
          key: 'k',
          value: 1,
          deleted: true,
          updated: '2026-10-30T09:00:00.000Z',
        ),
        const SyncItem(key: 'k', value: 1, updated: 'yesterday'),
      ]) {
        await expectLater(
          syncer.push('wishes', [bad]),
          throwsA(isA<DocumentException>()),
        );
      }
      expect(script.sent.where((r) => r.method == 'PATCH'), isEmpty);
    });

    test(
      'takes a refused write for the data deleted since, when the generation says so',
      () async {
        final s = state();
        final syncer = client.syncer(s);
        await syncer.pull('wishes');
        account
          ..conflict = true
          ..generation = 'g_new';
        await expectLater(
          syncer.push('wishes', [syncValue('a', 1, 1000)]),
          throwsA(isA<GenerationChangedException>()),
        );
        expect(s.consent, isEmpty);
      },
    );

    test('keeps the refusal when the generation is the same', () async {
      final s = state();
      final syncer = client.syncer(s);
      await syncer.pull('wishes');
      account.conflict = true;
      await expectLater(
        syncer.push('wishes', [syncValue('a', 1, 1000)]),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.conflict,
          ),
        ),
      );
      expect(s.consent, ['wishes']);
    });

    test(
      'erases a collection, or the account, without consent, and forgets what it read',
      () async {
        final s = SyncState.off('u', 'lea')
          ..generation = 'g_1'
          ..revs['wishes'] = 3;
        final syncer = client.syncer(s);
        await syncer.delete('wishes');
        expect(script.sent.last.method, 'DELETE');
        expect(
          Uri.parse(script.sent.last.url).path,
          '/api/lantern/v1/sync/wishes',
        );
        expect(s.generation, isNull);
        expect(s.revs, isEmpty);
        await syncer.delete();
        expect(Uri.parse(script.sent.last.url).path, '/api/lantern/v1/sync');
        await expectLater(
          syncer.delete('Not A Name'),
          throwsA(isA<DocumentException>()),
        );
      },
    );

    test('says what the account keeps', () async {
      final s = state();
      final info = await client.syncer(s).info();
      expect(info.generation, account.generation);
      expect(s.generation, account.generation);
    });
  });
}

/// A scripted account: one generation, collections of items, and the faults a
/// test asks for.
final class _Account {
  String generation = 'g_1';
  int pageSize = 100;
  int since = 0;
  int goneBefore = 0;
  bool loop = false;
  bool badRevision = false;
  bool conflict = false;
  bool precondition = false;
  String? collectionOverride;
  final Map<String, List<Map<String, Object?>>> items = {};

  Response answer(Request request, int index) {
    final url = Uri.parse(request.url);
    final path = url.path;
    if (path == '/.well-known/lantern') {
      return document({
        ...hello(),
        'features': {'library': 1, 'sync': 1},
      });
    }
    if (path == '/api/lantern/v1/sync') {
      if (request.method == 'DELETE') {
        return Response.bytes(204, Headers(), const []);
      }
      return document({
        'schema': 1,
        'generation': generation,
        'collections': {
          for (final e in items.entries)
            e.key: {'rev': e.value.length, 'items': e.value.length},
        },
      });
    }
    final match = RegExp(r'^/api/lantern/v1/sync/([a-z_-]+)$').firstMatch(path);
    if (match == null) {
      return problemAnswer(404, 'not_found');
    }
    final name = match.group(1)!;
    final list = items.putIfAbsent(name, () => []);
    if (request.method == 'DELETE') {
      return Response.bytes(204, Headers(), const []);
    }
    if (request.method == 'PATCH') {
      if (conflict) {
        return problemAnswer(409, 'conflict');
      }
      if (precondition && request.headers['If-Match'] != null) {
        return problemAnswer(412, 'precondition_failed');
      }
      final body =
          jsonDecode(utf8.decode(request.body)) as Map<Object?, Object?>;
      final sent = (body['items']! as List<Object?>)
          .cast<Map<Object?, Object?>>();
      final kept = [
        for (final item in sent)
          {...item.cast<String, Object?>(), 'rev': list.length + 1},
      ];
      list.addAll(kept);
      return document({
        'schema': 1,
        'collection': name,
        'generation': generation,
        'rev': list.length,
        'items': kept,
      });
    }
    final params = url.queryParameters;
    final asked = int.tryParse(params['since'] ?? '');
    if (asked != null && asked < goneBefore) {
      return badRevision
          ? problemAnswer(400, 'bad_request')
          : problemAnswer(410, 'gone');
    }
    final wanted = [
      for (final item in list)
        if (asked == null || (item['rev']! as int) > asked) item,
    ];
    final start = int.tryParse(params['cursor'] ?? '') ?? 0;
    final end = start + pageSize > wanted.length
        ? wanted.length
        : start + pageSize;
    final next = loop ? '0' : (end < wanted.length ? '$end' : null);
    return document({
      'schema': 1,
      'collection': collectionOverride ?? name,
      'generation': generation,
      'rev': list.isEmpty ? 0 : list.last['rev'],
      'items': wanted.sublist(start, end),
      'next': next,
    });
  }
}
