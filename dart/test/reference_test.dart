// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client against the specification's reference server, over its fictional
// library, the way the other languages' clients are tested.

import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

void main() {
  group('the reference server, as a public library', () {
    late Served server;
    late IoTransport transport;
    late Client client;

    setUpAll(() async {
      server = await reference(['--public']);
      transport = IoTransport();
      client = Client(server.text('url'), transport, const ClientOptions())
        ..setToken(server.text('token'));
    });
    tearDownAll(() async {
      transport.close(force: true);
      await server.stop();
    });

    test('says who it is and what it offers', () async {
      final hello = await client.handshake();
      expect(hello.base, '/api/lantern');
      for (final family in [
        'library',
        'titles',
        'changes',
        'homebrew',
        'cheats',
        'pairing',
      ]) {
        expect(await client.offers(family), isTrue, reason: family);
      }
      expect(await client.offers('saves'), isFalse);
    });

    test('lists its apps, page by page and by platform', () async {
      final all = await client.allApps(const AppsOptions(pageSize: 2));
      expect(all.map((a) => a.id).toSet(), hasLength(server.number('served')));
      final switchApps = await client.allApps(
        const AppsOptions(platform: 'switch'),
      );
      expect(switchApps, hasLength(server.number('switch')));
      final page = await client.apps(
        const AppsOptions(pageSize: 3, sort: 'added'),
      );
      expect(page.items, hasLength(3));
      expect(page.next, isNotNull);
      expect(page.total, server.number('served'));
      await expectLater(
        client.apps(const AppsOptions(cursor: 'c_never_given')),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            anyOf(ProblemKind.badRequest, ProblemKind.gone),
          ),
        ),
      );
    });

    test('says what is missing', () async {
      final updates = await client.missing(
        [('0100ABCD00010000', 0)],
        ['update', 'dlc'],
        const MissingOptions(platform: 'switch'),
      );
      expect(
        updates.items.map((a) => '${a.appId} ${a.versionCode}').toList()
          ..sort(),
        ['0100ABCD00010800 196608', '0100ABCD00011001 0'],
      );
      final bases = await client.missing([], [
        'base',
      ], const MissingOptions(platform: 'android'));
      expect(bases.items.map((a) => a.titleId), ['org.example.frostlinetales']);
    });

    test('has titles, changes and sections', () async {
      final first = await client.changes();
      expect(first.added, isEmpty);
      expect(first.removed, isEmpty);
      expect(first.since, isNotEmpty);
      expect((await client.changes(since: first.since)).since, isNotEmpty);
      await expectLater(
        client.changes(since: 's_never_given'),
        throwsA(isA<ProblemException>()),
      );
      final title = await client.title('0100ABCD00010000', platform: 'switch');
      expect(title.name, 'Frostline Tales');
      expect(title.video?.external, isTrue);
      expect(title.effectiveGenres, ['adventure', 'puzzle']);
      final titles = await client.titles([
        '0100ABCD00010000',
        '0100EFEF00020000',
        '0500000000000000',
      ], platform: 'switch');
      expect(titles.titles, hasLength(2));
      expect(titles.unknown, ['0500000000000000']);
      await expectLater(
        client.title('0500000000000000', platform: 'switch'),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.notFound,
          ),
        ),
      );
      expect((await client.titleChanges()).since, isNotEmpty);
    });

    test('serves files that are checked, and resumed', () async {
      final apps = await client.allApps(const AppsOptions(platform: 'switch'));
      final biggest = apps.reduce((a, b) => b.size > a.size ? b : a);
      final dir = await Directory.systemTemp.createTemp('lantern-dart-');
      addTearDown(() => dir.delete(recursive: true));

      final whole = '${dir.path}/game.nsp';
      await client.downloadApp(biggest, FileSink(whole));
      expect(sha256Hex(await File(whole).readAsBytes()), biggest.sha256);
      expect(File('$whole.part').existsSync(), isFalse);

      // half of it from an earlier try: the rest comes with a Range
      final resumed = '${dir.path}/resumed.nsp';
      final bytes = await File(whole).readAsBytes();
      await File(
        '$resumed.part',
      ).writeAsBytes(bytes.sublist(0, bytes.length ~/ 2));
      await client.downloadApp(biggest, FileSink(resumed));
      expect(await File(resumed).readAsBytes(), bytes);

      // half of it that is not the file's: refused, and nothing is kept
      final wrong = '${dir.path}/wrong.nsp';
      await File('$wrong.part').writeAsBytes(
        Uint8List.fromList(List<int>.filled(bytes.length ~/ 2, 1)),
      );
      await expectLater(
        client.downloadApp(biggest, FileSink(wrong)),
        throwsA(isA<IntegrityException>()),
      );
      expect(File(wrong).existsSync(), isFalse);
      expect(File('$wrong.part').existsSync(), isFalse);
    });
  }, skip: skipWithoutPython);

  group('the reference server, over TLS', () {
    late Served server;

    setUpAll(() async => server = await reference(['--public', '--tls']));
    tearDownAll(() => server.stop());

    test('is read over the key that was pinned, and no other', () async {
      final pin = server.text('spki');
      final pinned = IoTransport(pin: pin);
      addTearDown(() => pinned.close(force: true));
      final client = Client(server.text('url'), pinned);
      expect((await client.handshake()).base, '/api/lantern');
      expect(client.lastSpki, pin);

      final other = IoTransport(pin: '00' * 32);
      addTearDown(() => other.close(force: true));
      await expectLater(
        Client(server.text('url'), other).handshake(),
        throwsA(
          isA<PinMismatchException>()
              .having((e) => e.seen, 'seen', pin)
              .having((e) => e.pinned, 'pinned', '00' * 32),
        ),
      );
    });

    test('is refused when no CA vouches for it and no key is pinned', () async {
      final plain = IoTransport();
      addTearDown(() => plain.close(force: true));
      await expectLater(
        Client(server.text('url'), plain).handshake(),
        throwsA(isA<TransportException>()),
      );
    });

    test('shows its key to a client that pairs, which then pins it', () async {
      final open = IoTransport(verify: false);
      addTearDown(() => open.close(force: true));
      final client = Client(server.text('url'), open);
      await client.handshake();
      final seen = client.lastSpki;
      expect(seen, server.text('spki'));
      open.pinSeen(seen!);
      expect(open.pin, seen);
    });
  }, skip: skipWithoutPython);
}
