// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client against every scenario of python/tools/hostile_server.py, started
// from its command line as every language's CI does: for each one, the client
// refuses what it must, and sends nothing it must not. The scenarios are read
// from the server's --list: each one has its test here, or is named in
// [later] (the slice that owns it); one that is neither fails by its name.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

/// What the scenarios of a later slice need (SPEC.md: homebrew, pairing,
/// events, mirrors, the static library).
const Map<String, String> later = {
  'manifest-dotdot': 'D4, homebrew',
  'manifest-relative': 'D4, homebrew',
  'manifest-outside': 'D4, homebrew',
  'manifest-too-long': 'D4, homebrew',
  'small-order-key': 'D4, homebrew',
  'pairing-elsewhere': 'D4, pairing',
  'forged-grant': 'D5, peers',
  'expired-grant': 'D5, peers',
  'oversized-event': 'D5, events',
  'mirror-wrong-bytes': 'D5, peers and mirrors',
  'static-newer-schema': 'D5, the static library',
};

final Set<String> covered = <String>{};

late Directory scratch;

Future<SigningKey> deviceKey() =>
    SigningKey.fromSeed(List<int>.generate(32, (i) => i));

/// A client of [h]; it takes [h.token], and signs with a key when [signs].
Future<(Client, IoTransport)> clientOf(
  Hostile h, {
  bool signs = false,
  String? pin,
  String? base,
}) async {
  final transport = IoTransport(pin: pin);
  addTearDown(() => transport.close(force: true));
  final client = Client(
    h.url,
    transport,
    ClientOptions(platform: 'switch', base: base),
  )..setToken(h.token, signs ? await deviceKey() : null);
  return (client, transport);
}

Future<Hostile> scenario(String name) async {
  covered.add(name);
  final h = await Hostile.start(name);
  addTearDown(h.stop);
  return h;
}

void main() {
  setUpAll(() async {
    scratch = await Directory.systemTemp.createTemp('lantern-hostile-');
  });
  tearDownAll(() => scratch.delete(recursive: true));

  group('a key that is not the pinned one', () {
    test('spki-wrong: refused before a byte is sent', () async {
      final h = await scenario('spki-wrong');
      final (client, _) = await clientOf(h, pin: h.pin);
      await expectLater(
        client.handshake(),
        throwsA(
          isA<PinMismatchException>()
              .having((e) => e.pinned, 'pinned', h.pin)
              .having((e) => e.seen, 'seen', isNot(h.pin)),
        ),
        reason: h.expect,
      );
      expect(await h.waitFor(0), isEmpty);
    });

    test('key-changed: the first request goes, the next is refused', () async {
      final h = await scenario('key-changed');
      final (client, _) = await clientOf(h, pin: h.pin);
      expect((await client.handshake()).uid, isNotEmpty, reason: h.expect);
      await expectLater(
        client.apps(),
        throwsA(isA<PinMismatchException>()),
        reason: h.expect,
      );
      final seen = await h.waitFor(1);
      expect(seen.map((r) => r.path), ['/.well-known/lantern']);
    });
  }, skip: skipWithoutPython);

  group('a server that says more than a client reads', () {
    test('newer-schema: each document is absent, none is an error', () async {
      final h = await scenario('newer-schema');
      final (client, _) = await clientOf(h, base: '/api/lantern');
      for (final (name, call) in <(String, Future<Object?> Function())>[
        ('handshake', client.handshake),
        ('apps', client.apps),
      ]) {
        await expectLater(
          call(),
          throwsA(isA<NewerSchemaException>()),
          reason: '$name: ${h.expect}',
        );
      }
    });

    for (final name in [
      'oversized-document',
      'deep-document',
      'long-string',
      'page-too-long',
    ]) {
      test('$name: refused as a document', () async {
        final h = await scenario(name);
        final (client, _) = await clientOf(h);
        await client.handshake();
        await expectLater(
          client.apps(),
          throwsA(isA<DocumentException>()),
          reason: h.expect,
        );
      });
    }

    test('redirect: never followed, the token goes nowhere else', () async {
      final h = await scenario('redirect');
      final (client, _) = await clientOf(h);
      await expectLater(
        client.handshake(),
        throwsA(isA<UnexpectedResponseException>()),
        reason: h.expect,
      );
      expect(await h.waitFor(1), hasLength(1));
    });
  }, skip: skipWithoutPython);

  group('a file that is not the one its document says', () {
    Future<(Client, Hostile, App)> firstApp(String name) async {
      final h = await scenario(name);
      final (client, _) = await clientOf(h);
      final apps = await client.allApps();
      return (client, h, apps.first);
    }

    for (final name in ['bad-digest', 'wrong-bytes', 'extra-bytes']) {
      test('$name: refused, and nothing of it is kept', () async {
        final (client, h, app) = await firstApp(name);
        final dest = '${scratch.path}/$name.nsp';
        await expectLater(
          client.downloadApp(app, FileSink(dest)),
          throwsA(isA<IntegrityException>()),
          reason: h.expect,
        );
        expect(File(dest).existsSync(), isFalse);
        expect(File('$dest.part').existsSync(), isFalse);
      });
    }

    test('truncated: cut, kept, then resumed with a Range', () async {
      final (client, h, app) = await firstApp('truncated');
      final dest = '${scratch.path}/truncated.nsp';
      await expectLater(
        client.downloadApp(app, FileSink(dest)),
        throwsA(isA<TransportException>()),
        reason: h.expect,
      );
      expect(File(dest).existsSync(), isFalse);
      expect(File('$dest.part').lengthSync(), app.size ~/ 2);
      await client.downloadApp(app, FileSink(dest));
      expect(sha256Hex(File(dest).readAsBytesSync()), app.sha256);
      final seen = await h.waitFor(2);
      expect(seen.last.path, '/api/lantern/v1/files/f_frost');
    });

    test('wrong-content-range: refused, and nothing is installed', () async {
      final (client, h, app) = await firstApp('wrong-content-range');
      final dest = '${scratch.path}/range.nsp';
      File('$dest.part').writeAsBytesSync(List<int>.filled(100, 0));
      await expectLater(
        client.downloadApp(app, FileSink(dest)),
        throwsA(isA<UnexpectedResponseException>()),
        reason: h.expect,
      );
      expect(File(dest).existsSync(), isFalse);
      expect(File('$dest.part').existsSync(), isFalse);
    });
  }, skip: skipWithoutPython);

  group('a server that refuses a signature', () {
    for (final (name, kind) in [
      ('expired-challenge', ProblemKind.signatureExpired),
      ('replayed-challenge', ProblemKind.signatureReplayed),
    ]) {
      test('$name: signed again once, then given up', () async {
        final h = await scenario(name);
        final (client, _) = await clientOf(h, signs: true);
        await expectLater(
          client.handshake(),
          throwsA(isA<ProblemException>().having((e) => e.kind, 'kind', kind)),
          reason: h.expect,
        );
        expect(await h.waitFor(2), hasLength(2));
      });
    }
  }, skip: skipWithoutPython);

  test(
    'every scenario of the server is tested, or owned by a later slice',
    () async {
      final run = await Process.run(python!, [
        '../python/tools/hostile_server.py',
        '--list',
      ]);
      final listed = <({String name, String what, String expect})>[
        for (final entry in jsonDecode('${run.stdout}') as List<Object?>)
          if (entry is Map<String, Object?>)
            (
              name: '${entry['name']}',
              what: '${entry['what']}',
              expect: '${entry['expect']}',
            ),
      ];
      expect(listed, isNotEmpty);
      // the tests above ran first (they run in the order of the source)
      final missing = [
        for (final s in listed)
          if (!covered.contains(s.name) && !later.containsKey(s.name))
            '${s.name}: ${s.what} ${s.expect}',
      ];
      expect(missing, isEmpty, reason: 'a scenario without a test');
      final names = listed.map((s) => s.name).toSet();
      expect(
        later.keys.where((name) => !names.contains(name)),
        isEmpty,
        reason: 'a scenario that the server no longer lists',
      );
    },
    skip: skipWithoutPython,
  );
}
