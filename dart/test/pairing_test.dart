// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Pairing (SPEC.md § 5.2 to § 5.5) and the writes of the client, over a
// scripted transport: no network, no file.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const String url = 'https://shelf.example.org';

Map<String, Object?> example(String name) {
  final file = File('../spec/examples/v1/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

Headers json() => Headers.of({'Content-Type': 'application/json'});

final class Script implements Transport {
  final List<Request> sent = <Request>[];
  final Response Function(Request request) answer;
  final List<String> pinned = <String>[];

  Script(this.answer);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    return answer(request);
  }

  @override
  void pinSeen(String spki) => pinned.add(spki);
}

Response doc(Object? body, {int status = 200, Map<String, String>? headers}) =>
    Response.bytes(
      status,
      headers == null ? json() : Headers.of(headers),
      utf8.encode(jsonEncode(body)),
    );

Response empty(int status, [Map<String, String> headers = const {}]) =>
    Response.bytes(status, Headers.of(headers), const []);

Response problem(int status, String code) => Response.bytes(
  status,
  Headers.of({'Content-Type': 'application/problem+json'}),
  utf8.encode(
    jsonEncode({
      'schema': 1,
      'type': 'https://lantern.boreale.dev/errors/${code.replaceAll('_', '-')}',
      'title': code,
      'status': status,
      'code': code,
    }),
  ),
);

ClientOptions options() => ClientOptions(
  platform: 'switch',
  clock: () => 1793345400,
  entropy: (buffer) => buffer.fillRange(0, buffer.length, 7),
);

Future<SigningKey> key() =>
    SigningKey.fromSeed(List<int>.generate(32, (i) => i));

String path(Request r) => Uri.parse(r.url).path;

void main() {
  group('a pairing code is checked before anything is shown', () {
    PairingCode code(Map<String, Object?> changes) =>
        PairingCode.fromJson({...example('pairing-code'), ...changes});

    test('the specification\'s own passes', () {
      checkPairingCode(code({}), url);
    });

    test('refuses what lies elsewhere or cannot be opened safely', () {
      for (final (why, changes) in <(String, Map<String, Object?>)>[
        ('verify over plain HTTP', {'verify': 'http://shelf.example.org/pair'}),
        ('verify that is not an address', {'verify': 'pair'}),
        (
          'verify_complete on another origin',
          {'verify_complete': 'https://evil.example.net/pair?code=KQ4M-7TXD'},
        ),
        (
          'verify_complete without the code',
          {'verify_complete': 'https://shelf.example.org/pair?code=ZZZZ-0000'},
        ),
        ('a poll on another origin', {'poll': 'https://192.0.2.10/p'}),
        ('a protocol-relative poll', {'poll': '//192.0.2.10/p'}),
        ('expires at once', {'expires': 0}),
        ('expires in a day', {'expires': 86400}),
        ('no interval', {'interval': 0}),
        ('an interval over a minute', {'interval': 61}),
      ]) {
        expect(
          () => checkPairingCode(code(changes), url),
          throwsA(isA<DocumentException>()),
          reason: why,
        );
      }
    });

    test('allows plain HTTP to a loopback address', () {
      final local = code({
        'verify': 'http://127.0.0.1:8080/pair',
        'verify_complete': 'http://127.0.0.1:8080/pair?code=KQ4M-7TXD',
      });
      checkPairingCode(local, 'http://127.0.0.1:8080');
    });
  });

  group('an invitation\'s link', () {
    const code = 'ABCD-EFGH-JKLM-NPQR';
    final spki = 'ab' * 32;

    test('carries the server, the code and, maybe, its key', () {
      final link = invitationLink(
        'https://shelf.example.org:8443/invite?invitation=${code.toLowerCase()}'
        '&spki=${spki.toUpperCase()}',
      );
      expect(link.url, 'https://shelf.example.org:8443/');
      expect(link.code, code);
      expect(link.spki, spki);
      expect(
        invitationLink('https://shelf.example.org/?invitation=$code').spki,
        isNull,
      );
    });

    test('is refused when it is not one', () {
      for (final bad in [
        'http://shelf.example.org/?invitation=$code',
        'https://shelf.example.org/',
        'https://shelf.example.org/?invitation=$code&invitation=$code',
        'https://shelf.example.org/?invitation=SHORT',
        'https://shelf.example.org/?invitation=$code&spki=zz',
        'not a link',
      ]) {
        expect(
          () => invitationLink(bad),
          throwsA(isA<DocumentException>()),
          reason: bad,
        );
      }
    });
  });

  group('pairing, over a scripted server', () {
    Response route(Request r) => switch ((r.method, path(r))) {
      ('GET', '/.well-known/lantern') => doc(example('handshake')),
      ('GET', '/api/lantern/v1/apps') => doc(example('apps')),
      ('POST', '/api/lantern/v1/pairing') => doc(
        example('pairing-code'),
        status: 201,
      ),
      _ => problem(404, 'not_found'),
    };

    test('starts anonymous, with the key, and polls signed by it', () async {
      var polls = 0;
      final script = Script((r) {
        if (path(r) == '/api/lantern/v1/pairing/p_4Fh2') {
          return ++polls == 1 ? empty(202) : doc(example('pairing-token'));
        }
        return route(r);
      });
      final client = Client(url, script, options())
        ..setToken('an_old_token', await key());
      final device = await key();
      final pairing = await client.pair('Lea\'s console', [
        'library',
        'library',
        'saves',
      ], key: device);
      final start = script.sent.firstWhere((r) => r.method == 'POST');
      expect(start.headers['Authorization'], isNull);
      expect(start.headers['Signature'], isNull);
      final sent = jsonDecode(utf8.decode(start.body)) as Map<String, Object?>;
      expect(sent['scopes'], ['library', 'saves']);
      expect(sent['device'], 'Lea\'s console');
      expect(sent['key'], device.document);
      expect(sent.containsKey('invitation'), isFalse);

      expect(pairing.code, 'KQ4M-7TXD');
      expect(pairing.verify, 'https://shelf.example.org/pair');
      expect(pairing.verifyComplete, contains('code=KQ4M-7TXD'));
      expect(pairing.pollUrl, '$url/api/lantern/v1/pairing/p_4Fh2');
      expect(pairing.deadline, 1793345400 + 600);
      expect(pairing.expired(1793345400 + 599), isFalse);
      expect(pairing.expired(1793345400 + 600), isTrue);

      expect(await client.pollPairing(pairing), isNull);
      final poll = script.sent.last;
      expect(poll.headers['Authorization'], isNull);
      expect(poll.headers['Signature'], isNotNull);
      final token = await client.pollPairing(pairing);
      expect(token?.token, 'et_c8V1nQ0xYb');

      await client.apps();
      final next = script.sent.last;
      expect(next.headers['Authorization'], 'Bearer et_c8V1nQ0xYb');
      expect(
        next.headers['Signature'],
        isNotNull,
        reason: 'the token is bound',
      );
    });

    test('keeps the token alone when the server does not bind it', () async {
      final unbound = {...example('pairing-token'), 'bound': false};
      final script = Script((r) {
        if (path(r) == '/api/lantern/v1/pairing/p_4Fh2') {
          return doc(unbound);
        }
        return route(r);
      });
      final client = Client(url, script, options());
      final pairing = await client.pair('Console', [
        'library',
      ], key: await key());
      await client.pollPairing(pairing);
      await client.apps();
      expect(script.sent.last.headers['Signature'], isNull);
      expect(script.sent.last.headers['Authorization'], startsWith('Bearer '));
    });

    test('with an invitation, and no key', () async {
      final script = Script(route);
      final client = Client(url, script, options());
      await client.pair('Console', ['library'], invitation: 'ABCD-EFGH');
      final start = script.sent.firstWhere((r) => r.method == 'POST');
      final sent = jsonDecode(utf8.decode(start.body)) as Map<String, Object?>;
      expect(sent['invitation'], 'ABCD-EFGH');
      expect(sent.containsKey('key'), isFalse);
    });

    test('is not started for a request the specification refuses', () async {
      final script = Script(route);
      final client = Client(url, script, options());
      for (final call in <Future<Object?> Function()>[
        () => client.pair('  ', ['library']),
        () => client.pair('x' * 513, ['library']),
        () => client.pair('Console', []),
      ]) {
        await expectLater(call(), throwsA(isA<DocumentException>()));
      }
      expect(script.sent.where((r) => r.method == 'POST'), isEmpty);
    });

    test('a refused pairing is a problem, not a token', () async {
      final script = Script((r) {
        if (path(r) == '/api/lantern/v1/pairing/p_4Fh2') {
          return problem(410, 'gone');
        }
        return route(r);
      });
      final client = Client(url, script, options());
      final pairing = await client.pair('Console', ['library']);
      await expectLater(
        client.pollPairing(pairing),
        throwsA(isA<ProblemException>().having((e) => e.status, 'status', 410)),
      );
    });
  });

  group('the writes, over a scripted server', () {
    Response route(Request r) => switch ((r.method, path(r))) {
      ('GET', '/.well-known/lantern') => doc(example('handshake')),
      ('HEAD', '/api/lantern/v1/saves/uploads/u_1') => empty(204, {
        'Upload-Offset': '4',
        'Upload-Length': '10',
        'Lantern-Chunk-Size': '4',
      }),
      ('DELETE', _) => empty(204),
      ('PUT', _) => empty(204),
      _ => problem(404, 'not_found'),
    };

    test('an upload\'s state is read from its headers', () async {
      final script = Script(route);
      final client = Client(url, script, options())..setToken('t');
      expect(
        await client.uploadState('/api/lantern/v1/saves/uploads/u_1'),
        const UploadState(4, 10, 4),
      );
      await expectLater(
        client.uploadState('https://elsewhere.example.net/u'),
        throwsA(isA<UnexpectedResponseException>()),
      );
    });

    test('an upload\'s state without its headers is refused', () async {
      final client = Client(
        url,
        Script(
          (r) => path(r).contains('well-known')
              ? doc(example('handshake'))
              : empty(204, {'Upload-Offset': '4'}),
        ),
        options(),
      );
      await expectLater(
        client.uploadState('/api/lantern/v1/saves/uploads/u_1'),
        throwsA(isA<UnexpectedResponseException>()),
      );
    });

    test('deletes, replaces and withdraws with no document back', () async {
      final script = Script(route);
      final client = Client(url, script, options())..setToken('t');
      await client.cheatDelete('c_1');
      await client.requestWithdraw('r_1');
      await client.saveDelete('0100ABCD00010000', 's_1');
      await client.cheatReplace(
        'c_1',
        CheatWrite(
          schema: 1,
          platform: 'switch',
          titleId: '0100ABCD00010000',
          text: '[x]\n',
        ),
      );
      expect(script.sent.map((r) => r.method), [
        'GET',
        'DELETE',
        'DELETE',
        'DELETE',
        'PUT',
      ]);
    });

    test('sends nothing the specification refuses', () async {
      final script = Script(route);
      final client = Client(url, script, options())..setToken('t');
      for (final call in <Future<Object?> Function()>[
        () => client.saveUpload(
          '0100ABCD00010000',
          Uint8List(1),
          meta: const SaveMeta(kind: 'weird'),
        ),
        () => client.saveUpload(
          '0100ABCD00010000',
          Uint8List(1),
          meta: const SaveMeta(slot: 'a b'),
        ),
        () => client.saveUpload(
          '0100ABCD00010000',
          Uint8List(1),
          meta: SaveMeta(note: 'n' * 121),
        ),
        () => client.cheatAdd(
          CheatWrite(
            schema: 1,
            platform: 'switch',
            titleId: '0100ABCD00010000',
            text: 'x' * ((1 << 20) + 1),
          ),
        ),
        () => client.adminUserCreate('a b', ['library']),
        () => client.adminUserCreate('lea', ['not-a-scope']),
        () => client.adminUserUpdate('lea'),
        () => client.adminRequests(const AdminRequestsOptions(status: 'x')),
        () => client.homebrewUpdates([], const HomebrewOptions()),
        () => client.homebrewList(const HomebrewOptions(kind: 'Bad Kind')),
        () => client.adminRequestDecline('r_1', reason: ''),
      ]) {
        await expectLater(call(), throwsA(isA<DocumentException>()));
      }
      expect(script.sent.where((r) => r.method != 'GET'), isEmpty);
    });
  });
}
