// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The server toolkit over the demo library: what it answers, as a raw HTTP
// call sees it and as the Dart client reads it; pairing, tokens and signed
// requests (SPEC.md § 5); the shelf adapter.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';
import 'package:lantern_protocol/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';

const String api = '$demoBase/v1';

void main() {
  late Running running;

  group('a library served to everyone', () {
    setUp(() async => running = await start());
    tearDown(() => running.stop());

    test('the handshake is the same at both addresses', () async {
      final a = await raw(running, 'GET', '/.well-known/lantern');
      final b = await raw(running, 'GET', '$api/');
      expect(a.status, 200);
      expect(b.json, a.json);
      expect(a.json['uid'], demoUid);
      expect(a.json['platforms'], ['android', 'switch']);
      final features = a.json['features']! as Map<Object?, Object?>;
      expect(features['library'], 1);
      expect(features['pairing'], 0);
      expect(a.headers['content-type'], 'application/json');
      expect(a.headers['date'], isNotNull);
    });

    test('the client reads the library page by page', () async {
      final client = clientOf(running);
      final hello = await client.handshake();
      expect(hello.name, 'Demo shelf');
      final all = await client.allApps(const AppsOptions(pageSize: 3));
      expect(all, hasLength(10));
      expect(all.map((a) => a.name), contains('Éclat du Verger'));
      final names = all.map((a) => caselessKey(a.name ?? '')).toList();
      expect(names, [...names]..sort());
    });

    test('filters narrow the listing', () async {
      final client = clientOf(running);
      final updates = await client.allApps(const AppsOptions(kind: 'update'));
      expect(updates.map((a) => a.versionCode).toSet(), {
        65536,
        131072,
        196608,
      });
      final lumen = await client.allApps(const AppsOptions(q: 'LUMEN'));
      expect(lumen.map((a) => a.name), everyElement(startsWith('Lumen')));
      final android = await client.allApps(
        const AppsOptions(platform: 'android'),
      );
      expect(android.single.format, 'apk');
      final byAdded = await client.allApps(const AppsOptions(sort: 'added'));
      expect(
        byAdded.first.added!.compareTo(byAdded.last.added!),
        greaterThan(0),
      );
    });

    test('what a console is missing', () async {
      final client = clientOf(running);
      final page = await client.missing(
        [('0100AB1200010000', 0)],
        ['update', 'dlc'],
      );
      expect(page.items.map((a) => a.versionName), contains('1.2.0'));
      expect(page.items.map((a) => a.type), isNot(contains('base')));
    });

    test('a file is downloaded and checked, a range is served', () async {
      final client = clientOf(running);
      final app = (await client.allApps()).firstWhere(
        (a) => a.titleId == '0100CD3400020000' && a.type == 'base',
      );
      final sink = MemorySink();
      await client.downloadApp(app, sink);
      expect(sink.bytes, hasLength(app.size));
      expect(sha256Hex(sink.bytes), app.sha256);
      final path = Uri.parse(app.file).path;
      final part = await raw(
        running,
        'GET',
        path,
        headers: {'Range': 'bytes=10-19'},
      );
      expect(part.status, 206);
      expect(part.body, sink.bytes.sublist(10, 20));
      expect(part.headers['content-range'], 'bytes 10-19/${app.size}');
      expect(part.headers['repr-digest'], formatDigest(app.sha256));
      final suffix = await raw(
        running,
        'GET',
        path,
        headers: {'Range': 'bytes=-5'},
      );
      expect(suffix.body, sink.bytes.sublist(app.size - 5));
      final past = await raw(
        running,
        'GET',
        path,
        headers: {'Range': 'bytes=${app.size}-'},
      );
      expect(past.status, 416);
      expect(past.headers['content-range'], 'bytes */${app.size}');
      expect(past.headers['content-type'], 'application/problem+json');
      final stale = await raw(
        running,
        'GET',
        path,
        headers: {'Range': 'bytes=0-9', 'If-Range': '"not-this-one"'},
      );
      expect(stale.status, 200);
      expect(stale.body, hasLength(app.size));
      final head = await raw(running, 'HEAD', path);
      expect(head.status, 200);
      expect(head.body, isEmpty);
      expect(head.headers['content-length'], '${app.size}');
    });

    test('an empty file is served empty', () async {
      final client = clientOf(running);
      final app = (await client.allApps()).firstWhere((a) => a.size == 0);
      final answer = await raw(running, 'GET', Uri.parse(app.file).path);
      expect(answer.status, 200);
      expect(answer.body, isEmpty);
      expect(answer.headers['repr-digest'], formatDigest(app.sha256));
    });

    test('a document is tagged, and not sent again to who has it', () async {
      final first = await raw(running, 'GET', '$api/apps');
      final tag = first.headers['etag']!;
      final again = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'If-None-Match': tag},
      );
      expect(again.status, 304);
      expect(again.body, isEmpty);
    });

    test('a long document is compressed when the client takes it', () async {
      final plain = await raw(running, 'GET', '$api/apps');
      final packed = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Accept-Encoding': 'gzip'},
      );
      expect(packed.headers['content-encoding'], 'gzip');
      expect(packed.headers['etag'], isNot(plain.headers['etag']));
      expect(utf8.decode(gzip.decode(packed.body)), plain.text);
      final refused = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Accept-Encoding': 'gzip;q=0, identity'},
      );
      expect(refused.headers.containsKey('content-encoding'), isFalse);
    });

    test('errors are problems, with what the client needs', () async {
      final missing = await raw(running, 'GET', '$api/nothing');
      expect(missing.status, 404);
      expect(missing.headers['content-type'], 'application/problem+json');
      expect(missing.json['code'], 'not_found');
      expect(missing.json['type'], endsWith('/not-found'));
      final method = await raw(running, 'DELETE', '$api/apps');
      expect(method.status, 405);
      expect(method.headers['allow'], 'GET, HEAD');
      final sort = await raw(running, 'GET', '$api/apps?sort=size');
      expect(sort.status, 400);
      final twice = await raw(running, 'GET', '$api/apps?q=a&q=b');
      expect(twice.status, 400);
      final size = await raw(running, 'GET', '$api/apps?page_size=0');
      expect(size.status, 400);
      final platform = await raw(running, 'GET', '$api/apps?platform=Nope');
      expect(platform.status, 400);
      final file = await raw(running, 'GET', '$api/files/f_unknown');
      expect(file.status, 404);
      final head = await raw(running, 'HEAD', '$api/nothing');
      expect(head.status, 404);
      expect(head.body, isEmpty);
    });

    test('a token is refused where none is taken', () async {
      final answer = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Authorization': 'Bearer et_whatever'},
      );
      expect(answer.status, 401);
      expect(
        answer.headers['www-authenticate'],
        'Bearer realm="lantern", error="invalid_token"',
      );
      final basic = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Authorization': 'Basic dXNlcjpwYXNz'},
      );
      expect(basic.status, 401);
      expect(basic.headers['www-authenticate'], 'Bearer realm="lantern"');
    });

    test('pairing is not offered', () async {
      final answer = await raw(
        running,
        'POST',
        '$api/pairing',
        json: {
          'schema': 1,
          'device': 'x',
          'scopes': ['library'],
        },
      );
      expect(answer.status, 404);
    });

    test('cursors are the server\'s own', () async {
      final first = await raw(running, 'GET', '$api/apps?page_size=2');
      final cursor = first.json['next']! as String;
      final ok = await raw(
        running,
        'GET',
        '$api/apps?page_size=2&cursor=${Uri.encodeQueryComponent(cursor)}',
      );
      expect(ok.status, 200);
      final other = await raw(
        running,
        'GET',
        '$api/apps?page_size=2&type=base&cursor=${Uri.encodeQueryComponent(cursor)}',
      );
      expect(other.status, 400);
      final forged = await raw(
        running,
        'GET',
        '$api/apps?cursor=c_${base64Url.encode(utf8.encode('{}')).replaceAll('=', '')}.AAAAAAAAAAAAAAAAAAAAAA',
      );
      expect(forged.status, 400);
    });

    test('a request body is a document of the limits', () async {
      Future<Raw> missing(Object? body, {String type = 'application/json'}) =>
          raw(
            running,
            'POST',
            '$api/apps/missing?platform=switch',
            headers: {'Content-Type': type},
            body: utf8.encode(body is String ? body : jsonEncode(body)),
          );
      expect((await missing('{', type: 'application/json')).status, 400);
      expect((await missing('{}', type: 'text/plain')).status, 400);
      expect(
        (await missing({
          'installed': <Object?>[],
          'want': ['base'],
        })).status,
        400,
      );
      expect(
        (await missing({
          'schema': 9,
          'installed': <Object?>[],
          'want': ['base'],
        })).json['code'],
        'unsupported_schema',
      );
      expect(
        (await missing({
          'schema': 1,
          'installed': <Object?>[],
          'want': ['nothing'],
        })).status,
        400,
      );
      expect(
        (await missing({
          'schema': 1,
          'installed': <Object?>[],
          'want': ['base'],
          'formats': ['NSP'],
        })).status,
        400,
      );
      final big = await missing('{"schema":1,"pad":"${'x' * (2 << 20)}"}');
      expect(big.status, 413);
      final ok = await missing({
        'schema': 1,
        'installed': <Object?>[],
        'want': ['base'],
        'formats': ['nsp'],
      });
      expect(ok.status, 200);
      expect((ok.json['items']! as List<Object?>).length, greaterThan(0));
    });

    test('a page of an origin the server names reads it', () async {
      final answer = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Origin': demoOrigin},
      );
      expect(answer.headers['access-control-allow-origin'], demoOrigin);
      expect(answer.headers['vary'], contains('Origin'));
      final other = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Origin': 'https://elsewhere.example.org'},
      );
      expect(other.headers.containsKey('access-control-allow-origin'), isFalse);
      final preflight = await raw(
        running,
        'OPTIONS',
        '$api/apps',
        headers: {
          'Origin': demoOrigin,
          'Access-Control-Request-Method': 'GET',
          'Access-Control-Request-Headers': 'authorization, range',
        },
      );
      expect(preflight.status, 204);
      expect(
        preflight.headers['access-control-allow-headers'],
        'Authorization, Range',
      );
    });

    test('a failure of the library is a 500 and is told', () async {
      final told = <Object>[];
      final server = LanternServer(
        _Failing(),
        ServerOptions(
          uid: demoUid,
          name: 'Failing shelf',
          base: demoBase,
          onError: (request, error) => told.add(error),
        ),
      );
      final http = await serve(server);
      addTearDown(() => http.close(force: true));
      final other = Running(
        server,
        http,
        MemoryAccounts(),
        MemoryTokens(),
        null,
      );
      final answer = await raw(other, 'GET', '$api/apps');
      expect(answer.status, 500);
      expect(answer.json['code'], 'internal');
      expect(answer.text, isNot(contains('disk on fire')));
      expect(told.single, isA<StateError>());
      // a library that answers with a problem is heard
      final gone = await raw(other, 'GET', '$api/files/f_x');
      expect(gone.status, 410);
    });

    test('what a hostile caller sends is answered, never thrown', () async {
      for (final path in [
        '$api/files/%',
        '$api/files/%FF',
        '$api/apps?q=%',
        '$api/apps?page_size=99999999999999999999999',
        '$api/apps?cursor=c_',
        '$api/apps?cursor=c_.',
        '$api/apps?cursor=${'x' * 5000}',
        '$api//apps',
        '$api/apps/',
        '$api/files/',
        '${'/..' * 20}$api/apps',
      ]) {
        final answer = await raw(running, 'GET', path);
        expect(answer.status, anyOf(200, 400, 404), reason: path);
        if (answer.status != 200) {
          expect(
            answer.headers['content-type'],
            'application/problem+json',
            reason: path,
          );
        }
      }
      for (final range in [
        'bytes=99999999999999999999-',
        'bytes=-99999999999999999999',
        'bytes=5-1',
        'bytes=0-1,3-4',
        'bytes=',
        'items=1-2',
      ]) {
        final file = (await clientOf(
          running,
        ).allApps()).firstWhere((a) => a.size > 0);
        final answer = await raw(
          running,
          'GET',
          Uri.parse(file.file).path,
          headers: {'Range': range},
        );
        expect(answer.status, anyOf(200, 206, 416), reason: range);
      }
      for (final header in ['Bearer', 'Bearer ', 'Token abc', 'bearer  x']) {
        final answer = await raw(
          running,
          'GET',
          '$api/apps',
          headers: {'Authorization': header},
        );
        expect(answer.status, 401, reason: header);
      }
    });
  });

  group('the options are checked', () {
    late MemoryLibrary library;
    setUp(() async => library = await demoLibrary());
    LanternServer make(ServerOptions Function() options) =>
        LanternServer(library, options());

    test('what SPEC.md does not allow is refused', () {
      ServerOptions o({
        String uid = demoUid,
        String base = '/api/lantern',
        int pageLimit = 500,
        List<String> origins = const [],
        int hsts = 31536000,
      }) => ServerOptions(
        uid: uid,
        name: 'x',
        base: base,
        pageLimit: pageLimit,
        corsOrigins: origins,
        hstsMaxAge: hsts,
      );
      expect(() => make(() => o()), returnsNormally);
      for (final bad in [
        () => o(uid: '3D5C7E1A-0B2F-4C6D-9E8A-1F2B3C4D5E6F'),
        () => o(uid: '3d5c7e1a-0b2f-1c6d-9e8a-1f2b3c4d5e6f'),
        () => o(base: 'api'),
        () => o(base: '/api/'),
        () => o(pageLimit: 1001),
        () => o(pageLimit: 0),
        () => o(origins: ['app.example.org']),
        () => o(hsts: 60),
      ]) {
        expect(() => make(bad), throwsA(isA<DocumentException>()));
      }
    });
  });

  group('a private library that pairs', () {
    late Client console;
    late SigningKey key;

    setUp(() async {
      running = await start(pairs: true);
      key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i + 1));
      console = clientOf(running);
    });
    tearDown(() => running.stop());

    Future<PairingToken> pairWith(Client c, SigningKey? k) async {
      final pairing = await c.pair('Test console', ['library'], key: k);
      final waiting = running.server.pairings().single;
      expect(waiting.device, 'Test console');
      expect(waiting.code, pairing.document.code);
      expect(
        waiting.keyFingerprint,
        k == null ? isNull : shortKeyFingerprint(k.publicKey),
      );
      expect(await c.pollPairing(pairing), isNull);
      await running.server.approvePairing(waiting.id, 'mila');
      // the interval counts from the last poll answered
      await Future<void>.delayed(const Duration(milliseconds: 1100));
      final token = await c.pollPairing(pairing);
      return token!;
    }

    test('nothing is read without a token', () async {
      final answer = await raw(running, 'GET', '$api/apps');
      expect(answer.status, 401);
      expect(answer.headers['www-authenticate'], 'Bearer realm="lantern"');
      final hello = await raw(running, 'GET', '$api/');
      expect(hello.status, 200);
      expect(hello.json['account'], {
        'state': 'anonymous',
        'scopes': <Object?>[],
      });
      final features = hello.json['features']! as Map<Object?, Object?>;
      expect(features['library'], 0);
      expect(features['pairing'], 1);
      expect(features['signatures'], 1);
      expect(hello.json['auth'], {'bearer_only': true, 'skew': 300});
    });

    test('a device pairs with a key, and its requests are signed', () async {
      final token = await pairWith(console, key);
      expect(token.bound, isTrue);
      expect(token.scopes, ['library']);
      final all = await console.allApps();
      expect(all, hasLength(10));
      final hello = await console.handshake();
      expect(hello.account.name, 'mila');
      expect(hello.account.bound, isTrue);
      expect(hello.features['library'], 1);
      // the token alone is not enough: the request is not signed
      final bare = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Authorization': 'Bearer ${token.token}'},
      );
      expect(bare.status, 401);
      expect(bare.json['code'], 'signature_required');
      expect(bare.headers['accept-signature'], startsWith('lantern=('));
      // a token is given once
      final again = await raw(running, 'GET', '$api/pairing/unknown');
      expect(again.status, 410);
    });

    test('a full nonce cache answers 429 and forgets none', () async {
      await running.stop();
      running = await start(pairs: true, tune: (a) => a.nonceLimit = 6);
      final console = clientOf(running);
      final token = await pairWith(console, key);
      Future<Raw> call(int seed) async {
        final signed = await key.signRequest(
          method: 'GET',
          url: '${running.url}api/lantern/v1/apps?page_size=1',
          authorization: 'Bearer ${token.token}',
          nonce: newNonce(List<int>.filled(16, seed)),
          created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
        );
        return raw(
          running,
          'GET',
          '$api/apps?page_size=1',
          headers: {
            'Authorization': 'Bearer ${token.token}',
            ...signed.toMap(),
          },
        );
      }

      expect((await call(20)).status, 200);
      // the cache fills with live nonces; the next one is refused, with a wait
      Raw? refused;
      for (var seed = 21; seed < 30 && refused == null; seed++) {
        final reply = await call(seed);
        if (reply.status == 429) {
          refused = reply;
        } else {
          expect(reply.status, 200);
        }
      }
      expect(refused, isNotNull);
      expect(refused!.json['code'], 'slow_down');
      expect(refused.headers['retry-after'], isNotNull);
      // none went before its time: the first nonce is still a replay
      final replay = await call(20);
      expect(replay.status, 401);
      expect(replay.json['code'], 'signature_replayed');
    });

    test('a signature taken twice is refused', () async {
      final token = await pairWith(console, key);
      final signed = await key.signRequest(
        method: 'GET',
        url: '${running.url}api/lantern/v1/apps?page_size=1',
        authorization: 'Bearer ${token.token}',
        nonce: newNonce(List<int>.filled(16, 3)),
        created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
      );
      final headers = {
        'Authorization': 'Bearer ${token.token}',
        ...signed.toMap(),
      };
      final first = await raw(
        running,
        'GET',
        '$api/apps?page_size=1',
        headers: headers,
      );
      expect(first.status, 200);
      final second = await raw(
        running,
        'GET',
        '$api/apps?page_size=1',
        headers: headers,
      );
      expect(second.status, 401);
      expect(second.json['code'], 'signature_replayed');
      final late = await key.signRequest(
        method: 'GET',
        url: '${running.url}api/lantern/v1/apps',
        authorization: 'Bearer ${token.token}',
        nonce: newNonce(List<int>.filled(16, 4)),
        created: DateTime.now().millisecondsSinceEpoch ~/ 1000 - 4000,
      );
      final old = await raw(
        running,
        'GET',
        '$api/apps',
        headers: {'Authorization': 'Bearer ${token.token}', ...late.toMap()},
      );
      expect(old.json['code'], 'signature_expired');
    });

    test('a token without a key, where keys are not asked for', () async {
      final plain = await pairWith(console, null);
      expect(plain.bound, isFalse);
      expect(await console.allApps(), hasLength(10));
    });

    test('a frozen account may do nothing, a removed one is unknown', () async {
      await pairWith(console, null);
      running.accounts.setFrozen('mila', true);
      await expectLater(
        console.allApps(),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.code,
            'code',
            'account_frozen',
          ),
        ),
      );
      running.accounts.setFrozen('mila', false);
      expect(await console.allApps(), hasLength(10));
      running.accounts.remove('mila');
      await expectLater(
        console.allApps(),
        throwsA(isA<ProblemException>().having((e) => e.status, 'status', 401)),
      );
    });

    test('a revoked token is no more', () async {
      final token = await pairWith(console, null);
      expect(running.tokens.revoke(tokenHash(token.token)), isTrue);
      await expectLater(
        console.allApps(),
        throwsA(isA<ProblemException>().having((e) => e.status, 'status', 401)),
      );
    });

    test('a refused device is told so', () async {
      final pairing = await console.pair('Test console', ['library']);
      expect(
        running.server.refusePairing(running.server.pairings().single.id),
        isTrue,
      );
      await expectLater(
        console.pollPairing(pairing),
        throwsA(isA<ProblemException>().having((e) => e.status, 'status', 410)),
      );
      expect(running.server.pairings(), isEmpty);
    });

    test('a pairing request is checked', () async {
      Future<Raw> start(Map<String, Object?> doc) =>
          raw(running, 'POST', '$api/pairing', json: {'schema': 1, ...doc});
      expect((await start({'device': 'x', 'scopes': <Object?>[]})).status, 400);
      expect(
        (await start({
          'device': 'x',
          'scopes': ['nothing'],
        })).status,
        400,
      );
      expect(
        (await start({
          'device': '',
          'scopes': ['library'],
        })).status,
        400,
      );
      expect(
        (await start({
          'device': 'a\u0007b',
          'scopes': ['library'],
        })).status,
        400,
      );
      expect(
        (await start({
          'device': 'x',
          'scopes': ['library'],
          'key': {'alg': 'ed25519', 'public_key': base64.encode(Uint8List(32))},
        })).status,
        400,
        reason: 'a key of small order',
      );
      expect(
        (await start({
          'device': 'x',
          'scopes': ['library'],
          'key': {'alg': 'rsa', 'public_key': base64.encode(key.publicKey)},
        })).status,
        400,
      );
      final ok = await start({
        'device': 'x',
        'scopes': ['library', 'library'],
        'key': key.document,
      });
      expect(ok.status, 200);
      expect(ok.headers['cache-control'], 'no-store');
      final code = ok.json['code']! as String;
      expect(code, matches(RegExp(r'^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$')));
      expect(
        ok.json['verify'],
        '${running.url}pair'.replaceAll('//pair', '/pair'),
      );
    });

    test('a poll is not answered faster than the interval', () async {
      final pairing = await console.pair('Test console', ['library']);
      expect(await console.pollPairing(pairing), isNull);
      await expectLater(
        console.pollPairing(pairing),
        throwsA(
          isA<ProblemException>()
              .having((e) => e.status, 'status', 429)
              .having((e) => e.retryAfter, 'retry', greaterThan(0)),
        ),
      );
    });

    test('an address may start only so many pairings', () async {
      final tight = await start(
        pairs: true,
        tune: (auth) => auth.pairRate = (3, 60),
      );
      addTearDown(tight.stop);
      final codes = <int>[];
      for (var i = 0; i < 5; i++) {
        codes.add(
          (await raw(
            tight,
            'POST',
            '$api/pairing',
            json: {
              'schema': 1,
              'device': 'x',
              'scopes': ['library'],
            },
          )).status,
        );
      }
      expect(codes, [200, 200, 200, 429, 429]);
    });

    test('wrong codes on the page are counted against the address', () async {
      final tight = await start(
        pairs: true,
        tune: (auth) => auth.pairAttempts = (3, 600),
      );
      addTearDown(tight.stop);
      final statuses = <int>[];
      for (var i = 0; i < 5; i++) {
        statuses.add((await raw(tight, 'GET', '/pair?code=AAAA-BBBB')).status);
      }
      expect(statuses, [200, 200, 200, 429, 429]);
    });

    test('the page shows the device and approves nothing by itself', () async {
      final pairing = await console.pair('Test console', ['library'], key: key);
      final page = await raw(
        running,
        'GET',
        '/pair?code=${pairing.document.code}',
      );
      expect(page.status, 200);
      expect(page.headers['content-type'], 'text/html; charset=utf-8');
      expect(
        page.headers['content-security-policy'],
        contains("default-src 'none'"),
      );
      expect(page.text, contains('Test console'));
      expect(page.text, contains(shortKeyFingerprint(key.publicKey)));
      expect(page.text, contains('approves nothing'));
      expect(running.server.pairings(), hasLength(1));
      final post = await raw(running, 'POST', '/pair', body: []);
      expect(post.status, 405);
    });
  });

  group('the page approves where the application has someone signed in', () {
    test('the form is the server\'s own and the account\'s', () async {
      running = await start(
        pairs: true,
        tune: (auth) => auth.approver = _Signed('mila'),
      );
      addTearDown(running.stop);
      final console = clientOf(running);
      final pairing = await console.pair('Test console', ['library']);
      final code = pairing.document.code;
      final page = await raw(running, 'GET', '/pair?code=$code');
      expect(page.text, contains('Signed in as <b>mila</b>'));
      final form = RegExp(
        r'name="form" value="([^"]+)"',
      ).firstMatch(page.text)![1]!;
      Future<Raw> post(String body) => raw(
        running,
        'POST',
        '/pair',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: utf8.encode(body),
      );
      final forged = await post('form=nope&action=approve&scope=library');
      expect(forged.status, 403);
      final approved = await post(
        'form=${Uri.encodeQueryComponent(form)}&action=approve&scope=library',
      );
      expect(approved.status, 200);
      expect(approved.text, contains('Approved'));
      await Future<void>.delayed(const Duration(milliseconds: 1100));
      final token = await console.pollPairing(pairing);
      expect(token!.scopes, ['library']);
    });
  });

  group('keys are asked for', () {
    test('a server that binds every token to a key says so', () async {
      running = await start(pairs: true, bearerOnly: false);
      addTearDown(running.stop);
      final hello = await raw(running, 'GET', '$api/');
      expect(hello.json['auth'], {'bearer_only': false, 'skew': 300});
      final answer = await raw(
        running,
        'POST',
        '$api/pairing',
        json: {
          'schema': 1,
          'device': 'x',
          'scopes': ['library'],
        },
      );
      expect(answer.status, 400);
      expect(answer.json['code'], 'key_required');
    });
  });

  group('a token lives as long as it is given', () {
    test('and then it is no more', () async {
      var now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      running = await start(pairs: true, tokenLifetime: 100, clock: () => now);
      addTearDown(running.stop);
      final console = Client(
        running.url,
        IoTransport(),
        ClientOptions(platform: 'switch', clock: () => now.toDouble()),
      );
      final pairing = await console.pair('Test console', ['library']);
      await running.server.approvePairing(
        running.server.pairings().single.id,
        'mila',
      );
      final token = await console.pollPairing(pairing);
      expect(token!.expires, 100);
      expect(await console.allApps(), hasLength(10));
      now += 101;
      await expectLater(
        console.allApps(),
        throwsA(isA<ProblemException>().having((e) => e.status, 'status', 401)),
      );
    });
  });

  group('cursors do not outlive their time', () {
    test('and an old one is gone', () async {
      var now = 1793345400;
      running = await start(clock: () => now);
      addTearDown(running.stop);
      final first = await raw(running, 'GET', '$api/apps?page_size=2');
      final cursor = Uri.encodeQueryComponent(first.json['next']! as String);
      now += 3601;
      final old = await raw(
        running,
        'GET',
        '$api/apps?page_size=2&cursor=$cursor',
      );
      expect(old.status, 410);
    });
  });

  group('the shelf adapter', () {
    test('answers as the dart:io one does', () async {
      final server = LanternServer(
        await demoLibrary(),
        ServerOptions(uid: demoUid, name: 'Demo shelf', base: demoBase),
      );
      final http = await shelf_io.serve(lanternHandler(server), '127.0.0.1', 0);
      addTearDown(() => http.close(force: true));
      final client = Client(
        'http://127.0.0.1:${http.port}/',
        IoTransport(),
        ClientOptions(platform: 'switch'),
      );
      final all = await client.allApps();
      expect(all, hasLength(10));
      final app = all.firstWhere((a) => a.size > 0);
      final sink = MemorySink();
      await client.downloadApp(app, sink);
      expect(sha256Hex(sink.bytes), app.sha256);
      final other = await HttpClient().getUrl(
        Uri.parse('http://127.0.0.1:${http.port}/elsewhere'),
      );
      final answer = await other.close();
      expect(answer.statusCode, 404);
    });
  });
}

final class _Failing extends LanternLibrary {
  @override
  Future<List<App>> apps() async => throw StateError('disk on fire');

  @override
  Future<LibraryFile> file(String id) async =>
      throw ServerProblem.gone('That file is gone.');
}

final class _Signed implements Approver {
  final String name;
  _Signed(this.name);

  @override
  String? account(ServerRequest request) => name;
}
