// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Mirrors, grants and peers (SPEC.md § 19): the grant vectors, the addresses
// a client may read, and a file read from a peer or a mirror over scripted
// transports.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';

Map<String, Object?> vectors() {
  final file = File('../spec/vectors/grants.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

const String sha =
    '3a7bd3e2b4c1f0a9e8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a392817';
const String uid = '6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14';

List<int> hex(String text) => [
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
];

void main() {
  group('the grant vectors', () {
    test('the payload and the signature are the ones signed', () async {
      final v = vectors();
      final key = v['key']! as Map<Object?, Object?>;
      final signing = await SigningKey.fromSeed(hex(key['seed']! as String));
      expect(signing.publicKeyBase64, key['public_key']);
      final payload = v['payload']! as String;
      final parsed = jsonDecode(payload) as Map<Object?, Object?>;
      expect(
        utf8.decode(
          makeGrantPayload(
            parsed['uid']! as String,
            parsed['sha256']! as String,
            parsed['size']! as int,
            parsed['exp']! as int,
          ),
        ),
        payload,
      );
      expect(
        await signGrant(
          signing,
          parsed['uid']! as String,
          parsed['sha256']! as String,
          parsed['size']! as int,
          parsed['exp']! as int,
        ),
        v['grant'],
      );
    });

    test(
      'each case is served, or refused, as the specification says',
      () async {
        for (final c
            in (vectors()['cases']! as List<Object?>)
                .cast<Map<Object?, Object?>>()) {
          final servers = (c['servers']! as Map<Object?, Object?>)
              .cast<String, String>();
          final payload = await verifyGrant(
            c['grant']! as String,
            servers,
            c['peer_time']! as int,
          );
          final serves = payload != null && payload.sha256 == c['path_sha256'];
          expect(serves, c['serves'], reason: '${c['name']}');
        }
      },
    );

    test('only the canonical bytes are a grant', () async {
      final v = vectors();
      final good = v['grant']! as String;
      final dot = good.indexOf('.');
      expect(grantContents(good)?.uid, uid);
      // the same object, spelled with a space
      final spaced = utf8
          .decode(base64Url.decode(base64Url.normalize(good.substring(0, dot))))
          .replaceFirst('"exp":', '"exp": ');
      final body = base64Url.encode(utf8.encode(spaced)).replaceAll('=', '');
      expect(grantContents('$body.${good.substring(dot + 1)}'), isNull);
      for (final bad in [
        '',
        '.',
        'a.b',
        '${good}x',
        good.replaceFirst('.', '..'),
        'x' * 2000,
      ]) {
        expect(
          grantContents(bad),
          isNull,
          reason: bad.length > 40 ? 'long' : bad,
        );
      }
    });

    test('are written with the checks of § 19.3', () {
      expect(
        () => makeGrantPayload(uid, 'ABC', 1, 1),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => makeGrantPayload(uid, sha, -1, 1),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => makeGrantPayload(uid, sha, 1, 1 << 60),
        throwsA(isA<DocumentException>()),
      );
      expect(
        utf8.decode(makeGrantPayload('a"b', sha, 1, 2)),
        contains(r'"uid":"a\"b"'),
      );
    });
  });

  group('addresses', () {
    test(
      'a private network is 10/8, 172.16/12, 192.168/16, fc00::/7 and fe80::/10',
      () {
        for (final yes in [
          '10.0.0.1',
          '172.16.0.1',
          '172.31.255.255',
          '192.168.1.20',
          'fd12:3456::1',
          '[fc00::1]',
          'fe80::1',
          'fe80::1%eth0',
          '[fe80::1%25eth0]',
          '::ffff:192.168.1.2',
        ]) {
          expect(isPrivateAddress(yes), isTrue, reason: yes);
        }
        for (final no in [
          '8.8.8.8',
          '172.32.0.1',
          '172.15.0.1',
          '192.169.0.1',
          '11.0.0.1',
          '2001:db8::1',
          'fec0::1',
          'example.org',
          'localhost',
          '',
          '10.0.0',
          '::ffff:8.8.8.8',
        ]) {
          expect(isPrivateAddress(no), isFalse, reason: no);
        }
      },
    );

    test('plain HTTP goes to a private network or to loopback only', () {
      expect(plainHttpToPeer('192.168.1.2'), isTrue);
      expect(plainHttpToPeer('127.0.0.1'), isTrue);
      expect(plainHttpToPeer('::1'), isTrue);
      expect(plainHttpToPeer('8.8.8.8'), isFalse);
      expect(plainHttpToPeer('example.org'), isFalse);
    });

    test(
      'a mirror is HTTPS, or HTTP at a private address, with no credentials',
      () {
        for (final yes in [
          'https://mirror.example.org/f',
          'https://mirror.example.org:8443/f?x=1',
          'http://192.168.1.4/f',
          'http://127.0.0.1:9000/f',
          'http://[fd00::1]/f',
          'HTTPS://mirror.example.org/f',
        ]) {
          expect(mirrorAllowed(yes), isTrue, reason: yes);
        }
        for (final no in [
          'http://mirror.example.org/f',
          'http://8.8.8.8/f',
          'ftp://mirror.example.org/f',
          'https://user:pw@mirror.example.org/f',
          'https://user@mirror.example.org/f',
          'https://mirror.example.org/f#frag',
          'https://mirror.example.org/a b',
          'https://mirror.example.org\\f',
          '/relative',
          'https:///f',
          '',
          'https://${'a' * 5000}.example.org/',
        ]) {
          expect(
            mirrorAllowed(no),
            isFalse,
            reason: no.length > 60 ? 'long' : no,
          );
        }
      },
    );

    test('at most eight mirrors, those that may be read', () {
      final mirrors = [
        for (var i = 0; i < 12; i++)
          Mirror(
            url: i == 1 ? 'http://8.8.8.8/f' : 'https://m$i.example.org/f',
          ),
      ];
      final usable = usableMirrors(mirrors);
      expect(usable, hasLength(7), reason: 'eight looked at, one refused');
      expect(usable.first, 'https://m0.example.org/f');
    });

    test('a peer\'s URL, with the zone of a link-local address', () {
      expect(
        peerUrl('192.168.1.5', 8080, '/lantern/', false),
        'http://192.168.1.5:8080/lantern',
      );
      expect(
        peerUrl('8.8.8.8', 443, '/lantern', true),
        'https://8.8.8.8:443/lantern',
      );
      expect(peerUrl('fd00::5', 80, '/x', false), 'http://[fd00::5]:80/x');
      expect(
        peerUrlZone('fe80::1', 'eth0', 80, '/x', false),
        'http://[fe80::1%25eth0]:80/x',
      );
      expect(
        peerUrlZone('fe80::1', 'we ird', 80, '/x', false),
        'http://[fe80::1%25we%20ird]:80/x',
      );
      expect(
        peerUrlZone('fd00::1', 'eth0', 80, '/x', false),
        'http://[fd00::1]:80/x',
        reason: 'a zone on another address is dropped',
      );
      expect(
        () => peerUrl('8.8.8.8', 80, '/x', false),
        throwsA(isA<InsecureTransportException>()),
      );
    });

    test('a file\'s address on a peer is checked again', () {
      expect(
        blobUrl('http://192.168.1.5:8080/lantern/', sha),
        'http://192.168.1.5:8080/lantern/v1/blobs/sha256/$sha',
      );
      expect(
        () => blobUrl('http://8.8.8.8/x', sha),
        throwsA(isA<InsecureTransportException>()),
      );
      // a peer is on the LAN: not even over https
      for (final public in [
        'https://203.0.113.9:47116/lantern',
        'https://peer.example.org/lantern',
      ]) {
        expect(
          () => blobUrl(public, sha),
          throwsA(isA<InsecureTransportException>()),
        );
      }
      expect(
        blobUrl('https://192.168.1.5:8080/lantern', sha),
        startsWith('https://192.168.1.5'),
      );
      for (final bad in [
        'ftp://192.168.1.5/x',
        'https://u:p@h/x',
        'https://h/x?q=1',
        'https://h/x#f',
        'nothing',
      ]) {
        expect(
          () => blobUrl(bad, sha),
          throwsA(isA<DocumentException>()),
          reason: bad,
        );
      }
      expect(
        () => blobUrl('https://h/x', 'ABC'),
        throwsA(isA<DocumentException>()),
      );
    });
  });

  group('a grant of the server, and a file from a peer or a mirror', () {
    late SigningKey grantKey;
    late SigningKey forger;
    final file = Uint8List.fromList(
      List<int>.generate(5000, (i) => (i * 31) % 251),
    );
    final fileSha = sha256Hex(file);
    const now = 1793345400;

    setUpAll(() async {
      final key =
          (vectors()['key']! as Map<Object?, Object?>)['seed']! as String;
      grantKey = await SigningKey.fromSeed(hex(key));
      forger = await SigningKey.fromSeed(
        List<int>.generate(32, (i) => 200 - i),
      );
    });

    Map<String, Object?> shelfHello({int lifetime = 600, bool peers = true}) =>
        {
          ...hello(),
          if (peers)
            'peers': {
              'key': grantKey.publicKeyBase64,
              'grant_lifetime': lifetime,
            }
          else
            'peers': null,
        }..removeWhere((k, v) => v == null);

    Future<Map<String, Object?>> grantDocument({
      SigningKey? by,
      int? exp,
      String? forSha,
      int? size,
    }) async => {
      'schema': 1,
      'sha256': forSha ?? fileSha,
      'size': size ?? file.length,
      'grant': await signGrant(
        by ?? grantKey,
        hello()['uid']! as String,
        forSha ?? fileSha,
        size ?? file.length,
        exp ?? now + 600,
      ),
      'expires': '2026-10-30T09:40:00Z',
    };

    Future<Client> clientWith(
      Map<String, Object?> handshake,
      Map<String, Object?> grant, {
      List<Request>? seen,
      Response Function(Request)? files,
    }) async {
      final script = Scripted((request, index) {
        seen?.add(request);
        final path = Uri.parse(request.url).path;
        if (path == '/.well-known/lantern') {
          return document(handshake);
        }
        if (path.startsWith('/api/lantern/v1/grants/sha256/')) {
          return document(grant);
        }
        if (files != null && path.startsWith('/api/lantern/v1/files/')) {
          return files(request);
        }
        return problemAnswer(404, 'not_found');
      });
      return Client(shelf, script, options(clock: now.toDouble()));
    }

    test('a grant that holds is given', () async {
      final client = await clientWith(shelfHello(), await grantDocument());
      final grant = await client.grant(fileSha);
      expect(grant.size, file.length);
    });

    test(
      'a grant that does not hold is refused before it goes anywhere',
      () async {
        final cases = <String, Future<Map<String, Object?>>>{
          'forged': grantDocument(by: forger),
          'expired': grantDocument(exp: now - 600),
          'another file': grantDocument(forSha: sha),
          'another size': grantDocument(
            size: 1,
          ).then((d) => {...d, 'size': file.length}),
          'too long-lived': grantDocument(exp: now + 700),
        };
        for (final MapEntry(:key, :value) in cases.entries) {
          final client = await clientWith(shelfHello(), await value);
          await expectLater(
            client.grant(fileSha),
            throwsA(isA<UnexpectedResponseException>()),
            reason: key,
          );
        }
        final longer = await clientWith(
          shelfHello(lifetime: 1200),
          await grantDocument(),
        );
        await expectLater(
          longer.grant(fileSha),
          throwsA(isA<UnexpectedResponseException>()),
        );
        final none = await clientWith(
          shelfHello(peers: false),
          await grantDocument(),
        );
        await expectLater(
          none.grant(fileSha),
          throwsA(isA<UnexpectedResponseException>()),
        );
        await expectLater(none.grant('XYZ'), throwsA(isA<DocumentException>()));
      },
    );

    Response bytesAnswer(List<int> body, Request request, {Headers? headers}) {
      var start = 0;
      final range = request.headers['Range'];
      if (range != null) {
        start = int.parse(range.substring(6, range.length - 1));
      }
      return Response.bytes(
        start > 0 ? 206 : 200,
        headers ??
            Headers.of({
              'Content-Type': 'application/octet-stream',
              if (start > 0)
                'Content-Range':
                    'bytes $start-${body.length - 1}/${body.length}',
            }),
        body.sublist(start),
      );
    }

    test(
      'the file comes from the peer, with the grant and no credential',
      () async {
        final seen = <Request>[];
        final client =
            await clientWith(shelfHello(), await grantDocument(), seen: seen)
              ..setToken('tok_secret');
        final peerScript = Scripted((request, _) => bytesAnswer(file, request));
        final sink = MemorySink();
        final from = await client.downloadVia(
          '/api/lantern/v1/files/f_1',
          const [],
          Expected(sha256: fileSha, size: file.length),
          sink,
          Sources(
            peers: [
              Peer(
                address: '192.168.1.5',
                port: 8080,
                base: '/lantern',
                tls: false,
                uid: 'p',
                name: 'Lea\'s Switch',
                slots: 2,
                servers: [uid],
                url: 'http://192.168.1.5:8080/lantern',
              ),
            ],
            peerTransport: peerScript,
          ),
        );
        expect(from, Source.peer);
        expect(sink.bytes, file);
        final request = peerScript.sent.single;
        expect(
          request.url,
          'http://192.168.1.5:8080/lantern/v1/blobs/sha256/$fileSha',
        );
        expect(request.headers['Lantern-Grant'], isNotNull);
        expect(request.headers['Authorization'], isNull);
        expect(request.headers['Signature'], isNull);
        expect(seen.where((r) => r.url.contains('/files/')), isEmpty);
      },
    );

    test(
      'a mirror with other bytes is passed by, and the server gives the file',
      () async {
        final client =
            await clientWith(
                shelfHello(),
                await grantDocument(),
                files: (request) => bytesAnswer(
                  file,
                  request,
                  headers: Headers.of({
                    'Content-Type': 'application/octet-stream',
                    'Repr-Digest': 'sha-256=:${base64.encode(sha256(file))}:',
                  }),
                ),
              )
              ..setToken('tok_secret');
        final mirror = Scripted(
          (request, _) => bytesAnswer(Uint8List(file.length), request),
        );
        final sink = MemorySink();
        final from = await client.downloadVia(
          '$shelf/api/lantern/v1/files/f_1',
          const [
            Mirror(url: 'https://mirror.example.org/f_1'),
            Mirror(url: 'http://8.8.8.8/f_1'),
          ],
          Expected(sha256: fileSha, size: file.length),
          sink,
          Sources(mirrorTransport: mirror),
        );
        expect(from, Source.server);
        expect(sink.bytes, file);
        expect(
          mirror.sent,
          hasLength(1),
          reason: 'the plain-HTTP public mirror is not read',
        );
        expect(mirror.sent.single.headers['Authorization'], isNull);
        expect(mirror.sent.single.headers['Signature'], isNull);
      },
    );

    test('a mirror with the right bytes gives the file', () async {
      final client = await clientWith(shelfHello(), await grantDocument())
        ..setToken('tok_secret');
      final mirror = Scripted((request, _) => bytesAnswer(file, request));
      final sink = MemorySink();
      final from = await client.downloadVia(
        '$shelf/api/lantern/v1/files/f_1',
        const [Mirror(url: 'https://mirror.example.org/f_1')],
        Expected(sha256: fileSha, size: file.length),
        sink,
        Sources(mirrorTransport: mirror),
      );
      expect(from, Source.mirror);
      expect(sink.bytes, file);
    });

    test('a redirect from a mirror is not followed', () async {
      final client = await clientWith(
        shelfHello(),
        await grantDocument(),
        files: (request) => bytesAnswer(
          file,
          request,
          headers: Headers.of({
            'Repr-Digest': 'sha-256=:${base64.encode(sha256(file))}:',
          }),
        ),
      );
      final mirror = Scripted(
        (request, _) => Response.bytes(
          302,
          Headers.of({'Location': 'https://elsewhere.example.org/x'}),
          const [],
        ),
      );
      final from = await client.downloadVia(
        '$shelf/api/lantern/v1/files/f_1',
        const [Mirror(url: 'https://mirror.example.org/f_1')],
        Expected(sha256: fileSha, size: file.length),
        MemorySink(),
        Sources(mirrorTransport: mirror),
      );
      expect(from, Source.server);
      expect(mirror.sent, hasLength(1));
    });
  });
}
