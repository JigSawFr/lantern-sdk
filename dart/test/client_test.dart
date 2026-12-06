// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client over a scripted transport: no network, no file.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const String url = 'https://shelf.example.org';
final String seed =
    '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';

Map<String, Object?> example(String name) {
  final file = File('../spec/examples/v1/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

Headers json([Map<String, String> more = const {}]) =>
    Headers.of({'Content-Type': 'application/json', ...more});

/// A transport that answers each request with what the script says.
final class Script implements Transport {
  final List<Request> sent = <Request>[];
  final Response Function(Request request, int index) answer;
  final List<String> pinned = <String>[];

  Script(this.answer);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    return answer(request, sent.length - 1);
  }

  @override
  void pinSeen(String spki) => pinned.add(spki);
}

Response doc(Object? body, {int status = 200, Headers? headers}) =>
    Response.bytes(status, headers ?? json(), utf8.encode(jsonEncode(body)));

Response problem(int status, String code, {Headers? headers}) => Response.bytes(
  status,
  headers ?? Headers.of({'Content-Type': 'application/problem+json'}),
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

Response route(Request request, int index) {
  final path = Uri.parse(request.url).path;
  return switch (path) {
    '/.well-known/lantern' => doc(example('handshake')),
    '/api/lantern/v1/apps' => doc(example('apps')),
    '/api/lantern/v1/changes' => doc(example('changes')),
    _ => problem(404, 'not_found'),
  };
}

ClientOptions options({String? platform = 'switch'}) => ClientOptions(
  platform: platform,
  clock: () => 1793345400,
  entropy: (buffer) => buffer.fillRange(0, buffer.length, 7),
);

void main() {
  group('the handshake', () {
    test('is read first, and gives the base of every other route', () async {
      final script = Script(route);
      final client = Client(url, script, options());
      final apps = await client.apps();
      expect(apps.items, isNotEmpty);
      expect(script.sent.map((r) => Uri.parse(r.url).path), [
        '/.well-known/lantern',
        '/api/lantern/v1/apps',
      ]);
      expect(client.hello?.base, '/api/lantern');
      expect(await client.offers('library'), isTrue);
      expect(await client.offers('requests'), isFalse);
      expect(await client.offers('nothing-of-the-kind'), isFalse);
      expect(script.sent, hasLength(2), reason: 'the handshake is read once');
    });

    test('says what the client is, and which schemas it reads', () async {
      final script = Script(route);
      final client = Client(url, script, options());
      await client.handshake();
      final headers = script.sent.single.headers;
      expect(headers['Lantern-Platform'], 'switch');
      expect(headers['Accept-Encoding'], 'identity');
      expect(headers['Accept-Schema'], contains('library=1'));
      expect(headers['Authorization'], isNull);
      expect(headers['Signature'], isNull);
    });

    test('of a server that serves no version 1 is refused', () async {
      final hello = example('handshake')..['versions'] = [2];
      final client = Client(url, Script((_, _) => doc(hello)), options());
      await expectLater(client.handshake(), throwsA(isA<DocumentException>()));
    });

    test('with a base that leaves the origin is refused', () async {
      for (final base in ['//elsewhere.example.net/x', 'api', '/a?b=c']) {
        final hello = example('handshake')..['base'] = base;
        final client = Client(url, Script((_, _) => doc(hello)), options());
        await expectLater(
          client.handshake(),
          throwsA(isA<DocumentException>()),
          reason: base,
        );
      }
    });

    test(
      'of a newer schema is a NewerSchemaException, not a failure',
      () async {
        final hello = example('handshake')..['schema'] = 2;
        final client = Client(url, Script((_, _) => doc(hello)), options());
        await expectLater(
          client.handshake(),
          throwsA(isA<NewerSchemaException>()),
        );
      },
    );

    test('keeps the fields it does not know', () async {
      final hello = example('handshake')..['from_the_future'] = {'a': 1};
      final client = Client(url, Script((_, _) => doc(hello)), options());
      final read = await client.handshake();
      expect(read.extra['from_the_future'], {'a': 1});
      expect(read.toJson()['from_the_future'], {'a': 1});
    });
  });

  group('the connection', () {
    test('is HTTPS, or plain HTTP to a loopback address', () {
      final script = Script(route);
      for (final ok in [
        'https://shelf.example.org',
        'http://127.0.0.1:8080',
        'http://localhost:8080',
        'http://[::1]:8080',
        'http://127.5.5.5',
      ]) {
        expect(() => Client(ok, script), returnsNormally, reason: ok);
      }
      for (final bad in [
        'http://shelf.example.org',
        'http://192.168.1.20',
        'http://127.0.0.1.example.org',
        'http://[::2]',
      ]) {
        expect(
          () => Client(bad, script),
          throwsA(isA<InsecureTransportException>()),
          reason: bad,
        );
      }
      expect(
        () => Client('ftp://shelf.example.org', script),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => Client('shelf.example.org', script),
        throwsA(isA<DocumentException>()),
      );
    });

    test('never follows a redirect', () async {
      final script = Script(
        (_, _) => Response.bytes(
          302,
          Headers.of({'Location': 'https://elsewhere.example.net/'}),
          const [],
        ),
      );
      final client = Client(url, script, options());
      await expectLater(
        client.handshake(),
        throwsA(isA<UnexpectedResponseException>()),
      );
      expect(script.sent, hasLength(1));
    });

    test('refuses an answer that is not JSON', () async {
      final script = Script(
        (_, _) => Response.bytes(
          200,
          Headers.of({'Content-Type': 'text/html'}),
          [60],
        ),
      );
      final client = Client(url, script, options());
      await expectLater(
        client.handshake(),
        throwsA(isA<UnexpectedResponseException>()),
      );
    });

    test('reads an error as the problem it says', () async {
      final script = Script(
        (r, i) =>
            i == 0 ? doc(example('handshake')) : problem(429, 'slow_down'),
      );
      final client = Client(url, script, options());
      await client.handshake();
      await expectLater(
        client.sections(),
        throwsA(
          isA<ProblemException>()
              .having((e) => e.status, 'status', 429)
              .having((e) => e.kind, 'kind', ProblemKind.slowDown),
        ),
      );
    });

    test('keeps the deprecations a server announces, once each', () async {
      final script = Script(
        (r, i) => Uri.parse(r.url).path.endsWith('lantern')
            ? doc(
                example('handshake'),
                headers: json({
                  'Deprecation': '@1767225600',
                  'Sunset': 'Thu, 01 Jan 2027 00:00:00 GMT',
                  'Link': '<https://example.org/why>; rel="deprecation"',
                }),
              )
            : doc(example('apps')),
      );
      final client = Client(url, script, options());
      await client.handshake();
      await client.handshake();
      expect(client.deprecations, hasLength(1));
      expect(client.deprecations.single.link, 'https://example.org/why');
      expect(
        client.deprecations.single.sunset,
        'Thu, 01 Jan 2027 00:00:00 GMT',
      );
    });
  });

  group('the token', () {
    test('goes to the server it is for, as a bearer', () async {
      final script = Script(route);
      final client = Client(url, script, options())..setToken('et_abc');
      await client.changes();
      expect(script.sent.last.headers['Authorization'], 'Bearer et_abc');
      client.setToken(null);
      await client.changes();
      expect(script.sent.last.headers['Authorization'], isNull);
    });

    test('is opaque text', () {
      final client = Client(url, Script(route), options());
      for (final bad in ['', 'has space', 'tab\there', 'new\nline']) {
        expect(
          () => client.setToken(bad),
          throwsA(isA<DocumentException>()),
          reason: bad,
        );
      }
    });

    test(
      'with its key signs each request, and the signature verifies',
      () async {
        final key = await SigningKey.fromSeed(fromHex(seed)!);
        final script = Script(route);
        final client = Client(url, script, options())..setToken('et_abc', key);
        await client.changes(platform: 'switch');
        final sent = script.sent.last;
        expect(
          sent.headers['Signature-Input'],
          contains('keyid="${key.keyid}"'),
        );
        final verified = await verifyRequest(
          method: 'GET',
          uri: targetUri(sent.url),
          headers: RequestHeaders(
            authorization: sent.headers['Authorization'],
            signatureInput: sent.headers['Signature-Input'],
            signature: sent.headers['Signature'],
          ),
          publicKey: key.publicKey,
          withToken: true,
          withBody: false,
          nonces: NonceCache(),
          now: 1793345400,
        );
        expect(verified.keyid, key.keyid);
      },
    );

    test(
      'signs again once with the server\'s time after signature_expired',
      () async {
        final key = await SigningKey.fromSeed(fromHex(seed)!);
        final script = Script((r, i) {
          if (i == 0) {
            return doc(example('handshake'));
          }
          return i == 1
              ? problem(
                  401,
                  'signature_expired',
                  headers: Headers.of({
                    'Content-Type': 'application/problem+json',
                    'Date': 'Mon, 01 Jan 2029 00:00:00 GMT',
                  }),
                )
              : doc(example('changes'));
        });
        final client = Client(url, script, options())..setToken('et_abc', key);
        await client.changes();
        expect(script.sent, hasLength(3));
        String created(Request r) => RegExp(
          r'created=(\d+)',
        ).firstMatch(r.headers['Signature-Input'] ?? '')!.group(1)!;
        expect(created(script.sent[2]), isNot(created(script.sent[1])));
        expect(int.parse(created(script.sent[2])), 1861920000);
      },
    );

    test(
      'is not signed again and again: two requests, then the error',
      () async {
        final key = await SigningKey.fromSeed(fromHex(seed)!);
        final script = Script(
          (r, i) => i == 0
              ? doc(example('handshake'))
              : problem(401, 'signature_replayed'),
        );
        final client = Client(url, script, options())..setToken('et_abc', key);
        await expectLater(
          client.changes(),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.signatureReplayed,
            ),
          ),
        );
        expect(script.sent, hasLength(3));
        final nonces = script.sent
            .skip(1)
            .map((r) => r.headers['Signature-Input'])
            .toSet();
        expect(
          nonces,
          hasLength(1),
          reason: 'the entropy is fixed by the test',
        );
      },
    );
  });

  group('the library', () {
    test('asks for what it is given, encoded', () async {
      final script = Script(route);
      final client = Client(url, script, options());
      await client.apps(
        const AppsOptions(
          platform: 'android',
          pageSize: 5,
          cursor: 'c_1',
          kind: 'update',
          q: 'frost & co',
          sort: 'added',
        ),
      );
      expect(
        Uri.parse(script.sent.last.url).query,
        'platform=android&page_size=5&cursor=c_1&type=update&q=frost%20%26%20co&sort=added',
      );
      await expectLater(
        client.apps(const AppsOptions(sort: 'size')),
        throwsA(isA<DocumentException>()),
      );
    });

    test('titles are asked for 1 to 100 ids, none with a comma', () async {
      final client = Client(url, Script(route), options());
      for (final ids in [
        <String>[],
        List<String>.generate(101, (i) => 'id$i'),
        ['a,b'],
        [''],
        ['a\nb'],
      ]) {
        await expectLater(
          client.titles(ids),
          throwsA(isA<DocumentException>()),
          reason: '$ids',
        );
      }
      await expectLater(
        client.title('has/slash'),
        throwsA(isA<ProblemException>()),
        reason: 'the id is encoded, and the route does not exist',
      );
    });

    test('lists every page, and stops a server that loops', () async {
      var pages = 0;
      final script = Script((r, i) {
        if (i == 0) {
          return doc(example('handshake'));
        }
        pages++;
        final page = example('apps');
        page['next'] = pages < 3 ? 'c_$pages' : null;
        return doc(page);
      });
      final client = Client(url, script, options());
      final all = await client.allApps();
      expect(all, hasLength(3 * (example('apps')['items']! as List).length));

      final loop = Client(
        url,
        Script((r, i) {
          if (i == 0) {
            return doc(example('handshake'));
          }
          return doc(example('apps')..['next'] = 'c_same');
        }),
        options(),
      );
      await expectLater(
        loop.allApps(),
        throwsA(isA<UnexpectedResponseException>()),
      );
    });

    test('has shelves, and titles, and what changed in them', () async {
      final script = Script(
        (r, i) => switch (Uri.parse(r.url).path) {
          '/.well-known/lantern' => doc(example('handshake')),
          '/api/lantern/v1/sections' => doc(example('sections')),
          '/api/lantern/v1/titles/changes' => doc(example('title-changes')),
          '/api/lantern/v1/titles' => doc(example('titles')),
          _ => problem(404, 'not_found'),
        },
      );
      final client = Client(url, script, options());
      expect((await client.sections()).sections, isNotEmpty);
      expect((await client.titleChanges(since: 't_1')).since, isNotEmpty);
      final titles = await client.titles(['0100ABCD00010000']);
      expect(titles.titles, isNotEmpty);
      expect(Uri.parse(script.sent.last.url).query, 'ids=0100ABCD00010000');
    });

    test('says what is missing', () async {
      final script = Script(
        (r, i) => i == 0 ? doc(example('handshake')) : doc(example('apps')),
      );
      final client = Client(url, script, options());
      await client.missing(
        [('0100ABCD00010000', 0)],
        ['update', 'dlc', 'update'],
        const MissingOptions(formats: ['nsp']),
      );
      final request = script.sent.last;
      expect(request.method, 'POST');
      expect(request.headers['Content-Type'], 'application/json');
      expect(jsonDecode(utf8.decode(request.body)), {
        'schema': 1,
        'installed': [
          {'app_id': '0100ABCD00010000', 'version_code': 0},
        ],
        'want': ['update', 'dlc'],
        'formats': ['nsp'],
      });
      for (final want in [
        <String>[],
        ['everything'],
      ]) {
        await expectLater(
          client.missing([], want),
          throwsA(isA<DocumentException>()),
        );
      }
      await expectLater(
        Client(url, script, options(platform: null)).missing([], ['base']),
        throwsA(isA<DocumentException>()),
        reason: 'no platform, none asked for',
      );
    });
  });

  group('a download', () {
    final data = Uint8List.fromList(
      List<int>.generate(1000, (i) => i * 7 % 251),
    );
    final expected = Expected(sha256: sha256Hex(data), size: data.length);

    Client serve(Response Function(Request, int) answer, [Script? into]) =>
        Client(url, into ?? Script(answer), options());

    Response file(List<int> bytes, {int status = 200, Headers? headers}) =>
        Response.bytes(
          status,
          (headers ?? Headers())
            ..set('Repr-Digest', formatDigest(expected.sha256) ?? ''),
          bytes,
        );

    test('is kept once its size and SHA-256 are right', () async {
      final sink = MemorySink();
      await serve((_, _) => file(data)).download('/files/a', sink, expected);
      expect(sink.bytes, data);
      expect(sink.committed, isTrue);
    });

    test('is refused, and nothing kept, when the bytes are other', () async {
      final wrong = Uint8List.fromList(data)..[10] ^= 1;
      final sink = MemorySink();
      await expectLater(
        serve((_, _) => file(wrong)).download('/files/a', sink, expected),
        throwsA(isA<IntegrityException>()),
      );
      expect(sink.bytes, isEmpty);
      expect(sink.committed, isFalse);
    });

    test('is refused as it arrives when there is too much of it', () async {
      final sink = MemorySink();
      final long = Uint8List.fromList([...data, 1]);
      await expectLater(
        serve((_, _) => file(long)).download('/files/a', sink, expected),
        throwsA(isA<IntegrityException>()),
      );
      expect(sink.bytes, isEmpty);
    });

    test('is resumed with a Range from what was kept', () async {
      final sink = MemorySink();
      var first = true;
      final script = Script((request, _) {
        if (first) {
          first = false;
          return Response(
            status: 200,
            headers: Headers.of({
              'Repr-Digest': formatDigest(expected.sha256) ?? '',
            }),
            body: Stream<List<int>>.fromIterable([
              data.sublist(0, 400),
            ]).concatenateError(const SocketException('cut')),
          );
        }
        expect(request.headers['Range'], 'bytes=400-');
        return file(
          data.sublist(400),
          status: 206,
          headers: Headers.of({'Content-Range': 'bytes 400-999/1000'}),
        );
      });
      final client = serve((_, _) => file(data), script);
      await expectLater(
        client.download('/files/a', sink, expected),
        throwsA(isA<TransportException>()),
      );
      expect(sink.bytes, hasLength(400), reason: 'kept for the next try');
      await client.download('/files/a', sink, expected);
      expect(sink.bytes, data);
      expect(sink.committed, isTrue);
    });

    test('refuses a 206 that starts elsewhere', () async {
      final sink = MemorySink();
      await sink.append(data.sublist(0, 100));
      final client = serve(
        (_, _) => file(
          data.sublist(50),
          status: 206,
          headers: Headers.of({'Content-Range': 'bytes 50-999/1000'}),
        ),
      );
      await expectLater(
        client.download('/files/a', sink, expected),
        throwsA(isA<UnexpectedResponseException>()),
      );
      expect(sink.bytes, isEmpty);
    });

    test('starts again when the server answers 200 to a Range', () async {
      final sink = MemorySink();
      await sink.append(data.sublist(0, 100));
      await serve((_, _) => file(data)).download('/files/a', sink, expected);
      expect(sink.bytes, data);
    });

    test('starts again from nothing after a 416', () async {
      final sink = MemorySink();
      await sink.append(data.sublist(0, 100));
      final client = serve(
        (r, i) => i == 0 ? file(const [], status: 416) : file(data),
      );
      await client.download('/files/a', sink, expected);
      expect(sink.bytes, data);
    });

    test('sends the token to the server alone', () async {
      final script = Script((_, _) => file(data));
      final client = Client(url, script, options())..setToken('et_abc');
      await client.download('/files/a', MemorySink(), expected);
      await client.download(
        'https://mirror.example.net/f',
        MemorySink(),
        expected,
      );
      expect(script.sent[0].headers['Authorization'], 'Bearer et_abc');
      expect(script.sent[1].headers['Authorization'], isNull);
      expect(script.sent[1].headers['Signature'], isNull);
    });

    test('is never over plain HTTP, off the loopback', () async {
      final client = serve((_, _) => file(data));
      await expectLater(
        client.download('http://mirror.example.net/f', MemorySink(), expected),
        throwsA(isA<InsecureTransportException>()),
      );
    });

    test('of an app is the file its document names, on the server', () async {
      final app = App.fromJson(
        (example('apps')['items']! as List<Object?>).first,
      );
      final script = Script((_, _) => file(Uint8List(0)));
      final client = Client(url, script, options());
      await expectLater(
        client.downloadApp(app, MemorySink()),
        throwsA(isA<LanternException>()),
        reason: 'the bytes are not the document\'s',
      );
      expect(Uri.parse(script.sent.first.url).host, 'shelf.example.org');
    });
  });
}

extension on Stream<List<int>> {
  /// This stream, then [error].
  Stream<List<int>> concatenateError(Object error) async* {
    yield* this;
    throw error;
  }
}
