// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client against the scenarios of python/tools/hostile_server.py that are
// about events, grants and mirrors (SPEC.md § 18, § 19): for each one, the
// client refuses what it must, and sends nothing it must not.

import 'dart:async';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

/// The scenarios this file covers.
const List<String> scenarios = [
  'forged-grant',
  'expired-grant',
  'oversized-event',
  'mirror-wrong-bytes',
  'mirror-url-injection',
  'file-url-injection',
  'public-peer',
];

Future<(Client, Hostile)> hostileClient(String name) async {
  final h = await Hostile.start(name);
  addTearDown(h.stop);
  final transport = IoTransport();
  addTearDown(() => transport.close(force: true));
  final client = Client(
    h.url,
    transport,
    const ClientOptions(platform: 'switch', base: '/api/lantern'),
  )..setToken(h.token);
  return (client, h);
}

void main() {
  group('a stream that says more than § 13 allows', () {
    test(
      'oversized-event: the event before it is given, then the stream is refused',
      () async {
        final (client, h) = await hostileClient('oversized-event');
        final stream = client.events();
        final seen = <String>[];
        final errors = <Object>[];
        final done = Completer<void>();
        stream.events.listen(
          (e) => seen.add(e.event),
          onError: errors.add,
          onDone: done.complete,
        );
        await done.future.timeout(const Duration(seconds: 30));
        expect(seen, ['ready'], reason: h.expect);
        expect(errors, hasLength(1));
        expect(errors.single, isA<DocumentException>());
        expect(
          stream.closed,
          isTrue,
          reason: 'a refused stream is not read again',
        );
        final streams = (await h.waitFor(
          2,
        )).where((r) => r.path.endsWith('/events'));
        expect(streams, hasLength(1), reason: 'and does not connect again');
      },
      skip: skipWithoutPython,
    );
  });

  group('a grant that does not hold', () {
    for (final name in ['forged-grant', 'expired-grant']) {
      test('$name: refused, whatever peers there are', () async {
        final (client, h) = await hostileClient(name);
        final app = (await client.allApps()).first;
        await expectLater(
          client.grant(app.sha256),
          throwsA(isA<UnexpectedResponseException>()),
          reason: h.expect,
        );
        // no peer is asked: the transport of the peers is never used
        final peers = _Silent();
        final sink = MemorySink();
        final from = await client.downloadAppVia(
          app,
          sink,
          Sources(
            peers: const [
              Peer(
                address: '127.0.0.1',
                port: 9,
                base: '/lantern',
                tls: false,
                uid: 'p',
                name: 'nobody',
                slots: 1,
                servers: [],
                url: 'http://127.0.0.1:9/lantern',
              ),
            ],
            peerTransport: peers,
          ),
        );
        expect(from, Source.server);
        expect(peers.calls, 0, reason: h.expect);
      }, skip: skipWithoutPython);
    }
  });

  group('a peer at a public address', () {
    test(
      'public-peer: no grant goes to it, the file comes from the server',
      () async {
        final (client, h) = await hostileClient('public-peer');
        final app = (await client.allApps()).first;
        final hello = await client.handshake();
        final peers = _Silent();
        final sink = MemorySink();
        final from = await client.downloadAppVia(
          app,
          sink,
          Sources(
            peers: [
              Peer(
                address: '203.0.113.9',
                port: 47116,
                base: '/lantern',
                tls: true,
                uid: 'p',
                name: "Noor's console",
                slots: 2,
                servers: [hello.uid],
                url: 'https://203.0.113.9:47116/lantern',
              ),
            ],
            peerTransport: peers,
          ),
        );
        expect(from, Source.server, reason: h.expect);
        expect(peers.calls, 0, reason: 'not a connection to a public address');
        expect(sha256Hex(sink.bytes), app.sha256);
      },
      skip: skipWithoutPython,
    );
  });

  group('a mirror that serves other bytes', () {
    test(
      'mirror-wrong-bytes: refused, the file comes from the server, the mirror sees no token',
      () async {
        final (client, h) = await hostileClient('mirror-wrong-bytes');
        final app = (await client.allApps()).single;
        expect(app.mirrors, hasLength(1));
        final mirrorTransport = IoTransport();
        addTearDown(() => mirrorTransport.close(force: true));
        final sink = MemorySink();
        final from = await client.downloadAppVia(
          app,
          sink,
          Sources(mirrorTransport: mirrorTransport),
        );
        expect(from, Source.server, reason: h.expect);
        expect(sink.committed, isTrue);
        expect(sha256Hex(sink.bytes), app.sha256);
        final seen = await h.waitFor(3);
        final mirror = seen.where((r) => r.path.startsWith('/mirror/'));
        expect(mirror, isNotEmpty, reason: 'the mirror was tried');
        for (final request in mirror) {
          expect(
            request.authorization,
            isNull,
            reason: 'no token goes to a mirror',
          );
        }
      },
      skip: skipWithoutPython,
    );
  });

  group('mirrors with a control character in the URL', () {
    test(
      'mirror-url-injection: passed by, no header smuggled, the file comes from the server',
      () async {
        final (client, h) = await hostileClient('mirror-url-injection');
        final app = (await client.allApps()).single;
        expect(app.mirrors, hasLength(3));
        final mirrorTransport = IoTransport();
        addTearDown(() => mirrorTransport.close(force: true));
        final sink = MemorySink();
        final from = await client.downloadAppVia(
          app,
          sink,
          Sources(mirrorTransport: mirrorTransport),
        );
        expect(from, Source.server, reason: h.expect);
        expect(sha256Hex(sink.bytes), app.sha256);
        final seen = await h.waitFor(3);
        expect(seen.any((r) => r.injected), isFalse);
      },
      skip: skipWithoutPython,
    );
  });

  group('file paths with a control character', () {
    test(
      'file-url-injection: refused before anything is sent, no header smuggled',
      () async {
        final (client, h) = await hostileClient('file-url-injection');
        final apps = await client.allApps();
        expect(apps, hasLength(5));
        for (final app in apps) {
          final sink = MemorySink();
          await expectLater(
            () async => client.downloadApp(app, sink),
            throwsA(isA<UnexpectedResponseException>()),
            reason: h.expect,
          );
        }
        final seen = await h.waitFor(2);
        expect(seen.any((r) => r.injected), isFalse);
        expect(
          seen.any((r) => r.path.codeUnits.any((c) => c <= 0x20 || c == 0x7f)),
          isFalse,
        );
      },
      skip: skipWithoutPython,
    );
  });
}

/// A transport that must not be used.
final class _Silent implements Transport {
  int calls = 0;

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    calls++;
    throw const TransportException('nobody listens here');
  }

  @override
  void pinSeen(String spki) {}
}
