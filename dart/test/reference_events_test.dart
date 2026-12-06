// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Events, sync, grants and mirrors against the specification's reference
// server in its draft 0.5 mode (events beat every 5 seconds; lea holds the
// sync scopes; a reference peer holds the library's files and takes this
// server's grants).

import 'dart:async';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

Future<ServerEvent?> nextEvent(
  StreamIterator<ServerEvent> it, {
  int seconds = 8,
}) async {
  final more = await it.moveNext().timeout(
    Duration(seconds: seconds),
    onTimeout: () => false,
  );
  return more ? it.current : null;
}

void main() {
  late Served server;
  late IoTransport transport;
  late Client client;

  setUpAll(() async {
    server = await Served.start('typescript/test/fixtures/reference.py', [
      '--v05',
    ]);
    transport = IoTransport();
    client =
        Client(
          server.text('url'),
          transport,
          const ClientOptions(platform: 'switch'),
        )..setToken(
          server.text('lea_token'),
          await SigningKey.fromSeedBase64(server.text('lea_seed')),
        );
  });
  tearDownAll(() async {
    transport.close(force: true);
    await server.stop();
  });

  group('events (SPEC.md § 18)', () {
    test(
      'a request\'s event on the stream, again after Last-Event-ID, and in a long poll',
      () async {
        final hello = await client.handshake();
        expect(hello.features['events'], 1);
        expect(hello.limits?.heartbeat, 5);
        final stream = client.events();
        final it = StreamIterator(stream.events);
        final ready = await nextEvent(it);
        expect(ready?.event, 'ready');
        final request = await client.requestTitle('0100FFFF00090000');
        ServerEvent? seen;
        for (var i = 0; i < 5 && seen == null; i++) {
          final e = await nextEvent(it);
          if (e != null && e.event == 'request' && e.data['id'] == request.id) {
            seen = e;
          }
        }
        expect(seen, isNotNull, reason: 'the request\'s event on the stream');
        expect(seen?.data['status'], 'open');
        await it.cancel();
        expect(stream.closed, isTrue);

        final again = client.events(EventsOptions(since: ready?.id));
        final it2 = StreamIterator(again.events);
        expect((await nextEvent(it2))?.id, ready?.id);
        ServerEvent? replayed;
        for (var i = 0; i < 5 && replayed == null; i++) {
          final e = await nextEvent(it2);
          if (e?.id == seen?.id) {
            replayed = e;
          }
        }
        expect(replayed, isNotNull, reason: 'the event again, with its id');
        await it2.cancel();

        final (events, token) = await client.pollEvents(ready?.id ?? '', 5);
        expect(events.any((e) => e.id == seen?.id), isTrue);
        expect(token, isNotEmpty);
        await client.requestWithdraw(request.id);
      },
    );
  });

  group('sync (SPEC.md § 20)', () {
    test(
      'consent first; wishes written and read; If-Match; erased, then off',
      () async {
        final hello = await client.handshake();
        final state = SyncState.off(hello.uid, 'Lea');
        final syncer = client.syncer(state);
        await expectLater(
          syncer.pull('wishes'),
          throwsA(isA<ConsentRequiredException>()),
        );
        state.agree('wishes');
        final overview = await syncer.info();
        expect(overview.device, matches(RegExp(r'^d_[0-9a-f]{16}$')));
        await syncer.pull('wishes');
        final value = {
          'platform': 'switch',
          'title_id': '0100ABCD00010000',
          'name': 'Frostline Tales',
        };
        final written = await syncer.push('wishes', [
          syncValue(
            'switch/0100ABCD00010000',
            value,
            (client.now * 1000).round(),
          ),
        ]);
        expect(written.first.value, value);
        final pulled = await syncer.pull('wishes');
        expect(pulled.items, isNotEmpty);

        // another device of the same account
        final otherState = SyncState.off(hello.uid, 'Lea')..agree('wishes');
        final other =
            Client(
              server.text('url'),
              transport,
              const ClientOptions(platform: 'switch'),
            )..setToken(
              server.text('lea_token'),
              await SigningKey.fromSeedBase64(server.text('lea_seed')),
            );
        final otherSyncer = other.syncer(otherState);
        await otherSyncer.pull('wishes');
        await syncer.push('wishes', [
          syncValue('switch/0100EFEF00020000', {
            'platform': 'switch',
            'title_id': '0100EFEF00020000',
          }, (client.now * 1000).round()),
        ]);
        await expectLater(
          otherSyncer.push('wishes', [
            syncDeletion('switch/0100ABCD00010000', (other.now * 1000).round()),
          ], whole: true),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.preconditionFailed,
            ),
          ),
        );
        await expectLater(
          syncer.pull('installed'),
          throwsA(isA<ConsentRequiredException>()),
        );
        await otherSyncer.delete();
        await expectLater(
          syncer.pull('wishes'),
          throwsA(isA<GenerationChangedException>()),
        );
        expect(state.consent, isEmpty);
      },
    );
  });

  group('grants and the reference peer (SPEC.md § 19)', () {
    test(
      'a grant verified by peers.key, then the file from the peer, checked',
      () async {
        final hello = await client.handshake();
        final apps = await client.allApps();
        final app = apps.firstWhere((a) => a.size > 1000);
        final grant = await client.grant(app.sha256);
        expect(grantContents(grant.grant)?.uid, hello.uid);
        final url = Uri.parse(server.text('peer'));
        final peer = Peer(
          address: '127.0.0.1',
          port: url.port,
          base: url.path,
          tls: false,
          uid: server.text('peer_uid'),
          name: 'Lea\'s Switch',
          slots: 2,
          servers: [hello.uid],
          url: server.text('peer'),
        );
        final peerTransport = IoTransport();
        addTearDown(() => peerTransport.close(force: true));
        final sink = MemorySink();
        final from = await client.downloadAppVia(
          app,
          sink,
          Sources(peers: [peer], peerTransport: peerTransport),
        );
        expect(from, Source.peer);
        expect(sha256Hex(sink.bytes), app.sha256);
        await expectLater(
          client.grant('0' * 64),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.notFound,
            ),
          ),
        );
      },
    );
  });
}
