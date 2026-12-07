// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What the server adds past the library (SPEC.md § 18 to § 22): the long poll
// and the stream of events, sync, grants and chunk indexes, and the coding of
// answers (br, zstd, gzip), over a real socket.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/server.dart';
import 'package:libcompress/libcompress.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show list, map, tokenOf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String wish = 'switch/0100AB1200010000';

Map<String, String> auth(String token) => {'Authorization': 'Bearer $token'};

Future<Running> serving({EventOptions events = const EventOptions()}) => start(
  pairs: true,
  backups: true,
  events: events,
  sync: true,
  peers: const PeersOptions(),
);

/// The lines an event stream says, until [stop] says so.
Future<List<String>> stream(
  Running running,
  String token,
  bool Function(List<String>) stop, {
  String? last,
}) async {
  final client = HttpClient();
  try {
    final request = await client.getUrl(
      Uri.parse('${running.url}${api.substring(1)}/events'),
    );
    auth(token).forEach(request.headers.set);
    if (last != null) {
      request.headers.set('Last-Event-ID', last);
    }
    final response = await request.close();
    expect(response.statusCode, 200);
    expect(response.headers.contentType?.mimeType, 'text/event-stream');
    final lines = <String>[];
    final done = Completer<void>();
    final subscription = response
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          lines.add(line);
          if (!done.isCompleted && stop(lines)) {
            done.complete();
          }
        });
    await done.future.timeout(const Duration(seconds: 10));
    await subscription.cancel();
    return lines;
  } finally {
    client.close(force: true);
  }
}

void main() {
  group('events', () {
    test('the long poll hands over an event after its token', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      final first = await raw(
        running,
        'GET',
        '$api/changes?since=&wait=0',
        headers: auth(token),
      );
      // A token that was never given is refused
      expect(first.status, 400, reason: first.text);
      final start = await raw(
        running,
        'GET',
        '$api/changes',
        headers: auth(token),
      );
      expect(start.status, 200, reason: start.text);
      final since = start.json['since']! as String;
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final poll = await raw(
        running,
        'GET',
        '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=5',
        headers: auth(token),
      );
      expect(poll.status, 200, reason: poll.text);
      final events = list(poll.json['events']);
      expect(events.map((e) => map(e)['event']), ['save']);
      expect(poll.headers['cache-control'], 'no-store');
      expect(poll.headers['etag'], isNull);
    });

    test('an event is seen by a scope that may read it only', () async {
      final running = await serving();
      addTearDown(running.stop);
      final reader = tokenOf(running, 'reader', ['library', 'events']);
      final since =
          (await raw(
                running,
                'GET',
                '$api/changes',
                headers: auth(reader),
              )).json['since']!
              as String;
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final poll = await raw(
        running,
        'GET',
        '$api/changes?since=${Uri.encodeQueryComponent(since)}&wait=0',
        headers: auth(reader),
      );
      expect(poll.status, 200, reason: poll.text);
      expect(list(poll.json['events']), isEmpty);
    });

    test(
      'the stream says ready, then what comes, and frees its slot',
      () async {
        final running = await serving(events: const EventOptions(streams: 1));
        addTearDown(running.stop);
        final token = tokenOf(running, 'watcher', [
          'library',
          'events',
          'saves',
        ]);
        final pending = stream(
          running,
          token,
          (lines) => lines.contains('event: save'),
        );
        await Future<void>.delayed(const Duration(milliseconds: 300));
        running.server.emit('save', {'title_id': '0100AB1200010000'});
        final lines = await pending;
        expect(lines.first, startsWith('retry: '));
        expect(lines, contains('event: ready'));
        expect(lines.where((l) => l.startsWith('id: ')), hasLength(2));
        // Closed by the client, the stream gives its slot back: another opens
        final again = await stream(
          running,
          token,
          (lines) => lines.contains('event: ready'),
        );
        expect(again, contains('event: ready'));
      },
    );

    test('too many streams at once is 429', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      final open = await client.getUrl(
        Uri.parse('${running.url}${api.substring(1)}/events'),
      );
      auth(token).forEach(open.headers.set);
      final first = await open.close();
      expect(first.statusCode, 200);
      final second = await raw(
        running,
        'GET',
        '$api/events',
        headers: auth(token),
      );
      expect(second.status, 429);
      expect(second.headers['retry-after'], isNotNull);
    });

    test('a waiting long poll holds a slot, as many as a stream\'s', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      final start = await raw(
        running,
        'GET',
        '$api/changes',
        headers: auth(token),
      );
      final since = Uri.encodeQueryComponent(start.json['since']! as String);
      final waiting = raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=30',
        headers: auth(token),
      );
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // The poll holds the token's slot: a second poll is 429 with a Retry-After
      final second = await raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=0',
        headers: auth(token),
      );
      expect(second.status, 429);
      expect(second.headers['retry-after'], isNotNull);
      expect(second.json['code'], 'slow_down');
      // The streams are counted apart
      final opened = await stream(
        running,
        token,
        (lines) => lines.contains('event: ready'),
      );
      expect(opened, contains('event: ready'));
      // The event ends the wait, and the slot is free again
      running.server.emit('save', {'title_id': '0100AB1200010000'});
      final answered = await waiting;
      expect(answered.status, 200, reason: answered.text);
      expect(list(answered.json['events']), hasLength(1));
      final free = await raw(
        running,
        'GET',
        '$api/changes?since=$since&wait=0',
        headers: auth(token),
      );
      expect(free.status, 200, reason: free.text);
    });

    test('a stream whose caller never reads gives its slot back', () async {
      final running = await serving(events: const EventOptions(streams: 1));
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events', 'saves']);
      // A caller that asks for the stream, then reads nothing
      final socket = await Socket.connect('127.0.0.1', running.http.port);
      addTearDown(socket.destroy);
      socket.write(
        'GET $api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n'
        'Authorization: Bearer $token\r\n\r\n',
      );
      await socket.flush();
      await Future<void>.delayed(const Duration(milliseconds: 300));
      // Far more than the sockets hold: the rest piles up in the stream
      final fat = 'x' * 60000;
      for (var i = 0; i < 400; i++) {
        running.server.emit('save', {
          'title_id': '0100AB1200010000',
          'pad': fat,
        });
      }
      var freed = false;
      final client = HttpClient();
      addTearDown(() => client.close(force: true));
      for (var i = 0; i < 50 && !freed; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
        final request = await client.getUrl(
          Uri.parse('${running.url}${api.substring(1)}/events'),
        );
        auth(token).forEach(request.headers.set);
        final response = await request.close();
        freed = response.statusCode == 200;
        if (!freed) {
          await response.drain<void>();
        }
      }
      expect(freed, isTrue, reason: 'the slot of a caller that cannot keep up');
    });

    test('an id that was never given is 400', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'watcher', ['library', 'events']);
      final bad = await raw(
        running,
        'GET',
        '$api/events?since=nonsense',
        headers: auth(token),
      );
      expect(bad.status, 400);
    });
  });

  group('sync', () {
    Future<String> generation(Running running, String token) async {
      final a = await raw(running, 'GET', '$api/sync', headers: auth(token));
      expect(a.status, 200, reason: a.text);
      return a.json['generation']! as String;
    }

    Future<Raw> put(
      Running running,
      String token,
      String generation,
      List<Map<String, Object?>> items, {
      Map<String, String> extra = const {},
    }) => raw(
      running,
      'PATCH',
      '$api/sync/wishes',
      headers: {...auth(token), ...extra},
      json: {'schema': 1, 'generation': generation, 'items': items},
    );

    Map<String, Object?> item(String updated, {bool gone = false}) => {
      'key': wish,
      if (!gone)
        'value': {'platform': 'switch', 'title_id': '0100AB1200010000'},
      if (gone) 'deleted': true,
      'updated': updated,
    };

    test('an item is merged, read back, and a deletion is kept', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final written = await put(running, token, gen, [
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(written.status, 200, reason: written.text);
      expect(list(written.json['items']), hasLength(1));
      // An older write is no change: the newer item stays
      final older = await put(running, token, gen, [
        item('2026-10-30T08:00:00.000Z', gone: true),
      ]);
      expect(older.status, 200, reason: older.text);
      expect(map(list(older.json['items']).single)['deleted'], isNull);
      final read = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(list(read.json['items']), hasLength(1));
      // A newer deletion replaces it, and is read from a revision
      final gone = await put(running, token, gen, [
        item('2026-10-30T10:00:00.000Z', gone: true),
      ]);
      expect(map(list(gone.json['items']).single)['deleted'], true);
      final since = await raw(
        running,
        'GET',
        '$api/sync/wishes?since=1',
        headers: auth(token),
      );
      expect(map(list(since.json['items']).single)['deleted'], true);
      final whole = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(list(whole.json['items']), isEmpty);
    });

    test('a deletion is kept 30 days, then a read from before it is 410 '
        '(L-20.5-2, X8)', () async {
      var now = 1800000000;
      final running = await start(
        pairs: true,
        backups: true,
        sync: true,
        clock: () => now,
      );
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final stamp = DateTime.fromMillisecondsSinceEpoch(
        now * 1000,
        isUtc: true,
      ).toIso8601String();
      await put(running, token, gen, [item(stamp)]);
      final gone = await put(running, token, gen, [
        item(
          DateTime.fromMillisecondsSinceEpoch(
            now * 1000 + 1000,
            isUtc: true,
          ).toIso8601String(),
          gone: true,
        ),
      ]);
      expect(gone.status, 200, reason: gone.text);
      Future<Raw> since(int rev) => raw(
        running,
        'GET',
        '$api/sync/wishes?since=$rev',
        headers: auth(token),
      );
      // 29 days on: the deletion is still told
      now += 29 * 86400;
      final kept = await since(1);
      expect(kept.status, 200, reason: kept.text);
      expect(map(list(kept.json['items']).single)['deleted'], true);
      // 31 days on: it is gone, and a device that missed it reads whole
      now += 2 * 86400;
      final late = await since(1);
      expect(late.status, 410, reason: late.text);
      expect(late.json['code'], 'gone');
      final whole = await raw(
        running,
        'GET',
        '$api/sync/wishes',
        headers: auth(token),
      );
      expect(whole.status, 200);
      expect(list(whole.json['items']), isEmpty);
    });

    test('another generation is 409, a stale If-Match 412', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final other = await put(running, token, 'g_other', [
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(other.status, 409);
      final stale = await put(
        running,
        token,
        gen,
        [item('2026-10-30T09:00:00.000Z')],
        extra: {'If-Match': '"$gen-7"'},
      );
      expect(stale.status, 412);
    });

    test(
      'a reader may not write, and erasing changes the generation',
      () async {
        final running = await serving();
        addTearDown(running.stop);
        final reader = tokenOf(running, 'reader', ['sync.read']);
        final gen = await generation(running, reader);
        final refused = await put(running, reader, gen, [
          item('2026-10-30T09:00:00.000Z'),
        ]);
        expect(refused.status, 403);
        final writer = tokenOf(running, 'writer', ['sync.read', 'sync.write']);
        final erased = await raw(
          running,
          'DELETE',
          '$api/sync',
          headers: auth(writer),
        );
        expect(erased.status, 204);
        expect(await generation(running, writer), isNot(gen));
      },
    );

    test('a write that says the same thing twice is 400', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'phone', ['sync.read', 'sync.write']);
      final gen = await generation(running, token);
      final twice = await put(running, token, gen, [
        item('2026-10-30T09:00:00.000Z'),
        item('2026-10-30T09:00:00.000Z'),
      ]);
      expect(twice.status, 400);
    });
  });

  group('the handshake, grants and chunks', () {
    test(
      'it offers events, sync, peers and deltas, with their limits',
      () async {
        final running = await serving();
        addTearDown(running.stop);
        final token = tokenOf(running, 'all', [
          'library',
          'events',
          'sync.read',
        ]);
        final hello = (await raw(
          running,
          'GET',
          '/.well-known/lantern',
          headers: auth(token),
        )).json;
        final features = map(hello['features']);
        for (final f in ['events', 'sync', 'peers', 'deltas']) {
          expect(features[f], 1, reason: f);
        }
        final limits = map(hello['limits']);
        expect(limits['heartbeat'], 15);
        expect(limits['event_streams'], 2);
        expect(limits['wait'], 60);
        expect(map(hello['peers'])['key'], isNotNull);
      },
    );

    test('a chunk index is immutable and a grant is not cached', () async {
      final running = await serving();
      addTearDown(running.stop);
      final token = tokenOf(running, 'reader', ['library']);
      final apps = await raw(
        running,
        'GET',
        '$api/apps?platform=switch',
        headers: auth(token),
      );
      final app = list(
        apps.json['items'],
      ).map(map).firstWhere((a) => a['chunks'] != null);
      final ref = map(app['chunks']);
      final url = (ref['url']! as String).replaceFirst(
        RegExp(r'^https?://[^/]+'),
        '',
      );
      final index = await raw(running, 'GET', url, headers: auth(token));
      expect(index.status, 200, reason: index.text);
      expect(index.body.length, ref['size']);
      expect(index.headers['cache-control'], contains('immutable'));
      final grant = await raw(
        running,
        'GET',
        '$api/grants/sha256/${app['sha256']}',
        headers: auth(token),
      );
      expect(grant.status, 200, reason: grant.text);
      expect(grant.headers['cache-control'], contains('no-store'));
    });
  });

  group('compression', () {
    final decoders = <String, List<int> Function(Uint8List)>{
      'br': (b) => BrotliCodec(maxSize: null).decompress(b),
      'zstd': (b) => ZstdCodec(maxSize: null).decompress(b),
      'gzip': gzip.decode,
    };
    for (final coding in decoders.keys) {
      test(
        '$coding is used, tagged, and decodes to the same document',
        () async {
          final running = await serving();
          addTearDown(running.stop);
          final token = tokenOf(running, 'reader', ['library']);
          final path = '$api/apps';
          final plain = await raw(running, 'GET', path, headers: auth(token));
          final coded = await raw(
            running,
            'GET',
            path,
            headers: {...auth(token), 'Accept-Encoding': coding},
          );
          expect(coded.status, 200);
          expect(coded.headers['content-encoding'], coding);
          expect(coded.headers['vary'], contains('Accept-Encoding'));
          expect(coded.headers['etag'], endsWith('-$coding"'));
          expect(coded.headers['etag'], isNot(plain.headers['etag']));
          expect(coded.body.length, lessThan(plain.body.length));
          expect(utf8.decode(decoders[coding]!(coded.body)), plain.text);
        },
      );
    }
  });
}
