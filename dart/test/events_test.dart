// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Events (SPEC.md § 18): the stream's parser and its bounds, the rules for
// reading an event, the waits between connections, and the client's stream
// over a scripted transport.

import 'dart:async';
import 'dart:convert';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/scripted.dart';

List<RawEvent> feedAll(SseParser parser, String text) =>
    parser.feed(utf8.encode(text));

void main() {
  group('the stream parser', () {
    test('reads events whatever ends the lines', () {
      for (final eol in ['\n', '\r', '\r\n']) {
        final parser = SseParser();
        final events = feedAll(
          parser,
          'id: e_1${eol}event: ready${eol}data: {"schema":1}$eol$eol'
          ': a comment$eol$eol'
          'data: one${eol}data: two$eol$eol',
        );
        expect(events, [
          const RawEvent('ready', '{"schema":1}', 'e_1'),
          const RawEvent('message', 'one\ntwo', 'e_1'),
        ], reason: 'eol ${jsonEncode(eol)}');
        expect(parser.seen, greaterThanOrEqualTo(7));
      }
    });

    test('reads a stream cut anywhere, byte by byte', () {
      final parser = SseParser();
      final bytes = utf8.encode(
        '\u{feff}retry: 2500\r\nid: e_9\r\nevent: save\r\n'
        'data: {"schema":1,"é":"ü"}\r\n\r\n',
      );
      final out = <RawEvent>[];
      for (final byte in bytes) {
        out.addAll(parser.feed([byte]));
      }
      expect(out, [const RawEvent('save', '{"schema":1,"é":"ü"}', 'e_9')]);
      expect(parser.retry, 2500);
      expect(parser.lastId, 'e_9');
    });

    test('takes the fields as the standard says', () {
      final parser = SseParser();
      feedAll(parser, 'retry: 12x\nretry: 1000\nid: a\u0000b\nid: ok\n');
      expect(parser.retry, 1000);
      expect(parser.lastId, 'ok');
      feedAll(parser, 'id\n');
      expect(parser.lastId, isNull);
      // a name without a colon is a field of no value; one it does not know is
      // ignored; an event with no data is nothing
      expect(feedAll(parser, 'data\nunknown: 1\n\nevent: x\n\n'), [
        const RawEvent('message', '', null),
      ]);
    });

    test('refuses a line above its bound, and stays refused', () {
      final parser = SseParser();
      final line = 'data: ${'x' * eventLineLimit}\n';
      expect(() => feedAll(parser, line), throwsA(isA<DocumentException>()));
      expect(parser.failed, isTrue);
      // the error is kept for every later call
      expect(
        () => feedAll(parser, 'data: x\n\n'),
        throwsA(isA<DocumentException>()),
      );
      expect(
        () => feedAll(parser, 'data: x\n\n'),
        throwsA(isA<DocumentException>()),
      );
    });

    test('refuses an event whose data is above its bound', () {
      final parser = SseParser();
      final one = 'data: ${'x' * 2000}\n';
      expect(
        () => feedAll(parser, '$one$one$one\n'),
        throwsA(isA<DocumentException>()),
      );
    });

    test('gives the events before a broken line, then the error', () {
      final parser = SseParser();
      final events = parser.feed([
        ...utf8.encode('event: ready\ndata: {"schema":1}\n\n'),
        ...utf8.encode('data: '),
        0xff,
        0x0a,
      ]);
      expect(events.map((e) => e.event), ['ready']);
      expect(parser.failed, isTrue);
      expect(parser.takeError(), isA<DocumentException>());
      expect(parser.failed, isFalse);
    });

    test('measures data in bytes, not in characters', () {
      final parser = SseParser(lineLimit: 100, dataLimit: 10);
      expect(
        () => feedAll(parser, 'data: ${'é' * 6}\n'),
        throwsA(isA<DocumentException>()),
      );
    });
  });

  group('reading an event (SPEC.md § 18.1)', () {
    test('keeps its id, its type and every field of its data', () {
      final event = readEvent(
        const RawEvent(
          'request',
          '{"schema":1,"id":"r_1","status":"open","x-future":[1]}',
          'e_4',
        ),
      );
      expect(event?.id, 'e_4');
      expect(event?.event, 'request');
      expect(event?.data['status'], 'open');
      expect(event?.data['x-future'], [1]);
    });

    test('skips what it does not know', () {
      for (final raw in [
        const RawEvent('weather', '{"schema":1}', null),
        const RawEvent('message', '{"schema":1}', null),
        const RawEvent('save', '{"schema":2}', null),
        const RawEvent('save', '{"schema":0}', null),
        const RawEvent('save', '{"x":1}', null),
        const RawEvent('save', '[1]', null),
        const RawEvent('save', 'not json', null),
        const RawEvent('save', '{"schema":"1"}', null),
      ]) {
        expect(readEvent(raw), isNull, reason: raw.data);
      }
    });

    test('knows the events of this version', () {
      expect(knownEvents, [
        'ready',
        'library',
        'request',
        'pairing',
        'save',
        'sync',
        'shutdown',
      ]);
    });
  });

  group('the waits between connections', () {
    test('double while connecting fails, with jitter, up to five minutes', () {
      final backoff = Backoff();
      expect(backoff.next(1000, 1), 1.0, reason: 'the first wait: retry');
      expect(backoff.next(1000, 0), 2.0);
      expect(backoff.next(1000, 1), closeTo(4 * 1.25, 1e-9));
      for (var i = 0; i < 20; i++) {
        backoff.next(1000, 1);
      }
      expect(backoff.next(1000, 1), backoffLimit);
      backoff.reset();
      expect(backoff.next(1000, 1), 1.0);
    });

    test('never wait less than the server asked', () {
      final backoff = Backoff();
      expect(backoff.next(20000, 0), 20.0);
      expect(backoff.next(20000, double.nan), 40.0);
    });

    test('a stream may be silent twice its heartbeat, and a little more', () {
      expect(readTimeout(15), 35.0);
      expect(readTimeout(null), 125.0);
      expect(readTimeout(0), 125.0);
      expect(readTimeout(-3), 125.0);
    });
  });

  group('the client\'s stream, over a scripted transport', () {
    Scripted server(
      Response Function(Request request, int attempt) stream, {
      Response Function(Request request)? other,
    }) {
      var attempts = 0;
      return Scripted((request, index) {
        final path = Uri.parse(request.url).path;
        if (path == '/.well-known/lantern') {
          return document(hello());
        }
        if (path == '/api/lantern/v1/events') {
          return stream(request, attempts++);
        }
        return other == null ? problemAnswer(404, 'not_found') : other(request);
      });
    }

    test(
      'resumes with Last-Event-ID after a cut, waiting the server\'s retry',
      () async {
        final script = server((request, attempt) {
          if (attempt == 0) {
            return eventStream([
              'retry: 1500\nid: e_1\nevent: ready\ndata: {"schema":1}\n\n',
              'id: e_2\nevent: library\ndata: {"schema":1,"added":2}\n\n',
              ': a heartbeat\n\n',
              'id: e_3\nevent: wea',
            ]);
          }
          return eventStream([
            'id: e_4\nevent: save\ndata: {"schema":1}\n\n',
          ], hang: true);
        });
        final waits = <Duration>[];
        final client = Client(shelf, script, options());
        final stream = client.events(
          EventsOptions(sleep: (d) async => waits.add(d)),
        );
        final got = await stream.events
            .take(3)
            .map((e) => '${e.event}:${e.id}')
            .toList();
        expect(got, ['ready:e_1', 'library:e_2', 'save:e_4']);
        expect(stream.lastId, 'e_4');
        expect(stream.retry, 1500);
        await stream.close();
        final streams = script.sent
            .where((r) => r.url.contains('/events'))
            .toList();
        expect(streams, hasLength(2));
        expect(streams[0].headers['Last-Event-ID'], isNull);
        expect(
          streams[1].headers['Last-Event-ID'],
          'e_2',
          reason: 'the last event dispatched, not the half of one',
        );
        expect(streams[0].headers['Accept'], 'text/event-stream');
        expect(waits, hasLength(1));
        expect(waits.single, const Duration(milliseconds: 1500));
        // the first wait after a cut is the retry; the `ready` of the first
        // stream began it
      },
    );

    test(
      'does not connect before it is listened to, and ends when closed',
      () async {
        final script = server(
          (request, attempt) => eventStream([], hang: true),
        );
        final client = Client(shelf, script, options());
        final stream = client.events();
        await Future<void>.delayed(const Duration(milliseconds: 20));
        expect(script.sent, isEmpty);
        final done = stream.events.toList();
        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(script.paths, contains('/api/lantern/v1/events'));
        await stream.close();
        expect(await done, isEmpty);
        expect(stream.closed, isTrue);
      },
    );

    test('ends at a cut when it does not reconnect', () async {
      final script = server(
        (request, attempt) =>
            eventStream(['id: e_1\nevent: ready\ndata: {"schema":1}\n\n']),
      );
      final client = Client(shelf, script, options());
      final stream = client.events(const EventsOptions(reconnect: false));
      final got = await stream.events.map((e) => e.event).toList();
      expect(got, ['ready']);
      expect(script.sent.where((r) => r.url.contains('/events')), hasLength(1));
    });

    test('leaves at shutdown, and waits the server\'s retry', () async {
      final script = server((request, attempt) {
        if (attempt == 0) {
          return eventStream([
            'retry: 1000\nid: e_1\nevent: shutdown\n'
                'data: {"schema":1,"retry":30}\n\n'
                'id: e_2\nevent: library\ndata: {"schema":1}\n\n',
          ], hang: true);
        }
        return eventStream([
          'id: e_5\nevent: ready\ndata: {"schema":1}\n\n',
        ], hang: true);
      });
      final waits = <Duration>[];
      final client = Client(shelf, script, options());
      final stream = client.events(
        EventsOptions(sleep: (d) async => waits.add(d)),
      );
      final got = await stream.events.take(3).map((e) => e.event).toList();
      expect(got, ['shutdown', 'library', 'ready']);
      await stream.close();
      expect(waits.single, const Duration(seconds: 30));
    });

    test('waits out a 429, and starts again from now after a 410', () async {
      final script = server((request, attempt) {
        return switch (attempt) {
          0 => problemAnswer(429, 'slow_down', headers: {'Retry-After': '7'}),
          1 => eventStream(['id: e_1\nevent: ready\ndata: {"schema":1}\n\n']),
          2 => problemAnswer(410, 'gone'),
          _ => eventStream([
            'id: e_9\nevent: ready\ndata: {"schema":1}\n\n',
          ], hang: true),
        };
      });
      final waits = <Duration>[];
      final client = Client(shelf, script, options());
      final stream = client.events(
        EventsOptions(sleep: (d) async => waits.add(d)),
      );
      final seen = <Object>[];
      final done = Completer<void>();
      stream.events.listen((e) {
        seen.add(e.id ?? '');
        if (e.id == 'e_9') {
          done.complete();
        }
      }, onError: seen.add);
      await done.future;
      await stream.close();
      expect(waits.first, const Duration(seconds: 7));
      expect(seen, ['e_1', isA<ProblemException>(), 'e_9']);
      final ids = [
        for (final r in script.sent.where((r) => r.url.contains('/events')))
          r.headers['Last-Event-ID'],
      ];
      expect(ids, [null, null, 'e_1', null]);
    });

    test('gives a refusal it cannot mend, then ends', () async {
      final script = server(
        (request, attempt) => problemAnswer(403, 'forbidden'),
      );
      final client = Client(shelf, script, options());
      final stream = client.events();
      await expectLater(
        stream.events,
        emitsInOrder([emitsError(isA<ProblemException>()), emitsDone]),
      );
    });

    test('refuses an answer that is not an event stream', () async {
      final script = server((request, attempt) => document({'schema': 1}));
      final client = Client(shelf, script, options());
      await expectLater(
        client.events().events,
        emitsInOrder([
          emitsError(isA<UnexpectedResponseException>()),
          emitsDone,
        ]),
      );
    });

    test(
      'refuses a stream that breaks a bound of § 13, after what came before',
      () async {
        final script = server(
          (request, attempt) => eventStream([
            'id: e_1\nevent: ready\ndata: {"schema":1}\n\n',
            'id: e_2\nevent: library\ndata: ${'x' * 9000}\n\n',
          ]),
        );
        final client = Client(shelf, script, options());
        await expectLater(
          client.events().events,
          emitsInOrder([
            emits(isA<ServerEvent>().having((e) => e.event, 'event', 'ready')),
            emitsError(isA<DocumentException>()),
            emitsDone,
          ]),
        );
      },
    );

    test(
      'asks the platform, and refuses a Last-Event-ID that is no token',
      () async {
        final script = server(
          (request, attempt) => eventStream([], hang: true),
        );
        final client = Client(shelf, script, options());
        final stream = client.events(
          const EventsOptions(platform: 'switch', since: 'c_abc'),
        );
        final sub = stream.events.listen((_) {});
        await Future<void>.delayed(const Duration(milliseconds: 50));
        final request = script.sent.firstWhere(
          (r) => r.url.contains('/events'),
        );
        expect(Uri.parse(request.url).queryParameters['platform'], 'switch');
        expect(request.headers['Last-Event-ID'], 'c_abc');
        await sub.cancel();
        expect(stream.closed, isTrue);
        final bad = client.events(const EventsOptions(since: 'a\nb'));
        await expectLater(
          bad.events,
          emitsInOrder([emitsError(isA<DocumentException>()), emitsDone]),
        );
      },
    );
  });

  group('the long poll', () {
    Map<String, Object?> changes() => {
      'schema': 1,
      'added': <Object?>[],
      'removed': <Object?>[],
      'since': 'c_next',
      'events': [
        {
          'id': 'e_1',
          'event': 'ready',
          'data': {'schema': 1},
        },
        {
          'id': 'e_2',
          'event': 'request',
          'data': {'schema': 1, 'id': 'r_1', 'x-future': true},
        },
        {
          'id': 'e_3',
          'event': 'weather',
          'data': {'schema': 1},
        },
        {
          'id': 'e_4',
          'event': 'save',
          'data': {'schema': 2},
        },
        {
          'id': 'e_5',
          'event': 'shutdown',
          'data': {'schema': 1},
        },
        {
          'id': 'e_6',
          'event': 'sync',
          'data': {'schema': 1},
        },
      ],
    };

    test('gives the events by the rules of § 18.1, and the token', () async {
      final script = Scripted((request, index) {
        final path = Uri.parse(request.url).path;
        return path == '/.well-known/lantern'
            ? document(hello())
            : document(changes());
      });
      final client = Client(shelf, script, options());
      final (events, token) = await client.pollEvents('c_prev', 90);
      expect(events.map((e) => e.id), ['e_2', 'e_6']);
      expect(events.first.data['x-future'], isTrue);
      expect(token, 'c_next');
      final query = Uri.parse(script.sent.last.url).queryParameters;
      expect(query['since'], 'c_prev');
      expect(query['wait'], '60', reason: 'lowered to limits.wait');
    });

    test('refuses a since that is no token', () async {
      final client = Client(
        shelf,
        Scripted((_, _) => document(hello())),
        options(),
      );
      await expectLater(
        client.waitChanges('', 5),
        throwsA(isA<DocumentException>()),
      );
    });
  });
}
