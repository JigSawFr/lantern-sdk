// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What a hostile caller can make the server hold: a body declared far above
// the limit, a body that drips, a stream nobody reads; and what both adapters
// hand over (every value of a repeated header).

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';
import 'package:lantern_protocol/shelf.dart';
import 'package:shelf/shelf.dart' as shelf;
import 'package:test/test.dart';

import '../example/_demo_library.dart';

const String _missing = '$demoBase/v1/apps/missing';
const String _apps = '$demoBase/v1/apps';

Future<LanternServer> _server({
  Duration? bodyTimeout,
  Duration? bodyIdleTimeout,
  ErrorHook? onError,
  LanternLibrary? library,
}) async => LanternServer(
  library ?? await demoLibrary(),
  ServerOptions(
    uid: demoUid,
    name: 'Demo shelf',
    base: demoBase,
    bodyTimeout: bodyTimeout ?? const Duration(minutes: 5),
    bodyIdleTimeout: bodyIdleTimeout ?? const Duration(seconds: 30),
    onError: onError,
  ),
);

// A raw request on a socket, so that the test decides what is sent and when.
Future<(Socket, Stream<String>)> _open(HttpServer http) async {
  // Closed by the tests that open it (tearDown)
  // ignore: close_sinks
  final socket = await Socket.connect('127.0.0.1', http.port);
  final lines = socket.cast<List<int>>().transform(utf8.decoder);
  return (socket, lines);
}

void main() {
  group('a body the server will not take', () {
    test('declared above the limit is refused before a byte is read', () async {
      final server = await _server();
      final http = await serve(server);
      addTearDown(() => http.close(force: true));
      final (socket, answer) = await _open(http);
      addTearDown(socket.destroy);
      socket.write(
        'POST $_missing HTTP/1.1\r\nHost: x\r\n'
        'Content-Length: ${server.requestBodyLimit + 1}\r\n\r\n',
      );
      // no body follows: the server must not wait for one
      final text = await answer.first.timeout(const Duration(seconds: 5));
      expect(text, startsWith('HTTP/1.1 413'));
    });

    test('that drips is given up on with 408', () async {
      final server = await _server(
        bodyIdleTimeout: const Duration(milliseconds: 150),
      );
      final http = await serve(server);
      addTearDown(() => http.close(force: true));
      final (socket, answer) = await _open(http);
      addTearDown(socket.destroy);
      socket.write(
        'POST $_missing HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nab',
      );
      final text = await answer.first.timeout(const Duration(seconds: 5));
      expect(text, startsWith('HTTP/1.1 408'));
    });

    test('that goes on past the whole delay is given up on', () async {
      final server = await _server(
        bodyTimeout: const Duration(milliseconds: 400),
        bodyIdleTimeout: const Duration(seconds: 30),
      );
      final http = await serve(server);
      addTearDown(() => http.close(force: true));
      final (socket, answer) = await _open(http);
      addTearDown(socket.destroy);
      socket.write(
        'POST $_missing HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n',
      );
      // a byte now and then keeps the idle delay quiet, not the total one
      final ticker = Timer.periodic(
        const Duration(milliseconds: 100),
        (_) => socket.write('a'),
      );
      addTearDown(ticker.cancel);
      final text = await answer.first.timeout(const Duration(seconds: 5));
      expect(text, startsWith('HTTP/1.1 408'));
    });

    test('readLimited stops at one byte past the limit', () async {
      final got = await readLimited(
        Stream.fromIterable([Uint8List(6), Uint8List(6), Uint8List(6)]),
        10,
      );
      expect(got, hasLength(11));
    });

    test('readLimited drops a stream that falls silent', () async {
      final never = StreamController<List<int>>();
      addTearDown(never.close);
      await expectLater(
        readLimited(never.stream, 10, idle: const Duration(milliseconds: 50)),
        throwsA(isA<TimeoutException>()),
      );
    });
  });

  group('the adapters hand over every value of a repeated header', () {
    test('dart:io', () async {
      ServerRequest? seen;
      final server = await _server(
        library: _Failing(),
        onError: (request, error) => seen = request,
      );
      final http = await serve(server);
      addTearDown(() => http.close(force: true));
      final (socket, answer) = await _open(http);
      addTearDown(socket.destroy);
      socket.write(
        'GET $_apps HTTP/1.1\r\nHost: x\r\nX-Twice: one\r\nX-Twice: two\r\n\r\n',
      );
      await answer.first.timeout(const Duration(seconds: 5));
      final values = [
        for (final (name, value)
            in seen?.headers.entries ?? <(String, String)>[])
          if (name.toLowerCase() == 'x-twice') value,
      ];
      expect(values, ['one', 'two']);
    });

    test('shelf', () async {
      ServerRequest? seen;
      final server = await _server(
        library: _Failing(),
        onError: (request, error) => seen = request,
      );
      final handler = lanternHandler(server);
      await handler(
        shelf.Request(
          'GET',
          Uri.parse('http://x$_apps'),
          headers: {
            'x-twice': ['one', 'two'],
          },
        ),
      );
      final values = [
        for (final (name, value)
            in seen?.headers.entries ?? <(String, String)>[])
          if (name.toLowerCase() == 'x-twice') value,
      ];
      expect(values, ['one', 'two']);
    });

    test('shelf also refuses a body declared above the limit', () async {
      final server = await _server();
      final handler = lanternHandler(server);
      final reply = await handler(
        shelf.Request(
          'POST',
          Uri.parse('http://x$_missing'),
          headers: {'content-length': '${server.requestBodyLimit + 1}'},
          body: const Stream<List<int>>.empty(),
        ),
      );
      expect(reply.statusCode, 413);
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
