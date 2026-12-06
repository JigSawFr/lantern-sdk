// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A transport that answers each request with what a script says, for the tests
// of the client that need no network and no file.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

/// The base address of the scripted server.
const String shelf = 'https://shelf.example.org';

/// A document of the specification's examples.
Map<String, Object?> example(String name) {
  final file = File('../spec/examples/v1/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

/// JSON headers.
Headers jsonHeaders([Map<String, String> more = const {}]) =>
    Headers.of({'Content-Type': 'application/json', ...more});

/// A JSON answer.
Response document(Object? body, {int status = 200, Headers? headers}) =>
    Response.bytes(
      status,
      headers ?? jsonHeaders(),
      utf8.encode(jsonEncode(body)),
    );

/// A problem+json answer.
Response problemAnswer(
  int status,
  String code, {
  Map<String, String> headers = const {},
}) => Response.bytes(
  status,
  Headers.of({'Content-Type': 'application/problem+json', ...headers}),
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

/// An event stream's answer: its [chunks], then its end (or, with [hang], no
/// end until the stream is cancelled).
Response eventStream(List<String> chunks, {bool hang = false}) {
  final controller = StreamController<List<int>>();
  scheduleMicrotask(() async {
    for (final chunk in chunks) {
      if (controller.isClosed) {
        return;
      }
      controller.add(utf8.encode(chunk));
      await Future<void>.delayed(Duration.zero);
    }
    if (!hang && !controller.isClosed) {
      await controller.close();
    }
  });
  return Response(
    status: 200,
    headers: Headers.of({'Content-Type': 'text/event-stream'}),
    body: controller.stream,
  );
}

/// The handshake of the examples, with [changes] made to its fields.
Map<String, Object?> hello([Map<String, Object?> changes = const {}]) => {
  ...example('handshake'),
  ...changes,
};

/// A transport that answers each request with what the script says.
final class Scripted implements Transport {
  /// The requests, in order.
  final List<Request> sent = <Request>[];

  /// What answers a request, given the request and its index.
  final FutureOr<Response> Function(Request request, int index) answer;

  /// Scripted answers.
  Scripted(this.answer);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    return answer(request, sent.length - 1);
  }

  @override
  void pinSeen(String spki) {}

  /// The paths of the requests, in order.
  List<String> get paths => [for (final r in sent) Uri.parse(r.url).path];
}

/// Options with a fixed clock and a fixed entropy.
ClientOptions options({
  String? platform = 'switch',
  double clock = 1793345400,
}) => ClientOptions(
  platform: platform,
  clock: () => clock,
  entropy: (buffer) => buffer.fillRange(0, buffer.length, 7),
);
