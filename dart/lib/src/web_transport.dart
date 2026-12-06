// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The transport of the web: the platform's `fetch()`, in a browser (Flutter
/// web included) and in Node.
library;

import 'dart:async';
import 'dart:js_interop';
import 'dart:typed_data';

import 'package:web/web.dart' as web;

import 'error.dart';
import 'limits.dart' show clip;
import 'transport.dart';

@JS('fetch')
external JSPromise<web.Response> _fetch(JSString url, web.RequestInit init);

/// `Headers.forEach`, which `package:web` does not wrap.
extension type _Each(JSObject _) implements JSObject {
  external void forEach(JSFunction callback);
}

/// An HTTP transport over the platform's `fetch()`.
///
/// It follows no redirect (Lantern sends none: a redirect is an
/// [UnexpectedResponseException]), sends no cookie and no cached answer, and
/// leaves compression, `User-Agent` and the connection to the platform.
///
/// It cannot pin a key: a browser trusts its own authorities alone and tells a
/// page nothing of the TLS key ([Response.spki] is null; [pinSeen] does
/// nothing). Pinning the key of a server on the local network is
/// `IoTransport`'s (`io.dart`), off the web. A browser also applies CORS: the
/// server must answer a page of another origin with the headers that allow it,
/// and expose the ones the client reads (`Repr-Digest`, `Content-Range`,
/// `Retry-After`, `Date`…).
final class FetchTransport implements Transport {
  /// A transport.
  const FetchTransport();

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    final controller = web.AbortController();
    final what = '${request.method} ${clip(request.url, 100)}';
    Timer? timer;
    void arm() {
      timer?.cancel();
      timer = Timer(timeout, () => controller.abort());
    }

    void disarm() {
      timer?.cancel();
      timer = null;
    }

    final headers = web.Headers();
    for (final (name, value) in request.headers.entries) {
      headers.append(name, value);
    }
    final init = web.RequestInit(
      method: request.method,
      headers: headers,
      redirect: 'manual',
      credentials: 'omit',
      cache: 'no-store',
      signal: controller.signal,
    );
    if (request.body.isNotEmpty) {
      init.body = Uint8List.fromList(request.body).toJS;
    }
    arm();
    final web.Response answer;
    try {
      answer = await _fetch(request.url.toJS, init).toDart;
    } on Object catch (error) {
      final cut = controller.signal.aborted;
      disarm();
      throw TransportException(
        cut
            ? '$what: no answer within ${timeout.inSeconds} s'
            : '$what: ${clip(_describe(error), 300)}',
      );
    }
    if (answer.type == 'opaqueredirect' ||
        answer.type == 'opaque' ||
        answer.status == 0) {
      disarm();
      controller.abort();
      throw UnexpectedResponseException(
        '${clip(request.url, 100)}: a redirect, which Lantern never sends',
        302,
      );
    }
    arm();
    final out = Headers();
    (answer.headers as _Each).forEach(
      ((JSString value, JSString name) => out.add(
        name.toDart,
        value.toDart,
      )).toJS,
    );
    return Response(
      status: answer.status,
      headers: out,
      body: _chunks(answer, controller, timeout, arm, disarm),
    );
  }

  /// A browser says nothing of the key a connection came over.
  @override
  void pinSeen(String spki) {}
}

Stream<List<int>> _chunks(
  web.Response answer,
  web.AbortController controller,
  Duration timeout,
  void Function() arm,
  void Function() disarm,
) async* {
  final stream = answer.body;
  if (stream == null) {
    disarm();
    return;
  }
  final reader = stream.getReader() as web.ReadableStreamDefaultReader;
  try {
    for (;;) {
      final web.ReadableStreamReadResult next;
      try {
        next = await reader.read().toDart;
      } on Object catch (error) {
        throw TransportException(
          controller.signal.aborted
              ? 'no data for ${timeout.inSeconds} s: the connection is cut'
              : 'the connection failed: ${clip(_describe(error), 300)}',
        );
      }
      if (next.done) {
        return;
      }
      arm();
      yield (next.value! as JSUint8Array).toDart;
    }
  } finally {
    disarm();
    // What is left of the body is dropped (a reader that stops early, a
    // failure): the browser closes the connection.
    try {
      await reader.cancel().toDart;
    } on Object {
      // already closed
    }
  }
}

String _describe(Object error) => '$error';
