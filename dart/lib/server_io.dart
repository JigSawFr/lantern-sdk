// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A [LanternServer] on `dart:io`'s `HttpServer`: plain HTTP on a loopback
/// address, or TLS where a [io.SecurityContext] is given (SPEC.md § 2).
library;

import 'dart:async';
import 'dart:io' as io;

import 'server.dart';
import 'src/transport.dart' show Headers;

export 'src/server/io_announce.dart'
    show DiscoveryResponder, DnssdAdvertiser, instanceLabel, localAddresses;

/// How long a stream waits for a caller to take what it wrote (SPEC.md § 18.4).
const Duration _liveStall = Duration(seconds: 30);

/// Serves [server] on [address] and [port] (0 takes a free one). Without a
/// [context] the connection is plain HTTP, which SPEC.md § 2 allows on a
/// loopback address only: that is the caller's to keep to, as is the choice of
/// a certificate (a pinned one, SPEC.md § 5.3).
///
/// Returns the `HttpServer`: `close()` stops it.
Future<io.HttpServer> serve(
  LanternServer server, {
  Object address = '127.0.0.1',
  int port = 0,
  io.SecurityContext? context,
}) async {
  final http = context == null
      ? await io.HttpServer.bind(address, port)
      : await io.HttpServer.bindSecure(address, port, context);
  // Compression, the server's own (SPEC.md § 2.1), tagged and counted in
  // `Content-Length`; and none of the headers dart:io adds by itself
  http.autoCompress = false;
  http.serverHeader = null;
  http.defaultResponseHeaders.clear();
  // A failed accept (a TLS negotiation that breaks, a file limit reached) is not the
  // end of the listener: `serve` returns it open
  http.listen(
    (request) => _handle(server, request, context != null),
    onError: (Object _) {},
  );
  return http;
}

Future<void> _handle(
  LanternServer server,
  io.HttpRequest request,
  bool secure,
) async {
  try {
    final headers = Headers();
    request.headers.forEach((name, values) {
      for (final value in values) {
        headers.add(name, value);
      }
    });
    final length = request.contentLength;
    final (body, fault) = await readRequestBody(
      server,
      request,
      declared: length < 0 ? null : length,
    );
    final reply = await server.handle(
      ServerRequest(
        method: request.method,
        path: request.uri.path,
        query: request.uri.query,
        headers: headers,
        body: body,
        bodyFault: fault,
        secure: secure,
        remote: request.connectionInfo?.remoteAddress.address,
      ),
    );
    final response = request.response..statusCode = reply.status;
    if (fault != null) {
      // Part of the body is still on the wire: answer, then hang up
      response.persistentConnection = false;
    }
    for (final (name, value) in reply.headers.entries) {
      response.headers.set(name, value, preserveHeaderCase: true);
    }
    switch (reply.body) {
      case EmptyBody():
        break;
      case BytesBody(:final bytes):
        response.add(bytes);
      case StreamBody(:final stream):
        await response.addStream(stream);
      case LiveBody(:final stream):
        // No length, no chunks: the body ends when the connection does, and
        // with the socket in hand a caller who goes away is seen at once, so
        // that the server stops writing to them (SPEC.md § 18.4)
        response
          ..headers.chunkedTransferEncoding = false
          ..headers.set('Connection', 'close');
        final socket = await response.detachSocket();
        final ended = Completer<void>();
        late final StreamSubscription<List<int>> subscription;
        void end() {
          if (!ended.isCompleted) {
            ended.complete();
            unawaited(subscription.cancel());
          }
        }

        // One chunk at a time on the wire: a caller that reads slowly slows
        // the stream down instead of piling it up in memory
        subscription = stream.listen(
          (chunk) {
            socket.add(chunk);
            subscription.pause();
            // A caller that stops reading is let go after a while: the socket
            // would stay open past the stream's lifetime
            socket
                .flush()
                .timeout(_liveStall)
                .then<void>(
                  (_) => subscription.resume(),
                  onError: (Object _) => end(),
                );
          },
          onDone: end,
          onError: (Object _) => end(),
          cancelOnError: true,
        );
        socket.listen((_) {}, onDone: end, onError: (Object _) => end());
        await ended.future;
        await socket.close().then<void>((_) {}, onError: (Object _) {});
        socket.destroy();
        return;
    }
    await response.close();
  } on Object {
    // The caller went away, or the response cannot be written any more
    try {
      await request.response.close();
    } on Object {
      // Nothing is left to do for this connection
    }
  }
}
