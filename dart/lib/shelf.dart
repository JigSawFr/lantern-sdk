// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A [LanternServer] as a `shelf` handler: mount it where the application
/// serves, behind whatever middleware it uses, over TLS or not (SPEC.md § 2).
///
/// ```dart
/// final handler = lanternHandler(server);
/// await shelf_io.serve(handler, '127.0.0.1', 8090);
/// ```
library;

import 'dart:io' as io;

import 'package:shelf/shelf.dart' as shelf;

import 'server.dart';
import 'src/transport.dart' show Headers;

/// The handler that answers every request [server] owns ([LanternServer.owns])
/// and passes the others on, as `Response.notFound` does: put it first in a
/// `Cascade` to let the application answer the rest.
///
/// [secure] says whether the requests came over TLS (a proxy that ends it
/// says so by `X-Forwarded-Proto`, which this handler does not read: say it).
shelf.Handler lanternHandler(LanternServer server, {bool? secure}) {
  return (shelf.Request request) async {
    final path = request.requestedUri.path;
    if (!server.owns(path)) {
      return shelf.Response.notFound('Not found');
    }
    final headers = Headers();
    // Every value of a repeated header, not the one `headers` joins with ", "
    request.headersAll.forEach((name, values) {
      for (final value in values) {
        headers.add(name, value);
      }
    });
    final (body, fault) = await readRequestBody(
      server,
      request.read(),
      declared: request.contentLength,
    );
    final info = request.context['shelf.io.connection_info'];
    final reply = await server.handle(
      ServerRequest(
        method: request.method,
        path: path,
        query: request.requestedUri.query,
        headers: headers,
        body: body,
        bodyFault: fault,
        secure: secure ?? request.requestedUri.scheme == 'https',
        remote: info is io.HttpConnectionInfo
            ? info.remoteAddress.address
            : null,
      ),
    );
    final out = <String, String>{
      for (final (name, value) in reply.headers.entries) name: value,
      // Part of the body is still on the wire: answer, then hang up
      if (fault != null) 'connection': 'close',
    };
    return switch (reply.body) {
      EmptyBody() => shelf.Response(reply.status, headers: out),
      BytesBody(:final bytes) => shelf.Response(
        reply.status,
        body: bytes,
        headers: out,
      ),
      StreamBody(:final stream) || LiveBody(:final stream) => shelf.Response(
        reply.status,
        body: stream,
        headers: out,
      ),
    };
  };
}
