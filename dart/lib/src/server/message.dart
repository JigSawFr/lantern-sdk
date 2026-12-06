// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What the server takes and gives: a request as whatever listens hands it
/// over, and an answer.
library;

import 'dart:async';
import 'dart:typed_data';

import '../transport.dart' show Headers;

/// Why a request's body was not read: the server answers for it (413, 408).
enum BodyFault {
  /// It is longer than the server takes (known from `Content-Length`, or by
  /// reading one byte past the limit).
  tooLarge,

  /// It took too long to arrive.
  timedOut,
}

/// A request, as whatever listens gives it to the server.
final class ServerRequest {
  /// `GET`, `POST`…
  final String method;

  /// The path as it came, percent-encoded, without the query.
  final String path;

  /// The query as it came, without the `?`.
  final String query;

  /// The headers.
  final Headers headers;

  /// The body. A body above the server's limit may be given as one byte more
  /// than the limit: the server answers 413 without reading further.
  final Uint8List body;

  /// Set when the listener did not read the body (declared too long, or too
  /// slow): the server answers 413 or 408 for the routes it owns.
  final BodyFault? bodyFault;

  /// Whether the request came over TLS: the answer then carries
  /// `Strict-Transport-Security`.
  final bool secure;

  /// The address the request came from, when the listener knows it (the key of
  /// the limits on pairing, SPEC.md § 5.2); `null` puts every caller in one.
  final String? remote;

  /// A request.
  ServerRequest({
    required this.method,
    required this.path,
    this.query = '',
    Headers? headers,
    Uint8List? body,
    this.secure = false,
    this.remote,
    this.bodyFault,
  }) : headers = headers ?? Headers(),
       body = body ?? Uint8List(0);
}

/// The body of a [ServerReply].
sealed class ReplyBody {
  const ReplyBody();
}

/// No body.
final class EmptyBody extends ReplyBody {
  /// No body.
  const EmptyBody();
}

/// A body in memory.
final class BytesBody extends ReplyBody {
  /// The bytes.
  final Uint8List bytes;

  /// A body in memory.
  const BytesBody(this.bytes);
}

/// A body read as it is sent: a file, or a range of one.
final class StreamBody extends ReplyBody {
  /// The bytes, as they come.
  final Stream<List<int>> stream;

  /// How many there are (the answer's `Content-Length`).
  final int length;

  /// A body read as it is sent.
  const StreamBody(this.stream, this.length);
}

/// A body with no end known, written as it comes: the events of a stream
/// (SPEC.md § 18.1). Whatever listens sends each chunk at once, with no
/// `Content-Length`, and cancels the stream when the caller goes away.
final class LiveBody extends ReplyBody {
  /// The bytes, as they come.
  final Stream<List<int>> stream;

  /// A body written as it comes.
  const LiveBody(this.stream);
}

/// An answer: its status and headers, and its body.
final class ServerReply {
  /// The status.
  final int status;

  /// The headers.
  final Headers headers;

  /// The body.
  final ReplyBody body;

  /// An answer.
  ServerReply(this.status, this.headers, [this.body = const EmptyBody()]);

  /// The body whole, read to the end (for tests and small answers).
  Future<Uint8List> bytes() async => switch (body) {
    EmptyBody() => Uint8List(0),
    BytesBody(:final bytes) => bytes,
    StreamBody(:final stream) || LiveBody(:final stream) => Uint8List.fromList([
      for (final chunk in await stream.toList()) ...chunk,
    ]),
  };
}
