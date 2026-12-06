// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// How a request reaches the server: built by the client, given its
/// credentials and its signature (for the server's origin only, SPEC.md § 2),
/// then sent by a [Transport].
///
/// The library does no input or output of its own: a transport does. It must
/// follow no redirect (Lantern sends none: a redirect is an
/// [UnexpectedResponseException]), send no cookie, and say which key the TLS
/// connection came over when it can ([Response.spki], the SHA-256 of the
/// certificate's `SubjectPublicKeyInfo`, hex).
library;

import 'dart:async';
import 'dart:typed_data';

import 'error.dart';
import 'limits.dart' show utf8Length;

/// The headers of a request or an answer: names compared without regard to
/// case, in the order they were set.
final class Headers {
  final List<(String, String)> _items = <(String, String)>[];

  /// No header.
  Headers();

  /// Headers from `name: value` pairs.
  factory Headers.of(Map<String, String> items) {
    final headers = Headers();
    items.forEach(headers.set);
    return headers;
  }

  /// The first value of [name].
  String? operator [](String name) {
    final wanted = name.toLowerCase();
    for (final (key, value) in _items) {
      if (key.toLowerCase() == wanted) {
        return value;
      }
    }
    return null;
  }

  /// Whether [name] is set.
  bool contains(String name) => this[name] != null;

  /// Sets [name], replacing what was there.
  void set(String name, String value) {
    remove(name);
    _items.add((name, value));
  }

  /// Adds [name] without replacing (a header sent twice).
  void add(String name, String value) => _items.add((name, value));

  /// Removes [name].
  void remove(String name) {
    final wanted = name.toLowerCase();
    _items.removeWhere((item) => item.$1.toLowerCase() == wanted);
  }

  /// The headers, in order.
  Iterable<(String, String)> get entries => _items;

  /// A copy.
  Headers copy() {
    final out = Headers();
    out._items.addAll(_items);
    return out;
  }

  @override
  String toString() => 'Headers(${_items.map((e) => e.$1).join(', ')})';
}

/// A request, as a transport sends it.
final class Request {
  /// `GET`, `POST`…
  final String method;

  /// The absolute URL.
  final String url;

  /// The headers.
  final Headers headers;

  /// The body; empty when there is none.
  final Uint8List body;

  /// A request.
  Request({
    required this.method,
    required this.url,
    required this.headers,
    Uint8List? body,
  }) : body = body ?? Uint8List(0);
}

/// An answer: its status and headers, and its body, read once.
final class Response {
  /// The status.
  final int status;

  /// The headers.
  final Headers headers;

  /// The fingerprint (SHA-256 of the SPKI, hex) of the TLS key it came over,
  /// when the transport can tell.
  final String? spki;

  /// The body. A read that fails is a [TransportException].
  final Stream<List<int>> body;

  /// An answer.
  const Response({
    required this.status,
    required this.headers,
    required this.body,
    this.spki,
  });

  /// An answer whose body is already there.
  factory Response.bytes(
    int status,
    Headers headers,
    List<int> body, {
    String? spki,
  }) => Response(
    status: status,
    headers: headers,
    spki: spki,
    body: Stream<List<int>>.value(body),
  );
}

/// Sends requests. [timeout] bounds the wait for the answer's headers, then
/// the wait between two reads of its body.
abstract interface class Transport {
  /// Sends [request].
  ///
  /// Throws a [TransportException] when the connection fails or the server's
  /// certificate is refused; a [PinMismatchException] when the key is not the
  /// pinned one.
  Future<Response> send(Request request, {required Duration timeout});

  /// Pins a key seen without a CA to vouch for it, when the transport can
  /// (SPEC.md § 5.3).
  void pinSeen(String spki);
}

/// Reads [source] whole, [limit] bytes at most.
///
/// Throws a [DocumentException] beyond [limit] (the rest is not read), a
/// [TransportException] when the read fails.
Future<Uint8List> readBody(
  Stream<List<int>> source,
  int limit,
  String what,
) async {
  final out = BytesBuilder(copy: false);
  var size = 0;
  try {
    await for (final chunk in source) {
      size += chunk.length;
      if (size > limit) {
        throw DocumentException('more than $limit bytes', what);
      }
      out.add(chunk);
    }
  } on LanternException {
    rethrow;
  } on Object catch (error) {
    throw TransportException('$what: the connection failed: $error');
  }
  return out.takeBytes();
}

/// Whether a bearer token may be sent: opaque text without spaces or control
/// characters.
bool tokenOk(String token) =>
    token.isNotEmpty &&
    !token.runes.any(
      (c) => c <= 0x20 || (c >= 0x7f && c < 0xa0) || c == 0x2028 || c == 0x2029,
    ) &&
    utf8Length(token) <= 4096;
