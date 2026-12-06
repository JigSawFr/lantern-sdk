// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The transport and the file sink of the Dart VM (`dart:io`): Flutter on
/// Android, iOS and the desktop, and plain Dart.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'download.dart';
import 'error.dart';
import 'http.dart' show isLoopback;
import 'limits.dart' show clip;
import 'safe_files.dart';
import 'spki.dart';
import 'transport.dart';

/// An HTTP transport over `dart:io`, with the server's key pinned (SPEC.md
/// § 5.3).
///
/// Each TLS connection is checked as its handshake ends, before a byte of the
/// request is written: a key other than the one pinned fails the handshake and
/// the request fails with a [PinMismatchException], nothing sent.
///
/// - [verify] true and no pin: the certificate must chain to a CA (the
///   platform's roots, plus [ca]).
/// - a pin (the SHA-256 of the key's `SubjectPublicKeyInfo`, hex): the
///   connection must be over that key, whatever a CA says.
/// - [verify] false and no pin: any key; the one seen is on the answer
///   ([Response.spki]) so that a client pins it (pairing, SPEC.md § 5.3).
///
/// A connection is not kept for the next request when the key is pinned or
/// unchecked, so that each request is checked.
final class IoTransport implements Transport {
  final HttpClient _http;
  final bool _verify;
  String? _pin;
  final Map<String, (String, String)> _mismatches =
      <String, (String, String)>{};

  /// A transport.
  ///
  /// [ca] holds CA certificates (PEM) to trust beyond the platform's roots;
  /// [timeout] bounds the wait to connect.
  ///
  /// Throws a [DocumentException] for a pin that is not a SHA-256 in hex.
  factory IoTransport({
    bool verify = true,
    String? pin,
    List<List<int>> ca = const <List<int>>[],
    Duration timeout = const Duration(seconds: 30),
  }) {
    if (pin != null && !isSha256Hex(pin.toLowerCase())) {
      throw const DocumentException(
        "pin is the SHA-256 of the server key's SPKI, hex",
        'pin',
      );
    }
    final strict = pin != null || !verify;
    final context = SecurityContext(withTrustedRoots: !strict);
    if (!strict) {
      for (final pem in ca) {
        context.setTrustedCertificatesBytes(pem);
      }
    }
    final transport = IoTransport._(
      HttpClient(context: context)
        ..autoUncompress = false
        ..connectionTimeout = timeout
        ..userAgent = null
        // The platform's proxy settings apply, except to a server on this
        // machine (a proxy cannot reach it, and it is what the tests are).
        ..findProxy = (uri) => isLoopback(uri.host)
            ? 'DIRECT'
            : HttpClient.findProxyFromEnvironment(uri),
      verify,
      pin?.toLowerCase(),
    );
    transport._http.badCertificateCallback = transport._check;
    return transport;
  }

  IoTransport._(this._http, this._verify, this._pin);

  /// The key pinned now.
  String? get pin => _pin;

  bool _check(X509Certificate certificate, String host, int port) {
    final String seen;
    try {
      seen = spkiSha256(Uint8List.fromList(certificate.der));
    } on LanternException {
      return false;
    }
    final pinned = _pin;
    if (pinned != null) {
      if (checkPin(seen, pinned)) {
        return true;
      }
      _mismatches['$host:$port'] = (seen, pinned);
      return false;
    }
    // Not pinned: with `verify`, the platform's roots had their say and said
    // no; without it, any key goes and the answer says which.
    return !_verify;
  }

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    final uri = Uri.parse(request.url);
    final key =
        '${uri.host}:${uri.hasPort ? uri.port : (uri.scheme == 'https' ? 443 : 80)}';
    _mismatches.remove(key);
    final HttpClientResponse answer;
    HttpClientRequest? sent;
    try {
      sent = await _http.openUrl(request.method, uri);
      sent
        ..followRedirects = false
        ..maxRedirects = 0
        ..persistentConnection = !(_pin != null || !_verify);
      for (final (name, value) in request.headers.entries) {
        sent.headers.set(name, value, preserveHeaderCase: true);
      }
      if (request.body.isNotEmpty) {
        sent.contentLength = request.body.length;
        sent.add(request.body);
      }
      answer = await sent.close().timeout(timeout);
    } on TimeoutException {
      sent?.abort();
      throw TransportException(
        '${clip(request.url, 100)}: no answer within ${timeout.inSeconds} s',
      );
    } on Object catch (error) {
      final mismatch = _mismatches.remove(key);
      if (mismatch != null) {
        throw PinMismatchException(mismatch.$1, mismatch.$2);
      }
      throw TransportException(
        '${clip(request.url, 100)}: ${clip('$error', 300)}',
      );
    }
    final headers = Headers();
    answer.headers.forEach((name, values) {
      for (final value in values) {
        headers.add(name, value);
      }
    });
    String? spki;
    if (uri.scheme == 'https') {
      try {
        final certificate = answer.certificate;
        if (certificate != null) {
          spki = spkiSha256(Uint8List.fromList(certificate.der));
        }
      } on LanternException {
        spki = null;
      } on StateError {
        // An answer with no body (`202`, `204`) on a connection that is not
        // kept is closed before the certificate can be read: its key was
        // checked when the connection opened, and the answer cannot tell it.
        spki = null;
      }
    }
    return Response(
      status: answer.statusCode,
      headers: headers,
      spki: spki,
      body: answer.timeout(
        timeout,
        onTimeout: (sink) {
          sink
            ..addError(
              TransportException(
                'no data for ${timeout.inSeconds} s: the connection is cut',
              ),
            )
            ..close();
        },
      ),
    );
  }

  @override
  void pinSeen(String spki) {
    if (!_verify && _pin == null) {
      _pin = spki.toLowerCase();
    }
  }

  /// Closes the transport; [force] ends the requests under way.
  void close({bool force = false}) => _http.close(force: force);
}

/// A sink in a file: the download goes to `<path>.part`, which a cut
/// connection leaves for the next try, and is renamed to `path` on commit.
final class FileSink implements DownloadSink {
  final File _path;
  final File _part;
  // Closed by _flush, before anything reads the file or moves it.
  // ignore: close_sinks
  IOSink? _out;

  /// A sink for the file at [path].
  FileSink(String path) : _path = File(path), _part = File('$path.part');

  Future<void> _flush() async {
    final out = _out;
    _out = null;
    if (out != null) {
      await out.close();
    }
  }

  Never _fail(Object error) =>
      throw TransportException('file: ${clip('$error', 200)}');

  @override
  Future<int> heldSize() async {
    try {
      await _flush();
      return await _part.exists() ? await _part.length() : 0;
    } on IOException catch (error) {
      _fail(error);
    }
  }

  @override
  Stream<List<int>> held() async* {
    try {
      await _flush();
    } on IOException catch (error) {
      _fail(error);
    }
    // Once committed, what it holds is the file itself.
    yield* (await _part.exists() ? _part : _path).openRead();
  }

  @override
  Future<void> append(List<int> chunk) async {
    try {
      // Closed by _flush, before anything reads the file or moves it.
      // ignore: close_sinks
      final out = _out ??= await openPart(_part);
      out.add(chunk);
      // on disk before the next chunk: a cut connection resumes from it
      await out.flush();
    } on IOException catch (error) {
      _fail(error);
    }
  }

  @override
  Future<void> reset() async {
    try {
      await _flush();
      if (await _part.exists()) {
        await _part.delete();
      }
    } on IOException catch (error) {
      _fail(error);
    }
  }

  @override
  Future<void> commit() async {
    try {
      await _flush();
      await commitPart(_part, _path.path);
    } on IOException catch (error) {
      _fail(error);
    }
  }
}
