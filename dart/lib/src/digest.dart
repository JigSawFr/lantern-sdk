// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The digest fields of RFC 9530 that Lantern uses: `Repr-Digest` on every file
/// response (SPEC.md § 6.6) and `Content-Digest` on a request body (§ 5.4,
/// § 9.2), both `sha-256=:<base64>:`.
library;

import 'dart:typed_data';

import 'package:cryptography/dart.dart';

import 'bytes.dart';

/// The SHA-256 of [data].
Uint8List sha256(List<int> data) =>
    Uint8List.fromList(const DartSha256().hashSync(data).bytes);

/// The SHA-256 of [data], lower-case hex.
String sha256Hex(List<int> data) => toHex(sha256(data));

/// A SHA-256 computed as the bytes come (a download's, a chunk's): [add] the
/// parts, then [close] for the digest once.
final class Sha256Sink {
  final DartHashSink _sink = const DartSha256().newHashSink();
  Uint8List? _digest;

  /// Takes the next part.
  void add(List<int> part) {
    if (_digest != null) {
      throw StateError('the digest is closed');
    }
    _sink.add(part);
  }

  /// The digest of everything added; the sink takes nothing after it.
  Uint8List close() {
    final done = _digest;
    if (done != null) {
      return done;
    }
    _sink.close();
    return _digest = Uint8List.fromList(_sink.hashSync().bytes);
  }

  /// [close], as lower-case hex.
  String closeHex() => toHex(close());
}

/// The field's value for a SHA-256 given in hex: `sha-256=:<base64>:`; `null`
/// when it is not 64 hex digits.
String? formatDigest(String hex) {
  final raw = fromHex(hex);
  if (raw == null || raw.length != 32) {
    return null;
  }
  return 'sha-256=:${toBase64(raw)}:';
}

/// The `Content-Digest` of a body.
String contentDigest(List<int> body) => 'sha-256=:${toBase64(sha256(body))}:';

bool _validKey(String key) {
  if (key.isEmpty) {
    return false;
  }
  final first = key.codeUnitAt(0);
  if (!((first >= 0x61 && first <= 0x7a) || first == 0x2a)) {
    return false;
  }
  return key.codeUnits.every(
    (c) =>
        (c >= 0x61 && c <= 0x7a) ||
        (c >= 0x30 && c <= 0x39) ||
        c == 0x5f ||
        c == 0x2d ||
        c == 0x2e ||
        c == 0x2a,
  );
}

/// A `Repr-Digest` or `Content-Digest` value (an RFC 8941 dictionary of byte
/// sequences): each algorithm and its digest. Members that are not a byte
/// sequence, or not base64, are left out; parameters are ignored.
List<({String algorithm, Uint8List digest})> parseDigest(String value) {
  final out = <({String algorithm, Uint8List digest})>[];
  for (final member in value.split(',')) {
    final eq = member.indexOf('=');
    if (eq < 0) {
      continue;
    }
    final key = member.substring(0, eq).trim();
    final item = member.substring(eq + 1).split(';').first.trim();
    if (item.length < 2 || !item.startsWith(':') || !item.endsWith(':')) {
      continue;
    }
    if (!_validKey(key)) {
      continue;
    }
    final raw = fromBase64(item.substring(1, item.length - 1));
    if (raw != null) {
      out.add((algorithm: key, digest: raw));
    }
  }
  return out;
}

/// The SHA-256 a digest field gives, as lower-case hex; `null` without one (or
/// with a malformed one).
String? digestSha256(String? value) {
  if (value == null) {
    return null;
  }
  for (final (:algorithm, :digest) in parseDigest(value)) {
    if (algorithm == 'sha-256') {
      return digest.length == 32 ? toHex(digest) : null;
    }
  }
  return null;
}
