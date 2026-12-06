// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// HTTP pieces the client and the servers share: origins, the loopback rule of
/// SPEC.md § 2, media types and percent-encoding.
library;

import 'dart:convert';

import 'error.dart';
import 'limits.dart' show clip;

/// The header that names the caller's platform.
const String platformHeader = 'Lantern-Platform';

/// The media type of every document.
const String jsonType = 'application/json';

/// The media type of an error.
const String problemJson = 'application/problem+json';

/// An origin: scheme, host (lower case, IPv6 in brackets) and port, made
/// explicit.
final class Origin {
  /// `http` or `https`.
  final String scheme;

  /// The host.
  final String host;

  /// The port.
  final int port;

  /// An origin.
  const Origin(this.scheme, this.host, this.port);

  @override
  bool operator ==(Object other) =>
      other is Origin &&
      other.scheme == scheme &&
      other.host == host &&
      other.port == port;

  @override
  int get hashCode => Object.hash(scheme, host, port);

  @override
  String toString() => '$scheme://$host:$port';
}

/// The origin of an absolute http(s) URL.
///
/// Throws a [DocumentException] when [url] is not one.
Origin originOf(String url) {
  DocumentException bad() => DocumentException(
    '${clip(url, 100)} is not an absolute http(s) URL',
    'url',
  );
  final Uri parsed;
  try {
    parsed = Uri.parse(url);
  } on FormatException {
    throw bad();
  }
  final scheme = parsed.scheme.toLowerCase();
  if ((scheme != 'http' && scheme != 'https') ||
      !parsed.hasAuthority ||
      parsed.host.isEmpty ||
      parsed.userInfo.isNotEmpty) {
    throw bad();
  }
  final host = parsed.host.contains(':')
      ? '[${parsed.host.toLowerCase()}]'
      : parsed.host.toLowerCase();
  final port = parsed.hasPort && parsed.port != 0
      ? parsed.port
      : (scheme == 'https' ? 443 : 80);
  return Origin(scheme, host, port);
}

/// Whether [url] is on [server]'s origin; false for anything that is not an
/// absolute http(s) URL.
bool onOrigin(String url, Origin server) {
  try {
    return originOf(url) == server;
  } on DocumentException {
    return false;
  }
}

/// 127.0.0.0/8, `::1` or `localhost`: where plain HTTP is allowed, for
/// testing (SPEC.md § 2).
bool isLoopback(String host) {
  var h = host.toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.substring(1, h.length - 1);
  }
  if (h == 'localhost') {
    return true;
  }
  return h.contains(':') ? _ipv6Loopback(h) : _ipv4Loopback(h);
}

bool _ipv4Loopback(String h) {
  final parts = h.split('.');
  if (parts.length != 4) {
    return false;
  }
  final numbers = <int>[];
  for (final part in parts) {
    if (part.isEmpty || part.length > 3 || part.startsWith('+')) {
      return false;
    }
    final n = int.tryParse(part);
    if (n == null || n < 0 || n > 255) {
      return false;
    }
    numbers.add(n);
  }
  return numbers.first == 127;
}

bool _ipv6Loopback(String h) {
  if (h == '::1' || h == '0:0:0:0:0:0:0:1') {
    return true;
  }
  // ::ffff:127.0.0.1, an IPv4 address in an IPv6 one
  const mapped = '::ffff:';
  if (h.startsWith(mapped)) {
    return _ipv4Loopback(h.substring(mapped.length));
  }
  return false;
}

/// Whether [url] may be spoken to: HTTPS, or plain HTTP to a loopback address.
///
/// Throws a [DocumentException] when [url] is not an absolute http(s) URL.
bool plainHttpAllowed(String url) {
  final o = originOf(url);
  return o.scheme == 'https' || isLoopback(o.host);
}

/// The media type of a `Content-Type`, in lower case, without its parameters.
String mediaType(String? contentType) =>
    (contentType ?? '').split(';').first.trim().toLowerCase();

/// Percent-encodes a path segment or a query value (RFC 3986's unreserved
/// characters left as they are).
String quote(String value) {
  final out = StringBuffer();
  for (final byte in utf8.encode(value)) {
    final unreserved =
        (byte >= 0x30 && byte <= 0x39) ||
        (byte >= 0x41 && byte <= 0x5a) ||
        (byte >= 0x61 && byte <= 0x7a) ||
        byte == 0x2d ||
        byte == 0x5f ||
        byte == 0x2e ||
        byte == 0x7e;
    if (unreserved) {
      out.writeCharCode(byte);
    } else {
      out
        ..write('%')
        ..write(byte.toRadixString(16).toUpperCase().padLeft(2, '0'));
    }
  }
  return out.toString();
}

/// `bytes S-E/T` of a `Content-Range`: the first byte, the last and the file's
/// size.
(int, int, int)? contentRange(String value) {
  final text = value.trim();
  if (!text.startsWith('bytes ')) {
    return null;
  }
  final rest = text.substring(6);
  final slash = rest.indexOf('/');
  if (slash < 0) {
    return null;
  }
  final range = rest.substring(0, slash);
  final dash = range.indexOf('-');
  if (dash < 0) {
    return null;
  }
  final start = int.tryParse(range.substring(0, dash).trim());
  final end = int.tryParse(range.substring(dash + 1).trim());
  final total = int.tryParse(rest.substring(slash + 1).trim());
  if (start == null || end == null || total == null) {
    return null;
  }
  return (start, end, total);
}
