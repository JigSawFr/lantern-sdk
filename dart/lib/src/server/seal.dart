// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What the server hands out and takes back whole, sealed by a secret of its
/// own: cursors (SPEC.md § 2.4), and the form of the pairing page. And the
/// pages a cursor walks.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../bytes.dart' show fromBase64Url;
import '../digest.dart' show sha256, sha256Hex;
import '../signatures.dart' show toBase64Url;
import 'problem.dart';

/// HMAC-SHA-256 (RFC 2104).
Uint8List hmacSha256(List<int> key, List<int> message) {
  final block = Uint8List(64);
  block.setRange(
    0,
    key.length > 64 ? 32 : key.length,
    key.length > 64 ? sha256(key) : key,
  );
  final inner = Uint8List(64 + message.length);
  final outer = Uint8List(64 + 32);
  for (var i = 0; i < 64; i++) {
    inner[i] = block[i] ^ 0x36;
    outer[i] = block[i] ^ 0x5c;
  }
  inner.setRange(64, inner.length, message);
  outer.setRange(64, outer.length, sha256(inner));
  return sha256(outer);
}

/// Whether two byte strings are the same, in a time that does not tell where
/// they differ.
bool sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) {
    return false;
  }
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Seals a small document with a secret: `<prefix>_<body>.<mac>`, both in
/// base64url. What it gave it takes back; anything else it refuses.
final class Sealer {
  final Uint8List _secret;

  /// A sealer with [secret].
  Sealer(List<int> secret) : _secret = Uint8List.fromList(secret);

  List<int> _mac(String prefix, List<int> raw) =>
      hmacSha256(_secret, [...utf8.encode('$prefix.'), ...raw]).sublist(0, 16);

  /// [payload] sealed.
  String seal(String prefix, Object? payload) {
    final raw = utf8.encode(jsonEncode(payload));
    return '${prefix}_${toBase64Url(raw)}.${toBase64Url(_mac(prefix, raw))}';
  }

  /// The document inside [token], or `null` when it is not one this sealer
  /// gave under [prefix].
  Object? open(String prefix, String token) {
    final cut = token.indexOf('_');
    if (cut < 0 || token.length > 1024) {
      return null;
    }
    final rest = token.substring(cut + 1);
    final dot = rest.indexOf('.');
    if (token.substring(0, cut) != prefix ||
        dot <= 0 ||
        dot == rest.length - 1) {
      return null;
    }
    final raw = fromBase64Url(rest.substring(0, dot));
    final given = fromBase64Url(rest.substring(dot + 1));
    if (raw == null || given == null || !sameBytes(given, _mac(prefix, raw))) {
      return null;
    }
    try {
      return jsonDecode(utf8.decode(raw));
    } on FormatException {
      return null;
    }
  }
}

/// The key a list is ordered by: integers and strings, compared one by one.
typedef SortKey = List<Object>;

int _compareParts(Object a, Object b) {
  if (a is int && b is int) {
    return a.compareTo(b);
  }
  if (a is String && b is String) {
    final x = utf8.encode(a);
    final y = utf8.encode(b);
    for (var i = 0; i < x.length && i < y.length; i++) {
      if (x[i] != y[i]) {
        return x[i] < y[i] ? -1 : 1;
      }
    }
    return x.length.compareTo(y.length);
  }
  return a is int ? -1 : 1;
}

/// How two keys compare.
int compareKeys(SortKey a, SortKey b) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    final c = _compareParts(a[i], b[i]);
    if (c != 0) {
      return c;
    }
  }
  return a.length.compareTo(b.length);
}

/// One page of a listing.
final class Page<T> {
  /// The items.
  final List<T> items;

  /// The cursor of the next page, `null` on the last.
  final String? next;

  /// How many items the listing has.
  final int total;

  /// A page.
  const Page(this.items, this.next, this.total);
}

/// Cursors (SPEC.md § 2.4): sealed, bound to the listing they were given for,
/// good for a while.
final class Cursors {
  final Sealer _sealer;
  final int _lifetime;
  final int Function() _now;

  /// Cursors sealed by [_sealer], good for [_lifetime] seconds by [_now]'s clock.
  Cursors(this._sealer, this._lifetime, this._now);

  // Rounded, so that two pages of one listing read at about the same time
  // carry the same cursor.
  int _issued() {
    final step = _lifetime ~/ 60 < 1 ? 1 : _lifetime ~/ 60;
    return _now() ~/ step * step;
  }

  SortKey _after(String cursor, String scope) {
    final bad = ServerProblem.badRequest(
      'Unknown cursor: one this server never gave.',
    );
    final payload = _sealer.open('c', cursor);
    if (payload is! Map<String, Object?>) {
      throw bad;
    }
    if (payload['s'] != scope) {
      throw ServerProblem.badRequest('This cursor belongs to another listing.');
    }
    final issued = payload['t'];
    if (issued is! int) {
      throw bad;
    }
    if (_now() - issued > _lifetime) {
      throw ServerProblem.gone(
        'Cursor expired: read the list again from its start.',
      );
    }
    final parts = payload['k'];
    if (parts is! List<Object?>) {
      throw bad;
    }
    return [
      for (final part in parts)
        if (part is String || part is int) part!,
    ];
  }

  /// The page of [items] that follows [cursor] (the first when it is `null`),
  /// in the order of [key], [size] items long. [scope] names the listing.
  Page<T> paginate<T>(
    List<T> items,
    SortKey Function(T) key,
    int size,
    String? cursor,
    String scope,
  ) {
    var ordered = [for (final item in items) (key(item), item)]
      ..sort((a, b) => compareKeys(a.$1, b.$1));
    if (cursor != null) {
      final last = _after(cursor, scope);
      final start = ordered.indexWhere((e) => compareKeys(e.$1, last) > 0);
      ordered = start < 0 ? [] : ordered.sublist(start);
    }
    String? next;
    if (ordered.length > size) {
      next = _sealer.seal('c', {
        's': scope,
        'k': ordered[size - 1].$1,
        't': _issued(),
      });
      ordered = ordered.sublist(0, size);
    }
    return Page([for (final e in ordered) e.$2], next, items.length);
  }
}

/// A listing's name in a cursor: a digest of what makes it that listing.
String scopeOf(Object? parts) =>
    sha256Hex(utf8.encode(jsonEncode(parts))).substring(0, 16);

/// `page_size` (SPEC.md § 2.4): [value] read, [fallback] without it, at most
/// [limit]; 400 when it is not a positive integer.
int pageSize(String? value, int fallback, int limit) {
  if (value == null) {
    return fallback < limit ? fallback : limit;
  }
  if (!RegExp(r'^[0-9]+$').hasMatch(value)) {
    throw ServerProblem.badRequest('page_size is a positive integer.');
  }
  final n = int.tryParse(value);
  if (n == null) {
    return limit;
  }
  if (n < 1) {
    throw ServerProblem.badRequest('page_size is a positive integer.');
  }
  return n < limit ? n : limit;
}
