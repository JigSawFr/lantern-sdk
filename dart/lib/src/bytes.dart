// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Bytes and their text forms, the way the protocol writes them: hex
/// (lower-case) and base64 with padding (RFC 4648 § 4).
library;

import 'dart:convert';
import 'dart:typed_data';

/// Lower-case hex.
String toHex(List<int> bytes) {
  final out = StringBuffer();
  for (final b in bytes) {
    out.write((b & 0xff).toRadixString(16).padLeft(2, '0'));
  }
  return out.toString();
}

int _nibble(int c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return -1;
}

/// The bytes of a hex string (either case); `null` when it is not one.
Uint8List? fromHex(String text) {
  if (text.length.isOdd) {
    return null;
  }
  final out = Uint8List(text.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final high = _nibble(text.codeUnitAt(2 * i));
    final low = _nibble(text.codeUnitAt(2 * i + 1));
    if (high < 0 || low < 0) {
      return null;
    }
    out[i] = high << 4 | low;
  }
  return out;
}

/// Base64 with padding.
String toBase64(List<int> bytes) => base64.encode(bytes);

/// The bytes of a padded base64 string; `null` when it is not one (wrong
/// length, a stray character, padding in the middle, bits left over in the
/// last digit).
Uint8List? fromBase64(String text) {
  if (text.length % 4 != 0) {
    return null;
  }
  try {
    final bytes = base64.decode(text);
    // Only the canonical form: what encodes back to the same text
    return base64.encode(bytes) == text ? bytes : null;
  } on FormatException {
    return null;
  }
}

/// The bytes of a base64url string without padding, in its canonical form
/// (no stray character, no padding, no bits left over in the last digit);
/// `null` when it is not one.
Uint8List? fromBase64Url(String text) {
  if (text.length % 4 == 1) {
    return null;
  }
  for (final c in text.codeUnits) {
    final ok =
        (c >= 0x30 && c <= 0x39) ||
        (c >= 0x41 && c <= 0x5a) ||
        (c >= 0x61 && c <= 0x7a) ||
        c == 0x2d ||
        c == 0x5f;
    if (!ok) {
      return null;
    }
  }
  final standard = text.replaceAll('-', '+').replaceAll('_', '/');
  final bytes = fromBase64(
    standard.padRight((standard.length + 3) ~/ 4 * 4, '='),
  );
  if (bytes == null) {
    return null;
  }
  final again = base64Url.encode(bytes).replaceAll('=', '');
  return again == text ? bytes : null;
}
