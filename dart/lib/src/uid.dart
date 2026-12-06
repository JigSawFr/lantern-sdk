// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A server's `uid` (SPEC.md § 4.1): a UUID that never changes for the server.
/// The library does no input and output, so the random bytes (and the clock for
/// a version 7) are the caller's.
library;

import 'dart:typed_data';

import 'bytes.dart';

/// Whether [text] is a UUID in its canonical form (RFC 9562), either case.
bool isUuid(String text) {
  if (text.length != 36) {
    return false;
  }
  for (var i = 0; i < 36; i++) {
    final c = text.codeUnitAt(i);
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != 0x2d) return false;
    } else if (!((c >= 0x30 && c <= 0x39) ||
        (c >= 0x61 && c <= 0x66) ||
        (c >= 0x41 && c <= 0x46))) {
      return false;
    }
  }
  return true;
}

String _format(Uint8List raw) {
  final hex = toHex(raw);
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-'
      '${hex.substring(16, 20)}-${hex.substring(20, 32)}';
}

/// A version 4 UUID from 16 random bytes.
String uuidV4(List<int> random) {
  if (random.length != 16) {
    throw ArgumentError.value(random.length, 'random', 'needs 16 bytes');
  }
  final raw = Uint8List.fromList(random);
  raw[6] = raw[6] & 0x0f | 0x40;
  raw[8] = raw[8] & 0x3f | 0x80;
  return _format(raw);
}

/// A version 7 UUID from the time in milliseconds since the Unix epoch (48 bits)
/// and 10 random bytes.
String uuidV7(int unixMs, List<int> random) {
  if (random.length != 10) {
    throw ArgumentError.value(random.length, 'random', 'needs 10 bytes');
  }
  if (unixMs < 0 || unixMs >= 0x1000000000000) {
    throw ArgumentError.value(unixMs, 'unixMs', 'needs 48 bits');
  }
  final raw = Uint8List(16);
  // 48 bits written as two parts: web integers are doubles
  final high = unixMs ~/ 0x100000000;
  final low = unixMs % 0x100000000;
  raw[0] = (high >> 8) & 0xff;
  raw[1] = high & 0xff;
  raw[2] = (low >> 24) & 0xff;
  raw[3] = (low >> 16) & 0xff;
  raw[4] = (low >> 8) & 0xff;
  raw[5] = low & 0xff;
  raw.setRange(6, 16, random);
  raw[6] = raw[6] & 0x0f | 0x70;
  raw[8] = raw[8] & 0x3f | 0x80;
  return _format(raw);
}
