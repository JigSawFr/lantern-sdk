// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:typed_data';

import 'package:lantern_protocol/src/server/compression_cache.dart';
import 'package:test/test.dart';

Uint8List bytes(int n, [int length = 1]) =>
    Uint8List(length)..fillRange(0, length, n);

void main() {
  test('compresses once per document and coding', () {
    final cache = CompressionCache();
    var calls = 0;
    Uint8List make(int n) {
      calls++;
      return bytes(n);
    }

    expect(cache.packed('a', 'gzip', () => make(1)), bytes(1));
    expect(cache.packed('a', 'gzip', () => make(2)), bytes(1));
    expect(calls, 1);
    expect(cache.packed('a', 'br', () => make(3)), bytes(3));
    expect(cache.packed('b', 'gzip', () => make(4)), bytes(4));
    expect(calls, 3);
  });

  test('keeps a bounded number of entries, oldest out first', () {
    final cache = CompressionCache(maxEntries: 3);
    for (var i = 0; i < 4; i++) {
      cache.packed('d$i', 'gzip', () => bytes(i));
    }
    expect(cache.length, 3);
    var again = false;
    cache.packed('d0', 'gzip', () {
      again = true;
      return bytes(0);
    });
    expect(again, isTrue);
  });

  test('keeps a bounded number of bytes', () {
    final cache = CompressionCache(maxBytes: 10, maxEntry: 6);
    cache.packed('a', 'gzip', () => bytes(1, 6));
    cache.packed('b', 'gzip', () => bytes(2, 6));
    expect(cache.length, 1);
  });

  test('does not keep an entry above the limit', () {
    final cache = CompressionCache(maxEntry: 4);
    expect(cache.packed('a', 'gzip', () => bytes(1, 5)), bytes(1, 5));
    expect(cache.length, 0);
  });
}
