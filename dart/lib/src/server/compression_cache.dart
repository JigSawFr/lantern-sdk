// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

import 'dart:typed_data';

/// A small cache of compressed documents (SPEC.md § 2.1): a document a library
/// serves again and again (the apps list, a catalog page) is compressed once,
/// not once per request. The key is the SHA-256 of the uncompressed document
/// and the coding, so a changed document is a new entry and an old one is
/// never served in its place.
class CompressionCache {
  /// A cache that keeps at most [maxEntries] documents and [maxBytes] bytes,
  /// none above [maxEntry] bytes (it would push the others out for one
  /// request's gain), the oldest out first.
  CompressionCache({
    this.maxEntries = 64,
    this.maxBytes = 8 * 1024 * 1024,
    this.maxEntry = 2 * 1024 * 1024,
  });

  /// The most entries kept.
  final int maxEntries;

  /// The most bytes kept, all entries together.
  final int maxBytes;

  /// The largest entry kept.
  final int maxEntry;

  // A Dart map iterates in insertion order: the first key is the oldest.
  final Map<String, Uint8List> _entries = {};
  int _bytes = 0;

  /// The number of entries kept.
  int get length => _entries.length;

  /// The compressed form of the document with digest [digest] in [coding]: the
  /// one kept, else what [compress] gives, which is then kept.
  Uint8List packed(
    String digest,
    String coding,
    Uint8List Function() compress,
  ) {
    final key = '$digest-$coding';
    final kept = _entries[key];
    if (kept != null) {
      return kept;
    }
    final made = compress();
    if (made.length <= maxEntry) {
      _entries[key] = made;
      _bytes += made.length;
      while (_entries.length > maxEntries || _bytes > maxBytes) {
        final oldest = _entries.keys.first;
        _bytes -= _entries.remove(oldest)!.length;
      }
    }
    return made;
  }
}
