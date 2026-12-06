// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Reading a request's body for the server, no further than it will take.
library;

import 'dart:typed_data';

/// The bytes of [stream], at most [limit] + 1 of them: a body above the limit
/// is given as one byte more than it, and the rest is not read, so that the
/// server answers 413 without holding what it will not take.
Future<Uint8List> readLimited(Stream<List<int>> stream, int limit) async {
  final out = BytesBuilder(copy: false);
  var size = 0;
  await for (final chunk in stream) {
    final room = limit + 1 - size;
    if (chunk.length >= room) {
      out.add(chunk.sublist(0, room));
      break;
    }
    out.add(chunk);
    size += chunk.length;
  }
  return out.takeBytes();
}
