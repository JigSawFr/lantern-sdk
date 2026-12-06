// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// What a `Range` asks for, read.
sealed class _Asked {
  const _Asked();
}

final class _Ignored extends _Asked {
  const _Ignored();
}

final class _Unsatisfiable extends _Asked {
  const _Unsatisfiable();
}

final class _Bytes extends _Asked {
  final int first;
  final int last;
  const _Bytes(this.first, this.last);
}

final RegExp _byteRange = RegExp(r'^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$');

// A number too large for 64 bits reads as the largest: a range beyond the file.
int _number(String digits) => int.tryParse(digits) ?? 0x7fffffffffffffff;

/// A single byte range (RFC 9110 § 14.1.2) of a file of [size] bytes.
_Asked _parseRange(String header, int size) {
  final m = _byteRange.firstMatch(header);
  if (m == null) {
    return const _Ignored();
  }
  final first = m[1]!;
  final last = m[2]!;
  if (first.isEmpty && last.isEmpty) {
    return const _Ignored();
  }
  if (first.isEmpty) {
    // A suffix: the last n bytes.
    final n = _number(last);
    if (n == 0 || size == 0) {
      return const _Unsatisfiable();
    }
    return _Bytes(size > n ? size - n : 0, size - 1);
  }
  final start = _number(first);
  var end = size > 0 ? size - 1 : 0;
  if (last.isNotEmpty) {
    end = _number(last);
    if (end < start) {
      return const _Ignored();
    }
  }
  if (start >= size) {
    return const _Unsatisfiable();
  }
  return _Bytes(start, end < size - 1 ? end : size - 1);
}

mixin _FilesPart on _Core {
  /// A file's bytes (SPEC.md § 6.6): a strong `ETag`, `Repr-Digest` (the whole
  /// file's SHA-256) on every answer, ranged or not and on HEAD,
  /// `Accept-Ranges`, a single byte range (206), 416 with `Content-Range`
  /// outside the file, `If-Range`, no `Content-Encoding`.
  ServerReply _serveFile(ServerRequest request, LibraryFile file) {
    final digest = formatDigest(file.sha256);
    if (digest == null) {
      throw ServerProblem.internal();
    }
    final headers = Headers();
    _setCaching(headers, request);
    headers
      ..set(
        'Content-Type',
        file.contentType.isEmpty
            ? 'application/octet-stream'
            : file.contentType,
      )
      ..set('Accept-Ranges', 'bytes')
      ..set('ETag', file.etag)
      ..set('Repr-Digest', digest);
    var status = 200;
    var first = 0;
    var last = file.size > 0 ? file.size - 1 : 0;
    final asked = request.headers['Range'];
    if (asked != null) {
      final ifRange = (request.headers['If-Range'] ?? '').trim();
      if (ifRange.isEmpty || ifRange == file.etag) {
        switch (_parseRange(asked, file.size)) {
          case _Ignored():
            break;
          case _Unsatisfiable():
            final problem = ServerProblem(
              416,
              'bad_request',
              'The file is ${file.size} bytes.',
            );
            problem.headers.add(('Content-Range', 'bytes */${file.size}'));
            throw problem;
          case _Bytes(first: final a, last: final b):
            status = 206;
            first = a;
            last = b;
            headers.set('Content-Range', 'bytes $first-$last/${file.size}');
        }
      }
    }
    final length = file.size > 0 ? last - first + 1 : 0;
    headers.set('Content-Length', '$length');
    if (request.method == 'HEAD' || length == 0) {
      return ServerReply(status, headers);
    }
    return ServerReply(
      status,
      headers,
      StreamBody(file.open(first, last + 1), length),
    );
  }
}
