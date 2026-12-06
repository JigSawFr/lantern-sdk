// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Downloads: a file read into a sink, resumed with a `Range` from what the
/// sink already holds, hashed as it arrives, and committed only once its size
/// and SHA-256 are right (SPEC.md § 6.6).
library;

import 'dart:async';
import 'dart:typed_data';

import 'bytes.dart';
import 'digest.dart';
import 'error.dart';
import 'http.dart' show contentRange;
import 'limits.dart' show clip;
import 'transport.dart';

/// The most of an error's body a download reads.
const int _errorBody = 1 << 16;

/// Where a download goes. A sink holds what arrived so far, so that a cut
/// connection resumes; it keeps nothing as the file until [commit].
abstract interface class DownloadSink {
  /// How many bytes it holds.
  Future<int> heldSize();

  /// The bytes it holds, from the start.
  Stream<List<int>> held();

  /// Adds bytes.
  Future<void> append(List<int> chunk);

  /// Drops what it holds.
  Future<void> reset();

  /// Keeps what it holds as the file.
  Future<void> commit();
}

/// A sink in memory.
final class MemorySink implements DownloadSink {
  final BytesBuilder _data = BytesBuilder(copy: false);
  bool _done = false;

  /// An empty sink.
  MemorySink();

  /// What it holds.
  Uint8List get bytes => _data.toBytes();

  /// Whether the download was committed.
  bool get committed => _done;

  @override
  Future<int> heldSize() async => _data.length;

  @override
  Stream<List<int>> held() => Stream<List<int>>.value(_data.toBytes());

  @override
  Future<void> append(List<int> chunk) async => _data.add(chunk);

  @override
  Future<void> reset() async {
    _data.clear();
    _done = false;
  }

  @override
  Future<void> commit() async => _done = true;
}

/// What a file must be.
final class Expected {
  /// Its SHA-256, hex.
  final String sha256;

  /// Its size.
  final int size;

  /// What a file must be.
  const Expected({required this.sha256, required this.size});
}

/// Makes the error of an answer that is neither `200` nor `206`.
typedef Failure =
    LanternException Function(
      String what,
      int status,
      Headers headers,
      List<int> body,
    );

/// A file read into [sink] from whatever [fetch] opens (given the byte offset
/// to resume from; `0` for the whole file): resumed with a `Range` from what
/// the sink holds when [resume], hashed as it arrives, and committed only once
/// its size and SHA-256 are right (SPEC.md § 6.6). [failure] makes the error of
/// a status that is neither `200` nor `206`.
///
/// Throws an [IntegrityException] for a file that is not what its document says
/// (the sink is reset); a [TransportException] for a cut connection (what
/// arrived is kept for the next try).
Future<void> runDownload(
  String what,
  DownloadSink sink,
  Expected expected,
  bool resume,
  Future<Response> Function(int offset) fetch,
  Failure failure, {
  bool needDigest = true,
}) async {
  for (var attempt = 0; attempt < 3; attempt++) {
    var offset = resume ? await sink.heldSize() : 0;
    if (!resume || offset > expected.size) {
      await sink.reset();
      offset = 0;
    }
    var hasher = Sha256Sink();
    var size = 0;
    if (offset > 0) {
      await for (final chunk in sink.held()) {
        size = _feed(what, expected, hasher, size, chunk);
      }
    }
    if (offset == expected.size) {
      if (_verdict(what, expected, hasher, size) != null) {
        await sink.reset();
        continue;
      }
      await sink.commit();
      return;
    }
    final response = await fetch(offset);
    if (response.status == 416 && offset > 0) {
      await response.body.drain<void>().onError((_, _) {});
      await sink.reset();
      continue;
    }
    if (response.status != 200 && response.status != 206) {
      Uint8List body;
      try {
        body = await readBody(response.body, _errorBody, what);
      } on LanternException {
        body = Uint8List(0);
      }
      throw failure(what, response.status, response.headers, body);
    }
    final int start;
    try {
      start = _start(
        what,
        response.status,
        response.headers['Content-Range'],
        offset,
        expected.size,
      );
      _checkHeaders(what, response, expected, start, needDigest);
    } on LanternException {
      await response.body.drain<void>().onError((_, _) {});
      await sink.reset();
      rethrow;
    }
    if (start == 0 && offset > 0) {
      await sink.reset();
      hasher = Sha256Sink();
      size = 0;
    }
    try {
      try {
        await for (final chunk in response.body) {
          size = _feed(what, expected, hasher, size, chunk);
          await sink.append(chunk);
        }
      } on LanternException {
        rethrow;
      } on Object catch (error) {
        throw TransportException('$what: the connection failed: $error');
      }
    } on TransportException {
      // what arrived is kept for the next try
      rethrow;
    } on LanternException {
      await sink.reset();
      rethrow;
    }
    final problem = _verdict(what, expected, hasher, size);
    if (problem != null) {
      await sink.reset();
      throw problem;
    }
    await sink.commit();
    return;
  }
  throw DocumentException('$what: the download could not be resumed');
}

/// Where an answer starts (`200` from the start, `206` at `Content-Range`'s
/// first byte).
int _start(String what, int status, String? rangeHeader, int offset, int size) {
  if (status == 200) {
    return 0;
  }
  // the answer is not one the protocol allows here, whatever its bytes are
  final range = rangeHeader == null ? null : contentRange(rangeHeader);
  if (offset > 0 && range != null) {
    final (first, last, total) = range;
    if (first == offset && last == size - 1 && total == size) {
      return offset;
    }
  }
  throw UnexpectedResponseException(
    '$what: a 206 that is not bytes $offset-${size - 1}/$size',
    206,
  );
}

/// The headers of a file's answer, checked before a byte is taken: no
/// `Content-Encoding`, the length the document says, and a `Repr-Digest` that
/// is the document's SHA-256 (a server's file carries one; a mirror's or a
/// peer's may not, but one that is there must be right).
void _checkHeaders(
  String what,
  Response response,
  Expected expected,
  int start,
  bool needDigest,
) {
  final encoding = response.headers['Content-Encoding'];
  if (encoding != null &&
      encoding.trim().isNotEmpty &&
      encoding.trim().toLowerCase() != 'identity') {
    throw IntegrityException(
      '$what: a file served with Content-Encoding "${clip(encoding, 40)}"',
    );
  }
  final length = int.tryParse(response.headers['Content-Length'] ?? '');
  if (length != null && length != expected.size - start) {
    throw IntegrityException(
      '$what: $length bytes announced, the document has '
      '${expected.size - start} to come',
    );
  }
  final digest = response.headers['Repr-Digest'];
  if (digest == null || digest.isEmpty) {
    if (needDigest) {
      throw IntegrityException('$what: no Repr-Digest');
    }
  } else if (digestSha256(digest) != expected.sha256.toLowerCase()) {
    throw IntegrityException(
      '$what: Repr-Digest "${clip(digest, 80)}" is not the document\'s SHA-256',
    );
  }
}

int _feed(
  String what,
  Expected expected,
  Sha256Sink hasher,
  int size,
  List<int> chunk,
) {
  final total = size + chunk.length;
  if (total > expected.size) {
    throw IntegrityException(
      '$what: more than the ${expected.size} bytes its document says',
    );
  }
  hasher.add(chunk);
  return total;
}

IntegrityException? _verdict(
  String what,
  Expected expected,
  Sha256Sink hasher,
  int size,
) {
  if (size != expected.size) {
    return IntegrityException(
      '$what: $size bytes, its document says ${expected.size}',
    );
  }
  final got = toHex(hasher.close());
  if (got != expected.sha256.toLowerCase()) {
    return IntegrityException(
      '$what: SHA-256 $got, its document says ${expected.sha256}',
    );
  }
  return null;
}
