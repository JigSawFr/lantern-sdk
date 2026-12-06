// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// What a differential download saved (SPEC.md § 22.3).
final class DeltaReport {
  /// The bytes taken from the seeds.
  final int reused;

  /// The bytes read from the server, in [ranges] requests.
  final int read;

  /// The range requests made.
  final int ranges;

  /// The file's size.
  final int size;

  /// A report.
  const DeltaReport({
    required this.reused,
    required this.read,
    required this.ranges,
    required this.size,
  });
}

/// Differential updates (SPEC.md § 22): a file put together from the bytes the
/// client holds of an older version and the ranges of the new one it lacks,
/// each chunk and then the whole file checked before anything is kept.
extension ClientDeltas on Client {
  /// The bytes of the index [chunks] names (SPEC.md § 22.1), which
  /// [readChunkIndex] then checks. The index is on the server's origin.
  Future<Uint8List> _chunkIndexBytes(ChunksRef chunks) async {
    final target = _onOriginUrl(chunks.url, 'a chunk index');
    final reply = await _send(_Call('chunk index', '')..url = target);
    if (reply.body.length > chunkIndex) {
      throw DocumentException('more than $chunkIndex bytes', 'chunk index');
    }
    return reply.body;
  }

  /// The file's bytes [start] to [end], inclusive, and exactly those: a
  /// `Content-Range` that is not the one asked for, an encoding, or more or
  /// fewer bytes, is refused (L-22.3-3).
  Future<Uint8List> _readRange(
    String target,
    int size,
    int start,
    int end,
  ) async {
    final want = end - start + 1;
    final call = _Call('file', '')
      ..url = target
      ..headers.addAll([('Range', 'bytes=$start-$end'), ('Accept', '*/*')]);
    final request = await _prepare(call, target);
    final response = await transport.send(request, timeout: _options.timeout);
    _lastSpki = response.spki;
    IntegrityException bad(String why) =>
        IntegrityException('a range of $target: $why');
    if (response.status != 206) {
      if (response.status >= 300) {
        Uint8List body;
        try {
          body = await readBody(response.body, _errorBody, 'file');
        } on LanternException {
          body = Uint8List(0);
        }
        throw Client._error('file', response.status, response.headers, body);
      }
      await _discard(response);
      throw bad('status ${response.status}, not 206');
    }
    final encoding = response.headers['Content-Encoding'];
    if (encoding != null && encoding.toLowerCase() != 'identity') {
      await _discard(response);
      throw bad('served with Content-Encoding "$encoding"');
    }
    final given = response.headers['Content-Range'] ?? '';
    if (contentRange(given) != (start, end, size)) {
      await _discard(response);
      throw bad('Content-Range "$given" is not bytes $start-$end/$size');
    }
    final Uint8List data;
    try {
      data = await readBody(response.body, want, 'file');
    } on DocumentException {
      throw bad('more than the $want bytes asked for');
    }
    if (data.length != want) {
      throw bad('${data.length} bytes for a range of $want');
    }
    return data;
  }

  /// Saves the file at [url] into [sink] as [download] does, taking from
  /// [seeds], the bytes the caller holds of older versions, each chunk of the
  /// file's index ([chunks], SPEC.md § 22.3) it finds there, and reading the
  /// others as ranges of the file. Each chunk, and then the file, is checked
  /// before the sink commits.
  ///
  /// The whole file is read instead (L-22.3-4), and `null` is returned, when
  /// the client cannot use an index: the file has none, the server withdrew
  /// the family, the index is not usable, no chunk was found in the seeds, or
  /// a range or a chunk failed. Nothing of a failed attempt stays in the sink.
  ///
  /// Throws as [download] does, when the whole file is read; a
  /// [PinMismatchException] or an [InsecureTransportException] at once.
  Future<DeltaReport?> downloadWithSeeds(
    String url,
    ChunksRef? chunks,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    if (chunks == null || seeds.isEmpty) {
      await download(url, sink, expected, resume: false);
      return null;
    }
    if (_hello == null) {
      await handshake();
    }
    if (_hello?.features['deltas'] == 0) {
      await download(url, sink, expected, resume: false);
      return null;
    }
    try {
      final report = await _deltaAttempt(url, chunks, expected, sink, seeds);
      if (report != null) {
        return report;
      }
    } on PinMismatchException {
      rethrow;
    } on InsecureTransportException {
      rethrow;
    } on Object {
      // A source or a chunk failed: what was written is dropped, and the file
      // is read whole (L-22.3-4).
    }
    await sink.reset();
    await download(url, sink, expected, resume: false);
    return null;
  }

  /// One attempt: `null` when it finds nothing to reuse.
  Future<DeltaReport?> _deltaAttempt(
    String url,
    ChunksRef chunks,
    Expected expected,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    final raw = await _chunkIndexBytes(chunks);
    final index = readChunkIndex(raw, chunks, expected.sha256, expected.size);
    final plan = deltaPlan(index, seeds);
    final reused = plan
        .where((p) => p.piece.fromSeed)
        .fold<int>(0, (sum, p) => sum + p.length);
    if (reused == 0) {
      return null;
    }
    final target = _join(url, 'download');
    await sink.reset();
    var read = 0;
    var ranges = 0;
    await assemble(
      index,
      seeds,
      plan,
      (start, end) async {
        final data = await _readRange(target, expected.size, start, end);
        ranges++;
        read += data.length;
        return data;
      },
      (piece) => sink.append(piece),
      expected.sha256,
      expected.size,
    );
    await sink.commit();
    return DeltaReport(
      reused: reused,
      read: read,
      ranges: ranges,
      size: expected.size,
    );
  }

  /// An app's file saved with the chunks [seeds] hold of an older version (see
  /// [downloadWithSeeds]).
  Future<DeltaReport?> downloadAppWithSeeds(
    App app,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) {
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      app.file,
      app.chunks,
      Expected(sha256: app.sha256, size: app.size),
      sink,
      seeds,
    );
  }

  /// A homebrew package's file saved with the chunks [seeds] hold of an older
  /// version, after the checks of [checkPackage] (manifest, signature) and
  /// before a byte is written.
  ///
  /// Throws a [DocumentException] or an [IntegrityException] from the
  /// package's checks, then as [downloadWithSeeds].
  Future<DeltaReport?> downloadPackageWithSeeds(
    Homebrew entry,
    Package package,
    DownloadSink sink,
    List<Uint8List> seeds,
  ) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadWithSeeds(
      package.file,
      package.chunks,
      Expected(sha256: package.sha256, size: package.size),
      sink,
      seeds,
    );
  }
}
