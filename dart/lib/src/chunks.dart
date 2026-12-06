// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Differential updates (SPEC.md § 22): the chunker `lantern-cdc-1` (§ 22.2),
/// a file's chunk index (§ 22.1), the checks a client makes before it uses one
/// (§ 22.3, L-22.3-1), and the plan of what to take from the bytes the client
/// holds (its seeds) and what to read.
///
/// The library does no input or output: a client reads the ranges through
/// `Client.downloadWithSeeds`, or through its own `read` callback to
/// [assemble] (a mirror, a peer).
///
/// ```dart
/// final (list, raw) = buildChunkIndex(file);                       // a server's
/// final index = readChunkIndex(raw, appChunks, app.sha256, size);  // a client's
/// final plan = deltaPlan(index, [oldFile]);
/// ```
///
/// The gear hash is a 64-bit one; it is computed on two 32-bit halves so that
/// the cuts are the same on the web, where an integer is not 64 bits wide.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'canonical.dart';
import 'digest.dart';
import 'documents.dart';
import 'error.dart';
import 'generated/models.dart' show ChunksRef;
import 'limits.dart' as limits;
import 'vocabulary.dart' show isLowerSha256;

/// The chunker this library knows (SPEC.md § 22.2).
const String chunkerAlgorithm = 'lantern-cdc-1';

/// The `schema` of the chunk indexes this library reads and writes.
const int chunkIndexSchema = 1;

/// The sizes a chunker may have: the powers of two from 64 KiB to 4 MiB.
const List<int> chunkerSizes = <int>[
  1 << 16,
  1 << 17,
  1 << 18,
  1 << 19,
  1 << 20,
  1 << 21,
  1 << 22,
];

/// The most a client joins into one range, in bytes: a range is held in memory
/// while its chunks are checked.
const int rangeLimit = 8 << 20;

DocumentException _unusable(String message) =>
    DocumentException('a chunk index that cannot be used: $message', 'chunks');

IntegrityException _refused(String message) => IntegrityException(
  'a chunk or a file that does not match its index: $message',
);

/// The gear table G of SPEC.md § 22.2, as (high, low) 32-bit halves: for each
/// byte value, the first 8 bytes, big-endian, of the SHA-256 of
/// `lantern-cdc-1` followed by the byte.
final List<(int, int)> _gear = List<(int, int)>.generate(256, (value) {
  final input = Uint8List.fromList([...utf8.encode(chunkerAlgorithm), value]);
  final sum = sha256(input);
  int word(int at) =>
      sum[at] * 0x1000000 +
      (sum[at + 1] << 16) +
      (sum[at + 2] << 8) +
      sum[at + 3];
  return (word(0), word(4));
}, growable: false);

/// The gear table G of SPEC.md § 22.2 as 16 lower-case hex digits per byte
/// value (for the vectors).
String gearHex(int value) {
  final (high, low) = _gear[value];
  return high.toRadixString(16).padLeft(8, '0') +
      low.toRadixString(16).padLeft(8, '0');
}

/// Whether [size] is one a chunker may have.
bool validChunkerSize(int size) => chunkerSizes.contains(size);

/// A chunker's least and most chunk, and the bits of its mask (SPEC.md
/// § 22.2).
///
/// Throws a [DocumentException] for a size that is not a power of two from
/// 65,536 to 4,194,304.
({int min, int max, int bits}) chunkBounds(int size) {
  if (!validChunkerSize(size)) {
    throw DocumentException(
      'a power of two from 65536 to 4194304, not $size',
      'size',
    );
  }
  return (min: size ~/ 4, max: size * 4, bits: size.bitLength - 1);
}

/// A chunk of a file: where it starts and how long it is.
final class Cut {
  /// Its first byte.
  final int offset;

  /// Its length.
  final int length;

  /// A cut.
  const Cut(this.offset, this.length);

  @override
  bool operator ==(Object other) =>
      other is Cut && other.offset == offset && other.length == length;

  @override
  int get hashCode => Object.hash(offset, length);

  @override
  String toString() => 'Cut($offset, $length)';
}

/// The bytes `offset .. offset + length` of [data], when they are there.
Uint8List? _span(Uint8List data, int offset, int length) {
  if (offset < 0 || length < 0 || offset + length > data.length) {
    return null;
  }
  return Uint8List.sublistView(data, offset, offset + length);
}

/// The chunks of [data] for a chunker of [size], as `lantern-cdc-1` cuts it
/// (SPEC.md § 22.2): a chunk ends at the end of the data, after the first byte
/// from its `min`-th on whose gear hash has its top bits clear, or at its
/// `max`-th.
///
/// Throws a [DocumentException] for a [size] the chunker does not have.
List<Cut> cutFile(Uint8List data, int size) {
  final bounds = chunkBounds(size);
  final min = bounds.min;
  final max = bounds.max;
  // The mask's top `bits` bits are all in the high half (bits is 16 to 22).
  final maskHigh = 0x100000000 - (1 << (32 - bounds.bits));
  final out = <Cut>[];
  var start = 0;
  while (start < data.length) {
    final left = data.length - start;
    if (left <= min) {
      out.add(Cut(start, left));
      break;
    }
    final end = start + (max < left ? max : left);
    var at = end;
    var high = 0;
    var low = 0;
    for (var i = start + min; i < end; i++) {
      // h = (h << 1) + G[byte], modulo 2^64.
      final (gearHigh, gearLow) = _gear[data[i]];
      final shiftedLow = (low * 2) % 0x100000000;
      final shiftedHigh =
          (high * 2 + (low >= 0x80000000 ? 1 : 0)) % 0x100000000;
      final sumLow = shiftedLow + gearLow;
      low = sumLow % 0x100000000;
      high =
          (shiftedHigh + gearHigh + (sumLow >= 0x100000000 ? 1 : 0)) %
          0x100000000;
      if ((high & maskHigh) == 0) {
        at = i + 1;
        break;
      }
    }
    out.add(Cut(start, at - start));
    start = at;
  }
  return out;
}

/// The chunker's size a server may choose for a file of [length] bytes (SPEC.md
/// § 22.1): the smallest from 64 KiB whose chunks stay about 16,384 and,
/// whatever the bytes, within the limit of 100,000; `null` for a file too large
/// for any.
int? chunkSizeFor(int length) {
  bool fits(int size) => length ~/ (size ~/ 4 + 1) < limits.chunks;
  for (final size in chunkerSizes) {
    if (fits(size) && length <= size * 16384) {
      return size;
    }
  }
  final last = chunkerSizes.last;
  return fits(last) ? last : null;
}

/// A chunk of an index: its size and the SHA-256 of its bytes.
final class ChunkEntry {
  /// Its size in bytes.
  final int size;

  /// The SHA-256 of its bytes, lower-case hex.
  final String sha256;

  /// A chunk.
  const ChunkEntry(this.size, this.sha256);

  @override
  bool operator ==(Object other) =>
      other is ChunkEntry && other.size == size && other.sha256 == sha256;

  @override
  int get hashCode => Object.hash(size, sha256);
}

/// A chunk index (SPEC.md § 22.1), its chunks typed.
final class ChunkList {
  /// The SHA-256 of the whole file.
  final String sha256;

  /// The file's size.
  final int size;

  /// The chunker's size.
  final int chunkerSize;

  /// The chunks, in the file's order.
  final List<ChunkEntry> chunks;

  /// A chunk list.
  const ChunkList({
    required this.sha256,
    required this.size,
    required this.chunkerSize,
    required this.chunks,
  });
}

/// A file's chunk index (SPEC.md § 22.1): its document and its canonical bytes
/// (§ 2.3), those whose size and SHA-256 the app's or package's `chunks`
/// gives. [size] is the chunker's, [chunkSizeFor]'s when `null`.
///
/// Throws a [DocumentException] for a file too large for an index, or a [size]
/// the chunker does not have.
(ChunkList, Uint8List) buildChunkIndex(Uint8List data, [int? size]) {
  final chosen =
      size ??
      chunkSizeFor(data.length) ??
      (throw const DocumentException('a file too large for a chunk index'));
  final entries = <ChunkEntry>[
    for (final cut in cutFile(data, chosen))
      ChunkEntry(
        cut.length,
        sha256Hex(
          Uint8List.sublistView(data, cut.offset, cut.offset + cut.length),
        ),
      ),
  ];
  final list = ChunkList(
    sha256: sha256Hex(data),
    size: data.length,
    chunkerSize: chosen,
    chunks: entries,
  );
  final raw = canonicalBytes(<String, Object?>{
    'schema': chunkIndexSchema,
    'sha256': list.sha256,
    'size': list.size,
    'chunker': <String, Object?>{'alg': chunkerAlgorithm, 'size': chosen},
    'chunks': [
      for (final c in entries) <Object?>[c.size, c.sha256],
    ],
  });
  return (list, raw);
}

/// An app's or package's `chunks`: where the index is, and its size and
/// SHA-256.
ChunksRef chunksRefFor(String url, Uint8List index) =>
    ChunksRef(url: url, size: index.length, sha256: sha256Hex(index));

/// The index a client may use for the file of [sha256] and [size], from the
/// bytes [raw] it read at `reference.url` (SPEC.md § 22.3, L-22.3-1): their
/// size and SHA-256 those of [reference], a document of `schema` 1 (above it:
/// absent), naming that file, by a chunker it knows, with chunks of 1 byte to
/// the chunker's `max` whose sizes add up to the file's, 100,000 at most, their
/// SHA-256 in lower case.
///
/// Throws a [DocumentException] for an index a client cannot use: it reads the
/// whole file instead (L-22.3-4).
ChunkList readChunkIndex(
  Uint8List raw,
  ChunksRef reference,
  String sha256,
  int size,
) {
  if (!isLowerSha256(reference.sha256)) {
    throw _unusable('no SHA-256 to compare it with');
  }
  if (reference.size != raw.length || raw.length > limits.chunkIndex) {
    throw _unusable(
      '${raw.length} bytes, not the ${reference.size} the document gives '
      '(or above ${limits.chunkIndex})',
    );
  }
  if (sha256Hex(raw) != reference.sha256) {
    throw _unusable('its SHA-256 is not the one the document gives');
  }
  final doc = limits.loadJson(raw, limits.chunkIndex, 'chunk index');
  final int found;
  try {
    found = schemaOf(doc, 'chunk index');
  } on DocumentException {
    throw _unusable('not a document');
  }
  if (found != chunkIndexSchema) {
    throw _unusable('schema $found, which this client does not read');
  }
  if (doc is! Map<Object?, Object?>) {
    throw _unusable('not a document');
  }
  final chunker = doc['chunker'];
  final alg = chunker is Map<Object?, Object?> ? chunker['alg'] : null;
  final chunkerSizeValue = chunker is Map<Object?, Object?>
      ? chunker['size']
      : null;
  if (alg != chunkerAlgorithm ||
      chunkerSizeValue is! int ||
      !validChunkerSize(chunkerSizeValue)) {
    throw _unusable('a chunker this client does not know');
  }
  if (doc['sha256'] != sha256 || doc['size'] != size) {
    throw _unusable('the index of another file');
  }
  final entries = doc['chunks'];
  if (entries is! List<Object?> || entries.length > limits.chunks) {
    throw _unusable('chunks: a list of ${limits.chunks} at most');
  }
  final max = chunkBounds(chunkerSizeValue).max;
  final chunks = <ChunkEntry>[];
  var total = 0;
  for (final entry in entries) {
    if (entry is! List<Object?> || entry.length != 2) {
      throw _unusable('a chunk of another form');
    }
    final n = entry[0];
    final hash = entry[1];
    if (n is! int || hash is! String) {
      throw _unusable('a chunk of another form');
    }
    if (n < 1 || n > max || !isLowerSha256(hash)) {
      throw _unusable('a chunk of another form');
    }
    total += n;
    chunks.add(ChunkEntry(n, hash));
  }
  if (total != size) {
    throw _unusable("its chunks add up to $total bytes, not the file's $size");
  }
  return ChunkList(
    sha256: sha256,
    size: size,
    chunkerSize: chunkerSizeValue,
    chunks: chunks,
  );
}

/// Where a chunk's bytes come from: a seed, at an offset in it, or a range of
/// the file to read.
final class Piece {
  /// The seed's place in the list; `null` for a chunk to read.
  final int? seed;

  /// The offset of the chunk in the seed (0 for a chunk to read).
  final int at;

  /// From a seed, at [at] in it.
  const Piece.seed(int this.seed, this.at);

  /// From a range of the file to read.
  const Piece.read() : seed = null, at = 0;

  /// Whether the bytes come from a seed.
  bool get fromSeed => seed != null;

  @override
  bool operator ==(Object other) =>
      other is Piece && other.seed == seed && other.at == at;

  @override
  int get hashCode => Object.hash(seed, at);
}

/// A chunk of the index: where its bytes are in the file, and where to take
/// them from.
final class PlanEntry {
  /// Its first byte in the file.
  final int offset;

  /// Its length.
  final int length;

  /// The SHA-256 of its bytes.
  final String sha256;

  /// Where its bytes come from.
  final Piece piece;

  /// A plan's entry.
  const PlanEntry(this.offset, this.length, this.sha256, this.piece);
}

/// Where each chunk of a seed is: SHA-256 to the first place of those bytes.
///
/// Throws a [DocumentException] for a [size] the chunker does not have.
Map<String, Cut> seedChunks(Uint8List seed, int size) {
  final out = <String, Cut>{};
  for (final cut in cutFile(seed, size)) {
    final hash = sha256Hex(
      Uint8List.sublistView(seed, cut.offset, cut.offset + cut.length),
    );
    out.putIfAbsent(hash, () => cut);
  }
  return out;
}

/// What a client takes from where (SPEC.md § 22.3): each chunk of the index,
/// from the first seed that has a chunk of the same size and SHA-256 (cut by
/// the index's chunker), or to read.
///
/// Throws a [DocumentException] for a chunker size the library does not have.
List<PlanEntry> deltaPlan(ChunkList index, List<Uint8List> seeds) {
  final found = [for (final seed in seeds) seedChunks(seed, index.chunkerSize)];
  final plan = <PlanEntry>[];
  var offset = 0;
  for (final chunk in index.chunks) {
    var piece = const Piece.read();
    for (var n = 0; n < found.length; n++) {
      final hit = found[n][chunk.sha256];
      if (hit != null && hit.length == chunk.size) {
        piece = Piece.seed(n, hit.offset);
        break;
      }
    }
    plan.add(PlanEntry(offset, chunk.size, chunk.sha256, piece));
    offset += chunk.size;
  }
  return plan;
}

/// A range to read: the file's bytes [start] to [end], inclusive.
final class ByteRange {
  /// The first byte.
  final int start;

  /// The last byte.
  final int end;

  /// A range.
  const ByteRange(this.start, this.end);

  /// The `Range` header's value: `bytes=start-end`.
  String get header => 'bytes=$start-$end';

  @override
  bool operator ==(Object other) =>
      other is ByteRange && other.start == start && other.end == end;

  @override
  int get hashCode => Object.hash(start, end);

  @override
  String toString() => header;
}

/// The ranges a client asks for: the chunks to read, neighbours that touch
/// joined, a range at most [limit] bytes long (0: no limit).
List<ByteRange> rangesOf(List<PlanEntry> plan, [int limit = 0]) {
  final out = <ByteRange>[];
  for (final entry in plan) {
    if (entry.piece.fromSeed) {
      continue;
    }
    final end = entry.offset + entry.length - 1;
    if (out.isNotEmpty) {
      final last = out.last;
      if (entry.offset == last.end + 1 &&
          (limit == 0 || end + 1 - last.start <= limit)) {
        out[out.length - 1] = ByteRange(last.start, end);
        continue;
      }
    }
    out.add(ByteRange(entry.offset, end));
  }
  return out;
}

/// The bytes of the range `start..end` (inclusive) of the file, exactly those.
typedef ReadRange = Future<Uint8List> Function(int start, int end);

/// Gives [write] the file an index describes, piece by piece in order: each
/// chunk from a seed or from a range [read] gives, its SHA-256 checked as it
/// comes (L-22.3-2); then the whole file's size and SHA-256, checked against
/// [sha256] and [size]. [write] receives nothing past the file's size
/// (L-22.3-3). [plan] is [deltaPlan]'s when `null`.
///
/// The file is trusted only when this returns.
///
/// Throws an [IntegrityException] when a range, a chunk or the file does not
/// match: what was written is to be dropped and the file read whole
/// (L-22.3-4); any error of [read] or [write].
Future<void> assemble(
  ChunkList index,
  List<Uint8List> seeds,
  List<PlanEntry>? plan,
  ReadRange read,
  Future<void> Function(Uint8List piece) write,
  String sha256,
  int size,
) async {
  if (index.size != size || index.sha256 != sha256) {
    throw _refused('the index of another file');
  }
  final steps = plan ?? deltaPlan(index, seeds);
  final ranges = rangesOf(steps, rangeLimit);
  var nextRange = 0;
  final whole = Sha256Sink();
  var written = 0;
  ({int start, Uint8List data})? held;
  for (final entry in steps) {
    final Uint8List? piece;
    final seed = entry.piece.seed;
    if (seed != null) {
      piece = seed < seeds.length
          ? _span(seeds[seed], entry.piece.at, entry.length)
          : null;
      if (piece == null) {
        throw _refused('a chunk outside its seed');
      }
    } else {
      var current = held;
      final inside =
          current != null &&
          entry.offset >= current.start &&
          entry.offset < current.start + current.data.length;
      if (!inside) {
        if (nextRange >= ranges.length ||
            ranges[nextRange].start != entry.offset) {
          throw _refused("a range that is not the plan's");
        }
        final range = ranges[nextRange++];
        final data = await read(range.start, range.end);
        if (data.length != range.end - range.start + 1) {
          throw _refused(
            'the range ${range.start}-${range.end} gave ${data.length} bytes',
          );
        }
        current = (start: range.start, data: data);
        held = current;
      }
      piece = _span(current.data, entry.offset - current.start, entry.length);
      if (piece == null) {
        throw _refused('a chunk outside its range');
      }
    }
    if (piece.length != entry.length || sha256Hex(piece) != entry.sha256) {
      throw _refused('the chunk at ${entry.offset} does not match its SHA-256');
    }
    if (written + entry.length > size) {
      throw _refused("more bytes than the file's size");
    }
    whole.add(piece);
    await write(piece);
    written += entry.length;
  }
  if (written != size || whole.closeHex() != sha256.toLowerCase()) {
    throw _refused(
      'the file put together ($written bytes) does not match its sha256',
    );
  }
}
