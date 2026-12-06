// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Differential updates (SPEC.md § 22): the chunker, the index and the plan
// against the specification's vectors, and the checks a client makes before it
// keeps a byte.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Map<String, Object?> vectors() {
  final file = File('../spec/vectors/chunks.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
}

Map<String, Object?> obj(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();
List<Object?> arr(Object? v) => v! as List<Object?>;

/// The vectors' bytes: SHA-256(seed ‖ i, i on 8 bytes big-endian), cut to
/// [size].
Uint8List stream(String seed, int size) {
  final out = BytesBuilder();
  for (var i = 0; out.length < size; i++) {
    final counter = ByteData(8)..setUint32(4, i);
    out.add(sha256([...utf8.encode(seed), ...counter.buffer.asUint8List()]));
  }
  return Uint8List.sublistView(out.toBytes(), 0, size);
}

Uint8List original() => stream('lantern-cdc-1 vector', 1000000);

Uint8List fileOf(Map<String, Object?> testCase, Uint8List base) {
  final file = obj(testCase['file']);
  if (file['zeros'] case final int zeros) {
    return Uint8List(zeros);
  }
  if (file.containsKey('edit')) {
    return Uint8List.fromList([
      ...base.sublist(0, 300000),
      ...stream('an insertion', 777),
      ...base.sublist(300000, 700000),
      ...base.sublist(710000),
    ]);
  }
  return stream(file['seed']! as String, file['size']! as int);
}

void main() {
  test('the gear table is the one the specification gives', () {
    final gear = obj(vectors()['gear']);
    expect([for (var i = 0; i < 4; i++) gearHex(i)], arr(gear['first']));
    expect(gearHex(255), gear['last']);
    expect(
      sha256Hex([for (var i = 0; i < 256; i++) ...fromHex(gearHex(i))!]),
      gear['sha256'],
    );
  });

  test('files are cut and indexed as the vectors say', () {
    final base = original();
    for (final raw in arr(vectors()['cases'])) {
      final testCase = obj(raw);
      final name = testCase['name'];
      final data = fileOf(testCase, base);
      expect(sha256Hex(data), testCase['file_sha256'], reason: '$name');
      final size = obj(testCase['chunker'])['size']! as int;
      expect(
        cutFile(data, size).map((c) => c.offset).toList(),
        arr(testCase['cuts']),
        reason: '$name',
      );
      final (list, index) = buildChunkIndex(data, size);
      expect(utf8.decode(index), testCase['index'], reason: '$name');
      expect(index.length, testCase['index_size']);
      expect(sha256Hex(index), testCase['index_sha256']);
      expect(
        [
          for (final c in list.chunks) [c.size, c.sha256],
        ],
        arr(testCase['chunks']),
        reason: '$name',
      );
      // The index a client reads is the one a server wrote.
      final reference = chunksRefFor('v1/chunks/x', index);
      final read = readChunkIndex(
        index,
        reference,
        sha256Hex(data),
        data.length,
      );
      expect(read.chunks, list.chunks, reason: '$name');
      expect(read.chunkerSize, size);
    }
  });

  test('the chunker keeps to its bounds', () {
    for (final size in chunkerSizes) {
      final b = chunkBounds(size);
      expect((b.min, b.max, 1 << b.bits), (size ~/ 4, size * 4, size));
    }
    for (final bad in [0, 1, 65535, 65537, 8388608]) {
      expect(() => chunkBounds(bad), throwsA(isA<DocumentException>()));
      expect(
        () => cutFile(Uint8List(1), bad),
        throwsA(isA<DocumentException>()),
      );
    }
    expect(chunkSizeFor(0), 65536);
    expect(chunkSizeFor(1 << 30), 65536);
    expect(chunkSizeFor(1 << 31), 131072);
    expect(chunkSizeFor(1 << 45), isNull);
    final data = stream('bounds', 3000000);
    final cuts = cutFile(data, 65536);
    expect(cuts.fold<int>(0, (s, c) => s + c.length), 3000000);
    for (var n = 0; n < cuts.length; n++) {
      expect(cuts[n].length, lessThanOrEqualTo(262144));
      if (n + 1 < cuts.length) {
        expect(cuts[n].length, greaterThanOrEqualTo(16384));
      }
    }
  });

  group('the newer version, put together from the older', () {
    late Uint8List base;
    late Uint8List data;
    late ChunkList list;
    late Uint8List index;

    setUp(() {
      final v = vectors();
      base = original();
      data = fileOf(obj(arr(v['cases'])[4]), base);
      (list, index) = buildChunkIndex(data, 65536);
      expect(sha256Hex(index), obj(v['update'])['index_sha256']);
    });

    test('reuses the chunks the older bytes hold', () {
      final update = obj(vectors()['update']);
      final plan = deltaPlan(list, [base]);
      final wanted = arr(update['plan']);
      expect(plan, hasLength(wanted.length));
      for (var i = 0; i < plan.length; i++) {
        final w = obj(wanted[i]);
        expect(plan[i].offset, w['offset']);
        expect(plan[i].length, w['size']);
        expect(plan[i].sha256, w['sha256']);
        final seed = plan[i].piece.seed;
        expect(
          seed == null ? 'read' : 'seed at ${plan[i].piece.at}',
          w['from'],
        );
        expect(seed, anyOf(isNull, 0));
      }
      final ranges = rangesOf(plan);
      expect(ranges.map((r) => r.header).toList(), arr(update['ranges']));
      expect(
        ranges.fold<int>(0, (s, r) => s + r.end - r.start + 1),
        update['read'],
      );
      // A limit splits what touches.
      final all = rangesOf([
        PlanEntry(0, 10, 'a', const Piece.read()),
        PlanEntry(10, 10, 'b', const Piece.read()),
      ], 15);
      expect(all, hasLength(2));
    });

    test('assembles the file, reading only the ranges of the plan', () async {
      final asked = <String>[];
      final out = BytesBuilder();
      await assemble(
        list,
        [base],
        null,
        (start, end) async {
          asked.add('bytes=$start-$end');
          return Uint8List.sublistView(data, start, end + 1);
        },
        (piece) async => out.add(piece),
        sha256Hex(data),
        data.length,
      );
      expect(out.takeBytes(), data);
      expect(asked, arr(obj(vectors()['update'])['ranges']));
    });

    test('refuses a range that is not the bytes of the index', () async {
      final out = BytesBuilder();
      Future<void> run(Future<Uint8List> Function(int, int) read) => assemble(
        list,
        [base],
        null,
        read,
        (piece) async => out.add(piece),
        sha256Hex(data),
        data.length,
      );
      // A flipped byte.
      await expectLater(
        run((s, e) async {
          final got = Uint8List.fromList(data.sublist(s, e + 1));
          got[got.length ~/ 2] ^= 1;
          return got;
        }),
        throwsA(isA<IntegrityException>()),
      );
      // One byte short, and one over.
      await expectLater(
        run((s, e) async => Uint8List.sublistView(data, s, e)),
        throwsA(isA<IntegrityException>()),
      );
      await expectLater(
        run((s, e) async => Uint8List.sublistView(data, s, e + 2)),
        throwsA(isA<IntegrityException>()),
      );
      // A seed that is not the one the plan was made from.
      await expectLater(
        assemble(
          list,
          [Uint8List.fromList(base.reversed.toList())],
          deltaPlan(list, [base]),
          (s, e) async => Uint8List.sublistView(data, s, e + 1),
          (piece) async {},
          sha256Hex(data),
          data.length,
        ),
        throwsA(isA<IntegrityException>()),
      );
      // The index of another file.
      await expectLater(
        assemble(
          list,
          [base],
          null,
          (s, e) async => Uint8List.sublistView(data, s, e + 1),
          (piece) async {},
          sha256Hex(base),
          base.length,
        ),
        throwsA(isA<IntegrityException>()),
      );
    });

    test('hands nothing past the file\'s size to the sink', () async {
      var written = 0;
      await expectLater(
        assemble(
          list,
          [base],
          null,
          (s, e) async => Uint8List.sublistView(data, s, e + 1),
          (piece) async => written += piece.length,
          sha256Hex(data),
          data.length - 1,
        ),
        throwsA(isA<IntegrityException>()),
      );
      expect(written, lessThanOrEqualTo(data.length));
    });
  });

  test('refuses the indexes the vectors name, and reads the whole file', () {
    for (final raw in arr(vectors()['refused'])) {
      final testCase = obj(raw);
      final index = Uint8List.fromList(
        utf8.encode(testCase['index']! as String),
      );
      final reference = ChunksRef.fromJson(testCase['chunks']);
      expect(
        () => readChunkIndex(
          index,
          reference,
          testCase['file_sha256']! as String,
          testCase['file_size']! as int,
        ),
        throwsA(isA<DocumentException>()),
        reason: '${testCase['name']}',
      );
    }
  });

  test('reads an index with a field it does not know, and not a newer one', () {
    final data = stream('unknown', 5000);
    final (list, _) = buildChunkIndex(data, 65536);
    Uint8List doc(Map<String, Object?> extra) => canonicalBytes({
      'schema': 1,
      'sha256': list.sha256,
      'size': list.size,
      'chunker': {'alg': chunkerAlgorithm, 'size': 65536},
      'chunks': [
        for (final c in list.chunks) [c.size, c.sha256],
      ],
      ...extra,
    });
    ChunkList read(Uint8List raw) =>
        readChunkIndex(raw, chunksRefFor('x', raw), list.sha256, list.size);
    expect(read(doc({'later': 'field'})).chunks, list.chunks);
    expect(() => read(doc({'schema': 2})), throwsA(isA<DocumentException>()));
    final absent = canonicalBytes({'sha256': list.sha256});
    expect(() => read(absent), throwsA(isA<DocumentException>()));
  });
}
