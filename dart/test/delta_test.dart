// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Differential downloads (SPEC.md § 22): the client over a scripted server
// that serves ranges, and over the specification's reference server: what it
// reuses, what it reads, and what it refuses before it keeps a byte.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

const String origin = 'https://shelf.example.org';

Uint8List stream(String seed, int size) {
  final out = BytesBuilder();
  for (var i = 0; out.length < size; i++) {
    final counter = ByteData(8)..setUint32(4, i);
    out.add(sha256([...utf8.encode(seed), ...counter.buffer.asUint8List()]));
  }
  return Uint8List.sublistView(out.toBytes(), 0, size);
}

Map<String, Object?> handshake({int deltas = 1}) {
  final file = File('../spec/examples/v1/handshake.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  final hello = (jsonDecode(file.readAsStringSync()) as Map<Object?, Object?>)
      .cast<String, Object?>();
  (hello['features']! as Map<String, Object?>)['deltas'] = deltas;
  return hello;
}

/// A scripted server of one file and its chunk index.
final class Shelf implements Transport {
  final Uint8List newer = stream('newer', 600000);
  late final Uint8List older = Uint8List.fromList([
    ...newer.sublist(0, 200000),
    ...stream('an edit', 5000),
    ...newer.sublist(205000),
  ]);
  late final Uint8List index = buildChunkIndex(newer, 65536).$2;
  late final ChunksRef chunks = chunksRefFor('/index.json', index);
  late final Expected expected = Expected(
    sha256: sha256Hex(newer),
    size: newer.length,
  );

  final List<Request> sent = <Request>[];
  int deltas = 1;
  Uint8List? indexOverride;
  Uint8List Function(Uint8List slice)? tamper;
  String? contentRange;
  String? contentEncoding;

  Headers get _json => Headers.of({'Content-Type': 'application/json'});

  List<String> get ranges => [
    for (final r in sent)
      if (r.headers['Range'] != null && r.url.endsWith('/file.bin'))
        r.headers['Range']!,
  ];

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    final path = Uri.parse(request.url).path;
    switch (path) {
      case '/.well-known/lantern':
        return Response.bytes(
          200,
          _json,
          utf8.encode(jsonEncode(handshake(deltas: deltas))),
        );
      case '/index.json':
        return Response.bytes(200, _json, indexOverride ?? index);
      case '/file.bin':
        final range = request.headers['Range'];
        final headers = Headers.of({
          'Content-Type': 'application/octet-stream',
          'Repr-Digest': formatDigest(expected.sha256)!,
        });
        if (range == null) {
          return Response.bytes(200, headers, newer);
        }
        final m = RegExp(r'^bytes=(\d+)-(\d+)$').firstMatch(range)!;
        final start = int.parse(m[1]!);
        final end = int.parse(m[2]!);
        var slice = Uint8List.sublistView(newer, start, end + 1);
        slice = tamper?.call(slice) ?? slice;
        headers.set(
          'Content-Range',
          contentRange ?? 'bytes $start-$end/${newer.length}',
        );
        final encoding = contentEncoding;
        if (encoding != null) {
          headers.set('Content-Encoding', encoding);
        }
        return Response.bytes(206, headers, slice);
    }
    return Response.bytes(404, Headers(), const []);
  }

  @override
  void pinSeen(String spki) {}
}

Client clientOf(Shelf shelf) => Client(
  origin,
  shelf,
  const ClientOptions(platform: 'switch', entropy: _fill),
);

void _fill(Uint8List buffer) => buffer.fillRange(0, buffer.length, 7);

void main() {
  group('over a scripted server', () {
    late Shelf shelf;
    late Client client;
    late MemorySink sink;

    setUp(() {
      shelf = Shelf();
      client = clientOf(shelf);
      sink = MemorySink();
    });

    test(
      'takes what it holds, reads the ranges it lacks, checks all',
      () async {
        final report = await client.downloadWithSeeds(
          '/file.bin',
          shelf.chunks,
          shelf.expected,
          sink,
          [shelf.older],
        );
        expect(sink.bytes, shelf.newer);
        expect(report, isNotNull);
        expect(report!.reused + report.read, shelf.newer.length);
        expect(report.read, lessThan(shelf.newer.length ~/ 2));
        expect(report.ranges, shelf.ranges.length);
        expect(report.size, shelf.newer.length);
        expect(shelf.ranges, isNotEmpty);
        // Nothing was read whole: every request for the file is a range.
        expect(
          shelf.sent.where((r) => r.url.endsWith('/file.bin')).length,
          shelf.ranges.length,
        );
      },
    );

    test('reads the whole file when it holds nothing of it', () async {
      final report = await client.downloadWithSeeds(
        '/file.bin',
        shelf.chunks,
        shelf.expected,
        sink,
        [Uint8List.fromList(List<int>.filled(300000, 9))],
      );
      expect(report, isNull);
      expect(sink.bytes, shelf.newer);
      expect(shelf.ranges, isEmpty);
    });

    test('reads the whole file with no seed, no index or no family', () async {
      expect(
        await client.downloadWithSeeds(
          '/file.bin',
          shelf.chunks,
          shelf.expected,
          sink,
          const [],
        ),
        isNull,
      );
      expect(sink.bytes, shelf.newer);
      final other = MemorySink();
      expect(
        await client.downloadWithSeeds(
          '/file.bin',
          null,
          shelf.expected,
          other,
          [shelf.older],
        ),
        isNull,
      );
      expect(other.bytes, shelf.newer);
      final withdrawn = Shelf()..deltas = 0;
      final third = MemorySink();
      expect(
        await clientOf(withdrawn).downloadWithSeeds(
          '/file.bin',
          withdrawn.chunks,
          withdrawn.expected,
          third,
          [withdrawn.older],
        ),
        isNull,
      );
      expect(third.bytes, withdrawn.newer);
      expect(
        withdrawn.sent.where((r) => r.url.endsWith('/index.json')),
        isEmpty,
        reason: 'a withdrawn family is not asked for its index',
      );
      expect(shelf.ranges, isEmpty);
    });

    test('falls back to the whole file when the index is not usable', () async {
      Future<void> check(Uint8List index) async {
        final s = Shelf()..indexOverride = index;
        final out = MemorySink();
        // The reference names the index the server sends, bytes and all.
        final ref = chunksRefFor('/index.json', index);
        final report = await clientOf(
          s,
        ).downloadWithSeeds('/file.bin', ref, s.expected, out, [s.older]);
        expect(report, isNull);
        expect(out.bytes, s.newer);
        expect(s.ranges, isEmpty);
      }

      final (list, _) = buildChunkIndex(shelf.newer, 65536);
      Uint8List doc(Map<String, Object?> change) => canonicalBytes({
        'schema': 1,
        'sha256': list.sha256,
        'size': list.size,
        'chunker': {'alg': chunkerAlgorithm, 'size': 65536},
        'chunks': [
          for (final c in list.chunks) [c.size, c.sha256],
        ],
        ...change,
      });
      await check(doc({'schema': 2}));
      await check(doc({'sha256': sha256Hex(shelf.older)}));
      await check(
        doc({
          'chunker': {'alg': 'other', 'size': 65536},
        }),
      );
      await check(Uint8List.fromList(utf8.encode('not json')));
      // An index whose bytes are not those the document names.
      final s = Shelf()..indexOverride = doc({});
      final out = MemorySink();
      final lying = ChunksRef(
        url: '/index.json',
        size: s.index.length,
        sha256: sha256Hex(Uint8List(3)),
      );
      expect(
        await clientOf(
          s,
        ).downloadWithSeeds('/file.bin', lying, s.expected, out, [s.older]),
        isNull,
      );
      expect(out.bytes, s.newer);
    });

    for (final (name, setup) in <(String, void Function(Shelf))>[
      (
        'a range with a flipped byte',
        (s) {
          s.tamper = (slice) => Uint8List.fromList(slice)..[3] ^= 1;
        },
      ),
      (
        'a range that is another range',
        (s) {
          s.contentRange = 'bytes 0-9/${s.newer.length}';
        },
      ),
      (
        'a range served with an encoding',
        (s) {
          s.contentEncoding = 'gzip';
        },
      ),
      (
        'a range that is a byte short',
        (s) {
          s.tamper = (slice) =>
              Uint8List.sublistView(slice, 0, slice.length - 1);
        },
      ),
    ]) {
      test('falls back to the whole file after $name', () async {
        final s = Shelf();
        setup(s);
        final out = MemorySink();
        final report = await clientOf(
          s,
        ).downloadWithSeeds('/file.bin', s.chunks, s.expected, out, [s.older]);
        expect(report, isNull);
        expect(out.bytes, s.newer, reason: 'what was written was dropped');
        expect(s.ranges, isNotEmpty);
        expect(
          s.sent.where(
            (r) => r.url.endsWith('/file.bin') && r.headers['Range'] == null,
          ),
          hasLength(1),
        );
      });
    }

    test('refuses a chunk index that is not on the server\'s origin', () async {
      final away = ChunksRef(
        url: 'https://elsewhere.example.org/index.json',
        size: shelf.index.length,
        sha256: sha256Hex(shelf.index),
      );
      final report = await client.downloadWithSeeds(
        '/file.bin',
        away,
        shelf.expected,
        sink,
        [shelf.older],
      );
      expect(report, isNull);
      expect(sink.bytes, shelf.newer);
      expect(
        shelf.sent.where((r) => r.url.contains('elsewhere')),
        isEmpty,
        reason: 'nothing is sent to another origin',
      );
    });

    test('refuses a file that is not the one its document names', () async {
      final wrong = Expected(sha256: sha256Hex(shelf.older), size: 1);
      await expectLater(
        client.downloadWithSeeds('/file.bin', null, wrong, sink, const []),
        throwsA(isA<IntegrityException>()),
      );
    });
  });

  group('against the reference server', () {
    late Served server;
    late IoTransport transport;
    late Client client;

    setUpAll(() async {
      server = await reference(['--public']);
      transport = IoTransport();
      client = Client(server.text('url'), transport, const ClientOptions())
        ..setToken(server.text('token'));
    });
    tearDownAll(() async {
      transport.close(force: true);
      await server.stop();
    });

    test('puts the newer version together from the older', () async {
      expect(await client.offers('deltas'), isTrue);
      final apps = [
        for (final app in await client.allApps(
          const AppsOptions(platform: 'switch'),
        ))
          if (app.chunks != null && app.appId == '0100ABCD00010800') app,
      ]..sort((a, b) => a.versionCode.compareTo(b.versionCode));
      expect(apps.length, greaterThanOrEqualTo(2));
      final older = MemorySink();
      await client.downloadApp(apps.first, older);
      final index = await transport.send(
        Request(
          method: 'GET',
          url: Uri.parse(
            server.text('url'),
          ).resolve(apps.last.chunks!.url).toString(),
          headers: Headers.of({
            'Authorization': 'Bearer ${server.text('token')}',
            'Accept-Encoding': 'identity',
          }),
        ),
        timeout: const Duration(seconds: 30),
      );
      final raw = await readBody(index.body, 8 << 20, 'index');
      final sink = MemorySink();
      final report = await client.downloadAppWithSeeds(apps.last, sink, [
        older.bytes,
      ]);
      expect(sha256Hex(sink.bytes), apps.last.sha256);
      expect(report, isNotNull);
      expect(report!.reused + report.read, apps.last.size);
      expect(report.read, lessThan(apps.last.size ~/ 2));
      // The index of the reference is the one this library cuts.
      final read = readChunkIndex(
        raw,
        apps.last.chunks!,
        apps.last.sha256,
        apps.last.size,
      );
      expect(buildChunkIndex(sink.bytes, read.chunkerSize).$2, raw);
    });
  }, skip: skipWithoutPython);
}
