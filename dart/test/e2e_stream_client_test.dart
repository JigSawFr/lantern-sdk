// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Encrypted clients on streams (SPEC.md § 9.4): the archive and the backup are
// never both held whole.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const String origin = 'https://shelf.example.org';
const String title = '0100ABCD00010000';

Uint8List archiveOf(int size) =>
    Uint8List.fromList([for (var i = 0; i < size; i++) (i * 7) % 241]);

void fill(Uint8List buffer) => buffer.fillRange(0, buffer.length, 5);

Map<String, Object?> saveJson(Uint8List sealed, String keyId) => {
  'schema': 1,
  'platform': 'switch',
  'title_id': title,
  'save_id': 's_1',
  'created': '2026-12-06T10:00:00Z',
  'size': sealed.length,
  'sha256': sha256Hex(sealed),
  'encryption': {'scheme': 'lantern-save-e2e-1', 'key_id': keyId},
};

/// A server for one resumable upload (chunks of 100 000 bytes), or for one
/// download of [body].
final class Fake implements Transport {
  final Uint8List? body;
  final List<int> held = <int>[];
  final List<int> sizes = <int>[];
  Map<String, Object?>? start;
  Fake([this.body]);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    final json = Headers.of({'Content-Type': 'application/json'});
    final path = Uri.parse(request.url).path;
    if (path == '/.well-known/lantern') {
      final file = File('../spec/examples/v1/handshake.json');
      return Response.bytes(200, json, file.readAsBytesSync());
    }
    final data = body;
    if (data != null) {
      return Response.bytes(
        200,
        Headers.of({
          'Content-Type': 'application/octet-stream',
          'Repr-Digest': contentDigest(data),
        }),
        data,
      );
    }
    final example = File('../spec/examples/v1/upload.json');
    if (request.method == 'POST' && path.endsWith('/uploads')) {
      start = jsonDecode(utf8.decode(request.body)) as Map<String, Object?>;
      final upload =
          jsonDecode(example.readAsStringSync()) as Map<String, Object?>;
      upload['chunk_size'] = 100000;
      upload['offset'] = 0;
      upload['upload'] = '/api/lantern/v1/uploads/u_1';
      return Response.bytes(201, json, utf8.encode(jsonEncode(upload)));
    }
    held.addAll(request.body);
    sizes.add(request.body.length);
    if (held.length >= (start!['size']! as int)) {
      final save = jsonDecode(
        File('../spec/examples/v1/save.json').readAsStringSync(),
      );
      return Response.bytes(201, json, utf8.encode(jsonEncode(save)));
    }
    return Response.bytes(204, Headers.of({}), Uint8List(0));
  }

  @override
  void pinSeen(String spki) {}
}

void main() {
  test('a sealed source gives the backup by ranges', () async {
    final key = await SaveKey.fromBytes(Uint8List.fromList(List.filled(32, 3)));
    final header = await newHeader(key, fill);
    for (final size in [
      0,
      1,
      e2eChunk - 1,
      e2eChunk,
      e2eChunk + 1,
      3 * e2eChunk + 5,
    ]) {
      final archive = archiveOf(size);
      final whole = await encryptBackup(key, archive, header);
      final source = await SealedSource.open(
        key,
        header,
        size,
        (start, end) async => Uint8List.sublistView(archive, start, end),
      );
      expect(source.size, whole.length);
      expect(await source.sha256Hex(), sha256Hex(whole));
      for (final piece in [100, e2eChunk, e2eChunk + 16 + 7]) {
        final got = BytesBuilder(copy: false);
        while (got.length < source.size) {
          final part = await source.readAt(got.length, piece);
          expect(part, isNotEmpty);
          expect(part.length, lessThanOrEqualTo(piece));
          got.add(part);
        }
        expect(got.takeBytes(), whole, reason: 'size $size, piece $piece');
      }
      expect(await source.readAt(source.size, 10), isEmpty);
    }
  });

  test('an archive that changes between two passes is refused', () async {
    final key = await SaveKey.fromBytes(Uint8List.fromList(List.filled(32, 4)));
    final header = await newHeader(key, fill);
    final archive = archiveOf(e2eChunk + 600);
    final source = await SealedSource.open(
      key,
      header,
      archive.length,
      (start, end) async => Uint8List.fromList(archive.sublist(start, end)),
    );
    final digest = await source.sha256Hex(); // the digest's pass
    final again = await source.readAt(0, source.size); // the sending's pass
    expect(sha256Hex(again), digest);
    archive[e2eChunk + 5] ^= 0xFF; // the last chunk changes
    expect(
      (await source.readAt(0, e2eHeader + e2eChunk + e2eTag)).length,
      e2eHeader + e2eChunk + e2eTag,
    ); // the first chunk is as it was
    await expectLater(
      source.readAt(0, source.size),
      throwsA(
        isA<RefusedBackupException>().having(
          (e) => e.toString(),
          'message',
          contains('chunk 1'),
        ),
      ),
    );
  });

  test('a big encrypted backup goes up a chunk at a time', () async {
    final fake = Fake();
    final client = Client(
      origin,
      fake,
      const ClientOptions(platform: 'switch', entropy: fill),
    );
    final key = await SaveKey.fromBytes(Uint8List.fromList(List.filled(32, 4)));
    final archive = archiveOf(5 * e2eChunk + 9);
    var largest = 0;
    await client.saveUploadEncryptedResumableFrom(title, archive.length, (
      start,
      end,
    ) async {
      largest = largest > end - start ? largest : end - start;
      return Uint8List.sublistView(archive, start, end);
    }, key);
    expect(fake.sizes.length, greaterThan(3));
    expect(
      fake.sizes.every((n) => n <= 100000),
      isTrue,
      reason: '${fake.sizes}',
    );
    expect(largest, lessThanOrEqualTo(e2eChunk), reason: 'never read whole');
    final start = fake.start!;
    expect(start['size'], encryptedSize(archive.length));
    final sent = Uint8List.fromList(fake.held);
    expect(start['sha256'], sha256Hex(sent));
    expect((start['encryption']! as Map)['key_id'], key.keyId);
    expect(await decryptBackup(key, sent), archive);
  });

  test('a big encrypted backup comes down a chunk at a time', () async {
    final key = await SaveKey.fromBytes(Uint8List.fromList(List.filled(32, 6)));
    final archive = archiveOf(4 * e2eChunk + 3);
    final sealed = await encryptBackup(
      key,
      archive,
      await newHeader(key, fill),
    );
    final client = Client(
      origin,
      Fake(sealed),
      const ClientOptions(platform: 'switch'),
    );
    final save = Save.fromJson(saveJson(sealed, key.keyId));
    final dir = Directory.systemTemp.createTempSync('lantern-e2e-');
    try {
      final out = BytesBuilder(copy: false);
      final writes = <int>[];
      final written = await client.saveDownloadEncryptedTo(
        save,
        key,
        FileSink('${dir.path}/backup.enc'),
        (chunk) async {
          writes.add(chunk.length);
          out.add(chunk);
        },
      );
      expect(written, archive.length);
      expect(writes.length, greaterThan(3));
      expect(writes.every((n) => n <= e2eChunk), isTrue, reason: '$writes');
      expect(out.takeBytes(), archive);
      // Another key: refused before anything is fetched or written.
      final other = await SaveKey.fromBytes(Uint8List(32));
      var none = 0;
      await expectLater(
        client.saveDownloadEncryptedTo(
          save,
          other,
          FileSink('${dir.path}/x'),
          (chunk) async => none += chunk.length,
        ),
        throwsA(isA<RefusedBackupException>()),
      );
      expect(none, 0);
    } finally {
      dir.deleteSync(recursive: true);
    }
  });
}
