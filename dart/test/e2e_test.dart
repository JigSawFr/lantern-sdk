// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// End-to-end encrypted backups (SPEC.md § 9.4) against the specification's
// vectors, byte for byte.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Map<String, Object?> obj(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();
List<Object?> arr(Object? v) => v! as List<Object?>;

final Map<String, Object?> vectors = () {
  final file = File('../spec/vectors/encrypted-saves.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return obj(jsonDecode(file.readAsStringSync()));
}();

Uint8List hex(Object? text) => fromHex(text! as String)!;

/// A backup's archive: hex, or `size` bytes of `i % 251`.
Uint8List archiveOf(Object? archive) {
  if (archive is String) {
    return hex(archive);
  }
  final size = obj(archive)['size']! as int;
  return Uint8List.fromList([for (var i = 0; i < size; i++) i % 251]);
}

/// A backup, made as the vectors say.
Future<Uint8List> backupOf(Map<String, Object?> backup) async {
  final key = await SaveKey.fromBytes(hex(backup['save_key']));
  final header = await makeHeader(
    key,
    hex(backup['file_key']),
    hex(backup['wrap_nonce']),
  );
  expect(toHex(header), backup['header'], reason: '${backup['name']}');
  return encryptBackup(key, archiveOf(backup['archive']), header);
}

void main() {
  test('HKDF, and XChaCha20-Poly1305 with its tags', () async {
    for (final raw in arr(obj(vectors['primitives'])['hkdf_sha256'])) {
      final v = obj(raw);
      final okm = await hkdfSha256(
        hex(v['ikm']),
        utf8.encode(v['info']! as String),
        v['length']! as int,
        salt: hex(v['salt']),
      );
      expect(toHex(okm), v['okm']);
    }
    for (final raw in arr(obj(vectors['primitives'])['xchacha20poly1305'])) {
      final v = obj(raw);
      final sealed = await xchacha20Poly1305Seal(
        hex(v['key']),
        hex(v['nonce']),
        hex(v['plaintext']),
        hex(v['aad']),
      );
      expect(toHex(sealed), v['sealed']);
      final opened = await xchacha20Poly1305Open(
        hex(v['key']),
        hex(v['nonce']),
        sealed,
        hex(v['aad']),
      );
      expect(opened, hex(v['plaintext']));
      final changed = Uint8List.fromList(sealed)..[0] ^= 1;
      expect(
        await xchacha20Poly1305Open(
          hex(v['key']),
          hex(v['nonce']),
          changed,
          hex(v['aad']),
        ),
        isNull,
      );
    }
    await expectLater(
      xchacha20Poly1305Seal(Uint8List(31), Uint8List(24), [], []),
      throwsA(isA<DocumentException>()),
    );
    await expectLater(
      hkdfSha256([1], [], 0),
      throwsA(isA<DocumentException>()),
    );
  });

  test('a save key has its id, wrapping key, phrase and QR text', () async {
    for (final raw in arr(vectors['keys'])) {
      final v = obj(raw);
      final key = await SaveKey.fromBytes(hex(v['save_key']));
      expect(key.keyId, v['key_id']);
      expect(toHex(key.wrappingKey), v['wrapping_key']);
      expect(key.phrase, v['phrase']);
      expect(key.qr, v['qr']);
      expect((await SaveKey.fromPhrase(key.phrase)).raw, key.raw);
      expect((await SaveKey.fromQr(key.qr)).raw, key.raw);
      expect('$key', isNot(contains(v['save_key']! as String)));
    }
    await expectLater(
      SaveKey.fromQr('LANTERN-KEY:222J62S6'),
      throwsA(isA<DocumentException>()),
    );
    await expectLater(
      SaveKey.fromBytes(Uint8List(31)),
      throwsA(isA<DocumentException>()),
    );
  });

  test('a new key comes from the caller\'s random bytes', () async {
    final key = await SaveKey.generate(
      (buffer) => buffer.setAll(0, List<int>.generate(buffer.length, (i) => i)),
    );
    expect(key.keyId, '35fc8ba7d2ac8329');
  });

  test('phrases are accepted or refused as the vectors say', () async {
    for (final raw in arr(vectors['phrases'])) {
      final v = obj(raw);
      final result = SaveKey.fromPhrase(v['phrase']! as String);
      if (v['accepted']! as bool) {
        expect(
          (await result).keyId,
          '15d65cfba86a1bce',
          reason: '${v['name']}',
        );
      } else {
        await expectLater(
          result,
          throwsA(isA<DocumentException>()),
          reason: '${v['name']}',
        );
      }
    }
  });

  test('backups are the vectors\' bytes, and open again', () async {
    for (final raw in arr(vectors['backups'])) {
      final v = obj(raw);
      final sealed = await backupOf(v);
      expect(sealed.length, v['size']);
      expect(sealed.length, encryptedSize(archiveOf(v['archive']).length));
      expect(sha256Hex(sealed), v['sha256'], reason: '${v['name']}');
      final key = await SaveKey.fromBytes(hex(v['save_key']));
      expect(keyIdOf(sealed), key.keyId);
      expect(
        await decryptBackup(key, sealed),
        archiveOf(v['archive']),
        reason: '${v['name']}',
      );
      final tags = v['chunk_tags'];
      if (tags is List<Object?>) {
        for (var i = 0; i < tags.length; i++) {
          final end = i + 1 == tags.length
              ? sealed.length
              : e2eHeader + (i + 1) * (e2eChunk + e2eTag);
          expect(toHex(sealed.sublist(end - e2eTag, end)), tags[i]);
        }
      }
    }
  });

  test('a backup that was changed does not open', () async {
    final byName = {
      for (final raw in arr(vectors['backups'])) obj(raw)['name']: obj(raw),
    };
    for (final raw in arr(vectors['refused'])) {
      final v = obj(raw);
      final name = '${v['name']}';
      final backup = v['backup'];
      var data = backup == null
          ? Uint8List.fromList([0x50, 0x4b, 5, 6, ...List<int>.filled(18, 0)])
          : await backupOf(byName[backup]!);
      final op = v['operation']! as String;
      if (op.startsWith('flip bit 0 of byte ')) {
        data[int.parse(op.substring('flip bit 0 of byte '.length))] ^= 1;
      } else if (op == 'flip bit 0 of the last byte') {
        data[data.length - 1] ^= 1;
      } else if (op == 'drop the last byte') {
        data = data.sublist(0, data.length - 1);
      } else if (op.startsWith('keep the first ')) {
        data = data.sublist(0, 88 + 65552);
      } else if (op == 'append 16 zero bytes') {
        data = Uint8List.fromList([...data, ...Uint8List(16)]);
      } else if (op == 'swap the two chunks') {
        const size = e2eChunk + e2eTag;
        data = Uint8List.fromList([
          ...data.sublist(0, e2eHeader),
          ...data.sublist(e2eHeader + size),
          ...data.sublist(e2eHeader, e2eHeader + size),
        ]);
      }
      expect(sha256Hex(data), v['sha256'], reason: name);
      final key = await SaveKey.fromBytes(hex(v['save_key']));
      await expectLater(
        decryptBackup(key, data),
        throwsA(isA<RefusedBackupException>()),
        reason: name,
      );
    }
  });

  test('says why a backup is refused', () async {
    final key = await SaveKey.fromBytes(Uint8List(32));
    final header = await newHeader(key, (b) => b.fillRange(0, b.length, 7));
    final two = await encryptBackup(key, Uint8List(70000), header);
    expect(await decryptBackup(key, two), Uint8List(70000));
    Future<String> why(Uint8List data) async {
      try {
        await decryptBackup(key, data);
      } on RefusedBackupException catch (e) {
        return e.message;
      }
      return 'opened';
    }

    const size = e2eChunk + e2eTag;
    expect(
      await why(two.sublist(0, e2eHeader + size)),
      contains('not marked last'),
    );
    expect(await why(two.sublist(0, 40)), contains('header is cut'));
    expect(
      await why(Uint8List.fromList([...two.sublist(0, 20), ...Uint8List(100)])),
      contains('does not open'),
    );
    final other = await SaveKey.fromBytes(Uint8List(32)..[0] = 1);
    expect(await () async {
      try {
        await decryptBackup(other, two);
      } on RefusedBackupException catch (e) {
        return e.message;
      }
      return '';
    }(), contains('a backup of the key'));
    // A header another key sealed is not opened for an encryption.
    await expectLater(
      encryptBackup(other, Uint8List(1), header),
      throwsA(isA<RefusedBackupException>()),
    );
  });

  test('the header of a request names the key', () {
    expect(
      encryptionHeader('15d65cfba86a1bce'),
      'lantern-save-e2e-1; key_id=15d65cfba86a1bce',
    );
  });

  group('streams', () {
    Stream<List<int>> trickle(List<int> data, int step) async* {
      for (var at = 0; at < data.length; at += step) {
        yield data.sublist(
          at,
          at + step > data.length ? data.length : at + step,
        );
      }
    }

    test('give the same backup in chunks, and open', () async {
      final key = await SaveKey.fromBytes(List.filled(32, 3));
      final header = await newHeader(key, (b) => b.fillRange(0, b.length, 5));
      for (final size in [
        0,
        1,
        e2eChunk - 1,
        e2eChunk,
        e2eChunk + 1,
        3 * e2eChunk,
      ]) {
        final archive = Uint8List.fromList([
          for (var i = 0; i < size; i++) i % 249,
        ]);
        final whole = await encryptBackup(key, archive, header);
        final parts = await encryptStream(
          key,
          trickle(archive, 1000),
          header,
        ).toList();
        expect(parts.expand((p) => p).toList(), whole, reason: '$size');
        expect(
          parts.every(
            (p) => p.length <= e2eChunk + e2eTag || p.length == e2eHeader,
          ),
          isTrue,
        );
        final opened = await decryptStream(key, trickle(whole, 777)).toList();
        expect(opened.expand((p) => p).toList(), archive, reason: '$size');
        expect(opened.every((p) => p.length <= e2eChunk), isTrue);
      }
    });

    test('refuse what the buffers refuse', () async {
      final key = await SaveKey.fromBytes(List.filled(32, 3));
      final header = await newHeader(key, (b) => b.fillRange(0, b.length, 5));
      final whole = await encryptBackup(
        key,
        Uint8List(2 * e2eChunk + 5),
        header,
      );
      const chunk = e2eChunk + e2eTag;
      final cases = {
        'cut': whole.sublist(0, whole.length - 3),
        'dropped last': whole.sublist(0, e2eHeader + 2 * chunk),
        'header only': whole.sublist(0, e2eHeader),
        'header cut': whole.sublist(0, 40),
        'empty': Uint8List(0),
        'extra': [
          ...whole.sublist(0, e2eHeader + chunk),
          ...whole.sublist(e2eHeader + 2 * chunk),
        ],
        'trailing': [...whole, 1, 1, 1, 1],
      };
      for (final entry in cases.entries) {
        Object? streamed;
        Object? buffered;
        try {
          await decryptStream(key, trickle(entry.value, 999)).drain<void>();
        } on Object catch (e) {
          streamed = e;
        }
        try {
          await decryptBackup(key, entry.value);
        } on Object catch (e) {
          buffered = e;
        }
        expect(streamed, isNotNull, reason: entry.key);
        expect(streamed.toString(), buffered.toString(), reason: entry.key);
      }
    });
  });
}
