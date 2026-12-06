// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Backups encrypted on the device (SPEC.md § 9.4), sent and read back by the
// client: over a scripted server (what leaves the device) and against the
// specification's reference server, which keeps the bytes as sent.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

const String origin = 'https://shelf.example.org';
const String title = '0100ABCD00010000';

Uint8List noise(int size) =>
    Uint8List.fromList([for (var i = 0; i < size; i++) (i * 7) % 251]);

void fill(Uint8List buffer) => buffer.fillRange(0, buffer.length, 9);

/// A server that keeps what it is sent, and says nothing of it.
final class Keeper implements Transport {
  final List<Request> sent = <Request>[];

  @override
  Future<Response> send(Request request, {required Duration timeout}) async {
    sent.add(request);
    final path = Uri.parse(request.url).path;
    final json = Headers.of({'Content-Type': 'application/json'});
    if (path == '/.well-known/lantern') {
      final file = File('../spec/examples/v1/handshake.json');
      return Response.bytes(200, json, file.readAsBytesSync());
    }
    final key = request.headers['Lantern-Save-Encryption'];
    return Response.bytes(
      201,
      json,
      utf8.encode(
        jsonEncode({
          'schema': 1,
          'platform': 'switch',
          'title_id': title,
          'save_id': 's_1',
          'created': '2026-12-06T10:00:00Z',
          'size': request.body.length,
          'sha256': sha256Hex(request.body),
          if (key != null)
            'encryption': {
              'scheme': 'lantern-save-e2e-1',
              'key_id': key.split('key_id=')[1],
            },
        }),
      ),
    );
  }

  @override
  void pinSeen(String spki) {}
}

void main() {
  group('what leaves the device', () {
    test('is sealed, digested as sealed, and names only the key id', () async {
      final keeper = Keeper();
      final client = Client(
        origin,
        keeper,
        const ClientOptions(platform: 'switch', entropy: fill),
      );
      final key = await SaveKey.fromBytes(
        Uint8List.fromList(List.filled(32, 3)),
      );
      final archive = noise(70000);
      final save = await client.saveUploadEncrypted(title, archive, key);
      final request = keeper.sent.last;
      expect(
        request.headers['Lantern-Save-Encryption'],
        'lantern-save-e2e-1; key_id=${key.keyId}',
      );
      expect(request.body.length, encryptedSize(archive.length));
      expect(request.body.sublist(0, 8), e2eMagic);
      expect(request.headers['Content-Digest'], contentDigest(request.body));
      expect(save.encryption?.keyId, key.keyId);
      // The key, its phrase and its wrapping key are nowhere in the request.
      final everything = [
        ...request.body,
        for (final h in request.headers.entries)
          ...utf8.encode('${h.$1}${h.$2}'),
      ];
      final text = latin1.decode(everything);
      expect(text, isNot(contains(latin1.decode(key.raw))));
      expect(text, isNot(contains(latin1.decode(key.wrappingKey))));
      expect(text, isNot(contains(key.phrase)));
      // Its bytes open with the key, and with no other.
      expect(await decryptBackup(key, request.body), archive);
      final other = await SaveKey.fromBytes(Uint8List(32));
      await expectLater(
        decryptBackup(other, request.body),
        throwsA(isA<RefusedBackupException>()),
      );
    });

    test(
      'a backup of another scheme or key is not downloaded at all',
      () async {
        final keeper = Keeper();
        final client = Client(
          origin,
          keeper,
          const ClientOptions(platform: 'switch'),
        );
        final key = await SaveKey.fromBytes(Uint8List(32));
        Save save(Object? encryption) => Save.fromJson({
          'schema': 1,
          'platform': 'switch',
          'title_id': title,
          'save_id': 's_1',
          'created': '2026-12-06T10:00:00Z',
          'size': 10,
          'sha256': sha256Hex(Uint8List(10)),
          'encryption': ?encryption,
        });
        for (final encryption in <Object?>[
          null,
          {'scheme': 'another-1', 'key_id': key.keyId},
          {'scheme': 'lantern-save-e2e-1', 'key_id': '0000000000000000'},
        ]) {
          await expectLater(
            client.saveDownloadEncrypted(save(encryption), key),
            throwsA(isA<RefusedBackupException>()),
          );
        }
        expect(keeper.sent, isEmpty, reason: 'nothing was asked of the server');
      },
    );
  });

  group('against the reference server', () {
    late Served server;
    late IoTransport transport;
    late Client client;

    setUpAll(() async {
      server = await reference(['--v05']);
      transport = IoTransport();
      client =
          Client(
            server.text('url'),
            transport,
            const ClientOptions(platform: 'switch'),
          )..setToken(
            server.text('lea_token'),
            await SigningKey.fromSeedBase64(server.text('lea_seed')),
          );
    });
    tearDownAll(() async {
      transport.close(force: true);
      await server.stop();
    });

    test('keeps an encrypted backup as sent, and gives it back', () async {
      expect(await client.offers('encrypted_saves'), isTrue);
      final key = await SaveKey.generate(secureEntropy);
      final big = noise(200000);
      final uploaded = await client.saveUploadEncrypted(
        title,
        big,
        key,
        meta: const SaveMeta(kind: 'account'),
      );
      expect(uploaded.encryption?.keyId, key.keyId);
      expect(uploaded.size, encryptedSize(big.length));
      final small = utf8.encode('chapter 5');
      final resumable = await client.saveUploadEncryptedResumable(
        title,
        Uint8List.fromList(small),
        key,
      );
      expect(resumable.encryption?.keyId, key.keyId);
      final listed = (await client.saves(
        titleId: title,
      )).saves.where((s) => s.encryption != null).toList();
      expect(listed.length, greaterThanOrEqualTo(2));
      expect(await client.saveDownloadEncrypted(uploaded, key), big);
      expect(await client.saveDownloadEncrypted(resumable, key), small);
      // The server holds nothing it can read: its bytes are not the archive.
      final sink = MemorySink();
      await client.saveDownload(uploaded, sink);
      expect(sink.bytes.length, encryptedSize(big.length));
      expect(sink.bytes.sublist(0, 8), e2eMagic);
      // Another key opens nothing of it, and a clear backup is no encrypted one.
      final other = await SaveKey.generate(secureEntropy);
      await expectLater(
        client.saveDownloadEncrypted(uploaded, other),
        throwsA(isA<RefusedBackupException>()),
      );
      await client.saveDelete(title, uploaded.saveId);
      await client.saveDelete(title, resumable.saveId);
    });
  }, skip: skipWithoutPython);
}
