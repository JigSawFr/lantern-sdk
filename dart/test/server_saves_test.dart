// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The server's families `saves` and `encrypted_saves` (SPEC.md § 9): backups
// sent in one request or in chunks, kept per account and per title, read
// back, pruned and deleted.

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'server_families_test.dart' show list, map, tokenOf;
import 'support/served.dart';

const String api = '$demoBase/v1';
const String title = '0100AB1200010000';

/// A zip archive of a file: a record, then the end of the archive.
Uint8List zip(int seed, {int size = 200}) => Uint8List.fromList([
  0x50,
  0x4b,
  0x03,
  0x04,
  for (var i = 0; i < size; i++) (i * 7 + seed) & 0xff,
]);

/// An encrypted backup: the magic, its key id, then bytes that are not read.
Uint8List sealed(String keyId, {int size = 100}) => Uint8List.fromList([
  ...utf8.encode('LTNE2E01'),
  for (var i = 0; i < 8; i++)
    int.parse(keyId.substring(2 * i, 2 * i + 2), radix: 16),
  for (var i = 0; i < size; i++) i & 0xff,
]);

Map<String, String> auth(String token) => {'Authorization': 'Bearer $token'};

Future<Raw> post(
  Running running,
  String token,
  Uint8List data, {
  Map<String, String> extra = const {},
  String? digest,
  String id = title,
}) => raw(
  running,
  'POST',
  '$api/saves/$id',
  headers: {
    ...auth(token),
    'Lantern-Platform': 'switch',
    'Content-Digest': digest ?? contentDigest(data),
    'Content-Type': 'application/zip',
    ...extra,
  },
  body: data,
);

void main() {
  late Running running;
  late String token;

  setUp(() async {
    running = await start(
      pairs: true,
      backups: true,
      saveLimits: const SaveLimits(
        body: 1024,
        size: 4096,
        kept: 2,
        chunk: 512,
        upload: 3600,
      ),
    );
    token = tokenOf(running, 'console', ['library', 'saves', 'requests']);
  });
  tearDown(() => running.stop());

  group('the handshake', () {
    test(
      'offers the families to whoever holds the scope, with limits',
      () async {
        final seen = await raw(running, 'GET', '$api/', headers: auth(token));
        expect(seen.status, 200, reason: seen.text);
        final features = map(seen.json['features']);
        expect(features['saves'], 1);
        expect(features['encrypted_saves'], 1);
        expect(features['requests'], 1);
        expect(features['admin'], 0); // the token does not hold `admin`
        final limits = map(seen.json['limits']);
        expect(limits['save_body'], 1024);
        expect(limits['save_size'], 4096);
        expect(limits['saves_kept_per_title'], 2);
        final plain = await running.stop().then((_) => start(pairs: true));
        addTearDown(plain.stop);
        final none = await raw(plain, 'GET', '$api/');
        expect(map(none.json['features'])['saves'], 0);
        expect(map(none.json)['limits'], isNot(contains('save_body')));
      },
    );

    test('leaves out encrypted backups when the server keeps none', () async {
      await running.stop();
      running = await start(pairs: true, backups: true, encrypted: false);
      final tok = tokenOf(running, 'console', ['library', 'saves']);
      final seen = await raw(running, 'GET', '$api/', headers: auth(tok));
      final features = map(seen.json['features']);
      expect(features['saves'], 1);
      expect(features['encrypted_saves'], 0);
      final encrypted = await post(
        running,
        tok,
        sealed('0123456789abcdef'),
        extra: {
          'Lantern-Save-Encryption':
              'lantern-save-e2e-1; key_id=0123456789abcdef',
        },
      );
      expect(encrypted.status, 400, reason: encrypted.text);
    });
  });

  group('a backup in one request', () {
    test('is kept, listed, read back and deleted', () async {
      final data = zip(1);
      final made = await post(
        running,
        token,
        data,
        extra: {
          'Lantern-Save-Kind': 'account',
          'Lantern-Save-Slot': 'slot-1',
          'Lantern-Game-Version': '65536',
          'Lantern-Note': 'Before%20the%20boss',
        },
      );
      expect(made.status, 201, reason: made.text);
      final save = made.json;
      expect(save['schema'], 1);
      expect(save['platform'], 'switch');
      expect(save['title_id'], title);
      expect(save['size'], data.length);
      expect(save['kind'], 'account');
      expect(save['slot'], 'slot-1');
      expect(save['game_version_code'], 65536);
      expect(save['note'], 'Before the boss');
      expect(save['device'], 'console');
      expect(save['save_id'], startsWith('s_'));
      expect(save, isNot(contains('encryption')));

      final listed = await raw(
        running,
        'GET',
        '$api/saves',
        headers: auth(token),
      );
      expect(listed.status, 200, reason: listed.text);
      expect(list(listed.json['saves']), hasLength(1));
      final id = save['save_id']! as String;
      final url = '$api/saves/$title/$id';
      final read = await raw(
        running,
        'GET',
        url,
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
      );
      expect(read.status, 200);
      expect(read.body, data);
      expect(read.headers['content-type'], 'application/zip');
      expect(
        (await raw(running, 'HEAD', url, headers: auth(token))).status,
        200,
      );
      expect(
        (await raw(
          running,
          'GET',
          '$api/saves/$title/s_none',
          headers: auth(token),
        )).status,
        404,
      );
      expect(
        (await raw(running, 'DELETE', url, headers: auth(token))).status,
        204,
      );
      expect(
        (await raw(running, 'GET', url, headers: auth(token))).status,
        404,
      );
      expect(
        list(
          (await raw(
            running,
            'GET',
            '$api/saves',
            headers: auth(token),
          )).json['saves'],
        ),
        isEmpty,
      );
    });

    test(
      'keeps the last backups of a title and lists the newest first',
      () async {
        final ids = <String>[];
        for (var i = 0; i < 3; i++) {
          final made = await post(running, token, zip(i));
          expect(made.status, 201, reason: made.text);
          ids.add(made.json['save_id']! as String);
        }
        final listed = await raw(
          running,
          'GET',
          '$api/saves?title_id=$title&platform=switch',
          headers: auth(token),
        );
        final kept = [
          for (final s in list(listed.json['saves'])) map(s)['save_id'],
        ];
        expect(kept, [ids[2], ids[1]]);
        expect(
          list(
            (await raw(
              running,
              'GET',
              '$api/saves?title_id=0100CD3400020000',
              headers: auth(token),
            )).json['saves'],
          ),
          isEmpty,
        );
      },
    );

    test('belongs to its account', () async {
      running.accounts.insert(const AccountInfo('lea', ['library', 'saves']));
      running.tokens.insert(
        tokenHash('tok_lea'),
        const TokenRecord(
          id: 'd_lea',
          account: 'lea',
          device: 'Lea phone',
          scopes: ['library', 'saves'],
          created: 0,
        ),
      );
      final made = await post(running, token, zip(2));
      final id = made.json['save_id']! as String;
      final theirs = await raw(
        running,
        'GET',
        '$api/saves',
        headers: auth('tok_lea'),
      );
      expect(list(theirs.json['saves']), isEmpty);
      expect(
        (await raw(
          running,
          'GET',
          '$api/saves/$title/$id',
          headers: auth('tok_lea'),
        )).status,
        404,
      );
      expect(
        (await raw(
          running,
          'DELETE',
          '$api/saves/$title/$id',
          headers: auth('tok_lea'),
        )).status,
        404,
      );
    });

    test('is refused for what is wrong with it', () async {
      Future<void> refused(int status, Raw answer, [String? code]) async {
        expect(answer.status, status, reason: answer.text);
        if (code != null) {
          expect(answer.json['code'], code);
        }
      }

      final data = zip(3);
      await refused(
        422,
        await post(running, token, data, digest: contentDigest(zip(4))),
        'digest_mismatch',
      );
      await refused(
        400,
        await post(
          running,
          token,
          Uint8List.fromList(utf8.encode('not a zip')),
        ),
      );
      await refused(
        413,
        await post(running, token, zip(5, size: 2000)),
        'too_large',
      );
      await refused(
        400,
        await post(running, token, data, extra: {'Lantern-Save-Kind': 'moon'}),
      );
      await refused(
        400,
        await post(running, token, data, extra: {'Lantern-Save-Slot': 'a b'}),
      );
      await refused(
        400,
        await post(running, token, data, extra: {'Lantern-Game-Version': '-1'}),
      );
      await refused(400, await post(running, token, data, id: 'not a title'));
      final noDigest = await raw(
        running,
        'POST',
        '$api/saves/$title',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        body: data,
      );
      await refused(400, noDigest);
      final noPlatform = await raw(
        running,
        'POST',
        '$api/saves/$title',
        headers: {...auth(token), 'Content-Digest': contentDigest(data)},
        body: data,
      );
      await refused(400, noPlatform);
      final unknown = await raw(
        running,
        'GET',
        '$api/saves',
        headers: {...auth(token), 'Lantern-Platform': 'nope!'},
      );
      await refused(400, unknown);
    });

    test('wants a token with the scope', () async {
      final anonymous = await raw(running, 'GET', '$api/saves');
      expect(anonymous.status, 401);
      final reader = tokenOf(running, 'reader', ['library']);
      final forbidden = await raw(
        running,
        'GET',
        '$api/saves',
        headers: auth(reader),
      );
      expect(forbidden.status, 403);
      final wrong = await raw(
        running,
        'PUT',
        '$api/saves',
        headers: auth(token),
      );
      expect(wrong.status, 405);
      expect(wrong.headers['allow'], 'GET, HEAD');
    });
  });

  group('an encrypted backup', () {
    const keyId = '0123456789abcdef';
    final header = {
      'Lantern-Save-Encryption': 'lantern-save-e2e-1; key_id=$keyId',
    };

    test('is kept as it comes, with its key id', () async {
      final data = sealed(keyId);
      final made = await post(running, token, data, extra: header);
      expect(made.status, 201, reason: made.text);
      expect(map(made.json['encryption']), {
        'scheme': 'lantern-save-e2e-1',
        'key_id': keyId,
      });
      final read = await raw(
        running,
        'GET',
        '$api/saves/$title/${made.json['save_id']}',
        headers: auth(token),
      );
      expect(read.body, data);
      expect(read.headers['content-type'], 'application/octet-stream');
    });

    test('is refused when its header is not the scheme\'s', () async {
      expect(
        (await post(running, token, zip(1), extra: header)).status,
        400,
        reason: 'a zip is not an encrypted backup',
      );
      expect(
        (await post(
          running,
          token,
          sealed('fedcba9876543210'),
          extra: header,
        )).status,
        400,
        reason: 'another key id',
      );
      expect(
        (await post(
          running,
          token,
          sealed(keyId),
          extra: {'Lantern-Save-Encryption': 'other; key_id=$keyId'},
        )).status,
        400,
      );
      expect(
        (await post(
          running,
          token,
          sealed(keyId),
          extra: {'Lantern-Save-Encryption': 'lantern-save-e2e-1; key_id=XYZ'},
        )).status,
        400,
      );
    });
  });

  group('an upload in chunks', () {
    Future<Map<String, Object?>> open(Uint8List data, {Object? extra}) async {
      final answer = await raw(
        running,
        'POST',
        '$api/saves/$title/uploads',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: {
          'schema': 1,
          'size': data.length,
          'sha256': sha256Hex(data),
          'kind': 'device',
          if (extra != null) ...(extra as Map<String, Object?>),
        },
      );
      expect(answer.status, 201, reason: answer.text);
      expect(answer.headers['location'], answer.json['upload']);
      return answer.json;
    }

    Future<Raw> chunk(
      String url,
      Uint8List data,
      int offset, [
      String? token_,
    ]) => raw(
      running,
      'PATCH',
      url,
      headers: {
        ...auth(token_ ?? token),
        'Content-Type': 'application/offset+octet-stream',
        'Upload-Offset': '$offset',
        'Content-Digest': contentDigest(data),
      },
      body: data,
    );

    test('survives a lost connection and ends as a backup', () async {
      final data = zip(9, size: 1500);
      final upload = await open(data);
      expect(upload['chunk_size'], 512);
      final url = upload['upload']! as String;

      final head = await raw(running, 'HEAD', url, headers: auth(token));
      expect(head.status, 204);
      expect(head.headers['upload-offset'], '0');
      expect(head.headers['upload-length'], '${data.length}');
      expect(head.headers['lantern-chunk-size'], '512');

      final first = await chunk(url, data.sublist(0, 512), 0);
      expect(first.status, 204, reason: first.text);
      expect(first.headers['upload-offset'], '512');
      // A chunk at the wrong offset is a conflict that says where to resume
      final stale = await chunk(url, data.sublist(0, 512), 0);
      expect(stale.status, 409);
      expect(stale.headers['upload-offset'], '512');
      expect(
        (await raw(
          running,
          'HEAD',
          url,
          headers: auth(token),
        )).headers['upload-offset'],
        '512',
      );
      final second = await chunk(url, data.sublist(512, 1024), 512);
      expect(second.status, 204);
      final last = await chunk(url, data.sublist(1024), 1024);
      expect(last.status, 201, reason: last.text);
      expect(last.json['size'], data.length);
      expect(last.json['kind'], 'device');
      expect(last.json['sha256'], sha256Hex(data));
      expect(last.headers['upload-offset'], '${data.length}');
      final read = await raw(
        running,
        'GET',
        '$api/saves/$title/${last.json['save_id']}',
        headers: auth(token),
      );
      expect(read.body, data);
      // The upload is gone
      expect(
        (await raw(running, 'HEAD', url, headers: auth(token))).status,
        404,
      );
    });

    test('is discarded when the archive is not the one announced', () async {
      final data = zip(7, size: 600);
      final upload = await open(data);
      final url = upload['upload']! as String;
      final other = zip(8, size: 600);
      expect((await chunk(url, other.sublist(0, 512), 0)).status, 204);
      final done = await chunk(url, other.sublist(512), 512);
      expect(done.status, 422, reason: done.text);
      expect(done.json['code'], 'digest_mismatch');
      expect(
        (await raw(running, 'HEAD', url, headers: auth(token))).status,
        404,
      );
    });

    test('an account holds 16 open at most, then slows down (N1)', () async {
      final data = zip(2, size: 600);
      Future<Raw> open() => raw(
        running,
        'POST',
        '$api/saves/$title/uploads',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: {'schema': 1, 'size': 600, 'sha256': sha256Hex(data)},
      );
      Raw? first;
      for (var i = 0; i < 16; i++) {
        final r = await open();
        expect(r.status, 201, reason: 'upload $i: ${r.text}');
        first ??= r;
      }
      final over = await open();
      expect(over.status, 429, reason: over.text);
      expect(over.json['code'], 'slow_down');
      expect(over.headers['retry-after'], isNotNull);
      // Abandoning one makes room
      final gone = await raw(
        running,
        'DELETE',
        first!.json['upload']! as String,
        headers: auth(token),
      );
      expect(gone.status, 204, reason: gone.text);
      expect((await open()).status, 201);
    });

    test('is refused for what is wrong with it', () async {
      final data = zip(1, size: 600);
      final tooBig = await raw(
        running,
        'POST',
        '$api/saves/$title/uploads',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: {'schema': 1, 'size': 5000, 'sha256': sha256Hex(data)},
      );
      expect(tooBig.status, 413);
      final badDigest = await raw(
        running,
        'POST',
        '$api/saves/$title/uploads',
        headers: {...auth(token), 'Lantern-Platform': 'switch'},
        json: {'schema': 1, 'size': 10, 'sha256': 'ABC'},
      );
      expect(badDigest.status, 400);
      final upload = await open(data);
      final url = upload['upload']! as String;
      final wrongType = await raw(
        running,
        'PATCH',
        url,
        headers: {
          ...auth(token),
          'Content-Type': 'application/octet-stream',
          'Upload-Offset': '0',
        },
        body: data.sublist(0, 100),
      );
      expect(wrongType.status, 400);
      final bigChunk = await chunk(url, data.sublist(0, 513), 0);
      expect(bigChunk.status, 413, reason: 'a chunk beyond the chunk size');
      final past = await chunk(url, Uint8List(1000), 0);
      expect(past.status, 413);
    });

    test(
      'belongs to the account that opened it, until it is abandoned',
      () async {
        running.accounts.insert(const AccountInfo('lea', ['library', 'saves']));
        running.tokens.insert(
          tokenHash('tok_lea'),
          const TokenRecord(
            id: 'd_lea',
            account: 'lea',
            device: 'Lea phone',
            scopes: ['library', 'saves'],
            created: 0,
          ),
        );
        final upload = await open(zip(2, size: 600));
        final url = upload['upload']! as String;
        expect(
          (await raw(running, 'HEAD', url, headers: auth('tok_lea'))).status,
          404,
        );
        expect(
          (await raw(running, 'DELETE', url, headers: auth('tok_lea'))).status,
          404,
        );
        expect(
          (await raw(running, 'DELETE', url, headers: auth(token))).status,
          204,
        );
        expect(
          (await raw(running, 'HEAD', url, headers: auth(token))).status,
          404,
        );
      },
    );

    test('is gone when its time is up', () async {
      var now = 1000000;
      await running.stop();
      running = await start(
        pairs: true,
        backups: true,
        clock: () => now,
        saveLimits: const SaveLimits(
          upload: 60,
          body: 1024,
          size: 4096,
          chunk: 512,
        ),
      );
      token = tokenOf(running, 'console', ['library', 'saves']);
      final upload = await open(zip(1, size: 100));
      final url = upload['upload']! as String;
      now += 30;
      expect(
        (await raw(running, 'HEAD', url, headers: auth(token))).status,
        204,
      );
      now += 31;
      expect(
        (await raw(running, 'HEAD', url, headers: auth(token))).status,
        404,
      );
    });
  });
}
