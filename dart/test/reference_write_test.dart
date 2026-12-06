// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The client's second half against the specification's reference server:
// pairing with a device key over a key it pins, an invitation's link, saves
// sent whole and by resumable upload, cheat writes, requests, homebrew and the
// administration API.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

const List<String> lea = [
  'library',
  'saves',
  'cheats',
  'cheats.write',
  'requests',
];

/// A zip of stored files, as little as a server's check needs.
Uint8List zip(Map<String, List<int>> files) {
  final out = BytesBuilder();
  final central = BytesBuilder();
  var count = 0;
  int crc32(List<int> data) {
    var c = 0xffffffff;
    for (final b in data) {
      c ^= b;
      for (var i = 0; i < 8; i++) {
        c = (c & 1) != 0 ? (c >> 1) ^ 0xedb88320 : c >> 1;
      }
    }
    return c ^ 0xffffffff;
  }

  Uint8List le(int value, int bytes) {
    final data = ByteData(bytes);
    if (bytes == 2) {
      data.setUint16(0, value, Endian.little);
    } else {
      data.setUint32(0, value, Endian.little);
    }
    return data.buffer.asUint8List();
  }

  for (final MapEntry(key: name, value: data) in files.entries) {
    final nameBytes = utf8.encode(name);
    final crc = crc32(data);
    final offset = out.length;
    final header = BytesBuilder()
      ..add(le(0x04034b50, 4))
      ..add(le(20, 2))
      ..add(le(0x0800, 2))
      ..add(le(0, 2))
      ..add(le(0, 2))
      ..add(le(0x21, 2))
      ..add(le(crc, 4))
      ..add(le(data.length, 4))
      ..add(le(data.length, 4))
      ..add(le(nameBytes.length, 2))
      ..add(le(0, 2))
      ..add(nameBytes);
    out
      ..add(header.toBytes())
      ..add(data);
    central
      ..add(le(0x02014b50, 4))
      ..add(le(20, 2))
      ..add(le(20, 2))
      ..add(le(0x0800, 2))
      ..add(le(0, 2))
      ..add(le(0, 2))
      ..add(le(0x21, 2))
      ..add(le(crc, 4))
      ..add(le(data.length, 4))
      ..add(le(data.length, 4))
      ..add(le(nameBytes.length, 2))
      ..add(le(0, 2))
      ..add(le(0, 2))
      ..add(le(0, 2))
      ..add(le(0, 2))
      ..add(le(0, 4))
      ..add(le(offset, 4))
      ..add(nameBytes);
    count++;
  }
  final start = out.length;
  final directory = central.toBytes();
  out
    ..add(directory)
    ..add(le(0x06054b50, 4))
    ..add(le(0, 2))
    ..add(le(0, 2))
    ..add(le(count, 2))
    ..add(le(count, 2))
    ..add(le(directory.length, 4))
    ..add(le(start, 4))
    ..add(le(0, 2));
  return out.toBytes();
}

/// Bytes that look like noise, the same every time.
Uint8List noise(int length) {
  final out = Uint8List(length);
  var x = 0x2545f491;
  for (var i = 0; i < length; i++) {
    x = (x * 1103515245 + 12345) & 0x7fffffff;
    out[i] = x >> 16;
  }
  return out;
}

Future<void> pause([double seconds = 1.1]) =>
    Future<void>.delayed(Duration(milliseconds: (seconds * 1000).round()));

void main() {
  group('a private reference server over TLS, its key pinned', () {
    late Served server;
    final transports = <IoTransport>[];

    setUpAll(() async => server = await reference(['--tls']));
    tearDownAll(() async {
      for (final t in transports) {
        t.close(force: true);
      }
      await server.stop();
    });

    IoTransport transport({String? pin, bool verify = true}) {
      final t = IoTransport(pin: pin, verify: verify);
      transports.add(t);
      return t;
    }

    Future<Client> admin() async {
      final client =
          Client(
            server.text('url'),
            transport(pin: server.text('spki')),
            const ClientOptions(platform: 'switch'),
          )..setToken(
            server.text('admin_token'),
            await SigningKey.fromSeedBase64(server.text('admin_seed')),
          );
      return client;
    }

    test('pairs with a key, over a key the client reads and pins', () async {
      final spki = server.text('spki');
      final open = transport(verify: false);
      final client = Client(
        server.text('url'),
        open,
        const ClientOptions(platform: 'switch'),
      );
      expect((await client.handshake()).account.state, 'anonymous');
      final device = await SigningKey.fromSeed(
        List<int>.generate(32, (i) => i + 3),
      );
      final pairing = await client.pair('Lea\'s console', lea, key: device);
      expect(pairing.spki, spki);
      expect(pairing.fingerprint, shortFingerprint(spki));
      expect(open.pin, spki, reason: 'the key it saw is now the pinned one');
      expect(await client.pollPairing(pairing), isNull);

      final a = await admin();
      final waiting = (await a.allAdminPairings()).firstWhere(
        (p) => p.code == pairing.code,
      );
      expect(waiting.key, device.fingerprint);
      await a.adminPairingApprove(waiting.id, const Approval(user: 'lea'));
      PairingToken? token;
      for (var i = 0; i < 10 && token == null; i++) {
        await pause();
        token = await client.pollPairing(pairing);
      }
      expect(token, isNotNull);
      expect(token?.bound, isTrue);
      expect(token?.scopes.toSet(), lea.toSet());
      final hello = await client.handshake();
      expect(hello.account.bound, isTrue);
      expect(hello.account.name, 'lea');
      expect(
        (await client.allApps(const AppsOptions(pageSize: 4))).length,
        server.number('switch'),
      );

      // the token without its key is worth nothing
      final stolen = Client(
        server.text('url'),
        transport(pin: spki),
        const ClientOptions(platform: 'switch'),
      )..setToken(token!.token);
      await expectLater(stolen.apps(), throwsA(isA<ProblemException>()));
    });

    test('a refused pairing is gone', () async {
      final open = transport(verify: false);
      final client = Client(
        server.text('url'),
        open,
        const ClientOptions(platform: 'switch'),
      );
      final pairing = await client.pair('Someone\'s console', ['library']);
      final a = await admin();
      final waiting = (await a.allAdminPairings()).firstWhere(
        (p) => p.code == pairing.code,
      );
      await a.adminPairingRefuse(waiting.id);
      await expectLater(
        client.pollPairing(pairing),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.gone,
          ),
        ),
      );
    });

    test(
      'an invitation\'s link pins its key, and its rating cap applies',
      () async {
        final a = await admin();
        final expires = DateTime.now()
            .toUtc()
            .add(const Duration(days: 2))
            .toIso8601String()
            .replaceAll(RegExp(r'\.\d+Z$'), 'Z');
        final invitation = await a.adminInvitationCreate(
          InvitationCreate(
            user: 'lea',
            scopes: const ['library'],
            expires: expires,
            devices: 1,
            ratingCap: RatingCap(age: 6),
            note: 'Ines\'s console',
          ),
        );
        final link = invitationLink(invitation.link);
        expect(link.spki, server.text('spki'));
        expect(link.code, invitation.code);
        final child = Client(
          link.url,
          transport(pin: link.spki),
          const ClientOptions(platform: 'switch'),
        );
        final pairing = await child.pair(
          'Ines\'s console',
          ['library', 'cheats'],
          key: await SigningKey.fromSeed(List<int>.generate(32, (i) => i + 9)),
          invitation: link.code,
        );
        PairingToken? token;
        for (var i = 0; i < 10 && token == null; i++) {
          await pause();
          token = await child.pollPairing(pairing);
        }
        expect(token?.scopes, ['library']);
        expect(token?.ratingCap?.age, 6);
        final seen = {for (final app in await child.allApps()) app.titleId};
        final every = {for (final app in await a.allApps()) app.titleId};
        expect(seen.length, lessThan(every.length));
        expect(every.containsAll(seen), isTrue);
        // the invitation was for one device
        final another = Client(
          link.url,
          transport(pin: link.spki),
          const ClientOptions(platform: 'switch'),
        );
        await expectLater(
          another.pair('Another console', ['library'], invitation: link.code),
          throwsA(isA<ProblemException>()),
        );
        expect(
          (await a.allAdminInvitations()).map((i) => i.id),
          isNot(contains(invitation.id)),
        );
      },
    );

    test('a pinned key that is not the server\'s is refused', () async {
      final wrong = Client(server.text('url'), transport(pin: '00' * 32));
      await expectLater(
        wrong.handshake(),
        throwsA(isA<PinMismatchException>()),
      );
    });
  }, skip: skipWithoutPython);

  group('a private reference server over plain HTTP', () {
    late Served server;
    final transports = <IoTransport>[];

    setUpAll(() async => server = await reference([]));
    tearDownAll(() async {
      for (final t in transports) {
        t.close(force: true);
      }
      await server.stop();
    });

    Client make() {
      final t = IoTransport();
      transports.add(t);
      return Client(
        server.text('url'),
        t,
        const ClientOptions(platform: 'switch'),
      );
    }

    Future<Client> admin() async => make()
      ..setToken(
        server.text('admin_token'),
        await SigningKey.fromSeedBase64(server.text('admin_seed')),
      );

    /// A device that the admin paired, its token bound to a new key.
    Future<Client> paired(List<String> scopes) async {
      final client = make();
      final device = await SigningKey.fromSeed(
        List<int>.generate(32, (i) => (i * 7 + scopes.length) & 0xff),
      );
      final pairing = await client.pair('Lea\'s console', scopes, key: device);
      final a = await admin();
      final waiting = (await a.allAdminPairings()).firstWhere(
        (p) => p.code == pairing.code,
      );
      await a.adminPairingApprove(waiting.id, const Approval(user: 'lea'));
      for (var i = 0; i < 10; i++) {
        await pause();
        if (await client.pollPairing(pairing) != null) {
          return client;
        }
      }
      throw StateError('not approved');
    }

    test('corrects a clock an hour late, once', () async {
      final a = await admin();
      // the client's clock is an hour behind: refused, then signed with the
      // server's Date
      final late_ =
          Client(
            server.text('url'),
            transports.last,
            ClientOptions(
              platform: 'switch',
              clock: () => DateTime.now().millisecondsSinceEpoch / 1000 - 3600,
            ),
          )..setToken(
            server.text('admin_token'),
            await SigningKey.fromSeedBase64(server.text('admin_seed')),
          );
      expect((await late_.handshake()).account.bound, isTrue);
      expect(
        late_.now,
        closeTo(DateTime.now().millisecondsSinceEpoch / 1000, 60),
      );
      expect((await a.handshake()).account.bound, isTrue);
    });

    test(
      'sends saves whole and by resumable upload, and gets them back',
      () async {
        final c = await paired(lea);
        const title = '0100ABCD00010000';
        final small = zip({'save/data.bin': utf8.encode('chapter 4' * 100)});
        final one = await c.saveUpload(
          title,
          small,
          meta: const SaveMeta(
            kind: 'account',
            gameVersionCode: 196608,
            profile: 'Léa',
            note: 'Ch. 4',
          ),
        );
        expect(one.size, small.length);
        expect(one.profile, 'Léa');
        expect(one.note, 'Ch. 4');

        final big = zip({'save/world.bin': noise(5 << 19)});
        final hello = await c.handshake();
        expect(hello.limits?.saveBody, isNotNull);
        // an upload cut after its first chunk, then resumed from HEAD's offset
        final upload = await c.uploadStart(title, big);
        final first = Uint8List.sublistView(big, 0, upload.chunkSize);
        expect(await c.uploadChunk(upload.upload, 0, first), isNull);
        final state = await c.uploadState(upload.upload);
        expect(state.offset, upload.chunkSize);
        expect(state.length, big.length);
        // an offset that is not the server's is a conflict
        await expectLater(
          c.uploadChunk(upload.upload, 0, first),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.conflict,
            ),
          ),
        );
        Save? resumed;
        var offset = state.offset;
        while (resumed == null) {
          final end = offset + state.chunkSize > big.length
              ? big.length
              : offset + state.chunkSize;
          resumed = await c.uploadChunk(
            upload.upload,
            offset,
            Uint8List.sublistView(big, offset, end),
          );
          offset = end;
        }
        expect(resumed.size, big.length);
        final again = await c.saveUploadResumable(
          title,
          big,
          meta: const SaveMeta(kind: 'account', profile: 'Noor'),
        );
        final abandoned = await c.uploadStart(title, big);
        await c.uploadAbandon(abandoned.upload);
        await expectLater(
          c.uploadState(abandoned.upload),
          throwsA(isA<ProblemException>()),
        );

        final listed = (await c.saves(
          titleId: title,
        )).saves.map((s) => s.saveId);
        for (final s in [one, resumed, again]) {
          expect(listed, contains(s.saveId));
        }
        final dir = await Directory.systemTemp.createTemp('lantern-saves-');
        addTearDown(() => dir.delete(recursive: true));
        await c.saveDownload(again, FileSink('${dir.path}/back.zip'));
        expect(File('${dir.path}/back.zip').readAsBytesSync(), big);
        for (final s in [one, resumed, again]) {
          await c.saveDelete(s.titleId, s.saveId);
        }
        await expectLater(
          c.saveDelete(one.titleId, one.saveId),
          throwsA(
            isA<ProblemException>().having(
              (e) => e.kind,
              'kind',
              ProblemKind.notFound,
            ),
          ),
        );
      },
    );

    test('writes, replaces and deletes cheat sets', () async {
      final c = await paired(lea);
      const text = '[Endless lamp oil]\n04000000 00ABCDEF 00000063\n';
      CheatWrite write(String body) => CheatWrite(
        schema: 1,
        platform: 'switch',
        titleId: '0100ABCD00010000',
        buildId: '4A1B2C3D4E5F6071',
        source: 'Lea tests',
        text: body,
      );
      final made = await c.cheatAdd(write(text));
      expect(made.source, 'Lea tests');
      await expectLater(
        c.cheatAdd(write(text)),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.conflict,
          ),
        ),
      );
      const more = '$text[Brighter lamp]\n04000000 00ABCDF0 00000001\n';
      await c.cheatReplace(made.id, write(more));
      final listed = (await c.cheatSets(
        '0100ABCD00010000',
      )).cheats.firstWhere((s) => s.id == made.id);
      expect(utf8.decode(await c.cheatText(listed)), more);
      await c.cheatDelete(made.id);
      expect(
        (await c.cheatSets('0100ABCD00010000')).cheats.map((s) => s.id),
        isNot(contains(made.id)),
      );
    });

    test('asks for a game, and withdraws the request', () async {
      final c = await paired(lea);
      final first = await c.requestTitle('0100FFFF00090000');
      expect(first.status, 'open');
      expect(first.platform, 'switch');
      expect((await c.requestTitle('0100FFFF00090000')).id, first.id);
      expect(
        (await c.requests()).requests.map((r) => r.id),
        contains(first.id),
      );
      final a = await admin();
      expect(
        (await a.allAdminRequests(
          const AdminRequestsOptions(status: 'open'),
        )).map((r) => r.id),
        contains(first.id),
      );
      final declined = await a.adminRequestDecline(first.id, reason: 'Not yet');
      expect(declined.status, 'declined');
      await c.requestWithdraw(first.id);
      await expectLater(
        c.requestWithdraw(first.id),
        throwsA(isA<ProblemException>()),
      );
    });

    test('administers accounts and devices', () async {
      final a = await admin();
      final name =
          'noor-${DateTime.now().millisecondsSinceEpoch.toRadixString(36)}';
      expect((await a.adminUserCreate(name, ['library'])).state, 'active');
      await expectLater(
        a.adminUserCreate(name, ['library']),
        throwsA(
          isA<ProblemException>().having(
            (e) => e.kind,
            'kind',
            ProblemKind.conflict,
          ),
        ),
      );
      expect(
        (await a.allAdminUsers(
          const AdminList(pageSize: 1),
        )).map((u) => u.name),
        contains(name),
      );
      expect((await a.adminUserUpdate(name, state: 'frozen')).state, 'frozen');
      await a.adminUserDelete(name, name);
      final firstUsers = await a.adminUsers(const AdminList(pageSize: 1));
      expect(firstUsers.items, hasLength(1));
      expect(firstUsers.next, isNotNull);
      expect((await a.adminInvitations()).items, isA<List<Invitation>>());
      expect((await a.adminPairings()).items, isA<List<AdminPairing>>());
      final device = await paired(['library']);
      expect((await a.adminDevices()).items, isNotEmpty);
      final mine = (await a.allAdminDevices(
        const AdminDevicesOptions(user: 'lea'),
      )).where((d) => d.device == 'Lea\'s console').toList();
      expect(mine, isNotEmpty);
      for (final d in mine) {
        await a.adminDeviceRevoke(d.id);
      }
      await expectLater(device.apps(), throwsA(isA<ProblemException>()));
    });
  }, skip: skipWithoutPython);

  group('a public reference server', () {
    late Served server;
    late IoTransport transport;
    late Client client;

    setUpAll(() async {
      server = await reference(['--public']);
      transport = IoTransport();
      client = Client(
        server.text('url'),
        transport,
        const ClientOptions(platform: 'switch'),
      )..setToken(server.text('token'));
    });
    tearDownAll(() async {
      transport.close(force: true);
      await server.stop();
    });

    test(
      'lists its homebrew, and an entry is checked before it is installed',
      () async {
        final all = <Homebrew>[];
        final everyone = Client(server.text('url'), transport)
          ..setToken(server.text('token'));
        var options = const HomebrewOptions(pageSize: 2);
        while (true) {
          final page = await everyone.homebrewList(options);
          all.addAll(page.items);
          final next = page.next;
          if (next == null) {
            break;
          }
          options = options.at(next);
        }
        expect(all, hasLength(server.number('served_homebrew')));
        expect(all.every((e) => e.package.manifest == null), isTrue);
        final kinds = {
          for (final e in all)
            if (e.platform == 'switch') e.id: e.effectiveKind,
        };
        expect(kinds['org.example.ember-widget'], 'app');

        final paperlamp = server.text('paperlamp');
        final lamp = await client.homebrewEntry(paperlamp, platform: 'switch');
        await checkPackage(lamp, lamp.package);
        expect(installPlan(lamp).free, ['/switch/$paperlamp/$paperlamp.nro']);
        expect(lamp.signature, isNotNull);
        final frost = await client.homebrewEntry(
          server.text('frostline'),
          platform: 'switch',
        );
        await checkPackage(frost, frost.package);
        expect(installPlan(frost).free, isNotEmpty);
        final overlay = await client.homebrewEntry(
          'org.example.ember-overlay',
          platform: 'switch',
        );
        expect(installPlan(overlay).consent, isNotEmpty);
        // on two platforms: name one
        await expectLater(
          everyone.homebrewEntry(server.text('frostline')),
          throwsA(isA<ProblemException>()),
        );
      },
    );

    test('says which entries have a newer build', () async {
      final updates = await client.homebrewUpdates([
        (server.text('frostline'), 10000),
        (server.text('paperlamp'), 902),
      ]);
      expect(updates.items.map((e) => e.id), [server.text('frostline')]);
    });

    test('lists cheats and reads their text, checked', () async {
      expect((await client.cheatSets('0100ABCD00010000')).cheats, isNotEmpty);
      final some = await client.cheatSets(
        '0100ABCD00010000',
        buildId: '4A1B2C3D4E5F6071',
      );
      expect(some.cheats.map((s) => s.source).toSet(), {
        'Community list',
        'Noor',
      });
      expect(
        utf8.decode(await client.cheatText(some.cheats.first)),
        startsWith('['),
      );
    });

    test('downloads a package, checked against the entry', () async {
      final lamp = await client.homebrewEntry(
        server.text('paperlamp'),
        platform: 'switch',
      );
      final sink = MemorySink();
      await client.downloadPackage(lamp, lamp.package, sink);
      expect(sha256Hex(sink.bytes), lamp.package.sha256);
    });
  }, skip: skipWithoutPython);
}
