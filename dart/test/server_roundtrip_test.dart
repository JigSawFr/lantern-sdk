// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The Dart client against the Dart server: a device that pairs with an
// invitation, sends backups (in one request, in chunks, encrypted), asks for a
// game, and an admin app that looks after the accounts. What each side says
// the other reads.

import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import 'server_families_test.dart' show tokenOf;
import 'support/served.dart';

const String title = '0100AB1200010000';

Uint8List zip(int seed, int size) => Uint8List.fromList([
  0x50,
  0x4b,
  0x03,
  0x04,
  for (var i = 0; i < size; i++) (i * 13 + seed) & 0xff,
]);

String rfc(int unix) =>
    '${DateTime.fromMillisecondsSinceEpoch(unix * 1000, isUtc: true).toIso8601String().split('.').first}Z';

void main() {
  late Running running;

  setUp(() async {
    running = await start(
      pairs: true,
      backups: true,
      saveLimits: const SaveLimits(
        body: 1000,
        size: 100000,
        kept: 3,
        chunk: 700,
      ),
    );
  });
  tearDown(() => running.stop());

  Client newClient() => Client(
    running.url,
    IoTransport(),
    ClientOptions(platform: 'switch', userAgent: 'RoundTrip/1.0'),
  );

  test('a device pairs with an invitation and keeps its backups', () async {
    final admin = newClient()
      ..setToken(tokenOf(running, 'phone', ['library', 'admin']));
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final invitation = await admin.adminInvitationCreate(
      InvitationCreate(
        schema: 1,
        user: 'mila',
        scopes: const ['library', 'saves', 'requests'],
        expires: rfc(now + 3600),
        devices: 1,
        note: 'Round trip',
      ),
    );
    expect(invitation.code, hasLength(19));

    final device = newClient();
    final pairing = await device.pair('Living room', const [
      'library',
      'saves',
      'requests',
    ], invitation: invitation.code);
    final token = await device.pollPairing(pairing);
    expect(token, isNotNull);
    expect(token!.scopes, ['library', 'saves', 'requests']);

    // A backup in one request
    final small = zip(1, 200);
    final one = await device.saveUpload(
      title,
      small,
      meta: const SaveMeta(
        kind: 'account',
        slot: 'main',
        gameVersionCode: 3,
        profile: 'Léa',
        note: 'Before the boss',
      ),
    );
    expect(one.size, small.length);
    expect(one.profile, 'Léa');
    expect(one.note, 'Before the boss');
    expect(one.device, 'Living room');

    // A backup in chunks, which the server limits to one request of 1000 bytes
    final big = zip(2, 3000);
    final many = await device.saveUploadResumable(title, big);
    expect(many.size, big.length);

    final listed = await device.saves(titleId: title);
    expect([for (final s in listed.saves) s.saveId], [many.saveId, one.saveId]);
    final sink = MemorySink();
    await device.saveDownload(many, sink);
    expect(sink.bytes, big);

    // An encrypted one, which the server never opens
    final key = await SaveKey.generate(secureEntropy);
    final secret = zip(3, 2500);
    final sealed = await device.saveUploadEncryptedResumable(
      title,
      secret,
      key,
    );
    expect(sealed.encryption?.keyId, key.keyId);
    expect(await device.saveDownloadEncrypted(sealed, key), secret);

    // The three newest are kept
    await device.saveUpload(title, zip(4, 100));
    final kept = await device.saves(titleId: title);
    expect(kept.saves, hasLength(3));
    expect(kept.saves.map((s) => s.saveId), isNot(contains(one.saveId)));

    await device.saveDelete(sealed.titleId, sealed.saveId);
    expect((await device.saves(titleId: title)).saves, hasLength(2));

    // The invitation served one device
    final again = await newClient()
        .pair('Guest', const ['library'], invitation: invitation.code)
        .then<Object?>((v) => v, onError: (Object e) => e);
    expect(again, isA<ProblemException>());
    expect((again! as ProblemException).status, 410);
  });

  test('a device asks for a game and its admin answers', () async {
    final device = newClient()
      ..setToken(tokenOf(running, 'console', ['library', 'requests']));
    final admin = newClient()
      ..setToken(tokenOf(running, 'phone', ['library', 'admin']));
    final asked = await device.requestTitle('0100999900000000');
    expect(asked.status, 'open');
    final waiting = await admin.adminRequests(
      const AdminRequestsOptions(status: 'open'),
    );
    expect(waiting.items.single.id, asked.id);
    expect(waiting.items.single.user, 'mila');
    final declined = await admin.adminRequestDecline(
      asked.id,
      reason: 'Not for this shelf',
    );
    expect(declined.status, 'declined');
    final mine = await device.requests();
    expect(mine.requests.single.reason, 'Not for this shelf');
    await device.requestWithdraw(asked.id);
    expect((await device.requests()).requests, isEmpty);
  });

  test('an admin approves a device, then removes an account', () async {
    final admin = newClient()
      ..setToken(tokenOf(running, 'phone', ['library', 'admin']));
    final newcomer = newClient();
    final pairing = await newcomer.pair('Kitchen', const ['library', 'saves']);
    expect(await newcomer.pollPairing(pairing), isNull);
    final waiting = await admin.adminPairings();
    expect(waiting.items.single.device, 'Kitchen');
    await admin.adminPairingApprove(
      waiting.items.single.id,
      const Approval(user: 'mila', scopes: ['library']),
    );
    await Future<void>.delayed(const Duration(milliseconds: 1100));
    final granted = await newcomer.pollPairing(pairing);
    expect(granted!.scopes, ['library']);

    await admin.adminUserCreate('lea', const ['library']);
    final users = await admin.allAdminUsers();
    expect([for (final u in users) u.name], containsAll(['lea', 'mila']));
    await admin.adminUserUpdate('lea', state: 'frozen');
    await admin.adminUserDelete('lea', 'lea');
    expect([
      for (final u in await admin.allAdminUsers()) u.name,
    ], isNot(contains('lea')));
    final devices = await admin.adminDevices();
    final kitchen = devices.items.firstWhere((d) => d.device == 'Kitchen');
    await admin.adminDeviceRevoke(kitchen.id);
    await expectLater(newcomer.handshake(), throwsA(isA<ProblemException>()));
  });
}
