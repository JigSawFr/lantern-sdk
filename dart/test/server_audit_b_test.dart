// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What the audit of December 2026 (B8, Dart) found in the server: the limits on
// pairing keyed by a whole IPv6 address, a pairing table that changes while an
// account is deleted, an invitation spent before the table has room.

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';

const String _pairing = '$demoBase/v1/pairing';

/// Tokens whose `find` waits for [gate]: the point where a call to the server
/// can slip in between two steps of another.
final class _SlowTokens implements Tokens {
  final MemoryTokens inner = MemoryTokens();
  Completer<void>? gate;
  final Completer<void> reached = Completer<void>();

  @override
  Future<void> insert(String hash, TokenRecord record) async =>
      inner.insert(hash, record);

  @override
  Future<TokenRecord?> find(String hash) async {
    final g = gate;
    // The caller's own token is not what the test holds back
    if (g != null && hash != tokenHash('tok_root')) {
      if (!reached.isCompleted) {
        reached.complete();
      }
      await g.future;
    }
    return inner.find(hash);
  }

  @override
  Future<List<(String, TokenRecord)>> list() async => inner.list();

  @override
  Future<bool> revoke(String hash) async => inner.revoke(hash);
}

Future<(LanternServer, MemoryAccounts, _SlowTokens)> _server({
  void Function(ServerAuth)? tune,
}) async {
  final accounts = MemoryAccounts()
    ..insert(AccountInfo('mila', ['library', 'saves']))
    ..insert(AccountInfo('root', ['library', 'admin']));
  final tokens = _SlowTokens();
  final auth = ServerAuth(accounts, tokens, bearerOnly: true, pairInterval: 1)
    ..admin = accounts;
  tune?.call(auth);
  final server = LanternServer(
    await demoLibrary(),
    ServerOptions(uid: demoUid, name: 'Demo shelf', base: demoBase, auth: auth),
  );
  return (server, accounts, tokens);
}

Future<ServerReply> _start(
  LanternServer server, {
  String? remote,
  String? invitation,
}) => server.handle(
  ServerRequest(
    method: 'POST',
    path: _pairing,
    headers: Headers()
      ..add('Host', 'shelf.local')
      ..add('Content-Type', 'application/json'),
    remote: remote,
    body: Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'schema': 1,
          'device': 'x',
          'scopes': ['library'],
          'invitation': ?invitation,
        }),
      ),
    ),
  ),
);

void main() {
  group('the limits on pairing (N3)', () {
    test('take every address of an IPv6 /64 for one caller', () async {
      final (server, _, _) = await _server(
        tune: (auth) => auth.pairRate = (2, 60),
      );
      final statuses = <int>[];
      for (final remote in [
        '2001:db8:1:2::1',
        '2001:db8:1:2:aaaa:bbbb:cccc:dddd',
        '2001:db8:1:2::3',
        // Another /64
        '2001:db8:1:3::1',
        // IPv4, and the same one mapped
        '192.0.2.7',
        '::ffff:192.0.2.7',
      ]) {
        statuses.add((await _start(server, remote: remote)).status);
      }
      expect(statuses, [200, 200, 429, 200, 200, 200]);
    });
  });

  group('a pairing table that changes under an account being deleted', () {
    test('(N4) does not break the deletion', () async {
      final (server, _, tokens) = await _server();
      for (var i = 0; i < 2; i++) {
        expect((await _start(server, remote: '192.0.2.$i')).status, 200);
      }
      for (final p in server.pairings()) {
        await server.approvePairing(p.id, 'mila');
      }
      tokens.inner.insert(
        tokenHash('tok_root'),
        TokenRecord(
          id: 'd_root',
          account: 'root',
          device: 'phone',
          scopes: ['library', 'admin'],
          created: 0,
        ),
      );
      tokens.gate = Completer<void>();
      final deleting = server.handle(
        ServerRequest(
          method: 'DELETE',
          path: '$demoBase/v1/admin/users/mila',
          query: 'confirm=mila',
          headers: Headers()
            ..add('Host', 'shelf.local')
            ..add('Authorization', 'Bearer tok_root'),
        ),
      );
      await tokens.reached.future;
      // A new pairing slips in while the deletion waits
      expect((await _start(server, remote: '192.0.2.99')).status, 200);
      tokens.gate!.complete();
      expect((await deleting).status, 204);
    });
  });

  group('an invitation (N7)', () {
    test('is not spent when the table of pairings is full', () async {
      final (server, accounts, _) = await _server(
        tune: (auth) => auth.pairRate = (100000, 1),
      );
      accounts.createInvitation(
        const AccountInvitation(
          id: 'i_1',
          code: 'ABCD-EFGH-JKLM-NPQR',
          user: 'mila',
          scopes: ['library'],
          expires: 4102444800,
          devices: 1,
          created: 0,
        ),
      );
      for (var i = 0; i < 1000; i++) {
        final r = await _start(server, remote: '192.0.2.1');
        expect(r.status, 200, reason: 'pairing $i');
      }
      final full = await _start(
        server,
        remote: '192.0.2.2',
        invitation: 'ABCD-EFGH-JKLM-NPQR',
      );
      expect(full.status, 429);
      final left = accounts.invitations().single;
      expect(left.used, 0);
    });
  });
}
