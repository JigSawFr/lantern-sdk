// Serves a shelf for a household: accounts, devices that pair with an
// invitation, the save backups they send, the games they ask for, and an
// admin who looks after it all (SPEC.md § 5.5, § 5.7, § 9, § 11).
//
//     dart run example/serve_accounts.dart 8090
//
// The server keeps accounts, tokens, backups and requests where the
// application says: `MemoryAccounts`, `MemoryTokens`, `MemorySaves` and
// `MemoryRequests` keep them in memory, a real application implements the
// four interfaces over its own database. It prints an invitation to give to a
// device (it pairs without anyone signing in) and an admin's token (an admin
// app lists accounts, devices, pairings and requests with it).

import 'dart:io';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

Future<void> main(List<String> arguments) async {
  final random = Random.secure();
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;

  // Two accounts: the one who looks after the shelf, and the family's.
  final accounts = MemoryAccounts()
    ..insert(
      AccountInfo('admin', const [
        'library',
        'saves',
        'requests',
        'admin',
      ], created: now),
    )
    ..insert(
      AccountInfo('family', const [
        'library',
        'saves',
        'requests',
      ], created: now),
    );
  final tokens = MemoryTokens();

  // An admin's device, paired by the application itself: the token is shown
  // once, and only its hash is kept.
  final adminToken =
      'et_${List<int>.generate(24, (_) => random.nextInt(256)).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';
  tokens.insert(
    tokenHash(adminToken),
    TokenRecord(
      id: 'd_admin',
      account: 'admin',
      device: 'Admin app',
      scopes: const ['library', 'saves', 'requests', 'admin'],
      created: now,
    ),
  );

  // An invitation for the family's devices: three of them may use it in the
  // next day. An admin app makes them too, with `POST /admin/invitations`.
  accounts.createInvitation(
    AccountInvitation(
      id: 'i_example',
      code: 'KQXM-7FTR-NPHE-4WVD',
      user: 'family',
      scopes: const ['library', 'saves', 'requests'],
      expires: now + 24 * 3600,
      devices: 3,
      note: 'For the living room',
      created: now,
    ),
  );

  final library = MemoryLibrary('/api/lantern');
  const titleId = '0100AB1200010000';
  library.addAppBytes(
    const App(
      id: '',
      platform: 'switch',
      titleId: titleId,
      appId: titleId,
      type: 'base',
      versionCode: 0,
      name: 'A fictional game',
      size: 0,
      format: 'nsp',
      sha256: '',
      file: '',
    ),
    List<int>.generate(1024, (i) => i % 251),
  );

  final server = LanternServer(
    library,
    ServerOptions(
      uid: uuidV4([for (var i = 0; i < 16; i++) random.nextInt(256)]),
      name: 'Household shelf',
      auth: ServerAuth(accounts, tokens, public: true, admin: accounts),
      // Backups of up to 1 GiB, ten per game; encrypted ones are kept as they
      // come, the server never holds the key.
      saves: SaveOptions(MemorySaves()),
      requests: MemoryRequests(),
    ),
  );
  final http = await serve(
    server,
    port: arguments.isEmpty ? 8090 : int.parse(arguments[0]),
  );
  stdout
    ..writeln('invitation: KQXM-7FTR-NPHE-4WVD')
    ..writeln('admin token: $adminToken')
    ..writeln('serving on http://127.0.0.1:${http.port}/');
}
