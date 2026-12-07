// Serves a small fictional library with the Dart server, for the conformance
// suite and for trying a client.
//
//     dart run example/demo_server.dart --addr 127.0.0.1:8090
//     python3 spec/conformance/run.py http://127.0.0.1:8090/
//
// It speaks plain HTTP on a loopback address only (SPEC.md § 2): TLS is the
// application's, and this demo has none. `--pairing public` (or `private`,
// which asks for a token) also pairs devices (SPEC.md § 5.2) and takes tokens
// bound to a key (§ 5.4), keeps save backups (§ 9) and requests (§ 11) and offers
// the administration (§ 5.7). A demo has no sign-in, so it approves nothing: an
// application's own page calls `LanternServer.approvePairing`, as the tests do.

import 'dart:io';

import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

import '_demo_library.dart';

String? _argument(List<String> arguments, String name) {
  final at = arguments.indexOf(name);
  return at >= 0 && at + 1 < arguments.length ? arguments[at + 1] : null;
}

Future<void> main(List<String> arguments) async {
  final addr = _argument(arguments, '--addr') ?? '127.0.0.1:8090';
  final split = splitAddress(addr);
  final host = split?.$1 ?? '';
  final port = split?.$2;
  if (port == null || !(await InternetAddress.lookup(host)).first.isLoopback) {
    stderr.writeln(
      'demo: plain HTTP is for a loopback address only (SPEC.md § 2); '
      '$addr is not one',
    );
    exit(1);
  }
  ServerAuth? auth;
  MemoryAccounts? accounts;
  final mode = _argument(arguments, '--pairing');
  if (mode != null) {
    if (mode != 'public' && mode != 'private') {
      stderr.writeln('demo: --pairing: public or private, not $mode');
      exit(1);
    }
    accounts = MemoryAccounts()
      ..insert(
        const AccountInfo('demo', [
          'library',
          'cheats.write',
          'saves',
          'requests',
          'admin',
          'sync.read',
          'sync.write',
        ]),
      );
    auth = ServerAuth(
      accounts,
      MemoryTokens(),
      public: mode == 'public',
      admin: accounts,
    );
  }
  final server = LanternServer(
    await demoLibrary(),
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      softwareName: 'lantern-demo-dart',
      softwareVersion: lanternVersion,
      motd: 'A fictional library, for tests.',
      corsOrigins: const [demoOrigin],
      auth: auth,
      saves: auth == null ? null : SaveOptions(MemorySaves()),
      requests: auth == null ? null : MemoryRequests(),
      sync: auth == null ? null : MemorySyncStore(),
      events: const EventOptions(),
      peers: const PeersOptions(),
    ),
  );
  final http = await serve(server, address: host, port: port);
  final shown = host.contains(':') ? '[$host]' : host;
  stderr.writeln('demo: serving on http://$shown:${http.port}$demoBase/v1');
}
