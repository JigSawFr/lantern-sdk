// Serves a shelf that a household finds on its network, and that tells its
// devices what changes: events (SPEC.md § 18), sync (§ 20), grants for peers
// (§ 19), answers to LAN discovery (§ 4.1) and DNS-SD.
//
//     dart run example/serve_lan.dart 8443 [discovery-port] [cert.pem key.pem]
//
// With a certificate and its key the server speaks TLS, as one that others
// reach must (SPEC.md § 2); without them it speaks plain HTTP on a loopback
// address, which is for trying it. The UDP answer (port 47115 by default) and
// the DNS-SD announcement (`_lantern._tcp`, with the `uid`, the `path` and the
// versions) are what a client's discovery finds; a client trusts the server
// only through TLS and pairing (SPEC.md § 4.1, L-4.1-5).

import 'dart:async';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

import '_demo_library.dart';

Future<void> main(List<String> arguments) async {
  final port = arguments.isEmpty ? 8090 : int.parse(arguments[0]);
  final discovery = arguments.length > 1
      ? int.parse(arguments[1])
      : discoveryPort;
  SecurityContext? context;
  if (arguments.length > 3) {
    context = SecurityContext()
      ..useCertificateChain(arguments[2])
      ..usePrivateKey(arguments[3]);
  }

  final accounts = MemoryAccounts()
    ..insert(
      const AccountInfo('family', [
        'library',
        'events',
        'sync.read',
        'sync.write',
      ]),
    );
  final server = LanternServer(
    await demoLibrary(),
    ServerOptions(
      uid: demoUid,
      name: 'Household shelf',
      base: demoBase,
      auth: ServerAuth(accounts, MemoryTokens(), public: true),
      // The stream and the long poll; a stream is ended after an hour and the
      // client connects again with the last id it read.
      events: const EventOptions(),
      // Each account's wishes and installed lists, merged item by item, with
      // deletions kept 30 days; a real application implements `SyncStore` over
      // its database.
      sync: MemorySyncStore(),
      // Signed grants, which let one device give another a file of the shelf.
      peers: const PeersOptions(),
    ),
  );
  final http = await serve(server, port: port, context: context);

  // What a client's discovery finds: a datagram's answer, and the DNS-SD
  // service. Neither is trusted: the client checks TLS and pairs.
  final responder = await DiscoveryResponder.start(
    uid: server.uid,
    name: server.name,
    base: server.base,
    httpsPort: http.port,
    port: discovery,
  );
  stdout.writeln('discovery on UDP ${responder.port}');
  try {
    final advert = await DnssdAdvertiser.start(
      name: server.name,
      port: http.port,
      txt: {'uid': server.uid, 'path': server.base, 'v': '1'},
    );
    stdout.writeln('DNS-SD: ${advert.advertised.instance}');
    ProcessSignal.sigint.watch().listen((_) async {
      await advert.stop();
      await responder.stop();
      server.shutdown();
      await http.close();
      exit(0);
    });
  } on Object catch (error) {
    // mDNS is the network's: a host that has no group to join still serves
    stdout.writeln('DNS-SD: not announced ($error)');
  }

  // An event of the application's own, which every stream and long poll that
  // may read it gets (an application's own type starts with `x-`): here, once
  // a minute.
  Timer.periodic(const Duration(minutes: 1), (_) {
    server.emit('x-shelf-note', {
      'note': 'the shelf is up',
    }, audience: const EventAudience(scope: 'library'));
  });
  stdout.writeln(
    'serving on ${context == null ? 'http' : 'https'}://127.0.0.1:${http.port}/',
  );
}
