// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Prints, as JSON, the families the demo server offers (the handshake of a
// device it paired, which holds every scope the server has): what the SDK's
// table of families (README.md) is checked against (tools/check_matrix.py).
// Run it from dart/: `dart run tools/families.dart`.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';

import '../example/_demo_library.dart';

const String _host = '127.0.0.1:8080';

Future<Map<String, Object?>> _call(
  LanternServer server,
  String method,
  String path, {
  Map<String, String> headers = const {},
  Object? json,
}) async {
  final body = json == null ? null : utf8.encode(jsonEncode(json));
  final request = ServerRequest(
    method: method,
    path: path,
    headers: Headers.of({
      'Host': _host,
      if (json != null) 'Content-Type': 'application/json',
      ...headers,
    }),
    body: body == null ? null : Uint8List.fromList(body),
    remote: '127.0.0.1',
  );
  final reply = await server.handle(request);
  final text = utf8.decode(await reply.bytes());
  if (reply.status >= 400) {
    throw StateError('$method $path: ${reply.status} $text');
  }
  return text.isEmpty
      ? <String, Object?>{}
      : (jsonDecode(text) as Map<Object?, Object?>).cast<String, Object?>();
}

Future<void> main() async {
  var counter = 0;
  void entropy(Uint8List buffer) {
    counter++;
    for (var i = 0; i < buffer.length; i++) {
      buffer[i] = (counter + i) % 251;
    }
  }

  final accounts = MemoryAccounts()
    ..insert(
      const AccountInfo('demo', [
        'library',
        'cheats.write',
        'saves',
        'requests',
        'admin',
        'events',
        'sync.read',
        'sync.write',
      ]),
    );
  final server = LanternServer(
    await demoLibrary(entropy: entropy),
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      auth: ServerAuth(
        accounts,
        MemoryTokens(),
        entropy: entropy,
        admin: accounts,
      ),
      saves: SaveOptions(MemorySaves()),
      requests: MemoryRequests(),
      events: const EventOptions(),
      sync: MemorySyncStore(entropy: entropy),
      peers: const PeersOptions(),
      entropy: entropy,
    ),
  );
  final key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i + 9));
  final code = await _call(
    server,
    'POST',
    '$demoBase/v1/pairing',
    json: {
      'schema': 1,
      'device': 'Families console',
      'scopes': [
        'library',
        'saves',
        'requests',
        'admin',
        'events',
        'sync.read',
        'sync.write',
      ],
      'key': key.document,
    },
  );
  await server.approvePairing(server.pairings().single.id, 'demo');
  final poll = Uri.parse(code['poll']! as String).path;
  Future<Map<String, String>> sign(
    String method,
    String path,
    String? token,
  ) async {
    final signed = await key.signRequest(
      method: method,
      url: 'http://$_host$path',
      authorization: token == null ? null : 'Bearer $token',
      created: DateTime.now().millisecondsSinceEpoch ~/ 1000,
      nonce: newNonce(List<int>.generate(16, (i) => counter++ % 251)),
    );
    return {
      if (token != null) 'Authorization': 'Bearer $token',
      ...signed.toMap(),
    };
  }

  final collected = await _call(
    server,
    'GET',
    poll,
    headers: await sign('GET', poll, null),
  );
  final token = collected['token']! as String;
  final root = '$demoBase/v1/';
  final hello = Handshake.fromJson(
    await _call(server, 'GET', root, headers: await sign('GET', root, token)),
  );
  final offered = [
    for (final family in families)
      if ((hello.features[family] ?? 0) > 0) family,
  ];
  stdout.writeln(jsonEncode({'families': families, 'server': offered}));
}
