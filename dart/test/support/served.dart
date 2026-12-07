// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The Dart server the tests start in their own process, over the demo
// library, and a raw HTTP call to it (no client: what the server says, as it
// says it).

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

import '../../example/_demo_library.dart';

/// A running server and what it was made with.
final class Running {
  /// The server.
  final LanternServer server;

  /// The listener.
  final HttpServer http;

  /// The accounts it knows, when it pairs.
  final MemoryAccounts accounts;

  /// The tokens it gave, when it pairs.
  final MemoryTokens tokens;

  /// The options it was made with.
  final ServerAuth? auth;

  Running(this.server, this.http, this.accounts, this.tokens, this.auth);

  /// Its address, as a client takes it.
  String get url => 'http://127.0.0.1:${http.port}/';

  /// Stops it.
  Future<void> stop() => http.close(force: true);
}

/// Starts the demo library: private or public, paired by [auth], or served to
/// everyone without it. [clock] is the server's.
Future<Running> start({
  bool pairs = false,
  bool public = false,
  bool bearerOnly = true,
  int? tokenLifetime,
  int Function()? clock,
  int pageLimit = 500,
  List<String> corsOrigins = const [demoOrigin],
  void Function(ServerAuth)? tune,
  ErrorHook? onError,
  MemoryLibrary? library,
  bool backups = false,
  SaveLimits saveLimits = const SaveLimits(),
  bool encrypted = true,
  EventOptions? events,
  bool sync = false,
  PeersOptions? peers,
}) async {
  final accounts = MemoryAccounts()
    ..insert(
      AccountInfo('mila', [
        'library',
        'cheats.write',
        if (backups) ...[
          'saves',
          'requests',
          'admin',
          'sync.read',
          'sync.write',
        ],
      ]),
    );
  final tokens = MemoryTokens();
  ServerAuth? auth;
  if (pairs) {
    auth = ServerAuth(
      accounts,
      tokens,
      public: public,
      bearerOnly: bearerOnly,
      tokenLifetime: tokenLifetime,
      pairInterval: 1,
    );
    if (backups) {
      auth.admin = accounts;
    }
    tune?.call(auth);
  }
  final server = LanternServer(
    library ?? await demoLibrary(clock: clock),
    ServerOptions(
      uid: demoUid,
      name: 'Demo shelf',
      base: demoBase,
      corsOrigins: corsOrigins,
      auth: auth,
      saves: backups && pairs
          ? SaveOptions(MemorySaves(), limits: saveLimits, encrypted: encrypted)
          : null,
      requests: backups && pairs ? MemoryRequests() : null,
      sync: sync && backups && pairs
          ? MemorySyncStore(clock: clock == null ? null : () => clock() * 1000)
          : null,
      events: events,
      peers: peers,
      clock: clock,
      pageLimit: pageLimit,
      onError: onError,
    ),
  );
  final http = await serve(server);
  return Running(server, http, accounts, tokens, auth);
}

/// What a raw call got.
final class Raw {
  /// The status.
  final int status;

  /// The headers, names in lower case.
  final Map<String, String> headers;

  /// The body.
  final Uint8List body;

  Raw(this.status, this.headers, this.body);

  /// The body as text.
  String get text => utf8.decode(body);

  /// The body as a JSON object.
  Map<String, Object?> get json =>
      (jsonDecode(text) as Map<Object?, Object?>).cast<String, Object?>();
}

/// A call to [url] + [path], with nothing the client would add.
Future<Raw> raw(
  Running running,
  String method,
  String path, {
  Map<String, String> headers = const {},
  Object? json,
  List<int>? body,
  bool gzipOk = false,
}) async {
  final client = HttpClient()..autoUncompress = false;
  try {
    final request = await client.openUrl(
      method,
      Uri.parse('${running.url.substring(0, running.url.length - 1)}$path'),
    );
    request.headers.removeAll('accept-encoding');
    headers.forEach(request.headers.set);
    final bytes = json != null ? utf8.encode(jsonEncode(json)) : body;
    if (json != null && !headers.containsKey('Content-Type')) {
      request.headers.set('Content-Type', 'application/json');
    }
    if (bytes != null) {
      request.headers.contentLength = bytes.length;
      request.add(bytes);
    }
    final response = await request.close();
    final out = BytesBuilder();
    await for (final chunk in response) {
      out.add(chunk);
    }
    final got = <String, String>{};
    response.headers.forEach((name, values) => got[name] = values.join(', '));
    return Raw(response.statusCode, got, out.takeBytes());
  } finally {
    client.close(force: true);
  }
}

/// A client of [running], over a transport that takes plain HTTP on loopback.
Client clientOf(Running running, {String platform = 'switch'}) => Client(
  running.url,
  IoTransport(),
  ClientOptions(platform: platform, userAgent: 'ServerTest/1.0'),
);
