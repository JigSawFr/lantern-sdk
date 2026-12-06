// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Serves a library over Lantern with dart:io: the apps in a folder's files, to every client of the network.
//
//     dart run example/serve_io.dart ./games 8090
//
// Plain HTTP is for a loopback address (SPEC.md § 2): put TLS in front of it, or give `serve` a SecurityContext.

import 'dart:io';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

Future<void> main(List<String> arguments) async {
  if (arguments.length < 2) {
    stderr.writeln('usage: serve_io.dart <folder of .nsp files> <port>');
    exit(2);
  }
  final library = MemoryLibrary('/api/lantern');
  for (final file in Directory(arguments[0]).listSync().whereType<File>()) {
    final name = file.uri.pathSegments.last;
    if (!name.endsWith('.nsp')) {
      continue;
    }
    // A Switch game is named by its title id: 0100AB1200010000.nsp
    final id = name.substring(0, name.length - 4);
    await library.addAppFile(
      App(
        id: '',
        platform: 'switch',
        titleId: id,
        appId: id,
        type: 'base',
        versionCode: 0,
        name: id,
        size: 0,
        format: 'nsp',
        sha256: '',
        file: '',
      ),
      file.path,
    );
  }
  final server = LanternServer(
    library,
    ServerOptions(uid: uuidV4(secureBytes(16)), name: 'My shelf'),
  );
  final http = await serve(server, port: int.parse(arguments[1]));
  stdout.writeln('serving on http://127.0.0.1:${http.port}/');
}

List<int> secureBytes(int count) {
  final out = List<int>.filled(count, 0);
  final random = Random.secure();
  for (var i = 0; i < count; i++) {
    out[i] = random.nextInt(256);
  }
  return out;
}
