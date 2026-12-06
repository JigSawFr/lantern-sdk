// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Serves a library over Lantern from a shelf application: the handler answers the routes of the server and lets
// the rest of the application answer the others.
//
//     dart run example/serve_shelf.dart 8090

import 'dart:io';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/shelf.dart';
import 'package:shelf/shelf.dart' as shelf;
import 'package:shelf/shelf_io.dart' as shelf_io;

Future<void> main(List<String> arguments) async {
  final random = Random.secure();
  final library = MemoryLibrary('/api/lantern')
    ..addAppBytes(
      App(
        id: '',
        platform: 'switch',
        titleId: '0100AB1200010000',
        appId: '0100AB1200010000',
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
      name: 'My shelf',
    ),
  );
  final app = shelf.Cascade()
      .add(lanternHandler(server))
      .add((request) => shelf.Response.ok('The rest of the application'))
      .handler;
  final http = await shelf_io.serve(
    app,
    '127.0.0.1',
    arguments.isEmpty ? 8090 : int.parse(arguments[0]),
  );
  stdout.writeln('serving on http://127.0.0.1:${http.port}/');
}
