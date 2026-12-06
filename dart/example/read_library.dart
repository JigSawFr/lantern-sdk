// Reads a Lantern library: who serves it, its apps, what a console is missing, and one verified download.
//
//     dart run example/read_library.dart https://shelf.example.org/ [platform]
//
// The download is checked against the SHA-256 the server lists and renamed only when it matches; a `.part`
// file is resumed with a Range request after a cut (SPEC.md § 6.6).

import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';

Future<void> main(List<String> arguments) async {
  if (arguments.isEmpty) {
    stderr.writeln('usage: read_library.dart <url> [platform]');
    exit(2);
  }
  final transport = IoTransport();
  final client = Client(
    arguments[0],
    transport,
    ClientOptions(
      platform: arguments.length > 1 ? arguments[1] : 'switch',
      userAgent: 'ReadLibrary/1.0',
    ),
  );
  try {
    final hello = await client.handshake();
    stdout.writeln(
      '${hello.name}: ${(hello.features.keys.toList()..sort()).join(', ')}',
    );

    final apps = await client.allApps(
      const AppsOptions(pageSize: 5),
    ); // every page, cursor by cursor
    for (final app in apps) {
      stdout.writeln(
        '  ${app.name} ${app.versionName ?? app.versionCode} (${app.size} bytes)',
      );
    }

    // What a console that holds the first app, at version 0, is missing.
    if (apps.isNotEmpty) {
      final page = await client.missing(
        [(apps.first.appId, 0)],
        ['update', 'dlc'],
      );
      stdout.writeln('missing: ${page.items.length} on the first page');
    }

    // The smallest non-empty file, downloaded to a temporary folder and checked on the way.
    final files = apps.where((a) => a.size > 0).toList()
      ..sort((a, b) => a.size - b.size);
    if (files.isNotEmpty) {
      final smallest = files.first;
      final folder = await Directory.systemTemp.createTemp('lantern-');
      try {
        final target = '${folder.path}/${smallest.appId}.pkg';
        await client.downloadApp(smallest, FileSink(target));
        stdout.writeln(
          'downloaded ${smallest.name}: ${File(target).lengthSync()} bytes, '
          'sha256 ${smallest.sha256.substring(0, 12)}… matched',
        );
      } finally {
        await folder.delete(recursive: true);
      }
    }
  } finally {
    transport.close();
  }
}
