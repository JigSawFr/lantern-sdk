// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The files of example/, run as a user would run them, against the reference
// server. The README and the site show these files, so they cannot drift from
// the library.

import 'dart:io';

import 'package:test/test.dart';

import 'support/servers.dart';

void main() {
  test('read_library.dart reads a library and checks a download', () async {
    final server = await reference(['--public']);
    addTearDown(server.stop);
    final done = await Process.run(Platform.resolvedExecutable, [
      'run',
      'example/read_library.dart',
      server.text('url'),
    ]);
    expect(done.exitCode, 0, reason: '${done.stderr}');
    final out = '${done.stdout}';
    expect(out, contains('Frostline Tales'));
    expect(out, contains('missing: '));
    expect(
      out,
      matches(
        RegExp(r'downloaded .*: \d+ bytes, sha256 [0-9a-f]{12}… matched'),
      ),
    );
  }, skip: skipWithoutPython);

  test('read_library.dart says how it is used', () async {
    final done = await Process.run(Platform.resolvedExecutable, [
      'run',
      'example/read_library.dart',
    ]);
    expect(done.exitCode, 2);
    expect('${done.stderr}', contains('usage'));
  });

  test('watch_library.dart sees the server say it is ready', () async {
    final server = await reference(['--public', '--v05']);
    addTearDown(server.stop);
    final done = await Process.run(Platform.resolvedExecutable, [
      'run',
      'example/watch_library.dart',
      server.text('url'),
    ]);
    expect(done.exitCode, 0, reason: '${done.stderr}');
    expect('${done.stdout}', contains('event: ready'));
  }, skip: skipWithoutPython);

  test('watch_library.dart says how it is used', () async {
    final done = await Process.run(Platform.resolvedExecutable, [
      'run',
      'example/watch_library.dart',
    ]);
    expect(done.exitCode, 2);
    expect('${done.stderr}', contains('usage'));
  });
}
