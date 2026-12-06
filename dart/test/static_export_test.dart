// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The generator of static libraries (SPEC.md § 21): the demo library written
// into a folder, which the specification's suite then passes (`--static`), and
// which the reader opens again.

import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';

String? get _python => Platform.environment['LANTERN_PYTHON'];

/// An entropy that gives the same bytes each time, for the same pages.
Entropy _steady() {
  var n = 0;
  return (bytes) {
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = (n++ * 31 + 7) & 0xff;
    }
  };
}

void main() {
  late Directory folder;
  late StaticSummary summary;

  setUpAll(() async {
    folder = await Directory.systemTemp.createTemp('lantern-static');
    summary = await exportStatic(
      await demoLibrary(entropy: _steady()),
      folder.path,
      uid: demoUid,
      name: 'Demo shelf',
      pageSize: 2,
    );
  });
  tearDownAll(() => folder.delete(recursive: true));

  test('writes pages, files and indexes, handshake last', () {
    expect(summary.documents, greaterThan(3));
    expect(summary.files, greaterThan(0));
    expect(summary.indexes, greaterThan(0));
    expect(File('${folder.path}/lantern.json').existsSync(), isTrue);
    expect(
      folder.listSync().whereType<File>().map((f) => f.path),
      isNot(contains(endsWith('.part'))),
    );
  });

  test('writing again gives the same pages', () async {
    final again = await Directory.systemTemp.createTemp('lantern-static');
    addTearDown(() => again.delete(recursive: true));
    await exportStatic(
      await demoLibrary(entropy: _steady()),
      again.path,
      uid: demoUid,
      name: 'Demo shelf',
      pageSize: 2,
    );
    final page = 'v1/apps/${summary.platforms.first}/pages/1.json';
    expect(
      File('${again.path}/$page').readAsStringSync(),
      File('${folder.path}/$page').readAsStringSync(),
    );
  });

  test('the folder is read back as a library', () async {
    final library = await StaticLibrary.open(FolderSource(folder.path));
    expect(library.handshake.uid, demoUid);
    final apps = await library.apps(summary.platforms.first);
    expect(apps, isNotEmpty);
    expect(apps.first.file, startsWith('v1/blobs/sha256/'));
  });

  test('the suite passes over the folder', () async {
    final done = await Process.run(_python!, [
      '../spec/conformance/run.py',
      '--static',
      folder.path,
    ]);
    final out = '${done.stdout}';
    expect(done.exitCode, 0, reason: '$out${done.stderr}');
    expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
  }, skip: _python == null ? 'LANTERN_PYTHON is not set' : null);
}
