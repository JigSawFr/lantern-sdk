// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The file sink of package:lantern_protocol/io.dart: every chunk reaches the
// file, a cut download leaves its part for the next try, and a commit moves it.

import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:test/test.dart';

void main() {
  late Directory dir;

  setUp(
    () async => dir = await Directory.systemTemp.createTemp('lantern-sink-'),
  );
  tearDown(() => dir.delete(recursive: true));

  test('writes every chunk, not only the first', () async {
    final sink = FileSink('${dir.path}/game.nsp');
    for (final chunk in [
      List<int>.filled(40000, 1),
      List<int>.filled(30000, 2),
      List<int>.filled(7, 3),
    ]) {
      await sink.append(chunk);
    }
    expect(await sink.heldSize(), 70007);
    await sink.commit();
    final bytes = File('${dir.path}/game.nsp').readAsBytesSync();
    expect(bytes, hasLength(70007));
    expect(bytes[39999], 1);
    expect(bytes[40000], 2);
    expect(bytes.last, 3);
    expect(File('${dir.path}/game.nsp.part').existsSync(), isFalse);
  });

  test('keeps a part for the next try, and drops it on reset', () async {
    final sink = FileSink('${dir.path}/game.nsp');
    await sink.append([1, 2, 3]);
    await sink.append([4, 5]);
    final next = FileSink('${dir.path}/game.nsp');
    expect(await next.heldSize(), 5);
    expect(await next.held().expand((c) => c).toList(), [1, 2, 3, 4, 5]);
    await next.append([6]);
    expect(File('${dir.path}/game.nsp.part').readAsBytesSync(), [
      1,
      2,
      3,
      4,
      5,
      6,
    ]);
    await next.reset();
    expect(File('${dir.path}/game.nsp.part').existsSync(), isFalse);
  });
}
