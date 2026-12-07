// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The file sink of package:lantern_protocol/io.dart: every chunk reaches the
// file, a cut download leaves its part for the next try, and a commit moves it.

import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart' show TransportException;
import 'package:lantern_protocol/src/safe_files.dart'
    show createReplacing, writeAtomic;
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

  test('never appends through a link planted at the part', () async {
    final victim = File('${dir.path}/victim')..writeAsStringSync('keep');
    Link('${dir.path}/game.nsp.part').createSync(victim.path);
    final sink = FileSink('${dir.path}/game.nsp');
    await expectLater(
      sink.append([1, 2, 3]),
      throwsA(isA<TransportException>()),
    );
    expect(victim.readAsStringSync(), 'keep');
  });

  test('writeAtomic replaces a link instead of following it', () async {
    final victim = File('${dir.path}/victim')..writeAsStringSync('keep');
    final target = File('${dir.path}/site/page.json');
    target.parent.createSync();
    Link(target.path).createSync(victim.path);
    await writeAtomic(target, [110, 101, 119]);
    expect(victim.readAsStringSync(), 'keep');
    expect(target.readAsStringSync(), 'new');
    expect(target.parent.listSync().map((e) => e.path), [target.path]);
  });

  test('createReplacing starts from nothing: not through a link, not onto old '
      'bytes (N11)', () async {
    final victim = File('${dir.path}/victim')..writeAsStringSync('keep');
    final viaLink = File('${dir.path}/link');
    Link(viaLink.path).createSync(victim.path);
    var sink = await createReplacing(viaLink);
    sink.add([1, 2]);
    await sink.close();
    expect(victim.readAsStringSync(), 'keep');
    expect(viaLink.readAsBytesSync(), [1, 2]);
    expect(FileSystemEntity.isLinkSync(viaLink.path), isFalse);

    final old = File('${dir.path}/old')..writeAsStringSync('long old content');
    sink = await createReplacing(old);
    sink.add([9]);
    await sink.close();
    expect(old.readAsBytesSync(), [9]);
  });
}
