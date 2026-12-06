// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// What no lint checks: a document read from the network is never trusted, so
// lib/ has no `as` on received data (the generated readers check
// what they take). The few that remain are on what the library built itself;
// each is listed here, and a new one fails this test until someone has read it.

import 'dart:io';

import 'package:test/test.dart';

/// `file: the line, trimmed`, for the places that were read and are fine.
const Set<String> _reviewed = {
  // sorted pairs built from the server's own entries, `[appId, versionCode]`
  'src/server/server.dart: final c = (a[0] as String).compareTo(b[0] as String);',
  // the entry's own `toJson`
  'src/server/families.dart: (package! as Map<String, Object?>)..remove(\'manifest\');',
  // the exporter reads the documents its own models wrote (`toJson`)
  'src/static_export.dart: final sha = doc[\'sha256\']! as String;',
  'src/static_export.dart: doc[\'file\']! as String,',
  'src/static_export.dart: full[\'package\']! as Map<String, Object?>,',
  'src/static_export.dart: await _file(pkg as Map<String, Object?>, input),',
  'src/static_export.dart: Map<String, Object?>.of(pkg! as Map<String, Object?>)',
  'src/static_export.dart: for (final pkg in full[\'packages\']! as List) strip(pkg),',
  // a map whose type the line above has just checked
  'src/server/respond.dart: return (value as Map<Object?, Object?>).cast<String, Object?>();',
  // guarded by the `is String` of the same expression
  'src/server/pairing.dart: final device = (raw[\'device\'] is String ? raw[\'device\'] as String : \'\')',
  // a read that is not `done`
  'src/web_transport.dart: yield (next.value! as JSUint8Array).toDart;',
};

final RegExp _cast = RegExp(r'\bas [A-Z]');

void main() {
  test('lib/ casts only where it was read', () {
    final lib = Directory('lib');
    final found = <String>{};
    for (final file in lib.listSync(recursive: true).whereType<File>()) {
      final rel = file.path.substring('lib/'.length);
      if (!rel.endsWith('.dart') || rel.startsWith('src/generated/')) {
        continue;
      }
      for (final raw in file.readAsLinesSync()) {
        final line = raw.trim();
        if (line.startsWith('//') ||
            line.startsWith('import ') ||
            line.startsWith('export ')) {
          continue;
        }
        if (_cast.hasMatch(line)) {
          found.add('$rel: $line');
        }
      }
    }
    final unlisted = found.difference(_reviewed);
    expect(
      unlisted,
      isEmpty,
      reason:
          'an `as` in lib/ on data that may come from the network is a '
          'crash a caller can cause: read it, then list it here or remove it',
    );
    expect(
      _reviewed.difference(found),
      isEmpty,
      reason: 'listed but gone: take it off the list',
    );
  });
}
