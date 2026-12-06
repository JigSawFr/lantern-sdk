// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Every example of the specification reads into its class and writes back
// unchanged: nothing is lost, the fields this version does not know included
// (SPEC.md § 3.2).

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

void main() {
  test('every example of the specification round-trips', () {
    final folder = Directory('../spec/examples/v1');
    expect(folder.existsSync(), isTrue, reason: 'git submodule update --init');
    var seen = 0;
    for (final entry in folder.listSync()) {
      // `invalid/`: documents that must be refused, not read
      if (entry is! File || !entry.path.endsWith('.json')) {
        continue;
      }
      final name = entry.uri.pathSegments.last.replaceAll('.json', '');
      final value = jsonDecode(entry.readAsStringSync());
      final back = roundTrip(name, value);
      expect(back, isNotNull, reason: '$name is not a document');
      expect(back, equals(value), reason: '$name changed on the way');
      seen++;
    }
    expect(seen, greaterThanOrEqualTo(40));
  });

  test('a field this version does not know is kept', () {
    final page = <String, Object?>{
      'schema': 1,
      'items': <Object?>[],
      'next': null,
      'from_the_future': <String, Object?>{
        'a': <Object?>[1, 2],
      },
    };
    expect(roundTrip('apps', page), equals(page));
  });

  test('a null stays null and an absence stays absent', () {
    final withNull = <String, Object?>{
      'schema': 1,
      'titles': <Object?>[],
      'unknown': <Object?>[],
      'next': null,
    };
    final without = <String, Object?>{
      'schema': 1,
      'titles': <Object?>[],
      'unknown': <Object?>[],
    };
    expect(roundTrip('titles', withNull), equals(withNull));
    expect(roundTrip('titles', without), equals(without));
  });

  test('a document of the wrong shape is refused, with where', () {
    expect(
      () => roundTrip('apps', <String, Object?>{
        'schema': 'one',
        'items': <Object?>[],
      }),
      throwsA(
        isA<FormatException>().having(
          (e) => e.message,
          'message',
          contains('AppsPage.schema'),
        ),
      ),
    );
    expect(() => roundTrip('apps', <Object?>[]), throwsFormatException);
  });

  test('a name that is no document is not read', () {
    expect(roundTrip('nothing', <String, Object?>{}), isNull);
  });

  test('a null where the schema takes none is refused', () {
    expect(
      () => roundTrip('titles', <String, Object?>{
        'schema': 1,
        'titles': null,
        'unknown': <Object?>[],
      }),
      throwsFormatException,
    );
  });
}
