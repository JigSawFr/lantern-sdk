// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

@TestOn('vm')
library;

import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

void main() {
  test('the version is the package\'s, and the User-Agent says it', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    final declared = RegExp(
      r'^version:\s*(\S+)',
      multiLine: true,
    ).firstMatch(pubspec)!.group(1);
    expect(lanternVersion, declared);
    expect(defaultUserAgent, 'lantern-protocol/$declared (dart)');
    expect(const ClientOptions().userAgent, defaultUserAgent);
  });
}
