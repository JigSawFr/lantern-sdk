// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// A small fictional library: games and an Android app that do not exist, for
// the server's tests and the conformance runs (demo_server.dart). The bytes of
// a file are made from its name, so they are the same on each run, and are no
// real game's.

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';

/// The demo server's `uid`.
const String demoUid = '3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f';

/// The path its routes live under.
const String demoBase = '/api/lantern';

/// The origin of the page the conformance suite plays (SPEC.md § 2.5): the
/// demo allows this one.
const String demoOrigin = 'https://app.example.org';

/// [size] bytes, the same on each run, that are no real game's.
Uint8List blob(String label, int size) {
  final out = BytesBuilder();
  var counter = 0;
  while (out.length < size) {
    out.add(sha256(utf8.encode('$label:$counter')));
    counter++;
  }
  return Uint8List.sublistView(out.takeBytes(), 0, size);
}

App _app(
  String name,
  String titleId,
  String appId,
  String kind,
  int code,
  String? versionName,
  String format,
  String added, {
  String platform = 'switch',
  List<String>? requires,
  List<AppIncludes>? includes,
}) => App(
  id: '',
  platform: platform,
  titleId: titleId,
  appId: appId,
  type: kind,
  versionCode: code,
  versionName: versionName,
  name: name,
  size: 0,
  format: format,
  requires: requires,
  includes: includes,
  sha256: '',
  added: added,
  file: '',
);

/// The demo's library: Switch games (a base, two updates and an add-on, a
/// second game, variants that need what a device may lack, a package that
/// includes an update, a name with accents) and an Android app.
MemoryLibrary demoLibrary({
  Entropy entropy = secureEntropy,
  int Function()? clock,
}) {
  final library = MemoryLibrary(demoBase, entropy: entropy, clock: clock);
  // name, title id, app id, type, version code, version name, format, size
  const games = <(String, String, String, String, int, String, String, int)>[
    (
      'Lumen Drift',
      '0100AB1200010000',
      '0100AB1200010000',
      'base',
      0,
      '1.0.0',
      'nsp',
      5000,
    ),
    (
      'Lumen Drift',
      '0100AB1200010000',
      '0100AB1200010800',
      'update',
      65536,
      '1.1.0',
      'nsz',
      1200,
    ),
    (
      'Lumen Drift',
      '0100AB1200010000',
      '0100AB1200010800',
      'update',
      131072,
      '1.2.0',
      'nsz',
      1500,
    ),
    (
      'Lumen Drift: Comet Pack',
      '0100AB1200010000',
      '0100AB1200011001',
      'dlc',
      0,
      '',
      'nsp',
      600,
    ),
    (
      'Copper Moth',
      '0100CD3400020000',
      '0100CD3400020000',
      'base',
      0,
      '1.0.0',
      'xci',
      4000,
    ),
    (
      'Copper Moth',
      '0100CD3400020000',
      '0100CD3400020800',
      'update',
      196608,
      '1.3.0',
      'nsp',
      900,
    ),
    (
      'Quiet Tide',
      '0100EF5600030000',
      '0100EF5600030000',
      'base',
      0,
      '1.0.0',
      'nsp',
      0,
    ),
    (
      'Éclat du Verger',
      '0100AA7800040000',
      '0100AA7800040000',
      'base',
      0,
      '1.0.0',
      'nsp',
      2500,
    ),
  ];
  for (final (i, game) in games.indexed) {
    final (name, titleId, appId, kind, code, versionName, format, size) = game;
    final added = '2026-10-${(10 + i).toString().padLeft(2, '0')}T12:00:00Z';
    library.addAppBytes(
      _app(
        name,
        titleId,
        appId,
        kind,
        code,
        versionName.isEmpty ? null : versionName,
        format,
        added,
      ),
      blob('${appId}v$code', size),
    );
  }
  library.addAppBytes(
    _app(
      'Quiet Tide',
      '0100EF5600030000',
      '0100EF5600030000',
      'base',
      0,
      '1.0.0',
      'nsz',
      '2026-10-16T12:00:00Z',
      requires: const ['fs-compression'],
    ),
    blob('0100EF5600030000v0z', 0),
  );
  library.addAppBytes(
    _app(
      'Copper Moth',
      '0100CD3400020000',
      '0100CD3400020000',
      'base',
      0,
      '1.3.0',
      'xcz',
      '2026-10-17T12:00:00Z',
      requires: const ['fs-compression', 'sigpatch'],
      includes: const [
        AppIncludes(appId: '0100CD3400020800', versionCode: 196608),
      ],
    ),
    blob('0100CD3400020000v0xcz', 3000),
  );
  library.addAppBytes(
    _app(
      'Lumen Android',
      'org.example.lumen',
      'org.example.lumen',
      'base',
      12,
      '1.2',
      'apk',
      '2026-10-20T12:00:00Z',
      platform: 'android',
    ),
    blob('lumen-android', 2048),
  );
  return library;
}
