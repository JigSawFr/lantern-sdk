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

/// The host and the port of an address as `--addr` gives it: `127.0.0.1:8090`
/// or, for IPv6, `[::1]:8090`; `null` for anything else.
(String, int)? splitAddress(String addr) {
  final cut = addr.lastIndexOf(':');
  if (cut < 0) {
    return null;
  }
  final port = int.tryParse(addr.substring(cut + 1));
  final head = addr.substring(0, cut);
  final host = head.startsWith('[') && head.endsWith(']')
      ? head.substring(1, head.length - 1)
      : head;
  return port == null || host.isEmpty ? null : (host, port);
}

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
/// includes an update, a name with accents) and an Android app, the sheets of
/// the games, three homebrew, a cheat set and a shelf.
Future<MemoryLibrary> demoLibrary({
  Entropy entropy = secureEntropy,
  int Function()? clock,
}) async {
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
    final app = library.addAppBytes(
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
    // Their chunk indexes (SPEC.md § 22.1), for the family `deltas`
    await library.addChunkIndex(app.id);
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
  final android = library.addAppBytes(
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
  await _addExtras(library, android);
  return library;
}

/// A 1 by 1 PNG: the demo's cover art, which is no game's.
const List<int> _pixel = [
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, //
  0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
  0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
  0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x56, 0xc7, 0x2f, 0x0d, 0x00, 0x00,
  0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
];

Title _title(
  String name,
  String titleId,
  List<String> genres,
  (String, String) rating,
  Image cover,
) => Title(
  platform: 'switch',
  titleId: titleId,
  language: 'en',
  name: name,
  publisher: 'Fjord Works',
  release: '2025-03-14',
  updated: '2026-10-28T19:02:11Z',
  genres: genres,
  tags: const ['co-op', 'winter'],
  players: const Players(min: 1, max: 4, online: false),
  ratings: [Rating(system: rating.$1, rating: rating.$2)],
  summary: '$name, a fictional game.',
  icon: cover,
);

/// A homebrew whose only package is one file at [path], of the format
/// [format].
(Homebrew, Map<String, LibraryFile>) _homebrew(
  String id,
  String name,
  String kind,
  String format,
  String path,
  int build,
  List<int> data,
) {
  final file = LibraryFile.fromBytes(data);
  final manifest = ManifestEntry(
    path: path,
    size: file.size,
    sha256: file.sha256,
  );
  return (
    Homebrew(
      id: id,
      platform: 'switch',
      kind: kind,
      name: name,
      author: 'Noor',
      version: '1.$build.0',
      build: build,
      license: 'MIT',
      language: 'en',
      summary: '$name, a fictional homebrew.',
      package: Package(
        format: format,
        file: 'package',
        size: file.size,
        sha256: file.sha256,
        manifestSha256: manifestDigest([manifest]),
        path: path,
      ),
    ),
    {'package': file},
  );
}

/// A homebrew that is an archive of [files], each installed at `/` and its
/// name.
(Homebrew, Map<String, LibraryFile>) _archived(
  String id,
  String name,
  int build,
  List<(String, List<int>)> files,
) {
  final file = LibraryFile.fromBytes(_storedZip(files));
  final manifest = [
    for (final (path, data) in files)
      ManifestEntry(path: '/$path', size: data.length, sha256: sha256Hex(data)),
  ];
  return (
    Homebrew(
      id: id,
      platform: 'switch',
      kind: 'game',
      genres: const ['puzzle'],
      name: name,
      author: 'Noor',
      version: '0.$build.0',
      build: build,
      package: Package(
        format: 'zip',
        file: 'package',
        size: file.size,
        sha256: file.sha256,
        manifestSha256: manifestDigest(manifest),
        installedSize: manifest.fold<int>(0, (n, m) => n + m.size),
        manifest: manifest,
      ),
    ),
    {'package': file},
  );
}

final List<int> _crcTable = List<int>.generate(256, (n) {
  var c = n;
  for (var k = 0; k < 8; k++) {
    c = c & 1 == 1 ? 0xedb88320 ^ (c >> 1) : c >> 1;
  }
  return c;
});

int _crc32(List<int> data) {
  var c = 0xffffffff;
  for (final b in data) {
    c = _crcTable[(c ^ b) & 0xff] ^ (c >> 8);
  }
  return c ^ 0xffffffff;
}

/// An archive of [files] (a path without its leading `/`, and the bytes),
/// stored without compression.
Uint8List _storedZip(List<(String, List<int>)> files) {
  final out = BytesBuilder();
  final directory = BytesBuilder();
  void u16(BytesBuilder b, int n) => b.add([n & 0xff, (n >> 8) & 0xff]);
  void u32(BytesBuilder b, int n) =>
      b.add([n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >> 24) & 0xff]);
  for (final (name, data) in files) {
    final crc = _crc32(data);
    final offset = out.length;
    final nameBytes = utf8.encode(name);
    void common(BytesBuilder b) {
      b.add([0, 0, 0, 0, 0, 0, 33, 0]); // flags, method, time, date
      u32(b, crc);
      u32(b, data.length);
      u32(b, data.length);
      u16(b, nameBytes.length);
    }

    u32(out, 0x04034b50);
    u16(out, 20);
    common(out);
    u16(out, 0); // no extra field
    out
      ..add(nameBytes)
      ..add(data);
    u32(directory, 0x02014b50);
    u16(directory, 20);
    u16(directory, 20);
    common(directory);
    directory.add(List<int>.filled(8, 0)); // extra, comment, disk, internal
    directory.add(List<int>.filled(4, 0)); // external attributes
    u32(directory, offset);
    directory.add(nameBytes);
  }
  final at = out.length;
  final length = directory.length;
  out.add(directory.takeBytes());
  u32(out, 0x06054b50);
  out.add(List<int>.filled(4, 0));
  u16(out, files.length);
  u16(out, files.length);
  u32(out, length);
  u32(out, at);
  u16(out, 0);
  return out.takeBytes();
}

/// What the other families serve: the sheets of the games, three homebrew, a
/// cheat set and a shelf.
Future<void> _addExtras(MemoryLibrary library, App android) async {
  final name = library.addMedia(_pixel, 'png');
  final cover = Image(
    url: mediaPath(demoBase, name),
    width: 1,
    height: 1,
    sha256: name.substring(0, name.length - 4),
  );
  library
    ..addTitle(
      _title(
        'Lumen Drift',
        '0100AB1200010000',
        const ['racing', 'puzzle'],
        ('PEGI', '7'),
        cover,
      ),
    )
    ..addTitle(
      _title(
        'Copper Moth',
        '0100CD3400020000',
        const ['adventure'],
        ('ESRB', 'T'),
        cover,
      ),
    )
    ..addTitle(
      _title(
        'Éclat du Verger',
        '0100AA7800040000',
        const ['simulation'],
        ('PEGI', '3'),
        cover,
      ),
    );
  final (pad, padFiles) = _homebrew(
    'org.example.lumenpad',
    'Lumen Pad',
    'app',
    'nro',
    '/switch/org.example.lumenpad/org.example.lumenpad.nro',
    3,
    blob('lumenpad', 900),
  );
  await library.addHomebrew(pad, padFiles);
  final (clock, clockFiles) = _homebrew(
    'org.example.lumenclock',
    'lumen clock',
    'overlay',
    'ovl',
    '/switch/.overlays/lumen-clock.ovl',
    7,
    blob('lumenclock', 400),
  );
  await library.addHomebrew(clock, clockFiles);
  final (
    pack,
    packFiles,
  ) = _archived('org.example.lumenpack', 'Lumen Pack', 2, [
    ('switch/org.example.lumenpack/pack.nro', blob('pack-nro', 600)),
    ('config/org.example.lumenpack/settings.ini', blob('pack-ini', 96)),
  ]);
  await library.addHomebrew(pack, packFiles);
  library
    ..addCheat(
      const CheatDraft(
        platform: 'switch',
        titleId: '0100AB1200010000',
        buildId: '4A1B2C3D4E5F6071',
        source: 'Community list',
        note: 'Endless lamp oil',
        text: '[Endless lamp oil]\n04000000 0123ABCD 00000063\n',
      ),
    )
    ..addSection('new', 'New', [android.id]);
}
