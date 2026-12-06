// Serves a library with more than its apps: the sheet of a game (its title, its cover), a homebrew, a cheat set
// and a shelf, and lets a device that holds the scope `cheats.write` add its own cheat sets.
//
//     dart run example/serve_families.dart 8090
//
// A `MemoryLibrary` keeps them all and the journal that `changes` reads: add or remove a title and a client that
// asks `GET /changes` or `GET /titles/changes` with its last token hears of it (SPEC.md § 6.4, § 7.3). A caller's
// rating cap (SPEC.md § 5.6) leaves out the titles above it, their apps and cheat sets, and the homebrew above it.

import 'dart:io';
import 'dart:math';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';

Future<void> main(List<String> arguments) async {
  final random = Random.secure();
  final library = MemoryLibrary('/api/lantern');
  const titleId = '0100AB1200010000';
  final game = library.addAppBytes(
    const App(
      id: '',
      platform: 'switch',
      titleId: titleId,
      appId: titleId,
      type: 'base',
      versionCode: 0,
      name: 'A fictional game',
      size: 0,
      format: 'nsp',
      sha256: '',
      file: '',
    ),
    List<int>.generate(1024, (i) => i % 251),
  );

  // A title's sheet, with a cover the server serves under /media.
  final cover = library.addMedia(List<int>.generate(64, (i) => i), 'png');
  library.addTitle(
    Title(
      platform: 'switch',
      titleId: titleId,
      name: 'A fictional game',
      publisher: 'Fjord Works',
      genres: const ['puzzle'],
      ratings: const [Rating(system: 'PEGI', rating: '7')],
      icon: Image(url: mediaPath('/api/lantern', cover), width: 1, height: 1),
    ),
  );

  // A homebrew: one file, and the digest of the manifest that says where it goes.
  final bytes = List<int>.generate(512, (i) => (i * 7) % 251);
  final file = LibraryFile.fromBytes(bytes);
  const path = '/switch/org.example.hello/org.example.hello.nro';
  final manifest = ManifestEntry(
    path: path,
    size: file.size,
    sha256: file.sha256,
  );
  await library.addHomebrew(
    Homebrew(
      id: 'org.example.hello',
      platform: 'switch',
      kind: 'app',
      name: 'Hello',
      version: '1.0.0',
      build: 1,
      package: Package(
        format: 'nro',
        file: 'hello',
        size: file.size,
        sha256: file.sha256,
        manifestSha256: manifestDigest([manifest]),
        path: path,
      ),
    ),
    {'hello': file},
  );

  library
    ..addCheat(
      const CheatDraft(
        platform: 'switch',
        titleId: titleId,
        buildId: '4A1B2C3D4E5F6071',
        source: 'My list',
        text: '[Endless lamp oil]\n04000000 0123ABCD 00000063\n',
      ),
    )
    ..addSection('new', 'New', [game.id]);

  final server = LanternServer(
    library,
    ServerOptions(
      uid: uuidV4([for (var i = 0; i < 16; i++) random.nextInt(256)]),
      name: 'My shelf',
    ),
  );
  final http = await serve(
    server,
    port: arguments.isEmpty ? 8090 : int.parse(arguments[0]),
  );
  stdout.writeln('serving on http://127.0.0.1:${http.port}/');
}
