// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The files of example/, run as a user would run them, against the reference
// server. The README and the site show these files, so they cannot drift from
// the library.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart' show demoUid;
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

  group('the programs that serve', () {
    Future<int> freePort() async {
      final socket = await ServerSocket.bind('127.0.0.1', 0);
      final port = socket.port;
      await socket.close();
      return port;
    }

    /// Starts an example and waits for it to say where it serves; reads the
    /// library it serves and stops it.
    Future<List<App>> served(String script, List<String> arguments) async {
      final process = await Process.start(Platform.resolvedExecutable, [
        'run',
        script,
        ...arguments,
      ]);
      addTearDown(process.kill);
      final ready = Completer<void>();
      for (final stream in [process.stdout, process.stderr]) {
        stream.transform(utf8.decoder).transform(const LineSplitter()).listen((
          line,
        ) {
          if (line.contains('serving on') && !ready.isCompleted) {
            ready.complete();
          }
        });
      }
      await ready.future.timeout(const Duration(seconds: 90));
      final port = arguments.last.startsWith('127')
          ? int.parse(arguments.last.split(':').last)
          : int.parse(arguments.last);
      final client = Client(
        'http://127.0.0.1:$port/',
        IoTransport(),
        ClientOptions(platform: 'switch'),
      );
      return client.allApps();
    }

    test('serve_io.dart serves the files of a folder', () async {
      final folder = await Directory.systemTemp.createTemp('lantern-games');
      addTearDown(() => folder.delete(recursive: true));
      File(
        '${folder.path}/0100AB1200010000.nsp',
      ).writeAsBytesSync(List<int>.generate(3000, (i) => i % 251));
      File('${folder.path}/notes.txt').writeAsStringSync('not a game');
      final apps = await served('example/serve_io.dart', [
        folder.path,
        '${await freePort()}',
      ]);
      expect(apps.single.titleId, '0100AB1200010000');
      expect(apps.single.size, 3000);
    });

    test('serve_io.dart says how it is used', () async {
      final done = await Process.run(Platform.resolvedExecutable, [
        'run',
        'example/serve_io.dart',
      ]);
      expect(done.exitCode, 2);
      expect('${done.stderr}', contains('usage'));
    });

    test(
      'serve_shelf.dart answers its routes and the application\'s',
      () async {
        final port = await freePort();
        final apps = await served('example/serve_shelf.dart', ['$port']);
        expect(apps.single.name, 'A fictional game');
        final request = await HttpClient().getUrl(
          Uri.parse('http://127.0.0.1:$port/elsewhere'),
        );
        final response = await request.close();
        expect(
          await response.transform(utf8.decoder).join(),
          contains('rest of'),
        );
      },
    );

    test(
      'serve_families.dart serves titles, homebrew, cheats and a shelf',
      () async {
        final port = await freePort();
        final apps = await served('example/serve_families.dart', ['$port']);
        expect(apps.single.name, 'A fictional game');
        final transport = IoTransport();
        addTearDown(transport.close);
        final client = Client(
          'http://127.0.0.1:$port/',
          transport,
          ClientOptions(platform: 'switch', userAgent: 'ExampleTest/1.0'),
        );
        final titles = await client.titles(['0100AB1200010000']);
        expect(titles.titles.single.publisher, 'Fjord Works');
        expect(
          (await client.homebrewList()).items.single.id,
          'org.example.hello',
        );
        final sets = await client.cheatSets(
          '0100AB1200010000',
          buildId: '4A1B2C3D4E5F6071',
        );
        expect(sets.cheats.single.source, 'My list');
        expect(
          utf8.decode(await client.cheatText(sets.cheats.single)),
          contains('lamp oil'),
        );
        expect((await client.sections()).sections.single.id, 'new');
        expect((await client.changes()).since, isNotEmpty);
      },
    );

    test('serve_accounts.dart pairs a device by invitation, keeps its backups '
        'and lets an admin look', () async {
      final port = await freePort();
      final process = await Process.start(Platform.resolvedExecutable, [
        'run',
        'example/serve_accounts.dart',
        '$port',
      ]);
      addTearDown(process.kill);
      final lines = <String>[];
      final ready = Completer<void>();
      process.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen((line) {
            lines.add(line);
            if (line.contains('serving on') && !ready.isCompleted) {
              ready.complete();
            }
          });
      await ready.future.timeout(const Duration(seconds: 90));
      String said(String label) => lines
          .firstWhere((l) => l.startsWith('$label: '))
          .substring(label.length + 2);
      Client client() => Client(
        'http://127.0.0.1:$port/',
        IoTransport(),
        ClientOptions(platform: 'switch', userAgent: 'ExampleTest/1.0'),
      );

      final device = client();
      final pairing = await device.pair('Living room', const [
        'library',
        'saves',
        'requests',
      ], invitation: said('invitation'));
      expect(await device.pollPairing(pairing), isNotNull);
      final archive = Uint8List.fromList([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]);
      final kept = await device.saveUpload('0100AB1200010000', archive);
      expect((await device.saves()).saves.single.saveId, kept.saveId);
      await device.requestTitle('0100999900000000');

      final admin = client()..setToken(said('admin token'));
      final users = await admin.allAdminUsers();
      expect([for (final u in users) u.name], ['admin', 'family']);
      expect((await admin.adminRequests()).items.single.user, 'family');
      expect((await admin.adminDevices()).items, hasLength(2));
    });

    test('serve_lan.dart serves a shelf and answers LAN discovery', () async {
      final port = await freePort();
      final udp = await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      final discovery = udp.port;
      udp.close();
      final process = await Process.start(Platform.resolvedExecutable, [
        'run',
        'example/serve_lan.dart',
        '$port',
        '$discovery',
      ]);
      addTearDown(process.kill);
      final ready = Completer<void>();
      process.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .listen((line) {
            if (line.contains('serving on') && !ready.isCompleted) {
              ready.complete();
            }
          });
      await ready.future.timeout(const Duration(seconds: 90));

      final transport = IoTransport();
      addTearDown(transport.close);
      final client = Client(
        'http://127.0.0.1:$port/',
        transport,
        ClientOptions(platform: 'switch', userAgent: 'ExampleTest/1.0'),
      );
      final hello = await client.handshake();
      expect(hello.uid, demoUid);

      final socket = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(socket.close);
      final answer = Completer<String>();
      socket.listen((event) {
        final datagram = socket.receive();
        if (datagram != null && !answer.isCompleted) {
          answer.complete(utf8.decode(datagram.data));
        }
      });
      socket.send(discoveryRequest, InternetAddress.loopbackIPv4, discovery);
      final reply = await answer.future.timeout(const Duration(seconds: 5));
      expect(reply, contains('"uid":"$demoUid"'));
      expect(reply, contains('"port":$port'));
    });

    test(
      'demo_server.dart serves the demo library, on a loopback address only',
      () async {
        final port = await freePort();
        final apps = await served('example/demo_server.dart', [
          '--addr',
          '127.0.0.1:$port',
        ]);
        expect(apps, hasLength(10));
        final refused = await Process.run(Platform.resolvedExecutable, [
          'run',
          'example/demo_server.dart',
          '--addr',
          '0.0.0.0:$port',
        ]);
        expect(refused.exitCode, 1);
        expect('${refused.stderr}', contains('loopback'));
      },
    );
  });
}
