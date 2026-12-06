// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The specification's conformance suite (spec/conformance/run.py) against the
// demo server over loopback, twice: as a library served to everyone, and as a
// private one that pairs, with the token and the key of a device the test
// pairs and approves (SPEC.md § 5). The whole of it passes, nothing the server
// offers is skipped, and the levels reached are [levels].
//
// It needs a Python with `jsonschema` and `referencing`
// (spec/tools/requirements.txt): LANTERN_PYTHON names it, and the test is
// skipped without it.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/server.dart';
import 'package:lantern_protocol/server_io.dart';
import 'package:test/test.dart';

import '../example/_demo_library.dart';
import 'support/served.dart';

/// The conformance levels the demo server reaches (SPEC.md § 17), to a caller
/// with a token: tools/site_data.py reads them from here for the site.
const String levels =
    'Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas';

/// The levels reached without a token.
const String anonymousLevels =
    'Lantern Core +titles +homebrew +cheats +peers +deltas';

/// The checks of what the server offers: each must pass, not be skipped.
const List<String> required = [
  'handshake.well-known',
  'handshake.v1',
  'handshake.platforms',
  'auth.unknown-token',
  'apps.list',
  'files.range',
  'cors.preflight',
  'changes.token',
  'changes.bad-token',
  'titles.known',
  'titles.unknown',
  'titles.bulk',
  'titles.bulk-limit',
  'titles.images',
  'titles.changes',
  'titles.bad-token',
  'homebrew.entries',
  'homebrew.pages',
  'homebrew.filters',
  'homebrew.packages',
  'homebrew.manifests',
  'homebrew.updates',
  'homebrew.updates-platform',
  'homebrew.unknown',
  'cheats.sets',
  'cheats.text',
  'cheats.unknown',
  'schema.refused.homebrew',
  'compression.json',
  'compression.etag',
  'peers.handshake',
  'peers.grant',
  'deltas.index',
  'deltas.cut',
  'deltas.route',
  'deltas.update',
  'cache.immutable',
  'events.stream',
  'events.bad-token',
  'events.limit',
];

/// The checks that pass only with a token that may write cheat sets.
const List<String> requiredWithWrite = [
  'cheats.write-cycle',
  'saves.limits',
  'saves.list',
  'saves.no-platform',
  'saves.upload',
  'saves.read',
  'saves.upload-digest',
  'saves.upload-too-large',
  'saves.single',
  'saves.cleanup',
  'e2e.upload',
  'requests.list',
  'requests.create',
  'requests.delete',
  'admin.refused',
  'admin.users',
  'admin.pairings',
  'admin.rating-cap',
  'admin.refuse',
  'admin.devices',
  'admin.invitations',
  'admin.requests',
  'admin.users-write',
  'admin.users-delete',
  'invitations.rate-limit',
  'schema.refused.saves',
  'schema.refused.requests',
  'events.resume',
  'events.heartbeat',
  'events.revoked',
  'events.long-poll',
  'sync.overview',
  'sync.write',
  'sync.future',
  'sync.if-match',
  'sync.generation',
  'sync.installed',
  'sync.malformed',
  'sync.limits',
];

/// The checks of LAN discovery, when the suite is given the responders.
const List<String> discovery = [
  'discovery.reply',
  'discovery.rate',
  'discovery.dns-sd',
];

/// The check that passes only for a caller who may not.
const List<String> requiredWithoutWrite = ['cheats.write'];

String? get _python => Platform.environment['LANTERN_PYTHON'];

Future<String> _suite(List<String> arguments) async {
  final done = await Process.run(_python!, [
    '../spec/conformance/run.py',
    ...arguments,
  ]);
  final out = '${done.stdout}';
  expect(done.exitCode, 0, reason: '$out${done.stderr}');
  return out;
}

void _check(
  String out, {
  required String reached,
  List<String> extra = const [],
}) {
  expect(out, matches(RegExp(r'\d+ passed, 0 failed')));
  expect(
    out,
    contains('Levels reached (SPEC.md § 17, draft 0.11): $reached\n'),
  );
  final lines = out.split('\n');
  for (final id in [...required, ...extra]) {
    final form = RegExp('^\\w+\\s+§ \\S+\\s+${RegExp.escape(id)}\\s');
    final found = lines.where(form.hasMatch).toList();
    // A check the suite runs more than once passes each time
    for (final line in found) {
      expect(line, startsWith('PASS'), reason: id);
    }
  }
}

void main() {
  test(
    'the suite passes over the demo library, served to everyone',
    () async {
      final running = await start(
        events: const EventOptions(),
        peers: const PeersOptions(),
      );
      addTearDown(running.stop);
      // LAN discovery: the UDP responder and the DNS-SD advertiser, answering
      // on loopback ports the test chooses (no group is joined)
      final responder = await DiscoveryResponder.start(
        uid: running.server.uid,
        name: running.server.name,
        base: running.server.base,
        httpsPort: running.http.port,
        port: 0,
        host: InternetAddress.loopbackIPv4,
      );
      addTearDown(responder.stop);
      final probe = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      final mdns = probe.port;
      probe.close();
      final advertiser = await DnssdAdvertiser.start(
        name: running.server.name,
        port: running.http.port,
        txt: {'uid': running.server.uid, 'path': running.server.base, 'v': '1'},
        addresses: const ['127.0.0.1'],
        multicast: false,
        mdnsPort: mdns,
        host: InternetAddress.loopbackIPv4,
        ipVersion: IpVersion.v4,
      );
      addTearDown(advertiser.stop);
      final out = await _suite([
        running.url,
        '--origin',
        demoOrigin,
        '--discover',
        '127.0.0.1',
        '--discover-port',
        '${responder.port}',
        '--dns-sd',
        '127.0.0.1:$mdns',
      ]);
      _check(
        out,
        reached: anonymousLevels,
        extra: [...requiredWithoutWrite, ...discovery],
      );
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );

  test(
    'the suite passes over a private library, with a paired device\'s token and key',
    () async {
      final running = await start(
        pairs: true,
        backups: true,
        events: const EventOptions(),
        sync: true,
        peers: const PeersOptions(),
      );
      addTearDown(running.stop);
      final key = await SigningKey.fromSeed(
        List<int>.generate(32, (i) => 7 * i + 1),
      );
      final console = clientOf(running);
      final pairing = await console.pair('Conformance console', [
        'library',
        'cheats.write',
        'saves',
        'requests',
        'admin',
        'sync.read',
        'sync.write',
      ], key: key);
      await running.server.approvePairing(
        running.server.pairings().single.id,
        'mila',
      );
      await Future<void>.delayed(const Duration(milliseconds: 1100));
      final token = (await console.pollPairing(pairing))!;
      final folder = await Directory.systemTemp.createTemp('lantern-key');
      addTearDown(() => folder.delete(recursive: true));
      final keyFile = File('${folder.path}/device.key')
        ..writeAsStringSync(key.seedBase64);
      final out = await _suite([
        running.url,
        '--origin',
        demoOrigin,
        '--admin-writes',
        '--token',
        token.token,
        '--key',
        keyFile.path,
      ]);
      _check(out, reached: levels, extra: requiredWithWrite);
      expect(utf8.decode(utf8.encode(out)), isNot(contains('FAIL')));
    },
    skip: _python == null ? 'LANTERN_PYTHON is not set' : null,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
