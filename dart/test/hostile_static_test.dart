// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The malicious server's static library of schema 2 (static-newer-schema,
// SPEC.md § 21): its handshake and its pages are absent to a client that reads
// schema 1, none is an error of the server, and nothing is sent that a static
// library must not get (no credential).

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

import 'support/servers.dart';

void main() {
  test(
    'static-newer-schema: the library is absent, and no credential is sent',
    () async {
      final h = await Hostile.start('static-newer-schema');
      addTearDown(h.stop);
      final transport = IoTransport();
      addTearDown(() => transport.close(force: true));
      final source = TransportSource(transport, '${h.url}static/');
      await expectLater(
        StaticLibrary.open(source),
        throwsA(
          isA<NewerSchemaException>().having((e) => e.schema, 'schema', 2),
        ),
        reason: h.expect,
      );
      final seen = await h.waitFor(1);
      expect(seen.map((r) => r.path), ['/static/lantern.json']);
      expect(seen.every((r) => r.authorization == null), isTrue);
      expect(await findLibrary('${h.url}static/', transport), isNotNull);
    },
    skip: skipWithoutPython,
  );
}
