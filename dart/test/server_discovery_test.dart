// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// LAN discovery on the server's side (SPEC.md § 4.1): the UDP reply and its
// rules (L-4.1-1 to L-4.1-3), and the DNS-SD answers, with no socket.

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Uint8List ask([Map<String, Object?>? doc]) => Uint8List.fromList(
  utf8.encode(jsonEncode(doc ?? {'schema': 1, 'lantern': 'discover'})),
);

Uint8List? reply(
  Uint8List data,
  String address,
  DiscoveryLimiter limiter, [
  int now = 0,
]) => discoveryReply(
  uid: 'u-1',
  name: 'Shelf',
  base: '/api/lantern',
  port: 443,
  data: data,
  address: address,
  limiter: limiter,
  now: now,
);

const Advertised ad = Advertised(
  service: serverService,
  instance: 'Living room',
  host: 'shelf.local.',
  port: 443,
  txt: {'uid': 'u-1', 'path': '/api/lantern', 'v': '1'},
  addresses: ['192.168.1.20', 'fe80::1%eth0'],
);

void main() {
  group('the UDP reply', () {
    test('says who the server is, to a local address only', () {
      final limiter = DiscoveryLimiter();
      final out = reply(ask(), '192.168.1.5', limiter)!;
      final doc = jsonDecode(utf8.decode(out)) as Map<String, Object?>;
      expect(doc, {
        'schema': 1,
        'lantern': 'server',
        'uid': 'u-1',
        'name': 'Shelf',
        'port': 443,
        'base': '/api/lantern',
        'versions': [1],
      });
      expect(reply(ask(), '8.8.8.8', limiter), isNull);
    });

    test('stays silent for what it cannot read', () {
      final limiter = DiscoveryLimiter();
      expect(reply(Uint8List.fromList([1, 2, 3]), '10.0.0.2', limiter), isNull);
      expect(
        reply(ask({'schema': 2, 'lantern': 'discover'}), '10.0.0.2', limiter),
        isNull,
      );
      expect(
        reply(ask({'schema': 1, 'lantern': 'server'}), '10.0.0.2', limiter),
        isNull,
      );
      expect(reply(Uint8List(1300), '10.0.0.2', limiter), isNull);
    });

    test('keeps its count of an address when a full table is purged', () {
      final limiter = DiscoveryLimiter(count: 1);
      for (var i = 0; i < 10001; i++) {
        expect(limiter.allow('10.1.${i ~/ 256}.${i % 256}', 0), isTrue);
      }
      // Purged once a window: what is over comes out, what is not stays
      expect(limiter.allow('10.0.0.1', 1500), isTrue);
      expect(limiter.allow('10.0.0.1', 1600), isFalse);
      expect(limiter.allow('10.1.0.0', 1700), isTrue);
    });

    test('answers an address a few times a second, then again', () {
      final limiter = DiscoveryLimiter();
      final first = [
        for (var i = 0; i < 30; i++) reply(ask(), '10.0.0.9', limiter, i),
      ];
      expect(first.where((r) => r != null), hasLength(5));
      expect(reply(ask(), '10.0.0.9', limiter, 2000), isNotNull);
      expect(reply(ask(), '10.0.0.10', limiter, 5), isNotNull);
    });

    test('knows the local networks', () {
      for (final a in [
        '10.1.2.3',
        '127.0.0.1',
        '172.16.0.1',
        '172.31.255.1',
        '192.168.0.1',
        '169.254.1.1',
        '100.64.0.1',
        '::1',
        'fd12::1',
        'fe80::1%eth0',
        '::ffff:192.168.1.1',
      ]) {
        expect(isLocalAddress(a), isTrue, reason: a);
      }
      for (final a in [
        '8.8.8.8',
        '172.32.0.1',
        '100.128.0.1',
        '2001:db8::1',
        'x',
      ]) {
        expect(isLocalAddress(a), isFalse, reason: a);
      }
    });
  });

  group('DNS-SD', () {
    test('packs addresses', () {
      expect(packAddress('192.168.1.20'), [192, 168, 1, 20]);
      expect(packAddress('::1'), [...List.filled(15, 0), 1]);
      expect(packAddress('fe80::1%eth0'), [
        0xfe,
        0x80,
        ...List.filled(13, 0),
        1,
      ]);
      expect(packAddress('::ffff:1.2.3.4').sublist(10), [255, 255, 1, 2, 3, 4]);
      expect(() => packAddress('nope'), throwsFormatException);
      expect(() => packAddress('1.2.3.256'), throwsFormatException);
    });

    test('answers the service, the instance and the host', () {
      final ptr = readDnsQuery(dnsQuestion(serverService, dnsPtr))!;
      final answers = dnsAnswerTo(ad, ptr.questions.single);
      // PTR, SRV, TXT and the addresses of the host
      expect(answers, hasLength(5));
      final message = dnsRespond(0, answers);
      final records = readDnsMessage(message)!;
      expect(records.map((r) => r.type), [12, 33, 16, 1, 28]);
      final found = Browse(serverService)..add(message, '192.168.1.5');
      final server = found.servers().first;
      expect(server.uid, 'u-1');
      expect(server.port, 443);
      expect(server.base, '/api/lantern');
      expect(server.name, 'Living room');
      final other = readDnsQuery(
        dnsQuestion('other._lantern._tcp.local.', dnsAny),
      )!;
      expect(dnsAnswerTo(ad, other.questions.single), isEmpty);
    });

    test('repeats the question of a legacy unicast answer', () {
      final query = readDnsQuery(dnsQuestion(serverService, dnsPtr, 77))!;
      expect(query.id, 77);
      final answers = dnsAnswerTo(ad, query.questions.single);
      final message = dnsRespond(query.id, answers, query.section);
      final view = ByteData.sublistView(message);
      expect(view.getUint16(0), 77);
      expect(view.getUint16(4), 1);
      expect(view.getUint16(6), answers.length);
    });

    test('a goodbye is the same records at no time to live', () {
      final r = advertisedRecords(ad, 0);
      final records = readDnsMessage(dnsRespond(0, [r.ptr, r.srv, r.txt]))!;
      expect(records.map((r) => r.ttl), [0, 0, 0]);
    });

    test(
      'a probe holds the proposed records, and conflicts are told apart',
      () {
        expect(readDnsQuery(dnsProbe(ad)), isNotNull);
        final r = advertisedRecords(ad, 120);
        final same = dnsRespond(0, [r.srv, r.txt]);
        expect(dnsConflictsWith(ad, same), isFalse);
        final moved = advertisedRecords(
          const Advertised(
            service: serverService,
            instance: 'Living room',
            host: 'shelf.local.',
            port: 8443,
            txt: {'uid': 'u-1', 'path': '/api/lantern', 'v': '1'},
            addresses: [],
          ),
          120,
        );
        expect(dnsConflictsWith(ad, dnsRespond(0, [moved.srv])), isTrue);
        final other = advertisedRecords(
          const Advertised(
            service: serverService,
            instance: 'Living room',
            host: 'shelf.local.',
            port: 443,
            txt: {'uid': 'u-2', 'path': '/api/lantern', 'v': '1'},
            addresses: [],
          ),
          120,
        );
        expect(dnsConflictsWith(ad, dnsRespond(0, [other.txt])), isTrue);
        // A goodbye is no claim
        final bye = advertisedRecords(ad.named('Living room'), 0);
        expect(dnsConflictsWith(ad, dnsRespond(0, [bye.srv])), isFalse);
        // What is not a response is no conflict
        expect(dnsConflictsWith(ad, dnsProbe(ad)), isFalse);
      },
    );
  });
}
