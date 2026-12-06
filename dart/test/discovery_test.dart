// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Discovery (SPEC.md § 4.1, § 19.5): the replies of the datagram, DNS-SD
// answers (hostile ones included), the peer finder, and both over a real UDP
// socket on loopback.

import 'dart:convert';
import 'dart:io' hide Datagram;
import 'dart:typed_data';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const String uid = '6f1c2a8e-0000-4000-8000-000000000001';

List<int> bytes(Object json) => utf8.encode(jsonEncode(json));

Map<String, Object?> server([Map<String, Object?> change = const {}]) => {
  'schema': 1,
  'lantern': 'server',
  'uid': uid,
  'name': 'Living room shelf',
  'base': '/api/lantern',
  'port': 8443,
  'versions': [1],
  ...change,
};

Map<String, Object?> peer([Map<String, Object?> change = const {}]) => {
  'schema': 1,
  'lantern': 'peer',
  'uid': 'p1',
  'name': 'Den console',
  'base': '/peer/',
  'tls': false,
  'port': 47116,
  'slots': 2,
  'servers': [uid],
  ...change,
};

// DNS, written by hand

List<int> u16(int n) => [(n >> 8) & 0xff, n & 0xff];
List<int> u32(int n) => [...u16(n >> 16), ...u16(n & 0xffff)];

/// A name as DNS writes it; [pointer] ends it with a compression pointer.
List<int> name(List<String> labels, [int? pointer]) => [
  for (final l in labels) ...[utf8.encode(l).length, ...utf8.encode(l)],
  ...pointer == null ? [0] : [0xc0 | (pointer >> 8), pointer & 0xff],
];

List<int> record(List<int> owner, int type, List<int> rdata, [int ttl = 120]) =>
    [
      ...owner,
      ...u16(type),
      ...u16(1),
      ...u32(ttl),
      ...u16(rdata.length),
      ...rdata,
    ];

List<int> txt(List<String> pairs) => [
  for (final p in pairs) ...[utf8.encode(p).length, ...utf8.encode(p)],
];

Uint8List response(List<List<int>> records, [int flags = 0x8400]) =>
    Uint8List.fromList([
      ...u16(0),
      ...u16(flags),
      ...u16(0),
      ...u16(records.length),
      ...u16(0),
      ...u16(0),
      for (final r in records) ...r,
    ]);

const List<String> service = ['_lantern', '_tcp', 'local'];
const List<String> instance = ['Living room shelf', ...service];
const List<String> host = ['shelf', 'local'];

List<int> srv(int port, List<int> target) => [
  ...u16(0),
  ...u16(0),
  ...u16(port),
  ...target,
];

Uint8List advertisement({
  List<int> address = const [192, 168, 1, 20],
  int port = 8443,
  List<String>? pairs,
}) => response([
  record(name(service), 12, name(instance)),
  record(name(instance), 33, srv(port, name(host))),
  record(
    name(instance),
    16,
    txt(pairs ?? ['uid=$uid', 'path=/api/lantern', 'v=1']),
  ),
  record(name(host), 1, address),
]);

void main() {
  group('the datagram', () {
    test('asks as the specification says', () {
      expect(
        utf8.decode(discoveryRequest),
        '{"schema":1,"lantern":"discover"}',
      );
      expect(
        utf8.decode(peersRequest),
        '{"schema":1,"lantern":"discover","peers":true}',
      );
      expect(discoveryPort, 47115);
    });

    test('reads a server\'s reply', () {
      final found = readReply(bytes(server()), '192.168.1.20');
      expect(found, isNotNull);
      expect(found!.uid, uid);
      expect(found.name, 'Living room shelf');
      expect(found.base, '/api/lantern');
      expect(found.versions, [1]);
      expect(found.url, 'https://192.168.1.20:8443/');
      expect(
        readReply(bytes(server({'port': 443})), '10.0.0.2')!.url,
        'https://10.0.0.2/',
      );
      expect(
        readReply(bytes(server()), 'fe80::1%eth0')!.url,
        'https://[fe80::1%25eth0]:8443/',
      );
      expect(
        readReply(bytes(server()), '2001:db8::1')!.url,
        'https://[2001:db8::1]:8443/',
      );
    });

    test('keeps the name on one line and bounded', () {
      final found = readReply(
        bytes(server({'name': 'a\nb\u0007${'x' * 600}'})),
        '10.0.0.2',
      )!;
      expect(found.name, startsWith('a'));
      expect(found.name, isNot(contains('\n')));
      expect(found.name, isNot(contains('\u0007')));
      expect(utf8.encode(found.name).length, lessThanOrEqualTo(512));
    });

    test('leaves out a reply it does not read', () {
      final refused = <String, List<int>>{
        'newer schema': bytes(server({'schema': 2})),
        'schema 0': bytes(server({'schema': 0})),
        'a fractional schema': bytes(server({'schema': 1.5})),
        'a peer\'s': bytes(server({'lantern': 'peer'})),
        'no uid': bytes(server()..remove('uid')),
        'an empty uid': bytes(server({'uid': ''})),
        'a long uid': bytes(server({'uid': 'x' * 65})),
        'a base without a slash': bytes(server({'base': 'api'})),
        'a base with //': bytes(server({'base': '//evil'})),
        'a base with ?': bytes(server({'base': '/a?b'})),
        'a base with a space': bytes(server({'base': '/a b'})),
        'port 0': bytes(server({'port': 0})),
        'port 65536': bytes(server({'port': 65536})),
        'a text port': bytes(server({'port': '8443'})),
        'no versions': bytes(server({'versions': <int>[]})),
        'version 0': bytes(
          server({
            'versions': [0],
          }),
        ),
        'a text version': bytes(
          server({
            'versions': ['1'],
          }),
        ),
        'not an object': bytes([1, 2]),
        'not JSON': utf8.encode('{"schema":'),
        'not UTF-8': [0x7b, 0xff, 0x7d],
        'too large': bytes(server({'name': 'x' * 1300})),
      };
      refused.forEach((why, data) {
        expect(readReply(data, '10.0.0.2'), isNull, reason: why);
      });
    });

    test('reads a peer\'s reply, by the same rules', () {
      final found = readPeerReply(bytes(peer()), '192.168.1.30');
      expect(found, isNotNull);
      expect(found!.uid, 'p1');
      expect(found.slots, 2);
      expect(found.servers, [uid]);
      expect(found.tls, isFalse);
      expect(found.url, 'http://192.168.1.30:47116/peer');
      expect(
        readPeerReply(bytes(peer({'tls': true})), '8.8.8.8')!.url,
        'https://8.8.8.8:47116/peer',
      );
      final refused = <String, Map<String, Object?>>{
        'plain HTTP outside a private network': peer(),
        'a server\'s': peer({'lantern': 'server'}),
        'newer schema': peer({'schema': 2}),
        'no slots': peer({'slots': 0}),
        'too many slots': peer({'slots': 9}),
        'tls not a boolean': peer({'tls': 1}),
        'too many servers': peer({'servers': List<String>.filled(17, 'a')}),
        'a long server uid': peer({
          'servers': ['x' * 65],
        }),
        'a server that is not text': peer({
          'servers': [1],
        }),
      };
      refused.forEach((why, doc) {
        final address = why.startsWith('plain') ? '8.8.8.8' : '192.168.1.30';
        expect(readPeerReply(bytes(doc), address), isNull, reason: why);
      });
      // Loopback and private networks may speak plain HTTP; others may not
      for (final ok in [
        '10.1.2.3',
        '172.16.0.1',
        '172.31.255.1',
        '192.168.0.1',
        '127.0.0.1',
        'fd00::1',
        'fe80::1%eth0',
        '::1',
      ]) {
        expect(readPeerReply(bytes(peer()), ok), isNotNull, reason: ok);
      }
      for (final no in [
        '172.32.0.1',
        '172.15.0.1',
        '11.0.0.1',
        '2001:db8::1',
        '169.254.1.1',
      ]) {
        expect(readPeerReply(bytes(peer()), no), isNull, reason: no);
      }
    });

    test('computes the broadcast address of a network', () {
      expect(directedBroadcast('192.168.1.20', 24), '192.168.1.255');
      expect(directedBroadcast('10.1.2.3', 8), '10.255.255.255');
      expect(directedBroadcast('10.1.2.3', 0), '255.255.255.255');
      expect(directedBroadcast('10.1.2.3', 32), '10.1.2.3');
      expect(() => directedBroadcast('10.1.2.3', 33), throwsFormatException);
      expect(() => directedBroadcast('10.1.2', 24), throwsFormatException);
      expect(() => directedBroadcast('::1', 24), throwsFormatException);
    });

    test('keeps the peers that take a server\'s grants', () {
      final a = readPeerReply(bytes(peer()), '192.168.1.30')!;
      final b = readPeerReply(
        bytes(
          peer({
            'uid': 'p2',
            'servers': ['other'],
          }),
        ),
        '192.168.1.31',
      )!;
      expect(peersOf([a, b], uid), [a]);
      expect(peersOf([a, b], 'none'), isEmpty);
    });

    test('looks for peers at most once a minute', () async {
      var now = Duration.zero;
      var searches = 0;
      final finder = PeerFinder(() async {
        searches++;
        return [readPeerReply(bytes(peer()), '192.168.1.30')!];
      }, clock: () => now);
      expect(await finder.peers(uid), hasLength(1));
      now += const Duration(seconds: 59);
      expect(await finder.peers(uid), hasLength(1));
      expect(searches, 1);
      now += const Duration(seconds: 1);
      expect(await finder.peers('other'), isEmpty);
      expect(searches, 2);
      // A search that fails is tried again at the next call
      final failing = PeerFinder(
        () async => throw const TransportException('down'),
        clock: () => now,
      );
      await expectLater(failing.peers(uid), throwsA(isA<TransportException>()));
      await expectLater(failing.peers(uid), throwsA(isA<TransportException>()));
    });

    test('reads a DNS-SD record\'s text', () {
      final found = fromTxt('192.168.1.20', 8443, {
        'uid': uid,
        'path': '/api/lantern',
        'v': '1,2',
      }, 'Shelf');
      expect(found!.versions, [1, 2]);
      expect(
        fromTxt('10.0.0.1', 8443, {'uid': uid, 'path': '/x', 'v': '1,'}, 'n'),
        isNull,
      );
      expect(
        fromTxt('10.0.0.1', 8443, {'uid': uid, 'path': '/x', 'v': '+1'}, 'n'),
        isNull,
      );
      final p = peerFromTxt('192.168.1.30', 47116, {
        'servers': '$uid,b',
        'path': '/peer/',
        'v': '1',
        'tls': '0',
      }, 'Den');
      expect(p!.servers, [uid, 'b']);
      expect(p.url, 'http://192.168.1.30:47116/peer');
      expect(
        peerFromTxt('192.168.1.30', 47116, {
          'path': '/p',
          'v': '1',
          'tls': '2',
        }, 'n'),
        isNull,
      );
      expect(
        peerFromTxt('192.168.1.30', 47116, {
          'servers': List<String>.filled(17, 'a').join(','),
          'path': '/p',
          'v': '1',
          'tls': '1',
        }, 'n'),
        isNull,
      );
    });
  });

  group('DNS-SD answers', () {
    test(
      'a server\'s advertisement is a server found, at its host\'s address',
      () {
        final browse = Browse(serverService)
          ..add(advertisement(), '192.168.1.99');
        final [found] = browse.servers();
        expect(found.address, '192.168.1.20');
        expect(found.port, 8443);
        expect(found.uid, uid);
        expect(found.name, 'Living room shelf');
        expect(found.base, '/api/lantern');
        expect(found.versions, [1]);
        expect(found.url, 'https://192.168.1.20:8443/');
      },
    );

    test(
      'with no address of its own, the one the answer came from stands for it',
      () {
        final browse = Browse(serverService)
          ..add(
            response([
              record(name(service), 12, name(instance)),
              record(name(instance), 33, srv(443, name(host))),
              record(
                name(instance),
                16,
                txt(['uid=$uid', 'path=/api/lantern', 'v=1,2']),
              ),
            ]),
            '192.168.1.77',
          );
        final [found] = browse.servers();
        expect(found.address, '192.168.1.77');
        expect(found.url, 'https://192.168.1.77/');
        expect(found.versions, [1, 2]);
      },
    );

    test(
      'an IPv6 address is written short, and names are not case-sensitive',
      () {
        final groups = [0xfe80, 0, 0, 0, 0x1234, 0, 0, 1];
        final browse = Browse(serverService)
          ..add(
            response([
              record(
                name(['_LANTERN', '_TCP', 'LOCAL']),
                12,
                name(['Shelf', '_Lantern', '_tcp', 'local']),
              ),
              record(
                name(['shelf', '_lantern', '_tcp', 'LOCAL']),
                33,
                srv(8443, name(['Shelf', 'Local'])),
              ),
              record(
                name(['SHELF', '_lantern', '_tcp', 'local']),
                16,
                txt(['UID=$uid', 'Path=/api/lantern', 'V=1']),
              ),
              record(name(['shelf', 'local']), 28, [
                for (final g in groups) ...u16(g),
              ]),
            ]),
            '2001:db8::1',
          );
        final [found] = browse.servers();
        expect(found.address, 'fe80::1234:0:0:1');
        expect(found.url, 'https://[fe80::1234:0:0:1]:8443/');
      },
    );

    test('a link-local address comes with the zone of the answer', () {
      final answer = response([
        record(name(service), 12, name(instance)),
        record(name(instance), 33, srv(8443, name(host))),
        record(
          name(instance),
          16,
          txt(['uid=$uid', 'path=/api/lantern', 'v=1']),
        ),
        record(name(host), 28, [
          for (final g in [0xfe80, 0, 0, 0, 0, 0, 0, 5]) ...u16(g),
        ]),
      ]);
      final browse = Browse(serverService)..add(answer, 'fe80::9%wlan0');
      final [found] = browse.servers();
      expect(found.address, 'fe80::5%wlan0');
      expect(found.url, 'https://[fe80::5%25wlan0]:8443/');
      // No zone known: the address stands as it is
      final bare = Browse(serverService)..add(answer, '2001:db8::1');
      expect(bare.servers().single.address, 'fe80::5');
      // The versions of IP asked for
      expect(
        (Browse(
          serverService,
          IpVersion.v4,
        )..add(answer, 'fe80::9%wlan0')).servers(),
        isEmpty,
      );
      expect(
        (Browse(
          serverService,
          IpVersion.v6,
        )..add(advertisement(), '192.168.1.9')).servers(),
        isEmpty,
      );
      expect(
        (Browse(
          serverService,
          IpVersion.v4,
        )..add(advertisement(), '192.168.1.9')).servers(),
        hasLength(1),
      );
    });

    test('names are compressed as responders write them', () {
      final head = [
        ...u16(0),
        ...u16(0x8400),
        ...u16(0),
        ...u16(3),
        ...u16(0),
        ...u16(0),
      ];
      final ptrOwner = name(service);
      final ptr = record(ptrOwner, 12, name(['Shelf'], 12));
      final at = 12 + ptrOwner.length + 10;
      final message = Uint8List.fromList([
        ...head,
        ...ptr,
        ...record(name([], at), 33, srv(8443, name(host))),
        ...record(
          name([], at),
          16,
          txt(['uid=$uid', 'path=/api/lantern', 'v=1']),
        ),
      ]);
      final browse = Browse(serverService)..add(message, '10.0.0.5');
      expect(browse.servers().single.name, 'Shelf');
      expect(browse.servers().single.port, 8443);
    });

    test('a goodbye forgets the instance', () {
      final browse = Browse(serverService)
        ..add(advertisement(), '192.168.1.99')
        ..add(
          response([record(name(service), 12, name(instance), 0)]),
          '192.168.1.99',
        );
      expect(browse.servers(), isEmpty);
    });

    test('an instance without its port or its TXT is asked for them', () {
      final browse = Browse(serverService)
        ..add(
          response([record(name(service), 12, name(instance))]),
          '192.168.1.99',
        );
      expect(browse.servers(), isEmpty);
      expect(browse.incomplete(), [instance]);
      browse.add(advertisement(), '192.168.1.99');
      expect(browse.incomplete(), isEmpty);
      expect(browse.servers(), hasLength(1));
    });

    test('a TXT that is not a server\'s is left out', () {
      final bad = [
        ['uid=$uid', 'v=1'],
        ['uid=$uid', 'path=//evil', 'v=1'],
        ['uid=$uid', 'path=/a?b', 'v=1'],
        ['path=/api/lantern', 'v=1'],
        ['uid=$uid', 'path=/api/lantern'],
        ['uid=$uid', 'path=/api/lantern', 'v=one'],
        ['uid=$uid', 'path=/api/lantern', 'v=0'],
        ['uid=${'x' * 65}', 'path=/api/lantern', 'v=1'],
        ['uid', 'path=/api/lantern', 'v=1'],
      ];
      for (final pairs in bad) {
        final browse = Browse(serverService)
          ..add(advertisement(pairs: pairs), '192.168.1.99');
        expect(browse.servers(), isEmpty, reason: pairs.join(' '));
      }
      expect(
        (Browse(
          serverService,
        )..add(advertisement(port: 0), '192.168.1.99')).servers(),
        isEmpty,
      );
      // The first of a key counts (RFC 6763 § 6.4)
      final twice = Browse(serverService)
        ..add(
          advertisement(pairs: ['uid=$uid', 'path=/api/lantern', 'v=1', 'v=9']),
          '192.168.1.99',
        );
      expect(twice.servers().single.versions, [1]);
    });

    test('another service\'s instances are not this one\'s', () {
      final browse = Browse(serverService)
        ..add(
          response([
            record(
              name(['_http', '_tcp', 'local']),
              12,
              name(['Printer', '_http', '_tcp', 'local']),
            ),
            record(
              name(['Printer', '_http', '_tcp', 'local']),
              33,
              srv(80, name(host)),
            ),
            record(
              name(['Printer', '_http', '_tcp', 'local']),
              16,
              txt(['uid=$uid', 'path=/x', 'v=1']),
            ),
          ]),
          '192.168.1.5',
        );
      expect(browse.servers(), isEmpty);
    });

    test('a peer\'s advertisement', () {
      const peerLabels = ['_lantern-peer', '_tcp', 'local'];
      const peerInstance = ['Den console', ...peerLabels];
      Uint8List message(String tls, List<int> address) => response([
        record(name(peerLabels), 12, name(peerInstance)),
        record(name(peerInstance), 33, srv(47116, name(host))),
        record(
          name(peerInstance),
          16,
          txt(['servers=$uid,b', 'path=/peer/', 'v=1', 'tls=$tls']),
        ),
        record(name(host), 1, address),
      ]);
      final browse = Browse(peerService)
        ..add(message('0', [192, 168, 1, 30]), '192.168.1.30');
      final [found] = browse.peers();
      expect(found.address, '192.168.1.30');
      expect(found.port, 47116);
      expect(found.base, '/peer/');
      expect(found.tls, isFalse);
      expect(found.name, 'Den console');
      expect(found.slots, 1);
      expect(found.servers, [uid, 'b']);
      expect(found.url, 'http://192.168.1.30:47116/peer');
      // Plain HTTP outside a private network is never a peer (L-19.4-6)
      final outside = Browse(peerService)
        ..add(message('0', [8, 8, 8, 8]), '8.8.8.8');
      expect(outside.peers(), isEmpty);
      final secure = Browse(peerService)
        ..add(message('1', [8, 8, 8, 8]), '8.8.8.8');
      expect(secure.peers().single.url, 'https://8.8.8.8:47116/peer');
    });

    test('writes the questions responders read', () {
      final q = dnsQuestion(serverService, dnsPtr);
      expect(q.sublist(0, 12), [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
      expect(q.sublist(12, 21), [8, ...utf8.encode('_lantern')]);
      expect(q.sublist(q.length - 5), [0, 0, 12, 0, 1]);
      final i = instanceQuestion([
        'Living room shelf',
        '_lantern',
        '_tcp',
        'local',
      ]);
      expect(i.sublist(i.length - 5), [0, 0, 255, 0, 1]);
      // A dot inside a label stays inside it
      expect(instanceQuestion(['a.b', 'local']).sublist(12, 16), [
        3,
        97,
        46,
        98,
      ]);
      expect(
        () => dnsQuestion('${'a' * 64}.local.', dnsPtr),
        throwsFormatException,
      );
      expect(ipv6Text(List<int>.filled(16, 0)), '::');
      expect(ipv6Text([...List<int>.filled(15, 0), 1]), '::1');
      expect(ipv6Text(List<int>.filled(15, 0)), isNull);
    });
  });

  group('DNS-SD hostile answers', () {
    final good = advertisement();

    void nothing(List<int> message) {
      final browse = Browse(serverService)..add(message, '192.168.1.99');
      expect(browse.servers(), isEmpty);
    }

    test('a question, or an answer with an error, is not an answer', () {
      nothing(response([record(name(service), 12, name(instance))], 0x0400));
      nothing([for (var i = 0; i < good.length; i++) i == 3 ? 0x03 : good[i]]);
      nothing([for (var i = 0; i < good.length; i++) i == 2 ? 0xa4 : good[i]]);
    });

    test('a compression pointer that loops, or goes forward, is dropped', () {
      List<int> pointer(int to, [List<int> after = const []]) => [
        ...u16(0),
        ...u16(0x8400),
        ...u16(0),
        ...u16(1),
        ...u16(0),
        ...u16(0),
        0xc0,
        to,
        ...u16(12),
        ...u16(1),
        ...u32(1),
        ...u16(0),
        ...after,
      ];
      nothing(pointer(12));
      nothing(pointer(40, List<int>.filled(40, 0)));
      // Two pointers that send one another back and forth
      nothing([
        ...u16(0), ...u16(0x8400), ...u16(0), ...u16(1), ...u16(0), ...u16(0),
        1, 97, 0xc0, 12 + 4, // a name: "a", then a pointer into itself
        0xc0, 12, ...u16(12), ...u16(1), ...u32(1), ...u16(0),
      ]);
      // A chain of pointers longer than the bound
      final chain = <int>[];
      for (var i = 0; i < 100; i++) {
        chain.addAll([0xc0, 12 + i * 2 - (i == 0 ? 0 : 2)]);
      }
      nothing([
        ...u16(0),
        ...u16(0x8400),
        ...u16(0),
        ...u16(1),
        ...u16(0),
        ...u16(0),
        ...chain,
      ]);
    });

    test(
      'counts the message cannot hold, and labels that do not fit, are dropped',
      () {
        nothing([
          for (var i = 0; i < good.length; i++)
            (i == 6 || i == 7) ? 0xff : good[i],
        ]);
        nothing([...good.sublist(0, 12), 0x80, 1, 2, 3]);
        nothing([...good.sublist(0, 12), 63, ...List<int>.filled(10, 97)]);
        nothing(Uint8List(9001)..fillRange(0, 9001, 0x80));
        nothing(Uint8List(0));
        nothing([1, 2, 3]);
        // A name above 255 bytes
        nothing([
          ...u16(0),
          ...u16(0x8400),
          ...u16(0),
          ...u16(1),
          ...u16(0),
          ...u16(0),
          for (var i = 0; i < 5; i++) ...[60, ...List<int>.filled(60, 97)],
          0,
          ...u16(12),
          ...u16(1),
          ...u32(1),
          ...u16(0),
        ]);
      },
    );

    test('a message cut anywhere, or flipped anywhere, is never an error', () {
      for (var n = 0; n < good.length; n++) {
        Browse(serverService)
          ..add(good.sublist(0, n), '192.168.1.99')
          ..servers()
          ..peers()
          ..incomplete();
      }
      for (var n = 0; n < good.length; n++) {
        for (final x in [0x01, 0x80, 0xff]) {
          final flipped = Uint8List.fromList(good)..[n] ^= x;
          Browse(serverService)
            ..add(flipped, '192.168.1.99')
            ..servers()
            ..peers()
            ..incomplete();
        }
      }
    });

    test('the instances, records and addresses a browse keeps are bounded', () {
      final browse = Browse(serverService);
      for (var i = 0; i < 200; i++) {
        browse.add(
          response([
            record(name(service), 12, name(['n$i', ...service])),
          ]),
          '192.168.1.99',
        );
      }
      expect(browse.incomplete().length, lessThanOrEqualTo(64));
      // More records than a message may hold
      nothing(
        response([
          for (var i = 0; i < 600; i++)
            record(name(host), 1, [10, 0, 0, i % 250]),
        ]),
      );
      // Many addresses for one host: eight at most
      final many = Browse(serverService)
        ..add(
          response([
            record(name(service), 12, name(instance)),
            record(name(instance), 33, srv(8443, name(host))),
            record(
              name(instance),
              16,
              txt(['uid=$uid', 'path=/api/lantern', 'v=1']),
            ),
            for (var i = 1; i <= 20; i++) record(name(host), 1, [10, 0, 0, i]),
          ]),
          '10.0.0.99',
        );
      expect(many.servers(), hasLength(8));
    });
  });

  group('over a socket', () {
    test('discovers a server and a peer over UDP, once each', () async {
      final responder = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(responder.close);
      final asked = <String>[];
      responder.listen((event) {
        final dg = responder.receive();
        if (dg == null) {
          return;
        }
        final text = utf8.decode(dg.data);
        asked.add(text);
        final reply = text.contains('"peers"')
            ? [bytes(peer()), bytes(peer()), bytes(server())]
            : [
                bytes(server()),
                bytes(server()),
                bytes(peer()),
                [1, 2, 3],
              ];
        for (final r in reply) {
          responder.send(r, dg.address, dg.port);
        }
      });
      final socket = await UdpDatagram.bind(InternetAddress.loopbackIPv4);
      addTearDown(socket.close);
      final target = '127.0.0.1:${responder.port}';
      final servers = await discover(socket, [
        target,
      ], wait: const Duration(milliseconds: 400));
      expect(servers.map((s) => s.uid), [uid]);
      expect(servers.single.address, '127.0.0.1');
      final peers = await discoverPeers(socket, [
        target,
      ], wait: const Duration(milliseconds: 400));
      expect(peers.map((p) => p.uid), ['p1']);
      expect(asked, [
        '{"schema":1,"lantern":"discover"}',
        '{"schema":1,"lantern":"discover","peers":true}',
      ]);
    });

    test('hears nobody, and says nothing', () async {
      final silent = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(silent.close);
      final socket = await UdpDatagram.bind(InternetAddress.loopbackIPv4);
      addTearDown(socket.close);
      final watch = Stopwatch()..start();
      expect(
        await discover(socket, [
          '127.0.0.1:${silent.port}',
        ], wait: const Duration(milliseconds: 200)),
        isEmpty,
      );
      expect(watch.elapsedMilliseconds, lessThan(2000));
    });

    test('browses DNS-SD, asking again for what an answer left out', () async {
      final responder = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(responder.close);
      final asked = <int>[];
      responder.listen((event) {
        final dg = responder.receive();
        if (dg == null) {
          return;
        }
        var at = 12;
        while (at < dg.data.length && dg.data[at] != 0) {
          at += 1 + dg.data[at];
        }
        final type = (dg.data[at + 1] << 8) | dg.data[at + 2];
        asked.add(type);
        final reply = type == 12
            ? response([record(name(service), 12, name(instance))])
            : advertisement(address: [10, 1, 2, 3]);
        responder.send(reply, dg.address, dg.port);
      });
      final socket = await UdpDatagram.bind(InternetAddress.loopbackIPv4);
      addTearDown(socket.close);
      final seen = await browse(
        socket,
        serverService,
        wait: const Duration(milliseconds: 900),
        ipVersion: IpVersion.v4,
        group: '127.0.0.1',
        port: responder.port,
      );
      final [found] = seen.servers();
      expect(found.address, '10.1.2.3');
      expect(found.uid, uid);
      expect(asked, [12, 255]);
    });

    test('a browse with nobody answering finds nothing', () async {
      final silent = await RawDatagramSocket.bind(
        InternetAddress.loopbackIPv4,
        0,
      );
      addTearDown(silent.close);
      final socket = await UdpDatagram.bind(InternetAddress.loopbackIPv4);
      addTearDown(socket.close);
      final seen = await browse(
        socket,
        peerService,
        wait: const Duration(milliseconds: 200),
        ipVersion: IpVersion.v4,
        group: '127.0.0.1',
        port: silent.port,
      );
      expect(seen.peers(), isEmpty);
    });

    test('a send that cannot go is a transport error', () async {
      final socket = await UdpDatagram.bind(InternetAddress.loopbackIPv4);
      addTearDown(socket.close);
      await expectLater(
        socket.send([1], 'not an address', 9),
        throwsA(isA<TransportException>()),
      );
      await socket.close();
      await expectLater(
        socket.send([1], '127.0.0.1', 9),
        throwsA(isA<TransportException>()),
      );
    });
  });
}
