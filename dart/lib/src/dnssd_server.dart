// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'discovery.dart';

// DNS-SD on the server's side (RFC 6763 over RFC 6762, SPEC.md § 4.1): the
// answers a responder gives, with no socket. The responder is
// `package:lantern_protocol/server_io.dart`'s `DnssdAdvertiser`.

/// Whether [address] is of a local network: private, link-local, loopback or
/// shared, never a global one (SPEC.md § 4.1, L-4.1-2).
bool isLocalAddress(String address) {
  final bare = _bare(address);
  final mapped = RegExp(
    r'^::ffff:(\d+\.\d+\.\d+\.\d+)$',
    caseSensitive: false,
  ).firstMatch(bare);
  final plain = mapped?.group(1) ?? bare;
  if (!_isV6(plain)) {
    final parts = plain.split('.');
    if (parts.length != 4) {
      return false;
    }
    final n = [for (final p in parts) int.tryParse(p)];
    if (n.any((v) => v == null || v < 0 || v > 255)) {
      return false;
    }
    final a = n[0]!, b = n[1]!;
    return a == 10 ||
        a == 127 ||
        (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && b == 168) ||
        (a == 169 && b == 254) ||
        (a == 100 && b >= 64 && b <= 127);
  }
  final lower = plain.toLowerCase();
  return lower == '::1' ||
      RegExp(r'^f[cd]').hasMatch(lower) ||
      RegExp(r'^fe[89ab]').hasMatch(lower);
}

/// Counts the replies to each address in a window (SPEC.md § 4.1, L-4.1-3).
final class DiscoveryLimiter {
  /// The replies one address gets in a window.
  final int count;

  /// The window, in milliseconds.
  final int window;
  final Map<String, List<int>> _events = <String, List<int>>{};
  int? _purged;

  /// A limiter of [count] replies in [window] milliseconds.
  DiscoveryLimiter({this.count = 5, this.window = 1000});

  /// Whether [address] may be answered at [now] (milliseconds); counts it when
  /// it may.
  bool allow(String address, int now) {
    // At most once a window: a full table is not walked at every datagram
    final purged = _purged;
    if (_events.length > 10000 && (purged == null || now - purged >= window)) {
      _purged = now;
      _events.removeWhere((_, t) => now - t.last >= window);
    }
    final times = _events.putIfAbsent(address, () => <int>[]);
    while (times.isNotEmpty && now - times.first >= window) {
      times.removeAt(0);
    }
    if (times.length >= count) {
      return false;
    }
    times.add(now);
    return true;
  }
}

/// The reply to one datagram [data] from [address], or `null` to stay silent:
/// only a datagram this server can read, from a local address, a few times a
/// second at most (SPEC.md § 4.1, L-4.1-1 to L-4.1-3).
Uint8List? discoveryReply({
  required String uid,
  required String name,
  required String base,
  required int port,
  required List<int> data,
  required String address,
  required DiscoveryLimiter limiter,
  required int now,
}) {
  if (data.length > datagram || !isLocalAddress(address)) {
    return null;
  }
  Object? doc;
  try {
    doc = jsonDecode(utf8.decode(data));
  } on FormatException {
    return null;
  }
  if (doc is! Map || doc['lantern'] != 'discover' || doc['schema'] != schema) {
    return null;
  }
  if (!limiter.allow(address, now)) {
    return null;
  }
  final raw = utf8.encode(
    jsonEncode({
      'schema': schema,
      'lantern': 'server',
      'uid': uid,
      'name': clip(name, nameBytes),
      'port': port,
      'base': base,
      'versions': [1],
    }),
  );
  return raw.length <= datagram ? Uint8List.fromList(raw) : null;
}

/// A question a responder reads.
final class DnsQuestion {
  /// The name, as a key (lower case).
  final String name;

  /// The record type asked.
  final int type;

  /// Whether the asker wants a unicast answer (RFC 6762 § 5.4).
  final bool unicast;

  /// A question.
  const DnsQuestion(this.name, this.type, this.unicast);
}

/// A query as read.
final class DnsQuery {
  /// Its ID.
  final int id;

  /// Its questions.
  final List<DnsQuestion> questions;

  /// Its question section, as written: a legacy unicast answer repeats it.
  final Uint8List section;

  const DnsQuery._(this.id, this.questions, this.section);
}

/// The questions of a query (a message that is not a response), or `null` when
/// it is not one a responder reads.
DnsQuery? readDnsQuery(List<int> bytes) {
  if (bytes.length < 12 || bytes.length > _maxMessage) {
    return null;
  }
  final message = Uint8List.fromList(bytes);
  final view = ByteData.sublistView(message);
  final flags = view.getUint16(2);
  if ((flags & 0x8000) != 0 || (flags & 0x7800) != 0) {
    return null;
  }
  final count = view.getUint16(4);
  if (count > 16) {
    return null;
  }
  final questions = <DnsQuestion>[];
  var at = 12;
  for (var i = 0; i < count; i++) {
    final name = _readName(message, at);
    if (name == null || name.next + 4 > message.length) {
      return null;
    }
    final cls = view.getUint16(name.next + 2);
    if ((cls & 0x7fff) == 1) {
      questions.add(
        DnsQuestion(
          _key(name.labels),
          view.getUint16(name.next),
          (cls & 0x8000) != 0,
        ),
      );
    }
    at = name.next + 4;
  }
  return DnsQuery._(
    view.getUint16(0),
    questions,
    Uint8List.sublistView(message, 12, at),
  );
}

/// What a service says of itself: its instance, where it is, how it is
/// reached.
final class Advertised {
  /// The service type (`_lantern._tcp.local.`).
  final String service;

  /// The instance's label (`Living room shelf`).
  final String instance;

  /// The host's name (`shelf.local.`).
  final String host;

  /// The port.
  final int port;

  /// The TXT pairs.
  final Map<String, String> txt;

  /// The host's addresses, IPv4 and IPv6 alike (a zone is dropped).
  final List<String> addresses;

  /// An advertisement.
  const Advertised({
    required this.service,
    required this.instance,
    required this.host,
    required this.port,
    required this.txt,
    required this.addresses,
  });

  /// The same, with another instance label.
  Advertised named(String instance) => Advertised(
    service: service,
    instance: instance,
    host: host,
    port: port,
    txt: txt,
    addresses: addresses,
  );
}

/// An IP address as DNS-SD advertises it (4 bytes for IPv4, 16 for IPv6); a
/// zone (`%eth0`) is dropped. Throws a [FormatException] for anything else.
Uint8List packAddress(String address) {
  final bare = address.split('%').first;
  if (!bare.contains(':')) {
    final parts = bare.split('.');
    final n = [for (final p in parts) int.tryParse(p)];
    if (parts.length == 4 && n.every((v) => v != null && v >= 0 && v <= 255)) {
      return Uint8List.fromList(n.cast<int>());
    }
  } else {
    final packed = _packV6(bare);
    if (packed != null) {
      return packed;
    }
  }
  throw FormatException('$address: not an IP address');
}

Uint8List? _packV6(String text) {
  var body = text;
  final tail = RegExp(
    r'^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$',
  ).firstMatch(text);
  if (tail != null) {
    final v4 = [for (final p in tail.group(2)!.split('.')) int.parse(p)];
    if (v4.any((n) => n > 255)) {
      return null;
    }
    body =
        '${tail.group(1)}${((v4[0] << 8) | v4[1]).toRadixString(16)}:'
        '${((v4[2] << 8) | v4[3]).toRadixString(16)}';
  }
  final halves = body.split('::');
  if (halves.length > 2) {
    return null;
  }
  List<String> groups(String? part) =>
      part == null || part.isEmpty ? <String>[] : part.split(':');
  final head = groups(halves[0]);
  final rest = halves.length == 2 ? groups(halves[1]) : <String>[];
  final missing = 8 - head.length - rest.length;
  if (halves.length == 1 ? missing != 0 : missing < 1) {
    return null;
  }
  final all = [
    ...head,
    if (halves.length == 2) ...List<String>.filled(missing, '0'),
    ...rest,
  ];
  final out = Uint8List(16);
  for (var i = 0; i < 8; i++) {
    final group = all[i];
    if (!RegExp(r'^[0-9a-fA-F]{1,4}$').hasMatch(group)) {
      return null;
    }
    final n = int.parse(group, radix: 16);
    out[2 * i] = n >> 8;
    out[2 * i + 1] = n & 0xff;
  }
  return out;
}

List<int> _writeName(List<String> labels) {
  final out = <int>[];
  for (final label in labels) {
    final bytes = utf8.encode(label);
    if (bytes.length > 63) {
      throw FormatException('$label: a DNS label is at most 63 bytes');
    }
    out
      ..add(bytes.length)
      ..addAll(bytes);
  }
  return [...out, 0];
}

List<int> _u16(int n) => [(n >> 8) & 0xff, n & 0xff];

List<int> _u32(int n) => [..._u16(n >> 16), ..._u16(n & 0xffff)];

List<int> _record(
  List<String> owner,
  int type,
  int ttl,
  List<int> data,
  bool flush,
) => [
  ..._writeName(owner),
  ..._u16(type),
  ..._u16(flush ? 0x8001 : 1),
  ..._u32(ttl),
  ..._u16(data.length),
  ...data,
];

List<String> _labelsOf(String name) =>
    name.split('.').where((l) => l.isNotEmpty).toList();

/// The records of an advertisement, at [ttl] seconds (0 says goodbye).
({
  List<int> ptr,
  List<int> srv,
  List<int> txt,
  List<List<int>> a,
  List<List<int>> aaaa,
})
advertisedRecords(Advertised ad, int ttl) {
  final service = _labelsOf(ad.service);
  final instance = [ad.instance, ...service];
  final host = _labelsOf(ad.host);
  final pairs = <int>[];
  ad.txt.forEach((k, v) {
    final bytes = utf8.encode('$k=$v');
    if (bytes.length > 255) {
      throw FormatException('$k: a TXT entry is at most 255 bytes');
    }
    pairs
      ..add(bytes.length)
      ..addAll(bytes);
  });
  final packed = ad.addresses.map(packAddress).toList();
  return (
    ptr: _record(service, dnsPtr, ttl, _writeName(instance), false),
    srv: _record(instance, _typeSrv, ttl, [
      ..._u16(0),
      ..._u16(0),
      ..._u16(ad.port),
      ..._writeName(host),
    ], true),
    txt: _record(instance, _typeTxt, ttl, pairs.isEmpty ? [0] : pairs, true),
    a: [
      for (final p in packed)
        if (p.length == 4) _record(host, _typeA, ttl, p, true),
    ],
    aaaa: [
      for (final p in packed)
        if (p.length == 16) _record(host, _typeAaaa, ttl, p, true),
    ],
  );
}

/// A response (RFC 6762 § 6) with [records] as its answers; [question] (a
/// query's own section) is copied back into a legacy unicast one (§ 6.7).
Uint8List dnsRespond(int id, List<List<int>> records, [Uint8List? question]) =>
    Uint8List.fromList([
      ..._u16(id),
      ..._u16(0x8400),
      ..._u16(question == null ? 0 : 1),
      ..._u16(records.length),
      0,
      0,
      0,
      0,
      ...?question,
      for (final r in records) ...r,
    ]);

/// What a responder answers to [question] for [ad]: the records, or none when
/// the question is not about it.
List<List<int>> dnsAnswerTo(
  Advertised ad,
  DnsQuestion question, [
  int ttl = 120,
]) {
  final r = advertisedRecords(ad, ttl);
  bool wants(int wanted) => question.type == wanted || question.type == dnsAny;
  final service = _key(_labelsOf(ad.service));
  final instance = _key([ad.instance, ..._labelsOf(ad.service)]);
  final host = _key(_labelsOf(ad.host));
  final addresses = [...r.a, ...r.aaaa];
  if (question.name == service && wants(dnsPtr)) {
    return [r.ptr, r.srv, r.txt, ...addresses];
  }
  if (question.name == instance) {
    final out = <List<int>>[
      if (wants(_typeSrv)) r.srv,
      if (wants(_typeTxt)) r.txt,
    ];
    return out.isEmpty ? [] : [...out, ...addresses];
  }
  if (question.name == host) {
    return [if (wants(_typeA)) ...r.a, if (wants(_typeAaaa)) ...r.aaaa];
  }
  return [];
}

/// A probe (RFC 6762 § 8.1): a question for the instance's name, of any type
/// and wanting a unicast answer, with the SRV and TXT proposed in its
/// authority section.
Uint8List dnsProbe(Advertised ad) {
  final r = advertisedRecords(ad, 120);
  return Uint8List.fromList([
    ..._u16(0),
    ..._u16(0),
    ..._u16(1),
    ..._u16(0),
    ..._u16(2),
    ..._u16(0),
    ..._writeName([ad.instance, ..._labelsOf(ad.service)]),
    ..._u16(dnsAny),
    ..._u16(0x8001),
    ...r.srv,
    ...r.txt,
  ]);
}

/// Whether [message] is another's answer for the instance name [ad] is about to
/// take (RFC 6762 § 8.1): a SRV or a TXT of that name that is not the one [ad]
/// would give. What says the same as [ad] is [ad] itself, looped back.
bool dnsConflictsWith(Advertised ad, List<int> message) {
  final answers = readDnsMessage(message);
  if (answers == null) {
    return false;
  }
  final instance = _key([ad.instance, ..._labelsOf(ad.service)]);
  final host = _key(_labelsOf(ad.host));
  final mine = {for (final e in ad.txt.entries) e.key.toLowerCase(): e.value};
  for (final a in answers) {
    if (a.ttl == 0 || _key(a.name) != instance) {
      continue;
    }
    if (a.type == _typeSrv) {
      final target = a.data.length < 7 ? null : a.nameAt(6);
      final port = a.data.length < 7
          ? 0
          : ByteData.sublistView(a.data).getUint16(4);
      if (target == null || port != ad.port || _key(target) != host) {
        return true;
      }
    } else if (a.type == _typeTxt) {
      final theirs = _textPairs(_readTxt(a.data));
      final same =
          theirs.length == mine.length &&
          mine.entries.every((e) => theirs[e.key] == e.value);
      if (!same) {
        return true;
      }
    }
  }
  return false;
}
