// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// LAN discovery (SPEC.md § 4.1): the datagram a client sends on UDP 47115,
/// the replies it reads, and DNS-SD over multicast DNS (RFC 6762, RFC 6763)
/// for `_lantern._tcp` (§ 4.1) and `_lantern-peer._tcp` (§ 19.5).
///
/// Discovery is a hint: it gives an address and a name, nothing more. A reply
/// proves nothing; the client trusts a server only through TLS and pairing
/// (§ 5, L-4.1-5). A reply is read by the `schema` rule: one of a newer schema
/// is absent, and a reply this library cannot read is left out, never an
/// error: a message that is cut, loops, or says more than it can hold is
/// dropped.
///
/// This file does no input or output (so it compiles for the web, which has no
/// UDP): the socket is a [Datagram], and `package:lantern_protocol/io.dart`
/// has the one of `dart:io`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'documents.dart' show schema;
import 'error.dart' show InsecureTransportException;
import 'limits.dart' show clip, datagram, nameBytes, printable, utf8Length;
import 'peers.dart' show Peer, peerUrlZone, scopedHost;

part 'dnssd_server.dart';

/// The UDP port of discovery.
const int discoveryPort = 47115;

/// The request a client sends (SPEC.md § 4.1).
final Uint8List discoveryRequest = Uint8List.fromList(
  utf8.encode('{"schema":1,"lantern":"discover"}'),
);

/// The request that also asks the peers of the network (SPEC.md § 19.5).
final Uint8List peersRequest = Uint8List.fromList(
  utf8.encode('{"schema":1,"lantern":"discover","peers":true}'),
);

/// The DNS-SD service type of a server (RFC 6763).
const String serverService = '_lantern._tcp.local.';

/// The IPv4 group multicast DNS questions go to (RFC 6762 § 3).
const String mdnsAddress = '224.0.0.251';

/// Its IPv6 group: link-local, so a zone (an interface) goes with it.
const String mdnsAddress6 = 'ff02::fb';

/// The port of multicast DNS.
const int mdnsPort = 5353;

/// The most servers a peer names.
const int _maxServers = 16;

/// A server that answered.
final class Found {
  /// The reply's source address (an IPv6 link-local one with its zone,
  /// `fe80::1%eth0`, when it is known).
  final String address;

  /// Its HTTPS port.
  final int port;

  /// Its handshake's `uid`.
  final String uid;

  /// Its `name`, bounded and on one line.
  final String name;

  /// Its `base` path.
  final String base;

  /// Its `versions`.
  final List<int> versions;

  /// The server's address, for the handshake over TLS; a link-local address
  /// keeps its zone as `%25eth0` (RFC 6874).
  final String url;

  /// A server found.
  const Found({
    required this.address,
    required this.port,
    required this.uid,
    required this.name,
    required this.base,
    required this.versions,
    required this.url,
  });

  @override
  String toString() => 'Found($uid at $url)';
}

/// The broadcast address of [address]'s network (`192.168.1.255` for
/// `192.168.1.20`/24): where a client sends the datagram, since some consoles
/// drop `255.255.255.255`.
///
/// Throws a [DocumentException]-like [FormatException] when [address] is not
/// IPv4 or [prefix] is not 0 to 32.
String directedBroadcast(String address, int prefix) {
  final List<int> parts;
  try {
    parts = Uri.parseIPv4Address(address);
  } on FormatException {
    throw FormatException('$address/$prefix is not an IPv4 network');
  }
  if (prefix < 0 || prefix > 32) {
    throw FormatException('$address/$prefix is not an IPv4 network');
  }
  var n = 0;
  for (final part in parts) {
    n = n * 256 + part;
  }
  final hostBits = 32 - prefix;
  final mask = hostBits == 32 ? 0xffffffff : (1 << hostBits) - 1;
  final out = n | mask;
  return [24, 16, 8, 0].map((s) => (out >> s) & 0xff).join('.');
}

bool _baseOk(String base) =>
    base.startsWith('/') &&
    !base.startsWith('//') &&
    base.length <= 256 &&
    base.codeUnits.every((c) => c >= 0x21 && c <= 0x7e) &&
    !base.contains(RegExp(r'[?#\\]'));

final RegExp _digits = RegExp(r'^[0-9]+$');

int? _whole(Object? value, int low, int high) {
  if (value is! int) {
    // On the web a JSON number with no fraction may be a double
    if (value is double &&
        value.isFinite &&
        value == value.truncateToDouble()) {
      return _whole(value.toInt(), low, high);
    }
    return null;
  }
  return value >= low && value <= high ? value : null;
}

Map<String, Object?>? _document(List<int> data, String lantern) {
  if (data.length > datagram) {
    return null;
  }
  final Object? doc;
  try {
    doc = jsonDecode(utf8.decode(data));
  } on FormatException {
    return null;
  }
  if (doc is! Map<String, Object?>) {
    return null;
  }
  if (_whole(doc['schema'], 1, schema) == null || doc['lantern'] != lantern) {
    return null;
  }
  return doc;
}

String _line(String name) => printable(name, nameBytes).replaceAll('\n', ' ');

/// The part of [address] before its zone.
String _bare(String address) {
  final at = address.indexOf('%');
  return at < 0 ? address : address.substring(0, at);
}

/// The zone of [address] (`eth0` of `fe80::1%eth0`), if it has one.
String? _zoneOf(String address) {
  final at = address.indexOf('%');
  return at < 0 || at == address.length - 1 ? null : address.substring(at + 1);
}

bool _isV6(String address) => address.contains(':');

/// Whether [address] is IPv6 link-local (`fe80::/10`): the kind that only
/// means something with its zone.
bool _linkLocal(String address) =>
    RegExp(r'^fe[89ab][0-9a-f]:', caseSensitive: false).hasMatch(address);

String _serverUrl(String address, int port) {
  final host = scopedHost(_bare(address), _zoneOf(address));
  return port == 443 ? 'https://$host/' : 'https://$host:$port/';
}

Found _foundOf(
  String address,
  int port,
  String uid,
  String name,
  String base,
  List<int> versions,
) => Found(
  address: address,
  port: port,
  uid: uid,
  name: _line(name),
  base: base,
  versions: List<int>.unmodifiable(versions),
  url: _serverUrl(address, port),
);

/// A server's reply (SPEC.md § 4.1), or `null` when it is not one this library
/// reads: above 1200 bytes, not UTF-8 JSON, of a newer schema, not a server's,
/// or with a field not of its form.
Found? readReply(List<int> data, String address) {
  final doc = _document(data, 'server');
  if (doc == null) {
    return null;
  }
  final uid = doc['uid'];
  final name = doc['name'];
  final base = doc['base'];
  final versions = doc['versions'];
  final port = _whole(doc['port'], 1, 65535);
  if (uid is! String ||
      uid.isEmpty ||
      utf8Length(uid) > 64 ||
      name is! String ||
      base is! String ||
      !_baseOk(base) ||
      port == null ||
      versions is! List<Object?> ||
      versions.isEmpty) {
    return null;
  }
  final numbers = <int>[];
  for (final v in versions) {
    final n = _whole(v, 1, 0x1fffffffffffff);
    if (n == null) {
      return null;
    }
    numbers.add(n);
  }
  return _foundOf(address, port, uid, name, base, numbers);
}

/// A server's DNS-SD advertisement (SPEC.md § 4.1: `uid=`, `path=`, `v=`), or
/// `null` when it is not one this library reads. [txt] maps the record's keys
/// (in lower case) to their values; [name] is the instance's. An IPv6
/// link-local [address] keeps its zone (`fe80::1%eth0`).
Found? fromTxt(String address, int port, Map<String, String> txt, String name) {
  final uid = txt['uid'];
  final path = txt['path'];
  final v = txt['v'];
  if (uid == null ||
      uid.isEmpty ||
      utf8Length(uid) > 64 ||
      path == null ||
      !_baseOk(path) ||
      v == null ||
      port < 1 ||
      port > 65535) {
    return null;
  }
  final versions = <int>[];
  for (final part in v.split(',')) {
    final n = _digits.hasMatch(part) ? int.tryParse(part) : null;
    if (n == null || n < 1) {
      return null;
    }
    versions.add(n);
  }
  return _foundOf(address, port, uid, name, path, versions);
}

/// A peer's reply (SPEC.md § 19.5), or `null` when it is not one this library
/// reads: above 1200 bytes, not UTF-8 JSON, of a newer schema, not a peer's,
/// with a field not of its form, or plain HTTP from an address outside a
/// private network (a grant never goes there, L-19.4-6). A hint, as any reply.
Peer? readPeerReply(List<int> data, String address) {
  final doc = _document(data, 'peer');
  if (doc == null) {
    return null;
  }
  final uid = doc['uid'];
  final name = doc['name'];
  final base = doc['base'];
  final tls = doc['tls'];
  final listed = doc['servers'];
  final port = _whole(doc['port'], 1, 65535);
  final slots = _whole(doc['slots'], 1, 8);
  if (uid is! String ||
      uid.isEmpty ||
      utf8Length(uid) > 64 ||
      name is! String ||
      base is! String ||
      !_baseOk(base) ||
      tls is! bool ||
      port == null ||
      slots == null ||
      listed is! List<Object?> ||
      listed.length > _maxServers) {
    return null;
  }
  final servers = <String>[];
  for (final s in listed) {
    if (s is! String || utf8Length(s) > 64) {
      return null;
    }
    servers.add(s);
  }
  return _peerOf(address, port, base, tls, uid, name, slots, servers);
}

/// A peer's DNS-SD advertisement (SPEC.md § 19.5: `servers=`, `path=`, `v=1`,
/// `tls=0|1`), or `null` when it is not one this library reads. A peer's slots
/// are not advertised: one is assumed, and its `uid` is not known (empty).
Peer? peerFromTxt(
  String address,
  int port,
  Map<String, String> txt,
  String name,
) {
  final base = txt['path'];
  final v = txt['v'];
  final tls = txt['tls'];
  if (base == null ||
      !_baseOk(base) ||
      v == null ||
      !_digits.hasMatch(v) ||
      (int.tryParse(v) ?? 0) < 1 ||
      (tls != '0' && tls != '1') ||
      port < 1 ||
      port > 65535) {
    return null;
  }
  final servers = <String>[];
  for (final server in (txt['servers'] ?? '').split(',')) {
    if (server.isEmpty) {
      continue;
    }
    if (utf8Length(server) > 64 || servers.length == _maxServers) {
      return null;
    }
    servers.add(server);
  }
  return _peerOf(address, port, base, tls == '1', '', name, 1, servers);
}

Peer? _peerOf(
  String address,
  int port,
  String base,
  bool tls,
  String uid,
  String name,
  int slots,
  List<String> servers,
) {
  final String url;
  try {
    url = peerUrlZone(_bare(address), _zoneOf(address), port, base, tls);
  } on InsecureTransportException {
    // Plain HTTP outside a private network: a grant never goes there
    return null;
  }
  return Peer(
    address: address,
    port: port,
    base: base,
    tls: tls,
    uid: uid,
    name: _line(name),
    slots: slots,
    servers: List<String>.unmodifiable(servers),
    url: url,
  );
}

/// The peers that take a server's grants (SPEC.md § 19.5): those whose
/// `servers` hold [uid].
List<Peer> peersOf(Iterable<Peer> peers, String uid) => [
  for (final p in peers)
    if (p.servers.contains(uid)) p,
];

/// How often a client looks for peers at most (SPEC.md § 19.5, L-19.5-2).
const Duration peerSearchInterval = Duration(minutes: 1);

/// The peers of a server, looked for at most once a minute (L-19.5-2), by
/// discovery or by any other search; between two searches, the last answer.
final class PeerFinder {
  final Future<List<Peer>> Function() _search;
  final Duration _interval;
  final Duration Function() _clock;
  Duration? _last;
  List<Peer> _found = const <Peer>[];

  /// A finder that runs [search] when it must look. [clock] is a monotonic
  /// time since any fixed moment (a [Stopwatch] by default).
  PeerFinder(
    Future<List<Peer>> Function() search, {
    Duration interval = peerSearchInterval,
    Duration Function()? clock,
  }) : _search = search,
       _interval = interval,
       _clock = clock ?? _stopwatchClock();

  static Duration Function() _stopwatchClock() {
    final watch = Stopwatch()..start();
    return () => watch.elapsed;
  }

  /// The peers that take the grants of the server [serverUid]: the last answer
  /// when the last search is less than the interval old, a new search
  /// otherwise. What the search fails with is thrown (it is tried again at the
  /// next call).
  Future<List<Peer>> peers(String serverUid) async {
    final now = _clock();
    final last = _last;
    if (last == null || now - last >= _interval) {
      _found = await _search();
      _last = now;
    }
    return peersOf(_found, serverUid);
  }
}

/// The socket discovery needs: [send] a datagram, [receive] the next one.
///
/// A [host] is an IP address (a link-local IPv6 one may carry its zone,
/// `ff02::fb%eth0`); an IPv6 multicast group without a zone goes out of every
/// interface that can carry it.
abstract interface class Datagram {
  /// Sends [data] to [port] of [host].
  ///
  /// Throws a [TransportException] when it cannot.
  Future<void> send(List<int> data, String host, int port);

  /// The next datagram and the address it came from (with its zone, for a
  /// link-local one, when it is known), or `null` when none came within
  /// [wait].
  ///
  /// Throws a [TransportException] when the socket fails.
  Future<(Uint8List, String)?> receive(Duration wait);

  /// Closes the socket.
  Future<void> close();
}

/// Sends [request] to each of [targets] (an address, or an address and a
/// port: `192.168.1.255`, `192.168.1.255:47115`; [discoveryPort] when none)
/// and gathers what answers within [wait], each reply read by [read] and kept
/// once by [same] (the first reply wins).
Future<List<T>> _gather<T>(
  Datagram socket,
  List<int> request,
  Iterable<String> targets,
  Duration wait,
  T? Function(List<int> data, String address) read,
  bool Function(T a, T b) same,
) async {
  for (final target in targets) {
    final (host, port) = _target(target);
    await socket.send(request, host, port);
  }
  final watch = Stopwatch()..start();
  final found = <T>[];
  while (true) {
    final left = wait - watch.elapsed;
    if (left <= Duration.zero) {
      return found;
    }
    final got = await socket.receive(left);
    if (got == null) {
      return found;
    }
    final (data, from) = got;
    final reply = read(data, from);
    if (reply != null && !found.any((f) => same(f, reply))) {
      found.add(reply);
    }
  }
}

(String, int) _target(String target) {
  final bracket = RegExp(r'^\[(.+)\]:(\d+)$').firstMatch(target);
  if (bracket != null) {
    return (bracket.group(1) ?? '', int.parse(bracket.group(2) ?? '0'));
  }
  final colon = target.lastIndexOf(':');
  if (colon > 0 && target.indexOf(':') == colon) {
    final port = int.tryParse(target.substring(colon + 1));
    if (port != null) {
      return (target.substring(0, colon), port);
    }
  }
  return (target, discoveryPort);
}

/// Sends the request to each of [targets] and collects the servers that answer
/// within [wait], one per `uid` (the first reply wins). A reply is a hint,
/// never a proof.
Future<List<Found>> discover(
  Datagram socket,
  Iterable<String> targets, {
  Duration wait = const Duration(seconds: 2),
}) => _gather<Found>(
  socket,
  discoveryRequest,
  targets,
  wait,
  readReply,
  (a, b) => a.uid == b.uid,
);

/// Sends the datagram that also asks for peers ([peersRequest]) to each of
/// [targets] and collects the peers that answer within [wait], one per `uid`
/// and address. Keep those that [peersOf] a server. Look at most once a minute
/// (L-19.5-2): [PeerFinder] does.
Future<List<Peer>> discoverPeers(
  Datagram socket,
  Iterable<String> targets, {
  Duration wait = const Duration(seconds: 2),
}) => _gather<Peer>(
  socket,
  peersRequest,
  targets,
  wait,
  readPeerReply,
  (a, b) => a.uid == b.uid && a.address == b.address,
);

// DNS-SD ------------------------------------------------------------------

/// Which IP versions DNS-SD uses.
enum IpVersion {
  /// Both.
  all,

  /// IPv4 only.
  v4,

  /// IPv6 only.
  v6;

  /// Whether an address of this family is one this takes.
  bool takes(String address) =>
      this == all || (this == v6) == _isV6(_bare(address));
}

const int _typeA = 1;
const int _typeAaaa = 28;
const int _typeTxt = 16;
const int _typeSrv = 33;

/// The record type of a service's instances.
const int dnsPtr = 12;

/// Any record: what asks an instance for its SRV and its TXT at once.
const int dnsAny = 255;

// What a message may hold: bytes, records, and the instances a browse keeps.
const int _maxMessage = 9000;
const int _maxRecords = 512;
const int _maxInstances = 64;
const int _maxJumps = 64;
const int _maxName = 255;

/// A question for [name] (dotted, `.local.` at its end) of record type [type],
/// class IN, with the ID [id].
///
/// Throws a [FormatException] for a label above 63 bytes.
Uint8List dnsQuestion(String name, int type, [int id = 1]) {
  final labels = name.split('.').where((l) => l.isNotEmpty);
  return _question(labels, type, id);
}

Uint8List _question(Iterable<String> labels, int type, int id) {
  final out = BytesBuilder(copy: false)
    ..add([id >> 8, id & 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
  for (final label in labels) {
    final bytes = utf8.encode(label);
    if (bytes.length > 63) {
      throw FormatException('$label: a DNS label is at most 63 bytes');
    }
    out
      ..addByte(bytes.length)
      ..add(bytes);
  }
  out.add([0, type >> 8, type & 0xff, 0, 1]);
  return out.takeBytes();
}

/// A question for one instance whose SRV or TXT an answer did not carry; its
/// labels are kept as they came.
Uint8List instanceQuestion(List<String> instance, [int id = 1]) =>
    _question(instance, dnsAny, id);

/// A record of a multicast DNS answer.
final class DnsRecord {
  /// The owner's labels.
  final List<String> name;

  /// The record type.
  final int type;

  /// The time to live, in seconds (0 is a goodbye).
  final int ttl;

  /// The record's data.
  final Uint8List data;

  final Uint8List _message;
  final int _start;

  /// The name in the record's data at [offset] (an SRV's target is at 6),
  /// compression resolved; `null` when it is cut.
  List<String>? nameAt(int offset) =>
      _readName(_message, _start + offset)?.labels;

  const DnsRecord._(
    this.name,
    this.type,
    this.ttl,
    this.data,
    this._message,
    this._start,
  );
}

final class _Named {
  final List<String> labels;
  final int next;
  const _Named(this.labels, this.next);
}

/// A name at [at] of [message], compressed or not (RFC 1035 § 4.1.4), and
/// where the next field starts; `null` when it is cut, loops, or is too long.
_Named? _readName(Uint8List message, int at) {
  final labels = <String>[];
  var next = -1;
  var size = 0;
  var jumps = 0;
  var pos = at;
  while (true) {
    if (pos >= message.length) {
      return null;
    }
    final length = message[pos];
    if ((length & 0xc0) == 0xc0) {
      if (pos + 1 >= message.length) {
        return null;
      }
      final target = ((length & 0x3f) << 8) | message[pos + 1];
      if (next < 0) {
        next = pos + 2;
      }
      // A pointer goes back, and not for ever: a loop is a message to drop
      if (target >= pos || ++jumps > _maxJumps) {
        return null;
      }
      pos = target;
    } else if ((length & 0xc0) != 0) {
      return null;
    } else if (length == 0) {
      return _Named(labels, next < 0 ? pos + 1 : next);
    } else {
      if (pos + 1 + length > message.length) {
        return null;
      }
      size += length + 1;
      if (size > _maxName || labels.length >= 127) {
        return null;
      }
      labels.add(
        utf8.decode(
          Uint8List.sublistView(message, pos + 1, pos + 1 + length),
          allowMalformed: true,
        ),
      );
      pos += 1 + length;
    }
  }
}

/// The records of an answer of multicast DNS (RFC 6762 § 6): from its answer,
/// authority and additional sections; `null` when the message is not a
/// response, or is cut, loops, or says more than it can hold.
List<DnsRecord>? readDnsMessage(List<int> bytes) {
  if (bytes.length < 12 || bytes.length > _maxMessage) {
    return null;
  }
  final message = Uint8List.fromList(bytes);
  final view = ByteData.sublistView(message);
  // A response, of the standard query's opcode, with no error
  final flags = view.getUint16(2);
  if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0 || (flags & 0x000f) != 0) {
    return null;
  }
  final questions = view.getUint16(4);
  final total = view.getUint16(6) + view.getUint16(8) + view.getUint16(10);
  if (questions > 16 || total > _maxRecords) {
    return null;
  }
  var at = 12;
  for (var i = 0; i < questions; i++) {
    final name = _readName(message, at);
    if (name == null || name.next + 4 > message.length) {
      return null;
    }
    at = name.next + 4;
  }
  final records = <DnsRecord>[];
  for (var i = 0; i < total; i++) {
    final name = _readName(message, at);
    if (name == null || name.next + 10 > message.length) {
      return null;
    }
    final type = view.getUint16(name.next);
    final ttl = view.getUint32(name.next + 4);
    final length = view.getUint16(name.next + 8);
    final start = name.next + 10;
    if (start + length > message.length) {
      return null;
    }
    records.add(
      DnsRecord._(
        name.labels,
        type,
        ttl,
        Uint8List.sublistView(message, start, start + length),
        message,
        start,
      ),
    );
    at = start + length;
  }
  return records;
}

/// A name as a key: DNS names are not case-sensitive.
String _key(List<String> name) =>
    name.map((l) => l.toLowerCase().replaceAll('.', r'\.')).join('.');

/// An IPv6 address as text, its longest run of zero groups as `::`
/// (RFC 5952); `null` unless [data] is 16 bytes.
String? ipv6Text(List<int> data) {
  if (data.length != 16) {
    return null;
  }
  final groups = [for (var i = 0; i < 16; i += 2) (data[i] << 8) | data[i + 1]];
  var best = -1;
  var bestLength = 0;
  var i = 0;
  while (i < 8) {
    if (groups[i] != 0) {
      i++;
      continue;
    }
    var j = i;
    while (j < 8 && groups[j] == 0) {
      j++;
    }
    if (j - i > bestLength) {
      best = i;
      bestLength = j - i;
    }
    i = j;
  }
  String hex(List<int> g) => g.map((n) => n.toRadixString(16)).join(':');
  if (bestLength < 2) {
    return hex(groups);
  }
  return '${hex(groups.sublist(0, best))}::'
      '${hex(groups.sublist(best + bestLength))}';
}

/// A TXT record's pairs (RFC 6763 § 6): keys in lower case, a key with no `=`
/// having no value; the first of a key counts (§ 6.4).
Map<String, Uint8List?> _readTxt(Uint8List data) {
  final pairs = <String, Uint8List?>{};
  var at = 0;
  while (at < data.length && pairs.length < 64) {
    final length = data[at];
    if (at + 1 + length > data.length || length == 0) {
      break;
    }
    final entry = Uint8List.sublistView(data, at + 1, at + 1 + length);
    at += 1 + length;
    final eq = entry.indexOf(0x3d);
    final key = utf8
        .decode(eq < 0 ? entry : entry.sublist(0, eq), allowMalformed: true)
        .toLowerCase();
    if (key.isNotEmpty && !pairs.containsKey(key)) {
      pairs[key] = eq < 0 ? null : Uint8List.fromList(entry.sublist(eq + 1));
    }
  }
  return pairs;
}

/// The TXT pairs that are text: a valueless key or a value that is not UTF-8
/// is left out.
Map<String, String> _textPairs(Map<String, Uint8List?> txt) {
  final out = <String, String>{};
  txt.forEach((key, value) {
    if (value == null) {
      return;
    }
    try {
      out[key] = utf8.decode(value);
    } on FormatException {
      return;
    }
  });
  return out;
}

final class _Seen {
  List<String> labels;
  String from;
  int? port;
  String? target;
  Map<String, Uint8List?>? txt;
  _Seen(this.labels, this.from);
}

/// What the answers to a browse say, gathered: each is added with the address
/// it came from, which stands for a server whose answer holds no address of
/// its own. A goodbye (a TTL of 0) forgets an instance. [ipVersion] says which
/// addresses count: an IPv6 link-local address of an answer comes with the
/// zone of the address the answer came from (`fe80::1%eth0`), when that one
/// has it.
final class Browse {
  /// The service browsed (`_lantern._tcp.local.`).
  final String service;

  /// The IP versions that count.
  final IpVersion ipVersion;

  final Map<String, _Seen> _instances = <String, _Seen>{};
  final Map<String, (List<String>, List<String>)> _addresses =
      <String, (List<String>, List<String>)>{};
  final String _suffix;

  /// A browse of [service].
  Browse(this.service, [this.ipVersion = IpVersion.all])
    : _suffix = _key(service.split('.').where((l) => l.isNotEmpty).toList());

  /// Reads the answer [message] that came from [from].
  void add(List<int> message, String from) {
    final records = readDnsMessage(message);
    if (records == null) {
      return;
    }
    for (final record in records) {
      final owner = _key(record.name);
      if (record.type == dnsPtr && owner == _suffix) {
        final instance = _readName(record._message, record._start);
        if (instance == null ||
            instance.labels.isEmpty ||
            _key(instance.labels.sublist(1)) != _suffix) {
          continue;
        }
        final name = _key(instance.labels);
        if (record.ttl == 0) {
          _instances.remove(name);
        } else {
          final seen = _instances[name];
          if (seen != null) {
            seen
              ..labels = instance.labels
              ..from = from;
          } else if (_instances.length < _maxInstances) {
            _instances[name] = _Seen(instance.labels, from);
          }
        }
      } else if (record.type == _typeSrv && record.data.length >= 7) {
        final seen = _instances[owner];
        final target = _readName(record._message, record._start + 6);
        if (seen == null || target == null) {
          continue;
        }
        seen
          ..port = ByteData.sublistView(record.data).getUint16(4)
          ..target = _key(target.labels)
          ..from = from;
      } else if (record.type == _typeTxt) {
        _instances[owner]?.txt = _readTxt(record.data);
      } else if (record.type == _typeA || record.type == _typeAaaa) {
        final v4 = record.type == _typeA;
        var address = v4
            ? (record.data.length == 4 ? record.data.join('.') : null)
            : ipv6Text(record.data);
        if (address == null) {
          continue;
        }
        final zone = _zoneOf(from);
        if (!v4 && _linkLocal(address) && zone != null) {
          address = '$address%$zone';
        }
        final kept = _addresses[owner] ?? (<String>[], <String>[]);
        final list = v4 ? kept.$1 : kept.$2;
        if (!list.contains(address) && list.length < 8) {
          list.add(address);
        }
        _addresses[owner] = kept;
      }
    }
  }

  /// The instances whose port or TXT has not come: ask each for them
  /// ([instanceQuestion]).
  List<List<String>> incomplete() => [
    for (final seen in _instances.values)
      if (seen.port == null || seen.txt == null) seen.labels,
  ];

  /// The addresses of an instance [ipVersion] takes, IPv4 first; the one its
  /// answer came from when its host gave none.
  List<String> _addressesOf(_Seen seen) {
    final target = seen.target;
    final kept = target == null ? null : _addresses[target];
    final own = [...?kept?.$1, ...?kept?.$2].where(ipVersion.takes).toList();
    if (own.isNotEmpty) {
      return own;
    }
    return ipVersion.takes(seen.from) ? [seen.from] : const <String>[];
  }

  /// The servers found: one for each uid and address, by the first instance
  /// that says it.
  List<Found> servers() {
    final found = <String, Found>{};
    for (final seen in _instances.values) {
      final port = seen.port;
      final txt = seen.txt;
      if (port == null || txt == null) {
        continue;
      }
      for (final address in _addressesOf(seen)) {
        final server = fromTxt(
          address,
          port,
          _textPairs(txt),
          seen.labels.isEmpty ? '' : seen.labels.first,
        );
        if (server != null) {
          found.putIfAbsent('${server.uid} $address', () => server);
        }
      }
    }
    return found.values.toList();
  }

  /// The peers found: one for each instance and address, which names it.
  List<Peer> peers() {
    final found = <String, Peer>{};
    for (final seen in _instances.values) {
      final port = seen.port;
      final txt = seen.txt;
      if (port == null || txt == null) {
        continue;
      }
      for (final address in _addressesOf(seen)) {
        final peer = peerFromTxt(
          address,
          port,
          _textPairs(txt),
          seen.labels.isEmpty ? '' : seen.labels.first,
        );
        if (peer != null) {
          found.putIfAbsent('${peer.name} $address', () => peer);
        }
      }
    }
    return found.values.toList();
  }
}

/// Browses [service] with DNS-SD: a single question to the multicast groups
/// from a port of the client's own, which responders answer straight back
/// (RFC 6762 § 6.7), so no group is joined. It asks over IPv4 and IPv6
/// ([ipVersion]), then once more for an instance whose port or TXT did not
/// come, and listens for [wait] in all. The answers are a hint, never a proof;
/// a network that does not carry multicast, or a responder that ignores such a
/// question, is the datagram's ([discover]).
Future<Browse> browse(
  Datagram socket,
  String service, {
  Duration wait = const Duration(seconds: 2),
  IpVersion ipVersion = IpVersion.all,
  String group = mdnsAddress,
  String group6 = mdnsAddress6,
  int port = mdnsPort,
}) async {
  final seen = Browse(service, ipVersion);
  final groups = [
    if (ipVersion != IpVersion.v6) group,
    if (ipVersion != IpVersion.v4) group6,
  ];
  Future<void> sendAll(Uint8List message) async {
    Object? failure;
    var sent = 0;
    for (final g in groups) {
      try {
        await socket.send(message, g, port);
        sent++;
      } on Object catch (error) {
        failure = error;
      }
    }
    // A family that cannot send is not the browse lost, while another can
    if (sent == 0 && failure != null) {
      throw failure;
    }
  }

  final watch = Stopwatch()..start();
  Future<void> listen(Duration until) async {
    while (true) {
      final left = until - watch.elapsed;
      if (left <= Duration.zero) {
        return;
      }
      final got = await socket.receive(left);
      if (got == null) {
        return;
      }
      seen.add(got.$1, got.$2);
    }
  }

  await sendAll(dnsQuestion(service, dnsPtr));
  await listen(wait * (1 / 3));
  for (final instance in seen.incomplete()) {
    await sendAll(instanceQuestion(instance));
  }
  await listen(wait);
  return seen;
}
