// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// LAN discovery on the server's side, on `dart:io` (SPEC.md § 4.1): the
/// responder on UDP 47115 and the DNS-SD advertiser of `_lantern._tcp`.
library;

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import '../discovery.dart' as discovery;
import '../discovery.dart' hide Datagram;
import '../limits.dart' show clip;

/// Answers LAN discovery datagrams on UDP 47115 (SPEC.md § 4.1): only a
/// datagram it can read, only from local addresses (L-4.1-2), a few replies a
/// second at most per address (L-4.1-3), with the handshake's `uid`, `base`
/// and versions and the HTTPS port (L-4.1-1).
final class DiscoveryResponder {
  final RawDatagramSocket _socket;
  final StreamSubscription<RawSocketEvent> _subscription;

  DiscoveryResponder._(this._socket, this._subscription);

  /// The port it listens on.
  int get port => _socket.port;

  /// Starts it for a server of [uid], [name] and [base], whose HTTPS port is
  /// [httpsPort]; [port] is 47115 unless a test moves it.
  static Future<DiscoveryResponder> start({
    required String uid,
    required String name,
    required String base,
    required int httpsPort,
    int port = discoveryPort,
    Object? host,
  }) async {
    final socket = await RawDatagramSocket.bind(
      host ?? InternetAddress.anyIPv4,
      port,
      reuseAddress: true,
    );
    final limiter = DiscoveryLimiter();
    // ignore: cancel_subscriptions
    final subscription = socket.listen((event) {
      if (event != RawSocketEvent.read) {
        return;
      }
      Datagram? datagram;
      while ((datagram = socket.receive()) != null) {
        final reply = discoveryReply(
          uid: uid,
          name: name,
          base: base,
          port: httpsPort,
          data: datagram!.data,
          address: datagram.address.address,
          limiter: limiter,
          now: DateTime.now().millisecondsSinceEpoch,
        );
        if (reply != null) {
          socket.send(reply, datagram.address, datagram.port);
        }
      }
    });
    return DiscoveryResponder._(socket, subscription);
  }

  /// Stops answering.
  Future<void> stop() async {
    await _subscription.cancel();
    _socket.close();
  }
}

/// An instance's label (63 bytes at most): the name, what is neither a letter,
/// a digit, a space nor a hyphen written `-`.
String instanceLabel(String name, String fallback) {
  final label = clip(
    name.replaceAll(RegExp(r'[^\p{L}\p{N} -]', unicode: true), '-'),
    63,
  ).trim();
  return label.isEmpty ? fallback : label;
}

String _renamed(String name, int n) {
  final suffix = ' ($n)';
  return '${clip(instanceLabel(name, 'Lantern'), 63 - suffix.length).trim()}'
      '$suffix';
}

String _hostLabel(String name) {
  final mapped = name.split('.').first.replaceAll(RegExp('[^A-Za-z0-9-]'), '-');
  var start = 0;
  var end = mapped.length;
  while (start < end && mapped[start] == '-') {
    start++;
  }
  while (end > start && mapped[end - 1] == '-') {
    end--;
  }
  final label = clip(mapped.substring(start, end), 63);
  return label.isEmpty ? 'lantern' : label;
}

/// The addresses of the device that a service is advertised at: those on local
/// networks, not loopback, that [ipVersion] takes.
Future<List<String>> localAddresses([
  IpVersion ipVersion = IpVersion.all,
]) async {
  final out = <String>{};
  for (final interface in await NetworkInterface.list(includeLinkLocal: true)) {
    for (final address in interface.addresses) {
      final text = address.address.split('%').first;
      if (!address.isLoopback &&
          isLocalAddress(text) &&
          ipVersion.takes(text)) {
        out.add(text);
      }
    }
  }
  return out.toList();
}

class _Mdns {
  final bool v6;
  final RawDatagramSocket socket;
  _Mdns(this.v6, this.socket);
}

/// A responder of multicast DNS that advertises one service instance
/// (RFC 6762, RFC 6763; SPEC.md § 4.1): it probes for its instance's name
/// (§ 8.1), announces itself (§ 8.3), answers a question on the group, a
/// question that wants a unicast answer (§ 5.4) and one from a port that is not
/// 5353 (§ 6.7), and says goodbye when it stops (§ 10.1).
final class DnssdAdvertiser {
  /// What it advertises; its instance is the name it settled on.
  Advertised advertised;

  final List<_Mdns> _sockets;
  final List<StreamSubscription<RawSocketEvent>> _subscriptions =
      <StreamSubscription<RawSocketEvent>>[];
  final int _ttl;
  final int _mdnsPort;
  final DiscoveryLimiter _limiter = DiscoveryLimiter();
  final String _group;
  final String _group6;
  final bool _multicast;
  final String _name;
  Timer? _timer;
  bool _stopped = false;
  bool _probing = false;
  bool _conflict = false;

  DnssdAdvertiser._(
    this.advertised,
    this._sockets,
    this._ttl,
    this._mdnsPort,
    this._group,
    this._group6,
    this._multicast,
    this._name,
  );

  /// Advertises [service] (`_lantern._tcp.local.` by default) as [name] on
  /// [port], with the TXT pairs [txt], at [addresses] (by default those of the
  /// device on local networks).
  ///
  /// With [multicast] false it joins no group and announces nothing: it only
  /// answers what comes to its socket, which a test moves with [mdnsPort] and
  /// [host].
  static Future<DnssdAdvertiser> start({
    String service = serverService,
    required String name,
    required int port,
    required Map<String, String> txt,
    List<String>? addresses,
    IpVersion ipVersion = IpVersion.all,
    String? hostname,
    int ttl = 120,
    bool probe = true,
    Duration probeInterval = const Duration(milliseconds: 250),
    int renames = 8,
    int mdnsPort = discovery.mdnsPort,
    Object? host,
    Object? host6,
    String group = mdnsAddress,
    String group6 = mdnsAddress6,
    bool multicast = true,
  }) async {
    final taken = (addresses ?? await localAddresses(ipVersion))
        .where(ipVersion.takes)
        .toList();
    final advertised = Advertised(
      service: service,
      instance: instanceLabel(name, 'Lantern'),
      host: '${_hostLabel(hostname ?? Platform.localHostname)}.local.',
      port: port,
      txt: txt,
      addresses: taken,
    );
    // What it will write is checked before any socket is opened
    advertisedRecords(advertised, 0);
    final sockets = <_Mdns>[];
    try {
      if (ipVersion != IpVersion.v6) {
        sockets.add(
          _Mdns(
            false,
            await RawDatagramSocket.bind(
              host ?? InternetAddress.anyIPv4,
              mdnsPort,
              reuseAddress: true,
              reusePort: _reusePort,
            ),
          ),
        );
      }
      if (ipVersion != IpVersion.v4) {
        try {
          sockets.add(
            _Mdns(
              true,
              await RawDatagramSocket.bind(
                host6 ?? InternetAddress.anyIPv6,
                mdnsPort,
                reuseAddress: true,
                reusePort: _reusePort,
              ),
            ),
          );
        } on Object {
          if (ipVersion == IpVersion.v6) {
            rethrow;
          }
        }
      }
    } on Object {
      for (final s in sockets) {
        s.socket.close();
      }
      rethrow;
    }
    final advertiser = DnssdAdvertiser._(
      advertised,
      sockets,
      ttl,
      mdnsPort,
      group,
      group6,
      multicast,
      name,
    );
    if (multicast) {
      await advertiser._join();
    }
    for (final s in sockets) {
      advertiser._subscriptions.add(
        s.socket.listen((event) {
          if (event != RawSocketEvent.read) {
            return;
          }
          // One datagram that breaks the reading must not end the listener
          // (nor spin on the same one): it is dropped, the next one is read
          for (var i = 0; i < _readsPerEvent; i++) {
            try {
              final datagram = s.socket.receive();
              if (datagram == null) {
                return;
              }
              advertiser._receive(s, datagram);
            } on Object {
              // Dropped
            }
          }
        }, onError: (Object _) {}),
      );
    }
    if (multicast) {
      try {
        if (probe) {
          await advertiser._claim(probeInterval, renames);
        }
      } on Object {
        // Not announced, so no goodbye either: it would wipe what the other
        // holder of the name says
        await advertiser._close();
        rethrow;
      }
      await advertiser._announce();
    }
    return advertiser;
  }

  /// The datagrams read at one wake of a socket at most: what is left is read
  /// at the next one, so a flood does not hold the isolate.
  static const int _readsPerEvent = 256;

  static bool get _reusePort => Platform.isLinux || Platform.isMacOS;

  Future<void> _join() async {
    for (final s in _sockets) {
      try {
        s.socket.multicastHops = 255;
        s.socket.broadcastEnabled = true;
        if (!s.v6) {
          s.socket.joinMulticast(InternetAddress(_group));
        } else {
          for (final interface in await NetworkInterface.list()) {
            try {
              s.socket.joinMulticast(InternetAddress(_group6), interface);
            } on Object {
              // An interface that takes no group is not the others lost
            }
          }
        }
      } on Object {
        // Likewise
      }
    }
  }

  void _receive(_Mdns s, Datagram datagram) {
    // Only a host of the local network is heard (RFC 6762 § 2): a datagram
    // from elsewhere is spoofed or misrouted, and one probe from there would
    // otherwise force every rename and fail the start
    if (!isLocalAddress(datagram.address.address)) {
      return;
    }
    if (_probing) {
      if (dnsConflictsWith(advertised, datagram.data)) {
        _conflict = true;
      }
      return;
    }
    _answer(s, datagram);
  }

  Future<void> _claim(Duration interval, int renames) async {
    final random = Random();
    for (var n = 1; ; n++) {
      _probing = true;
      _conflict = false;
      try {
        // A first wait of a part of an interval keeps hosts that start
        // together apart (§ 8.1)
        await Future<void>.delayed(
          Duration(
            microseconds: (random.nextDouble() * interval.inMicroseconds)
                .round(),
          ),
        );
        for (var i = 0; i < 3 && !_conflict; i++) {
          _sendAll(dnsProbe(advertised));
          await Future<void>.delayed(interval);
        }
      } finally {
        _probing = false;
      }
      if (!_conflict) {
        return;
      }
      if (n > renames) {
        throw StateError(
          '$_name: the name is taken, and so are the $renames that follow',
        );
      }
      advertised = advertised.named(_renamed(_name, n + 1));
    }
  }

  void _sendAll(Uint8List message) {
    for (final s in _sockets) {
      try {
        s.socket.send(
          message,
          InternetAddress(s.v6 ? _group6 : _group),
          _mdnsPort,
        );
      } on Object {
        // A datagram that does not leave must not stop the others, nor the
        // timer that sends it again
      }
    }
  }

  void _answer(_Mdns s, Datagram datagram) {
    if (_stopped) {
      return;
    }
    final query = readDnsQuery(datagram.data);
    if (query == null) {
      return;
    }
    final legacy = datagram.port != _mdnsPort;
    final ttl = legacy ? (_ttl < 10 ? _ttl : 10) : _ttl;
    final seen = <String>{};
    final records = <List<int>>[];
    var unicast = legacy;
    for (final q in query.questions) {
      final answers = dnsAnswerTo(advertised, q, ttl);
      if (answers.isNotEmpty && q.unicast) {
        unicast = true;
      }
      for (final r in answers) {
        if (seen.add(r.join(','))) {
          records.add(r);
        }
      }
    }
    if (records.isEmpty) {
      return;
    }
    if (unicast) {
      // One address cannot turn this server into a flood towards a victim
      // (L-4.1-3)
      if (!_limiter.allow(
        datagram.address.address,
        DateTime.now().millisecondsSinceEpoch,
      )) {
        return;
      }
      // A legacy unicast answer repeats the question and the query's ID
      // (RFC 6762 § 6.7)
      final message = legacy
          ? dnsRespond(query.id, records, query.section)
          : dnsRespond(0, records);
      _send(s, message, datagram.address, datagram.port);
      return;
    }
    _send(
      s,
      dnsRespond(0, records),
      InternetAddress(s.v6 ? _group6 : _group),
      _mdnsPort,
    );
  }

  void _send(_Mdns s, Uint8List message, InternetAddress to, int port) {
    try {
      s.socket.send(message, to, port);
    } on Object {
      // An answer that does not leave is not worth more, and must not end the
      // listener
    }
  }

  void _unsolicited(int ttl) {
    final r = advertisedRecords(advertised, ttl);
    _sendAll(dnsRespond(0, [r.ptr, r.srv, r.txt, ...r.a, ...r.aaaa]));
  }

  Future<void> _announce() async {
    _unsolicited(_ttl);
    // Twice, a second apart (§ 8.3), for a network that loses a datagram
    _timer = Timer(const Duration(seconds: 1), () {
      if (!_stopped) {
        try {
          _unsolicited(_ttl);
        } on Object {
          // The second announcement is a courtesy; its loss is not an error
        }
      }
    });
  }

  /// Says goodbye (when it announced itself) and closes its sockets.
  Future<void> stop() async {
    if (_stopped) {
      return;
    }
    _timer?.cancel();
    if (_multicast) {
      _unsolicited(0);
    }
    await _close();
  }

  Future<void> _close() async {
    _stopped = true;
    for (final s in _subscriptions) {
      await s.cancel();
    }
    for (final s in _sockets) {
      s.socket.close();
    }
  }
}
