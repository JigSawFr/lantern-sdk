// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The [Datagram] of `dart:io`: a UDP socket with broadcast on (for the
/// discovery datagram, SPEC.md § 4.1), and the sockets multicast DNS needs
/// (RFC 6762): one on IPv4, and one on each interface that has an IPv6
/// link-local address, so `ff02::fb` goes out of each of them and an answer
/// comes back with its zone.
library;

import 'dart:async';
import 'dart:collection';
import 'dart:io' hide Datagram;
import 'dart:typed_data';

import 'discovery.dart';
import 'error.dart';

final class _Socket {
  final RawDatagramSocket socket;

  /// The interface of an IPv6 link-local socket.
  final String? zone;
  final bool v6;
  const _Socket(this.socket, this.v6, this.zone);
}

/// A UDP socket for discovery: [bind] for the datagram of § 4.1, [multicast]
/// for DNS-SD.
final class UdpDatagram implements Datagram {
  final List<_Socket> _sockets;
  final Queue<(Uint8List, String)> _inbox = Queue<(Uint8List, String)>();
  final List<StreamSubscription<RawSocketEvent>> _subscriptions =
      <StreamSubscription<RawSocketEvent>>[];
  Completer<void>? _waiting;
  bool _closed = false;

  UdpDatagram._(this._sockets) {
    for (final s in _sockets) {
      _subscriptions.add(
        s.socket.listen((event) {
          if (event != RawSocketEvent.read) {
            return;
          }
          // Drain what is there: a datagram above the buffer is cut, and is
          // read as the oversized datagram it is
          for (var i = 0; i < 64; i++) {
            final got = s.socket.receive();
            if (got == null) {
              return;
            }
            _inbox.add((Uint8List.fromList(got.data), _from(got.address, s)));
            final waiting = _waiting;
            if (waiting != null && !waiting.isCompleted) {
              waiting.complete();
            }
          }
        }, onError: (Object _) {}),
      );
    }
  }

  static String _from(InternetAddress address, _Socket s) {
    final text = address.address;
    if (text.contains('%') || s.zone == null) {
      return text;
    }
    return RegExp(r'^fe[89ab][0-9a-f]:', caseSensitive: false).hasMatch(text)
        ? '$text%${s.zone}'
        : text;
  }

  /// A socket on any free port of [address] (any IPv4 address by default),
  /// with broadcast on.
  ///
  /// Throws a [TransportException] when the socket cannot be made.
  static Future<UdpDatagram> bind([InternetAddress? address]) async {
    final host = address ?? InternetAddress.anyIPv4;
    try {
      final socket = await RawDatagramSocket.bind(host, 0);
      socket.broadcastEnabled = true;
      return UdpDatagram._([
        _Socket(socket, host.type == InternetAddressType.IPv6, null),
      ]);
    } on Object catch (error) {
      throw TransportException('UDP: $error');
    }
  }

  /// The sockets of a DNS-SD browse ([browse]) for [ipVersion]: one on IPv4,
  /// and one on each interface that has an IPv6 link-local address. A host
  /// with no IPv6 goes on with IPv4 for [IpVersion.all]; for [IpVersion.v6] it
  /// is an error.
  ///
  /// Throws a [TransportException] when no socket can be made.
  static Future<UdpDatagram> multicast([
    IpVersion ipVersion = IpVersion.all,
  ]) async {
    final sockets = <_Socket>[];
    Object? failure;
    if (ipVersion != IpVersion.v6) {
      try {
        sockets.add(
          _Socket(
            await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0),
            false,
            null,
          ),
        );
      } on Object catch (error) {
        failure = error;
      }
    }
    if (ipVersion != IpVersion.v4) {
      try {
        final interfaces = await NetworkInterface.list(
          includeLoopback: false,
          includeLinkLocal: true,
          type: InternetAddressType.IPv6,
        );
        for (final interface in interfaces) {
          for (final address in interface.addresses) {
            final bare = address.address.split('%').first;
            if (!RegExp(
              r'^fe[89ab][0-9a-f]:',
              caseSensitive: false,
            ).hasMatch(bare)) {
              continue;
            }
            try {
              final socket = await RawDatagramSocket.bind(
                InternetAddress('$bare%${interface.name}'),
                0,
              );
              sockets.add(_Socket(socket, true, interface.name));
              break;
            } on Object catch (error) {
              failure = error;
            }
          }
        }
      } on Object catch (error) {
        failure = error;
      }
    }
    if (sockets.isEmpty) {
      throw TransportException('UDP: ${failure ?? 'no usable interface'}');
    }
    return UdpDatagram._(sockets);
  }

  /// The local port of the first socket.
  int get port => _sockets.first.socket.port;

  @override
  Future<void> send(List<int> data, String host, int port) async {
    if (_closed) {
      throw const TransportException('UDP: the socket is closed');
    }
    final bare = host.split('%').first;
    final zone = host.contains('%') ? host.split('%').last : null;
    final v6 = bare.contains(':');
    final candidates = _sockets.where((s) => s.v6 == v6).toList();
    if (candidates.isEmpty) {
      throw TransportException('UDP: no socket for $host');
    }
    // A link-local IPv6 target without a zone goes out of every interface
    final linkLocal = v6 && !host.contains('%') && _scoped(bare);
    final sends = <(_Socket, InternetAddress)>[];
    try {
      if (linkLocal) {
        for (final s in candidates) {
          final zoneName = s.zone;
          sends.add((
            s,
            InternetAddress(zoneName == null ? bare : '$bare%$zoneName'),
          ));
        }
      } else {
        final chosen = zone == null
            ? candidates.first
            : candidates.firstWhere(
                (s) => s.zone == zone,
                orElse: () => candidates.first,
              );
        sends.add((chosen, InternetAddress(host)));
      }
    } on ArgumentError catch (error) {
      throw TransportException('UDP: $host is not an address: $error');
    }
    var sent = 0;
    Object? failure;
    for (final (s, to) in sends) {
      try {
        if (s.socket.send(data, to, port) == data.length) {
          sent++;
        }
      } on Object catch (error) {
        failure = error;
      }
    }
    // One interface that cannot send is not the question lost
    if (sent == 0) {
      throw TransportException('UDP: ${failure ?? 'nothing sent to $host'}');
    }
  }

  static bool _scoped(String bare) => RegExp(
    r'^(ff02:|fe[89ab][0-9a-f]:)',
    caseSensitive: false,
  ).hasMatch(bare);

  @override
  Future<(Uint8List, String)?> receive(Duration wait) async {
    if (_inbox.isEmpty && !_closed) {
      final waiting = _waiting = Completer<void>();
      final timer = Timer(wait, () {
        if (!waiting.isCompleted) {
          waiting.complete();
        }
      });
      await waiting.future;
      timer.cancel();
      _waiting = null;
    }
    return _inbox.isEmpty ? null : _inbox.removeFirst();
  }

  @override
  Future<void> close() async {
    _closed = true;
    for (final s in _subscriptions) {
      await s.cancel();
    }
    for (final s in _sockets) {
      s.socket.close();
    }
    final waiting = _waiting;
    if (waiting != null && !waiting.isCompleted) {
      waiting.complete();
    }
  }
}
