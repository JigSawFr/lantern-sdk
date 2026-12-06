// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Events (SPEC.md § 18) on the server's side: the journal of what changed,
/// kept in memory, that the streams and the long polls read. The routes are
/// the server's own (`events_routes.dart`).
library;

import 'dart:async';
import 'dart:convert' show jsonEncode;
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../signatures.dart' show toBase64Url;
import 'library.dart' show LibraryChange;

/// The limits of the events a server offers ([ServerOptions.events]); the
/// defaults are those of SPEC.md § 18.4.
final class EventOptions {
  /// The seconds between two lines on a stream at most
  /// (`limits.heartbeat`, 5 to 60; 15 by default).
  final int heartbeat;

  /// How many streams a token holds at once (`limits.event_streams`, 1 or
  /// more; 2 by default); an anonymous caller, an address.
  final int streams;

  /// The longest wait of a long poll, in seconds (`limits.wait`, 30 to 300; 60
  /// by default).
  final int wait;

  /// How many events are kept: an id older than the last [keep] is gone, 410
  /// (10000 by default).
  final int keep;

  /// How long a stream stays open before the server ends it, in seconds (an
  /// hour by default); a client then connects again with the last id it read.
  final int lifetime;

  /// The seconds a client waits before it connects again, which the stream
  /// says (`retry`, in milliseconds there) and `shutdown` too (5 by default, 1
  /// to 3600).
  final int retry;

  /// The limits, validated by [LanternServer].
  const EventOptions({
    this.heartbeat = 15,
    this.streams = 2,
    this.wait = 60,
    this.keep = 10000,
    this.lifetime = 3600,
    this.retry = 5,
  });

  /// What is wrong with the limits, as (name, rule), or `null`.
  (String, String)? get problem {
    if (heartbeat < 5 || heartbeat > 60) {
      return ('events.heartbeat', '5 to 60 seconds (SPEC.md § 18.4)');
    }
    if (streams < 1) {
      return ('events.streams', '1 or more (SPEC.md § 18.4)');
    }
    if (wait < 30 || wait > 300) {
      return ('events.wait', '30 to 300 seconds (SPEC.md § 18.4)');
    }
    if (keep < 1) {
      return ('events.keep', '1 or more');
    }
    if (lifetime < 1) {
      return ('events.lifetime', '1 second or more');
    }
    if (retry < 1 || retry > 3600) {
      return ('events.retry', '1 to 3600 seconds');
    }
    return null;
  }
}

/// Who may see an event, beside the scope its type asks for.
final class EventAudience {
  /// The scope a caller needs, when not its type's (an event of the
  /// application's own).
  final String? scope;

  /// The account it is for (a request's, a backup's, sync's).
  final String? user;

  /// The platform it is of, when it is of one.
  final String? platform;

  /// A title it is of: hidden from a caller whose rating cap hides it
  /// (SPEC.md § 5.6).
  final String? titleId;

  /// An audience.
  const EventAudience({this.scope, this.user, this.platform, this.titleId});
}

/// The scope each event asks for (SPEC.md § 18.2); `ready` and `shutdown` go
/// to every stream.
const Map<String, String> eventScopes = <String, String>{
  'library': 'library',
  'request': 'requests',
  'save': 'saves',
  'pairing': 'admin',
  'sync': 'sync.read',
};

/// An event as kept: its place in the journal, its type, its data, and who
/// may see it.
final class HubEvent {
  /// Its place.
  final int seq;

  /// Its type.
  final String event;

  /// Its data, with the `schema`.
  final Map<String, Object?> data;

  /// Who may see it.
  final EventAudience audience;

  /// What the library changed, for `library`.
  final List<LibraryChange> changes;

  /// The library journal's position when it was written: its id resumes
  /// `changes` from there.
  final int position;

  /// An event.
  const HubEvent(
    this.seq,
    this.event,
    this.data,
    this.audience,
    this.changes,
    this.position,
  );
}

/// The journal of events, and what streams and long polls wait on.
final class EventHub {
  /// The most events it keeps.
  final int keep;

  /// Changes each time a hub starts: an id of another epoch is too old (410).
  final String epoch;

  int _seq = 0;
  int _floor = 0;
  bool _stopping = false;
  final List<HubEvent> _events = <HubEvent>[];
  final Set<Completer<void>> _waiters = <Completer<void>>{};

  /// A hub that keeps [keep] events. [entropy] draws its epoch.
  EventHub({this.keep = 10000, Entropy entropy = secureEntropy})
    : epoch = _draw(entropy);

  static String _draw(Entropy entropy) {
    final raw = Uint8List(6);
    entropy(raw);
    return toBase64Url(raw);
  }

  /// The place of the last event.
  int get seq => _seq;

  /// The oldest event an id may resume after.
  int get floor => _floor;

  /// Whether the server is stopping.
  bool get stopping => _stopping;

  /// Records an event; its place.
  int emit(
    String event,
    Map<String, Object?> data, {
    EventAudience audience = const EventAudience(),
    List<LibraryChange> changes = const <LibraryChange>[],
    int position = 0,
  }) {
    final seq = ++_seq;
    _events.add(
      HubEvent(seq, event, {'schema': 1, ...data}, audience, changes, position),
    );
    if (_events.length > keep) {
      final dropped = _events.length - keep;
      _floor = _events[dropped - 1].seq;
      _events.removeRange(0, dropped);
    }
    wake();
    return seq;
  }

  /// The events after [seq], in order.
  List<HubEvent> after(int seq) => [
    for (final e in _events)
      if (e.seq > seq) e,
  ];

  /// Wakes every stream and long poll: an event came, or an account changed.
  void wake() {
    final waiters = _waiters.toList();
    _waiters.clear();
    for (final w in waiters) {
      if (!w.isCompleted) {
        w.complete();
      }
    }
  }

  /// Waits until the next wake, [limit] at most, or until [until] completes.
  Future<void> wait(Duration limit, [Future<void>? until]) {
    if (_stopping) {
      return Future<void>.value();
    }
    final done = Completer<void>();
    final timer = Timer(limit.isNegative ? Duration.zero : limit, () {
      if (!done.isCompleted) {
        done.complete();
      }
    });
    _waiters.add(done);
    unawaited(until?.then((_) => wake()));
    return done.future.whenComplete(() {
      timer.cancel();
      _waiters.remove(done);
    });
  }

  /// The server stops: every stream gets `shutdown`, then ends (SPEC.md
  /// § 18.2, L-18.2-2).
  void shutdown(int retry) {
    if (_stopping) {
      return;
    }
    emit('shutdown', {'retry': retry});
    _stopping = true;
    wake();
  }
}

/// One event as the stream writes it: its id, its type and its data on one
/// line.
String sseEvent(String id, String event, Object? data) =>
    'id: $id\nevent: $event\ndata: ${jsonEncode(data)}\n\n';
