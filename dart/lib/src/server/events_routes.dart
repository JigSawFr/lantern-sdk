// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The scopes of which a caller must hold one to read events (SPEC.md § 18.2).
/// The most a stream keeps for a caller that does not read it (SPEC.md § 18.4).
const int _streamQueueMax = 1 << 20;

final Set<String> _eventScopeSet = <String>{...eventScopes.values};

/// Events (SPEC.md § 18): the journal the server writes, the stream
/// (`GET <base>/v1/events`) and the long poll (`GET <base>/v1/changes?wait=`).
extension _EventRoutes on LanternServer {
  int _position() => _lib.journal?.position ?? 0;

  /// What changed in the library (the event `library`); an open request whose
  /// title now has apps is done (SPEC.md § 11).
  Future<void> _libraryChanged(List<LibraryChange> changes) async {
    if (changes.isEmpty) {
      return;
    }
    _hub?.emit('library', const {}, changes: changes, position: _position());
    final store = _requests;
    if (store != null) {
      await _requestsLock.run(() => _settleRequests(store));
    }
  }

  /// A token of `changes` and of events: the journal's position and the
  /// event's place.
  String _token(int seq, int position) => _forms.seal('s', {
    'e': _lib.journal?.epoch ?? '',
    'n': position,
    'h': _hub?.epoch ?? '',
    'v': seq,
  });

  /// The event a stream or a long poll starts after: [since]'s, or now's; 400
  /// for one never given, 410 for one too old.
  int _eventStart(String? since) {
    final hub = _hub!;
    if (since == null) {
      return hub.seq;
    }
    final raw = _forms.open('s', since);
    if (raw is! Map<String, Object?>) {
      throw ServerProblem.badRequest(
        'Unknown event id: one this server never gave.',
      );
    }
    final seq = raw['v'];
    if (seq is! int) {
      throw ServerProblem.badRequest('Unknown event id.');
    }
    if (raw['h'] != hub.epoch || seq < hub.floor) {
      throw ServerProblem.gone(
        'This id is too old: read again, then connect without it.',
      );
    }
    if (seq > hub.seq) {
      throw ServerProblem.badRequest('Unknown event id.');
    }
    return seq;
  }

  /// The events after [after] that [caller] may see (SPEC.md § 18.2), each
  /// with its data for them.
  Future<List<(HubEvent, Map<String, Object?>)>> _visible(
    Caller caller,
    String? platform,
    int after,
  ) async {
    final out = <(HubEvent, Map<String, Object?>)>[];
    _Hider? hider;
    for (final e in _hub!.after(after)) {
      if (e.event == 'shutdown' || e.event == 'ready') {
        continue;
      }
      final scope = e.audience.scope ?? eventScopes[e.event];
      // The event `request` also goes to the scope admin, whoever's request it
      // is (SPEC.md § 11, L-11-6)
      final adminSees = e.event == 'request' && caller.scopes.contains('admin');
      if (scope == null ||
          !(caller.scopes.contains(scope) || adminSees) ||
          caller.state == CallerState.frozen) {
        continue;
      }
      final user = e.audience.user;
      if (user != null && user != caller.name && !adminSees) {
        continue;
      }
      final eventPlatform = e.audience.platform;
      if (platform != null &&
          eventPlatform != null &&
          eventPlatform != platform) {
        continue;
      }
      final titleId = e.audience.titleId;
      if (caller.ratingCap != null &&
          titleId != null &&
          eventPlatform != null) {
        hider ??= await _hider(caller);
        if (hider.hides(eventPlatform, titleId)) {
          continue;
        }
      }
      if (e.event == 'library') {
        final families = <String>{};
        final platforms = <String>{};
        for (final c in e.changes) {
          if (platform != null && c.platform != platform) {
            continue;
          }
          if (caller.ratingCap != null) {
            hider ??= await _hider(caller);
            if (c.titleId != null && hider.hides(c.platform, c.titleId!)) {
              continue;
            }
            if (c.ratings != null && hider.hidesRated(c.ratings)) {
              continue;
            }
          }
          families.add(c.family);
          platforms.add(c.platform);
        }
        if (families.isEmpty) {
          continue;
        }
        out.add((
          e,
          {
            'schema': docs.schema,
            'families': families.toList()..sort(),
            'platforms': platforms.toList()..sort(),
          },
        ));
        continue;
      }
      out.add((e, e.data));
    }
    return out;
  }

  /// Whether a stream's caller may still read events (SPEC.md § 18.1,
  /// L-18.1-8): its token not revoked, its account not frozen nor gone. The
  /// signature was checked when the stream opened: it is not checked again.
  Future<Caller?> _stillAllowed(ServerRequest request) async {
    try {
      final caller = await _caller(request, signed: false);
      _allow(caller, 'events');
      return caller;
    } on ServerProblem {
      return null;
    }
  }

  /// What a caller's event slots are counted against: its token (a hash of
  /// the header) or its address.
  String _slotKey(ServerRequest request) {
    final authorization = request.headers['Authorization'];
    return authorization != null && authorization.isNotEmpty
        ? 't:${sha256Hex(utf8.encode(authorization))}'
        : 'a:${request.remote}';
  }

  /// A slot of `key`, for a stream or a waiting long poll (SPEC.md § 18.4):
  /// 429 beyond `limits.event_streams`. Returns what frees it, which frees it
  /// once whatever the number of calls.
  void Function() _takeSlot(String key, EventOptions options) {
    final held = _openStreams[key] ?? 0;
    if (held >= options.streams) {
      throw ServerProblem.slowDown(
        options.heartbeat < 5 ? options.heartbeat : 5,
        'At most ${options.streams} event streams at once for a token '
        '(SPEC.md § 18.4).',
      );
    }
    _openStreams[key] = held + 1;
    var released = false;
    return () {
      if (released) {
        return;
      }
      released = true;
      final n = (_openStreams[key] ?? 1) - 1;
      if (n <= 0) {
        _openStreams.remove(key);
      } else {
        _openStreams[key] = n;
      }
    };
  }

  /// `GET <base>/v1/events` (SPEC.md § 18.1): the stream.
  Future<ServerReply> _events(ServerRequest request, Caller caller) async {
    final hub = _hub!;
    final options = _eventOptions!;
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final lastId = request.headers['Last-Event-ID']?.trim();
    var last = _eventStart(
      q['since'] ?? (lastId == null || lastId.isEmpty ? null : lastId),
    );
    final release = _takeSlot(_slotKey(request), options);
    final startPosition = _position();
    final stop = Completer<void>();
    final controller = StreamController<List<int>>(
      onCancel: () {
        if (!stop.isCompleted) {
          stop.complete();
        }
        release();
      },
    );
    // What was written and not yet sent: a caller that does not read lets it
    // grow, so past the cap the stream ends and gives its slot back
    var queued = 0;
    void write(String text) {
      if (controller.isClosed) {
        return;
      }
      final bytes = utf8.encode(text);
      if (queued + bytes.length > _streamQueueMax) {
        if (!stop.isCompleted) {
          stop.complete();
        }
        release();
        unawaited(controller.close());
        return;
      }
      queued += bytes.length;
      controller.add(bytes);
    }

    Future<void> run() async {
      var current = caller;
      try {
        write('retry: ${options.retry * 1000}\n\n');
        final at = hub.after(last - 1).where((e) => e.seq == last).toList();
        write(
          sseEvent(
            _token(last, at.isEmpty ? startPosition : at.first.position),
            'ready',
            {'schema': docs.schema},
          ),
        );
        final ends = DateTime.now().add(Duration(seconds: options.lifetime));
        var beat = DateTime.now();
        while (!stop.isCompleted) {
          final top = hub.seq;
          for (final (e, data) in await _visible(current, platform, last)) {
            if (e.seq > top) {
              break;
            }
            write(sseEvent(_token(e.seq, e.position), e.event, data));
            beat = DateTime.now();
          }
          last = top;
          if (hub.stopping) {
            final end = hub
                .after(0)
                .where((e) => e.event == 'shutdown')
                .toList();
            write(
              sseEvent(
                _token(
                  end.isEmpty ? hub.seq : end.last.seq,
                  end.isEmpty ? 0 : end.last.position,
                ),
                'shutdown',
                end.isEmpty
                    ? {'schema': docs.schema, 'retry': 30}
                    : end.last.data,
              ),
            );
            return;
          }
          final still = await _stillAllowed(request);
          if (still == null) {
            return;
          }
          current = still;
          final beating = Duration(seconds: options.heartbeat);
          if (DateTime.now().difference(beat) >= beating) {
            write(': heartbeat\n\n');
            beat = DateTime.now();
          }
          if (!DateTime.now().isBefore(ends)) {
            return;
          }
          final left = beating - DateTime.now().difference(beat);
          await hub.wait(
            left < const Duration(milliseconds: 50)
                ? const Duration(milliseconds: 50)
                : left,
            stop.future,
          );
        }
      } on Object catch (error) {
        if (!stop.isCompleted) {
          _onError?.call(request, error);
        }
      } finally {
        release();
        if (!controller.isClosed) {
          await controller.close();
        }
      }
    }

    unawaited(run());
    final headers = Headers()
      ..set('Content-Type', 'text/event-stream; charset=utf-8')
      ..set('Cache-Control', 'no-store')
      ..set('X-Accel-Buffering', 'no')
      ..set('Vary', 'Authorization, Lantern-Platform');
    return ServerReply(
      200,
      headers,
      LiveBody(
        controller.stream.map((chunk) {
          queued -= chunk.length;
          return chunk;
        }),
      ),
    );
  }

  /// `GET <base>/v1/changes?since=&wait=` (SPEC.md § 18.3): the events after
  /// `since` that the caller may see, as soon as one comes or `wait` ran out.
  Future<ServerReply> _longPoll(
    ServerRequest request,
    Caller caller,
    Map<String, String> q,
    String wait,
  ) async {
    _allow(caller, 'events');
    final hub = _hub!;
    final options = _eventOptions!;
    final since = q['since'];
    if (since == null || !RegExp(r'^\d{1,9}$').hasMatch(wait)) {
      throw ServerProblem.badRequest(
        'wait is a whole number of seconds, from 0, with since '
        '(SPEC.md § 18.3).',
      );
    }
    final platform = _platformOf(request, q, false);
    final start = _eventStart(since);
    final seconds = int.parse(wait);
    final deadline = DateTime.now().add(
      Duration(seconds: seconds < options.wait ? seconds : options.wait),
    );
    var found = <(HubEvent, Map<String, Object?>)>[];
    var top = hub.seq;
    // A waiting poll holds a slot like a stream does, as many as a stream's
    // (SPEC.md § 18.4), counted apart.
    final release = _takeSlot('p:${_slotKey(request)}', options);
    try {
      while (true) {
        top = hub.seq;
        found = [
          for (final f in await _visible(caller, platform, start))
            if (f.$1.seq <= top) f,
        ];
        final left = deadline.difference(DateTime.now());
        if (found.isNotEmpty || left <= Duration.zero || hub.stopping) {
          break;
        }
        await hub.wait(left);
      }
    } finally {
      release();
    }
    var added = <App>[];
    var removed = <String>[];
    final journal = _lib.journal;
    var position = _position();
    if (journal != null && _allows(caller, _scopeOfFamily('changes'))) {
      final opened = _forms.open('s', since);
      final n = opened is Map<String, Object?> ? opened['n'] : null;
      if (opened is Map<String, Object?> &&
          opened['e'] == journal.epoch &&
          n is int &&
          n >= journal.oldest &&
          n <= position) {
        final changes = await journal.appChanges(n, platform);
        final hider = await _hider(caller);
        added = [
          for (final a in changes.added)
            if (a.platform != 'web' && !hider.hides(a.platform, a.titleId))
              _complete(a),
        ];
        removed = changes.removed;
      }
    }
    if (found.isNotEmpty) {
      position = found.last.$1.position;
    }
    final doc = Changes(
      schema: docs.schema,
      added: added,
      removed: removed,
      since: _token(found.isEmpty ? top : found.last.$1.seq, position),
    ).toJson();
    doc['events'] = [
      for (final (e, data) in found)
        {'id': _token(e.seq, e.position), 'event': e.event, 'data': data},
    ];
    final reply = await _jsonReply(request, 200, doc);
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }
}
