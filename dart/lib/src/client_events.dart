// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

const String _eventStream = 'text/event-stream';

/// How a stream is opened.
final class EventsOptions {
  /// Where to resume: an event id, or a token of `changes` (what was missed in
  /// between comes first); the present when absent.
  final String? since;

  /// The platform whose events are wanted (`?platform=`).
  final String? platform;

  /// Whether to connect again after a cut (and wait out a `429` or a server's
  /// failure). On by default.
  final bool reconnect;

  /// How to wait before connecting again; a timer by default (one that a
  /// closed stream cancels).
  final Future<void> Function(Duration wait)? sleep;

  /// Options of a stream.
  const EventsOptions({
    this.since,
    this.platform,
    this.reconnect = true,
    this.sleep,
  });
}

/// The events of a server, as [Client.events] opens them (SPEC.md § 18.1): a
/// stream that connects again by itself after a cut (waiting the server's
/// `retry`, resuming with `Last-Event-ID`) and ends only when it is [close]d,
/// or at a cut with `reconnect` off. Hold one per server at most (L-18.4-3).
///
/// Nothing is sent until [events] is listened to. An error the exchange cannot
/// mend (a refused token, a document that breaks a bound of § 13, a key that
/// is not the pinned one) is given on the stream, which then ends; a `410`
/// is given too, and the stream goes on from now (§ 18.1).
final class EventStream {
  final Client _client;
  final EventsOptions _options;
  final Backoff _backoff = Backoff();
  late final StreamController<ServerEvent> _controller;
  final Completer<void> _closing = Completer<void>();
  SseParser _parser = SseParser();
  String? _lastId;
  int _retry = defaultRetry;
  double _wait = 0;
  bool _closed = false;
  bool _started = false;
  StreamSubscription<List<int>>? _body;
  Timer? _silence;
  Timer? _sleeper;

  EventStream._(this._client, this._options) : _lastId = _options.since {
    _controller = StreamController<ServerEvent>(
      onListen: _start,
      onPause: () => _body?.pause(),
      onResume: () => _body?.resume(),
      onCancel: close,
    );
  }

  /// The events, in order: a single-subscription stream.
  Stream<ServerEvent> get events => _controller.stream;

  /// Where the stream would resume: the last event id it read.
  String? get lastId => _lastId;

  /// The milliseconds the server asks a client to wait before it connects
  /// again.
  int get retry => _retry;

  /// Whether the stream ended.
  bool get closed => _closed;

  /// Ends the stream: the connection is dropped and [events] is done.
  Future<void> close() async {
    if (_closed) {
      return;
    }
    _closed = true;
    _silence?.cancel();
    _sleeper?.cancel();
    if (!_closing.isCompleted) {
      _closing.complete();
    }
    final body = _body;
    _body = null;
    if (body != null) {
      await body.cancel().then<void>((_) {}, onError: (Object _) {});
    }
    if (!_controller.isClosed) {
      await _controller.close();
    }
  }

  void _start() {
    if (_started) {
      return;
    }
    _started = true;
    unawaited(_run());
  }

  void _emit(Object error) {
    if (!_closed && !_controller.isClosed) {
      _controller.addError(error);
    }
  }

  double _jitter() {
    final byte = Uint8List(1);
    _client._options.entropy(byte);
    return byte[0] / 255.0;
  }

  Future<void> _pause(double seconds) async {
    final wait = Duration(microseconds: (seconds * 1e6).round());
    final custom = _options.sleep;
    if (custom != null) {
      await custom(wait);
      return;
    }
    final done = Completer<void>();
    _sleeper = Timer(wait, done.complete);
    await Future.any<void>([done.future, _closing.future]);
    _sleeper?.cancel();
  }

  Future<void> _run() async {
    try {
      while (!_closed) {
        if (_wait > 0) {
          final seconds = _wait;
          _wait = 0;
          await _pause(seconds);
          if (_closed) {
            break;
          }
        }
        final response = await _connect();
        if (response == null) {
          continue;
        }
        await _read(response);
      }
    } on LanternException catch (error) {
      _emit(error);
    } on Object catch (error) {
      _emit(TransportException('events: the stream failed: $error'));
    } finally {
      await close();
    }
  }

  /// The connection ended: wait before the next, the server's retry at least,
  /// more while it fails.
  void _dropped() {
    _parser = SseParser();
    final next = _backoff.next(_retry, _jitter());
    _wait = _wait > next ? _wait : next;
  }

  void _refused(ProblemKind kind, int? retryAfter) {
    if (kind == ProblemKind.gone) {
      _lastId = null; // the next connection starts from now (§ 18.1)
    }
    final next = _backoff.next(_retry, _jitter());
    final after = (retryAfter ?? 0).toDouble();
    _wait = next > after ? next : after;
  }

  static bool _waitsOn(ProblemException error) =>
      error.kind == ProblemKind.slowDown || error.status >= 500;

  /// Opens a connection: its answer, or `null` when the next try is to wait
  /// for.
  Future<Response?> _connect() async {
    final client = _client;
    if (client._hello == null) {
      await client.handshake();
    }
    final heartbeat = client._hello?.limits?.heartbeat;
    final timeout = Duration(
      milliseconds: (readTimeout(heartbeat) * 1000).round(),
    );
    final call = _Call('events', '/events')
      ..query = Client._platformQuery(_options.platform)
      ..headers.add(('Accept', _eventStream))
      ..headers.add(('Cache-Control', 'no-store'));
    final since = _lastId;
    if (since != null) {
      _checkToken(since);
      call.headers.add(('Last-Event-ID', since));
    }
    final url = await client._callUrl(call);
    for (var attempt = 0; attempt < 2; attempt++) {
      final request = await client._prepare(call, url);
      final Response response;
      try {
        response = await client.transport.send(request, timeout: timeout);
      } on TransportException {
        _dropped();
        if (!_options.reconnect) {
          rethrow;
        }
        return null;
      }
      client._lastSpki = response.spki;
      final signed = request.headers.contains('Signature');
      final headers = response.headers;
      if (response.status == 200) {
        final found = headers['Content-Type'];
        if (mediaType(found) != _eventStream) {
          await client._discard(response);
          throw UnexpectedResponseException(
            'events: Content-Type "${found ?? ''}", not $_eventStream',
            200,
          );
        }
        client._note('events', headers);
        return response;
      }
      Uint8List body;
      try {
        body = await readBody(response.body, _errorBody, 'events');
      } on LanternException {
        body = Uint8List(0);
      }
      final error = Client._error('events', response.status, headers, body);
      if (attempt == 0 && signed && error is ProblemException) {
        final retry = switch (error.kind) {
          ProblemKind.signatureExpired => client._adjustClock(headers),
          ProblemKind.signatureReplayed => true,
          _ => false,
        };
        if (retry) {
          continue;
        }
      }
      if (error is ProblemException) {
        final gone = error.kind == ProblemKind.gone;
        if (gone || (_options.reconnect && _waitsOn(error))) {
          _refused(error.kind, error.retryAfter);
          if (!gone) {
            return null;
          }
          _emit(error); // the stream goes on, from now
          return null;
        }
      }
      throw error;
    }
    throw const DocumentException('events: the request could not be signed');
  }

  /// Reads the events of a chunk; whether the stream asked to be left
  /// (`shutdown`).
  bool _take(List<int> chunk) {
    var leave = false;
    final raws = _parser.feed(chunk);
    for (final raw in raws) {
      final ms = _parser.retry;
      if (ms != null) {
        _retry = ms;
      }
      final id = _parser.lastId;
      if (id != null) {
        _lastId = id;
      }
      final event = readEvent(raw);
      if (event == null) {
        continue;
      }
      if (event.event == 'ready') {
        _backoff.reset();
      }
      if (event.event == 'shutdown') {
        final seconds = event.data['retry'];
        final after = seconds is int && seconds > 0 ? seconds.toDouble() : 0.0;
        final base = _retry / 1000.0;
        _wait = base > after ? base : after;
        leave = true;
      }
      if (!_closed && !_controller.isClosed) {
        _controller.add(event);
      }
    }
    final ms = _parser.retry;
    if (ms != null) {
      _retry = ms;
    }
    if (_parser.failed) {
      final error = _parser.takeError();
      if (error != null) {
        throw error;
      }
    }
    return leave;
  }

  Future<void> _read(Response response) async {
    final heartbeat = _client._hello?.limits?.heartbeat;
    final silence = Duration(
      milliseconds: (readTimeout(heartbeat) * 1000).round(),
    );
    final done = Completer<Object?>();
    late final StreamSubscription<List<int>> sub;
    void arm() {
      _silence?.cancel();
      _silence = Timer(silence, () {
        if (!done.isCompleted) {
          done.complete(null); // silent for too long: connect again
        }
      });
    }

    arm();
    sub = response.body.listen(
      (chunk) {
        arm();
        try {
          if (_take(chunk) && !done.isCompleted) {
            done.complete(null);
          }
        } on LanternException catch (error) {
          if (!done.isCompleted) {
            done.complete(error);
          }
        }
      },
      onError: (Object error) {
        if (!done.isCompleted) {
          done.complete(
            error is LanternException
                ? error
                : TransportException('events: the connection failed: $error'),
          );
        }
      },
      onDone: () {
        if (!done.isCompleted) {
          done.complete(null);
        }
      },
      cancelOnError: true,
    );
    _body = sub;
    final ended = await Future.any<Object?>([done.future, _closing.future]);
    _silence?.cancel();
    _body = null;
    await sub.cancel().then<void>((_) {}, onError: (Object _) {});
    if (_closed) {
      return;
    }
    if (ended is DocumentException) {
      throw ended; // a bound of § 13 broke: the stream is refused
    }
    _dropped();
    if (ended is LanternException) {
      if (!_options.reconnect) {
        throw ended;
      }
      return;
    }
    if (!_options.reconnect) {
      await close();
    }
  }
}

void _checkToken(String since) {
  if (since.isEmpty ||
      utf8Length(since) > 1024 ||
      since.runes.any((c) => c < 0x20 || (c >= 0x7f && c < 0xa0))) {
    throw const DocumentException('not a token of /v1/changes', 'since');
  }
}

/// The events of a long poll's document, read by the rules of SPEC.md § 18.1:
/// one of a type this library does not know, or of a newer schema, skipped;
/// `ready` and `shutdown` are a stream's alone.
List<ServerEvent> eventsOf(Changes changes) => [
  for (final e in changes.events ?? const <Event>[])
    if (eventOf(e.id, e.event, <String, Object?>{
          ...e.data.extra,
          'schema': e.data.schema,
        })
        case final event?
        when event.event != 'ready' && event.event != 'shutdown')
      event,
];

/// Events (SPEC.md § 18).
extension ClientEvents on Client {
  /// The server's event stream (SPEC.md § 18.1), from `options.since` or from
  /// now. Nothing is sent until the first listener.
  EventStream events([EventsOptions options = const EventsOptions()]) =>
      EventStream._(this, options);

  /// A long poll (SPEC.md § 18.3): the changes and events after [since],
  /// answered as soon as one comes or after [wait] seconds (lowered to the
  /// server's `limits.wait`).
  ///
  /// Throws a [DocumentException] for a [since] that is not a token; any
  /// error of the exchange.
  Future<Changes> waitChanges(
    String since,
    int wait, {
    String? platform,
  }) async {
    _checkToken(since);
    if (_hello == null) {
      await handshake();
    }
    final cap = _hello?.limits?.wait;
    var seconds = wait < 0 ? 0 : wait;
    if (cap != null && cap >= 0 && seconds > cap) {
      seconds = cap;
    }
    final call = _Call('long poll', '/changes')
      ..query = [
        ...Client._platformQuery(platform),
        ('since', since),
        ('wait', '$seconds'),
      ]
      ..timeout = _options.timeout + Duration(seconds: seconds);
    return _document((await _send(call)).body, 'changes', Changes.fromJson);
  }

  /// The events of a long poll, read by the rules of § 18.1 (one of a type
  /// this library does not know, or of a newer schema, is skipped), and the
  /// token to ask again with, at once.
  Future<(List<ServerEvent>, String)> pollEvents(
    String since,
    int wait, {
    String? platform,
  }) async {
    final changes = await waitChanges(since, wait, platform: platform);
    return (eventsOf(changes), changes.since);
  }
}
