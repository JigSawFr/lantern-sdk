// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Events (SPEC.md § 18): what a server pushes as it happens, read from its
/// Server-Sent Events stream or from a long poll, without any input or output
/// here.
///
/// [SseParser] reads a stream's bytes as they arrive (the WHATWG HTML
/// standard's rules: lines ending in CR, LF or CRLF, the fields `id`, `event`,
/// `data` and `retry`, comments), within bounds: a line, and an event's data,
/// of a few KiB at most (§ 13: an event's `data` is 4 KiB at most), so that a
/// server cannot make a client hold more. [readEvent] then applies the rules
/// of § 18.1: `data` is one JSON document with its `schema`; an event a reader
/// does not know, or of a newer schema, is skipped (L-18.1-5).
///
/// The client's stream (`Client.events`) resumes with `Last-Event-ID`, waits
/// the server's `retry` before connecting again, backs off while connecting
/// fails (L-18.1-9, Annex B.2) and connects again after twice
/// `limits.heartbeat` of silence.
library;

import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'documents.dart' show schema;
import 'error.dart';
import 'limits.dart' show loadJson;

/// The events of this version (SPEC.md § 18.2); a later one may add others,
/// which a reader skips.
const List<String> knownEvents = <String>[
  'ready',
  'library',
  'request',
  'pairing',
  'save',
  'sync',
  'shutdown',
];

/// An event's `data` (SPEC.md § 13), in bytes.
const int eventDataLimit = 4096;

/// A line of the stream, in bytes.
const int eventLineLimit = eventDataLimit + 64;

/// The wait before connecting again when the server gave no `retry`, in
/// milliseconds.
const int defaultRetry = 5000;

/// The longest wait between two attempts to connect (Annex B.2), in seconds.
const double backoffLimit = 300;

/// An event as the stream gave it: its type (`message` when none), its data's
/// text, and the last event id the stream set.
final class RawEvent {
  /// The type.
  final String event;

  /// The data, its lines joined with a line feed.
  final String data;

  /// The last event id the stream set (`null` when it set none).
  final String? id;

  /// A raw event.
  const RawEvent(this.event, this.data, this.id);

  @override
  bool operator ==(Object other) =>
      other is RawEvent &&
      other.event == event &&
      other.data == data &&
      other.id == id;

  @override
  int get hashCode => Object.hash(event, data, id);

  @override
  String toString() => 'RawEvent($event, $id)';
}

/// An event of SPEC.md § 18.2.
final class ServerEvent {
  /// A token of `/v1/changes` to resume from.
  final String? id;

  /// `ready`, `library`, `request`, `pairing`, `save`, `sync` or `shutdown`.
  final String event;

  /// The document, with its `schema`; the fields this version does not know
  /// are kept.
  final Map<String, Object?> data;

  /// An event.
  const ServerEvent(this.id, this.event, this.data);

  @override
  String toString() => 'ServerEvent($event, $id)';
}

/// A Server-Sent Events stream, read as its bytes arrive.
final class SseParser {
  final int _lineLimit;
  final int _dataLimit;
  int? _retry;
  String? _lastId;
  int _seen = 0;
  DocumentException? _error;
  final BytesBuilder _buffer = BytesBuilder(copy: false);
  bool _cr = false;
  bool _first = true;
  String _event = '';
  final List<String> _data = <String>[];
  int _size = 0;

  /// A parser with the bounds of § 13, or with other bounds, in bytes.
  SseParser({int lineLimit = eventLineLimit, int dataLimit = eventDataLimit})
    : _lineLimit = lineLimit,
      _dataLimit = dataLimit;

  /// The last reconnection time the stream gave, in milliseconds.
  int? get retry => _retry;

  /// The last event id the stream set.
  String? get lastId => _lastId;

  /// The lines read, comments, heartbeats and blank lines included, so that a
  /// reader knows the stream is alive.
  int get seen => _seen;

  /// Whether a bound was broken: the stream is then refused.
  bool get failed => _error != null;

  /// The error a bound broke, once: kept until taken.
  DocumentException? takeError() {
    final error = _error;
    _error = null;
    return error;
  }

  /// The events [chunk] completes.
  ///
  /// Throws a [DocumentException] beyond the bounds, or for a line that is
  /// not UTF-8. The events completed before such a line are given first: the
  /// error is then thrown by the next call, and by every later one (a refused
  /// stream stays refused).
  List<RawEvent> feed(List<int> chunk) {
    final kept = _error;
    if (kept != null) {
      throw kept;
    }
    final out = <RawEvent>[];
    for (final byte in chunk) {
      if (_cr) {
        _cr = false;
        if (byte == 0x0a) {
          continue; // CRLF: the CR ended the line already
        }
      }
      if (byte == 0x0a || byte == 0x0d) {
        _cr = byte == 0x0d;
        final line = _buffer.takeBytes();
        try {
          final event = _line(line);
          if (event != null) {
            out.add(event);
          }
        } on DocumentException catch (error) {
          return _broken(error, out);
        }
        continue;
      }
      _buffer.addByte(byte);
      if (_buffer.length > _lineLimit) {
        return _broken(
          DocumentException(
            'a line of the event stream above $_lineLimit bytes',
            'events',
          ),
          out,
        );
      }
    }
    return out;
  }

  List<RawEvent> _broken(DocumentException error, List<RawEvent> out) {
    _buffer.clear();
    if (out.isEmpty) {
      _error = error;
      throw error;
    }
    _error = error;
    return out;
  }

  RawEvent? _line(Uint8List raw) {
    _seen++;
    var bytes = raw;
    if (_first) {
      _first = false;
      if (bytes.length >= 3 &&
          bytes[0] == 0xef &&
          bytes[1] == 0xbb &&
          bytes[2] == 0xbf) {
        bytes = Uint8List.sublistView(bytes, 3);
      }
    }
    final String line;
    try {
      line = const Utf8Decoder().convert(bytes);
    } on FormatException {
      throw const DocumentException(
        'a line of the event stream that is not UTF-8',
        'events',
      );
    }
    if (line.isEmpty) {
      return _dispatch();
    }
    if (line.startsWith(':')) {
      return null;
    }
    final colon = line.indexOf(':');
    final String name;
    var value = '';
    if (colon < 0) {
      name = line;
    } else {
      name = line.substring(0, colon);
      value = line.substring(colon + 1);
      if (value.startsWith(' ')) {
        value = value.substring(1);
      }
    }
    switch (name) {
      case 'event':
        _event = value;
      case 'data':
        _size += utf8.encode(value).length + 1;
        if (_size > _dataLimit + 1) {
          throw DocumentException(
            "an event's data above $_dataLimit bytes",
            'events',
          );
        }
        _data.add(value);
      case 'id':
        if (!value.contains('\u0000')) {
          _lastId = value.isEmpty ? null : value;
        }
      case 'retry':
        if (value.isNotEmpty && RegExp(r'^[0-9]+$').hasMatch(value)) {
          final ms = int.tryParse(value);
          if (ms != null) {
            _retry = ms;
          }
        }
    }
    return null;
  }

  RawEvent? _dispatch() {
    final data = List<String>.of(_data);
    final name = _event;
    _data.clear();
    _event = '';
    _size = 0;
    if (data.isEmpty) {
      return null;
    }
    return RawEvent(name.isEmpty ? 'message' : name, data.join('\n'), _lastId);
  }
}

/// An event of SPEC.md § 18 from what the stream gave, or `null` when a reader
/// skips it: a type it does not know, data that is not a JSON document with
/// an integer `schema`, or of a newer schema (L-18.1-5).
ServerEvent? readEvent(RawEvent raw) {
  if (!knownEvents.contains(raw.event)) {
    return null;
  }
  return eventFromBytes(raw.id, raw.event, utf8.encode(raw.data));
}

/// An event read from its id, type and data's bytes; `null` when a reader
/// skips it.
ServerEvent? eventFromBytes(String? id, String event, List<int> data) {
  if (!knownEvents.contains(event)) {
    return null;
  }
  final Object? document;
  try {
    document = loadJson(
      Uint8List.fromList(data),
      eventDataLimit,
      'event $event',
    );
  } on LanternException {
    return null;
  }
  return eventOf(id, event, document);
}

/// An event read from its parts (a stream's, or a long poll's item); `null`
/// when a reader skips it.
ServerEvent? eventOf(String? id, String event, Object? data) {
  if (!knownEvents.contains(event) || data is! Map<Object?, Object?>) {
    return null;
  }
  final found = data['schema'];
  if (found is! int || found < 1 || found > schema) {
    return null;
  }
  return ServerEvent(id, event, <String, Object?>{
    for (final entry in data.entries) '${entry.key}': entry.value,
  });
}

/// The waits between attempts to connect (SPEC.md § 18.1, Annex B.2): the
/// server's `retry` at least, doubled while connecting fails, up to five
/// minutes, with some jitter; back to `retry` once a stream began.
final class Backoff {
  final double _limit;
  int _failures = 0;

  /// A backoff that waits [limit] seconds at most.
  Backoff([double limit = backoffLimit]) : _limit = limit;

  /// The wait before the next attempt, in seconds. [jitter] is a number from 0
  /// to 1 the caller draws (the library draws none itself): it adds up to a
  /// quarter, from the second failure on.
  double next(int retryMs, double jitter) {
    final base = retryMs / 1000.0;
    final factor = math.pow(2, math.min(_failures, 16)).toDouble();
    var wait = math.min(_limit, math.max(base, base * factor));
    _failures++;
    if (_failures > 1) {
      final j = jitter.isNaN ? 0.0 : jitter.clamp(0.0, 1.0);
      wait = math.min(_limit, wait * (1.0 + j / 4.0));
    }
    return math.max(wait, base);
  }

  /// A stream began: the next wait is `retry` again.
  void reset() => _failures = 0;
}

/// How long a stream may stay silent before the client connects again, in
/// seconds: twice `limits.heartbeat` (60 s when the handshake gives none), and
/// a few seconds more for the network.
double readTimeout(int? heartbeat) {
  final seconds = heartbeat != null && heartbeat > 0 ? heartbeat : 60;
  return 2.0 * seconds + 5.0;
}
