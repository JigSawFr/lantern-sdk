// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Sync (SPEC.md § 20): a user's wishes, and what each of their devices has
/// installed, kept by their server.
///
/// This is what a client and a server share: the times of items, the merge
/// rule, the `If-Match` of a write made from the whole collection, and the
/// [SyncState] a client keeps for one profile and one server. The calls are
/// `Client.syncer`'s.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'canonical.dart';
import 'documents.dart';
import 'error.dart';
import 'generated/models.dart' show SyncItem;
import 'json.dart';

/// The collections of this version (SPEC.md § 20.2); a later version may add
/// others, which a reader skips.
const List<String> syncCollections = <String>['wishes', 'installed'];

/// The items of one write at most (SPEC.md § 13).
const int syncWriteLimit = 1000;

/// How long a server keeps a deletion at least (SPEC.md § 20.5), in days.
const int syncTombstoneDays = 30;

const int _millisPerDay = 86400000;

final RegExp _digits = RegExp(r'^[0-9]+$');

int? _number(String text) =>
    text.isNotEmpty && _digits.hasMatch(text) ? int.tryParse(text) : null;

bool _leap(int year) => (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;

int _daysInMonth(int year, int month) => switch (month) {
  2 => _leap(year) ? 29 : 28,
  4 || 6 || 9 || 11 => 30,
  _ => 31,
};

int _floorDiv(int a, int b) {
  final q = a ~/ b;
  return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q;
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
int _daysFromCivil(int year, int month, int day) {
  final y = month <= 2 ? year - 1 : year;
  final era = _floorDiv(y, 400);
  final yoe = y - era * 400;
  final doy = (153 * (month > 2 ? month - 3 : month + 9) + 2) ~/ 5 + day - 1;
  final doe = yoe * 365 + yoe ~/ 4 - yoe ~/ 100 + doy;
  return era * 146097 + doe - 719468;
}

/// The civil date of a day count since 1970-01-01.
(int, int, int) _civilFromDays(int days) {
  final z = days + 719468;
  final era = _floorDiv(z, 146097);
  final doe = z - era * 146097;
  final yoe = (doe - doe ~/ 1460 + doe ~/ 36524 - doe ~/ 146096) ~/ 365;
  final doy = doe - (365 * yoe + yoe ~/ 4 - yoe ~/ 100);
  final mp = (5 * doy + 2) ~/ 153;
  final day = doy - (153 * mp + 2) ~/ 5 + 1;
  final month = mp < 10 ? mp + 3 : mp - 9;
  final year = yoe + era * 400 + (month <= 2 ? 1 : 0);
  return (year, month, day);
}

/// An item's time in milliseconds since the epoch: UTC, to the millisecond at
/// most (`2026-10-30T09:12:03.250Z`, SPEC.md § 20.2). `null` when [text] is
/// not one, or not a date that exists.
int? parseSyncTime(String text) {
  if (!text.endsWith('Z') || text.length < 20) {
    return null;
  }
  final body = text.substring(0, text.length - 1);
  final main = body.substring(0, 19);
  final fraction = body.substring(19);
  if (main.codeUnits.any((c) => c > 0x7f)) {
    return null;
  }
  const layout = <(int, String)>[
    (4, '-'),
    (7, '-'),
    (10, 'T'),
    (13, ':'),
    (16, ':'),
  ];
  for (final (at, sep) in layout) {
    if (main[at] != sep) {
      return null;
    }
  }
  final year = _number(main.substring(0, 4));
  final month = _number(main.substring(5, 7));
  final day = _number(main.substring(8, 10));
  final hour = _number(main.substring(11, 13));
  final minute = _number(main.substring(14, 16));
  final second = _number(main.substring(17, 19));
  if (year == null ||
      month == null ||
      day == null ||
      hour == null ||
      minute == null ||
      second == null) {
    return null;
  }
  var millis = 0;
  if (fraction.isNotEmpty) {
    if (!fraction.startsWith('.')) {
      return null;
    }
    final f = fraction.substring(1);
    if (f.length > 3) {
      return null;
    }
    final n = _number(f);
    if (n == null) {
      return null;
    }
    millis = n * [1000, 100, 10, 1][f.length];
  }
  if (month < 1 ||
      month > 12 ||
      day < 1 ||
      day > _daysInMonth(year, month) ||
      hour > 23 ||
      minute > 59 ||
      second > 59) {
    return null;
  }
  return _daysFromCivil(year, month, day) * _millisPerDay +
      ((hour * 60 + minute) * 60 + second) * 1000 +
      millis;
}

String _pad(int n, int width) => n.toString().padLeft(width, '0');

/// A time as items carry it: `2026-10-30T09:12:03.250Z`.
String formatSyncTime(int millis) {
  final days = _floorDiv(millis, _millisPerDay);
  final rest = millis - days * _millisPerDay;
  final (year, month, day) = _civilFromDays(days);
  final second = rest ~/ 1000;
  final ms = rest % 1000;
  return '${_pad(year, 4)}-${_pad(month, 2)}-${_pad(day, 2)}'
      'T${_pad(second ~/ 3600, 2)}:${_pad(second ~/ 60 % 60, 2)}:'
      '${_pad(second % 60, 2)}.${_pad(ms, 3)}Z';
}

/// What an item of a collection is, by its fields.
extension SyncItemRules on SyncItem {
  /// Whether the item is a deletion.
  bool get isDeleted => deleted == true;
}

/// An item to send: a value at [updated], a time in milliseconds (the
/// device's, corrected by its offset to the server's `Date`, Annex B.9).
SyncItem syncValue(String key, Object? value, int updated) => SyncItem(
  key: key,
  value: value,
  updated: formatSyncTime(updated),
  nulls: value == null ? const <String>{'value'} : const <String>{},
);

/// An item to send that deletes its key at [updated].
SyncItem syncDeletion(String key, int updated) =>
    SyncItem(key: key, deleted: true, updated: formatSyncTime(updated));

/// The `If-Match` of a write made from the whole collection:
/// `"<generation>-<rev>"` (SPEC.md § 20.4).
String ifMatch(String generation, int rev) => '"$generation-$rev"';

/// A wish's key: `<platform>/<title_id>` (SPEC.md § 20.2).
String wishKey(String platform, String titleId) => '$platform/$titleId';

int _timeOf(SyncItem item) =>
    parseSyncTime(item.updated) ??
    (throw const DocumentException(
      'not a UTC time to the millisecond',
      'updated',
    ));

int _compareBytes(Uint8List a, Uint8List b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) {
      return a[i] < b[i] ? -1 : 1;
    }
  }
  return a.length.compareTo(b.length);
}

/// Whether the item [sent] replaces the item a server has (SPEC.md § 20.4);
/// [have] is `null` when nothing is kept. The later `updated` wins; on the
/// same one a deletion wins, and between two values the greater canonical JSON
/// (§ 2.3); the same item again changes nothing.
///
/// Throws a [DocumentException] when the `updated` of the item sent is not a
/// time, or a value cannot be written canonically.
bool syncReplaces(SyncItem? have, SyncItem sent) {
  final sentAt = _timeOf(sent);
  if (have == null) {
    return true;
  }
  final haveAt = parseSyncTime(have.updated);
  if (haveAt == null) {
    return true;
  }
  if (sentAt != haveAt) {
    return sentAt > haveAt;
  }
  final sentDeleted = sent.isDeleted;
  final haveDeleted = have.isDeleted;
  if (sentDeleted || haveDeleted) {
    return sentDeleted && !haveDeleted;
  }
  return _compareBytes(canonicalBytes(sent.value), canonicalBytes(have.value)) >
      0;
}

SyncItem _withUpdated(SyncItem item, String updated) => SyncItem(
  key: item.key,
  value: item.value,
  deleted: item.deleted,
  updated: updated,
  rev: item.rev,
  extra: item.extra,
  nulls: item.nulls,
);

/// The item a server keeps of [have] and [sent] (SPEC.md § 20.4), at its time
/// [now] (milliseconds) with its [skew] (seconds, `auth.skew`): `sent`, its
/// `updated` normalized (to the millisecond, and to the server's time when it
/// is more than [skew] ahead), when it replaces [have]; [have] otherwise. The
/// second value is whether `sent` was kept: it then takes the collection's
/// next `rev`, which is the caller's to give.
///
/// Throws as [syncReplaces].
(SyncItem, bool) syncMerge(SyncItem? have, SyncItem sent, int now, int skew) {
  var at = _timeOf(sent);
  if (at > now + skew * 1000) {
    at = now;
  }
  final normalized = _withUpdated(sent, formatSyncTime(at));
  if (syncReplaces(have, normalized)) {
    return (normalized, true);
  }
  return (have ?? normalized, false);
}

/// What one console profile agreed to sync with one server (SPEC.md § 20.1),
/// and what it last read: the collections by name, each given on its own, the
/// generation and the revisions.
///
/// The application asks its user, then calls [agree]; nothing of sync goes
/// before. It is a document of its own `schema`, kept by the application (a
/// file): read it with [SyncState.read], which keeps what it does not know, so
/// that a state written back loses nothing.
final class SyncState {
  /// The version of this document.
  int schemaVersion;

  /// The server, by its `uid`.
  String server;

  /// The console profile.
  String profile;

  /// The collections the user agreed to sync, by name.
  final List<String> consent;

  /// The generation last read; `null` when none was.
  String? generation;

  /// The revision of each collection last read.
  final Map<String, int> revs;

  /// The fields this version does not know, kept (SPEC.md § 3.2).
  final Map<String, Object?> extra;

  SyncState._(
    this.schemaVersion,
    this.server,
    this.profile,
    this.consent,
    this.generation,
    this.revs,
    this.extra,
  );

  /// A state of no consent: sync off, for a server (its `uid`) and a profile.
  factory SyncState.off(String server, String profile) => SyncState._(
    schema,
    server,
    profile,
    <String>[],
    null,
    <String, int>{},
    <String, Object?>{},
  );

  static const Set<String> _keys = <String>{
    'schema',
    'server',
    'profile',
    'consent',
    'generation',
    'revs',
  };

  /// A state from its JSON document.
  factory SyncState.fromJson(Object? data, [String where = 'sync state']) {
    final o = asObject(data, where);
    return SyncState._(
      req<int>(o, 'schema', where, asInt),
      req<String>(o, 'server', where, asString),
      req<String>(o, 'profile', where, asString),
      req<List<String>>(
        o,
        'consent',
        where,
        (v, w) => asList<String>(v, w, asString),
      ),
      opt<String?>(
        o,
        'generation',
        where,
        (v, w) => asNullable<String>(v, w, asString),
      ),
      req<Map<String, int>>(
        o,
        'revs',
        where,
        (v, w) => asMap<int>(v, w, asInt),
      ),
      extras(o, _keys),
    );
  }

  /// Reads a state as kept, by the schema rule (SPEC.md § 3.2): `null` when
  /// the bytes are absent, of a newer schema, or not a state, so that the
  /// application asks its user again; the stored bytes are never to be
  /// written over.
  static SyncState? read(List<int>? raw) {
    if (raw == null || raw.isEmpty) {
      return null;
    }
    try {
      return parseDocument<SyncState>(raw, SyncState.fromJson);
    } on LanternException {
      return null;
    }
  }

  /// The state as a JSON document.
  Map<String, Object?> toJson() => <String, Object?>{
    ...extra,
    'schema': schemaVersion,
    'server': server,
    'profile': profile,
    'consent': List<String>.of(consent),
    'generation': generation,
    'revs': Map<String, int>.of(revs),
  };

  /// The state as bytes to keep.
  Uint8List toBytes() => Uint8List.fromList(utf8.encode(jsonEncode(toJson())));

  /// Whether the user agreed to sync a collection, by name.
  bool allows(String collection) => consent.contains(collection);

  /// Records the user's consent to sync a collection (SPEC.md § 20.1).
  void agree(String collection) {
    if (!allows(collection)) {
      consent.add(collection);
    }
  }

  /// Turns sync off (L-20.1-3): no consent, nothing read. Whether to delete
  /// what the server keeps is the user's to say (`Syncer.delete`).
  void turnOff() {
    consent.clear();
    generation = null;
    revs.clear();
  }
}
