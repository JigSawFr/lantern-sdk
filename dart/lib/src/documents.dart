// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Reading a document by the `schema` rule (SPEC.md § 3.2): a document of a
/// newer `schema` than the reader knows is absent, not an error, and is never
/// written back; the fields a reader does not know stay on the value it gives,
/// so that a document written back loses none of them.
library;

import 'dart:typed_data';

import 'error.dart';
import 'limits.dart';

/// The `schema` this version of the library writes and reads.
const int schema = 1;

/// A document's `schema`: an integer, 1 or more.
///
/// Throws a [DocumentException] when [data] is not an object with one.
int schemaOf(Object? data, [String location = 'document']) {
  if (data is! Map<Object?, Object?>) {
    throw DocumentException('not an object', location);
  }
  final s = data['schema'];
  final value = s is int
      ? s
      : (s is double && s.isFinite && s == s.truncateToDouble()
            ? s.toInt()
            : null);
  if (value == null || value < 1) {
    throw DocumentException('no integer schema', location);
  }
  return value;
}

/// Whether a document's `schema` is above [known].
bool isNewer(Object? data, int known) => schemaOf(data) > known;

/// [data] read by [from] (a class's `fromJson`), or `null` when its `schema`
/// is newer than [known]: the document is absent (SPEC.md § 3.2).
///
/// Throws a [DocumentException] when it is not a `T`.
T? readDocument<T>(
  Object? data,
  T Function(Object? data, String where) from, {
  int known = schema,
  String location = 'document',
}) {
  if (schemaOf(data, location) > known) {
    return null;
  }
  try {
    return from(data, location);
  } on FormatException catch (error) {
    final reason = error.message.length > 160
        ? error.message.substring(0, 160)
        : error.message;
    throw DocumentException(reason, location);
  }
}

/// A JSON document's bytes read by [from] within SPEC.md § 13's limits; `null`
/// for a newer `schema`.
T? parseDocument<T>(
  List<int> raw,
  T Function(Object? data, String where) from, {
  int known = schema,
  String location = 'document',
}) => readDocument(
  loadJson(Uint8List.fromList(raw), jsonDocument, location),
  from,
  known: known,
  location: location,
);

/// The scheme of end-to-end encrypted save backups (SPEC.md § 9.4), named in a
/// save's `encryption` and in `Lantern-Save-Encryption`.
const String e2eScheme = 'lantern-save-e2e-1';
