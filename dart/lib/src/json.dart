// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The readers and writers the generated models are made of: what a document
/// holds is checked as it is read, and what it does not know is kept
/// (SPEC.md § 3.2).
library;

/// How a value of type [T] is read from JSON; [where] says where in the
/// document the value is, for the error.
typedef Reader<T> = T Function(Object? value, String where);

/// A JSON object.
typedef JsonObject = Map<String, Object?>;

String _kind(Object? v) => switch (v) {
  null => 'null',
  String() => 'a string',
  bool() => 'a boolean',
  int() || double() => 'a number',
  List<Object?>() => 'an array',
  Map<Object?, Object?>() => 'an object',
  _ => v.runtimeType.toString(),
};

FormatException _wrong(String want, Object? v, String where) =>
    FormatException('$where: expected $want, got ${_kind(v)}');

/// The value as it is: any JSON.
Object? asAny(Object? v, String where) => v;

/// A string.
String asString(Object? v, String where) =>
    v is String ? v : throw _wrong('a string', v, where);

/// A boolean.
bool asBool(Object? v, String where) =>
    v is bool ? v : throw _wrong('a boolean', v, where);

/// An integer. A number with a fraction is refused, as is a number too large
/// for the integers the protocol exchanges (I-JSON, 2^53 - 1).
int asInt(Object? v, String where) {
  if (v is int) {
    return v;
  }
  if (v is double && v.isFinite && v == v.truncateToDouble()) {
    return v.toInt();
  }
  throw _wrong('an integer', v, where);
}

/// An object, with its keys as strings.
JsonObject asObject(Object? v, [String where = 'document']) {
  if (v is Map<Object?, Object?>) {
    final out = <String, Object?>{};
    for (final MapEntry(:key, :value) in v.entries) {
      if (key is! String) {
        throw _wrong('a string key', key, where);
      }
      out[key] = value;
    }
    return out;
  }
  throw _wrong('an object', v, where);
}

/// A list, each item read by [item].
List<T> asList<T>(Object? v, String where, Reader<T> item) {
  if (v is! List<Object?>) {
    throw _wrong('an array', v, where);
  }
  return <T>[for (var i = 0; i < v.length; i++) item(v[i], '$where[$i]')];
}

/// An object whose values are all read by [item].
Map<String, T> asMap<T>(Object? v, String where, Reader<T> item) {
  final o = asObject(v, where);
  return <String, T>{
    for (final e in o.entries) e.key: item(e.value, '$where.${e.key}'),
  };
}

/// `null`, or what [item] reads.
T? asNullable<T>(Object? v, String where, Reader<T> item) =>
    v == null ? null : item(v, where);

/// A field the document must have.
T req<T>(JsonObject o, String key, String where, Reader<T> read) {
  if (!o.containsKey(key)) {
    throw FormatException('$where: the field "$key" is missing');
  }
  return read(o[key], '$where.$key');
}

/// A field the document may leave out: `null` when it does. A field given as
/// `null` is read by [read], which may take it (`asNullable`) or refuse it.
T? opt<T>(JsonObject o, String key, String where, Reader<T?> read) {
  if (!o.containsKey(key)) {
    return null;
  }
  final v = o[key];
  if (v == null) {
    // Read as a nullable; a reader that does not take null refuses it
    return read(null, '$where.$key');
  }
  return read(v, '$where.$key');
}

/// The fields of [o] a class does not know, to write back.
JsonObject extras(JsonObject o, Set<String> known) => <String, Object?>{
  for (final e in o.entries)
    if (!known.contains(e.key)) e.key: e.value,
};

/// Which of [keys] came as `null`.
Set<String> nullKeys(JsonObject o, List<String> keys) => <String>{
  for (final k in keys)
    if (o.containsKey(k) && o[k] == null) k,
};
