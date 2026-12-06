// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Canonical JSON (SPEC.md § 2.3): RFC 8785's JSON Canonicalization Scheme.
///
/// No space; an object's members sorted by their names as UTF-16 code units;
/// a string with only what JSON must escape escaped; a number as ECMAScript
/// writes it (`1.0` is `1`, `-0` is `0`, `1e21` is `1e+21`). Sync's merge
/// rule (§ 20.4) compares values by it and a chunk index (§ 22.1) is written
/// in it.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'error.dart';

/// Nesting deeper than this is refused: a document is bounded long before.
const int _depth = 512;

/// A value's canonical JSON as text. [value] is what `jsonDecode` gives: null,
/// a boolean, a number, a string, a list or a map with string keys.
///
/// Throws a [DocumentException] for a value nested too deep, a number JSON
/// cannot hold, or something that is not JSON.
String canonicalJson(Object? value) {
  final out = StringBuffer();
  _write(value, 0, out);
  return out.toString();
}

/// A value's canonical JSON as UTF-8 bytes: what is compared, hashed and served.
Uint8List canonicalBytes(Object? value) =>
    Uint8List.fromList(utf8.encode(canonicalJson(value)));

int _compareUtf16(String a, String b) {
  final x = a.codeUnits, y = b.codeUnits;
  final n = x.length < y.length ? x.length : y.length;
  for (var i = 0; i < n; i++) {
    if (x[i] != y[i]) {
      return x[i] - y[i];
    }
  }
  return x.length - y.length;
}

void _write(Object? value, int depth, StringBuffer out) {
  switch (value) {
    case null:
      out.write('null');
    case bool():
      out.write(value ? 'true' : 'false');
    case String():
      _string(value, out);
    case int():
      out.write(_intNumber(value));
    case double():
      if (!value.isFinite) {
        throw const DocumentException('JSON has no NaN nor infinity', 'value');
      }
      out.write(esNumber(value));
    case List<Object?>():
      if (depth > _depth) {
        throw const DocumentException('nested too deep', 'value');
      }
      out.write('[');
      for (var i = 0; i < value.length; i++) {
        if (i > 0) out.write(',');
        _write(value[i], depth + 1, out);
      }
      out.write(']');
    case Map<Object?, Object?>():
      if (depth > _depth) {
        throw const DocumentException('nested too deep', 'value');
      }
      final names = <String>[];
      for (final key in value.keys) {
        if (key is! String) {
          throw const DocumentException(
            'a member name is not a string',
            'value',
          );
        }
        names.add(key);
      }
      names.sort(_compareUtf16);
      out.write('{');
      for (var i = 0; i < names.length; i++) {
        if (i > 0) out.write(',');
        _string(names[i], out);
        out.write(':');
        _write(value[names[i]], depth + 1, out);
      }
      out.write('}');
    default:
      throw DocumentException('not JSON: ${value.runtimeType}', 'value');
  }
}

// An integer is written as the double ECMAScript would hold: exact up to 2^53
String _intNumber(int value) {
  // On the web, -0.0 is an int too
  if (value == 0) {
    return '0';
  }
  if (value.abs() <= 9007199254740991) {
    return value.toString();
  }
  return esNumber(value.toDouble());
}

void _string(String text, StringBuffer out) {
  out.write('"');
  for (final c in text.codeUnits) {
    switch (c) {
      case 0x22:
        out.write(r'\"');
      case 0x5c:
        out.write(r'\\');
      case 0x08:
        out.write(r'\b');
      case 0x09:
        out.write(r'\t');
      case 0x0a:
        out.write(r'\n');
      case 0x0c:
        out.write(r'\f');
      case 0x0d:
        out.write(r'\r');
      default:
        if (c < 0x20) {
          out.write('\\u${c.toRadixString(16).padLeft(4, '0')}');
        } else {
          out.writeCharCode(c);
        }
    }
  }
  out.write('"');
}

/// A finite number as ECMAScript's `Number::toString` writes it (ECMA-262
/// § 6.1.6.1.20).
String esNumber(double value) {
  if (value == 0) {
    return '0';
  }
  final sign = value < 0 ? '-' : '';
  // The shortest digits that read back as the same number: Dart's own
  // toString, as `ddd.ddd` or `d.ddde+x`; the digits and the exponent are
  // taken out of it.
  final text = value.abs().toString();
  final e = text.indexOf('e');
  final mantissa = e < 0 ? text : text.substring(0, e);
  var exponent = e < 0 ? 0 : int.parse(text.substring(e + 1));
  final dot = mantissa.indexOf('.');
  final whole = dot < 0 ? mantissa : mantissa.substring(0, dot);
  final fraction = dot < 0 ? '' : mantissa.substring(dot + 1);
  var digits = whole + fraction;
  // The decimal point sits after `whole.length + exponent` digits
  var n = whole.length + exponent;
  final lead = digits.length - digits.replaceFirst(RegExp('^0+'), '').length;
  digits = digits.substring(lead);
  n -= lead;
  digits = digits.replaceFirst(RegExp(r'0+$'), '');
  final k = digits.length;
  exponent = n - 1;
  final String body;
  if (k <= n && n <= 21) {
    body = digits + '0' * (n - k);
  } else if (0 < n && n <= 21) {
    body = '${digits.substring(0, n)}.${digits.substring(n)}';
  } else if (-6 < n && n <= 0) {
    body = '0.${'0' * -n}$digits';
  } else {
    final signE = exponent < 0 ? '-' : '+';
    final head = digits.substring(0, 1);
    final tail = digits.substring(1);
    body = tail.isEmpty
        ? '${head}e$signE${exponent.abs()}'
        : '$head.${tail}e$signE${exponent.abs()}';
  }
  return '$sign$body';
}
