// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The limits of SPEC.md § 13, which a client bounds what it reads with and a
/// server stays within, and a JSON reader that keeps to them.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'error.dart';

/// A JSON document, in bytes.
const int jsonDocument = 32 << 20;

/// A JSON document's nesting.
const int depth = 16;

/// A string field, in UTF-8 bytes.
const int stringBytes = 4096;

/// A `name`.
const int nameBytes = 512;

/// A `note`.
const int noteBytes = 120;

/// A `profile`.
const int profileBytes = 64;

/// Items in a page.
const int pageItems = 1000;

/// Titles asked at once.
const int titlesAtOnce = 100;

/// Files in a manifest.
const int manifestFiles = 4096;

/// A path, in bytes.
const int pathBytes = 1024;

/// A path's part, in bytes.
const int pathPartBytes = 255;

/// Packages in a homebrew.
const int packages = 16;

/// Tags on a title.
const int tags = 32;

/// A tag, in bytes.
const int tagBytes = 64;

/// Files a port requires.
const int requiredData = 256;

/// Entries of an `accept` list.
const int accept = 32;

/// A set of cheats, in bytes.
const int cheatSet = 1 << 20;

/// A discovery datagram, in bytes.
const int datagram = 1200;

/// Pages a client follows in one listing before it gives up.
const int pages = 10000;

/// An upload's `chunk_size`, in bytes: the largest chunk SPEC.md § 13 allows
/// anywhere.
const int uploadChunkBytes = 16 << 20;

/// A signature header, in bytes.
const int signatureHeader = 1024;

/// Chunks in a chunk index (SPEC.md § 22.1).
const int chunks = 100000;

/// A chunk index, in bytes (SPEC.md § 22.1).
const int chunkIndex = 8 << 20;

/// The largest integer an I-JSON document holds: what an IEEE double holds
/// exactly (SPEC.md § 2.3).
const int ijsonInteger = 9007199254740991;

/// The string fields whose bound is not [stringBytes], by name.
const Map<String, int> _stringCaps = {
  'name': nameBytes,
  'note': noteBytes,
  'profile': profileBytes,
  // A cheat set's text is the set itself, 1 MiB: the writer checks it and
  // answers 413 (SPEC.md § 13).
  'text': ijsonInteger,
};

const Map<String, int> _listBounds = {
  'items': pageItems,
  'manifest': manifestFiles,
  'packages': packages,
  'tags': tags,
  'accept': accept,
};

/// The length of [text] in UTF-8 bytes.
int utf8Length(String text) {
  var n = 0;
  final units = text.codeUnits;
  for (var i = 0; i < units.length; i++) {
    final c = units[i];
    if (c < 0x80) {
      n += 1;
    } else if (c < 0x800) {
      n += 2;
    } else if (c >= 0xd800 &&
        c <= 0xdbff &&
        i + 1 < units.length &&
        units[i + 1] >= 0xdc00 &&
        units[i + 1] <= 0xdfff) {
      n += 4;
      i++;
    } else {
      n += 3;
    }
  }
  return n;
}

/// Every way [document] (what `jsonDecode` gives) goes beyond SPEC.md § 13
/// (empty when it does not): its depth, its strings (by their key's bound),
/// and the lists the section bounds.
List<String> problems(Object? document) {
  final out = <String>[];
  _walk(document, 1, null, r'$', out);
  return out;
}

void _walk(
  Object? value,
  int level,
  String? key,
  String path,
  List<String> out,
) {
  if (out.length > 20) {
    return;
  }
  switch (value) {
    case List<Object?>() || Map<Object?, Object?>() when level > depth:
      out.add('$path: nested deeper than $depth');
    case List<Object?>():
      final bound = _listBounds[key];
      if (bound != null && value.length > bound) {
        out.add('$path: ${value.length} items, above $bound');
      }
      final inner = key == 'tags' ? 'tag' : key;
      for (var i = 0; i < value.length; i++) {
        _walk(value[i], level + 1, inner, '$path[$i]', out);
      }
    case Map<Object?, Object?>():
      for (final entry in value.entries) {
        final name = '${entry.key}';
        _walk(entry.value, level + 1, name, '$path.$name', out);
      }
      final data = value['requires_data'];
      if (key == 'port' && data is List<Object?>) {
        var count = 0;
        for (final entry in data) {
          final groups = entry is Map<Object?, Object?>
              ? entry['one_of']
              : null;
          if (groups is List<Object?>) {
            for (final group in groups) {
              count += group is List<Object?> ? group.length : 0;
            }
          } else {
            count += 1;
          }
        }
        if (count > requiredData) {
          out.add('$path.requires_data: $count files, above $requiredData');
        }
      }
    case String():
      final cap = key == 'tag' ? tagBytes : (_stringCaps[key] ?? stringBytes);
      final size = utf8Length(value);
      if (size > cap) {
        out.add('$path: $size bytes, above $cap');
      }
    default:
  }
}

/// How deep a JSON text nests, read before it is parsed (so that a hostile
/// depth never reaches the parser).
int jsonDepth(String text) {
  var level = 0, deepest = 0;
  var inString = false, escaped = false;
  for (final c in text.codeUnits) {
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (c == 0x5c) {
        escaped = true;
      } else if (c == 0x22) {
        inString = false;
      }
    } else {
      switch (c) {
        case 0x22:
          inString = true;
        case 0x7b || 0x5b:
          level++;
          if (level > deepest) deepest = level;
        case 0x7d || 0x5d:
          if (level > 0) level--;
      }
    }
  }
  return deepest;
}

const Set<int> _numberChars = {
  0x30,
  0x31,
  0x32,
  0x33,
  0x34,
  0x35,
  0x36,
  0x37,
  0x38,
  0x39,
  0x2e,
  0x65,
  0x45,
  0x2b,
  0x2d,
};

final BigInt _ijsonMax = BigInt.from(ijsonInteger);

bool _isDigit(int c) => c >= 0x30 && c <= 0x39;

/// Why [text] is not I-JSON (RFC 7493; SPEC.md § 2.3): a member name given
/// twice in an object, or an integer beyond 2**53 - 1. `null` when it is.
/// (A lone surrogate is refused by [loadJson].)
String? ijsonProblem(String text) {
  final units = text.codeUnits;
  // One entry per open container: the names seen, for an object
  final stack = <Set<String>?>[];
  var wantName = false;
  var i = 0;
  while (i < units.length) {
    final c = units[i];
    switch (c) {
      case 0x22:
        var j = i + 1;
        while (j < units.length && units[j] != 0x22) {
          j += units[j] == 0x5c ? 2 : 1;
        }
        if (wantName && stack.isNotEmpty && stack.last != null) {
          final literal = text.substring(
            i,
            j + 1 > text.length ? text.length : j + 1,
          );
          final Object? name;
          try {
            name = jsonDecode(literal);
          } on FormatException {
            return null;
          }
          if (name is! String || !stack.last!.add(name)) {
            return 'a member name is given twice';
          }
          wantName = false;
        }
        i = j + 1;
      case 0x7b:
        stack.add(<String>{});
        wantName = true;
        i++;
      case 0x5b:
        stack.add(null);
        wantName = false;
        i++;
      case 0x7d || 0x5d:
        if (stack.isNotEmpty) stack.removeLast();
        wantName = false;
        i++;
      case 0x2c:
        wantName = stack.isNotEmpty && stack.last != null;
        i++;
      default:
        if (c == 0x2d || _isDigit(c)) {
          var j = i + 1;
          while (j < units.length && _numberChars.contains(units[j])) {
            j++;
          }
          final token = text.substring(i, j);
          final digits = token.startsWith('-') ? token.substring(1) : token;
          if (digits.isNotEmpty && digits.codeUnits.every(_isDigit)) {
            final n = BigInt.tryParse(digits);
            if (n == null || n > _ijsonMax) {
              final shown = token.length > 20 ? token.substring(0, 20) : token;
              return 'the integer $shown is beyond 2**53 - 1';
            }
          } else {
            final d = double.tryParse(token);
            if (d == null || d.isInfinite || d.isNaN) {
              final shown = token.length > 20 ? token.substring(0, 20) : token;
              return "the number $shown is beyond a double's range";
            }
          }
          i = j;
        } else {
          i++;
        }
    }
  }
  return null;
}

bool _loneSurrogate(String text) {
  final units = text.codeUnits;
  for (var i = 0; i < units.length; i++) {
    final c = units[i];
    if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 < units.length &&
          units[i + 1] >= 0xdc00 &&
          units[i + 1] <= 0xdfff) {
        i++;
      } else {
        return true;
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

bool _anyLoneSurrogate(Object? value) => switch (value) {
  String() => _loneSurrogate(value),
  List<Object?>() => value.any(_anyLoneSurrogate),
  Map<Object?, Object?>() => value.entries.any(
    (e) => _anyLoneSurrogate(e.key) || _anyLoneSurrogate(e.value),
  ),
  _ => false,
};

/// A JSON document read within SPEC.md § 13: at most [limit] bytes, UTF-8,
/// nested 16 deep at most, I-JSON, its strings within their bounds.
///
/// Throws a [DocumentException] for anything else.
Object? loadJson(Uint8List raw, int limit, [String location = 'document']) {
  if (raw.length > limit) {
    throw DocumentException('${raw.length} bytes, above $limit', location);
  }
  if (raw.length >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf) {
    throw DocumentException('not I-JSON (a byte order mark)', location);
  }
  final String text;
  try {
    text = utf8.decode(raw);
  } on FormatException {
    throw DocumentException('not UTF-8', location);
  }
  if (jsonDepth(text) > depth) {
    throw DocumentException('nested deeper than $depth', location);
  }
  final Object? document;
  try {
    document = jsonDecode(text);
  } on FormatException catch (error) {
    final reason = error.message.length > 80
        ? error.message.substring(0, 80)
        : error.message;
    throw DocumentException('not JSON ($reason)', location);
  }
  final notIJson = ijsonProblem(text);
  if (notIJson != null) {
    throw DocumentException('not I-JSON ($notIJson)', location);
  }
  if (_anyLoneSurrogate(document)) {
    throw DocumentException('not I-JSON (a lone surrogate)', location);
  }
  final found = problems(document);
  if (found.isNotEmpty) {
    throw DocumentException(
      'beyond SPEC.md § 13: ${found.take(3).join('; ')}',
      location,
    );
  }
  return document;
}

/// [text] cut to [limit] UTF-8 bytes, on a character's boundary.
String clip(String text, int limit) {
  if (utf8Length(text) <= limit) {
    return text;
  }
  final out = StringBuffer();
  var used = 0;
  for (final rune in text.runes) {
    final size = rune < 0x80
        ? 1
        : (rune < 0x800 ? 2 : (rune < 0x10000 ? 3 : 4));
    if (used + size > limit) {
      break;
    }
    used += size;
    out.writeCharCode(rune);
  }
  return out.toString();
}

/// [text] without control characters, within [limit] bytes: what a client
/// shows of a server's `detail` or `motd` (SPEC.md § 12).
String printable(String text, int limit) {
  final kept = StringBuffer();
  for (final rune in text.runes) {
    final control = rune < 0x20 || (rune >= 0x7f && rune < 0xa0);
    if (rune == 0x0a || !control) {
      kept.writeCharCode(rune);
    }
  }
  return clip(kept.toString(), limit);
}
