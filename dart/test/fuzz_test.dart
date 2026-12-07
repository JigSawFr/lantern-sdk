// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Seeded fuzzing of what reads bytes from a peer: a JSON document and a
// relative path. The same targets as the Go library's Fuzz* tests, without a
// fuzzing engine: a fixed seed and a mutation of known inputs, so a failure
// repeats.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

const _rounds = 4000;
const _jsonSeeds = [
  '{}',
  '[1,2.5,"x",null,true]',
  '{"a":{"b":[{}]}}',
  '{"a":"\u{1F600}"}',
  '9007199254740991',
  r'"\ud800"',
];
const _pathSeeds = [
  'v1/blobs/sha256/ab',
  '../x',
  '/x',
  'a:b',
  'a/../b',
  r'a\b',
  'a?b',
  'a#b',
  '',
  'é/ü',
  'a/./b',
];
const _splices = [
  '{',
  '}',
  '[',
  ']',
  '"',
  r'\u',
  '1e400',
  '-0',
  'ÿ',
  r'\ud800',
  '\n',
  '\u0000',
];

String _mutate(Random rng, String seed) {
  var text = seed;
  for (var n = rng.nextInt(5); n > 0; n--) {
    final at = rng.nextInt(text.length + 1);
    switch (rng.nextInt(4)) {
      case 0:
        text =
            text.substring(0, at) +
            String.fromCharCode(rng.nextInt(256)) +
            (at < text.length ? text.substring(at + 1) : '');
      case 1:
        text =
            text.substring(0, at) +
            String.fromCharCode(rng.nextInt(256)) +
            text.substring(at);
      case 2:
        text =
            text.substring(0, at) +
            text.substring(min(text.length, at + 1 + rng.nextInt(3)));
      default:
        text =
            text.substring(0, at) +
            _splices[rng.nextInt(_splices.length)] +
            text.substring(at);
    }
  }
  return text;
}

bool _forbidden(int c) =>
    c < 0x20 || c == 0x7f || c == 0x5c || c == 0x3f || c == 0x23;

void main() {
  test('loadJson is a document or a DocumentException', () {
    final rng = Random(0x4c414e54);
    for (var i = 0; i < _rounds; i++) {
      final raw = Uint8List.fromList(
        utf8.encode(_mutate(rng, _jsonSeeds[rng.nextInt(_jsonSeeds.length)])),
      );
      final Object? value;
      try {
        value = loadJson(raw, 1 << 20);
      } on DocumentException {
        continue;
      }
      // A loaded value has a canonical form, which loads again and is stable.
      final first = canonicalBytes(value);
      try {
        final again = loadJson(first, 1 << 20);
        expect(canonicalBytes(again), first);
      } on DocumentException catch (e) {
        expect(
          e.toString(),
          matches(RegExp(r'2\*\*53|2\^53')),
          reason: utf8.decode(first),
        );
      }
    }
  });

  test('a number beyond a double is not a document', () {
    for (final text in ['1e400', '-1e400', '{"a":[1e999]}']) {
      expect(
        () => loadJson(Uint8List.fromList(utf8.encode(text)), 1 << 20),
        throwsA(isA<DocumentException>()),
        reason: text,
      );
    }
  });

  test('relativeOk never names another address', () {
    final rng = Random(11);
    final scheme = RegExp(r'^[a-zA-Z][a-zA-Z0-9+.-]*:');
    for (var i = 0; i < _rounds; i++) {
      final path = _mutate(rng, _pathSeeds[rng.nextInt(_pathSeeds.length)]);
      if (!relativeOk(path)) continue;
      expect(path.startsWith('/') || scheme.hasMatch(path), isFalse);
      expect(path.split('/'), isNot(contains('..')), reason: path);
      expect(path.runes.any(_forbidden), isFalse, reason: path);
    }
  });
}
