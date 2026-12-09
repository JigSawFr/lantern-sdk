// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The specification's test vectors (`spec/vectors/`), the same ones the other
// languages read.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/profiles.dart' as profiles;
import 'package:lantern_protocol/variants.dart';
import 'package:test/test.dart';

Map<String, Object?> vectors(String name) {
  final file = File('../spec/vectors/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return map(jsonDecode(file.readAsStringSync()));
}

List<Object?> list(Object? v) => v! as List<Object?>;
Map<String, Object?> map(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();

void main() {
  test('canonical JSON vectors', () {
    final cases = list(vectors('canonical-json')['cases']);
    expect(cases, isNotEmpty);
    for (final c in cases.map(map)) {
      final canonical = canonicalJson(jsonDecode(c['json']! as String));
      expect(canonical, c['canonical'], reason: '${c['name']}');
      expect(
        sha256Hex(utf8.encode(canonical)),
        c['sha256'],
        reason: '${c['name']}',
      );
    }
  });

  test('SPKI vectors', () {
    final certificates = list(vectors('spki')['certificates']);
    expect(certificates.length, greaterThanOrEqualTo(2));
    for (final c in certificates.map(map)) {
      final fingerprint = spkiSha256Pem(c['pem']! as String);
      expect(fingerprint, c['spki_sha256'], reason: '${c['name']}');
      expect(shortFingerprint(fingerprint), c['short'], reason: '${c['name']}');
    }
  });

  int code(String platform, Object? version) {
    String asText() => version is String ? version : jsonEncode(version);
    switch (platform) {
      case 'switch':
        return profiles.switchVersionCode(asText());
      case 'vita' || 'ps4':
        return profiles.appVerCode(asText());
      case '3ds':
        final n = version is int ? version : -1;
        profiles.n3dsVersionName(n);
        return n;
      default:
        if (version is int) return version;
        throw const DocumentException('not a version');
    }
  }

  test('version code vectors', () {
    final file = vectors('version-codes');
    for (final c in list(file['cases']).map(map)) {
      final platform = c['platform']! as String;
      expect(
        code(platform, c['version']),
        c['version_code'],
        reason: '$platform ${c['version']}',
      );
      if (platform == '3ds') {
        expect(
          profiles.n3dsVersionName(c['version_code']! as int),
          c['version_name'],
        );
      }
    }
    for (final c in list(file['refused']).map(map)) {
      expect(
        () => code(c['platform']! as String, c['version']),
        throwsA(isA<DocumentException>()),
        reason: '${c['why']}',
      );
    }
  });

  test('nup placement vectors', () {
    // [L-A.1-2] [L-A.1-4] Where a nup is written, and in which parts.
    for (final c in list(vectors('nup-placement')['cases']).map(map)) {
      final got = nupFiles(
        c['title']! as String,
        c['app_id']! as String,
        c['version_code']! as int,
        c['size']! as int,
        fat32: c['fat32']! as bool,
      );
      final want = [
        for (final f in list(c['files']).map(map))
          NupFile(f['path']! as String, f['size']! as int),
      ];
      expect(got, want, reason: '${c['name']}');
      expect(got.fold<int>(0, (n, f) => n + f.size), c['size']);
    }
  });

  test('app install vectors', () {
    // The vectors give an app's decisive fields only: the others are filled in
    App appOf(Object? value) =>
        App.fromJson({...map(value), 'sha256': '0' * 64, 'file': 'file'});
    List<String> strings(Object? v) => [for (final s in list(v)) s! as String];
    final file = vectors('app-requires');
    for (final c in list(file['install']).map(map)) {
      final decision = installDecision(
        appOf(c['app']),
        strings(c['formats']),
        strings(c['satisfies']),
        [for (final a in list(c['installed'])) appOf(a)],
      );
      switch (decision) {
        case Install():
          expect(c['decision'], 'install', reason: '${c['name']}');
          expect(c['reasons'], 0, reason: '${c['name']}');
        case Unavailable(:final reasons):
          expect(c['decision'], 'unavailable', reason: '${c['name']}');
          expect(c['reasons'], reasons.length, reason: '${c['name']}');
      }
    }
    final variants = map(file['variants']);
    final apps = [for (final a in list(variants['apps'])) appOf(a)];
    expect(preferVariant(apps)?.id, variants['preferred']);
    expect(preferVariant(const []), isNull);
  });

  test('rating cap vectors', () {
    final file = vectors('rating-caps');
    for (final MapEntry(key: system, value: table) in map(
      file['ages'],
    ).entries) {
      for (final MapEntry(key: rating, value: age) in map(table).entries) {
        expect(ratingAge(system, rating), age, reason: '$system $rating');
      }
    }
    expect(ratingAge('PEGI', 'RP'), isNull);
    expect(ratingAge('Unknown', '12'), isNull);
    for (final c in list(file['cases']).map(map)) {
      final ratings = [for (final r in list(c['ratings'])) Rating.fromJson(r)];
      final cap = RatingCap.fromJson(c['cap']);
      expect(ageOf(ratings, cap), c['age'], reason: '${c['name']}');
      expect(hiddenByCap(ratings, cap), c['hidden'], reason: '${c['name']}');
      expect(hiddenByCap(ratings), isFalse, reason: '${c['name']}');
    }
  });
}
