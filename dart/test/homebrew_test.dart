// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Homebrew (SPEC.md § 8): the paths and manifests, the bytes an author signs,
// the key a client pins, where a package writes, and the vectors the other
// languages read.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Map<String, Object?> vectors(String name) {
  final file = File('../spec/vectors/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return map(jsonDecode(file.readAsStringSync()));
}

List<Object?> list(Object? v) => v! as List<Object?>;
Map<String, Object?> map(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();

Package package({
  String format = 'nro',
  String? path,
  List<ManifestEntry>? manifest,
  String? manifestSha256,
  int size = 10,
  String sha256 =
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
}) => Package(
  format: format,
  file: '/api/lantern/v1/files/f_x',
  size: size,
  sha256: sha256,
  manifestSha256:
      manifestSha256 ??
      manifestDigest(manifest ?? [if (path != null) _one(path, size, sha256)]),
  path: path,
  manifest: manifest,
);

ManifestEntry _one(String path, int size, String sha256) =>
    ManifestEntry(path: path, size: size, sha256: sha256);

Homebrew entry(Package p, {String platform = 'switch', String? key}) =>
    Homebrew(
      id: 'org.example.paperlamp',
      platform: platform,
      name: 'Paper lamp',
      version: '1.0.0',
      build: 100,
      package: p,
    );

void main() {
  test('path vectors', () {
    for (final c in list(vectors('paths')['paths']).map(map)) {
      final path = c['path']! as String;
      expect(
        pathProblem(path) == null,
        c['accepted'],
        reason: '${c['why']}: ${jsonEncode(path)}',
      );
      if (c['accepted'] == false) {
        expect(() => checkPath(path), throwsA(isA<DocumentException>()));
      }
    }
    for (final c in list(vectors('paths')['manifests']).map(map)) {
      final manifest = [
        for (final e in list(c['manifest'])) ManifestEntry.fromJson(e),
      ];
      expect(
        () => checkManifest(manifest),
        c['accepted'] == true
            ? returnsNormally
            : throwsA(isA<DocumentException>()),
        reason: '${c['why']}',
      );
    }
  });

  test('two paths that differ by case, or by a decomposed letter', () {
    ManifestEntry at(String path) => _one(
      path,
      1,
      '1111111111111111111111111111111111111111111111111111111111111111',
    );
    void refused(String a, String b) => expect(
      () => checkManifest([at(a), at(b)]),
      throwsA(isA<DocumentException>()),
      reason: '$a $b',
    );
    refused('/switch/x/Straße.txt', '/switch/x/STRASSE.txt');
    refused('/switch/x/é.txt', '/switch/x/é.txt');
    refused('/switch/x/É.txt', '/switch/x/é.txt');
    checkManifest([at('/switch/x/a.txt'), at('/switch/x/b.txt')]);
  });

  test('manifest vectors: canonical form and digest', () {
    final file = vectors('homebrew-signatures');
    for (final c in list(file['manifests']).map(map)) {
      final manifest = [
        for (final e in list(c['manifest'])) ManifestEntry.fromJson(e),
      ];
      expect(manifestCanonical(manifest), c['canonical']);
      expect(manifestDigest(manifest), c['manifest_sha256']);
    }
  });

  test('signature vectors', () async {
    final file = vectors('homebrew-signatures');
    for (final c in list(file['signed']).map(map)) {
      final e = map(c['entry']);
      final p = map(e['package']);
      final built = Homebrew(
        id: e['id']! as String,
        platform: e['platform']! as String,
        name: 'Fictional',
        version: '1',
        build: e['build']! as int,
        package: Package(
          format: 'nro',
          file: '/f',
          size: 1,
          sha256: p['sha256']! as String,
          manifestSha256: p['manifest_sha256']! as String,
        ),
      );
      expect(signedBytes(built, built.package), c['signed_bytes']);
      final signature = Signature.fromJson(c['signature']);
      expect(
        await signatureOk(built, built.package, signature),
        c['verifies'],
        reason: '${e['id']}',
      );
      final key = fromBase64(signature.publicKey)!;
      expect(shortKeyFingerprint(key), c['key_short_fingerprint']);
    }
  });

  test('a package is checked: manifest digest, then signature', () async {
    final manifest = [
      _one(
        '/switch/org.example.paperlamp/paperlamp.nro',
        10,
        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      ),
    ];
    final good = package(manifest: manifest, format: 'zip');
    await checkPackage(entry(good), good);
    final lying = package(
      manifest: manifest,
      format: 'zip',
      manifestSha256: '00' * 32,
    );
    await expectLater(
      checkPackage(entry(lying), lying),
      throwsA(isA<IntegrityException>()),
    );
    final badHash = package(path: '/switch/x.nro', sha256: 'zz');
    await expectLater(
      checkPackage(entry(badHash), badHash),
      throwsA(isA<DocumentException>()),
    );
  });

  test(
    'a package of the entry is signed by the entry\'s key, or by none',
    () async {
      final file = vectors('homebrew-signatures');
      final c = map(list(file['signed']).first);
      final e = map(c['entry']);
      final p = map(e['package']);
      final signature = Signature.fromJson(c['signature']);
      final own = Package(
        format: 'nro',
        file: '/f',
        size: 1,
        sha256: p['sha256']! as String,
        manifestSha256: p['manifest_sha256']! as String,
      );
      final signed = Homebrew(
        id: e['id']! as String,
        platform: e['platform']! as String,
        name: 'Fictional',
        version: '1',
        build: e['build']! as int,
        package: own,
        signature: signature,
      );
      // The entry's own package: the entry's signature verifies it (its
      // manifest is not given, so only the signature is checked).
      await checkPackage(signed, signed.package);
      // Another package of the entry, unsigned: refused, the entry is signed.
      final other = Package(
        format: 'nro',
        file: '/g',
        size: 1,
        sha256: p['sha256']! as String,
        manifestSha256: p['manifest_sha256']! as String,
        arch: const ['arm64'],
      );
      await expectLater(
        checkPackage(signed, other),
        throwsA(isA<IntegrityException>()),
      );
      // Another package signed by another key: refused.
      final forged = Package(
        format: 'nro',
        file: '/g',
        size: 1,
        sha256: p['sha256']! as String,
        manifestSha256: p['manifest_sha256']! as String,
        signature: Signature(
          alg: 'ed25519',
          publicKey: toBase64(List<int>.filled(32, 9)),
          value: signature.value,
        ),
      );
      await expectLater(
        checkPackage(signed, forged),
        throwsA(isA<IntegrityException>()),
      );
    },
  );

  test('pinning: first, same, changed', () {
    final key = toBase64(List<int>.generate(32, (i) => i));
    final other = toBase64(List<int>.generate(32, (i) => i + 1));
    expect(checkAuthorPin(installed: false, offered: key), isA<PinFirst>());
    expect(
      checkAuthorPin(installed: true, pinned: key, offered: key),
      isA<PinSame>(),
    );
    expect(checkAuthorPin(installed: true), isA<PinSame>());
    final changed = checkAuthorPin(
      installed: true,
      pinned: key,
      offered: other,
    );
    expect(changed, isA<PinChanged>());
    changed as PinChanged;
    expect(changed.pinned, shortKeyFingerprint(fromBase64(key)!));
    expect(changed.offered, shortKeyFingerprint(fromBase64(other)!));
    final dropped = checkAuthorPin(installed: true, pinned: key);
    expect((dropped as PinChanged).offered, isNull);
    final added = checkAuthorPin(installed: true, offered: key);
    expect((added as PinChanged).pinned, isNull);
  });

  test('where a package writes, by the roots of its platform', () {
    final lamp = entry(
      package(path: '/switch/org.example.paperlamp/paperlamp.nro'),
    );
    final plan = installPlan(lamp);
    expect(plan.free, ['/switch/org.example.paperlamp/paperlamp.nro']);
    expect(plan.consent, isEmpty);
    final outside = entry(package(path: '/bootloader/hekate_ipl.ini'));
    expect(
      () => installPlan(outside),
      throwsA(isA<RefusedHomebrewException>()),
    );
    final unknown = entry(package(path: '/switch/x.nro'), platform: 'saturn');
    expect(
      () => installPlan(unknown),
      throwsA(isA<RefusedHomebrewException>()),
    );
    final archiveWithout = entry(package(format: 'zip'));
    expect(
      () => installPlan(archiveWithout),
      throwsA(isA<RefusedHomebrewException>()),
    );
    final lying = entry(
      package(
        path: '/switch/org.example.paperlamp/paperlamp.nro',
        manifestSha256: '00' * 32,
      ),
    );
    expect(() => installPlan(lying), throwsA(isA<RefusedHomebrewException>()));
  });

  test('the packages a device of an architecture may take', () {
    final arm = package(format: 'zip', manifest: const []);
    final a = Package(
      format: 'zip',
      file: '/a',
      size: 1,
      sha256: arm.sha256,
      manifestSha256: arm.manifestSha256,
      arch: const ['arm64'],
      manifest: const [],
    );
    final b = Package(
      format: 'zip',
      file: '/b',
      size: 1,
      sha256: arm.sha256,
      manifestSha256: arm.manifestSha256,
      arch: const ['x86_64'],
      manifest: const [],
    );
    final e = Homebrew(
      id: 'org.example.paperlamp',
      platform: 'linux',
      name: 'x',
      version: '1',
      build: 1,
      package: a,
      packages: [b],
    );
    expect(packagesFor(e, 'arm64').map((p) => p.file), ['/a']);
    expect(packagesFor(e, 'x86_64').map((p) => p.file), ['/b']);
    expect(packagesFor(e, 'riscv64'), isEmpty);
  });
}
