// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Homebrew (SPEC.md § 8): the paths and manifests a package installs, the
/// digest of a manifest, the bytes an author signs, the key a client pins at
/// the first install of an `id`, and where a package writes (Annex A).
///
/// Nothing here reads a file or the network: the client downloads the package
/// ([Client.download]) and these functions say whether what it holds is what
/// the entry promised.
library;

import 'dart:convert';
import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'bytes.dart';
import 'digest.dart';
import 'error.dart';
import 'generated/models.dart';
import 'limits.dart';
import 'profiles.dart';
import 'signatures.dart';

/// What an author signs with (SPEC.md § 8.4).
const String homebrewPurpose = 'lantern-homebrew-1';

/// Why [path] is not a device path (SPEC.md § 8.2), or `null` when it is one.
String? pathProblem(String path) {
  final shown = jsonEncode(clip(path, 80));
  if (!path.startsWith('/')) {
    return '$shown is not absolute';
  }
  if (utf8Length(path) > pathBytes) {
    return '$shown: above $pathBytes bytes';
  }
  for (final part in path.substring(1).split('/')) {
    if (part.isEmpty || part == '.' || part == '..') {
      return '$shown has an empty, . or .. part';
    }
    if (utf8Length(part) > pathPartBytes) {
      return '$shown has a part above $pathPartBytes bytes';
    }
    for (final c in part.runes) {
      if (c == 0x5c ||
          c == 0x3a ||
          c == 0x22 ||
          c < 0x20 ||
          (c >= 0x7f && c < 0xa0)) {
        return '$shown has a \\, :, " or control character';
      }
    }
  }
  return null;
}

/// Whether [path] is a device path (SPEC.md § 8.2).
///
/// Throws a [DocumentException] saying which rule it breaks.
void checkPath(String path) {
  final problem = pathProblem(path);
  if (problem != null) {
    throw DocumentException(problem, 'path');
  }
}

/// The letters whose default case folding is not their lower-case form.
const Map<String, String> _folds = <String, String>{
  '\u00df': 'ss', // ß
  '\u1e9e': 'ss', // ẞ
  '\u017f': 's', // ſ
  '\u03c2': '\u03c3', // ς
  '\u00b5': '\u03bc', // µ
  '\u0345': '\u03b9', // combining ypogegrammeni
  '\u1fbe': '\u03b9',
  '\u03d0': '\u03b2', // ϐ
  '\u03d1': '\u03b8', // ϑ
  '\u03d5': '\u03c6', // ϕ
  '\u03d6': '\u03c0', // ϖ
  '\u03f0': '\u03ba', // ϰ
  '\u03f1': '\u03c1', // ϱ
  '\u03f5': '\u03b5', // ϵ
  '\u1e9b': '\u1e61', // ẛ
  '\u0149': '\u02bcn', // ŉ
  '\ufb00': 'ff',
  '\ufb01': 'fi',
  '\ufb02': 'fl',
  '\ufb03': 'ffi',
  '\ufb04': 'ffl',
  '\ufb05': 'st',
  '\ufb06': 'st',
};

/// The key two paths are compared by: Unicode's canonical caseless match
/// (NFD, default case folding, NFD; SPEC.md § 2.3).
///
/// Dart has no case folding of its own: the folding here is the lower-case
/// form with the letters in [_folds] (`ß` is `ss`, `ς` is `σ`, the Latin
/// ligatures split) put right, which covers the Latin, Greek and Cyrillic
/// names a homebrew has.
String caselessKey(String text) {
  var folded = unorm.nfd(text).toLowerCase();
  for (final MapEntry(:key, :value) in _folds.entries) {
    folded = folded.replaceAll(key, value);
  }
  return unorm.nfd(folded);
}

/// Whether a manifest breaks § 8.2: a path that is not one, a digest that is
/// not 64 lower-case hex digits, a negative size, or two paths the same when
/// case is ignored.
///
/// Throws a [DocumentException] naming the entry.
void checkManifest(List<ManifestEntry> manifest) {
  final seen = <String>{};
  for (final entry in manifest) {
    checkPath(entry.path);
    if (entry.size < 0) {
      throw const DocumentException('a size is not negative', 'size');
    }
    if (!_lowerHex.hasMatch(entry.sha256)) {
      throw const DocumentException(
        'a sha256 is 64 lower-case hex digits',
        'sha256',
      );
    }
    if (!seen.add(caselessKey(entry.path))) {
      throw const DocumentException(
        'two paths are the same when case is ignored',
        'path',
      );
    }
  }
}

final RegExp _lowerHex = RegExp(r'^[0-9a-f]{64}$');

int _compareBytes(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    final d = a[i] - b[i];
    if (d != 0) {
      return d;
    }
  }
  return a.length - b.length;
}

/// The canonical form of a manifest (SPEC.md § 8.2): the entries sorted by
/// path as UTF-8 bytes, each `{"path","sha256","size"}` in that order, no
/// space.
String manifestCanonical(List<ManifestEntry> manifest) {
  final keyed = [for (final e in manifest) (e, utf8.encode(e.path))]
    ..sort((a, b) => _compareBytes(a.$2, b.$2));
  final out = [
    for (final (e, _) in keyed)
      '{"path":${jsonEncode(e.path)},"sha256":${jsonEncode(e.sha256)},'
          '"size":${e.size}}',
  ];
  return '[${out.join(',')}]';
}

/// `manifest_sha256`: the SHA-256, lower-case hex, of the canonical form.
String manifestDigest(List<ManifestEntry> manifest) =>
    sha256Hex(utf8.encode(manifestCanonical(manifest)));

/// A package's manifest: its own, a single file's (its `path`), or none (the
/// platform's installer installs it).
List<ManifestEntry> manifestOf(Package package) {
  final own = package.manifest;
  if (own != null) {
    return List<ManifestEntry>.of(own);
  }
  final path = package.path;
  if (path != null) {
    return [
      ManifestEntry(path: path, size: package.size, sha256: package.sha256),
    ];
  }
  return <ManifestEntry>[];
}

/// The bytes an author signs for [package] of [entry] (SPEC.md § 8.4).
String signedBytes(Homebrew entry, Package package) =>
    '{"build":${entry.build},"id":${jsonEncode(entry.id)},'
    '"manifest_sha256":${jsonEncode(package.manifestSha256)},'
    '"platform":${jsonEncode(entry.platform)},'
    '"purpose":"$homebrewPurpose","sha256":${jsonEncode(package.sha256)}}';

/// Whether [signature] is the author's over [package] of [entry]: the key and
/// the signature decode, the key is not of small order, `S` is reduced, and
/// the equation holds (SPEC.md § 8.4, `vectors/ed25519-refused.json`).
Future<bool> signatureOk(
  Homebrew entry,
  Package package,
  Signature signature,
) async {
  if (signature.alg != signatureAlg) {
    return false;
  }
  final key = fromBase64(signature.publicKey);
  final value = fromBase64(signature.value);
  if (key == null || value == null) {
    return false;
  }
  return ed25519Verify(key, utf8.encode(signedBytes(entry, package)), value);
}

/// What a client checks before it downloads [package] of [entry] (SPEC.md
/// §§ 8.2, 8.3, 8.4): the manifest follows the rules and has the digest the
/// package says (an archive or a single file; a package the platform installs
/// itself has an empty manifest), and the signature, where there is one,
/// verifies. The signature is the package's own, else the entry's when
/// [package] is the entry's own; a package of `packages` is signed by the
/// entry's key, or by none when the entry has none.
///
/// Throws a [DocumentException] for a manifest that breaks the rules, an
/// [IntegrityException] for a digest or a signature that does not verify.
Future<void> checkPackage(Homebrew entry, Package package) async {
  final sha = fromHex(package.sha256);
  if (sha == null || sha.length != 32) {
    throw const DocumentException('a sha256 is 64 hex digits', 'sha256');
  }
  final manifest = package.manifest;
  if (manifest != null) {
    checkManifest(manifest);
    if (manifestDigest(manifest) != package.manifestSha256) {
      throw const IntegrityException(
        'the manifest is not the one manifest_sha256 names',
      );
    }
  }
  final own = identical(package, entry.package);
  final signature = package.signature ?? (own ? entry.signature : null);
  if (signature != null) {
    final pinned = entry.signature;
    if (pinned != null && signature.publicKey != pinned.publicKey) {
      throw const IntegrityException(
        "the package is not signed by the entry's key",
      );
    }
    if (!await signatureOk(entry, package, signature)) {
      throw const IntegrityException("the author's signature does not verify");
    }
  } else if (!own && entry.signature != null) {
    throw const IntegrityException(
      'the entry is signed and this package is not',
    );
  }
}

/// The packages of [entry] a device of [arch] may take (SPEC.md § 8.2): the
/// ones whose `arch` lists it, else the ones with no `arch`; none when none
/// fits.
List<Package> packagesFor(Homebrew entry, String arch) => [
  entry.package,
  ...?entry.packages,
].where((p) => p.arch == null || p.arch!.contains(arch)).toList();

/// What pinning says about the key an entry offers (SPEC.md § 8.4).
sealed class PinCheck {
  const PinCheck();
}

/// The first install of this `id`: pin the key (or that it had none).
final class PinFirst extends PinCheck {
  /// The first install.
  const PinFirst();
}

/// The same key, or still none.
final class PinSame extends PinCheck {
  /// The same key.
  const PinSame();
}

/// Another key, or none after a key, or a key after none: refused unless the
/// user accepts, after both short fingerprints are shown.
final class PinChanged extends PinCheck {
  /// The pinned key's short fingerprint, `null` when it was unsigned.
  final String? pinned;

  /// The offered key's short fingerprint, `null` when unsigned.
  final String? offered;

  /// A key that changed.
  const PinChanged(this.pinned, this.offered);
}

/// Compares the pinned key of an installed `id` ([installed]: `false` when it
/// is not installed; [pinned] `null` when it was installed unsigned) with the
/// key [offered] (base64) by a new version.
PinCheck checkAuthorPin({
  required bool installed,
  String? pinned,
  String? offered,
}) {
  if (!installed) {
    return const PinFirst();
  }
  if (pinned == offered) {
    return const PinSame();
  }
  String? print(String? key) {
    final raw = key == null ? null : fromBase64(key);
    return raw == null ? null : shortKeyFingerprint(raw);
  }

  return PinChanged(print(pinned), print(offered));
}

/// Where a package writes: the paths a client writes without asking, and
/// those it shows the user and writes only once they agree.
final class InstallPlan {
  /// The paths under the profile's free roots.
  final List<String> free;

  /// The paths under its consent roots.
  final List<String> consent;

  /// A plan.
  const InstallPlan(this.free, this.consent);
}

bool _under(String path, String root) =>
    root.endsWith('/') ? path.startsWith(root) : path == root;

/// Where [package] (the entry's own by default) writes, by the profile's
/// roots (Annex A).
///
/// Throws a [RefusedHomebrewException] when the platform has no profile (or
/// none for homebrew), when a path breaks § 8.2, when a manifest is not the
/// one it names, or when a path lies outside every root.
InstallPlan installPlan(Homebrew entry, [Package? package]) {
  final p = package ?? entry.package;
  final prof = profile(entry.platform);
  if (prof == null || prof.homebrewFormats.isEmpty) {
    throw RefusedHomebrewException(
      'no profile for ${entry.platform} homebrew: nothing of it is installed',
    );
  }
  final place = prof.homebrewFormats[p.format];
  if (place == null) {
    throw RefusedHomebrewException(
      '${p.format} is not a homebrew format of ${entry.platform}',
    );
  }
  final manifest = p.manifest;
  if (place == archive && manifest == null) {
    throw const RefusedHomebrewException('an archive without its manifest');
  }
  if (place == system && (p.path != null || (manifest?.isNotEmpty ?? false))) {
    throw RefusedHomebrewException(
      '${p.format} is installed by the platform\'s installer: no path, an '
      'empty manifest',
    );
  }
  if (place != archive && place != system && p.path == null) {
    throw RefusedHomebrewException(
      'a single ${p.format} file without its path',
    );
  }
  final path = p.path;
  if (path != null && manifest != null) {
    final one = manifest.isEmpty ? null : manifest.first;
    if (manifest.length != 1 ||
        one!.path != path ||
        one.size != p.size ||
        one.sha256 != p.sha256) {
      throw const RefusedHomebrewException(
        'a path, and a manifest that is not that one file',
      );
    }
  }
  final all = manifestOf(p);
  try {
    checkManifest(all);
  } on DocumentException catch (e) {
    throw RefusedHomebrewException(e.message);
  }
  if (manifestDigest(all) != p.manifestSha256) {
    throw const RefusedHomebrewException(
      'manifest_sha256 is not the digest of the manifest',
    );
  }
  final (free, consent) = roots(prof, entry.id);
  final freePaths = <String>[];
  final consentPaths = <String>[];
  for (final e in all) {
    if (free.any((r) => _under(e.path, r))) {
      freePaths.add(e.path);
    } else if (consent.any((r) => _under(e.path, r))) {
      consentPaths.add(e.path);
    } else {
      throw RefusedHomebrewException(
        '${jsonEncode(e.path)} is outside ${entry.platform}\'s roots',
      );
    }
  }
  return InstallPlan(freePaths, consentPaths);
}
