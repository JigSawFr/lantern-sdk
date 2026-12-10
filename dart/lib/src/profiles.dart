// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Platform profiles (SPEC.md Annex A): what the core leaves open, per
/// platform. The Switch's is complete; the 3DS's, the Vita's, the PS4's,
/// Android's and Linux's are drafts ([Profile.draft] is true), still to be
/// reviewed by someone who knows the platform. The other platforms have no
/// profile yet: [profile] gives `null`, and a client installs nothing of them
/// (§ 4.3). The same tables as the other languages.
library;

import 'error.dart';
import 'vocabulary.dart' show archNames, coreId;

/// A homebrew format the platform's own installer installs: no path, an empty manifest (SPEC.md § 8.2).
const String system = 'system';

/// A homebrew format that is an archive with a manifest (SPEC.md § 8.2).
const String archive = 'archive';

/// Where a client writes a cheat set (Annex A): [path] with `{title_id}`,
/// `{build_id}` and `{format}`.
final class Cheats {
  /// The cheat format.
  final String format;

  /// The path, with its placeholders.
  final String path;

  /// The form of a build id, when the platform has one.
  final RegExp? buildId;

  /// Where cheats go.
  const Cheats({required this.format, required this.path, this.buildId});
}

/// One platform's profile (Annex A).
final class Profile {
  /// The platform's name.
  final String platform;

  /// Still to be reviewed by someone who knows the platform.
  final bool draft;

  /// A title id's form; `null` where the core's is all there is (Linux).
  final RegExp? titleId;

  /// An app's id, by its type (`''`: any type).
  final Map<String, RegExp> appIds;

  /// The app types; `null` where the profile has no apps (Linux).
  final List<String>? types;

  /// The package formats; `null` where the profile has no apps (Linux).
  final List<String>? formats;

  /// A newer package of the same `app_id` replaces the base: it is the update (Android, SPEC.md § 6.3).
  final bool newerBaseReplaces;

  /// Each homebrew format: a single file's path (`{id}`, `{file}`), [archive] or [system].
  final Map<String, String> homebrewFormats;

  /// The roots a homebrew writes to without asking (`{id}`: its id).
  final List<String> freeRoots;

  /// The roots that need consent.
  final List<String> consentRoots;

  /// Where a port's `data_root` may lie; `null` where the user picks a folder (Android).
  final List<String>? dataAreas;

  /// The architectures of `arch`; `null` on a platform of one architecture, where a package has none.
  final List<String>? arches;

  /// The platform's own keys of `requires.min` (SPEC.md § 8.7).
  final List<String> requiresMin;

  /// The platform's own id of installed software (SPEC.md § 8.1).
  final bool systemId;

  /// The save kinds (SPEC.md § 9.1).
  final List<String> saveKinds;

  /// Where cheats go, when the platform has them.
  final Cheats? cheats;

  /// Whether a client may install apps of it (Linux: homebrew only, Annex A.6).
  final bool installsApps;

  /// A profile.
  const Profile({
    required this.platform,
    this.draft = true,
    this.titleId,
    this.appIds = const {},
    this.types = _baseTypes,
    this.formats,
    this.newerBaseReplaces = false,
    this.homebrewFormats = const {},
    this.freeRoots = const [],
    this.consentRoots = const [],
    this.dataAreas = const [],
    this.arches,
    this.requiresMin = const [],
    this.systemId = false,
    this.saveKinds = const [],
    this.cheats,
    this.installsApps = true,
  });
}

const List<String> _baseTypes = <String>['base', 'update', 'dlc'];

RegExp _re(String source) => RegExp(source);
RegExp _either(String a, String b) => RegExp('(?:$a)|(?:$b)');

const String _switchId = r'^[0-9A-F]{16}$';
const String _switchTitle = r'^[0-9A-F]{12}[02468ACE]000$';
const String _n3dsTitle = r'^0004000[02][0-9A-F]{8}$';
const String _vitaTitle = r'^[A-Z0-9]{9}$';
const String _vitaContent =
    r'^[A-Z]{2}[0-9]{4}-[A-Z0-9]{9}_[0-9]{2}-[A-Z0-9]{16}$';
const String _ps4Title = r'^[A-Z]{4}[0-9]{5}$';
const String _ps4Content =
    r'^[A-Z]{2}[0-9]{4}-[A-Z]{4}[0-9]{5}_[0-9]{2}-[A-Z0-9]{16}$';
const String _androidId = r'^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$';

final Profile _switch = Profile(
  platform: 'switch',
  draft: false,
  titleId: _re(_switchTitle),
  appIds: {
    '': _re(_switchId),
    'base': _re(_switchTitle),
    'update': _re(r'^[0-9A-F]{12}[02468ACE]800$'),
  },
  formats: const ['nsp', 'nsz', 'xci', 'xcz', 'nup'],
  homebrewFormats: const {
    'nro': '/switch/{id}/{id}.nro',
    'ovl': '/switch/.overlays/{file}',
    'zip': archive,
  },
  freeRoots: const ['/switch/{id}/', '/config/{id}/'],
  consentRoots: const ['/atmosphere/', '/switch/.overlays/'],
  dataAreas: const ['/switch/', '/config/'],
  requiresMin: const ['firmware', 'atmosphere'],
  saveKinds: const ['account', 'device', 'bcat', 'cache', 'other'],
  cheats: Cheats(
    format: 'atmosphere',
    path: '/atmosphere/contents/{title_id}/cheats/{build_id}.txt',
    buildId: _re(r'^[0-9A-F]{1,64}$'),
  ),
);

final Profile _n3ds = Profile(
  platform: '3ds',
  titleId: _re(_n3dsTitle),
  appIds: {
    '': _re(r'^0004(0000|0002|000E|008C)[0-9A-F]{8}$'),
    'base': _re(_n3dsTitle),
    'update': _re(r'^0004000E[0-9A-F]{8}$'),
    'dlc': _re(r'^0004008C[0-9A-F]{8}$'),
  },
  formats: const ['cia'],
  homebrewFormats: const {
    '3dsx': '/3ds/{id}/{id}.3dsx',
    'zip': archive,
    'cia': system,
  },
  freeRoots: const ['/3ds/{id}/'],
  consentRoots: const ['/luma/', '/boot.firm', '/boot.3dsx', '/gm9/'],
  dataAreas: const ['/3ds/'],
  requiresMin: const ['firmware', 'luma'],
  systemId: true,
  saveKinds: const ['device', 'other'],
  cheats: const Cheats(format: 'gateshark', path: '/cheats/{title_id}.txt'),
);

final Profile _vita = Profile(
  platform: 'vita',
  titleId: _re(_vitaTitle),
  appIds: {
    '': _either(_vitaTitle, _vitaContent),
    'base': _re(_vitaTitle),
    'update': _re(_vitaTitle),
    'dlc': _re(_vitaContent),
  },
  formats: const ['vpk', 'pkg'],
  homebrewFormats: const {'vpk': system},
  freeRoots: const ['/ux0/data/{id}/'],
  consentRoots: const ['/ux0/tai/', '/ur0/tai/'],
  dataAreas: const ['/ux0/data/'],
  systemId: true,
  saveKinds: const ['device'],
  cheats: const Cheats(format: 'psv', path: '/ux0/vitacheat/db/{title_id}.psv'),
);

final Profile _ps4 = Profile(
  platform: 'ps4',
  titleId: _re(_ps4Title),
  appIds: {
    '': _either(_ps4Title, _ps4Content),
    'base': _re(_ps4Title),
    'update': _re(_ps4Title),
    'dlc': _re(_ps4Content),
  },
  formats: const ['pkg'],
  homebrewFormats: const {'pkg': system},
  freeRoots: const ['/data/{id}/'],
  consentRoots: const ['/data/GoldHEN/'],
  dataAreas: const ['/data/'],
  requiresMin: const ['firmware', 'goldhen'],
  systemId: true,
  saveKinds: const ['account'],
  cheats: Cheats(
    format: 'json',
    path: '/data/GoldHEN/cheats/{format}/{title_id}_{build_id}.{format}',
    buildId: _re(r'^[0-9]{2}\.[0-9]{2}(_.+)?$'),
  ),
);

final Profile _android = Profile(
  platform: 'android',
  titleId: _re(_androidId),
  appIds: {'': _re(_androidId)},
  types: const ['base'],
  formats: const ['apk', 'apks'],
  newerBaseReplaces: true,
  homebrewFormats: const {'apk': system, 'apks': system},
  dataAreas: null,
  arches: const ['aarch64', 'armhf', 'x86', 'x86_64'],
  requiresMin: const ['sdk'],
  systemId: true,
);

final Profile _linux = Profile(
  platform: 'linux',
  types: null,
  homebrewFormats: const {'zip': archive},
  freeRoots: const ['/{id}/'],
  consentRoots: const ['/'],
  dataAreas: const ['/'],
  arches: archNames,
  requiresMin: const ['glibc', 'ram_mb', 'screen'],
  installsApps: false,
);

final List<Profile> _profiles = [_switch, _n3ds, _vita, _ps4, _android, _linux];

/// Platforms named by SPEC.md § 4.3 that have no profile yet (Annex A.7).
const List<String> openPlatforms = <String>[
  'ios',
  'windows',
  'macos',
  'web',
  'steam',
  'gog',
  'xbox',
];

/// The platform's profile, or `null` when it has none (a client installs nothing of it).
Profile? profile(String platform) {
  for (final p in _profiles) {
    if (p.platform == platform) return p;
  }
  return null;
}

/// A title id of the core's form, and of the platform's profile when it has one.
bool titleIdOk(String platform, String titleId) {
  if (!coreId.hasMatch(titleId)) return false;
  final form = profile(platform)?.titleId;
  return form == null || form.hasMatch(titleId);
}

/// An app id of the core's form, and of the platform's profile (for its type, when given).
bool appIdOk(String platform, String appId, [String? appType]) {
  if (!coreId.hasMatch(appId)) return false;
  final p = profile(platform);
  if (p == null) return true;
  final form = (appType == null ? null : p.appIds[appType]) ?? p.appIds[''];
  return form == null || form.hasMatch(appId);
}

/// Where a single-file package of [format] goes (Annex A), or `null` for an
/// archive or the system's installer.
String? singleFilePath(
  Profile p,
  String format,
  String homebrewId,
  String fileName,
) {
  final place = p.homebrewFormats[format];
  if (place == null || place == system || place == archive) return null;
  return place.replaceAll('{id}', homebrewId).replaceAll('{file}', fileName);
}

/// The free and the consent roots of a homebrew's manifest, its id put in.
(List<String>, List<String>) roots(Profile p, String homebrewId) {
  List<String> put(List<String> r) => [
    for (final root in r) root.replaceAll('{id}', homebrewId),
  ];
  return (put(p.freeRoots), put(p.consentRoots));
}

/// What a Switch app id is, by its lowest 13 bits (Annex A.1).
enum SwitchKind {
  /// The base game: its id ends in 000.
  base,

  /// Its update: 800.
  update,

  /// An add-on.
  dlc,
}

BigInt _switchNumber(String text, String form, String what) {
  final n = RegExp(form).hasMatch(text)
      ? BigInt.tryParse(text, radix: 16)
      : null;
  if (n == null) {
    throw DocumentException('$text is not $what');
  }
  return n;
}

String _hex16(BigInt n) => n.toRadixString(16).toUpperCase().padLeft(16, '0');

/// The title id and the kind of a Switch app id (Annex A.1).
///
/// Throws a [DocumentException] when [appId] is not 16 upper-case hex digits.
(String, SwitchKind) switchIds(String appId) {
  final n = _switchNumber(appId, _switchId, 'a Switch id');
  final low = (n & BigInt.from(0x1fff)).toInt();
  final kind = switch (low) {
    0 => SwitchKind.base,
    0x800 => SwitchKind.update,
    _ => SwitchKind.dlc,
  };
  return (_hex16(n - BigInt.from(low)), kind);
}

/// The app id of a Switch game's update: its title id plus 800 (hex).
///
/// Throws a [DocumentException] when [titleId] is not a Switch game's.
String switchUpdateId(String titleId) {
  final n = _switchNumber(titleId, _switchTitle, "a Switch game's title id");
  return _hex16(n + BigInt.from(0x800));
}

/// A Switch title version as the system reads it, from `v196608` or `196608` (Annex A.1).
///
/// Throws a [DocumentException] when it is neither, or is above 32 bits.
int switchVersionCode(String text) {
  final trimmed = text.trim();
  final digits = trimmed.startsWith('v') ? trimmed.substring(1) : trimmed;
  final ok =
      digits.isNotEmpty &&
      digits.length <= 10 &&
      digits.codeUnits.every((c) => c >= 0x30 && c <= 0x39);
  final n = ok ? int.tryParse(digits) : null;
  if (n == null || n > 0xffffffff) {
    throw DocumentException('$text is not a Switch title version');
  }
  return n;
}

/// `APP_VER` `XX.YY` as XX*100+YY: a Vita's or a PS4's `version_code` (Annex A.3, A.4).
///
/// Throws a [DocumentException] when it is not `XX.YY`.
int appVerCode(String appVer) {
  final bad = DocumentException('$appVer is not an APP_VER (XX.YY)');
  final dot = appVer.trim().indexOf('.');
  if (dot < 0) throw bad;
  final parts = appVer.trim();
  int two(String s) {
    if (s.length == 2 && s.codeUnits.every((c) => c >= 0x30 && c <= 0x39)) {
      return int.parse(s);
    }
    throw bad;
  }

  return two(parts.substring(0, dot)) * 100 + two(parts.substring(dot + 1));
}

/// A 3DS title version's name (Annex A.2): its top 6 bits, next 6 and low 4,
/// `2069` being `2.1.5`.
///
/// Throws a [DocumentException] when it is above 16 bits.
String n3dsVersionName(int versionCode) {
  if (versionCode < 0 || versionCode > 0xffff) {
    throw DocumentException('$versionCode is not a 16-bit title version');
  }
  return '${versionCode >> 10}.${(versionCode >> 4) & 0x3f}.${versionCode & 0xf}';
}

/// Where a client writes a cheat set (Annex A). On a Switch, Atmosphère names
/// the file with the first 16 digits of the build id.
///
/// Throws a [DocumentException] when the platform has no cheats, or an id is
/// not of its form.
String cheatPath(
  String platform,
  String titleId, {
  String? buildId,
  String? format,
}) {
  final cheats = profile(platform)?.cheats;
  if (cheats == null) {
    throw DocumentException('no cheats on $platform');
  }
  final form = cheats.buildId;
  if (form != null && !(buildId != null && form.hasMatch(buildId))) {
    throw DocumentException('${buildId ?? ''} is not a $platform build id');
  }
  if (!titleIdOk(platform, titleId)) {
    throw DocumentException('$titleId is not a $platform title id');
  }
  var build = buildId ?? '';
  if (platform == 'switch' && build.length > 16) {
    build = build.substring(0, 16);
  }
  return cheats.path
      .replaceAll('{title_id}', titleId)
      .replaceAll('{build_id}', build)
      .replaceAll('{format}', format ?? cheats.format);
}
