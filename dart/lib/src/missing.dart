// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What a device is missing (SPEC.md § 6.3), computed over a whole listing as a
/// server does: what a static library cannot answer is computed by its reader
/// (§ 21.3, L-21.3-2).
library;

import 'generated/models.dart';
import 'profiles.dart' show SwitchKind, profile, switchIds;

/// What a device of [platform] is missing, among [apps] (those of other
/// platforms are left out): for each installed game its newest update above
/// the highest version installed (with `update` in [want]), the add-ons it
/// lacks (`dlc`), the games it lacks (`base`). An installed app that is one of
/// [apps] also installs what it includes (L-6.3-4). An app id listed twice
/// counts by its highest version code, and one the library does not know is
/// ignored.
///
/// [formats] and [satisfies], when not `null`, are applied last and leave out
/// the apps the device cannot install (L-6.3-3): `null` is no filter, an empty
/// list leaves out every app (every app has a format). The result keeps the
/// order of [apps].
List<App> missingApps(
  List<App> apps,
  String platform,
  List<InstalledApp> installed,
  List<String> want, {
  List<String>? formats,
  List<String>? satisfies,
}) {
  final mine = [
    for (final app in apps)
      if (app.platform == platform) app,
  ];
  final have = <(String, int)>[
    for (final i in installed) (i.appId, i.versionCode),
  ];
  for (final i in installed) {
    for (final a in mine) {
      if (a.appId == i.appId && a.versionCode == i.versionCode) {
        for (final inc in a.includes ?? const <AppIncludes>[]) {
          have.add((inc.appId, inc.versionCode));
        }
      }
    }
  }
  final replaces = profile(platform)?.newerBaseReplaces ?? false;
  final byApp = <String, App>{};
  for (final a in mine) {
    byApp.putIfAbsent(a.appId, () => a);
  }
  // A game's (title id) highest installed base or update.
  final highest = <String, int>{};
  final ids = <String>{};
  for (final (appId, code) in have) {
    ids.add(appId);
    final String title;
    final String kind;
    final known = byApp[appId];
    if (known != null) {
      title = known.titleId;
      kind = known.type;
    } else if (platform == 'switch') {
      try {
        final (t, k) = switchIds(appId);
        title = t;
        kind = switch (k) {
          SwitchKind.base => 'base',
          SwitchKind.update => 'update',
          SwitchKind.dlc => 'dlc',
        };
      } on Exception {
        continue; // a game this server does not know
      }
    } else {
      continue;
    }
    if (kind == 'base' || kind == 'update') {
      final current = highest[title];
      highest[title] = current == null || code > current ? code : current;
    }
  }
  bool wants(String word) => want.contains(word);
  final chosen = <String>{}; // by id of the listing
  for (final MapEntry(key: title, value: code) in highest.entries) {
    final updates = <App>[];
    var newest = -1;
    for (final a in mine) {
      if (a.titleId != title) {
        continue;
      }
      final isUpdate = replaces
          ? a.type == 'base' && ids.contains(a.appId)
          : a.type == 'update';
      if (isUpdate) {
        updates.add(a);
        if (a.versionCode > newest) {
          newest = a.versionCode;
        }
      }
    }
    if (wants('update') && newest > code) {
      for (final a in updates) {
        if (a.versionCode == newest) {
          chosen.add(a.id);
        }
      }
    }
    if (wants('dlc')) {
      for (final a in mine) {
        if (a.titleId == title && a.type == 'dlc' && !ids.contains(a.appId)) {
          chosen.add(a.id);
        }
      }
    }
  }
  if (wants('base')) {
    for (final a in mine) {
      if (a.type == 'base' && !highest.containsKey(a.titleId)) {
        chosen.add(a.id);
      }
    }
  }
  return [
    for (final a in mine)
      if (chosen.contains(a.id) && _installable(a, formats, satisfies)) a,
  ];
}

bool _installable(App app, List<String>? formats, List<String>? satisfies) {
  if (formats != null && !formats.contains(app.format)) {
    return false;
  }
  return satisfies == null ||
      (app.requires ?? const <String>[]).every(satisfies.contains);
}
