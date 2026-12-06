// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The open vocabularies SPEC.md lists in its text rather than in its schemas.
/// A reader takes a value it does not know as the specification says (an
/// unknown kind is an app, an unknown `assets` is `user_owned`, an unknown
/// architecture is never its own); a later version may add values.
library;

/// A homebrew's kinds (SPEC.md § 8.1).
const List<String> kinds = <String>[
  'app',
  'game',
  'port',
  'emulator',
  'tool',
  'overlay',
  'sysmodule',
  'theme',
];

/// Where a port's assets come from (SPEC.md § 8.6).
const List<String> assets = <String>[
  'included',
  'demo_included',
  'free_external',
  'user_owned',
];

/// The architectures a package may name (SPEC.md § 8.2).
const List<String> archNames = <String>[
  'aarch64',
  'armhf',
  'x86',
  'x86_64',
  'riscv64',
];

/// The families of the handshake's `features` (SPEC.md § 4.2).
const List<String> families = <String>[
  'library',
  'titles',
  'changes',
  'sections',
  'homebrew',
  'saves',
  'cheats',
  'requests',
  'pairing',
  'signatures',
  'admin',
  'events',
  'peers',
  'sync',
  'encrypted_saves',
  'deltas',
];

/// The pairing alphabet (SPEC.md § 5.2), also a save key's (§ 9.4): 5 bits a
/// symbol, no 0, O, 1 or I.
const String codeAlphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

/// The form of an architecture's name, this version's or a later one's (SPEC.md § 8.2).
final RegExp arch = RegExp(r'^[a-z0-9_]{1,32}$');

/// A platform's name (SPEC.md § 4.3).
final RegExp platform = RegExp(r'^[a-z0-9][a-z0-9-]{0,31}$');

/// A title or an app id, the core's form (SPEC.md § 6.1).
final RegExp coreId = RegExp(r'^[A-Za-z0-9._-]{1,128}$');

/// A lower-case word: a filter's kind or genre, an app's type (SPEC.md § 6.1, § 8.5).
final RegExp word = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

/// A cheat set's build id, the core's form (SPEC.md § 10).
final RegExp buildId = RegExp(r'^[A-Za-z0-9._-]{1,64}$');

/// A SHA-256, lower-case hex.
final RegExp sha256Form = RegExp(r'^[0-9a-f]{64}$');

final RegExp _homebrewParts = RegExp(
  r'^[a-z][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)+$',
);

/// Whether [id] is a homebrew's id (SPEC.md § 8.1): 1 to 128 bytes, a
/// lower-case letter first, dot-separated parts (at least two).
bool isHomebrewId(String id) =>
    id.isNotEmpty && id.length <= 128 && _homebrewParts.hasMatch(id);

/// Whether [name] is a platform's name (SPEC.md § 4.3).
bool isPlatform(String name) => platform.hasMatch(name);

/// Whether [text] is a SHA-256 in lower-case hex.
bool isLowerSha256(String text) => sha256Form.hasMatch(text);
