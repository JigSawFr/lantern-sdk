// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Who calls (SPEC.md § 5.1, § 5.4): accounts, tokens kept as hashes, and what
/// decides who may approve a device.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show sha256Hex;
import '../generated/models.dart' show RatingCap;
import '../signatures.dart' show defaultSkew;
import 'message.dart';

/// What the server knows of an account (SPEC.md § 5.1).
final class AccountInfo {
  /// The account's name.
  final String name;

  /// The scopes it holds.
  final List<String> scopes;

  /// Whether it is frozen: it may do nothing for now.
  final bool frozen;

  /// When it was made, Unix seconds.
  final int? created;

  /// The most it may see of what is rated (SPEC.md § 5.6).
  final RatingCap? ratingCap;

  /// An account.
  const AccountInfo(
    this.name,
    this.scopes, {
    this.frozen = false,
    this.created,
    this.ratingCap,
  });
}

/// The accounts the application keeps.
abstract interface class Accounts {
  /// The account named [name], or `null`.
  FutureOr<AccountInfo?> account(String name);
}

/// Accounts held in memory, for tests, demos and small servers.
final class MemoryAccounts implements Accounts {
  final Map<String, AccountInfo> _table = <String, AccountInfo>{};

  /// Accounts held in memory.
  MemoryAccounts();

  /// Adds [account], replacing the one of its name.
  void insert(AccountInfo account) => _table[account.name] = account;

  /// Freezes or thaws the account [name]; whether it exists.
  bool setFrozen(String name, bool frozen) {
    final found = _table[name];
    if (found == null) {
      return false;
    }
    _table[name] = AccountInfo(
      found.name,
      found.scopes,
      frozen: frozen,
      created: found.created,
      ratingCap: found.ratingCap,
    );
    return true;
  }

  /// Removes the account [name]; whether it existed.
  bool remove(String name) => _table.remove(name) != null;

  @override
  AccountInfo? account(String name) => _table[name];
}

/// A token the server gave (SPEC.md § 5.1): kept by the hash of the token,
/// never the token itself.
final class TokenRecord {
  /// The device's id (`d_…`).
  final String id;

  /// The account it belongs to.
  final String account;

  /// The device's name.
  final String device;

  /// The scopes it was given.
  final List<String> scopes;

  /// When it was made, Unix seconds.
  final int created;

  /// When it ends, Unix seconds; `null` never.
  final int? expires;

  /// The 32 bytes of the device key it is bound to (SPEC.md § 5.4), or `null`.
  final Uint8List? key;

  /// The most it may see of what is rated; the account's may be stricter.
  final RatingCap? ratingCap;

  /// A token's record.
  const TokenRecord({
    required this.id,
    required this.account,
    required this.device,
    required this.scopes,
    required this.created,
    this.expires,
    this.key,
    this.ratingCap,
  });
}

/// The tokens the application keeps, by their hash ([tokenHash]).
abstract interface class Tokens {
  /// Keeps [record] under [hash].
  FutureOr<void> insert(String hash, TokenRecord record);

  /// The record under [hash], or `null`.
  FutureOr<TokenRecord?> find(String hash);

  /// Every record, by hash.
  FutureOr<List<(String, TokenRecord)>> list();

  /// Forgets the token under [hash]; whether there was one.
  FutureOr<bool> revoke(String hash);
}

/// Tokens held in memory, for tests, demos and small servers.
final class MemoryTokens implements Tokens {
  final Map<String, TokenRecord> _table = <String, TokenRecord>{};

  /// Tokens held in memory.
  MemoryTokens();

  @override
  void insert(String hash, TokenRecord record) => _table[hash] = record;

  @override
  TokenRecord? find(String hash) => _table[hash];

  @override
  List<(String, TokenRecord)> list() => [
    for (final e in _table.entries) (e.key, e.value),
  ];

  @override
  bool revoke(String hash) => _table.remove(hash) != null;
}

/// How a token is kept: the SHA-256 of its text, in hex.
String tokenHash(String token) => sha256Hex(utf8.encode(token));

/// Who may approve a device on the pairing page: the application's own
/// sign-in. No password goes through the server's routes (SPEC.md § 5.2).
abstract interface class Approver {
  /// The account that is signed in for [request], or `null`.
  FutureOr<String?> account(ServerRequest request);
}

/// How the server knows who calls and pairs devices (SPEC.md § 5).
final class ServerAuth {
  /// The accounts.
  final Accounts accounts;

  /// The tokens.
  final Tokens tokens;

  /// Draws the random bytes of tokens and codes.
  final Entropy entropy;

  /// Whether the library is public: a caller without a token reads it.
  bool public;

  /// Whether a token may go without a key: `true` takes a token alone; `false`
  /// asks every token to be bound to a device key (SPEC.md § 5.4).
  bool bearerOnly;

  /// The most a signature's `created` may be off the server's clock, seconds.
  int skew;

  /// How long a token lives, seconds; `null` never ends.
  int? tokenLifetime;

  /// The path of the pairing page.
  String pairPath;

  /// The fingerprint of the server's key, shown on the pairing page so that a
  /// person can compare it with the device's (SPEC.md § 5.3).
  String? fingerprint;

  /// The seconds between two polls of a device.
  int pairInterval;

  /// How long a pairing code lives, seconds: 600 at most.
  int pairExpires;

  /// The pairings an address may start: a count and a window, seconds.
  (int, int) pairRate;

  /// The wrong codes an address may try: a count and a window, seconds.
  (int, int) pairAttempts;

  /// Who may approve on the pairing page; `null` has the application approve
  /// by [LanternServer.approvePairing].
  Approver? approver;

  /// The SHA-256 of the server certificate's key, hex (SPEC.md § 5.3).
  String? spki;

  /// Auth with the given stores and the defaults for the rest.
  ServerAuth(
    this.accounts,
    this.tokens, {
    this.entropy = secureEntropy,
    this.public = false,
    this.bearerOnly = true,
    this.skew = defaultSkew,
    this.tokenLifetime,
    this.pairPath = '/pair',
    this.fingerprint,
    this.pairInterval = 5,
    this.pairExpires = 600,
    this.pairRate = (30, 60),
    this.pairAttempts = (10, 600),
    this.approver,
    this.spki,
  });
}
