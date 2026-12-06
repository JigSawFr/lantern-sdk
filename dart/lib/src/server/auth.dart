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
import 'seal.dart' show sameBytes;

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

/// An invitation lets a device pair without anyone signing in (SPEC.md
/// § 5.5).
final class AccountInvitation {
  /// Its id (`i_…`).
  final String id;

  /// The secret that redeems it: 16 symbols of the pairing alphabet, in groups
  /// of 4.
  final String code;

  /// The account the devices join.
  final String user;

  /// What they may do: some of the account's scopes.
  final List<String> scopes;

  /// When it stops, Unix seconds; 30 days ahead at most.
  final int expires;

  /// How many devices may redeem it, 1 to 100.
  final int devices;

  /// How many did.
  final int used;

  /// The cap its devices carry (SPEC.md § 5.6).
  final RatingCap? ratingCap;

  /// A note for people.
  final String? note;

  /// When it was made, Unix seconds.
  final int created;

  /// An invitation.
  const AccountInvitation({
    required this.id,
    required this.code,
    required this.user,
    required this.scopes,
    required this.expires,
    required this.devices,
    this.used = 0,
    this.ratingCap,
    this.note,
    required this.created,
  });

  /// Whether it can still pair a device at [now] (Unix seconds).
  bool redeemable(int now) => used < devices && expires > now;

  /// The same invitation, [used] times redeemed.
  AccountInvitation withUsed(int used) => AccountInvitation(
    id: id,
    code: code,
    user: user,
    scopes: scopes,
    expires: expires,
    devices: devices,
    used: used,
    ratingCap: ratingCap,
    note: note,
    created: created,
  );
}

/// Why an administration of accounts refuses.
enum AdminFailure {
  /// The name is taken: the API says 409.
  exists,

  /// The store will not delete the account (one its own configuration
  /// defines, a file it only reads): the API says 409.
  kept,
}

/// Thrown by an [AccountAdmin] for what it refuses; any other error is the
/// store failing, and the server answers 500.
final class AdminException implements Exception {
  /// Why.
  final AdminFailure failure;

  /// A refusal.
  const AdminException(this.failure);

  @override
  String toString() => switch (failure) {
    AdminFailure.exists => 'AdminException: this account exists',
    AdminFailure.kept =>
      'AdminException: this account is defined by the server\'s configuration',
  };
}

/// What a store of accounts also implements to offer the family `admin`
/// (SPEC.md § 5.7) and invitations (§ 5.5): the accounts to list, make, change
/// and delete, and the invitations. [MemoryAccounts] implements it; give it to
/// [ServerAuth.admin].
abstract interface class AccountAdmin {
  /// The accounts.
  FutureOr<List<AccountInfo>> users();

  /// Makes an account; throws an [AdminException] of [AdminFailure.exists]
  /// for a name that is taken.
  FutureOr<void> createUser(AccountInfo account);

  /// Freezes or thaws an account (when [frozen] is given) and gives it
  /// [scopes] (when given); `null` for an unknown name.
  FutureOr<AccountInfo?> updateUser(
    String name, {
    bool? frozen,
    List<String>? scopes,
  });

  /// Deletes the account; `false` for an unknown name, an [AdminException] of
  /// [AdminFailure.kept] for one the store will not delete. Its devices,
  /// invitations, backups and requests are the server's to erase.
  FutureOr<bool> deleteUser(String name);

  /// Every invitation kept, redeemable or not.
  FutureOr<List<AccountInvitation>> invitations();

  /// Keeps an invitation, whose id and code the server made.
  FutureOr<void> createInvitation(AccountInvitation invitation);

  /// Revokes an invitation: its code then gives 410; `false` for an unknown
  /// id.
  FutureOr<bool> revokeInvitation(String id);

  /// Counts a device against the invitation of [code] (as the server typed it:
  /// upper case, without spaces or dashes) at once, even when devices redeem
  /// it together (L-5.5-2), and gives it; `null` when it is unknown, expired,
  /// revoked or used up at [now].
  FutureOr<AccountInvitation?> redeem(String code, int now);
}

/// Accounts held in memory, for tests, demos and small servers.
final class MemoryAccounts implements Accounts, AccountAdmin {
  final Map<String, AccountInfo> _table = <String, AccountInfo>{};
  final Map<String, AccountInvitation> _invitations =
      <String, AccountInvitation>{};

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

  @override
  List<AccountInfo> users() => _table.values.toList();

  @override
  void createUser(AccountInfo account) {
    if (_table.containsKey(account.name)) {
      throw const AdminException(AdminFailure.exists);
    }
    _table[account.name] = account;
  }

  @override
  AccountInfo? updateUser(String name, {bool? frozen, List<String>? scopes}) {
    final found = _table[name];
    if (found == null) {
      return null;
    }
    return _table[name] = AccountInfo(
      found.name,
      scopes ?? found.scopes,
      frozen: frozen ?? found.frozen,
      created: found.created,
      ratingCap: found.ratingCap,
    );
  }

  @override
  bool deleteUser(String name) => _table.remove(name) != null;

  @override
  List<AccountInvitation> invitations() => _invitations.values.toList();

  @override
  void createInvitation(AccountInvitation invitation) =>
      _invitations[invitation.id] = invitation;

  @override
  bool revokeInvitation(String id) => _invitations.remove(id) != null;

  @override
  AccountInvitation? redeem(String code, int now) {
    // Every code is compared, in time that tells nothing of which matched.
    AccountInvitation? found;
    final wanted = utf8.encode(code);
    for (final invitation in _invitations.values) {
      final typed = utf8.encode(
        invitation.code.replaceAll(RegExp(r'[\s-]'), '').toUpperCase(),
      );
      if (sameBytes(typed, wanted)) {
        found = invitation;
      }
    }
    if (found == null ||
        !found.redeemable(now) ||
        !_table.containsKey(found.user)) {
      return null;
    }
    return _invitations[found.id] = found.withUsed(found.used + 1);
  }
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

  /// The id of the invitation (`i_…`) the device paired with, or `null` when
  /// someone approved it (SPEC.md § 5.5, § 5.7).
  final String? invitation;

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
    this.invitation,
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

  /// How many live nonces the server keeps (200 000 by default): past it a new
  /// nonce is refused with a 429 `slow_down`, never one forgotten before its
  /// time (SPEC.md § 5.4).
  int nonceLimit;

  /// Who may approve on the pairing page; `null` has the application approve
  /// by [LanternServer.approvePairing].
  Approver? approver;

  /// The administration of accounts and invitations (SPEC.md § 5.5, § 5.7):
  /// the family `admin`, and invitations a device pairs with. [accounts] often
  /// is the same object ([MemoryAccounts] is both); `null` offers neither.
  AccountAdmin? admin;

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
    this.nonceLimit = 200000,
    this.approver,
    this.spki,
    this.admin,
  });
}
