// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Sync on the server's side (SPEC.md § 20): each account's collections,
/// merged by § 20.4's rule item by item, deletions kept 30 days at least, a
/// generation that changes when the account's data is deleted. A server
/// implements [SyncStore] over its database; [MemorySyncStore] is a complete
/// one, in memory.
library;

import 'dart:async';
import 'dart:typed_data';

import '../client.dart' show Entropy, secureEntropy;
import '../generated/models.dart' show SyncItem;
import '../signatures.dart' show toBase64Url;
import '../sync.dart';
import 'problem.dart';

/// An item as kept: its key, its value or its deletion, its time, its
/// revision, and when the server took it.
final class StoredSync {
  /// The key.
  final String key;

  /// The value; `null` for a deletion.
  final Object? value;

  /// Whether it is a deletion.
  final bool deleted;

  /// Its time, as sync writes it (SPEC.md § 20.2).
  final String updated;

  /// Its revision in its collection.
  final int rev;

  /// When the server took it, in milliseconds: how long a deletion has been
  /// kept.
  final int kept;

  /// An item.
  const StoredSync({
    required this.key,
    this.value,
    this.deleted = false,
    required this.updated,
    required this.rev,
    required this.kept,
  });

  /// As a document item.
  SyncItem get item => SyncItem(
    key: key,
    value: deleted ? null : value,
    deleted: deleted ? true : null,
    updated: updated,
    rev: rev,
    nulls: !deleted && value == null ? const {'value'} : const {},
  );
}

/// What a read of a collection gives.
typedef SyncRead = ({String generation, int rev, List<StoredSync> items});

/// Where a server keeps sync data. Every method may be asynchronous (a
/// database).
abstract interface class SyncStore {
  /// The account's generation and each collection's revision and live items.
  FutureOr<({String generation, Map<String, (int, int)> collections})> overview(
    String user,
    List<String> collections,
  );

  /// A collection's items: with [since], every item whose revision is above
  /// it, deletions included; without, every live item. 410 when its deletions
  /// that far back are gone, 400 for a revision it never gave.
  FutureOr<SyncRead> read(String user, String collection, int? since);

  /// Items merged (SPEC.md § 20.4), all or nothing: 409 for another
  /// generation, 412 for an `If-Match` that is not the collection's, 413
  /// beyond [limit] items. Each item sent as it is then kept.
  FutureOr<SyncRead> merge(
    String user,
    String collection,
    String generation,
    List<SyncItem> items, {
    String? ifMatch,
    required int now,
    required int skew,
    required int limit,
  });

  /// Erases a collection of the account, or all its data: a new generation
  /// (SPEC.md § 20.5).
  FutureOr<void> erase(String user, [String? collection]);

  /// Erases an account's sync data, the account being deleted (SPEC.md § 5.7,
  /// L-20.5-3).
  FutureOr<void> forget(String user);
}

final class _Kept {
  int rev = 0;
  int floor = 0;
  final Map<String, StoredSync> items = <String, StoredSync>{};
}

final class _Account {
  String generation;
  final Map<String, _Kept> collections = <String, _Kept>{};
  _Account(this.generation);
}

/// Sync data in memory.
final class MemorySyncStore implements SyncStore {
  final Map<String, _Account> _accounts = <String, _Account>{};
  final Entropy _entropy;
  final int Function() _clock;

  /// The milliseconds a deletion is kept: 30 days at least (SPEC.md § 20.5).
  final int retention;

  /// A store that keeps deletions [retentionDays] days (30 at least). [clock]
  /// gives the time in milliseconds, [entropy] the generations.
  MemorySyncStore({
    int retentionDays = syncTombstoneDays,
    int Function()? clock,
    Entropy entropy = secureEntropy,
  }) : retention = retentionDays * 86400000,
       _entropy = entropy,
       _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch) {
    if (retentionDays < syncTombstoneDays) {
      throw ArgumentError(
        'deletions are kept $syncTombstoneDays days at least',
      );
    }
  }

  String _generation() {
    final raw = Uint8List(9);
    _entropy(raw);
    return 'g_${toBase64Url(raw)}';
  }

  _Account _account(String user) =>
      _accounts.putIfAbsent(user, () => _Account(_generation()));

  (_Account, _Kept) _collection(String user, String name) {
    final account = _account(user);
    final col = account.collections.putIfAbsent(name, _Kept.new);
    // Deletions kept longer than the retention go, and raise the floor
    final limit = _clock() - retention;
    for (final item in col.items.values.toList()) {
      if (item.deleted && item.kept < limit) {
        if (item.rev > col.floor) {
          col.floor = item.rev;
        }
        col.items.remove(item.key);
      }
    }
    return (account, col);
  }

  @override
  ({String generation, Map<String, (int, int)> collections}) overview(
    String user,
    List<String> collections,
  ) {
    final out = <String, (int, int)>{};
    for (final name in collections) {
      final (_, col) = _collection(user, name);
      out[name] = (col.rev, col.items.values.where((i) => !i.deleted).length);
    }
    return (generation: _account(user).generation, collections: out);
  }

  @override
  SyncRead read(String user, String collection, int? since) {
    final (account, col) = _collection(user, collection);
    List<StoredSync> items;
    if (since == null) {
      items = col.items.values.where((i) => !i.deleted).toList();
    } else {
      if (since > col.rev) {
        throw ServerProblem.badRequest(
          'This revision was never given: read the collection whole.',
        );
      }
      if (since < col.floor) {
        throw ServerProblem.gone(
          'Its deletions are gone: read the collection whole.',
        );
      }
      items = col.items.values.where((i) => i.rev > since).toList();
    }
    items.sort((a, b) => a.rev.compareTo(b.rev));
    return (generation: account.generation, rev: col.rev, items: items);
  }

  @override
  SyncRead merge(
    String user,
    String collection,
    String generation,
    List<SyncItem> items, {
    String? ifMatch,
    required int now,
    required int skew,
    required int limit,
  }) {
    final (account, col) = _collection(user, collection);
    if (generation != account.generation) {
      throw ServerProblem(
        409,
        'conflict',
        'This sync data was deleted since: ask the user again '
            '(SPEC.md § 20.3).',
      );
    }
    if (ifMatch != null &&
        ifMatch.trim() != '"${account.generation}-${col.rev}"') {
      throw ServerProblem(
        412,
        'precondition_failed',
        'The collection changed since it was read: read it again.',
        title: 'Precondition failed',
      );
    }
    final fresh = <String>{
      for (final i in items)
        if (!col.items.containsKey(i.key)) i.key,
    }.length;
    if (col.items.length + fresh > limit) {
      throw ServerProblem(
        413,
        'too_large',
        'A collection holds $limit items at most here.',
      );
    }
    final out = <StoredSync>[];
    for (final sent in items) {
      final have = col.items[sent.key];
      final (kept, replaced) = syncMerge(have?.item, sent, now, skew);
      if (replaced) {
        col.rev++;
        final stored = StoredSync(
          key: sent.key,
          value: sent.isDeleted ? null : sent.value,
          deleted: sent.isDeleted,
          updated: kept.updated,
          rev: col.rev,
          kept: now,
        );
        col.items[sent.key] = stored;
        out.add(stored);
      } else {
        out.add(have!);
      }
    }
    return (generation: account.generation, rev: col.rev, items: out);
  }

  @override
  void erase(String user, [String? collection]) {
    final account = _account(user);
    if (collection == null) {
      account.collections.clear();
    } else {
      account.collections.remove(collection);
    }
    account.generation = _generation();
  }

  @override
  void forget(String user) => _accounts.remove(user);
}
