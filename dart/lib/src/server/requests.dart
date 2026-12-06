// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Requests for games (SPEC.md § 11): an account asks its server for a game it
/// does not have; its admin adds it, or declines it and says why.
library;

import 'dart:async';

import '../generated/models.dart' show TitleRequest;
import 'time.dart';

/// A request as a [RequestStore] keeps it.
final class StoredRequest {
  /// Its id (`r_…`).
  final String id;

  /// The account that asked.
  final String user;

  /// The platform's name.
  final String platform;

  /// The title asked for.
  final String titleId;

  /// The title's name when the library knows it.
  final String? name;

  /// `open`, `done` or `declined`.
  final String status;

  /// When it was made, Unix seconds.
  final int created;

  /// When its status last changed, Unix seconds.
  final int? updated;

  /// An admin's words, on a declined request.
  final String? reason;

  /// A request.
  const StoredRequest({
    required this.id,
    required this.user,
    required this.platform,
    required this.titleId,
    this.name,
    required this.status,
    required this.created,
    this.updated,
    this.reason,
  });

  /// The same request with another status, as an admin sets it.
  StoredRequest withStatus(String status, String? reason, int updated) =>
      StoredRequest(
        id: id,
        user: user,
        platform: platform,
        titleId: titleId,
        name: name,
        status: status,
        created: created,
        updated: updated,
        reason: reason,
      );

  /// The request as the API shows it; [withUser] adds the account (an admin's
  /// view).
  TitleRequest document({required bool withUser, int? schema}) => TitleRequest(
    schema: schema,
    id: id,
    platform: platform,
    titleId: titleId,
    name: name,
    status: status,
    created: formatRfc3339(created),
    updated: updated == null ? null : formatRfc3339(updated!),
    reason: reason,
    user: withUser ? user : null,
  );
}

/// Where a server keeps the requests of its accounts: it keeps documents and
/// applies none of the protocol's rules, which the server does one request at
/// a time. [MemoryRequests] holds them in memory. What a store throws makes
/// the server answer 500.
abstract interface class RequestStore {
  /// The requests of [user], or of every account when `null`, the oldest
  /// first.
  FutureOr<List<StoredRequest>> requests(String? user);

  /// Keeps a new request.
  FutureOr<void> add(StoredRequest request);

  /// Removes the request [id] of [user]; `null` when the account has none.
  FutureOr<StoredRequest?> remove(String user, String id);

  /// Changes a request's status, with a reason for a declined one; `null`
  /// when there is none of that id.
  FutureOr<StoredRequest?> setStatus(
    String id,
    String status,
    String? reason,
    int updated,
  );

  /// Erases an account's requests (SPEC.md § 5.7).
  FutureOr<void> forget(String user);
}

/// A [RequestStore] in memory, for tests, demos and small servers.
final class MemoryRequests implements RequestStore {
  final List<StoredRequest> _items = <StoredRequest>[];

  /// An empty store.
  MemoryRequests();

  @override
  List<StoredRequest> requests(String? user) => [
    for (final r in _items)
      if (user == null || r.user == user) r,
  ];

  @override
  void add(StoredRequest request) => _items.add(request);

  @override
  StoredRequest? remove(String user, String id) {
    final at = _items.indexWhere((r) => r.user == user && r.id == id);
    return at < 0 ? null : _items.removeAt(at);
  }

  @override
  StoredRequest? setStatus(
    String id,
    String status,
    String? reason,
    int updated,
  ) {
    final at = _items.indexWhere((r) => r.id == id);
    if (at < 0) {
      return null;
    }
    return _items[at] = _items[at].withStatus(status, reason, updated);
  }

  @override
  void forget(String user) => _items.removeWhere((r) => r.user == user);
}
