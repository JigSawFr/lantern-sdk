// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The routes of the family `requests` (SPEC.md § 11): an account asks its
/// server for a game it does not have; its admin adds it, or declines it and
/// says why (`admin.requests`, in `admin_routes.dart`). The event `request`
/// (§ 18.2) comes with the family `events`.

/// The most open requests an account holds.
const int _openLimit = 1000;

/// A JSON document of a request as a typed one; 400 with [shape] when it is
/// not.
T _typedDocument<T>(
  ServerRequest request,
  String shape,
  T Function(Map<String, Object?>) build,
) {
  final raw = _document(request);
  return _model(shape, () => build(raw));
}

/// Requests newest first, the later added first among those of one second
/// (SPEC.md § 11).
List<StoredRequest> _newestFirst(List<StoredRequest> found) {
  final indexed = [for (var i = 0; i < found.length; i++) (i, found[i])];
  indexed.sort((a, b) {
    final c = b.$2.created.compareTo(a.$2.created);
    return c != 0 ? c : b.$1.compareTo(a.$1);
  });
  return [for (final (_, r) in indexed) r];
}

extension _Requests on LanternServer {
  RequestStore _requestsOf() =>
      _requests ??
      (throw ServerProblem.notFound('This server does not offer it.'));

  /// Erases an account's requests (SPEC.md § 5.7, L-5.7-7).
  Future<void> _forgetRequests(String name) async {
    final requests = _requests;
    if (requests == null) {
      return;
    }
    await _requestsLock.run(() async => requests.forget(name));
  }

  /// A title's name: from the library's titles, else its apps.
  Future<String?> _titleName(String platform, String titleId) async {
    if (_lib.offers('titles')) {
      for (final t in await _lib.titles(const [])) {
        if (t.platform == platform && t.titleId == titleId) {
          return t.name;
        }
      }
    }
    for (final a in await _lib.apps()) {
      if (a.platform == platform && a.titleId == titleId && a.name != null) {
        return a.name;
      }
    }
    return null;
  }

  /// The event `request` (SPEC.md § 18.2): to the account's devices, of the
  /// request's platform, and to the administration.
  void _requestEvent(StoredRequest r, {bool deleted = false}) {
    _record('request', {
      'id': r.id,
      'platform': r.platform,
      'title_id': r.titleId,
      if (deleted) 'deleted': true else 'status': r.status,
    }, EventAudience(user: r.user, platform: r.platform));
  }

  /// Marks done the open requests of a title that has arrived in the library
  /// (SPEC.md § 11): the server sees it. Called under the requests' lock.
  Future<void> _settleRequests(RequestStore store) async {
    final open = [
      for (final q in await store.requests(null))
        if (q.status == 'open') q,
    ];
    if (open.isEmpty) {
      return;
    }
    final have = <(String, String)>{
      for (final a in await _allApps()) (a.platform, a.titleId),
    };
    for (final q in open) {
      if (have.contains((q.platform, q.titleId))) {
        final after = await store.setStatus(q.id, 'done', null, _now());
        _requestEvent(after ?? q);
      }
    }
  }

  /// `GET` and `POST <base>/v1/requests` (SPEC.md § 11).
  Future<ServerReply> _requestsRoute(
    ServerRequest request,
    Caller caller,
  ) async {
    final store = _requestsOf();
    final owner = _owner(caller);
    final q = _query(request);
    return _requestsLock.run(() async {
      if (request.method != 'POST') {
        final platform = _platformOf(request, q, false);
        await _settleRequests(store);
        final mine = await store.requests(owner);
        return _jsonReply(
          request,
          200,
          TitleRequests(
            schema: docs.schema,
            requests: [
              for (final r in _newestFirst(mine))
                if (platform == null || r.platform == platform)
                  r.document(withUser: false),
            ],
          ).toJson(),
        );
      }
      final body = _typedDocument(
        request,
        'A request is {schema, platform?, title_id}.',
        RequestCreate.fromJson,
      );
      final platform = body.platform ?? _platformOf(request, q, true) ?? '';
      if (!vocabulary.isPlatform(platform) || platform == 'web') {
        throw ServerProblem.badRequest(
          "platform is a platform's name (SPEC.md § 4.3).",
        );
      }
      if (!titleIdOk(platform, body.titleId)) {
        throw ServerProblem.badRequest(
          'title_id is not a title id of $platform.',
        );
      }
      await _settleRequests(store);
      final mine = await store.requests(owner);
      var opened = 0;
      for (final existing in mine) {
        if (existing.status != 'open') {
          continue;
        }
        if (existing.platform == platform && existing.titleId == body.titleId) {
          return _jsonReply(
            request,
            200,
            existing.document(withUser: false, schema: docs.schema).toJson(),
          );
        }
        opened++;
      }
      if (opened >= _openLimit) {
        throw ServerProblem.slowDown(
          3600,
          'At most 1000 open requests per account.',
        );
      }
      final made = StoredRequest(
        id: 'r_${toBase64Url(_random(_pairingGate().auth.entropy, 9))}',
        user: owner,
        platform: platform,
        titleId: body.titleId,
        name: await _titleName(platform, body.titleId),
        status: 'open',
        created: _now(),
      );
      await store.add(made);
      _requestEvent(made);
      return _jsonReply(
        request,
        201,
        made.document(withUser: false, schema: docs.schema).toJson(),
      );
    });
  }

  /// `DELETE <base>/v1/requests/{id}`: the account withdraws its own request
  /// (L-11-2).
  Future<ServerReply> _requestDelete(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final store = _requestsOf();
    final owner = _owner(caller);
    _query(request);
    return _requestsLock.run(() async {
      final removed = await store.remove(owner, id);
      if (removed == null) {
        throw ServerProblem.notFound('No such request of this account.');
      }
      _requestEvent(removed, deleted: true);
      return _noContent(request);
    });
  }

  /// `GET <base>/v1/admin/requests?status=&user=&platform=` (SPEC.md § 11,
  /// § 5.7).
  Future<ServerReply> _adminRequests(ServerRequest request) async {
    final store = _requestsOf();
    final q = _query(request);
    final status = q['status'];
    final user = q['user'];
    if (status != null &&
        !const ['open', 'done', 'declined'].contains(status)) {
      throw ServerProblem.badRequest('status is open, done or declined.');
    }
    if (user != null && (user.isEmpty || utf8.encode(user).length > 64)) {
      throw ServerProblem.badRequest("user is an account's name.");
    }
    final platform = _platformOf(request, q, false);
    final all = await _requestsLock.run(() async {
      await _settleRequests(store);
      return store.requests(user);
    });
    final docs_ = [
      for (final r in _newestFirst(all))
        if ((status == null || r.status == status) &&
            (platform == null || r.platform == platform))
          r.document(withUser: true),
    ];
    // A page is newest first: the key counts back from the time.
    final page = await _adminPage(
      request,
      q,
      docs_,
      (d) => <Object>[-(parseRfc3339(d.created) ?? 0), d.id],
      scopeOf(['admin-requests', status, user, platform]),
    );
    return _jsonReply(
      request,
      200,
      AdminRequests(
        schema: docs.schema,
        items: page.items,
        total: page.total,
        next: page.next,
      ).toJson(),
    );
  }

  /// `POST <base>/v1/admin/requests/{id}` (SPEC.md § 11, L-11-4): decline,
  /// with a reason, or done.
  Future<ServerReply> _adminRequest(ServerRequest request, String id) async {
    final store = _requestsOf();
    _query(request);
    final body = _typedDocument(
      request,
      'A decision is {schema, decision, reason?}.',
      AdminRequestDecision.fromJson,
    );
    final String status;
    if (body.decision == 'decline') {
      status = 'declined';
    } else if (body.decision == 'done' && body.reason == null) {
      status = 'done';
    } else {
      throw ServerProblem.badRequest(
        'decision is decline (with a reason, if any) or done; a reason goes '
        'with decline only.',
      );
    }
    final reason = body.reason;
    if (reason != null &&
        (reason.isEmpty || utf8.encode(reason).length > 512)) {
      throw ServerProblem.badRequest('reason is 1 to 512 bytes.');
    }
    return _requestsLock.run(() async {
      await _settleRequests(store);
      StoredRequest? found;
      for (final q in await store.requests(null)) {
        if (q.id == id) {
          found = q;
        }
      }
      if (found == null) {
        throw ServerProblem.notFound('No such request.');
      }
      if (found.status != 'open') {
        throw ServerProblem(
          409,
          'conflict',
          'The request is ${found.status}: it is final.',
        );
      }
      final after = await store.setStatus(id, status, reason, _now());
      if (after == null) {
        throw ServerProblem.notFound('No such request.');
      }
      _requestEvent(after);
      return _jsonReply(
        request,
        200,
        after.document(withUser: true, schema: docs.schema).toJson(),
      );
    });
  }
}
