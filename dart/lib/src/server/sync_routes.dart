// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

final RegExp _syncDeviceKey = RegExp(r'^d_[A-Za-z0-9_-]{1,64}$');

/// Sync (SPEC.md § 20): each account's wishes and what its devices have
/// installed, merged item by item.
extension _SyncRoutes on LanternServer {
  SyncStore _syncOf() => _sync ?? (throw _notOffered);

  /// Erases an account's sync data (SPEC.md § 5.7, L-20.5-3).
  Future<void> _forgetSync(String name) async {
    final store = _sync;
    if (store != null) {
      await store.forget(name);
    }
  }

  /// The account that syncs: sync is kept per account (403 for a caller
  /// without one), and a write asks for `sync.write`.
  String _syncUser(Caller caller, bool write) {
    if (write && !caller.scopes.contains('sync.write')) {
      throw ServerProblem(
        403,
        'forbidden',
        'This account lacks the scope sync.write.',
      );
    }
    return caller.name ??
        (throw ServerProblem(
          403,
          'forbidden',
          'Sync is kept per account: this caller has none.',
        ));
  }

  /// `GET` and `DELETE <base>/v1/sync` (SPEC.md § 20.3, § 20.5).
  Future<ServerReply> _syncRoot(ServerRequest request, Caller caller) async {
    final store = _syncOf();
    _query(request);
    if (request.method == 'DELETE') {
      final user = _syncUser(caller, true);
      await store.erase(user);
      for (final c in syncCollections) {
        _record('sync', {'collection': c, 'rev': 0}, EventAudience(user: user));
      }
      return _noContent(request);
    }
    final user = _syncUser(caller, false);
    final overview = await store.overview(user, syncCollections);
    final reply = await _jsonReply(
      request,
      200,
      Sync(
        schema: docs.schema,
        generation: overview.generation,
        device: caller.deviceId,
        collections: {
          for (final e in overview.collections.entries)
            e.key: SyncSummary(rev: e.value.$1, items: e.value.$2),
        },
      ).toJson(),
    );
    reply.headers.set('Cache-Control', 'private, no-store');
    return reply;
  }

  /// An item sent, of its collection's form (SPEC.md § 20.2, § 20.4): 400
  /// otherwise, 403 for another device's.
  SyncItem _syncItem(String collection, SyncItem item, Caller caller) {
    if (parseSyncTime(item.updated) == null) {
      throw ServerProblem.badRequest(
        'updated is a UTC time to the millisecond, such as '
        '2026-10-30T09:12:03.250Z.',
      );
    }
    final hasValue = item.value != null || item.nulls.contains('value');
    final deleted = item.deleted == true;
    if (item.deleted != null && !deleted || deleted == hasValue) {
      throw ServerProblem.badRequest(
        'An item has a value, or deleted: true, not both.',
      );
    }
    if (item.key.isEmpty || utf8.encode(item.key).length > 512) {
      throw ServerProblem.badRequest('A key is 1 to 512 bytes.');
    }
    if (collection == 'wishes') {
      final slash = item.key.indexOf('/');
      final platform = slash < 1 ? '' : item.key.substring(0, slash);
      final titleId = slash < 1 ? '' : item.key.substring(slash + 1);
      if (slash < 1 ||
          !vocabulary.isPlatform(platform) ||
          !vocabulary.coreId.hasMatch(titleId)) {
        throw ServerProblem.badRequest(
          "A wish's key is <platform>/<title_id>.",
        );
      }
      if (!deleted && !_wishOk(item.value, platform, titleId)) {
        throw ServerProblem.badRequest(
          'A wish is {platform, title_id, name?, note?}, of its key.',
        );
      }
    } else {
      if (!_syncDeviceKey.hasMatch(item.key)) {
        throw ServerProblem.badRequest(
          "An installed item's key is a device's id, d_….",
        );
      }
      if (item.key != caller.deviceId) {
        throw ServerProblem(
          403,
          'forbidden',
          'A device writes its own item of installed only (SPEC.md § 20.4).',
        );
      }
      if (!deleted && !_installedOk(item.value)) {
        throw ServerProblem.badRequest(
          'An installed item is {device, platform, apps, homebrew}.',
        );
      }
    }
    return item;
  }

  bool _wishOk(Object? value, String platform, String titleId) {
    if (value is! Map<String, Object?> ||
        value['platform'] != platform ||
        value['title_id'] != titleId ||
        !titleIdOk(platform, titleId)) {
      return false;
    }
    final name = value['name'];
    final note = value['note'];
    return (name == null ||
            name is String &&
                name.isNotEmpty &&
                limits.utf8Length(name) <= limits.nameBytes) &&
        (note == null ||
            note is String &&
                note.isNotEmpty &&
                limits.utf8Length(note) <= limits.noteBytes);
  }

  bool _installedOk(Object? value) {
    if (value is! Map<String, Object?>) {
      return false;
    }
    final device = value['device'];
    final platform = value['platform'];
    if (device is! String ||
        device.isEmpty ||
        limits.utf8Length(device) > limits.nameBytes ||
        platform is! String ||
        !vocabulary.isPlatform(platform)) {
      return false;
    }
    bool listOf(
      Object? list,
      String idKey,
      String numKey,
      bool Function(String) id,
    ) {
      if (list == null) {
        return true;
      }
      if (list is! List<Object?>) {
        return false;
      }
      for (final entry in list) {
        if (entry is! Map<String, Object?>) {
          return false;
        }
        final name = entry[idKey];
        final number = entry[numKey];
        if (name is! String ||
            !id(name) ||
            number is! int ||
            number < 0 ||
            number > limits.ijsonInteger) {
          return false;
        }
      }
      return true;
    }

    return listOf(
          value['apps'],
          'app_id',
          'version_code',
          vocabulary.coreId.hasMatch,
        ) &&
        listOf(value['homebrew'], 'id', 'build', vocabulary.isHomebrewId);
  }

  SyncCollection _syncPage(
    String collection,
    SyncRead read,
    List<StoredSync> items,
    String? next,
  ) => SyncCollection(
    schema: docs.schema,
    collection: collection,
    generation: read.generation,
    rev: read.rev,
    items: [for (final i in items) i.item],
    next: next,
  );

  /// `GET`, `PATCH` and `DELETE <base>/v1/sync/{collection}` (SPEC.md § 20.3
  /// to § 20.5).
  Future<ServerReply> _syncCollectionRoute(
    ServerRequest request,
    Caller caller,
    String collection,
  ) async {
    final store = _syncOf();
    if (!syncCollections.contains(collection)) {
      throw ServerProblem.notFound('No such collection.');
    }
    final q = _query(request);
    if (request.method == 'DELETE') {
      final user = _syncUser(caller, true);
      await store.erase(user, collection);
      _record('sync', {
        'collection': collection,
        'rev': 0,
      }, EventAudience(user: user));
      return _noContent(request);
    }
    if (request.method == 'PATCH') {
      final user = _syncUser(caller, true);
      final raw = _document(request);
      final listed = raw['items'];
      if (listed is List<Object?> && listed.length > syncWriteLimit) {
        throw ServerProblem(
          413,
          'too_large',
          'A write holds $syncWriteLimit items at most (SPEC.md § 13).',
        );
      }
      final write = _model(
        'A write is {schema, generation, items}.',
        () => SyncWrite.fromJson(raw),
      );
      if (write.items.isEmpty) {
        throw ServerProblem.badRequest('items lists the items written.');
      }
      if ({for (final i in write.items) i.key}.length != write.items.length) {
        throw ServerProblem.badRequest('Each key once in a write.');
      }
      final items = [
        for (final i in write.items) _syncItem(collection, i, caller),
      ];
      final before =
          (await store.overview(user, [
            collection,
          ])).collections[collection]?.$1 ??
          0;
      final kept = await _syncLock.run(
        () async => store.merge(
          user,
          collection,
          write.generation,
          items,
          ifMatch: request.headers['If-Match'],
          now: DateTime.now().millisecondsSinceEpoch,
          skew: _gate?.auth.skew ?? 300,
          limit: _syncItems,
        ),
      );
      if (kept.rev != before) {
        _record('sync', {
          'collection': collection,
          'rev': kept.rev,
        }, EventAudience(user: user));
      }
      return _jsonReply(
        request,
        200,
        _syncPage(collection, kept, kept.items, null).toJson(),
      );
    }
    final user = _syncUser(caller, false);
    final sinceText = q['since'];
    if (sinceText != null && !RegExp(r'^\d{1,15}$').hasMatch(sinceText)) {
      throw ServerProblem.badRequest('since is a revision, an integer.');
    }
    final read = await store.read(
      user,
      collection,
      sinceText == null ? null : int.parse(sinceText),
    );
    final page = _cursors.paginate(
      read.items,
      (i) => <Object>[i.rev, i.key],
      pageSize(q['page_size'], _size, _limit),
      q['cursor'],
      scopeOf(['sync', user, collection, sinceText]),
    );
    final reply = await _jsonReply(
      request,
      200,
      _syncPage(collection, read, page.items, page.next).toJson(),
    );
    reply.headers.set('Cache-Control', 'private, no-store');
    return reply;
  }
}
