// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

/// What a list of homebrew asks (SPEC.md § 8.5).
final class HomebrewOptions {
  /// The platform, the client's own by default.
  final String? platform;

  /// A text the name or the summary holds.
  final String? q;

  /// A kind (a lower-case word).
  final String? kind;

  /// A genre (a lower-case word).
  final String? genre;

  /// The size of a page.
  final int? pageSize;

  /// The cursor of the page.
  final String? cursor;

  /// Options of a list of homebrew.
  const HomebrewOptions({
    this.platform,
    this.q,
    this.kind,
    this.genre,
    this.pageSize,
    this.cursor,
  });

  /// The same options at another page.
  HomebrewOptions at(String? cursor) => HomebrewOptions(
    platform: platform,
    q: q,
    kind: kind,
    genre: genre,
    pageSize: pageSize,
    cursor: cursor,
  );
}

bool _listedWord(String word) =>
    RegExp(r'^[a-z][a-z0-9_]{0,31}$').hasMatch(word);

Uint8List _json(Object? body) =>
    Uint8List.fromList(utf8.encode(jsonEncode(body)));

/// Homebrew (SPEC.md § 8), cheats (§ 10) and requests (§ 11).
extension ClientShelf on Client {
  /// One page of homebrew entries (SPEC.md § 8.5), without their manifests.
  ///
  /// Throws a [DocumentException] when `kind` or `genre` is not a lower-case
  /// word (1 to 32 letters, digits and `_`, starting with a letter).
  Future<HomebrewPage> homebrewList([
    HomebrewOptions options = const HomebrewOptions(),
  ]) async {
    for (final (name, value) in [
      ('kind', options.kind),
      ('genre', options.genre),
    ]) {
      if (value != null && !_listedWord(value)) {
        throw DocumentException(
          'a lower-case word of 1 to 32 letters, digits and _',
          name,
        );
      }
    }
    final call = _Call('homebrew', '/homebrew')
      ..query = [
        ...Client._platformQuery(options.platform),
        for (final (name, value) in [
          ('q', options.q),
          ('kind', options.kind),
          ('genre', options.genre),
        ])
          if (value != null) (name, value),
        ...Client._listing(options.pageSize, options.cursor),
      ];
    return _document(
      (await _send(call)).body,
      'homebrew',
      HomebrewPage.fromJson,
    );
  }

  /// One entry, with its manifests (SPEC.md § 8.1).
  ///
  /// Check it before installing anything of it: [checkPackage], then
  /// [installPlan].
  Future<Homebrew> homebrewEntry(String id, {String? platform}) async {
    _checkId(id, 'id');
    final call = _Call('homebrew entry', '/homebrew/${quote(id)}')
      ..query = Client._platformQuery(platform);
    return _document(
      (await _send(call)).body,
      'homebrew entry',
      Homebrew.fromJson,
    );
  }

  /// The entries whose build is above the installed one (SPEC.md § 8.5);
  /// [installed] is `(id, build)`.
  ///
  /// Throws a [DocumentException] when there is nothing installed to ask
  /// about, an id is not one, or a build is negative.
  Future<HomebrewPage> homebrewUpdates(
    List<(String, int)> installed, [
    HomebrewOptions options = const HomebrewOptions(),
  ]) async {
    if (options.platform == null && _options.platform == null) {
      throw const DocumentException(
        'homebrew updates need a platform (SPEC.md § 4.3)',
        'platform',
      );
    }
    if (installed.isEmpty) {
      throw const DocumentException('name what is installed', 'installed');
    }
    for (final (id, build) in installed) {
      _checkId(id, 'installed');
      if (build < 0) {
        throw const DocumentException('a build is not negative', 'installed');
      }
    }
    final call = _Call('homebrew updates', '/homebrew/updates')
      ..method = 'POST'
      ..query = [
        ...Client._platformQuery(options.platform),
        ...Client._listing(options.pageSize, options.cursor),
      ]
      ..body = _json({
        'schema': schema,
        'installed': [
          for (final (id, build) in installed)
            <String, Object?>{'id': id, 'build': build},
        ],
      })
      ..jsonBody = true;
    return _document(
      (await _send(call)).body,
      'homebrew updates',
      HomebrewPage.fromJson,
    );
  }

  /// A homebrew's package, checked against what [entry] promised
  /// ([checkPackage]) and written to [sink]: kept only once its size and
  /// SHA-256 are right.
  ///
  /// Throws what [checkPackage] and [download] throw.
  Future<void> downloadPackage(
    Homebrew entry,
    Package package,
    DownloadSink sink,
  ) async {
    await checkPackage(entry, package);
    if (package.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return download(
      _onOriginUrl(package.file, 'download'),
      sink,
      Expected(sha256: package.sha256, size: package.size),
    );
  }

  // Cheats (SPEC.md § 10).

  /// The cheat sets of a build (SPEC.md § 10): a build may have several, from
  /// several sources.
  Future<CheatSets> cheatSets(
    String titleId, {
    String? buildId,
    String? platform,
  }) async {
    _checkId(titleId, 'title_id');
    if (buildId != null) {
      _checkId(buildId, 'build_id');
    }
    final call = _Call('cheats', '/cheats')
      ..query = [
        ...Client._platformQuery(platform),
        ('title_id', titleId),
        if (buildId != null) ('build_id', buildId),
      ];
    return _document((await _send(call)).body, 'cheats', CheatSets.fromJson);
  }

  /// The text of a cheat set, checked against its `size` and `sha256`, at
  /// most 1 MiB (SPEC.md § 10). Write it where the profile says
  /// ([cheatPath]).
  ///
  /// Throws an [IntegrityException] when it is not what the set says.
  Future<Uint8List> cheatText(CheatSet set) async {
    if (set.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    if (set.size > cheatSet) {
      throw const DocumentException('a cheat set is 1 MiB at most', 'size');
    }
    _checkId(set.id, 'id');
    if (_base == null) {
      await handshake();
    }
    final sink = MemorySink();
    await download(
      _v1('/cheats/${quote(set.id)}'),
      sink,
      Expected(sha256: set.sha256, size: set.size),
      resume: false,
    );
    return sink.bytes;
  }

  void _checkCheatWrite(CheatWrite write) {
    if (utf8Length(write.text) > cheatSet) {
      throw const DocumentException('a cheat set is 1 MiB at most', 'text');
    }
    final note = write.note;
    if (note != null && utf8Length(note) > noteBytes) {
      throw const DocumentException('a note is 120 bytes at most', 'note');
    }
    _checkId(write.titleId, 'title_id');
  }

  /// Adds a cheat set (scope `cheats.write`): `201` with the new set, `409`
  /// ([ProblemKind.conflict]) when it exists (then replace it).
  Future<CheatSet> cheatAdd(CheatWrite write) async {
    _checkCheatWrite(write);
    final call = _Call('cheat add', '/cheats')
      ..method = 'POST'
      ..statuses = const [201]
      ..body = _json(write.toJson())
      ..jsonBody = true;
    return _document((await _send(call)).body, 'cheat add', CheatSet.fromJson);
  }

  /// Replaces a cheat set (scope `cheats.write`).
  Future<void> cheatReplace(String id, CheatWrite write) async {
    _checkCheatWrite(write);
    _checkId(id, 'id');
    final call = _Call('cheat replace', '/cheats/${quote(id)}')
      ..method = 'PUT'
      ..statuses = const []
      ..emptyStatuses = const [204]
      ..body = _json(write.toJson())
      ..jsonBody = true;
    await _send(call);
  }

  /// Deletes a cheat set (scope `cheats.write`).
  Future<void> cheatDelete(String id) async {
    _checkId(id, 'id');
    final call = _Call('cheat delete', '/cheats/${quote(id)}')
      ..method = 'DELETE'
      ..statuses = const []
      ..emptyStatuses = const [204];
    await _send(call);
  }

  // Requests (SPEC.md § 11).

  /// The account's own requests of the platform, newest first.
  Future<TitleRequests> requests({String? platform}) async {
    final call = _Call('requests', '/requests')
      ..query = Client._platformQuery(platform);
    return _document(
      (await _send(call)).body,
      'requests',
      TitleRequests.fromJson,
    );
  }

  /// Asks for a game the server does not have: `201` with the new request, or
  /// `200` with the open one for the same title.
  Future<TitleRequest> requestTitle(String titleId, {String? platform}) async {
    _checkId(titleId, 'title_id');
    final call = _Call('request', '/requests')
      ..method = 'POST'
      ..statuses = const [200, 201]
      ..body = _json({
        'schema': schema,
        'title_id': titleId,
        'platform': ?platform,
      })
      ..jsonBody = true;
    return _document(
      (await _send(call)).body,
      'request',
      TitleRequest.fromJson,
    );
  }

  /// Withdraws the account's own request, whatever its status (`404` for
  /// another account's request).
  Future<void> requestWithdraw(String id) async {
    _checkId(id, 'id');
    final call = _Call('request withdraw', '/requests/${quote(id)}')
      ..method = 'DELETE'
      ..statuses = const []
      ..emptyStatuses = const [204];
    await _send(call);
  }
}
