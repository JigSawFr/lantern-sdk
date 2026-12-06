// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The routes of the families that read the library besides `library` itself:
/// `titles` (SPEC.md § 7), `changes` (§ 6.4), `sections` (§ 6.5), `homebrew`
/// (§ 8) and `cheats` (§ 10), with the images a title shows (§ 7.1).
///
/// Each of them leaves out what the caller's rating cap hides (SPEC.md § 5.6):
/// a title above it, its apps and cheat sets, a homebrew above it.

const List<String> _read = ['GET', 'HEAD'];

/// A cheat set's source (SPEC.md § 10): 1 to 64 letters, digits, spaces and
/// `. ' ( ) -`, a letter or a digit first, no space last.
bool _sourceOk(String text) {
  final chars = text.runes.map(String.fromCharCode).toList();
  if (chars.isEmpty || chars.length > 64) {
    return false;
  }
  final word = RegExp(r'^[\p{L}\p{N}]$', unicode: true);
  if (!word.hasMatch(chars.first) || chars.last == ' ') {
    return false;
  }
  return chars.skip(1).every((c) => word.hasMatch(c) || ' .\'()-'.contains(c));
}

// One run of blanks is read by one \s* only: two that share it cost O(N^2) on
// a line of N blanks then a stray character, and freeze the isolate.
final RegExp _cheatLine = RegExp(
  r'^\s*(?:(?:\[[^\]]{0,255}\]|\{[^}]{0,255}\}|[0-9A-Fa-f]{8}(?:\s+[0-9A-Fa-f]{8})*)\s*)?$',
);

/// A line of a cheat set in Atmosphère's or Luma3DS's format: a `[name]`, a
/// `{master}`, or words of 8 hex digits (Annex A).
bool _cheatLineOk(String line) => _cheatLine.hasMatch(line);

/// The scope a family is read or written with.
String _scopeOfFamily(String family) => switch (family) {
  'cheats.write' => 'cheats.write',
  'saves' || 'encrypted_saves' => 'saves',
  'requests' => 'requests',
  'admin' || 'admin.requests' => 'admin',
  'events' => 'events',
  'sync' => 'sync.read',
  _ => 'library',
};

/// The languages of an `Accept-Language` header, best first (`q=0` left out).
List<String> _acceptLanguages(String? header) {
  final found = <(double, int, String)>[];
  final parts = (header ?? '').split(',');
  for (var i = 0; i < parts.length; i++) {
    final pieces = parts[i].trim().split(';');
    final tag = pieces.first.trim();
    if (tag.isEmpty || tag == '*') {
      continue;
    }
    var q = 1.0;
    for (final param in pieces.skip(1)) {
      final at = param.indexOf('=');
      if (at > 0 && param.substring(0, at).trim().toLowerCase() == 'q') {
        final n = double.tryParse(param.substring(at + 1).trim());
        q = n != null && n.isFinite ? n : 0.0;
      }
    }
    if (q > 0) {
      found.add((-q, i, tag));
    }
  }
  found.sort((a, b) {
    final c = a.$1.compareTo(b.$1);
    return c != 0 ? c : a.$2.compareTo(b.$2);
  });
  return [for (final f in found) f.$3];
}

/// What a rating cap hides (SPEC.md § 5.6): the titles above a token's cap,
/// their apps, their cheat sets and each homebrew above it, everywhere. A
/// title the library does not describe is unrated.
final class _Hider {
  final RatingCap? _cap;
  final Map<(String, String), List<Rating>> _rated;

  const _Hider(this._cap, this._rated);

  /// Whether the title ([platform], [titleId]), its apps and its cheat sets are
  /// hidden.
  bool hides(String platform, String titleId) {
    final cap = _cap;
    return cap != null &&
        hiddenByCap(_rated[(platform, titleId)] ?? const <Rating>[], cap);
  }

  /// Whether what has [ratings] (a title's sheet, a homebrew's) is hidden.
  bool hidesRated(List<Rating>? ratings) =>
      hiddenByCap(ratings ?? const <Rating>[], _cap);

  /// Whether the homebrew [entry] is hidden.
  bool hidesHomebrew(Homebrew entry) => hidesRated(entry.ratings);
}

extension _Families on LanternServer {
  /// Whether the server has the family: the library's, or what the server
  /// itself decides (`changes` needs a journal, writing cheat sets needs
  /// accounts to hold the scope).
  bool _offers(String family) => switch (family) {
    'library' => true,
    'changes' => _lib.journal != null,
    'events' => _hub != null,
    'sync' => _gate != null && _sync != null,
    'peers' => _grantKey != null,
    'cheats.write' =>
      _gate != null && _lib.offers('cheats') && _lib.writesCheats,
    'saves' => _gate != null && _saves != null,
    'encrypted_saves' => _gate != null && (_saves?.encrypted ?? false),
    'requests' => _gate != null && _requests != null,
    'admin' => _gate?.auth.admin != null,
    'admin.requests' => _gate?.auth.admin != null && _requests != null,
    final other => _lib.offers(other),
  };

  Future<_Hider> _hider(Caller caller) async {
    final cap = caller.ratingCap;
    final rated = <(String, String), List<Rating>>{};
    if (cap != null && _lib.offers('titles')) {
      for (final t in await _lib.titles(const [])) {
        rated[(t.platform, t.titleId)] = t.ratings ?? const <Rating>[];
      }
    }
    return _Hider(cap, rated);
  }

  /// The release of each title that has one, as a number that grows with the
  /// date (`YYYY`, `YYYY-MM` or `YYYY-MM-DD`), by platform and title id.
  Future<Map<(String, String), int>> _releases() async {
    final out = <(String, String), int>{};
    if (!_lib.offers('titles')) {
      return out;
    }
    final form = RegExp(r'^(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?$');
    for (final t in await _lib.titles(const [])) {
      final m = t.release == null ? null : form.firstMatch(t.release!);
      if (m != null) {
        out[(t.platform, t.titleId)] =
            int.parse(m[1]!) * 10000 +
            int.parse(m[2] ?? '0') * 100 +
            int.parse(m[3] ?? '0');
      }
    }
    return out;
  }

  List<String> _languages(ServerRequest request) =>
      _acceptLanguages(request.headers['Accept-Language']);

  /// The routes of a path that these families take, empty for any other.
  List<_Route> _familyRoutes(List<String> segments) {
    _Route route(String family, List<String> methods, _Handler handler) =>
        _Route(family, methods, handler);
    final n = segments.length;
    final first = n > 0 ? segments[0] : '';
    if (first == 'admin') {
      return _adminRoutes(segments);
    }
    if (n == 1) {
      return switch (first) {
        // Long polling is `changes` with `wait`: it needs events, not a journal
        'changes' => [
          route(
            _lib.journal != null ? 'changes' : 'events',
            _read,
            (r, c, s) => _changes(r, c),
          ),
        ],
        'events' => [
          route('events', ['GET'], (r, c, s) => _events(r, c)),
        ],
        'sync' => [
          route('sync', [
            'GET',
            'HEAD',
            'DELETE',
          ], (r, c, s) => _syncRoot(r, c)),
        ],
        'titles' => [route('titles', _read, (r, c, s) => _titles(r, c))],
        'homebrew' => [
          route('homebrew', _read, (r, c, s) => _homebrewList(r, c)),
        ],
        'sections' => [route('sections', _read, (r, c, s) => _sections(r, c))],
        'cheats' => [
          route('cheats', _read, (r, c, s) => _cheatList(r, c)),
          route('cheats.write', ['POST'], (r, c, s) => _cheatPost(r)),
        ],
        'saves' => [route('saves', _read, (r, c, s) => _saveList(r, c))],
        'requests' => [
          route('requests', [
            'GET',
            'HEAD',
            'POST',
          ], (r, c, s) => _requestsRoute(r, c)),
        ],
        _ => const [],
      };
    }
    if (n == 2 && segments[1].isNotEmpty) {
      final second = segments[1];
      return switch (first) {
        'media' => [route('titles', _read, (r, c, s) => _media(r, second))],
        'sync' => [
          route('sync', [
            'GET',
            'HEAD',
            'PATCH',
            'DELETE',
          ], (r, c, s) => _syncCollectionRoute(r, c, second)),
        ],
        'titles' when second == 'changes' => [
          route('titles', _read, (r, c, s) => _titleChanges(r, c)),
        ],
        'titles' => [route('titles', _read, (r, c, s) => _title(r, c, second))],
        'homebrew' when second == 'updates' => [
          route('homebrew', ['POST'], (r, c, s) => _homebrewUpdates(r, c)),
        ],
        'homebrew' => [
          route('homebrew', _read, (r, c, s) => _homebrewOne(r, c, second)),
        ],
        'cheats' => [
          route('cheats', _read, (r, c, s) => _cheatText(r, c, second)),
          route('cheats.write', [
            'PUT',
            'DELETE',
          ], (r, c, s) => _cheatWrite(r, second)),
        ],
        'saves' => [
          route('saves', ['POST'], (r, c, s) => _savePost(r, c, second)),
        ],
        'uploads' => [
          route('saves', [
            'HEAD',
            'PATCH',
            'DELETE',
          ], (r, c, s) => _uploadRoute(r, c, second)),
        ],
        'requests' => [
          route('requests', [
            'DELETE',
          ], (r, c, s) => _requestDelete(r, c, second)),
        ],
        _ => const [],
      };
    }
    if (n == 3 && segments[1] == 'sha256' && segments[2].isNotEmpty) {
      final sha = segments[2];
      if (first == 'grants') {
        return [route('peers', _read, (r, c, s) => _grant(r, c, sha))];
      }
      if (first == 'chunks') {
        return [route('deltas', _read, (r, c, s) => _chunks(r, c, sha))];
      }
    }
    if (n >= 3 && first == 'saves' && segments[1].isNotEmpty) {
      final title = segments[1];
      if (n == 3 && segments[2] == 'uploads') {
        return [
          route('saves', ['POST'], (r, c, s) => _uploadOpen(r, c, title)),
        ];
      }
      if (n == 3 && segments[2].isNotEmpty) {
        final id = segments[2];
        return [
          route('saves', [
            'GET',
            'HEAD',
            'DELETE',
          ], (r, c, s) => _saveOne(r, c, title, id)),
        ];
      }
    }
    return const [];
  }

  ServerProblem get _notOffered =>
      ServerProblem.notFound('This server does not offer it.');

  Journal _journal() => _lib.journal ?? (throw _notOffered);

  String _sinceToken(String kind, String epoch, int position) =>
      _forms.seal(kind, {'e': epoch, 'n': position});

  /// The position a token names: 400 when the server never gave it, 410 when
  /// it is too old for the journal (another epoch, before [oldest], or after
  /// [current]).
  int _sincePosition(
    String kind,
    String token,
    String epoch,
    int oldest,
    int current,
  ) {
    final raw = _forms.open(kind, token);
    if (raw is! Map<String, Object?>) {
      throw ServerProblem.badRequest(
        'Unknown since token: one this server never gave.',
      );
    }
    final position = raw['n'];
    if (position is! int || position < 0) {
      throw ServerProblem.badRequest('Unknown since token.');
    }
    if (raw['e'] != epoch || position < oldest || position > current) {
      throw ServerProblem.gone(
        'Token too old for this server: read them all again.',
      );
    }
    return position;
  }

  // Changes (SPEC.md § 6.4, § 7.3).

  /// `GET <base>/v1/changes` (SPEC.md § 6.4).
  Future<ServerReply> _changes(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final wait = q['wait'];
    if (wait != null) {
      if (_hub == null) {
        throw _notOffered;
      }
      return _longPoll(request, caller, q, wait);
    }
    if (_lib.journal == null) {
      throw _notOffered;
    }
    final platform = _platformOf(request, q, false);
    final journal = _journal();
    final current = journal.position;
    final hub = _hub;
    final token = hub == null
        ? _sinceToken('s', journal.epoch, current)
        : _token(hub.seq, current);
    var added = <App>[];
    var removed = <String>[];
    final since = q['since'];
    if (since != null) {
      final after = _sincePosition(
        's',
        since,
        journal.epoch,
        journal.oldest,
        current,
      );
      final changes = await journal.appChanges(after, platform);
      final hider = await _hider(caller);
      added = [
        for (final a in changes.added)
          if (a.platform != 'web' && !hider.hides(a.platform, a.titleId))
            _complete(a),
      ];
      removed = changes.removed;
    }
    return _jsonReply(
      request,
      200,
      Changes(
        schema: docs.schema,
        added: added,
        removed: removed,
        since: token,
      ).toJson(),
    );
  }

  /// `GET <base>/v1/titles/changes` (SPEC.md § 7.3): § 6.4's rules for titles.
  Future<ServerReply> _titleChanges(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final journal = _journal();
    final current = journal.position;
    final token = _sinceToken('t', journal.epoch, current);
    var titles = <Title>[];
    var removed = <RemovedTitle>[];
    final since = q['since'];
    if (since != null) {
      final after = _sincePosition(
        't',
        since,
        journal.epoch,
        journal.oldest,
        current,
      );
      final changes = await journal.titleChanges(
        after,
        platform,
        _languages(request),
      );
      final hider = await _hider(caller);
      titles = [
        for (final t in changes.titles)
          if (!hider.hidesRated(t.ratings)) t,
      ];
      removed = changes.removed;
    }
    return _jsonReply(
      request,
      200,
      TitleChanges(
        schema: docs.schema,
        titles: titles,
        removed: removed,
        since: token,
        more: false,
      ).toJson(),
    );
  }

  // Titles (SPEC.md § 7).

  /// The titles of the platform the client named, or of every one.
  Future<List<Title>> _titlesOf(
    ServerRequest request,
    Caller caller,
    String? platform,
  ) async {
    final hider = await _hider(caller);
    return [
      for (final t in await _lib.titles(_languages(request)))
        if ((platform == null || t.platform == platform) &&
            !hider.hidesRated(t.ratings))
          t,
    ];
  }

  /// `GET <base>/v1/titles?ids=` (SPEC.md § 7.2).
  Future<ServerReply> _titles(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final ids = [
      for (final i in (q['ids'] ?? '').split(','))
        if (i.isNotEmpty) i,
    ];
    if (ids.isEmpty) {
      throw ServerProblem.badRequest(
        'ids lists the title ids, comma-separated.',
      );
    }
    if (ids.length > limits.titlesAtOnce) {
      throw ServerProblem.badRequest(
        'At most ${limits.titlesAtOnce} ids at once.',
      );
    }
    if (!ids.every(vocabulary.coreId.hasMatch)) {
      throw ServerProblem.badRequest(
        'A title id is 1 to 128 letters, digits, ".", "_" and "-".',
      );
    }
    final titles =
        [
          for (final t in await _titlesOf(request, caller, platform))
            if (ids.contains(t.titleId)) t,
        ]..sort(
          (a, b) =>
              compareKeys([a.platform, a.titleId], [b.platform, b.titleId]),
        );
    final unknown = <String>[];
    for (final id in ids) {
      if (titles.every((t) => t.titleId != id) && !unknown.contains(id)) {
        unknown.add(id);
      }
    }
    return _jsonReply(
      request,
      200,
      Titles(schema: docs.schema, titles: titles, unknown: unknown).toJson(),
    );
  }

  /// `GET <base>/v1/titles/{title_id}` (SPEC.md § 7.1).
  Future<ServerReply> _title(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final found = [
      for (final t in await _titlesOf(request, caller, platform))
        if (t.titleId == id) t,
    ];
    final title = _one(found, 'title');
    return _jsonReply(
      request,
      200,
      Title.fromJson(title.toJson()..['schema'] = docs.schema).toJson(),
    );
  }

  /// `GET <base>/v1/media/{name}` (SPEC.md § 7.1, L-7.1-2): an image a title
  /// shows, content-addressed, with a long cache lifetime.
  Future<ServerReply> _media(ServerRequest request, String name) async {
    _query(request);
    final suffix = '/v1/media/$name';
    final shown = (await _lib.titles(const [])).any(
      (t) => [
        ?t.icon,
        ?t.banner,
        ...?t.screenshots,
      ].any((image) => image.url.endsWith(suffix)),
    );
    if (!shown) {
      throw ServerProblem.notFound('No such image.');
    }
    final file = await _lib.media(name);
    final reply = _serveFile(request, file);
    if (reply.status == 200 || reply.status == 206 || reply.status == 304) {
      final kind = request.headers.contains('Authorization')
          ? 'private'
          : 'public';
      reply.headers.set('Cache-Control', '$kind, max-age=31536000, immutable');
    }
    return reply;
  }

  // Sections (SPEC.md § 6.5).

  /// `GET <base>/v1/sections`.
  Future<ServerReply> _sections(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final apps = await _visibleApps(caller);
    final sections = await _lib.sections(_languages(request));
    final shelves = <Section>[];
    for (final section in sections) {
      final ids = <String>[];
      for (final id in section.apps) {
        if (!ids.contains(id) &&
            apps.any(
              (a) => a.id == id && (platform == null || a.platform == platform),
            )) {
          ids.add(id);
        }
      }
      // A shelf of nothing this caller sees is left out.
      if (ids.isNotEmpty) {
        shelves.add(
          Section(
            id: section.id,
            title: section.title,
            apps: ids,
            extra: section.extra,
          ),
        );
      }
    }
    return _jsonReply(
      request,
      200,
      Sections(schema: docs.schema, sections: shelves).toJson(),
    );
  }

  // Homebrew (SPEC.md § 8).

  /// The homebrew the caller's rating cap does not hide.
  Future<List<Homebrew>> _homebrewOf(
    ServerRequest request,
    Caller caller,
  ) async {
    final hider = await _hider(caller);
    return [
      for (final e in await _lib.homebrew(_languages(request)))
        if (!hider.hidesHomebrew(e)) e,
    ];
  }

  /// An entry as a listing shows it: without its manifests (SPEC.md § 8.2).
  Homebrew _listed(Homebrew entry) {
    final json = entry.toJson()..remove('schema');
    Map<String, Object?> bare(Object? package) =>
        (package! as Map<String, Object?>)..remove('manifest');
    bare(json['package']);
    final packages = json['packages'];
    if (packages is List<Object?>) {
      packages.forEach(bare);
    }
    return Homebrew.fromJson(json);
  }

  SortKey _homebrewKey(Homebrew entry) => [
    caselessKey(entry.name),
    entry.platform,
    entry.id,
  ];

  /// An entry's kind as a reader reads it: one it does not know, or none, is
  /// `app` (L-8.1-1).
  String _kindOf(Homebrew entry) {
    final kind = entry.kind;
    return kind != null && vocabulary.kinds.contains(kind) ? kind : 'app';
  }

  Future<ServerReply> _homebrewPage(
    ServerRequest request,
    Map<String, String> q,
    List<Homebrew> entries,
    String scope,
  ) {
    final size = pageSize(q['page_size'], _size, _limit);
    final page = _cursors.paginate(
      entries,
      _homebrewKey,
      size,
      q['cursor'],
      scope,
    );
    return _jsonReply(
      request,
      200,
      HomebrewPage(
        schema: docs.schema,
        total: page.total,
        items: [for (final e in page.items) _listed(e)],
        next: page.next,
      ).toJson(),
    );
  }

  /// `GET <base>/v1/homebrew` (SPEC.md § 8.5).
  Future<ServerReply> _homebrewList(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final text = q['q'];
    final kind = q['kind'];
    final genre = q['genre'];
    if (kind != null && !vocabulary.word.hasMatch(kind)) {
      throw ServerProblem.badRequest(
        'kind is a lower-case word, such as app, game, port or tool.',
      );
    }
    if (genre != null && !vocabulary.word.hasMatch(genre)) {
      throw ServerProblem.badRequest(
        'genre is a lower-case word, such as adventure or puzzle.',
      );
    }
    if ((q['sort'] ?? 'name') != 'name') {
      throw ServerProblem.badRequest('homebrew is sorted by name.');
    }
    if (text != null && utf8.encode(text).length > 256) {
      throw ServerProblem.badRequest('q is 256 bytes at most.');
    }
    final needle = text == null ? null : caselessKey(text);
    final entries = [
      for (final e in await _homebrewOf(request, caller))
        if ((platform == null || e.platform == platform) &&
            (kind == null || _kindOf(e) == kind) &&
            (genre == null || (e.genres ?? const <String>[]).contains(genre)) &&
            (needle == null || caselessKey(e.name).contains(needle)))
          e,
    ];
    final scope = scopeOf(['homebrew', platform, text, kind, genre]);
    return _homebrewPage(request, q, entries, scope);
  }

  /// `GET <base>/v1/homebrew/{id}` (SPEC.md § 8.1): the entry, with its
  /// manifests.
  Future<ServerReply> _homebrewOne(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    if (!vocabulary.isHomebrewId(id)) {
      throw ServerProblem.notFound('No such homebrew.');
    }
    final found = [
      for (final e in await _homebrewOf(request, caller))
        if (e.id == id && (platform == null || e.platform == platform)) e,
    ];
    final entry = _one(found, 'homebrew');
    return _jsonReply(
      request,
      200,
      Homebrew.fromJson(entry.toJson()..['schema'] = docs.schema).toJson(),
    );
  }

  /// `POST <base>/v1/homebrew/updates` (SPEC.md § 8.5): the entries newer than
  /// what is installed.
  Future<ServerReply> _homebrewUpdates(
    ServerRequest request,
    Caller caller,
  ) async {
    final q = _query(request);
    final raw = _document(request);
    final body = _model(
      'installed is a list of {id, build}.',
      () => HomebrewUpdatesRequest.fromJson(raw),
    );
    final platform = _platformOf(request, q, true) ?? '';
    if (body.installed.any(
      (i) => !vocabulary.isHomebrewId(i.id) || i.build < 0,
    )) {
      throw ServerProblem.badRequest('installed is a list of {id, build}.');
    }
    final builds = <String, int>{};
    for (final i in body.installed) {
      final known = builds[i.id];
      builds[i.id] = known == null || i.build > known ? i.build : known;
    }
    final listed = builds.entries.toList()
      ..sort((a, b) => compareKeys([a.key], [b.key]));
    final newer = [
      for (final e in await _homebrewOf(request, caller))
        if (e.platform == platform &&
            builds.containsKey(e.id) &&
            e.build > builds[e.id]!)
          e,
    ];
    final scope = scopeOf([
      'updates',
      platform,
      [
        for (final b in listed) [b.key, b.value],
      ],
    ]);
    return _homebrewPage(request, q, newer, scope);
  }

  // Cheats (SPEC.md § 10).

  /// `GET <base>/v1/cheats`.
  Future<ServerReply> _cheatList(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final titleId = q['title_id'];
    final buildId = q['build_id'];
    if (titleId != null && !vocabulary.coreId.hasMatch(titleId)) {
      throw ServerProblem.badRequest(
        'title_id is 1 to 128 letters, digits, ".", "_" and "-".',
      );
    }
    if (buildId != null && !vocabulary.buildId.hasMatch(buildId)) {
      throw ServerProblem.badRequest(
        'build_id is 1 to 64 letters, digits, ".", "_" and "-".',
      );
    }
    final hider = await _hider(caller);
    final sets = [
      for (final c in await _lib.cheats())
        if (!hider.hides(c.platform, c.titleId) &&
            (platform == null || c.platform == platform) &&
            (titleId == null || c.titleId == titleId) &&
            (buildId == null || c.buildId == buildId))
          c,
    ];
    SortKey key(CheatSet c) => [
      c.platform,
      c.titleId,
      c.buildId ?? '',
      caselessKey(c.source ?? ''),
      c.id,
    ];
    sets.sort((a, b) => compareKeys(key(a), key(b)));
    return _jsonReply(
      request,
      200,
      CheatSets(schema: docs.schema, cheats: sets).toJson(),
    );
  }

  /// `GET <base>/v1/cheats/{id}`: the set's text, as a file (SPEC.md § 6.6).
  Future<ServerReply> _cheatText(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final hider = await _hider(caller);
    final known = (await _lib.cheats()).any(
      (c) =>
          c.id == id &&
          (platform == null || c.platform == platform) &&
          !hider.hides(c.platform, c.titleId),
    );
    if (!known) {
      throw ServerProblem.notFound('No such cheat set.');
    }
    return _serveFile(request, await _lib.cheatFile(id));
  }

  /// A cheat set to write, checked (SPEC.md § 10, § 13, Annex A): its platform,
  /// title and build in the profile's forms, its source and note, its text
  /// within 1 MiB and in the platform's format.
  CheatDraft _cheatDraft(ServerRequest request) {
    final raw = _document(request, bodyLimit);
    final write = _model(
      'A cheat set is {schema, platform, title_id, build_id, text, …}.',
      () => CheatWrite.fromJson(raw),
    );
    if (!vocabulary.platform.hasMatch(write.platform)) {
      throw ServerProblem.badRequest(
        "platform is a platform's name (SPEC.md § 4.3).",
      );
    }
    final known = profile(write.platform);
    final cheats = known?.cheats;
    if (known != null && cheats == null) {
      throw ServerProblem.badRequest(
        '${write.platform} has no cheats (Annex A).',
      );
    }
    if (!titleIdOk(write.platform, write.titleId)) {
      throw ServerProblem.badRequest(
        'title_id is not a title id of ${write.platform}.',
      );
    }
    final form = cheats?.buildId;
    final build = write.buildId;
    if (form != null && !(build != null && form.hasMatch(build))) {
      throw ServerProblem.badRequest(
        "build_id is the game's build, in ${write.platform}'s form (Annex A).",
      );
    }
    if (build != null && !vocabulary.buildId.hasMatch(build)) {
      throw ServerProblem.badRequest(
        'build_id is 1 to 64 letters, digits, ".", "_" and "-".',
      );
    }
    final source = write.source ?? 'Lantern';
    if (!_sourceOk(source)) {
      throw ServerProblem.badRequest(
        'source is 1 to 64 letters, digits, spaces and . \' ( ) -, a letter or a '
        'digit first.',
      );
    }
    final note = write.note;
    if (note != null &&
        (limits.printable(note, limits.noteBytes) != note ||
            note.contains('\n'))) {
      throw ServerProblem.badRequest(
        'note: 120 bytes at most, without control characters.',
      );
    }
    if (utf8.encode(write.text).length > limits.cheatSet) {
      throw ServerProblem(
        413,
        'too_large',
        'A cheat set is ${limits.cheatSet} bytes at most (SPEC.md § 13).',
      );
    }
    if (write.text.runes.any(
      (c) => (c < 0x20 && c != 0x09 && c != 0x0a && c != 0x0d) || c == 0x7f,
    )) {
      throw ServerProblem.badRequest('text has a control character.');
    }
    switch (cheats?.format) {
      case 'atmosphere' || 'gateshark':
        final lines = const LineSplitter().convert(write.text);
        final bad = lines.indexWhere((l) => !_cheatLineOk(l));
        if (bad >= 0) {
          throw ServerProblem.badRequest(
            'line ${bad + 1} is neither a [name] nor words of 8 hex digits '
            '(Annex A).',
          );
        }
      case 'json':
        try {
          jsonDecode(write.text);
        } on FormatException {
          throw ServerProblem.badRequest('text is a set in JSON (Annex A).');
        }
    }
    return CheatDraft(
      platform: write.platform,
      titleId: write.titleId,
      buildId: build,
      source: source,
      note: note,
      text: write.text,
    );
  }

  /// Runs [body] when no other write of a cheat set runs, so that two writes
  /// cannot both find the set absent.
  Future<T> _onlyOneCheat<T>(Future<T> Function() body) async {
    final before = _cheatsTail;
    final done = Completer<void>();
    _cheatsTail = done.future;
    await before;
    try {
      return await body();
    } finally {
      done.complete();
    }
  }

  /// `POST <base>/v1/cheats` (SPEC.md § 10): 201 with the new set, 409 for one
  /// that exists.
  Future<ServerReply> _cheatPost(ServerRequest request) async {
    _query(request);
    final draft = _cheatDraft(request);
    return _onlyOneCheat(() async {
      for (final c in await _lib.cheats()) {
        if (c.platform == draft.platform &&
            c.titleId == draft.titleId &&
            c.buildId == draft.buildId &&
            c.source == draft.source) {
          throw ServerProblem(
            409,
            'conflict',
            'This set exists, ${c.id}: PUT replaces it (SPEC.md § 10).',
          );
        }
      }
      final made = await _lib.writeCheat(draft, null);
      return _jsonReply(
        request,
        201,
        CheatSet.fromJson(made.toJson()..['schema'] = docs.schema).toJson(),
      );
    });
  }

  ServerReply _noContent(ServerRequest request) {
    final headers = Headers();
    _setCaching(headers, request);
    return ServerReply(204, headers);
  }

  /// `PUT` and `DELETE <base>/v1/cheats/{id}` (SPEC.md § 10): 204.
  Future<ServerReply> _cheatWrite(ServerRequest request, String id) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    return _onlyOneCheat(() async {
      final found = [
        for (final c in await _lib.cheats())
          if (c.id == id && (platform == null || c.platform == platform)) c,
      ];
      if (found.isEmpty) {
        throw ServerProblem.notFound('No such cheat set.');
      }
      final set = found.first;
      if (request.method == 'DELETE') {
        await _lib.deleteCheat(set.id);
        return _noContent(request);
      }
      final draft = _cheatDraft(request);
      if (draft.platform != set.platform ||
          draft.titleId != set.titleId ||
          draft.buildId != set.buildId ||
          draft.source != set.source) {
        throw ServerProblem.badRequest(
          "PUT replaces a set's text and note; its platform, title, build and "
          'source stay.',
        );
      }
      await _lib.writeCheat(draft, set.id);
      return _noContent(request);
    });
  }
}

/// The one item found by id; 404 for none and 400 when several platforms have
/// it (SPEC.md § 4.3).
T _one<T>(List<T> found, String what) {
  if (found.isEmpty) {
    throw ServerProblem.notFound('No such $what on this server.');
  }
  if (found.length > 1) {
    throw ServerProblem.badRequest(
      'Several platforms have it: name one (Lantern-Platform).',
    );
  }
  return found.first;
}
