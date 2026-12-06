// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A library served over Lantern (SPEC.md): a [LanternServer] that answers a
/// [ServerRequest] with a [ServerReply], over a [LanternLibrary] the
/// application implements.
///
/// The server listens to nothing itself: whatever listens (`server_io.dart`'s
/// [serve] over `dart:io`, `shelf.dart`'s handler, or a few lines over any
/// HTTP server) hands it requests.
///
/// This version serves the family `library` (the handshake, the apps, what a
/// device is missing, the files with ranges and their digest), the families
/// that read the library besides it (`titles`, `changes`, `sections`,
/// `homebrew`, `cheats`, which a [LanternLibrary] offers), the way to a
/// token: pairing (SPEC.md § 5.2), invitations (§ 5.5) and signed requests
/// (§ 5.4), and what belongs to accounts: save backups (`saves`,
/// `encrypted_saves`, § 9, in [ServerOptions.saves]), `requests` (§ 11, in
/// [ServerOptions.requests]) and the administration (`admin`, § 5.7, given
/// [ServerAuth.admin]). Given no
/// [ServerOptions.auth], it serves the library to everyone, the scope `library`
/// for each, and refuses a request that carries a token with 401, as § 4.2
/// says of a token the server does not know. Given a [ServerAuth] (the accounts
/// and the tokens the application keeps), it pairs devices, takes tokens bound
/// to a device key and checks the signature of each request they carry, and
/// answers an anonymous call as the library is public or private. TLS is the
/// application's (SPEC.md § 2): the server does not check that a plain request
/// comes from a loopback address, whatever listens does.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io' as io;
import 'dart:typed_data';

import 'package:libcompress/libcompress.dart' show BrotliCodec, ZstdCodec;

import '../bytes.dart' show fromBase64, toBase64, toHex;
import '../client.dart' show Entropy, secureEntropy;
import '../digest.dart' show digestSha256, formatDigest, sha256Hex;
import '../documents.dart' as docs show schema, schemaOf;
import '../error.dart';
import '../generated/models.dart' hide scopes;
import '../generated/models.dart' as gen show scopes;
import '../homebrew.dart' show caselessKey;
import '../limits.dart' as limits;
import '../missing.dart' show missingApps;
import '../peers.dart' show signGrant;
import '../profiles.dart' show profile, titleIdOk;
import '../ratings.dart' show capProblem, hiddenByCap, stricterCap;
import '../signatures.dart';
import '../sync.dart' show parseSyncTime, syncCollections, syncWriteLimit;
import '../transport.dart' show Headers;
import '../variants.dart' show formatWord, requiresToken, wordsMax;
import '../vocabulary.dart' as vocabulary;
import 'auth.dart';
import 'compression_cache.dart';
import 'events.dart';
import 'library.dart';
import 'message.dart';
import 'problem.dart';
import 'requests.dart';
import 'saves.dart';
import 'seal.dart';
import 'sync.dart';
import 'time.dart';

part 'cors.dart';
part 'events_routes.dart';
part 'peers_routes.dart';
part 'sync_routes.dart';
part 'families.dart';
part 'files.dart';
part 'pairing.dart';
part 'respond.dart';
part 'saves_routes.dart';
part 'requests_routes.dart';
part 'admin_routes.dart';

/// A request body above this many bytes is a 413 here, well within SPEC.md
/// § 13's 32 MiB.
const int bodyLimit = 3 << 20;

const int _documentLimit = 1 << 20;

/// The path of the handshake at the root of an origin (SPEC.md § 4.2).
const String wellKnown = '/.well-known/lantern';

const int _hstsMin = 15552000;

/// What is told of a failure in the server: the request, and what failed.
typedef ErrorHook = void Function(ServerRequest request, Object error);

/// What a [LanternServer] is made with.
final class ServerOptions {
  /// The server's `uid`, a random UUID of version 4 or 7 that never changes
  /// (SPEC.md § 4.2).
  final String uid;

  /// The server's name.
  final String name;

  /// The path every route lives under (`/api/lantern` by default).
  final String base;

  /// The application's name, as the handshake says it; empty is left out.
  final String softwareName;

  /// Its version; empty is left out.
  final String softwareVersion;

  /// A message for people (SPEC.md § 4.2), in [language]; empty is none.
  final String motd;

  /// The language of [motd] (`en` by default).
  final String language;

  /// The most items on a page, 1 to 1000 (500 by default).
  final int pageLimit;

  /// What a request without `page_size` gets (100 by default).
  final int defaultPageSize;

  /// The secret that seals cursors; random bytes by default, so a cursor given
  /// before a restart is then refused as one the server never gave. Keep one
  /// for cursors that survive restarts.
  final Uint8List secret;

  /// How long a cursor is good, seconds (one hour by default).
  final int cursorLifetime;

  /// Fixes the handshake's list of platforms; by default, those of the
  /// library's apps.
  final List<String>? platforms;

  /// The origins whose pages may read the server (`https://app.example.org`),
  /// or `*`; none until named (SPEC.md § 2.5).
  final List<String> corsOrigins;

  /// Sends `Strict-Transport-Security` on every answer, over TLS or not (behind
  /// a proxy that ends it); an answer over TLS always carries it.
  final bool hsts;

  /// Its `max-age` in seconds (31536000 by default, six months at least).
  final int hstsMaxAge;

  /// How long a request body may take in all before the server gives up on
  /// it (408), however slowly it drips: 5 minutes by default.
  final Duration bodyTimeout;

  /// How long a request body may stall, with no byte coming, before the
  /// server gives up on it (408): 30 seconds by default.
  final Duration bodyIdleTimeout;

  /// Told of what fails in the server (a library's error), before it answers
  /// 500.
  final ErrorHook? onError;

  /// How the server knows who calls and pairs devices (SPEC.md § 5); `null`,
  /// the default, serves the library to everyone and takes no token.
  final ServerAuth? auth;

  /// Save backups the server keeps (SPEC.md § 9); `null` offers none. They
  /// belong to accounts: it needs [auth].
  final SaveOptions? saves;

  /// Where the requests of the accounts are kept (SPEC.md § 11); `null` offers
  /// none. They belong to accounts: it needs [auth].
  final RequestStore? requests;

  /// Where the random bytes of the server's own come from: the cursors' secret
  /// when none is given, the epoch of the events.
  final Entropy entropy;

  /// Sync (SPEC.md § 20): where the accounts' collections are kept; `null`
  /// offers none. It belongs to accounts: it needs [auth].
  final SyncStore? sync;

  /// `limits.sync_items`: the items a collection holds at most (10000 by
  /// default, 1 to 100000).
  final int syncItems;

  /// Grants (SPEC.md § 19.3), with these options; `null` offers none: the
  /// family `peers` needs them.
  final PeersOptions? peers;

  /// Events (SPEC.md § 18): the stream and the long poll, with these limits;
  /// `null`, the default, offers none.
  final EventOptions? events;

  /// The clock, in Unix seconds, for the cursors, the signatures and the
  /// pairings; the system's by default.
  final int Function() clock;

  /// Options with the given [uid] and [name]. [entropy] draws the cursors'
  /// secret when none is given.
  ServerOptions({
    required this.uid,
    required this.name,
    this.base = '/api/lantern',
    this.softwareName = '',
    this.softwareVersion = '',
    this.motd = '',
    this.language = 'en',
    this.pageLimit = 500,
    this.defaultPageSize = 100,
    Uint8List? secret,
    this.cursorLifetime = 3600,
    this.platforms,
    this.corsOrigins = const <String>[],
    this.hsts = false,
    this.hstsMaxAge = 31536000,
    this.bodyTimeout = const Duration(minutes: 5),
    this.bodyIdleTimeout = const Duration(seconds: 30),
    this.onError,
    this.auth,
    this.saves,
    this.requests,
    this.events,
    this.sync,
    this.syncItems = 10000,
    this.peers,
    int Function()? clock,
    this.entropy = secureEntropy,
  }) : secret = secret ?? _drawSecret(entropy),
       clock = clock ?? _systemClock;
}

Uint8List _drawSecret(Entropy entropy) {
  final secret = Uint8List(32);
  entropy(secret);
  return secret;
}

int _systemClock() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

/// A random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one
/// from a hardware address.
bool _validUid(String uid) => RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
).hasMatch(uid);

/// Who calls, as the request says.
enum CallerState {
  /// No token.
  anonymous('anonymous'),

  /// A token of an account that works.
  active('active'),

  /// A token of a frozen account.
  frozen('frozen');

  /// The word the handshake says.
  final String word;
  const CallerState(this.word);
}

/// Who calls and what they may do.
final class Caller {
  /// Anonymous, active or frozen.
  final CallerState state;

  /// The account's name, when there is a token.
  final String? name;

  /// The scopes the call holds.
  final List<String> scopes;

  /// Whether the token is bound to a device key.
  final bool bound;

  /// The cap on what is rated.
  final RatingCap? ratingCap;

  /// The device's name.
  final String? device;

  /// The device's id.
  final String? deviceId;

  /// A caller.
  const Caller({
    required this.state,
    this.name,
    required this.scopes,
    this.bound = false,
    this.ratingCap,
    this.device,
    this.deviceId,
  });
}

typedef _Handler =
    Future<ServerReply> Function(
      ServerRequest request,
      Caller caller,
      List<String> segments,
    );

final class _Route {
  final String family;
  final List<String> methods;
  final _Handler handler;
  const _Route(this.family, this.methods, this.handler);
}

/// What the parts of the server share.
abstract class _Core {
  String get base;
  Sealer get _forms;
  Set<String> get _origins;
  bool get _hsts;
  int get _hstsAge;
  _Gate? get _gate;
  int get _bodyMax;
  int _now();
  ServerProblem _failed(ServerRequest request, Object error);
  void _record(
    String event,
    Map<String, Object?> data, [
    // ignore: unused_element_parameter
    EventAudience audience = const EventAudience(),
  ]);
}

/// The server: an answer for each [ServerRequest].
final class LanternServer extends _Core
    with _CorsPart, _FilesPart, _AuthPart, _PairingPart {
  final LanternLibrary _lib;
  final String _uid;
  final String _name;

  /// The server's `uid` (SPEC.md § 4.2).
  String get uid => _uid;

  /// The server's name.
  String get name => _name;

  /// The path every route lives under.
  @override
  final String base;
  final (String, String?)? _software;
  final (String, String)? _motd;
  final int _limit;
  final int _size;
  final List<String>? _fixed;
  final Cursors _cursors;
  @override
  final Sealer _forms;
  @override
  final Set<String> _origins;
  @override
  final bool _hsts;
  @override
  final int _hstsAge;
  final ErrorHook? _onError;
  final Duration _bodyTimeout;
  final Duration _bodyIdle;
  @override
  final _Gate? _gate;
  final int Function() _clock;
  Future<void> _cheatsTail = Future<void>.value();
  final SaveOptions? _saves;
  final RequestStore? _requests;
  final SyncStore? _sync;
  final int _syncItems;
  final _Serial _syncLock = _Serial();
  final Future<SigningKey>? _grantKey;
  final int _grantLifetime;
  final EventHub? _hub;
  final EventOptions? _eventOptions;
  final Map<String, int> _openStreams = <String, int>{};
  final _Serial _savesLock = _Serial();
  final _Serial _requestsLock = _Serial();

  LanternServer._(this._lib, ServerOptions o, this._fixed, this._origins)
    : _uid = o.uid,
      _name = limits.clip(o.name, limits.nameBytes),
      base = o.base,
      _software = o.softwareName.isEmpty
          ? null
          : (
              o.softwareName,
              o.softwareVersion.isEmpty ? null : o.softwareVersion,
            ),
      _motd = o.motd.isEmpty ? null : (o.motd, o.language),
      _limit = o.pageLimit,
      _size = o.defaultPageSize,
      _cursors = Cursors(Sealer(o.secret), o.cursorLifetime, o.clock),
      _forms = Sealer(o.secret),
      _hsts = o.hsts,
      _hstsAge = o.hstsMaxAge,
      _onError = o.onError,
      _bodyTimeout = o.bodyTimeout,
      _bodyIdle = o.bodyIdleTimeout,
      _gate = o.auth == null ? null : _Gate(o.auth!),
      _saves = o.saves,
      _requests = o.requests,
      _sync = o.sync,
      _syncItems = o.syncItems,
      _grantKey = o.peers == null
          ? null
          : o.peers!.seed == null
          ? SigningKey.fromSeed(_drawSecret(o.entropy))
          : SigningKey.fromSeed(o.peers!.seed!),
      _grantLifetime = o.peers?.lifetime ?? 600,
      _hub = o.events == null
          ? null
          : EventHub(keep: o.events!.keep, entropy: o.entropy),
      _eventOptions = o.events,
      _clock = o.clock {
    final hub = _hub;
    if (hub != null || _requests != null) {
      _lib.subscribe((List<LibraryChange> changes) {
        unawaited(
          _libraryChanged(changes).catchError((Object error) {
            _onError?.call(
              ServerRequest(method: 'EVENT', path: '$base/v1/events'),
              error,
            );
          }),
        );
      });
    }
  }

  /// A server over [library].
  ///
  /// Throws a [DocumentException] when an option is not what SPEC.md allows:
  /// a `uid` that is not a random UUID, a `base` that is not a path, a page
  /// limit beyond 1000, a platform or an origin that is not one.
  factory LanternServer(LanternLibrary library, ServerOptions options) {
    if (!_validUid(options.uid)) {
      throw const DocumentException(
        'a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), '
            'never one from a hardware address',
        'uid',
      );
    }
    if (options.name.isEmpty) {
      throw const DocumentException('a server needs a name', 'name');
    }
    if (!options.base.startsWith('/') || options.base.endsWith('/')) {
      throw const DocumentException('a path such as /api/lantern', 'base');
    }
    if (options.pageLimit < 1 || options.pageLimit > limits.pageItems) {
      throw DocumentException(
        '1 to ${limits.pageItems} (SPEC.md § 13)',
        'page_limit',
      );
    }
    if (options.defaultPageSize < 1) {
      throw const DocumentException('a positive integer', 'default_page_size');
    }
    if (options.hstsMaxAge < _hstsMin) {
      throw const DocumentException(
        '15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)',
        'hsts_max_age',
      );
    }
    if (options.secret.isEmpty) {
      throw const DocumentException('no secret for the cursors', 'secret');
    }
    if (options.cursorLifetime < 1) {
      throw const DocumentException('a lifetime above zero', 'cursor_lifetime');
    }
    final auth = options.auth;
    if (auth != null) {
      final problem = _validAuth(auth);
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
    }
    final events = options.events;
    if (events != null) {
      final problem = events.problem;
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
    }
    final peers = options.peers;
    if (peers != null) {
      if (peers.lifetime < 1 || peers.lifetime > 900) {
        throw const DocumentException(
          'a grant lives 900 seconds at most (SPEC.md § 19.3)',
          'peers.lifetime',
        );
      }
      final seed = peers.seed;
      if (seed != null && seed.length != 32) {
        throw const DocumentException('a 32-byte seed', 'peers.seed');
      }
    }
    if (options.syncItems < 1 || options.syncItems > 100000) {
      throw const DocumentException('1 to 100000 (SPEC.md § 13)', 'sync_items');
    }
    final saves = options.saves;
    if (auth == null &&
        (saves != null || options.requests != null || options.sync != null)) {
      throw const DocumentException(
        'backups, requests and sync belong to accounts: give auth',
        'auth',
      );
    }
    if (saves != null) {
      final problem = saves.limits.problem;
      if (problem != null) {
        throw DocumentException(problem.$2, problem.$1);
      }
      final room = saves.limits.body > bodyLimit
          ? saves.limits.body
          : bodyLimit;
      if (saves.limits.chunk > room) {
        throw DocumentException(
          'at most $room bytes: a chunk is a request body',
          'saves.limits.chunk',
        );
      }
    }
    List<String>? fixed;
    final platforms = options.platforms;
    if (platforms != null) {
      for (final p in platforms) {
        if (!vocabulary.isPlatform(p)) {
          throw DocumentException(
            '"$p" is not a platform\'s name',
            'platforms',
          );
        }
      }
      fixed = (platforms.toSet().toList())..sort();
    }
    final origins = <String>{};
    for (final origin in options.corsOrigins) {
      if (origin != '*' && !_originForm.hasMatch(origin)) {
        throw DocumentException(
          '"$origin" is not an origin (https://app.example.org) or *',
          'cors_origins',
        );
      }
      origins.add(origin);
    }
    return LanternServer._(library, options, fixed, origins);
  }

  /// Records an event of the application's own: each caller gets it when its
  /// scopes, account and platform allow (SPEC.md § 18.2), the scope being its
  /// type's unless the [audience] says. Nothing without [ServerOptions.events].
  @override
  void _record(
    String event,
    Map<String, Object?> data, [
    EventAudience audience = const EventAudience(),
  ]) {
    _hub?.emit(
      event,
      data,
      audience: audience,
      position: _lib.journal?.position ?? 0,
    );
  }

  /// Tells the streams something of the application's own happened (an event
  /// of [type], with [data]); [audience] says who may see it.
  void emit(
    String type,
    Map<String, Object?> data, {
    EventAudience audience = const EventAudience(),
  }) => _record(type, data, audience);

  /// The server stops: every stream gets `shutdown`, then ends (SPEC.md § 18.2,
  /// L-18.2-2). A client connects again after [retry] seconds at least.
  void shutdown({int retry = 30}) => _hub?.shutdown(retry);

  /// The most a request body may be: a longer one is a 413. Save backups sent
  /// in one request may make it longer than [bodyLimit].
  int get requestBodyLimit => _bodyMax;

  /// The most a request body may take in all ([ServerOptions.bodyTimeout]).
  Duration get requestBodyTimeout => _bodyTimeout;

  /// The most a request body may stall ([ServerOptions.bodyIdleTimeout]).
  Duration get requestBodyIdleTimeout => _bodyIdle;

  @override
  int get _bodyMax {
    final body = _saves?.limits.body ?? 0;
    return body > bodyLimit ? body : bodyLimit;
  }

  /// Whether [path] is one of the server's: the handshake, or below its base.
  bool owns(String path) =>
      path == wellKnown ||
      _corsRoute(path) ||
      (_gate != null && _gate.auth.pairPath == path);

  @override
  int _now() => _clock();

  /// The answer to [request]. It never throws: a failure of the server answers
  /// 500 `internal` (SPEC.md § 12).
  Future<ServerReply> handle(ServerRequest request) async {
    ServerReply reply;
    try {
      reply = await _dispatch(request);
    } on Object catch (error) {
      reply = _problemReply(request, _failed(request, error));
    }
    _decorate(request, reply);
    return reply;
  }

  /// Told of a failure: it answers 500.
  @override
  ServerProblem _failed(ServerRequest request, Object error) {
    try {
      _onError?.call(request, error);
    } on Object {
      // A hook that fails changes nothing for the caller
    }
    return ServerProblem.internal();
  }

  Future<ServerReply> _dispatch(ServerRequest request) async {
    if (request.method == 'OPTIONS' && _corsRoute(request.path)) {
      return _preflight(request);
    }
    try {
      final fault = request.bodyFault;
      if (fault != null && owns(request.path)) {
        throw switch (fault) {
          BodyFault.tooLarge => ServerProblem(
            413,
            'too_large',
            'At most $_bodyMax bytes in a request.',
          ),
          BodyFault.timedOut => ServerProblem(
            408,
            'bad_request',
            'The request body did not arrive in time.',
            title: 'Request timeout',
          ),
        };
      }
      return await _route(request);
    } on ServerProblem catch (problem) {
      return _problemReply(request, problem);
    }
  }

  Future<ServerReply> _route(ServerRequest request) async {
    final path = request.path;
    final notFound = ServerProblem.notFound('No such route on this server.');
    final gate = _gate;
    if (gate != null && path == gate.auth.pairPath) {
      return _pairPage(request);
    }
    final v1 = '$base/v1';
    if (path == wellKnown || path == v1 || path == '$v1/') {
      final caller = await _caller(request);
      if (request.method != 'GET' && request.method != 'HEAD') {
        throw ServerProblem.methodNotAllowed(['GET', 'HEAD']);
      }
      _query(request);
      return _handshake(request, caller);
    }
    if (!path.startsWith('$v1/')) {
      throw notFound;
    }
    final segments = <String>[];
    for (final part in path.substring(v1.length + 1).split('/')) {
      final decoded = _percentDecode(part);
      if (decoded == null) {
        throw notFound;
      }
      segments.add(decoded);
    }
    if (gate != null) {
      // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
      if (segments.length == 1 && segments[0] == 'pairing') {
        if (request.method != 'POST') {
          throw ServerProblem.methodNotAllowed(['POST']);
        }
        return _pairStart(request);
      }
      if (segments.length == 2 &&
          segments[0] == 'pairing' &&
          segments[1].isNotEmpty) {
        if (request.method != 'GET') {
          throw ServerProblem.methodNotAllowed(['GET']);
        }
        return _pairPoll(request, segments[1]);
      }
    }
    final routes = <_Route>[
      if (segments.length == 1 && segments[0] == 'apps')
        _Route('library', ['GET', 'HEAD'], (r, c, s) async => _apps(r, c)),
      if (segments.length == 2 &&
          segments[0] == 'apps' &&
          segments[1] == 'missing')
        _Route('library', ['POST'], (r, c, s) async => _missing(r, c)),
      if (segments.length == 2 &&
          segments[0] == 'files' &&
          segments[1].isNotEmpty)
        _Route('library', ['GET', 'HEAD'], (r, c, s) => _file(r, c, s[1])),
      ..._familyRoutes(segments),
    ];
    // A route of a family the server does not have is not one; so a method of
    // a family it has not (writing cheat sets) is one the route does not take.
    routes.removeWhere((r) => !_offers(r.family));
    if (routes.isEmpty) {
      throw notFound;
    }
    final caller = await _caller(request);
    final route = routes.where((r) => r.methods.contains(request.method));
    if (route.isEmpty) {
      final allowed = <String>{for (final r in routes) ...r.methods}.toList();
      throw ServerProblem.methodNotAllowed(allowed);
    }
    _allow(caller, _scopeOfFamily(route.first.family));
    return route.first.handler(request, caller, segments);
  }

  Future<List<String>> _platforms(List<App> apps) async {
    final fixed = _fixed;
    if (fixed != null) {
      return fixed;
    }
    final found = <String>{for (final a in apps) a.platform};
    if (_lib.offers('titles')) {
      found.addAll([for (final t in await _lib.titles(const [])) t.platform]);
    }
    if (_lib.offers('homebrew')) {
      found.addAll([for (final h in await _lib.homebrew(const [])) h.platform]);
    }
    if (_lib.offers('cheats')) {
      found.addAll([for (final c in await _lib.cheats()) c.platform]);
    }
    return (found..remove('web')).toList()..sort();
  }

  App _complete(App app) {
    if (app.file.contains('/')) {
      return app;
    }
    return App(
      id: app.id,
      platform: app.platform,
      titleId: app.titleId,
      appId: app.appId,
      type: app.type,
      versionCode: app.versionCode,
      versionName: app.versionName,
      name: app.name,
      size: app.size,
      format: app.format,
      requires: app.requires,
      includes: app.includes,
      sha256: app.sha256,
      added: app.added,
      file: filePath(base, app.file),
      atlas: app.atlas,
      installedSize: app.installedSize,
      mirrors: app.mirrors,
      chunks: app.chunks,
      extra: app.extra,
    );
  }

  Future<List<App>> _allApps() async => [
    for (final a in await _lib.apps())
      if (a.platform != 'web') _complete(a), // nothing is of `web` (Annex A.7)
  ];

  /// The handshake (SPEC.md § 4.2): the same at `/.well-known/lantern` and at
  /// `<base>/v1/`, for every caller.
  Future<ServerReply> _handshake(ServerRequest request, Caller caller) async {
    final apps = await _allApps();
    final features = <String, int>{for (final f in vocabulary.families) f: 0};
    // A family is offered to the callers that hold its scope (SPEC.md § 4.2).
    for (final family in const [
      'library',
      'titles',
      'changes',
      'sections',
      'homebrew',
      'cheats',
      'saves',
      'encrypted_saves',
      'requests',
      'admin',
      'events',
      'sync',
      'peers',
      'deltas',
    ]) {
      if (_offers(family) && _allows(caller, _scopeOfFamily(family))) {
        features[family] = docs.schema;
      }
    }
    // Whoever reaches the server may pair, with a key (SPEC.md § 4.2).
    if (_gate != null) {
      features['pairing'] = docs.schema;
      features['signatures'] = docs.schema;
    }
    final gate = _gate;
    final hello = Handshake(
      schema: docs.schema,
      uid: _uid,
      name: _name,
      software: _software == null
          ? null
          : Software(name: _software.$1, version: _software.$2),
      base: base,
      versions: const [1],
      platforms: await _platforms(apps),
      motd: _motd?.$1,
      account: Account(
        name: caller.name,
        state: caller.state.word,
        scopes: caller.scopes,
        bound: caller.name == null ? null : caller.bound,
        ratingCap: caller.ratingCap,
      ),
      auth: gate == null
          ? null
          : HandshakeAuth(
              bearerOnly: gate.auth.bearerOnly,
              skew: gate.auth.skew,
            ),
      features: features,
      limits: Limits(
        pageSize: _limit,
        saveBody: _saves?.limits.body,
        saveSize: _saves?.limits.size,
        savesKeptPerTitle: _saves?.limits.kept,
        heartbeat: features['events'] == docs.schema
            ? _eventOptions?.heartbeat
            : null,
        eventStreams: features['events'] == docs.schema
            ? _eventOptions?.streams
            : null,
        wait: features['events'] == docs.schema ? _eventOptions?.wait : null,
        syncItems: features['sync'] == docs.schema ? _syncItems : null,
      ),
      peers: features['peers'] == docs.schema
          ? HandshakePeers(
              key: toBase64((await _grantKey!).publicKey),
              grantLifetime: _grantLifetime,
            )
          : null,
      language: _motd?.$2,
    );
    final reply = await _jsonReply(request, 200, hello.toJson());
    final motd = _motd;
    if (motd != null) {
      reply.headers.set('Content-Language', motd.$2);
    }
    return reply;
  }

  Future<ServerReply> _appsPage(
    ServerRequest request,
    Map<String, String> q,
    List<App> apps,
    String scope,
    _Sort sort,
  ) async {
    final size = pageSize(q['page_size'], _size, _limit);
    final releases = sort == _Sort.byRelease
        ? await _releases()
        : const <(String, String), int>{};
    final page = _cursors.paginate(
      apps,
      (a) => sort.key(a, releases),
      size,
      q['cursor'],
      scope,
    );
    return _jsonReply(
      request,
      200,
      AppsPage(
        schema: docs.schema,
        total: page.total,
        items: page.items,
        next: page.next,
      ).toJson(),
    );
  }

  Future<List<App>> _visibleApps(Caller caller) async {
    final apps = await _allApps();
    if (caller.ratingCap == null) {
      return apps;
    }
    final hider = await _hider(caller);
    return [
      for (final a in apps)
        if (!hider.hides(a.platform, a.titleId)) a,
    ];
  }

  Future<ServerReply> _apps(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final kind = q['type'] ?? '';
    final titleId = q['title_id'] ?? '';
    final text = q['q'] ?? '';
    final format = q['format'] ?? '';
    if (kind.isNotEmpty && !vocabulary.word.hasMatch(kind)) {
      throw ServerProblem.badRequest(
        'type is a lower-case word, such as base, update or dlc.',
      );
    }
    if (titleId.isNotEmpty && !vocabulary.coreId.hasMatch(titleId)) {
      throw ServerProblem.badRequest(
        'title_id is 1 to 128 letters, digits, ".", "_" and "-".',
      );
    }
    if (utf8.encode(text).length > 256) {
      throw ServerProblem.badRequest('q is 256 bytes at most.');
    }
    final sort = _Sort.of(q);
    final needle = caselessKey(text);
    final found = [
      for (final a in await _visibleApps(caller))
        if ((platform == null || a.platform == platform) &&
            (kind.isEmpty || a.type == kind) &&
            (format.isEmpty || a.format == format) &&
            (titleId.isEmpty || a.titleId == titleId) &&
            (text.isEmpty || caselessKey(a.name ?? '').contains(needle)))
          a,
    ];
    final scope = scopeOf([
      'apps',
      platform ?? '',
      kind,
      format,
      titleId,
      text,
      sort.word,
    ]);
    return _appsPage(request, q, found, scope, sort);
  }

  /// `POST <base>/v1/apps/missing` (SPEC.md § 6.3).
  Future<ServerReply> _missing(ServerRequest request, Caller caller) async {
    final q = _query(request);
    final raw = _document(request);
    final formats = _words(raw, 'formats', formatWord);
    final satisfies = _words(raw, 'satisfies', requiresToken);
    final wanted = _model(
      'installed is a list of {app_id, version_code}, want a list.',
      () => MissingRequest.fromJson(raw),
    );
    final platform = _platformOf(request, q, true) ?? '';
    for (final i in wanted.installed) {
      if (!vocabulary.coreId.hasMatch(i.appId) || i.versionCode < 0) {
        throw ServerProblem.badRequest(
          'installed is a list of {app_id, version_code}.',
        );
      }
    }
    if (wanted.want.isEmpty ||
        wanted.want.any((w) => w != 'base' && w != 'update' && w != 'dlc')) {
      throw ServerProblem.badRequest('want lists base, update or dlc.');
    }
    final sort = _Sort.of(q);
    final all = await _visibleApps(caller);
    final found = missingApps(
      all,
      platform,
      wanted.installed,
      wanted.want,
      formats: formats,
      satisfies: satisfies,
    );
    final installed =
        [
          for (final i in wanted.installed) [i.appId, i.versionCode],
        ]..sort((a, b) {
          final c = (a[0] as String).compareTo(b[0] as String);
          return c != 0 ? c : (a[1] as int).compareTo(b[1] as int);
        });
    final wants = wanted.want.toSet().toList()..sort();
    final scope = scopeOf([
      'missing',
      platform,
      installed,
      wants,
      formats,
      satisfies,
      sort.word,
    ]);
    return _appsPage(request, q, found, scope, sort);
  }

  /// `GET <base>/v1/files/{id}` (SPEC.md § 6.6).
  Future<ServerReply> _file(
    ServerRequest request,
    Caller caller,
    String id,
  ) async {
    if (await _fileHidden(caller, id)) {
      throw ServerProblem.notFound('No such file.');
    }
    final file = await _lib.file(id);
    return _serveFile(request, file);
  }

  Future<bool> _fileHidden(Caller caller, String id) async {
    if (caller.ratingCap == null) {
      return false;
    }
    final hider = await _hider(caller);
    final tail = '/files/$id';
    if ((await _allApps()).any(
      (a) => a.file.endsWith(tail) && hider.hides(a.platform, a.titleId),
    )) {
      return true;
    }
    if (_lib.offers('homebrew')) {
      for (final e in await _lib.homebrew(const [])) {
        if (hider.hidesHomebrew(e) &&
            [e.package, ...?e.packages].any((p) => p.file.endsWith(tail))) {
          return true;
        }
      }
    }
    return false;
  }
}

/// Runs one body at a time, in the order asked: a store's reads and writes
/// that must not interleave (a count, then an addition) go through one.
final class _Serial {
  Future<void> _tail = Future<void>.value();

  Future<T> run<T>(Future<T> Function() body) async {
    final before = _tail;
    final done = Completer<void>();
    _tail = done.future;
    await before;
    try {
      return await body();
    } finally {
      done.complete();
    }
  }
}

enum _Sort {
  byName('name'),
  byAdded('added'),
  byRelease('release');

  final String word;
  const _Sort(this.word);

  static _Sort of(Map<String, String> q) => switch (q['sort']) {
    null || 'name' => _Sort.byName,
    'added' => _Sort.byAdded,
    'release' => _Sort.byRelease,
    _ => throw ServerProblem.badRequest('sort is name, added, release.'),
  };

  SortKey key(App app, Map<(String, String), int> releases) => switch (this) {
    _Sort.byAdded => <Object>[
      -(app.added == null ? 0 : parseRfc3339(app.added!) ?? 0),
      app.id,
    ],
    // Newest first by the title's release; an app of a title with none comes
    // last, by id.
    _Sort.byRelease => switch (releases[(app.platform, app.titleId)]) {
      final day? => <Object>[0, -day, app.id],
      null => <Object>[1, 0, app.id],
    },
    _Sort.byName => <Object>[caselessKey(app.name ?? ''), app.id],
  };
}

/// An optional array of a missing request (`formats`, `satisfies`: SPEC.md
/// § 6.3): `null` when absent; 400 when it is not an array of at most 16 words
/// of the form. An empty array is a filter, so it is not `null`.
List<String>? _words(Map<String, Object?> doc, String name, RegExp form) {
  if (!doc.containsKey(name)) {
    return null;
  }
  final raw = doc[name];
  if (raw is! List<Object?> || raw.length > wordsMax) {
    throw ServerProblem.badRequest('$name is an array of at most 16 words.');
  }
  final out = <String>[];
  for (final item in raw) {
    if (item is String && form.hasMatch(item)) {
      out.add(item);
    } else {
      throw ServerProblem.badRequest(
        '$name holds a word that is not of the form "$name" takes.',
      );
    }
  }
  return out;
}

/// [segment] with its `%XX` escapes read; `null` for a bad escape or bytes
/// that are not UTF-8.
String? _percentDecode(String segment) {
  try {
    return Uri.decodeComponent(segment);
  } on Object {
    return null;
  }
}
