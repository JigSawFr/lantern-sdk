// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The client: a server's library read over a [Transport] (SPEC.md § 4 to
/// § 6), its handshake, the requests it signs, its lists and its downloads.
///
/// The client does no input or output of its own, and draws its random bytes
/// and reads its clock from what it is given ([ClientOptions]).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'chunks.dart';
import 'digest.dart';
import 'documents.dart';
import 'download.dart';
import 'e2e.dart';
import 'error.dart';
import 'events.dart';
import 'generated/models.dart';
import 'homebrew.dart';
import 'http.dart';
import 'limits.dart';
import 'pairing.dart';
import 'peers.dart';
import 'problem.dart';
import 'release.dart';
import 'signatures.dart';
import 'sync.dart';
import 'transport.dart';
import 'vocabulary.dart' show families;

part 'client_admin.dart';
part 'client_delta.dart';
part 'client_encrypted.dart';
part 'client_events.dart';
part 'client_pairing.dart';
part 'client_saves.dart';
part 'client_shelf.dart';
part 'client_sources.dart';
part 'client_sync.dart';

const int _errorBody = 1 << 16;
const List<String> _missingWants = <String>['base', 'update', 'dlc'];
const List<String> _sorts = <String>['name', 'added', 'release'];

/// Fills a buffer with random bytes, which the caller provides: the library
/// draws none itself where it can be told not to (device keys, nonces).
typedef Entropy = void Function(Uint8List buffer);

/// The random bytes of the platform (`Random.secure`, on the VM and in
/// browsers).
void secureEntropy(Uint8List buffer) {
  final random = Random.secure();
  for (var i = 0; i < buffer.length; i++) {
    buffer[i] = random.nextInt(256);
  }
}

/// The time, in Unix seconds.
double systemTime() => DateTime.now().millisecondsSinceEpoch / 1000;

/// A route or schema a server said is going away (SPEC.md § 3.4).
final class Deprecation {
  /// What was called.
  final String what;

  /// `Deprecation`.
  final String since;

  /// `Sunset`, when the server said.
  final String? sunset;

  /// The `Link` of `rel="deprecation"`, when there is one.
  final String? link;

  /// A deprecation.
  const Deprecation({
    required this.what,
    required this.since,
    this.sunset,
    this.link,
  });

  @override
  bool operator ==(Object other) =>
      other is Deprecation &&
      other.what == what &&
      other.since == since &&
      other.sunset == sunset &&
      other.link == link;

  @override
  int get hashCode => Object.hash(what, since, sunset, link);
}

/// What a client is made with.
final class ClientOptions {
  /// The caller's platform (`Lantern-Platform`).
  final String? platform;

  /// `Accept-Language`.
  final String? acceptLanguage;

  /// The wait for an answer's headers, then between two reads of its body.
  final Duration timeout;

  /// `User-Agent`.
  final String userAgent;

  /// The time, in Unix seconds; the system clock by default.
  final double Function() clock;

  /// The random bytes; the platform's by default.
  final Entropy entropy;

  /// The server's base path when it is known (otherwise the handshake gives
  /// it).
  final String? base;

  /// Options; every one has a default.
  const ClientOptions({
    this.platform,
    this.acceptLanguage,
    this.timeout = const Duration(seconds: 30),
    this.userAgent = defaultUserAgent,
    this.clock = systemTime,
    this.entropy = secureEntropy,
    this.base,
  });
}

/// Options of a list of apps.
final class AppsOptions {
  /// The platform, when it is not the client's.
  final String? platform;

  /// Items per page.
  final int? pageSize;

  /// The cursor of the page to read.
  final String? cursor;

  /// `type`: `base`, `update`, `dlc`.
  final String? kind;

  /// `title_id`.
  final String? titleId;

  /// `q`, a search.
  final String? q;

  /// `sort`: `name`, `added` or `release`.
  final String? sort;

  /// `format`.
  final String? format;

  /// Options of a list.
  const AppsOptions({
    this.platform,
    this.pageSize,
    this.cursor,
    this.kind,
    this.titleId,
    this.q,
    this.sort,
    this.format,
  });

  /// The same options at another page.
  AppsOptions at(String? cursor) => AppsOptions(
    platform: platform,
    pageSize: pageSize,
    cursor: cursor,
    kind: kind,
    titleId: titleId,
    q: q,
    sort: sort,
    format: format,
  );
}

/// Options of [Client.missing].
final class MissingOptions {
  /// The platform, when it is not the client's.
  final String? platform;

  /// Items per page.
  final int? pageSize;

  /// The cursor.
  final String? cursor;

  /// The formats the device reads.
  final List<String> formats;

  /// What the device satisfies.
  final List<String> satisfies;

  /// Options of `missing`.
  const MissingOptions({
    this.platform,
    this.pageSize,
    this.cursor,
    this.formats = const <String>[],
    this.satisfies = const <String>[],
  });

  /// The same options at another page.
  MissingOptions at(String? cursor) => MissingOptions(
    platform: platform,
    pageSize: pageSize,
    cursor: cursor,
    formats: formats,
    satisfies: satisfies,
  );
}

/// One call to the server.
final class _Call {
  final String what;
  final String path;
  String method = 'GET';
  String? url;
  List<(String, String)> query = <(String, String)>[];
  bool wellKnown = false;
  Uint8List? body;
  bool jsonBody = false;
  final List<(String, String)> headers = <(String, String)>[];
  List<int> statuses = const <int>[200];

  /// The statuses that carry no document (`204`): the body is dropped.
  List<int> emptyStatuses = const <int>[];

  /// The wait for the answer's headers and between two reads, when it is not
  /// the client's (a long poll waits longer).
  Duration? timeout;

  /// Sent without the account's token and key (a pairing starts so).
  bool anonymous = false;

  /// The key that signs when the call is [anonymous] (a pairing's poll).
  SigningKey? signer;

  _Call(this.what, this.path);
}

/// An answer the client accepted: its status, headers and body.
final class _Reply {
  final int status;
  final Headers headers;
  final Uint8List body;

  const _Reply(this.status, this.headers, this.body);
}

/// A client of one server.
final class Client {
  /// The transport.
  final Transport transport;
  final ClientOptions _options;
  final String _root;
  final Origin _server;
  String? _base;
  Handshake? _hello;
  String? _token;
  SigningKey? _key;
  double _clockOffset = 0;
  String? _lastSpki;
  final List<Deprecation> _deprecations = <Deprecation>[];

  Client._(this.transport, this._options, this._root, this._server, this._base);

  /// A client of the server at [url] (its origin).
  ///
  /// Throws an [InsecureTransportException] for plain HTTP to an address that
  /// is not a loopback one (SPEC.md § 2); a [DocumentException] when [url] is
  /// not an http(s) address or `options.base` is not a path.
  factory Client(
    String url,
    Transport transport, [
    ClientOptions options = const ClientOptions(),
  ]) {
    if (!plainHttpAllowed(url)) {
      throw InsecureTransportException(_insecure(url));
    }
    final server = originOf(url);
    final standard = server.scheme == 'https' ? 443 : 80;
    final root = server.port == standard
        ? '${server.scheme}://${server.host}'
        : '${server.scheme}://${server.host}:${server.port}';
    final configured = options.base;
    return Client._(
      transport,
      options,
      root,
      server,
      configured == null ? null : _checkBase(configured),
    );
  }

  /// The handshake, once read.
  Handshake? get hello => _hello;

  /// The deprecations the server announced.
  List<Deprecation> get deprecations =>
      List<Deprecation>.unmodifiable(_deprecations);

  /// The fingerprint of the TLS key the last answer came over (hex).
  String? get lastSpki => _lastSpki;

  /// Takes a token and, if it is bound, the device key that signs with it
  /// (SPEC.md § 5.4). `null` forgets both.
  ///
  /// Throws a [DocumentException] when [token] is not opaque text.
  void setToken(String? token, [SigningKey? key]) {
    if (token != null && !tokenOk(token)) {
      throw const DocumentException(
        'a token is opaque text without spaces',
        'token',
      );
    }
    _token = token;
    _key = token == null ? null : key;
  }

  /// The time to sign with, in Unix seconds: the clock's, corrected by its
  /// offset to the server's `Date`.
  double get now => _options.clock() + _clockOffset;

  int get _skew => _hello?.auth?.skew ?? defaultSkew;

  String _v1(String path) {
    final base = _base;
    if (base == null) {
      throw const DocumentException('no base yet: read the handshake first');
    }
    return '$_root$base/v1$path';
  }

  /// An address a document gave, made absolute: it must be on the server's
  /// origin.
  String _onOriginUrl(String address, String what) {
    final joined = _join(address, what);
    if (!onOrigin(joined, _server)) {
      throw UnexpectedResponseException(
        '$what: "${clip(address, 100)}" is not on the server\'s origin',
      );
    }
    return joined;
  }

  String _join(String address, String what) {
    // A space or a control character (CR, LF, NUL, DEL) would end the request
    // line it goes into: refused as it is, not left to Uri to escape.
    if (address.codeUnits.any((c) => c <= 0x20 || c == 0x7f)) {
      throw UnexpectedResponseException(
        '$what: "${clip(address, 100)}" is not an address',
      );
    }
    try {
      return Uri.parse('$_root/').resolve(address).toString();
    } on FormatException {
      throw UnexpectedResponseException(
        '$what: "${clip(address, 100)}" is not an address',
      );
    }
  }

  String _nonce() {
    final random = Uint8List(16);
    _options.entropy(random);
    return newNonce(random);
  }

  Future<Request> _prepare(
    _Call call,
    String url, {
    bool anonymous = false,
  }) async {
    if (!plainHttpAllowed(url)) {
      throw InsecureTransportException(_insecure(url));
    }
    final headers = Headers()
      ..set('User-Agent', _options.userAgent)
      ..set('Accept', jsonType)
      ..set('Accept-Encoding', 'identity')
      ..set('Accept-Schema', families.map((f) => '$f=$schema').join(', '));
    final language = _options.acceptLanguage;
    if (language != null) {
      headers.set('Accept-Language', language);
    }
    final platform = _options.platform;
    if (platform != null) {
      headers.set(platformHeader, platform);
    }
    final body = call.body ?? Uint8List(0);
    if (call.jsonBody) {
      headers.set('Content-Type', jsonType);
    }
    for (final (name, value) in call.headers) {
      headers.set(name, value);
    }
    // Credentials and the signature go to the server's origin alone.
    if (onOrigin(url, _server)) {
      final token = _token;
      if (!anonymous && token != null) {
        headers.set('Authorization', 'Bearer $token');
      }
      final key = call.signer ?? (anonymous ? null : _key);
      if (key != null) {
        final stamp = now < 0 ? 0 : now.truncate();
        final signed = await key.signRequest(
          method: call.method,
          url: url,
          authorization: headers['Authorization'],
          body: body,
          created: stamp,
          nonce: _nonce(),
        );
        final digest = signed.contentDigest;
        if (digest != null) {
          headers.set('Content-Digest', digest);
        }
        headers
          ..set('Signature-Input', signed.signatureInput)
          ..set('Signature', signed.signature);
      }
    }
    return Request(method: call.method, url: url, headers: headers, body: body);
  }

  double? _serverOffset(Headers headers) {
    final date = headers['Date'];
    final when = date == null ? null : _parseHttpDate(date);
    return when == null ? null : when - _options.clock();
  }

  /// Takes the offset of the server's `Date` after a 401 `signature_expired`
  /// (SPEC.md § 5.4); false when it changes nothing.
  bool _adjustClock(Headers headers) {
    final offset = _serverOffset(headers);
    if (offset != null && (offset - _clockOffset).abs() >= 1) {
      _clockOffset = offset;
      return true;
    }
    return false;
  }

  void _note(String what, Headers headers) {
    final since = headers['Deprecation'];
    if (since == null) {
      return;
    }
    String? link;
    for (final part in (headers['Link'] ?? '').split(',')) {
      if (part.contains('rel="deprecation"')) {
        final target = part
            .split(';')
            .first
            .trim()
            .replaceFirst(RegExp('^<'), '')
            .replaceFirst(RegExp('>\$'), '');
        link = target.isEmpty ? null : target;
        break;
      }
    }
    final sunset = headers['Sunset'];
    final found = Deprecation(
      what: what,
      since: printable(since, 64),
      sunset: sunset == null ? null : printable(sunset, 64),
      link: link,
    );
    if (!_deprecations.contains(found)) {
      _deprecations.add(found);
    }
  }

  static LanternException _error(
    String what,
    int status,
    Headers headers,
    List<int> body,
  ) {
    if (status >= 300 && status < 400) {
      return UnexpectedResponseException(
        '$what: a redirect ($status), which Lantern never sends',
        status,
      );
    }
    if (status >= 400) {
      return problemError(status, body, headers['Retry-After']);
    }
    return UnexpectedResponseException('$what: status $status', status);
  }

  Future<String> _callUrl(_Call call) async {
    if (call.wellKnown) {
      return '$_root/.well-known/lantern';
    }
    final explicit = call.url;
    if (explicit != null) {
      return explicit;
    }
    if (_base == null) {
      await handshake();
    }
    final url = StringBuffer(_v1(call.path));
    if (call.query.isNotEmpty) {
      url
        ..write('?')
        ..write(
          call.query
              .map(
                (q) => '${quote(q.$1)}=${quote(q.$2).replaceAll('%2C', ',')}',
              )
              .join('&'),
        );
    }
    return url.toString();
  }

  /// One call, with one more try when the server refuses a signature the
  /// client can mend (a clock that was off, a nonce taken twice).
  Future<_Reply> _send(_Call call) async {
    final url = await _callUrl(call);
    for (var attempt = 0; attempt < 2; attempt++) {
      final request = await _prepare(call, url, anonymous: call.anonymous);
      final response = await transport.send(
        request,
        timeout: call.timeout ?? _options.timeout,
      );
      _lastSpki = response.spki;
      final signed = request.headers.contains('Signature');
      try {
        return await _finish(call, response);
      } on LanternException catch (error) {
        final retry =
            attempt == 0 &&
            signed &&
            error is ProblemException &&
            switch (error.kind) {
              ProblemKind.signatureExpired => _adjustClock(response.headers),
              ProblemKind.signatureReplayed => true,
              _ => false,
            };
        if (!retry) {
          rethrow;
        }
      }
    }
    throw DocumentException('${call.what}: the request could not be signed');
  }

  Future<_Reply> _finish(_Call call, Response response) async {
    final headers = response.headers;
    _note(call.what, headers);
    final status = response.status;
    if (call.statuses.contains(status)) {
      if (mediaType(headers['Content-Type']) != jsonType) {
        await _discard(response);
        throw UnexpectedResponseException(
          '${call.what}: Content-Type "${headers['Content-Type'] ?? ''}", '
          'not JSON',
          status,
        );
      }
      final body = await readBody(response.body, jsonDocument, call.what);
      if (call.wellKnown) {
        _acceptHandshake(body, headers);
      }
      return _Reply(status, headers, body);
    }
    if (call.emptyStatuses.contains(status)) {
      await _discard(response);
      return _Reply(status, headers, Uint8List(0));
    }
    Uint8List body;
    try {
      body = await readBody(response.body, _errorBody, call.what);
    } on LanternException {
      body = Uint8List(0);
    }
    throw _error(call.what, status, headers, body);
  }

  Future<void> _discard(Response response) async {
    try {
      await response.body.drain<void>();
    } on Object {
      // the answer is refused: what it carried does not matter
    }
  }

  void _acceptHandshake(Uint8List body, Headers headers) {
    final hello = _document(body, 'handshake', Handshake.fromJson);
    if (!hello.versions.contains(1)) {
      throw const DocumentException(
        'the server does not serve version 1 of the protocol',
      );
    }
    _base ??= _checkBase(hello.base);
    _hello = hello;
    // After the handshake (Annex B.9): a clock off by half the server's
    // window or more signs with the server's time.
    final offset = _serverOffset(headers);
    if (offset != null && offset.abs() >= _skew / 2) {
      _clockOffset = offset;
    }
  }

  // The handshake (SPEC.md § 4.2).

  /// `GET /.well-known/lantern`: the server, the caller's account and what it
  /// is offered.
  Future<Handshake> handshake() async {
    await _send(_Call('handshake', '')..wellKnown = true);
    final hello = _hello;
    if (hello == null) {
      throw const DocumentException('no handshake');
    }
    return hello;
  }

  /// Whether the server offers [family] to this caller, in a schema this
  /// library reads (the handshake read first if need be).
  Future<bool> offers(String family) async {
    if (_hello == null) {
      await handshake();
    }
    final level = _hello?.features[family];
    return level != null && level > 0 && level <= schema;
  }

  // The library (SPEC.md § 6).

  static List<(String, String)> _platformQuery(String? platform) =>
      platform == null ? <(String, String)>[] : [('platform', platform)];

  static List<(String, String)> _listing(int? pageSize, String? cursor) => [
    if (pageSize != null) ('page_size', '$pageSize'),
    if (cursor != null) ('cursor', cursor),
  ];

  /// What changed in the library since [since] (SPEC.md § 6.4). Without a
  /// token, no apps and the current token. An old token is a `gone`: read the
  /// library again.
  Future<Changes> changes({String? since, String? platform}) async {
    final call = _Call('changes', '/changes')
      ..query = [
        ..._platformQuery(platform),
        if (since != null) ('since', since),
      ];
    return _document((await _send(call)).body, 'changes', Changes.fromJson);
  }

  /// The shelves the server curates (SPEC.md § 6.5).
  Future<Sections> sections() async => _document(
    (await _send(_Call('sections', '/sections'))).body,
    'sections',
    Sections.fromJson,
  );

  // Titles (SPEC.md § 7).

  /// One title (SPEC.md § 7.1), for [platform] or the client's own.
  Future<Title> title(String titleId, {String? platform}) async {
    _checkId(titleId, 'title_id');
    final call = _Call('title', '/titles/${quote(titleId)}')
      ..query = _platformQuery(platform);
    return _document((await _send(call)).body, 'title', Title.fromJson);
  }

  /// Many titles at once (SPEC.md § 7.2): the ones the server has and the ids
  /// it does not know.
  ///
  /// Throws a [DocumentException] when there are none, more than 100, or an id
  /// is not one.
  Future<Titles> titles(List<String> ids, {String? platform}) async {
    if (ids.isEmpty || ids.length > titlesAtOnce) {
      throw const DocumentException(
        'titles are asked for 1 to 100 ids at a time (SPEC.md § 7.2)',
        'ids',
      );
    }
    for (final id in ids) {
      _checkId(id, 'ids');
    }
    final call = _Call('titles', '/titles')
      ..query = [..._platformQuery(platform), ('ids', ids.join(','))];
    return _document((await _send(call)).body, 'titles', Titles.fromJson);
  }

  /// The titles added, changed or removed since [since] (SPEC.md § 7.3).
  /// `more` says to ask again with the new token.
  Future<TitleChanges> titleChanges({String? since, String? platform}) async {
    final call = _Call('title changes', '/titles/changes')
      ..query = [
        ..._platformQuery(platform),
        if (since != null) ('since', since),
      ];
    return _document(
      (await _send(call)).body,
      'title changes',
      TitleChanges.fromJson,
    );
  }

  /// One page of apps; `next` is the cursor of the following page.
  Future<AppsPage> apps([AppsOptions options = const AppsOptions()]) async {
    final sort = options.sort;
    if (sort != null && !_sorts.contains(sort)) {
      throw const DocumentException('sort is name, added or release', 'sort');
    }
    final call = _Call('apps', '/apps')
      ..query = [
        ..._platformQuery(options.platform),
        ..._listing(options.pageSize, options.cursor),
        if (options.kind != null) ('type', options.kind ?? ''),
        if (options.titleId != null) ('title_id', options.titleId ?? ''),
        if (options.q != null) ('q', options.q ?? ''),
        if (sort != null) ('sort', sort),
        if (options.format != null) ('format', options.format ?? ''),
      ];
    return _document((await _send(call)).body, 'apps', AppsPage.fromJson);
  }

  /// Every app, page by page. An expired cursor is a `gone`: read the list
  /// again from its start.
  ///
  /// Throws what a page throws, an [UnexpectedResponseException] for a server
  /// that gives the same cursor twice, or one that never stops giving pages.
  Future<List<App>> allApps([AppsOptions options = const AppsOptions()]) async {
    var current = options;
    final out = <App>[];
    final seen = <String>{};
    while (true) {
      if (seen.length >= pages) {
        throw const UnexpectedResponseException(
          'apps: the server gave more pages than a client follows',
        );
      }
      final page = await apps(current);
      out.addAll(page.items);
      final next = page.next;
      if (next == null) {
        return out;
      }
      if (!seen.add(next)) {
        throw const UnexpectedResponseException(
          'apps: the server gave the same cursor twice',
        );
      }
      current = current.at(next);
    }
  }

  /// What the device is missing (SPEC.md § 6.3): [installed] as
  /// `(app_id, version_code)`, [want] among `base`, `update`, `dlc`.
  ///
  /// Throws a [DocumentException] when the request is not one the
  /// specification allows.
  Future<AppsPage> missing(
    List<(String, int)> installed,
    List<String> want, [
    MissingOptions options = const MissingOptions(),
  ]) async {
    if (options.platform == null && _options.platform == null) {
      throw const DocumentException(
        'what is missing needs a platform (SPEC.md § 4.3)',
        'platform',
      );
    }
    final wants = <String>[];
    for (final w in want) {
      if (!wants.contains(w)) {
        wants.add(w);
      }
    }
    if (wants.isEmpty || wants.any((w) => !_missingWants.contains(w))) {
      throw const DocumentException('want lists base, update or dlc', 'want');
    }
    final body = <String, Object?>{
      'schema': schema,
      'installed': [
        for (final (id, code) in installed)
          <String, Object?>{'app_id': id, 'version_code': code},
      ],
      'want': wants,
      if (options.formats.isNotEmpty) 'formats': options.formats,
      if (options.satisfies.isNotEmpty) 'satisfies': options.satisfies,
    };
    final call = _Call('missing', '/apps/missing')
      ..method = 'POST'
      ..query = [
        ..._platformQuery(options.platform),
        ..._listing(options.pageSize, options.cursor),
      ]
      ..body = Uint8List.fromList(utf8.encode(jsonEncode(body)))
      ..jsonBody = true;
    return _document((await _send(call)).body, 'missing', AppsPage.fromJson);
  }

  // Downloads (SPEC.md § 6.6).

  /// A file read into [sink], resumed with a `Range` from what the sink holds
  /// when [resume], and kept only once its size and SHA-256 are right.
  /// [url] is the document's `file` (on the server's origin, or absolute).
  ///
  /// Throws an [IntegrityException] for a file that is not what its document
  /// says (the sink is reset); a [TransportException] for a cut connection
  /// (what arrived is kept for the next try); any other error of the exchange.
  Future<void> download(
    String url,
    DownloadSink sink,
    Expected expected, {
    bool resume = true,
  }) {
    final target = _join(url, 'download');
    return runDownload(
      url,
      sink,
      expected,
      resume,
      (offset) async {
        final call = _Call('download', '')
          ..url = target
          ..headers.add(('Accept', '*/*'));
        if (offset > 0) {
          call.headers.add(('Range', 'bytes=$offset-'));
        }
        final request = await _prepare(call, target);
        final response = await transport.send(
          request,
          timeout: _options.timeout,
        );
        _lastSpki = response.spki;
        return response;
      },
      _error,
      needDigest: onOrigin(target, _server),
    );
  }

  /// An app's file, checked against its `sha256` and `size` (SPEC.md § 6.1,
  /// § 6.6).
  Future<void> downloadApp(App app, DownloadSink sink) {
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return download(
      _onOriginUrl(app.file, 'download'),
      sink,
      Expected(sha256: app.sha256, size: app.size),
    );
  }
}

String _insecure(String url) =>
    '${clip(url, 100)}: plain HTTP is allowed only to a loopback address '
    '(SPEC.md § 2)';

/// A base path on the server's origin.
String _checkBase(String base) {
  if (!base.startsWith('/') ||
      base.startsWith('//') ||
      base.contains('?') ||
      base.contains('#')) {
    throw DocumentException(
      'base "${clip(base, 80)}" is not a path on the server\'s origin',
    );
  }
  return base.replaceFirst(RegExp(r'/+$'), '');
}

/// An id that goes in a path or a comma-separated list: not empty, short, no
/// control character and no comma.
void _checkId(String id, String field) {
  if (id.isEmpty ||
      utf8Length(id) > stringBytes ||
      id.runes.any((c) => c < 0x20 || (c >= 0x7f && c < 0xa0) || c == 0x2c)) {
    throw DocumentException('not an id the protocol allows', field);
  }
}

/// A document read from a body within SPEC.md § 13's limits; a newer `schema`
/// is a [NewerSchemaException].
T _document<T>(
  Uint8List body,
  String what,
  T Function(Object? data, String where) from,
) {
  final value = loadJson(body, jsonDocument, what);
  final found = schemaOf(value, what);
  if (found > schema) {
    throw NewerSchemaException(what, found);
  }
  try {
    return from(value, what);
  } on FormatException catch (error) {
    throw DocumentException(clip(error.message, 160), what);
  }
}

/// An HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`) as Unix seconds.
double? _parseHttpDate(String text) {
  final parts = text.trim().split(RegExp(r'\s+'));
  if (parts.length != 6 || parts[5] != 'GMT') {
    return null;
  }
  const months = <String>[
    'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', //
    'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
  ];
  final month = months.indexOf(parts[2]);
  final clock = parts[4].split(':');
  final day = int.tryParse(parts[1]);
  final year = int.tryParse(parts[3]);
  if (month < 0 || clock.length != 3 || day == null || year == null) {
    return null;
  }
  final h = int.tryParse(clock[0]);
  final m = int.tryParse(clock[1]);
  final s = int.tryParse(clock[2]);
  if (h == null || m == null || s == null) {
    return null;
  }
  final when = DateTime.utc(year, month + 1, day, h, m, s);
  return when.millisecondsSinceEpoch / 1000;
}
