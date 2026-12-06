// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'client.dart';

// Mirrors and peers (SPEC.md § 19): a file read from somewhere nearer than the
// server, checked as if the server had served it.
//
// Mirrors and peers are untrusted: nothing they say (a size, a header, a
// redirect) decides anything, the bytes are checked against the server's
// document before anything is kept (L-19.1-1), and they get none of the
// server's credentials (L-19.1-2): no token, no signature, no cookie. A peer
// gets a grant (§ 19.3) and nothing else.
//
// They are reached through transports of their own: a mirror's certificate is
// checked as any site's, a peer's is its own and nobody pins it (§ 19.4), so
// neither is the transport of the client, which pins the server's key.

/// The seconds a grant may live beyond `peers.grant_lifetime` before it is
/// refused: the clocks of the two sides are not the same to the second.
const int _grantSlack = 60;

/// Where a file came from.
enum Source {
  /// A peer of the network (§ 19.4).
  peer,

  /// One of the file's mirrors (§ 19.2).
  mirror,

  /// The server.
  server,
}

/// Where [ClientSources.downloadVia] looks for a file before it asks the
/// server.
final class Sources {
  /// Peers to try first, in order: those that take this server's grants. A
  /// grant is asked of the server once.
  final List<Peer> peers;

  /// The transport that reaches the peers; it must accept a certificate of
  /// the peer's own (§ 19.4).
  final Transport? peerTransport;

  /// The transport that reaches the mirrors; it must check certificates as a
  /// browser does. The file's own mirrors (§ 19.2) are tried after the peers.
  final Transport? mirrorTransport;

  /// Sources: none, the server alone, by default.
  const Sources({
    this.peers = const <Peer>[],
    this.peerTransport,
    this.mirrorTransport,
  });
}

LanternException _sourceFailure(
  String what,
  int status,
  Headers headers,
  List<int> body,
) => UnexpectedResponseException(
  status >= 300 && status < 400
      ? '$what: a redirect ($status), which Lantern never sends'
      : '$what: status $status',
  status,
);

/// Mirrors and peers (SPEC.md § 19).
extension ClientSources on Client {
  /// A grant to read a file from a peer (SPEC.md § 19.3), by its SHA-256, for
  /// the scope `library`. It is checked before it is given: it names this file
  /// and its size, it is signed by the server's grant key (the handshake's
  /// `peers.key`) for this server's `uid`, and it lives `peers.grant_lifetime`
  /// seconds at most (L-19.3-2).
  ///
  /// Throws a [ProblemException] (`notFound`) for a file the server would not
  /// serve; an [UnexpectedResponseException] for a grant that does not hold,
  /// or from a server that offers no peers; any other error of the exchange.
  Future<Grant> grant(String sha256) async {
    if (!lowerHex(sha256)) {
      throw const DocumentException('64 lower-case hex digits', 'sha256');
    }
    final reply = await _send(_Call('grant', '/grants/sha256/$sha256'));
    final grant = _document(reply.body, 'grant', Grant.fromJson);
    if (_hello == null) {
      await handshake();
    }
    UnexpectedResponseException bad(String why) =>
        UnexpectedResponseException('grant: $why');
    final hello = _hello;
    final peers = hello?.peers;
    if (hello == null || peers == null) {
      throw bad('a grant from a server that offers no peers');
    }
    if (grantKey(peers) == null) {
      throw bad("the server's grant key is not a key");
    }
    final now = this.now.floor();
    final payload = await verifyGrant(grant.grant, {hello.uid: peers.key}, now);
    if (payload == null) {
      throw bad("it does not verify with the server's grant key");
    }
    if (grant.grant.length > grantLimit) {
      throw bad('above its limit');
    }
    if (grant.sha256 != sha256 || payload.sha256 != sha256) {
      throw bad('it names another file');
    }
    if (payload.size != grant.size) {
      throw bad("its size is not the document's");
    }
    if (peers.grantLifetime > grantLifetimeLimit ||
        payload.exp > now + peers.grantLifetime + _grantSlack) {
      throw bad('it lives longer than peers.grant_lifetime');
    }
    return grant;
  }

  /// Saves an app's file into [sink] as [downloadApp] does, from a peer or a
  /// mirror when it can, and from the server when none gives the file (see
  /// [downloadVia]). Gives the source the file came from.
  Future<Source> downloadAppVia(App app, DownloadSink sink, Sources sources) {
    if (app.size < 0) {
      throw const DocumentException('a negative size', 'size');
    }
    return downloadVia(
      _onOriginUrl(app.file, 'download'),
      app.mirrors ?? const <Mirror>[],
      Expected(sha256: app.sha256, size: app.size),
      sink,
      sources,
    );
  }

  /// A file of the library (an app's, a homebrew package's) saved into [sink]
  /// from a peer or a mirror when it can, and from the server when none gives
  /// it (L-19.1-3): a source that fails, or whose bytes fail the check, is
  /// passed by. A copy a source left half done is resumed from the next one.
  /// It gives the source the file came from.
  ///
  /// [url] is the file's route on the server, [mirrors] its own mirrors (those
  /// a client may not read are passed by), [expected] its size and SHA-256
  /// from the server's document.
  ///
  /// Throws as [download], when the server's turn comes; a
  /// [PinMismatchException] at once, whatever the source.
  Future<Source> downloadVia(
    String url,
    List<Mirror> mirrors,
    Expected expected,
    DownloadSink sink,
    Sources sources,
  ) async {
    var tried = false;
    final peerTransport = sources.peerTransport;
    if (peerTransport != null && sources.peers.isNotEmpty) {
      Grant? grant;
      try {
        grant = await this.grant(expected.sha256);
      } on PinMismatchException {
        rethrow;
      } on Exception {
        grant = null; // no grant: the peers are passed by
      }
      if (grant != null && grant.size == expected.size) {
        for (final peer in sources.peers) {
          final String target;
          try {
            target = blobUrl(peer.url, expected.sha256);
          } on LanternException {
            continue;
          }
          tried = true;
          final extra = Headers()..set(grantHeader, grant.grant);
          if (await _readSource(peerTransport, target, extra, sink, expected)) {
            return Source.peer;
          }
        }
      }
    }
    final mirrorTransport = sources.mirrorTransport;
    if (mirrorTransport != null) {
      for (final address in usableMirrors(mirrors)) {
        tried = true;
        if (await _readSource(
          mirrorTransport,
          address,
          Headers(),
          sink,
          expected,
        )) {
          return Source.mirror;
        }
      }
    }
    try {
      await download(url, sink, expected);
    } on IntegrityException {
      if (!tried) {
        rethrow;
      }
      // What a source left half done was not the file's: the sink is clean
      // now, and the server gives the whole.
      await download(url, sink, expected);
    }
    return Source.server;
  }

  /// One read of a file at an address that is not the server's: none of the
  /// server's credentials goes, a redirect is not followed, and the answer is
  /// checked as the server's is. Whether it gave the file.
  Future<bool> _readSource(
    Transport transport,
    String target,
    Headers extra,
    DownloadSink sink,
    Expected expected,
  ) async {
    try {
      await runDownload(
        target,
        sink,
        expected,
        true,
        (offset) {
          final headers = Headers()
            ..set('User-Agent', _options.userAgent)
            ..set('Accept', '*/*')
            ..set('Accept-Encoding', 'identity');
          if (offset > 0) {
            headers.set('Range', 'bytes=$offset-');
          }
          for (final (name, value) in extra.entries) {
            headers.set(name, value);
          }
          return transport.send(
            Request(method: 'GET', url: target, headers: headers),
            timeout: _options.timeout,
          );
        },
        _sourceFailure,
        needDigest: false,
      );
      return true;
    } on Exception {
      return false;
    }
  }
}
