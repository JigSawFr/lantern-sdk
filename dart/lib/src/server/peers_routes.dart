// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// How a server signs grants (SPEC.md § 19.3): the key, and how long a grant
/// lives.
final class PeersOptions {
  /// The 32-byte seed of the server's grant key, kept with its secrets: a new
  /// key (random) when `null`, its grants then void at a restart.
  final List<int>? seed;

  /// A grant's lifetime in seconds: 900 at most (600 by default).
  final int lifetime;

  /// The options of the family `peers`.
  const PeersOptions({this.seed, this.lifetime = 600});
}

final RegExp _sha256Lower = RegExp(r'^[0-9a-f]{64}$');

/// Grants (SPEC.md § 19.3) and chunk indexes (SPEC.md § 22).
extension _PeerRoutes on LanternServer {
  /// The size of the file with this SHA-256 that the caller may read (an app's
  /// or a homebrew package's, of its platform, within its rating cap:
  /// SPEC.md § 5.6); `null` as for a file the server does not have.
  Future<int?> _visibleFile(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      return null;
    }
    final q = _query(request);
    final platform = _platformOf(request, q, false);
    final hider = await _hider(caller);
    for (final a in await _allApps()) {
      if (a.sha256 == sha &&
          (platform == null || a.platform == platform) &&
          !hider.hides(a.platform, a.titleId)) {
        return a.size;
      }
    }
    if (_lib.offers('homebrew')) {
      for (final e in await _lib.homebrew(_languages(request))) {
        if ((platform != null && e.platform != platform) ||
            hider.hidesRated(e.ratings)) {
          continue;
        }
        for (final p in [e.package, ...?e.packages]) {
          if (p.sha256 == sha) {
            return p.size;
          }
        }
      }
    }
    return null;
  }

  /// `GET <base>/v1/grants/sha256/{sha}` (SPEC.md § 19.3): a grant, signed by
  /// the server's key, to read that file from a peer.
  Future<ServerReply> _grant(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      throw ServerProblem.notFound('No such file on this server.');
    }
    final size = await _visibleFile(request, caller, sha);
    if (size == null) {
      throw ServerProblem.notFound(
        'No such file on this server, or not for this caller.',
      );
    }
    final key = await _grantKey!;
    final exp = _now() + _grantLifetime;
    final grant = await signGrant(key, _uid, sha, size, exp);
    final reply = await _jsonReply(
      request,
      200,
      Grant(
        schema: docs.schema,
        sha256: sha,
        size: size,
        grant: grant,
        expires: formatRfc3339(exp),
      ).toJson(),
    );
    reply.headers.set('Cache-Control', 'no-store');
    reply.headers.remove('ETag');
    return reply;
  }

  /// `GET <base>/v1/chunks/sha256/{sha}` (SPEC.md § 22.1): the chunk index of
  /// a file the caller may read, as the library keeps it.
  Future<ServerReply> _chunks(
    ServerRequest request,
    Caller caller,
    String sha,
  ) async {
    if (!_sha256Lower.hasMatch(sha)) {
      throw ServerProblem.notFound(
        'A file is named by its SHA-256, lower-case hex.',
      );
    }
    if (await _visibleFile(request, caller, sha) == null) {
      throw ServerProblem.notFound(
        'No such file on this server, or not for this caller.',
      );
    }
    final raw = await _lib.chunks(sha);
    if (raw == null) {
      throw ServerProblem.notFound(
        'This file has no chunk index: read it whole.',
      );
    }
    // What an address names by its SHA-256 never changes: a long lifetime and
    // immutable, private when the caller's grants decide who may read it
    // (SPEC.md § 14, L-14-5)
    final reply = await _jsonReply(request, 200, null, bytes: raw);
    final kind = request.headers.contains('Authorization')
        ? 'private'
        : 'public';
    reply.headers.set('Cache-Control', '$kind, max-age=31536000, immutable');
    return reply;
  }
}
