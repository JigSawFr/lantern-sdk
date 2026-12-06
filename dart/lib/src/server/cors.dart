// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

const String _corsMethods = 'GET, HEAD, POST, PUT, PATCH, DELETE';
const String _corsMaxAge = '600';

const List<String> _corsHeaders = [
  'Authorization',
  'Content-Type',
  'Content-Digest',
  'Signature',
  'Signature-Input',
  'Accept-Schema',
  'Lantern-Platform',
  'Lantern-Save-Kind',
  'Lantern-Save-Slot',
  'Lantern-Game-Version',
  'Lantern-Profile',
  'Lantern-Note',
  'Lantern-Save-Encryption',
  'Upload-Offset',
  'If-Match',
  'If-None-Match',
  'If-Range',
  'Range',
  'Last-Event-ID',
];

const String _corsExposed =
    'Date, ETag, Content-Range, Accept-Ranges, Repr-Digest, Retry-After, '
    'WWW-Authenticate, Accept-Signature, Upload-Offset, Upload-Length, '
    'Lantern-Chunk-Size, Allow, Deprecation, Sunset, Link';

final RegExp _originForm = RegExp(
  r'^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?$'
  r'|^https?://\[[0-9A-Fa-f:.]+\](?::[0-9]{1,5})?$',
);

mixin _CorsPart on _Core {
  bool _corsRoute(String path) =>
      path == wellKnown || path.startsWith('$base/');

  String? _corsAllow(ServerRequest request) {
    final origin = request.headers['Origin']?.trim();
    if (origin == null ||
        _origins.isEmpty ||
        origin.isEmpty ||
        !_corsRoute(request.path)) {
      return null;
    }
    if (_origins.contains('*')) {
      return '*';
    }
    return _origins.contains(origin) ? origin : null;
  }

  ServerReply _preflight(ServerRequest request) {
    if (_corsAllow(request) == null ||
        request.headers['Access-Control-Request-Method'] == null) {
      return _problemReply(
        request,
        ServerProblem.methodNotAllowed(_corsMethods.split(', ')),
      );
    }
    final asked = request.headers['Access-Control-Request-Headers'] ?? '';
    final allowed = <String>[];
    for (final raw in asked.split(',')) {
      final name = raw.trim();
      if (name.isEmpty) {
        continue;
      }
      for (final known in _corsHeaders) {
        if (name.toLowerCase() == known.toLowerCase()) {
          allowed.add(known);
        }
      }
    }
    final headers = Headers()
      ..set('Access-Control-Allow-Methods', _corsMethods)
      ..set(
        'Access-Control-Allow-Headers',
        (allowed.isEmpty ? _corsHeaders : allowed).join(', '),
      )
      ..set('Access-Control-Max-Age', _corsMaxAge)
      ..set('Cache-Control', 'no-store')
      ..set('Vary', 'Access-Control-Request-Headers')
      ..set('Content-Length', '0');
    if ((request.headers['Access-Control-Request-Private-Network'] ?? '')
            .trim()
            .toLowerCase() ==
        'true') {
      headers.set('Access-Control-Allow-Private-Network', 'true');
    }
    return ServerReply(204, headers);
  }

  /// What every answer carries: `Date`, the CORS headers for a page of an
  /// origin the server names, `Vary: Origin`, and HSTS.
  void _decorate(ServerRequest request, ServerReply reply) {
    // Every answer carries `Date`, for the client whose clock is wrong
    // (SPEC.md § 5.4, L-5.4-7).
    reply.headers.set('Date', formatHttpDate(_now()));
    final allow = _corsAllow(request);
    if (allow != null) {
      reply.headers.set('Access-Control-Allow-Origin', allow);
      if (!(reply.status == 204 && request.method == 'OPTIONS')) {
        reply.headers.set('Access-Control-Expose-Headers', _corsExposed);
      }
    }
    if (_origins.isNotEmpty &&
        !_origins.contains('*') &&
        _corsRoute(request.path)) {
      final vary = reply.headers['Vary'] ?? '';
      if (vary.isEmpty) {
        reply.headers.set('Vary', 'Origin');
      } else if (!vary
          .split(',')
          .any((token) => token.trim().toLowerCase() == 'origin')) {
        reply.headers.set('Vary', '$vary, Origin');
      }
    }
    if (_hsts || request.secure) {
      reply.headers.set('Strict-Transport-Security', 'max-age=$_hstsAge');
    }
  }
}
