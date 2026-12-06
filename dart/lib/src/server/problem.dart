// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The errors a server answers with (SPEC.md § 12): `application/problem+json`
/// with a status and one of the codes the table of § 12 gives for it.
library;

import '../documents.dart' show schema;
import '../generated/models.dart' as models;

const String _problemType = 'https://lantern.boreale.dev/errors/';

/// The language the server's error texts are in.
const String problemLanguage = 'en';

String? _titleOf(int status) => switch (status) {
  400 => 'Bad request',
  401 => 'Unauthorized',
  403 => 'Forbidden',
  404 => 'Not found',
  405 => 'Method not allowed',
  408 => 'Request timeout',
  409 => 'Conflict',
  410 => 'Gone',
  413 => 'Too large',
  416 => 'Range not satisfiable',
  422 => 'Unprocessable',
  429 => 'Slow down',
  500 => 'Internal error',
  503 => 'Unavailable',
  _ => null,
};

/// An error answer (SPEC.md § 12): its [status], its [code], what to tell
/// people, and the headers it needs. A library throws one to answer with it
/// (`ServerProblem.notFound`, `ServerProblem.gone`…); anything else it throws
/// is a 500 `internal`, told to `ServerOptions.onError`.
final class ServerProblem implements Exception {
  /// The HTTP status.
  final int status;

  /// The error code of SPEC.md § 12.
  final String code;

  /// A short title; the status's by default.
  final String? title;

  /// What to tell people.
  final String detail;

  /// The headers the answer carries (`Retry-After`, `Allow`…).
  final List<(String, String)> headers;

  /// An error answer.
  ServerProblem(this.status, this.code, this.detail, {this.title})
    : headers = <(String, String)>[];

  /// 404 `not_found`.
  factory ServerProblem.notFound(String detail) =>
      ServerProblem(404, 'not_found', detail);

  /// 410 `gone`.
  factory ServerProblem.gone(String detail) =>
      ServerProblem(410, 'gone', detail);

  /// 503 `unavailable`, with `Retry-After` when [retryAfter] is above zero.
  factory ServerProblem.unavailable(String detail, [int retryAfter = 0]) {
    final problem = ServerProblem(503, 'unavailable', detail);
    if (retryAfter > 0) {
      problem.headers.add(('Retry-After', '$retryAfter'));
    }
    return problem;
  }

  /// 400 `bad_request`.
  factory ServerProblem.badRequest(String detail) =>
      ServerProblem(400, 'bad_request', detail);

  /// 500 `internal`.
  factory ServerProblem.internal() =>
      ServerProblem(500, 'internal', 'The server failed; try again later.');

  /// 401 `unauthorized`, with the `Bearer` challenge of RFC 6750.
  factory ServerProblem.unauthorized(
    String detail, {
    bool invalidToken = false,
  }) {
    final problem = ServerProblem(401, 'unauthorized', detail);
    problem.headers.add((
      'WWW-Authenticate',
      invalidToken
          ? 'Bearer realm="lantern", error="invalid_token"'
          : 'Bearer realm="lantern"',
    ));
    return problem;
  }

  /// 405, with `Allow`.
  factory ServerProblem.methodNotAllowed(List<String> allowed) {
    final problem = ServerProblem(
      405,
      'bad_request',
      'This route does not take that method.',
    );
    problem.headers.add(('Allow', allowed.join(', ')));
    return problem;
  }

  /// 429 `slow_down`, with `Retry-After`.
  factory ServerProblem.slowDown(int wait, String detail) {
    final problem = ServerProblem(429, 'slow_down', detail);
    problem.headers.add(('Retry-After', '${wait < 1 ? 1 : wait}'));
    return problem;
  }

  /// The error document (SPEC.md § 12).
  models.Problem get document => models.Problem(
    schema: schema,
    type: '$_problemType${code.replaceAll('_', '-')}',
    title: title ?? _titleOf(status),
    status: status,
    detail: detail.isEmpty ? null : detail,
    code: code,
    language: problemLanguage,
  );

  @override
  String toString() => '$status $code${detail.isEmpty ? '' : ': $detail'}';
}
