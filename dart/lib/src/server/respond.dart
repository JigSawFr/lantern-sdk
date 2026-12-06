// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

part of 'server.dart';

/// The size from which JSON is compressed: below it, compressing gains nothing.
const int _compressFrom = 512;

/// The documents compressed lately: a library answers the same list again and
/// again, and compressing it is most of a request's time.
final CompressionCache _compressed = CompressionCache();

/// Sets `Vary` and `Cache-Control` of an answer to [request] (SPEC.md § 14).
void _setCaching(Headers headers, ServerRequest request) {
  headers.set('Vary', 'Authorization, Lantern-Platform, Accept-Language');
  headers.set(
    'Cache-Control',
    request.headers.contains('Authorization') ? 'private' : 'no-cache',
  );
}

/// The coding `Accept-Encoding` asks for (SPEC.md § 2.1) among those the
/// server writes: the one with the highest weight, `*` standing for the
/// codings not named. `null` when the client takes none of them, and JSON is
/// sent as it is.
String? _chooseCoding(String header) {
  final accepted = <String, double>{};
  for (final part in header.split(',')) {
    final pieces = part.trim().split(';');
    final name = pieces[0].trim().toLowerCase();
    if (name.isEmpty) {
      continue;
    }
    var q = 1.0;
    for (final param in pieces.skip(1)) {
      final kv = param.trim().split('=');
      if (kv.length == 2 && kv[0].trim().toLowerCase() == 'q') {
        q = double.tryParse(kv[1].trim()) ?? 0.0;
      }
    }
    accepted[name] = q;
  }
  // A tie goes to br, then zstd, then gzip
  const supported = ['br', 'zstd', 'gzip'];
  String? best;
  var top = 0.0;
  for (final coding in supported) {
    final q = accepted[coding] ?? accepted['*'] ?? 0.0;
    if (q > top) {
      best = coding;
      top = q;
    }
  }
  return best;
}

/// [body] in [coding] (`br`, `zstd` or `gzip`): Brotli at effort 4 and Zstandard
/// at level 3 give JSON most of what more effort would, for a request's time.
Uint8List _encode(String coding, Uint8List body) => switch (coding) {
  'br' => BrotliCodec(level: 4, maxSize: null).compress(body),
  'zstd' => ZstdCodec(level: 3, maxSize: null).compress(body),
  _ => Uint8List.fromList(io.gzip.encode(body)),
};

/// `If-None-Match` as HTTP says (SPEC.md § 14): `*`, or a tag compared weakly.
bool _etagMatches(String header, String etag) => header.split(',').any((raw) {
  var tag = raw.trim();
  if (tag.startsWith('W/')) {
    tag = tag.substring(2);
  }
  return tag == '*' || tag == etag;
});

/// An answer with a document: a strong `ETag` on a 200 to GET or HEAD, 304 for
/// an `If-None-Match` that holds it (SPEC.md § 14), compressed as
/// `Accept-Encoding` asks, with an `ETag` of its own (SPEC.md § 2.1). A
/// document is written as I-JSON: UTF-8, no byte order mark.
Future<ServerReply> _jsonReply(
  ServerRequest request,
  int status,
  Object? document, {
  Uint8List? bytes,
}) async {
  var body = bytes ?? Uint8List.fromList(utf8.encode(jsonEncode(document)));
  final headers = Headers();
  _setCaching(headers, request);

  headers.set(
    'Vary',
    'Authorization, Lantern-Platform, Accept-Language, Accept-Encoding',
  );
  headers.set('Content-Type', 'application/json');
  final digest = sha256Hex(body);
  var tag = digest.substring(0, 32);
  if (body.length >= _compressFrom) {
    final coding = _chooseCoding(request.headers['Accept-Encoding'] ?? '');
    if (coding != null) {
      final plain = body;
      body = _compressed.packed(digest, coding, () => _encode(coding, plain));
      headers.set('Content-Encoding', coding);
      tag = '$tag-$coding';
    }
  }
  final head = request.method == 'HEAD';
  if (status == 200 && (request.method == 'GET' || head)) {
    final etag = '"$tag"';
    headers.set('ETag', etag);
    if (_etagMatches(request.headers['If-None-Match'] ?? '', etag)) {
      headers.remove('Content-Type');
      headers.remove('Content-Encoding');
      headers.set('Content-Length', '0');
      return ServerReply(304, headers);
    }
  }
  headers.set('Content-Length', '${body.length}');
  return ServerReply(
    status,
    headers,
    head ? const EmptyBody() : BytesBody(body),
  );
}

/// An answer with an error: the document, never a 2xx, no body for a HEAD.
ServerReply _problemReply(ServerRequest request, ServerProblem problem) {
  final body = Uint8List.fromList(
    utf8.encode(jsonEncode(problem.document.toJson())),
  );
  final headers = Headers();
  _setCaching(headers, request);
  for (final (name, value) in problem.headers) {
    headers.set(name, value);
  }
  headers.set('Content-Type', 'application/problem+json');
  headers.set('Content-Language', problemLanguage);
  headers.set('Content-Length', '${body.length}');
  return ServerReply(
    problem.status,
    headers,
    request.method == 'HEAD' ? const EmptyBody() : BytesBody(body),
  );
}

/// The query as SPEC.md § 2.4 reads it: a parameter given twice is a 400, a
/// parameter with an empty value is absent.
Map<String, String> _query(ServerRequest request) {
  final out = <String, String>{};
  if (request.query.isNotEmpty) {
    for (final pair in request.query.split('&')) {
      if (pair.isEmpty) {
        continue;
      }
      final cut = pair.indexOf('=');
      final String key;
      final String value;
      try {
        key = Uri.decodeQueryComponent(cut < 0 ? pair : pair.substring(0, cut));
        value = cut < 0
            ? ''
            : Uri.decodeQueryComponent(pair.substring(cut + 1));
      } on Object {
        throw ServerProblem.badRequest(
          'The query is not percent-encoded text.',
        );
      }
      if (out.containsKey(key)) {
        throw ServerProblem.badRequest('Each query parameter is given once.');
      }
      // An empty value is absent, but a second one of its name still counts.
      out[key] = value;
    }
  }
  out.removeWhere((_, value) => value.isEmpty);
  return out;
}

/// The platform the client named (SPEC.md § 4.3): `?platform=`, else the
/// `Lantern-Platform` header; `null` for every platform. A name that is not a
/// platform's is a 400, and none where [required].
String? _platformOf(
  ServerRequest request,
  Map<String, String> query,
  bool required,
) {
  var name = query['platform'] ?? request.headers['Lantern-Platform']?.trim();
  if (name != null && name.isEmpty) {
    name = null;
  }
  if (name == null) {
    if (required) {
      throw ServerProblem.badRequest(
        'Name a platform: Lantern-Platform or ?platform= (SPEC.md § 4.3).',
      );
    }
    return null;
  }
  if (!vocabulary.isPlatform(name)) {
    throw ServerProblem.badRequest("That is not a platform's name.");
  }
  return name;
}

/// A request document read as SPEC.md § 3.2 and § 12 say: 413 above the limit,
/// 400 when it is not JSON, beyond SPEC.md § 13 or without an integer
/// `schema`, 422 `unsupported_schema` for a schema this server cannot read.
Map<String, Object?> _document(
  ServerRequest request, [
  int limit = _documentLimit,
]) {
  final contentType = request.headers['Content-Type'] ?? '';
  final parts = contentType.split(';');
  final essence = parts.first.trim().toLowerCase();
  var charsetOk = true;
  for (final param in parts.skip(1)) {
    final kv = param.trim().split('=');
    if (kv.length == 2 && kv[0].trim().toLowerCase() == 'charset') {
      var value = kv[1].trim();
      if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
        value = value.substring(1, value.length - 1);
      }
      charsetOk = value.toLowerCase() == 'utf-8';
    }
  }
  if (essence != 'application/json' || !charsetOk) {
    throw ServerProblem.badRequest('The body is application/json.');
  }
  if (request.body.length > limit) {
    throw ServerProblem(413, 'too_large', 'At most $limit bytes here.');
  }
  final Object? value;
  try {
    value = limits.loadJson(request.body, limit, 'the body');
  } on DocumentException catch (error) {
    throw ServerProblem.badRequest(
      'The body is not a document this server can read. ${error.message}',
    );
  }
  final int version;
  try {
    version = docs.schemaOf(value, 'the body');
  } on DocumentException {
    throw ServerProblem.badRequest(
      'The body is an object with an integer schema.',
    );
  }
  if (version > docs.schema) {
    throw ServerProblem(
      422,
      'unsupported_schema',
      'This server reads schema ${docs.schema} here, not $version.',
      title: 'Unsupported schema',
    );
  }
  return (value as Map<Object?, Object?>).cast<String, Object?>();
}

/// A request's document read as a model: the model's reader says
/// [FormatException] or [DocumentException] for what it does not take, and
/// the answer is 400 with [shape].
T _model<T>(String shape, T Function() read) {
  try {
    return read();
  } on FormatException {
    throw ServerProblem.badRequest(shape);
  } on DocumentException {
    throw ServerProblem.badRequest(shape);
  }
}
