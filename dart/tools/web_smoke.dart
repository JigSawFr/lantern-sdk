// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Compiled to JavaScript and run under Node in CI: the core and the client do
// no input or output of their own (a transport does), so they must compile for
// the web, and give there what they give on the VM.

import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/profiles.dart' as profiles;
import 'package:lantern_protocol/web.dart';

Future<void> main() async {
  final canonical = canonicalJson(<String, Object?>{
    'b': 1e21,
    'a': <Object?>[1.0, 0.1, 1e-7, -0.0],
  });
  if (canonical != '{"a":[1,0.1,1e-7,0],"b":1e+21}') {
    throw StateError(canonical);
  }
  if (sha256Hex(const [104, 101, 108, 108, 111]) !=
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824') {
    throw StateError('sha256');
  }
  if (uuidV7(0x0123456789ab, List<int>.filled(10, 0)) !=
      '01234567-89ab-7000-8000-000000000000') {
    throw StateError('uuidV7');
  }
  if (profiles.switchIds('0100ABCD00010800').$1 != '0100ABCD00010000') {
    throw StateError('switchIds');
  }
  // Ed25519 is the pure-Dart one: the same key, signature and refusal here
  final key = await SigningKey.fromSeed(
    fromHex(
      '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    )!,
  );
  if (key.publicKeyBase64 != '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=') {
    throw StateError('public key');
  }
  final signature = await key.sign(const [76, 97, 110, 116, 101, 114, 110]);
  if (!await ed25519Verify(key.publicKey, const [
    76,
    97,
    110,
    116,
    101,
    114,
    110,
  ], signature)) {
    throw StateError('ed25519Verify');
  }
  if (await ed25519Verify(List<int>.filled(32, 0), const [
    1,
  ], List<int>.filled(64, 0))) {
    throw StateError('small order');
  }
  homebrewSmoke();
  await clientSmoke();
  await fetchSmoke();
  // What the runner waits for (tools/web_smoke_run.cjs): a smoke that stops
  // short of this line has checked nothing after the point it stopped at.
  globalContext['lanternSmokeDone'] = true.toJS;
}

/// The transport over `fetch()`, against a real server on this machine (the
/// runner starts it): a handshake, a signed request, a download in several
/// chunks that is checked, then the ways it fails.
Future<void> fetchSmoke() async {
  final origin = (globalContext['lanternSmokeOrigin'] as JSString?)?.toDart;
  if (origin == null) {
    throw StateError(
      'no server to check the transport against: run it with web_smoke_run.cjs',
    );
  }
  const transport = FetchTransport();
  final key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i));
  Client client([Duration timeout = const Duration(seconds: 10)]) => Client(
    origin,
    transport,
    ClientOptions(platform: 'switch', timeout: timeout),
  )..setToken('et_abc', key);
  final shelf = client();
  if ((await shelf.handshake()).name != 'Living room shelf') {
    throw StateError('fetch: handshake');
  }
  // the server answers 401 to a request that arrives without its token or its
  // signature
  if ((await shelf.allApps()).isNotEmpty) {
    throw StateError('fetch: apps');
  }
  final file = List<int>.generate(3000, (i) => i * 7 % 251);
  final sink = MemorySink();
  await shelf.download(
    '/api/lantern/v1/files/f_one',
    sink,
    Expected(sha256: sha256Hex(file), size: file.length),
  );
  if (sha256Hex(sink.bytes) != sha256Hex(file) || !sink.committed) {
    throw StateError('fetch: download');
  }
  final wrong = MemorySink();
  try {
    await shelf.download(
      '/api/lantern/v1/files/f_one',
      wrong,
      Expected(sha256: '00' * 32, size: file.length),
    );
    throw StateError('fetch: a file that is not the document\'s was kept');
  } on IntegrityException {
    if (wrong.bytes.isNotEmpty) {
      throw StateError('fetch: a refused file was kept');
    }
  }
  Future<void> refused(
    String path,
    Duration timeout,
    bool Function(Object) expected,
  ) async {
    try {
      final answer = await transport.send(
        Request(
          method: 'GET',
          url: '$origin$path',
          headers: Headers.of({'Accept': '*/*'}),
        ),
        timeout: timeout,
      );
      await readBody(answer.body, 1000, path);
      throw StateError('fetch: $path was not refused');
    } on LanternException catch (error) {
      if (!expected(error)) {
        throw StateError('fetch: $path: the wrong error: $error');
      }
    }
  }

  const short = Duration(milliseconds: 300);
  // a redirect is not followed: a browser says so as an opaque redirect (status
  // 0), Node as the answer itself, which the client refuses all the same
  try {
    final answer = await transport.send(
      Request(
        method: 'GET',
        url: '$origin/redirect',
        headers: Headers.of({'Accept': '*/*'}),
      ),
      timeout: short,
    );
    if (answer.status != 302) {
      throw StateError('fetch: a redirect was followed (${answer.status})');
    }
  } on UnexpectedResponseException {
    // a browser's opaque redirect, refused as it must be
  }
  await refused('/silent', short, (e) => e is TransportException);
  await refused('/stall', short, (e) => e is TransportException);
  await refused('/cut', short, (e) => e is TransportException);
}

/// Homebrew's checks: the folding that compares two paths (Unicode, no `dart:io`),
/// a manifest's digest, and where a package writes.
void homebrewSmoke() {
  if (caselessKey('/a/Stra\u00dfe') != caselessKey('/A/STRASSE') ||
      caselessKey('\u00e9') != caselessKey('e\u0301')) {
    throw StateError('caselessKey');
  }
  final manifest = [
    ManifestEntry(
      path: '/switch/org.example.paperlamp/paperlamp.nro',
      size: 10,
      sha256: 'b' * 64,
    ),
  ];
  final entry = Homebrew(
    id: 'org.example.paperlamp',
    platform: 'switch',
    name: 'Paper lamp',
    version: '1.0.0',
    build: 1,
    package: Package(
      format: 'zip',
      file: '/f',
      size: 10,
      sha256: 'a' * 64,
      manifestSha256: manifestDigest(manifest),
      manifest: manifest,
    ),
  );
  if (installPlan(entry).free.length != 1) {
    throw StateError('installPlan');
  }
  try {
    checkManifest([
      ...manifest,
      ManifestEntry(
        path: manifest.first.path.toUpperCase(),
        size: 1,
        sha256: 'c' * 64,
      ),
    ]);
    throw StateError('two paths that differ by case');
  } on DocumentException {
    // refused, as it must be
  }
}

/// A client over a transport that answers from memory: the handshake, a page
/// of apps, a signed request, and a download that is checked.
Future<void> clientSmoke() async {
  final file = List<int>.generate(3000, (i) => i * 7 % 251);
  final digest = sha256Hex(file);
  final seen = <Request>[];
  final transport = _Memory((request) {
    seen.add(request);
    final path = Uri.parse(request.url).path;
    final headers = Headers.of({'Content-Type': 'application/json'});
    switch (path) {
      case '/.well-known/lantern':
        return Response.bytes(
          200,
          headers,
          utf8.encode(
            jsonEncode({
              'schema': 1,
              'uid': '6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14',
              'name': 'Living room shelf',
              'base': '/api/lantern',
              'versions': [1],
              'platforms': ['switch'],
              'account': {
                'state': 'anonymous',
                'scopes': ['library'],
              },
              'features': {'library': 1},
            }),
          ),
        );
      case '/api/lantern/v1/apps':
        return Response.bytes(
          200,
          headers,
          utf8.encode(
            jsonEncode({'schema': 1, 'items': <Object?>[], 'next': null}),
          ),
        );
      default:
        return Response.bytes(
          200,
          Headers.of({
            'Repr-Digest': formatDigest(digest) ?? '',
            'Content-Length': '${file.length}',
          }),
          file,
        );
    }
  });
  final key = await SigningKey.fromSeed(List<int>.generate(32, (i) => i));
  final client = Client(
    'https://shelf.example.org',
    transport,
    ClientOptions(
      platform: 'switch',
      clock: () => 1793345400,
      entropy: (buffer) => buffer.fillRange(0, buffer.length, 7),
    ),
  )..setToken('et_abc', key);
  if ((await client.handshake()).name != 'Living room shelf') {
    throw StateError('handshake');
  }
  if (!await client.offers('library') || await client.offers('saves')) {
    throw StateError('offers');
  }
  if ((await client.allApps()).isNotEmpty) {
    throw StateError('apps');
  }
  if (seen.last.headers['Signature'] == null ||
      seen.last.headers['Authorization'] != 'Bearer et_abc') {
    throw StateError('a signed request');
  }
  final sink = MemorySink();
  await client.download(
    '/api/lantern/v1/files/f_one',
    sink,
    Expected(sha256: digest, size: file.length),
  );
  if (sha256Hex(sink.bytes) != digest || !sink.committed) {
    throw StateError('download');
  }
  final wrong = MemorySink();
  try {
    await client.download(
      '/api/lantern/v1/files/f_one',
      wrong,
      Expected(sha256: '00' * 32, size: file.length),
    );
    throw StateError('a file that is not the document\'s was kept');
  } on IntegrityException {
    if (wrong.bytes.isNotEmpty) {
      throw StateError('a refused file was kept');
    }
  }
}

final class _Memory implements Transport {
  final Response Function(Request request) answer;

  _Memory(this.answer);

  @override
  Future<Response> send(Request request, {required Duration timeout}) async =>
      answer(request);

  @override
  void pinSeen(String spki) {}
}
