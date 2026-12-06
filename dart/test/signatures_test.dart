// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Device keys and signed requests (SPEC.md § 5.4) against the specification's
// vectors `signatures` and `ed25519-refused`, the same ones the other
// languages read.

import 'dart:convert';
import 'dart:io';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:test/test.dart';

Map<String, Object?> vectors(String name) {
  final file = File('../spec/vectors/$name.json');
  expect(file.existsSync(), isTrue, reason: 'git submodule update --init');
  return map(jsonDecode(file.readAsStringSync()));
}

List<Object?> list(Object? v) => v! as List<Object?>;
Map<String, Object?> map(Object? v) =>
    (v! as Map<Object?, Object?>).cast<String, Object?>();

String? header(Map<String, Object?> request, String name) =>
    map(request['headers'])[name] as String?;

Future<SigningKey> vectorKey(Map<String, Object?> file) =>
    SigningKey.fromSeed(fromHex(map(file['key'])['seed']! as String)!);

Future<String?> check(
  Map<String, Object?> request,
  SigningKey key,
  NonceCache cache,
  double now,
) async {
  final headers = RequestHeaders(
    authorization: header(request, 'Authorization'),
    contentDigest: header(request, 'Content-Digest'),
    signatureInput: header(request, 'Signature-Input'),
    signature: header(request, 'Signature'),
  );
  try {
    await verifyRequest(
      method: request['method']! as String,
      uri: targetUri(request['uri']! as String),
      headers: headers,
      publicKey: key.publicKey,
      withToken: headers.authorization != null,
      withBody: (request['body']! as String).isNotEmpty,
      nonces: cache,
      now: now,
    );
    return null;
  } on SignatureRefused catch (refused) {
    return refused.code;
  }
}

void main() {
  test('the key of the vectors', () async {
    final file = vectors('signatures');
    final key = await vectorKey(file);
    final expected = map(file['key']);
    expect(key.publicKeyBase64, expected['public_key']);
    expect(key.keyid, expected['keyid']);
    expect(key.fingerprint, expected['short_fingerprint']);
    expect(key.document, {'alg': 'ed25519', 'public_key': key.publicKeyBase64});
    final again = await SigningKey.fromSeedBase64(key.seedBase64);
    expect(again.keyid, key.keyid);
    expect(key.toString(), isNot(contains(key.seedBase64)));
  });

  test('signed requests match the vectors', () async {
    final file = vectors('signatures');
    final key = await vectorKey(file);
    for (final c in list(file['accepted']).map(map)) {
      final input = header(c, 'Signature-Input')!;
      final nonce = RegExp('nonce="([^"]+)"').firstMatch(input)!.group(1)!;
      final signed = await key.signRequest(
        method: c['method']! as String,
        url: c['uri']! as String,
        authorization: header(c, 'Authorization'),
        body: utf8.encode(c['body']! as String),
        created: file['server_time']! as int,
        nonce: nonce,
      );
      final name = '${c['name']}';
      expect(signed.signatureInput, input, reason: name);
      expect(signed.signature, header(c, 'Signature'), reason: name);
      expect(signed.contentDigest, header(c, 'Content-Digest'), reason: name);
    }
  });

  test('a server takes the accepted and refuses the rest', () async {
    final file = vectors('signatures');
    final key = await vectorKey(file);
    final now = (file['server_time']! as int).toDouble();
    final accepted = list(file['accepted']).map(map).toList();
    final cache = NonceCache();
    for (final c in accepted) {
      expect(await check(c, key, cache, now), isNull, reason: '${c['name']}');
    }
    final refused = list(file['refused']).map(map).toList();
    expect(refused, isNotEmpty);
    for (final c in refused) {
      final fresh = NonceCache();
      for (final name in list(c['after'] ?? const <Object?>[])) {
        final earlier = accepted.firstWhere((a) => a['name'] == name);
        expect(await check(earlier, key, fresh, now), isNull);
      }
      expect(
        await check(map(c['request']), key, fresh, now),
        c['code'],
        reason: '${c['name']}',
      );
    }
  });

  test('small-order and malleable signatures are refused', () async {
    final file = vectors('ed25519-refused');
    final cases = list(file['cases']).map(map).toList();
    expect(cases, isNotEmpty);
    for (final c in cases) {
      expect(
        await ed25519Verify(
          fromHex(c['public_key']! as String)!,
          utf8.encode(c['message']! as String),
          fromHex(c['signature']! as String)!,
        ),
        c['verifies'],
        reason: '${c['name']}',
      );
    }
    final small = list(
      file['small_order'],
    ).map((s) => fromHex(s! as String)!).toList();
    expect(small, hasLength(8));
    for (final a in small) {
      for (final r in small) {
        final signature = [...r, ...List<int>.filled(32, 0)];
        for (final m in list(file['messages'])) {
          expect(
            await ed25519Verify(a, utf8.encode(m! as String), signature),
            isFalse,
          );
        }
      }
    }
    expect(file['small_order_pairs_verify'], isFalse);
  });

  test(
    'a signature of a wrong size or a key of a wrong size is refused',
    () async {
      final key = await SigningKey.fromSeed(List<int>.filled(32, 7));
      final signature = await key.sign(utf8.encode('Lantern'));
      expect(
        await ed25519Verify(key.publicKey, utf8.encode('Lantern'), signature),
        isTrue,
      );
      expect(
        await ed25519Verify(key.publicKey, utf8.encode('Lantern!'), signature),
        isFalse,
      );
      expect(
        await ed25519Verify(
          key.publicKey,
          utf8.encode('Lantern'),
          signature.sublist(1),
        ),
        isFalse,
      );
      expect(
        await ed25519Verify(
          key.publicKey.sublist(1),
          utf8.encode('Lantern'),
          signature,
        ),
        isFalse,
      );
    },
  );

  test('target URIs and Accept-Signature', () {
    expect(
      targetUri('HTTPS://Shelf.Example.org:443/a/b?x=%2F&y=1#frag'),
      'https://shelf.example.org/a/b?x=%2F&y=1',
    );
    expect(targetUri('http://h:8080'), 'http://h:8080/');
    expect(targetUri('http://[::1]:80/x'), 'http://[::1]/x');
    expect(() => targetUri('ftp://h/'), throwsA(isA<DocumentException>()));
    expect(() => targetUri('https://u@h/'), throwsA(isA<DocumentException>()));
    expect(() => targetUri('/relative'), throwsA(isA<DocumentException>()));
    expect(
      receivedUri('https', 'Shelf.example.org', '/x?y'),
      'https://shelf.example.org/x?y',
    );
    expect(
      () => receivedUri('https', 'a/b', '/x'),
      throwsA(isA<DocumentException>()),
    );
    final header = acceptSignature(
      withToken: true,
      withBody: true,
      keyId: 'abc',
    );
    final parsed = parseAcceptSignature(header)!;
    expect(parsed.components, [
      '@method',
      '@target-uri',
      'authorization',
      'content-digest',
    ]);
    expect(parsed.keyid, 'abc');
    expect(parsed.alg, 'ed25519');
    expect(parseAcceptSignature('sig=()'), isNull);
    expect(parseAcceptSignature(null), isNull);
    expect(parseAcceptSignature('other=("@method"), $header')!.keyid, 'abc');
  });

  test(
    'a nonce is 16 bytes in base64url, and a bad one is not signed',
    () async {
      final nonce = newNonce(List<int>.generate(16, (i) => i * 16));
      expect(nonce, hasLength(22));
      expect(() => newNonce([1, 2]), throwsA(isA<DocumentException>()));
      final key = await SigningKey.fromSeed(List<int>.filled(32, 1));
      await expectLater(
        key.signRequest(
          method: 'get',
          url: 'https://h/',
          created: 1,
          nonce: 'short',
        ),
        throwsA(isA<DocumentException>()),
      );
      await expectLater(
        SigningKey.fromSeed([1, 2, 3]),
        throwsA(isA<DocumentException>()),
      );
    },
  );

  test('the nonce cache refuses rather than evicts', () {
    final cache = NonceCache(keep: 10, limit: 3);
    expect(cache.take('k', 'a', 0), isTrue);
    expect(cache.take('k', 'a', 1), isFalse);
    expect(cache.take('k', 'b', 2), isTrue);
    expect(cache.take('k', 'c', 3), isTrue);
    // Full of live nonces: a new one is refused, none goes before its time
    expect(() => cache.take('k', 'd', 4), throwsA(isA<NonceCacheFull>()));
    expect(cache.length, 3);
    expect(cache.take('k', 'a', 9), isFalse);
    expect(cache.take('k', 'c', 9), isFalse);
    // The window is over: they go, and room is made
    expect(cache.take('k', 'd', 11), isTrue); // a went at 10
    expect(cache.length, 3);
    expect(cache.take('k', 'a', 13), isTrue); // b and c went at 12 and 13
    expect(cache.length, 2);
    // Another key's nonce is another nonce
    expect(NonceCache().take('k2', 'a', 0), isTrue);
  });

  test('the headers of a request are capped', () async {
    final key = await SigningKey.fromSeed(List<int>.filled(32, 1));
    Future<String?> run(RequestHeaders headers) async {
      try {
        await verifyRequest(
          method: 'GET',
          uri: 'https://h/',
          headers: headers,
          publicKey: key.publicKey,
          withToken: false,
          withBody: false,
          nonces: NonceCache(),
          now: 0,
        );
        return null;
      } on SignatureRefused catch (r) {
        return r.code;
      }
    }

    expect(await run(const RequestHeaders()), 'signature_required');
    expect(
      await run(RequestHeaders(signatureInput: 'x' * 2000, signature: 'y')),
      'signature_invalid',
    );
    expect(
      await run(const RequestHeaders(signatureInput: 'x', signature: 'y')),
      'signature_invalid',
    );
  });
}
