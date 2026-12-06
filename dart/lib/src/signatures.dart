// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Device keys and signed requests (SPEC.md § 5.4, RFC 9421), for both sides.
///
/// A token bound to a device key travels with a signature of the request, by
/// that key, under the label `lantern`:
///
/// - its components, in this order: `@method`, `@target-uri`, then
///   `authorization` when the request carries a token, then `content-digest`
///   when it has a body;
/// - its parameters, in this order: `created` (Unix seconds), `nonce` (22 to 64
///   characters of base64url), `keyid` (the base64url of the SHA-256 of the
///   key's 32 bytes, unpadded) and `alg="ed25519"`;
/// - the signature base: one line per component, then `@signature-params`,
///   joined by a line feed, without one at the end.
///
/// A client signs with [SigningKey.signRequest]; a server checks with
/// [verifyRequest], which refuses with the code § 5.4 gives, in its order. The
/// library draws no random bytes and reads no clock: the caller gives the seed,
/// the nonce's bytes and the time. Ed25519 is the pure-Dart one of
/// `package:cryptography`, so it runs on the VM and on the web; its operations
/// answer with a [Future].
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:cryptography/dart.dart';

import 'bytes.dart';
import 'digest.dart';
import 'error.dart';
import 'limits.dart' show clip;

/// The label of the signature.
const String signatureLabel = 'lantern';

/// The algorithm.
const String signatureAlg = 'ed25519';

/// `auth.skew` when a server announces none (SPEC.md § 5.4), in seconds.
const int defaultSkew = 300;

/// The bounds of `auth.skew`, in seconds.
const (int, int) skewRange = (60, 900);

/// `Signature-Input` and `Signature`, each, in bytes (SPEC.md § 13).
const int signatureHeaderLimit = 1024;

final RegExp _input = RegExp(
  r'^lantern=\(((?:"[a-z@-]+")(?: "[a-z@-]+")*)\);created=([0-9]{1,12});'
  r'nonce="([A-Za-z0-9_-]{22,64})";keyid="([A-Za-z0-9_-]{43})";alg="ed25519"$',
);
final RegExp _value = RegExp(r'^lantern=:([A-Za-z0-9+/]{86}==):$');
final RegExp _nonce = RegExp(r'^[A-Za-z0-9_-]{22,64}$');
final RegExp _hostPort = RegExp(
  r'^(\[[0-9A-Fa-f:.]+\]|[^:\[\]]+)(?::([0-9]{1,5}))?$',
);

/// The base64url of [bytes], without padding.
String toBase64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// A key's thumbprint, its `keyid`: the base64url of the SHA-256 of its 32
/// bytes, without padding.
String keyId(List<int> publicKey) => toBase64Url(sha256(publicKey));

/// A key's short fingerprint, for people (SPEC.md § 5.3's form):
/// `21FE 31DF A154 A261`.
String shortKeyFingerprint(List<int> publicKey) {
  final head = toHex(sha256(publicKey)).substring(0, 16).toUpperCase();
  return [
    for (var i = 0; i < 4; i++) head.substring(i * 4, i * 4 + 4),
  ].join(' ');
}

/// A nonce from 16 random bytes (128 bits) the caller drew: base64url, 22
/// characters.
String newNonce(List<int> random) {
  if (random.length != 16) {
    throw const DocumentException('a nonce is made of 16 bytes', 'nonce');
  }
  return toBase64Url(random);
}

// The eight points of small order, in their canonical encodings, and the
// order of the base point's group.
final List<String> _smallOrder = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
];
final BigInt _l =
    (BigInt.one << 252) +
    BigInt.parse('27742317777372353535851937790883648493');
final BigInt _p = (BigInt.one << 255) - BigInt.from(19);

BigInt _littleEndian(List<int> bytes) {
  var out = BigInt.zero;
  for (var i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8) | BigInt.from(bytes[i]);
  }
  return out;
}

/// Whether [point] (32 bytes) is an encoding the strict equation refuses: of
/// small order, or not canonical (`y` not below the field's prime; the sign
/// bit set on `x = 0`).
bool _refusedPoint(List<int> point) {
  final hex = toHex(point);
  if (_smallOrder.contains(hex)) {
    return true;
  }
  final y = _littleEndian(point) & ((BigInt.one << 255) - BigInt.one);
  return y >= _p;
}

/// [base] to the power [exponent] modulo [_p], by squaring: `BigInt.modPow`
/// and `modInverse` give wrong answers for some large operands on Dart 3.10.
BigInt _powP(BigInt base, BigInt exponent) {
  var out = BigInt.one;
  var square = base % _p;
  var rest = exponent;
  while (rest > BigInt.zero) {
    if (rest.isOdd) {
      out = (out * square) % _p;
    }
    square = (square * square) % _p;
    rest >>= 1;
  }
  return out;
}

/// The inverse of [value] modulo [_p] (Fermat).
BigInt _invP(BigInt value) => _powP(value, _p - BigInt.two);

final BigInt _d = (-BigInt.from(121665) * _invP(BigInt.from(121666))) % _p;

/// Whether [key] (32 bytes) may be a device's public key (SPEC.md § 5.4): a
/// canonical encoding of a point on the curve that is not of small order.
bool acceptableDeviceKey(List<int> key) {
  if (key.length != 32 || _refusedPoint(key)) {
    return false;
  }
  final y = _littleEndian(key) & ((BigInt.one << 255) - BigInt.one);
  final y2 = (y * y) % _p;
  final u = (y2 - BigInt.one) % _p;
  final v = (_d * y2 + BigInt.one) % _p;
  if (v == BigInt.zero) {
    return false;
  }
  // x² = u / v must be a square in the field (Euler's criterion)
  final w = (u * _invP(v)) % _p;
  return w == BigInt.zero || _powP(w, (_p - BigInt.one) >> 1) == BigInt.one;
}

/// Whether [signature] is a valid Ed25519 signature of [message] by
/// [publicKey], by the strict equation: a key or an `R` of small order, a
/// non-canonical encoding and an `S` not reduced are refused (SPEC.md § 8.4,
/// `vectors/ed25519-refused.json`).
Future<bool> ed25519Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) async {
  if (publicKey.length != 32 || signature.length != 64) {
    return false;
  }
  final r = signature.sublist(0, 32);
  final s = _littleEndian(signature.sublist(32));
  if (s >= _l || _refusedPoint(publicKey) || _refusedPoint(r)) {
    return false;
  }
  try {
    return await DartEd25519().verify(
      message,
      signature: crypto.Signature(
        signature,
        publicKey: crypto.SimplePublicKey(
          publicKey,
          type: crypto.KeyPairType.ed25519,
        ),
      ),
    );
  } on Object {
    // A point that is not on the curve, and the like: it does not verify
    return false;
  }
}

/// The headers a signed request adds.
final class SignedHeaders {
  /// `Content-Digest`, when the request has a body.
  final String? contentDigest;

  /// `Signature-Input`.
  final String signatureInput;

  /// `Signature`.
  final String signature;

  /// The headers of one signature.
  const SignedHeaders({
    required this.contentDigest,
    required this.signatureInput,
    required this.signature,
  });

  /// The headers as a map, under their names.
  Map<String, String> toMap() => {
    'Content-Digest': ?contentDigest,
    'Signature-Input': signatureInput,
    'Signature': signature,
  };
}

/// A device's Ed25519 key for one server (SPEC.md § 5.4): made at pairing,
/// kept with the token, never sent anywhere.
final class SigningKey {
  final Uint8List _seed;
  final crypto.SimpleKeyPair _pair;

  /// The public key's 32 bytes.
  final Uint8List publicKey;

  /// The `keyid`.
  final String keyid;

  SigningKey._(this._seed, this._pair, this.publicKey)
    : keyid = keyId(publicKey);

  /// A key from its 32-byte secret seed, which the caller drew.
  static Future<SigningKey> fromSeed(List<int> seed) async {
    if (seed.length != 32) {
      throw const DocumentException('a device key is its 32-byte seed', 'seed');
    }
    final bytes = Uint8List.fromList(seed);
    final pair = await DartEd25519().newKeyPairFromSeed(bytes);
    final public = Uint8List.fromList((await pair.extractPublicKey()).bytes);
    return SigningKey._(bytes, pair, public);
  }

  /// A key from its seed in base64 (as a server record keeps it).
  static Future<SigningKey> fromSeedBase64(String seed) {
    final raw = fromBase64(seed);
    if (raw == null || raw.length != 32) {
      throw const DocumentException(
        'a device key is its 32-byte seed, in base64',
        'seed',
      );
    }
    return fromSeed(raw);
  }

  /// The public key, in base64.
  String get publicKeyBase64 => toBase64(publicKey);

  /// The short fingerprint, for people.
  String get fingerprint => shortKeyFingerprint(publicKey);

  /// The secret seed, in base64: for the place the device keeps its keys, and
  /// nowhere else.
  String get seedBase64 => toBase64(_seed);

  /// `key` of a pairing request: `{"alg": "ed25519", "public_key": <base64>}`.
  Map<String, Object?> get document => {
    'alg': signatureAlg,
    'public_key': publicKeyBase64,
  };

  /// The signature of [message], 64 bytes.
  Future<Uint8List> sign(List<int> message) async {
    final signature = await DartEd25519().sign(message, keyPair: _pair);
    return Uint8List.fromList(signature.bytes);
  }

  /// Signs a request (SPEC.md § 5.4). [url] is absolute; [authorization] is the
  /// Authorization header when the request has one (it is then covered);
  /// [body] is covered through its `Content-Digest` when it is not empty.
  /// [created] is Unix seconds; [nonce] is [newNonce]'s.
  ///
  /// Throws a [DocumentException] when [url] is not an absolute http(s) URL, or
  /// [nonce] is not 22 to 64 characters of base64url.
  Future<SignedHeaders> signRequest({
    required String method,
    required String url,
    String? authorization,
    List<int> body = const [],
    required int created,
    required String nonce,
  }) async {
    if (!_nonce.hasMatch(nonce)) {
      throw const DocumentException(
        'a nonce is 22 to 64 characters of base64url',
        'nonce',
      );
    }
    final withBody = body.isNotEmpty;
    final digest = withBody ? contentDigest(body) : null;
    final params = signatureParams(
      signedComponents(withToken: authorization != null, withBody: withBody),
      created,
      nonce,
      keyid,
    );
    final base = signatureBase(
      method: method.toUpperCase(),
      uri: targetUri(url),
      authorization: authorization,
      digest: digest,
      params: params,
    );
    final signature = await sign(utf8.encode(base));
    return SignedHeaders(
      contentDigest: digest,
      signatureInput: '$signatureLabel=$params',
      signature: '$signatureLabel=:${toBase64(signature)}:',
    );
  }

  @override
  String toString() => 'SigningKey($keyid)';
}

/// `@target-uri` (RFC 9421 § 2.2.2, SPEC.md § 5.4): the scheme, the host in
/// lower case, its port only when not the scheme's default, then the path and
/// query exactly as sent (their percent-encoding unchanged).
///
/// Throws a [DocumentException] when [url] is not an absolute http(s) URL this
/// library reads.
String targetUri(String url) {
  DocumentException bad() => DocumentException(
    '${clip(url, 100)} is not an absolute http(s) URL',
    'url',
  );
  final cut = url.indexOf('://');
  if (cut < 0) {
    throw bad();
  }
  final scheme = url.substring(0, cut).toLowerCase();
  if (scheme != 'http' && scheme != 'https') {
    throw bad();
  }
  final rest = url.substring(cut + 3);
  var end = rest.length;
  for (final c in const ['/', '?', '#']) {
    final at = rest.indexOf(c);
    if (at >= 0 && at < end) {
      end = at;
    }
  }
  final authority = rest.substring(0, end);
  var tail = rest.substring(end);
  if (authority.isEmpty || authority.contains('@')) {
    throw bad();
  }
  final match = _hostPort.firstMatch(authority);
  final found = match?.group(1);
  if (match == null || found == null) {
    throw bad();
  }
  var host = found.toLowerCase();
  final port = match.group(2);
  if (port != null) {
    final n = int.parse(port);
    if (n != (scheme == 'https' ? 443 : 80)) {
      host = '$host:$n';
    }
  }
  final hash = tail.indexOf('#');
  if (hash >= 0) {
    tail = tail.substring(0, hash);
  }
  final q = tail.indexOf('?');
  final path = q < 0 ? tail : tail.substring(0, q);
  final query = q < 0 ? '' : tail.substring(q + 1);
  return '$scheme://$host${path.isEmpty ? '/' : path}'
      '${query.isEmpty ? '' : '?$query'}';
}

/// `@target-uri` of a request a server received: its [scheme], its `Host`
/// header and its request [target] as sent.
///
/// Throws a [DocumentException] when there is no `Host` this library reads.
String receivedUri(String scheme, String host, String target) {
  final h = host.trim();
  if (h.isEmpty || RegExp(r'[/?#@ \t]').hasMatch(h)) {
    throw const DocumentException('no Host this server can read', 'host');
  }
  final slash = target.startsWith('/') ? '' : '/';
  return targetUri('$scheme://$h$slash$target');
}

/// The components a request covers, in their order.
List<String> signedComponents({
  required bool withToken,
  required bool withBody,
}) => [
  '@method',
  '@target-uri',
  if (withToken) 'authorization',
  if (withBody) 'content-digest',
];

/// `@signature-params`: the `lantern` member's value of `Signature-Input`.
String signatureParams(
  List<String> covered,
  int created,
  String nonce,
  String keyId,
) {
  final inner = covered.map((c) => '"$c"').join(' ');
  return '($inner);created=$created;nonce="$nonce";keyid="$keyId";'
      'alg="$signatureAlg"';
}

/// The signature base (RFC 9421 § 2.5) of SPEC.md § 5.4's components.
String signatureBase({
  required String method,
  required String uri,
  String? authorization,
  String? digest,
  required String params,
}) => [
  '"@method": $method',
  '"@target-uri": $uri',
  if (authorization != null) '"authorization": $authorization',
  if (digest != null) '"content-digest": $digest',
  '"@signature-params": $params',
].join('\n');

/// A signature refused (SPEC.md § 5.4): the server answers 401 with [code].
final class SignatureRefused extends LanternException {
  /// `signature_required`, `signature_invalid`, `signature_expired` or
  /// `signature_replayed`.
  final String code;

  /// Why, for the person who reads the answer.
  @override
  final String message;

  /// A refusal.
  const SignatureRefused(this.code, this.message);

  @override
  String toString() => '$code: $message';
}

/// The cache holds as many live nonces as it may: this one is not taken (a
/// nonce never goes before its time, so none is taken twice); the server
/// answers 429 `slow_down` and the client tries again.
final class NonceCacheFull extends LanternException {
  /// The refusal.
  const NonceCacheFull();

  @override
  String get message => 'The nonce cache is full of live nonces.';
}

/// The nonces taken, per key, kept [keep] seconds (twice `auth.skew` at least,
/// SPEC.md § 5.4): a nonce is never taken twice within them. Bounded: the
/// expired go first, and past [limit] live ones a new nonce is refused
/// ([NonceCacheFull]), never one evicted before its time.
final class NonceCache {
  /// How long a nonce is kept, in seconds.
  final double keep;

  /// How many nonces are kept at most.
  final int limit;

  // Oldest first: every nonce is kept as long as another, so the order of
  // insertion is the order of expiry and the expired are at the front (a map
  // keeps its order of insertion).
  final Map<String, double> _seen = {};

  /// A cache keeping nonces [keep] seconds, at most [limit] of them.
  NonceCache({this.keep = 2.0 * defaultSkew, int limit = 200000})
    : limit = limit < 1 ? 1 : limit;

  /// True the first time; false when it was taken within the window. [now] is
  /// the server's clock, in seconds. Throws [NonceCacheFull] when [limit]
  /// nonces are still live.
  bool take(String keyId, String nonce, double now) {
    while (_seen.isNotEmpty) {
      final oldest = _seen.entries.first;
      if (oldest.value > now) break;
      _seen.remove(oldest.key);
    }
    final entry = '$keyId $nonce';
    if (_seen.containsKey(entry)) return false;
    if (_seen.length >= limit) throw const NonceCacheFull();
    _seen[entry] = now + keep;
    return true;
  }

  /// How many nonces are kept.
  int get length => _seen.length;

  /// Whether none is kept.
  bool get isEmpty => _seen.isEmpty;
}

/// A signature that verified.
final class VerifiedSignature {
  /// The key's id.
  final String keyid;

  /// `created`, Unix seconds.
  final int created;

  /// The nonce.
  final String nonce;

  /// A verified signature.
  const VerifiedSignature(this.keyid, this.created, this.nonce);
}

/// The headers of a request a server checks.
final class RequestHeaders {
  /// `Authorization`.
  final String? authorization;

  /// `Content-Digest`.
  final String? contentDigest;

  /// `Signature-Input`.
  final String? signatureInput;

  /// `Signature`.
  final String? signature;

  /// The headers, those the request has.
  const RequestHeaders({
    this.authorization,
    this.contentDigest,
    this.signatureInput,
    this.signature,
  });
}

/// Checks a request's signature by the key [publicKey] (32 bytes), in the order
/// of SPEC.md § 5.4. [uri] is the request's `@target-uri` ([receivedUri]).
/// [withToken] says whether the request carries a token (so `authorization` is
/// covered), [withBody] whether it has a body (so `content-digest` is); [nonces]
/// are the nonces taken, [skew] is `auth.skew` in seconds and [now] the server's
/// clock, Unix seconds. The body's match with its `Content-Digest` is the
/// caller's to check after (422 `digest_mismatch`).
///
/// Throws a [SignatureRefused] with the code § 5.4 gives.
Future<VerifiedSignature> verifyRequest({
  required String method,
  required String uri,
  required RequestHeaders headers,
  required List<int> publicKey,
  required bool withToken,
  required bool withBody,
  required NonceCache nonces,
  int skew = defaultSkew,
  required double now,
}) async {
  final rawInput = headers.signatureInput;
  final rawValue = headers.signature;
  if (rawInput == null ||
      rawInput.isEmpty ||
      rawValue == null ||
      rawValue.isEmpty) {
    throw const SignatureRefused(
      'signature_required',
      'This token is bound to a device key: sign the request '
          '(Signature-Input, Signature).',
    );
  }
  if (rawInput.length > signatureHeaderLimit ||
      rawValue.length > signatureHeaderLimit) {
    throw const SignatureRefused(
      'signature_invalid',
      'Signature-Input and Signature are 1 KiB at most.',
    );
  }
  final input = rawInput.trim();
  final m = _input.firstMatch(input);
  final v = _value.firstMatch(rawValue.trim());
  if (m == null || v == null) {
    throw const SignatureRefused(
      'signature_invalid',
      'Signature-Input or Signature is not of the form SPEC.md § 5.4 gives '
          '(the label lantern alone, its parameters in their order).',
    );
  }
  final covered = m.group(1)!.split(' ').map((c) => c.replaceAll('"', ''));
  final wanted = signedComponents(withToken: withToken, withBody: withBody);
  if (covered.join(' ') != wanted.join(' ')) {
    throw SignatureRefused(
      'signature_invalid',
      'The signature covers ${covered.join(' ')}, not ${wanted.join(' ')}',
    );
  }
  if (withBody && headers.contentDigest == null) {
    throw const SignatureRefused(
      'signature_invalid',
      'A signed request with a body carries its Content-Digest.',
    );
  }
  final kid = m.group(4)!;
  if (kid != keyId(publicKey)) {
    throw const SignatureRefused(
      'signature_invalid',
      "keyid is not this token's key.",
    );
  }
  final base = signatureBase(
    method: method.toUpperCase(),
    uri: uri,
    authorization: withToken ? headers.authorization : null,
    digest: withBody ? headers.contentDigest : null,
    params: input.substring(signatureLabel.length + 1),
  );
  final signature = fromBase64(v.group(1)!) ?? Uint8List(0);
  if (!await ed25519Verify(publicKey, utf8.encode(base), signature)) {
    throw const SignatureRefused(
      'signature_invalid',
      'The signature does not verify over the signature base of SPEC.md § 5.4.',
    );
  }
  final created = int.parse(m.group(2)!);
  final off = created - now;
  if (off.abs() > skew) {
    throw SignatureRefused(
      'signature_expired',
      'created is ${off.truncate()} s from this server\'s clock: take its '
          'Date, and sign within $skew s.',
    );
  }
  final nonce = m.group(3)!;
  if (!nonces.take(kid, nonce, now)) {
    throw const SignatureRefused(
      'signature_replayed',
      'This nonce was taken already: a new one for each request.',
    );
  }
  return VerifiedSignature(kid, created, nonce);
}

/// `Accept-Signature` (RFC 9421 § 5.1) for a 401 of a signature: the components
/// and parameters the server wants.
String acceptSignature({
  required bool withToken,
  required bool withBody,
  String? keyId,
}) {
  final wanted = signedComponents(
    withToken: withToken,
    withBody: withBody,
  ).map((c) => '"$c"').join(' ');
  final kid = keyId == null ? '' : ';keyid="$keyId"';
  return '$signatureLabel=($wanted)$kid;alg="$signatureAlg"';
}

/// A server's `Accept-Signature`, read.
final class AcceptSignature {
  /// The components it wants.
  final List<String> components;

  /// The `keyid` it names.
  final String? keyid;

  /// The `alg` it names.
  final String? alg;

  /// A read `Accept-Signature`.
  const AcceptSignature(this.components, this.keyid, this.alg);
}

final RegExp _accept = RegExp(
  r'^\s*lantern=\(((?:"[a-z@-]+"(?: "[a-z@-]+")*)?)\)'
  r'((?:;[a-z]+=(?:"[^"]*"|[0-9]+))*)\s*$',
);
final RegExp _acceptParam = RegExp(r';([a-z]+)=(?:"([^"]*)"|[0-9]+)');

/// The `lantern` member of an `Accept-Signature`, or `null` when there is none
/// this library can read.
AcceptSignature? parseAcceptSignature(String? value) {
  if (value == null || value.isEmpty || value.length > signatureHeaderLimit) {
    return null;
  }
  // Members are separated by a comma before another `name=`.
  final members = <String>[];
  var start = 0;
  for (var i = 0; i < value.length; i++) {
    if (value[i] != ',') {
      continue;
    }
    final rest = value.substring(i + 1).trimLeft();
    final name = RegExp(r'^[a-z0-9_-]+').stringMatch(rest) ?? '';
    if (name.isNotEmpty && rest.startsWith('=', name.length)) {
      members.add(value.substring(start, i));
      start = i + 1;
    }
  }
  members.add(value.substring(start));
  for (final member in members) {
    final m = _accept.firstMatch(member);
    if (m == null) {
      continue;
    }
    final group = m.group(1) ?? '';
    final covered = group.isEmpty
        ? <String>[]
        : group.split(' ').map((c) => c.replaceAll('"', '')).toList();
    String? keyid;
    String? alg;
    for (final p in _acceptParam.allMatches(m.group(2) ?? '')) {
      final text = p.group(2);
      final v = text == null || text.isEmpty ? null : text;
      switch (p.group(1)) {
        case 'keyid':
          keyid = v;
        case 'alg':
          alg = v;
      }
    }
    return AcceptSignature(covered, keyid, alg);
  }
  return null;
}
