// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// A server's key fingerprint (SPEC.md § 5.3): the SHA-256 of its certificate's
/// DER `SubjectPublicKeyInfo`, and its short form for people
/// (`3F9A 1C07 B2E4 55D0`). Test vectors: `vectors/spki.json`. The certificate
/// is read with a small DER reader of its own: only the structure that leads
/// to the key.
library;

import 'dart:typed_data';

import 'bytes.dart';
import 'digest.dart';
import 'error.dart';

CertificateException _bad(String message) => CertificateException(message);

/// The tag, the start and the end of the element at [at].
(int, int, int) _element(Uint8List data, int at) {
  if (at + 1 >= data.length) {
    throw _bad('a truncated certificate');
  }
  final tag = data[at];
  final first = data[at + 1];
  var position = at + 2;
  var length = first;
  if (first & 0x80 != 0) {
    final count = first & 0x7f;
    if (count == 0 || count > 4) {
      throw _bad('a length this reader does not take');
    }
    length = 0;
    for (var i = 0; i < count; i++) {
      if (position + i >= data.length) {
        throw _bad('a truncated certificate');
      }
      length = length * 256 + data[position + i];
    }
    position += count;
  }
  final end = position + length;
  if (end > data.length) {
    throw _bad('a truncated certificate');
  }
  return (tag, position, end);
}

/// The DER `SubjectPublicKeyInfo` of a DER certificate (RFC 5280 § 4.1).
///
/// Throws a [CertificateException] when the structure that leads to the key
/// is not there.
Uint8List spkiDer(Uint8List certificate) {
  final (tag, start, _) = _element(certificate, 0);
  if (tag != 0x30) {
    throw _bad('not a certificate');
  }
  final (tbsTag, tbsStart, tbsEnd) = _element(certificate, start);
  if (tbsTag != 0x30) {
    throw _bad('not a certificate');
  }
  final fields = <(int, int, int)>[];
  var position = tbsStart;
  while (position < tbsEnd && fields.length < 7) {
    final (t, _, end) = _element(certificate, position);
    fields.add((t, position, end));
    position = end;
  }
  // [0] version, when present; then serialNumber, signature, issuer, validity,
  // subject, subjectPublicKeyInfo.
  final skip = fields.isNotEmpty && fields.first.$1 == 0xa0 ? 1 : 0;
  if (fields.length <= skip + 5) {
    throw _bad('no SubjectPublicKeyInfo');
  }
  final (t, from, to) = fields[skip + 5];
  if (t != 0x30) {
    throw _bad('no SubjectPublicKeyInfo');
  }
  return Uint8List.sublistView(certificate, from, to);
}

/// The DER bytes of a PEM certificate (its first).
///
/// Throws a [CertificateException] when [pem] holds no certificate.
Uint8List pemToDer(String pem) {
  const begin = '-----BEGIN CERTIFICATE-----';
  const end = '-----END CERTIFICATE-----';
  final b = pem.indexOf(begin);
  if (b < 0) {
    throw _bad('not a PEM certificate');
  }
  final rest = pem.substring(b + begin.length);
  final e = rest.indexOf(end);
  if (e < 0) {
    throw _bad('not a PEM certificate');
  }
  final body = rest.substring(0, e).replaceAll(RegExp(r'\s+'), '');
  final der = fromBase64(body);
  if (der == null) {
    throw _bad('not a PEM certificate');
  }
  return der;
}

/// The fingerprint of a DER certificate: lower-case hex.
String spkiSha256(Uint8List certificate) => sha256Hex(spkiDer(certificate));

/// The fingerprint of a PEM certificate: lower-case hex.
String spkiSha256Pem(String pem) => spkiSha256(pemToDer(pem));

/// Whether [text] is a SHA-256 in hex (either case).
bool isSha256Hex(String text) => text.length == 64 && fromHex(text) != null;

/// A fingerprint's short form, for people: its first 16 hex digits, upper-case,
/// in groups of 4. `null` when it is not a SHA-256 in hex.
String? shortFingerprint(String fingerprint) {
  if (!isSha256Hex(fingerprint)) {
    return null;
  }
  final head = fingerprint.substring(0, 16).toUpperCase();
  return [
    for (var i = 0; i < 4; i++) head.substring(i * 4, i * 4 + 4),
  ].join(' ');
}

/// Whether the key [seen] is the one [pinned] (both hex).
bool checkPin(String seen, String pinned) =>
    seen.toLowerCase() == pinned.toLowerCase();
