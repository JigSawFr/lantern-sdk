// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The client's side of SPEC.md § 5.2 to § 5.5: a pairing under way, the
/// checks a client makes on a pairing code before it shows anything, and what
/// an invitation's link carries.
library;

import 'error.dart';
import 'generated/models.dart';
import 'http.dart';
import 'limits.dart';
import 'signatures.dart';
import 'spki.dart';

/// A pairing under way (SPEC.md § 5.2). Show [code], [verify] and the
/// [fingerprint] (the short one of the key of the server the client talks to:
/// the user compares it with the one the server's page shows), [verify] as a QR
/// code the client draws. Then poll ([Client.pollPairing]).
final class Pairing {
  /// The server's document.
  final PairingCode document;

  /// The device key the pairing asks to bind, when it does.
  final SigningKey? key;

  /// The fingerprint of the server's TLS key as this client saw it (hex), when
  /// the transport could tell.
  final String? spki;

  /// The poll address, absolute.
  final String pollUrl;

  /// When it started, on the caller's clock (seconds).
  final double started;

  /// A pairing.
  const Pairing({
    required this.document,
    required this.key,
    required this.spki,
    required this.pollUrl,
    required this.started,
  });

  /// The code to show.
  String get code => document.code;

  /// The address the user opens to approve.
  String get verify => document.verify;

  /// The QR code's text: `verify` with the code in its query.
  String get verifyComplete => document.verifyComplete.isEmpty
      ? document.verify
      : document.verifyComplete;

  /// The short fingerprint of the server's key, as this client sees it.
  String? get fingerprint {
    final seen = spki;
    return seen == null ? null : shortFingerprint(seen);
  }

  /// When the code expires, on the caller's clock (seconds).
  double get deadline => started + document.expires;

  /// Whether the code expired at [now] (seconds on the caller's clock).
  bool expired(double now) => now >= deadline;
}

/// The checks a client makes on a pairing code before it shows anything
/// (SPEC.md § 5.2): `verify` an address it may open (HTTPS, or HTTP on
/// loopback); `verify_complete` on verify's origin with the code in its
/// query; the poll address on the server's origin ([root]).
///
/// Throws a [DocumentException] when one fails.
void checkPairingCode(PairingCode doc, String root) {
  const where = 'pairing code';
  bool allowed(String url) {
    try {
      return plainHttpAllowed(url);
    } on DocumentException {
      return false;
    }
  }

  if (!allowed(doc.verify)) {
    throw DocumentException(
      'verify "${clip(doc.verify, 100)}" is not an HTTPS address',
      where,
    );
  }
  if (doc.verifyComplete.isNotEmpty) {
    final typed = _symbols(doc.code);
    var query = '';
    try {
      query = _symbols(Uri.parse(doc.verifyComplete).query);
    } on FormatException {
      query = '';
    }
    if (!_sameOrigin(doc.verifyComplete, doc.verify) ||
        !query.contains(typed)) {
      throw const DocumentException(
        'verify_complete is not verify\'s address with the code in it',
        where,
      );
    }
  }
  final absolute = doc.poll.contains('://') || doc.poll.startsWith('//');
  if (absolute && !_sameOrigin(doc.poll, root)) {
    throw const DocumentException(
      'the poll address is not on the server\'s origin',
      where,
    );
  }
  if (doc.expires < 1 ||
      doc.expires > 600 ||
      doc.interval < 1 ||
      doc.interval > 60) {
    throw const DocumentException(
      'expires is 1 to 600 seconds, interval 1 to 60',
      where,
    );
  }
}

bool _sameOrigin(String a, String b) {
  try {
    return originOf(a) == originOf(b);
  } on DocumentException {
    return false;
  }
}

String _symbols(String text) => text
    .toUpperCase()
    .split('')
    .where((c) => RegExp('^[A-Z0-9]\$').hasMatch(c))
    .join();

/// What an invitation's link carries (SPEC.md § 5.5): the server's origin, the
/// invitation's code, and the fingerprint of its key (SHA-256 hex) when no CA
/// vouches for its certificate: a client pins that one, without asking the
/// user.
final class InvitationLink {
  /// The server's address, `scheme://host[:port]/`.
  final String url;

  /// The invitation's code, upper case.
  final String code;

  /// The key's SHA-256, hex, when the link carries it.
  final String? spki;

  /// An invitation's link.
  const InvitationLink(this.url, this.code, this.spki);
}

/// Reads an invitation's link.
///
/// Throws a [DocumentException] when it is not one.
InvitationLink invitationLink(String link) {
  const where = 'invitation link';
  DocumentException bad(String message) => DocumentException(message, where);
  final Uri parsed;
  try {
    parsed = Uri.parse(link);
  } on FormatException {
    throw bad('an invitation\'s link is an HTTPS address');
  }
  bool allowed;
  try {
    allowed = plainHttpAllowed(link);
  } on DocumentException {
    allowed = false;
  }
  if (!allowed) {
    throw bad('an invitation\'s link is an HTTPS address');
  }
  List<String> values(String name) => [
    for (final entry in _pairs(parsed.query))
      if (entry.$1 == name) entry.$2,
  ];
  final codes = values('invitation');
  final spkis = values('spki');
  if (codes.length != 1 || spkis.length > 1) {
    throw bad('an invitation\'s link carries one invitation code');
  }
  final code = codes.first.trim().toUpperCase();
  final count = code.replaceAll('-', '').runes.length;
  if (count < 16 || count > 32) {
    throw bad('an invitation\'s code is 16 to 32 symbols');
  }
  final spki = spkis.isEmpty ? null : spkis.first.toLowerCase();
  if (spki != null && !isSha256Hex(spki)) {
    throw bad('spki is the server key\'s SHA-256, hex');
  }
  if (parsed.host.isEmpty) {
    throw bad('no host');
  }
  final host = parsed.host.contains(':') ? '[${parsed.host}]' : parsed.host;
  final port = parsed.hasPort ? ':${parsed.port}' : '';
  return InvitationLink(
    '${parsed.scheme.toLowerCase()}://$host$port/',
    code,
    spki,
  );
}

/// The `name=value` pairs of a query, decoded.
List<(String, String)> _pairs(String query) {
  if (query.isEmpty) {
    return const [];
  }
  final out = <(String, String)>[];
  for (final part in query.split('&')) {
    if (part.isEmpty) {
      continue;
    }
    final at = part.indexOf('=');
    try {
      out.add((
        Uri.decodeQueryComponent(at < 0 ? part : part.substring(0, at)),
        at < 0 ? '' : Uri.decodeQueryComponent(part.substring(at + 1)),
      ));
    } on FormatException {
      continue;
    }
  }
  return out;
}
