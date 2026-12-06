// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// End-to-end encrypted save backups (SPEC.md § 9.4), scheme
/// `lantern-save-e2e-1`: a backup encrypted on the device with a key its
/// user's devices alone hold, so that the server keeps bytes it cannot read.
///
/// - The save key's **id** and **wrapping key** come from it by HKDF-SHA-256
///   (RFC 5869); only the id leaves the device (L-9.4-2).
/// - A backup is an 88-byte header (`LTNE2E01`, the key id, the wrap's nonce,
///   a random file key sealed by the wrapping key), then the archive in chunks
///   of 64 KiB, each sealed by the file key with XChaCha20-Poly1305: its index
///   and whether it is the last in its nonce, the header as additional data
///   (age's STREAM). A chunk cut, moved, dropped or added never opens.
/// - The key travels as a **recovery phrase** in the pairing alphabet (56
///   symbols with a 24-bit check, `7KQ2-MZ4P-…`) or a **QR code**'s text
///   (`LANTERN-SAVE-KEY-1:` and the 56 symbols).
///
/// The primitives are the pure-Dart ones of `package:cryptography`, so this
/// runs on the VM and on the web; their operations answer with a [Future].
/// Every function is checked byte for byte against the specification's vectors
/// (`vectors/encrypted-saves.json`).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as crypto;
import 'package:cryptography/dart.dart';

import 'bytes.dart';
import 'client.dart' show Entropy;
import 'digest.dart';
import 'documents.dart' show e2eScheme;
import 'error.dart';
import 'vocabulary.dart' show codeAlphabet;

/// The scheme's name, in `Lantern-Save-Encryption` and in a save's
/// `encryption`.
const String e2eSchemeName = e2eScheme;

/// A backup's first 8 bytes.
final Uint8List e2eMagic = Uint8List.fromList(utf8.encode('LTNE2E01'));

/// The header: magic 8, key id 8, wrap nonce 24, the wrapped file key 32 and its
/// tag 16.
const int e2eHeader = 88;

/// The archive's bytes in a chunk.
const int e2eChunk = 65536;

/// A chunk's authentication tag.
const int e2eTag = 16;

/// A key's bytes.
const int e2eKey = 32;

/// An XChaCha20 nonce's bytes.
const int e2eNonce = 24;

/// What a save key's QR code begins with.
const String e2eQrPrefix = 'LANTERN-SAVE-KEY-1:';

/// The symbols of a recovery phrase.
const int e2eSymbols = 56;

final Uint8List _infoId = Uint8List.fromList(
  utf8.encode('lantern-save-e2e-1 key id'),
);
final Uint8List _infoWrap = Uint8List.fromList(
  utf8.encode('lantern-save-e2e-1 wrap'),
);
final Uint8List _checkLabel = Uint8List.fromList(
  utf8.encode('lantern-save-key'),
);

RefusedBackupException _refused(String message) =>
    RefusedBackupException(message);

Uint8List _hmacSha256(List<int> key, List<int> message) {
  // RFC 2104, on the SHA-256 of `digest.dart`, which runs everywhere (the
  // package's own HMAC waits on a platform hash that the web may not give).
  var k = key.length > 64 ? sha256(key) : Uint8List.fromList(key);
  if (k.length < 64) {
    k = Uint8List(64)..setAll(0, k);
  }
  final inner = Uint8List.fromList([for (final b in k) b ^ 0x36, ...message]);
  return sha256([for (final b in k) b ^ 0x5c, ...sha256(inner)]);
}

/// HKDF-SHA-256 (RFC 5869), an empty [salt] being 32 zero bytes.
///
/// Throws a [DocumentException] when [length] is 0 or over 8160.
Future<Uint8List> hkdfSha256(
  List<int> ikm,
  List<int> info,
  int length, {
  List<int> salt = const <int>[],
}) async {
  if (length < 1 || length > 8160) {
    throw const DocumentException('HKDF-SHA-256 gives 1 to 8160 bytes');
  }
  final prk = _hmacSha256(salt.isEmpty ? Uint8List(32) : salt, ikm);
  final out = BytesBuilder(copy: false);
  var block = Uint8List(0);
  for (var i = 1; out.length < length; i++) {
    block = _hmacSha256(prk, [...block, ...info, i]);
    out.add(block);
  }
  return Uint8List.sublistView(out.takeBytes(), 0, length);
}

const DartXchacha20 _xchacha = DartXchacha20.poly1305Aead();

void _checkLengths(List<int> key, List<int> nonce) {
  if (key.length != e2eKey) {
    throw const DocumentException('XChaCha20-Poly1305 takes a 32-byte key');
  }
  if (nonce.length != e2eNonce) {
    throw const DocumentException('XChaCha20-Poly1305 takes a 24-byte nonce');
  }
}

/// The ciphertext, then its 16-byte tag.
///
/// Throws a [DocumentException] when the key or the nonce is not the right
/// length.
Future<Uint8List> xchacha20Poly1305Seal(
  List<int> key,
  List<int> nonce,
  List<int> plaintext,
  List<int> aad,
) async {
  _checkLengths(key, nonce);
  final box = await _xchacha.encrypt(
    plaintext,
    secretKey: crypto.SecretKey(key),
    nonce: nonce,
    aad: aad,
  );
  return Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
}

/// The plaintext; `null` when the tag does not match.
///
/// Throws a [DocumentException] when the key or the nonce is not the right
/// length.
Future<Uint8List?> xchacha20Poly1305Open(
  List<int> key,
  List<int> nonce,
  List<int> sealed,
  List<int> aad,
) async {
  _checkLengths(key, nonce);
  if (sealed.length < e2eTag) {
    return null;
  }
  final cut = sealed.length - e2eTag;
  try {
    final clear = await _xchacha.decrypt(
      crypto.SecretBox(
        sealed.sublist(0, cut),
        nonce: nonce,
        mac: crypto.Mac(sealed.sublist(cut)),
      ),
      secretKey: crypto.SecretKey(key),
      aad: aad,
    );
    return Uint8List.fromList(clear);
  } on crypto.SecretBoxAuthenticationError {
    return null;
  }
}

Uint8List _checkBytes(List<int> raw) =>
    Uint8List.sublistView(sha256([..._checkLabel, ...raw]), 0, 3);

/// A user's save key: 32 random bytes, made once by their first device that
/// encrypts, carried to the others by its phrase or QR code, never sent to a
/// server or a peer (L-9.4-2).
final class SaveKey {
  final Uint8List _raw;
  final Uint8List _wrapping;

  /// Which key a backup needs, in clear: the first 8 bytes of HKDF (info
  /// `lantern-save-e2e-1 key id`), 16 lower-case hex digits.
  final String keyId;

  SaveKey._(this._raw, this._wrapping, this.keyId);

  /// A key from its 32 bytes.
  ///
  /// Throws a [DocumentException] when [raw] is not 32 bytes.
  static Future<SaveKey> fromBytes(List<int> raw) async {
    if (raw.length != e2eKey) {
      throw const DocumentException('a save key is 32 bytes');
    }
    final copy = Uint8List.fromList(raw);
    final id = await hkdfSha256(copy, _infoId, 8);
    final wrapping = await hkdfSha256(copy, _infoWrap, e2eKey);
    return SaveKey._(copy, wrapping, toHex(id));
  }

  /// A new key, from the caller's random bytes.
  static Future<SaveKey> generate(Entropy entropy) {
    final raw = Uint8List(e2eKey);
    entropy(raw);
    return fromBytes(raw);
  }

  /// The key's 32 bytes: for the system's key store, never for a server.
  Uint8List get raw => Uint8List.fromList(_raw);

  /// The wrapping key, from which the file key of each backup is sealed.
  Uint8List get wrappingKey => Uint8List.fromList(_wrapping);

  /// The recovery phrase: the key and 3 bytes of check, 56 symbols in 14
  /// groups of 4. Show it only when the user asks, on the device's own screen
  /// (L-9.4-8).
  String get phrase {
    final data = Uint8List.fromList([..._raw, ..._checkBytes(_raw)]);
    final out = StringBuffer();
    for (var symbol = 0; symbol < e2eSymbols; symbol++) {
      var value = 0;
      for (var bit = 0; bit < 5; bit++) {
        final at = symbol * 5 + bit;
        value = value << 1 | (data[at ~/ 8] >> (7 - at % 8)) & 1;
      }
      if (symbol > 0 && symbol % 4 == 0) {
        out.write('-');
      }
      out.write(codeAlphabet[value]);
    }
    return out.toString();
  }

  /// The QR code's text, which its alphanumeric mode holds as it is.
  String get qr => '$e2eQrPrefix${phrase.replaceAll('-', '')}';

  /// The key a phrase gives, case, spaces and dashes ignored.
  ///
  /// Throws a [DocumentException] when it is not 56 symbols of the alphabet or
  /// its check does not match (L-9.4-7): say so before anything else.
  static Future<SaveKey> fromPhrase(String text) async {
    final symbols = text
        .split('')
        .where((c) => c != ' ' && c != '-' && c != '\t' && c != '\r')
        .where((c) => c != '\n')
        .map((c) => c.toUpperCase())
        .toList();
    const bad = DocumentException(
      'a recovery phrase is $e2eSymbols symbols of $codeAlphabet',
      'phrase',
    );
    if (symbols.length != e2eSymbols) {
      throw bad;
    }
    final data = Uint8List(e2eKey + 3);
    for (var symbol = 0; symbol < symbols.length; symbol++) {
      final value = codeAlphabet.indexOf(symbols[symbol]);
      if (value < 0 || symbols[symbol].length != 1) {
        throw bad;
      }
      for (var bit = 0; bit < 5; bit++) {
        final at = symbol * 5 + bit;
        if ((value >> (4 - bit)) & 1 == 1) {
          data[at ~/ 8] |= 1 << (7 - at % 8);
        }
      }
    }
    final raw = Uint8List.sublistView(data, 0, e2eKey);
    final check = Uint8List.sublistView(data, e2eKey);
    final expected = _checkBytes(raw);
    for (var i = 0; i < 3; i++) {
      if (check[i] != expected[i]) {
        throw const DocumentException(
          "the phrase's check does not match: a symbol is mistyped",
          'phrase',
        );
      }
    }
    return fromBytes(raw);
  }

  /// The key a QR code's text gives.
  ///
  /// Throws a [DocumentException] as [fromPhrase] does, or when the text does
  /// not begin with `LANTERN-SAVE-KEY-1:`.
  static Future<SaveKey> fromQr(String text) async {
    if (!text.startsWith(e2eQrPrefix)) {
      throw const DocumentException(
        "a save key's QR code begins with $e2eQrPrefix",
        'qr',
      );
    }
    return fromPhrase(text.substring(e2eQrPrefix.length));
  }

  @override
  String toString() => 'SaveKey(id=$keyId)';
}

/// The bytes of the encrypted backup of an archive of [size] bytes: 88 + size
/// + 16 per chunk.
int encryptedSize(int size) {
  final chunks = size == 0 ? 1 : (size + e2eChunk - 1) ~/ e2eChunk;
  return e2eHeader + size + e2eTag * chunks;
}

/// Chunk [index]'s nonce: 16 zero bytes, the index on 7 bytes big-endian, then
/// `01` for the last chunk.
Uint8List chunkNonce(int index, bool last) {
  final out = Uint8List(e2eNonce);
  for (var i = 0; i < 7; i++) {
    // 8-bit steps by division: an index is not above 2^53 on the web.
    out[22 - i] = (index ~/ _pow256[i]) % 256;
  }
  out[e2eNonce - 1] = last ? 1 : 0;
  return out;
}

const List<int> _pow256 = <int>[
  1,
  256,
  65536,
  16777216,
  4294967296,
  1099511627776,
  281474976710656,
];

/// A header from the file key and wrap nonce given: for the vectors; a backup
/// has a new file key and nonce from the secure random source (L-9.4-3), as
/// [newHeader] draws them.
///
/// Throws a [DocumentException] when the file key is not 32 bytes or the nonce
/// 24.
Future<Uint8List> makeHeader(
  SaveKey key,
  List<int> fileKey,
  List<int> wrapNonce,
) async {
  if (fileKey.length != e2eKey || wrapNonce.length != e2eNonce) {
    throw const DocumentException('a file key is 32 bytes, a wrap nonce 24');
  }
  final id = fromHex(key.keyId);
  if (id == null) {
    throw const DocumentException('a key id is hexadecimal');
  }
  final start = Uint8List.fromList([...e2eMagic, ...id]);
  final wrapped = await xchacha20Poly1305Seal(
    key._wrapping,
    wrapNonce,
    fileKey,
    start,
  );
  return Uint8List.fromList([...start, ...wrapNonce, ...wrapped]);
}

/// A new backup's header: a new file key and wrap nonce from [entropy].
Future<Uint8List> newHeader(SaveKey key, Entropy entropy) {
  final fileKey = Uint8List(e2eKey);
  final wrapNonce = Uint8List(e2eNonce);
  entropy(fileKey);
  entropy(wrapNonce);
  return makeHeader(key, fileKey, wrapNonce);
}

/// The key id a backup names.
///
/// Throws a [RefusedBackupException] when its bytes do not begin as a
/// backup's.
String keyIdOf(List<int> header) {
  if (header.length >= 16) {
    var magic = true;
    for (var i = 0; i < 8; i++) {
      magic = magic && header[i] == e2eMagic[i];
    }
    if (magic) {
      return toHex(header.sublist(8, 16));
    }
  }
  throw _refused('not a lantern-save-e2e-1 backup: no LTNE2E01 header');
}

/// The file key a header wraps.
///
/// Throws a [RefusedBackupException] for another key's backup or a header
/// changed.
Future<Uint8List> openHeader(SaveKey key, List<int> header) async {
  final found = keyIdOf(header);
  if (header.length < e2eHeader) {
    throw _refused('the header is cut');
  }
  if (found != key.keyId) {
    throw _refused('a backup of the key $found, not of ${key.keyId}');
  }
  final opened = await xchacha20Poly1305Open(
    key._wrapping,
    header.sublist(16, 40),
    header.sublist(40, e2eHeader),
    header.sublist(0, 16),
  );
  if (opened == null) {
    throw _refused(
      'the file key does not open: another key, or a header changed',
    );
  }
  return opened;
}

/// [source] cut into pieces of exactly [size] bytes (the last one may be
/// shorter); never an empty piece.
Stream<Uint8List> _pieces(Stream<List<int>> source, int size) async* {
  final buffer = Uint8List(size);
  var have = 0;
  await for (final part in source) {
    var at = 0;
    while (at < part.length) {
      final take = part.length - at < size - have
          ? part.length - at
          : size - have;
      buffer.setRange(have, have + take, part, at);
      have += take;
      at += take;
      if (have == size) {
        yield Uint8List.fromList(buffer);
        have = 0;
      }
    }
  }
  if (have > 0) {
    yield Uint8List.sublistView(buffer, 0, have);
  }
}

/// The encrypted backup of what [archive] yields, under [header] (from
/// [newHeader]), as a stream: the header, then one sealed chunk at a time. The
/// archive and the backup are never both held whole.
///
/// Throws a [RefusedBackupException] when the header is not [key]'s.
Stream<Uint8List> encryptStream(
  SaveKey key,
  Stream<List<int>> archive,
  List<int> header,
) async* {
  if (header.length < e2eHeader) {
    throw _refused('the header is cut');
  }
  final head = Uint8List.fromList(header.sublist(0, e2eHeader));
  final fileKey = await openHeader(key, head);
  yield head;
  var index = 0;
  Uint8List? pending;
  // A chunk is last only when nothing follows it: hold one back.
  await for (final piece in _pieces(archive, e2eChunk)) {
    final held = pending;
    if (held != null) {
      yield await xchacha20Poly1305Seal(
        fileKey,
        chunkNonce(index++, false),
        held,
        head,
      );
    }
    pending = piece;
  }
  yield await xchacha20Poly1305Seal(
    fileKey,
    chunkNonce(index, true),
    pending ?? Uint8List(0),
    head,
  );
}

/// A backup sealed on demand from an archive read by range: its size, its
/// SHA-256 and any range of its bytes, one chunk sealed at a time. The same
/// header always gives the same bytes (the nonces come from the chunk index),
/// so a resumed upload sends what the first try would have.
///
/// The archive must stay the same, byte for byte, from the first read (the
/// digest's pass) to the end of the upload (L-9.4-10): the source keeps each
/// chunk's tag the first time it seals it, and refuses a chunk that seals to
/// another (L-9.4-11), with a [RefusedBackupException].
final class SealedSource {
  final Uint8List _fileKey;
  final Uint8List _head;
  final int _plain;
  final Future<Uint8List> Function(int start, int end) _read;
  final Map<int, Uint8List> _tags = {};

  SealedSource._(this._fileKey, this._head, this._plain, this._read);

  /// The source of an archive of [length] bytes, which [read] gives by range
  /// (`start` included, `end` excluded), sealed under [header] (from
  /// [newHeader]).
  ///
  /// Throws a [RefusedBackupException] when the header is not [key]'s.
  static Future<SealedSource> open(
    SaveKey key,
    List<int> header,
    int length,
    Future<Uint8List> Function(int start, int end) read,
  ) async {
    if (header.length < e2eHeader) {
      throw _refused('the header is cut');
    }
    final head = Uint8List.fromList(header.sublist(0, e2eHeader));
    return SealedSource._(await openHeader(key, head), head, length, read);
  }

  /// The backup's size.
  int get size => encryptedSize(_plain);

  /// The backup's SHA-256, hex, in one pass.
  Future<String> sha256Hex() async {
    final hash = Sha256Sink();
    var offset = 0;
    while (true) {
      final part = await readAt(offset, e2eChunk + e2eTag);
      if (part.isEmpty) {
        return hash.closeHex();
      }
      hash.add(part);
      offset += part.length;
    }
  }

  /// Up to [max] bytes of the backup from [offset]; empty at its end. Holds
  /// at most the range and one chunk.
  Future<Uint8List> readAt(int offset, int max) async {
    final out = BytesBuilder(copy: false);
    var at = offset;
    if (at < e2eHeader && max > 0) {
      final take = e2eHeader - at < max ? e2eHeader - at : max;
      out.add(_head.sublist(at, at + take));
      at += take;
    }
    const span = e2eChunk + e2eTag;
    final chunks = _plain == 0 ? 1 : (_plain + e2eChunk - 1) ~/ e2eChunk;
    while (out.length < max && at < size) {
      final index = (at - e2eHeader) ~/ span;
      final skip = (at - e2eHeader) % span;
      final from = index * e2eChunk;
      final to = from + e2eChunk < _plain ? from + e2eChunk : _plain;
      final sealed = await xchacha20Poly1305Seal(
        _fileKey,
        chunkNonce(index, index + 1 == chunks),
        await _read(from, to),
        _head,
      );
      _checkTag(index, sealed);
      final room = max - out.length;
      final take = sealed.length - skip < room ? sealed.length - skip : room;
      out.add(sealed.sublist(skip, skip + take));
      at += take;
    }
    return out.takeBytes();
  }

  // A chunk's nonce is its index alone: a chunk sealed again from other bytes
  // would put two plaintexts under one key and one nonce. Its tag, 16 bytes a
  // chunk, tells it.
  void _checkTag(int index, Uint8List sealed) {
    final tag = Uint8List.fromList(sealed.sublist(sealed.length - e2eTag));
    final first = _tags.putIfAbsent(index, () => tag);
    for (var i = 0; i < e2eTag; i++) {
      if (first[i] != tag[i]) {
        throw _refused(
          'the archive changed since chunk $index was first sealed',
        );
      }
    }
  }
}

/// The encrypted backup of [archive], under [header] (from [newHeader]).
///
/// Throws a [RefusedBackupException] when the header is not [key]'s.
Future<Uint8List> encryptBackup(
  SaveKey key,
  List<int> archive,
  List<int> header,
) async {
  final out = BytesBuilder(copy: false);
  await for (final part in encryptStream(key, Stream.value(archive), header)) {
    out.add(part);
  }
  return out.takeBytes();
}

/// The archive of the encrypted backup [backup] yields, as a stream of
/// chunks.
///
/// A chunk is emitted once it opens: when the stream fails, what was already
/// emitted is not an archive. Restore nothing of it (L-9.4-1): write to a
/// temporary file and keep it only on success.
///
/// Throws a [RefusedBackupException] for anything § 9.4 refuses.
Stream<Uint8List> decryptStream(SaveKey key, Stream<List<int>> backup) async* {
  const size = e2eChunk + e2eTag;
  final head = BytesBuilder(copy: false);
  late Uint8List fileKeyOf;
  late Uint8List headBytes;
  var index = 0;
  Uint8List? pending;
  Future<Uint8List> open(Uint8List sealed, bool last) async {
    final fileKey = fileKeyOf;
    final at = index++;
    if (sealed.length < e2eTag) {
      throw _refused('chunk $at is cut, or missing: no last chunk');
    }
    final piece = await xchacha20Poly1305Open(
      fileKey,
      chunkNonce(at, last),
      sealed,
      headBytes,
    );
    if (piece != null) {
      return piece;
    }
    final markedOtherwise =
        await xchacha20Poly1305Open(
          fileKey,
          chunkNonce(at, !last),
          sealed,
          headBytes,
        ) !=
        null;
    throw _refused(
      markedOtherwise
          ? (last
                ? 'chunk $at ends the backup but is not marked last: '
                      'chunks were dropped'
                : 'chunk $at is marked last, but more follows')
          : 'chunk $at does not open: changed, moved, or of another backup',
    );
  }

  // The header is the first e2eHeader bytes, the chunks follow.
  Stream<List<int>> afterHeader() async* {
    var need = e2eHeader;
    await for (final part in backup) {
      var from = 0;
      if (need > 0) {
        final take = part.length < need ? part.length : need;
        head.add(part.sublist(0, take));
        need -= take;
        from = take;
        if (need == 0) {
          headBytes = head.takeBytes();
          fileKeyOf = await openHeader(key, headBytes);
        }
      }
      if (from < part.length) {
        yield from == 0 ? part : part.sublist(from);
      }
    }
    if (need > 0) {
      final partial = head.takeBytes();
      keyIdOf(partial);
      throw _refused('the header is cut');
    }
  }

  await for (final piece in _pieces(afterHeader(), size)) {
    final held = pending;
    if (held != null) {
      yield await open(held, false);
    }
    pending = piece;
  }
  yield await open(pending ?? Uint8List(0), true);
}

/// The archive of an encrypted backup.
///
/// Throws a [RefusedBackupException] for anything § 9.4 refuses: another key,
/// a header or a chunk that does not open, a last chunk not marked last, bytes
/// after it. Restore nothing of it (L-9.4-1).
Future<Uint8List> decryptBackup(SaveKey key, List<int> data) async {
  final out = BytesBuilder(copy: false);
  await for (final part in decryptStream(key, Stream.value(data))) {
    out.add(part);
  }
  return out.takeBytes();
}

/// `Lantern-Save-Encryption` of a backup sent in one request (SPEC.md § 9.4).
String encryptionHeader(String keyId) => '$e2eScheme; key_id=$keyId';
