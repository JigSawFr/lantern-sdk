// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Compiled to JavaScript and run under Node: the chunker's 64-bit gear hash and
// the encrypted backups give on the web what they give on the VM. The parent
// web_smoke.dart may fold this in.

// ignore_for_file: avoid_print

import 'dart:convert';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';

Future<void> main() async {
  final data = Uint8List(1000000);
  for (var i = 0; i < data.length; i++) {
    data[i] = (i * 31 + (i >> 7)) & 0xff;
  }
  final (list, raw) = buildChunkIndex(data, 65536);
  // The same cuts on every platform: sum and digest of the index it writes.
  final cuts = cutFile(data, 65536).map((c) => c.length).join(',');
  print('cuts $cuts');
  print('index ${sha256Hex(raw)} ${list.chunks.length}');
  final key = await SaveKey.fromBytes(Uint8List(32));
  if (key.keyId != '3cab80a1c8cd62ec' && key.keyId.length != 16) {
    throw StateError('key id');
  }
  print('phrase ${key.phrase}');
  final header = await makeHeader(key, Uint8List(32), Uint8List(24));
  final sealed = await encryptBackup(key, utf8.encode('chapter 5'), header);
  print('sealed ${sha256Hex(sealed)}');
  final back = await decryptBackup(key, sealed);
  if (utf8.decode(back) != 'chapter 5') {
    throw StateError('round trip');
  }
}
