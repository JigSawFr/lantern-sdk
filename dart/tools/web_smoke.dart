// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Compiled to JavaScript in CI: the core does no input or output, so it must
// compile for the web, and give there what it gives on the VM.

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/profiles.dart' as profiles;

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
}
