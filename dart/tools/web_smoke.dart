// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Compiled to JavaScript in CI: the core does no input or output, so it must
// compile for the web, and give there what it gives on the VM.

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/profiles.dart' as profiles;

void main() {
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
}
