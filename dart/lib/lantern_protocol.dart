// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Client and server library for the [Lantern protocol](https://lantern.boreale.dev/),
/// the open, versioned protocol between console homebrews and the library
/// servers people run at home.
///
/// The documents are typed classes generated from the specification's JSON
/// Schemas; each keeps the fields it does not know and writes them back
/// (SPEC.md § 3.2). Around them, the core that does no input and output:
/// canonical JSON, digests, key fingerprints, the `schema` rule, error
/// answers, the limits of SPEC.md § 13, rating caps, and (as libraries of
/// their own, for their short names) `profiles.dart`, `variants.dart`,
/// `limits.dart` and `vocabulary.dart`.
library;

export 'src/bytes.dart';
export 'src/canonical.dart';
export 'src/chunks.dart';
export 'src/client.dart';
export 'src/digest.dart';
export 'src/discovery.dart';
export 'src/documents.dart';
export 'src/download.dart';
export 'src/release.dart';
export 'src/e2e.dart';
export 'src/error.dart';
export 'src/events.dart';
export 'src/generated/generated.dart';
export 'src/homebrew.dart';
export 'src/http.dart'
    show Origin, isLoopback, jsonType, onOrigin, originOf, plainHttpAllowed;
export 'src/json.dart' show JsonObject;
export 'src/limits.dart'
    show clip, ijsonProblem, jsonDepth, loadJson, printable, utf8Length;
export 'src/missing.dart';
export 'src/pairing.dart';
export 'src/peers.dart';
export 'src/problem.dart';
export 'src/ratings.dart';
export 'src/signatures.dart';
export 'src/spki.dart';
export 'src/static_library.dart';
export 'src/sync.dart';
export 'src/transport.dart';
export 'src/uid.dart';
export 'src/vocabulary.dart'
    show
        archNames,
        assets,
        codeAlphabet,
        families,
        isHomebrewId,
        isPlatform,
        kinds;
