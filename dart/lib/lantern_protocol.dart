// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Client and server library for the [Lantern protocol](https://lantern.boreale.dev/),
/// the open, versioned protocol between console homebrews and the library
/// servers people run at home.
///
/// The documents are typed classes generated from the specification's JSON
/// Schemas; each keeps the fields it does not know and writes them back
/// (SPEC.md § 3.2).
library;

export 'src/generated/generated.dart';
export 'src/json.dart' show JsonObject;
