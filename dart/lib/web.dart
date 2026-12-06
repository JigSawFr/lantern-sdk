// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What needs the web platform: the transport over `fetch()`, for Flutter web
/// and the browser (and Node). Not for the Dart VM, which has `io.dart`;
/// `lantern_protocol.dart` is the part that compiles everywhere.
library;

export 'src/web_transport.dart' show FetchTransport;
