// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// The Lantern server toolkit: a [LanternServer] over a [LanternLibrary] the
/// application implements (or a [MemoryLibrary]), which answers the requests
/// whatever listens hands it. It needs `dart:io` (the answers are compressed
/// with its gzip, and with `package:libcompress`'s Brotli and Zstandard), so it
/// is not for the web; the client is.
///
/// What listens is `server_io.dart` (`dart:io`'s `HttpServer`) or `shelf.dart`
/// (a `shelf` handler).
library;

export 'src/release.dart' show lanternVersion;
export 'src/server/auth.dart';
export 'src/server/body.dart' show readLimited, readRequestBody;
export 'src/server/events.dart'
    show EventAudience, EventHub, EventOptions, HubEvent, eventScopes;
export 'src/server/library.dart';
export 'src/server/message.dart';
export 'src/server/problem.dart';
export 'src/server/requests.dart';
export 'src/server/saves.dart';
export 'src/server/server.dart'
    show
        AccountAdministration,
        Caller,
        CallerState,
        ErrorHook,
        LanternServer,
        PeersOptions,
        PendingPairing,
        ServerOptions,
        bodyLimit,
        wellKnown;
export 'src/server/sync.dart';
