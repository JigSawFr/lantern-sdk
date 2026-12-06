// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// What needs `dart:io`: the transport that pins the server's TLS key, and the
/// file sink of downloads. Not for the web (a browser cannot pin a key; see
/// the README); `lantern_protocol.dart` is the part that compiles there.
library;

export 'src/folder_source.dart' show FolderSource;
export 'src/io_discovery.dart' show UdpDatagram;
export 'src/io_transport.dart' show FileSink, IoTransport;
export 'src/static_export.dart'
    show StaticInput, StaticSummary, StaticWriter, exportStatic, libraryInput;
