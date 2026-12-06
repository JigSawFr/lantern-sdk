// Watches a Lantern library: the events its server sends, and what changed in the meantime.
//
//     dart run example/watch_library.dart https://shelf.example.org/ [platform] [seconds]
//
// The stream connects again by itself after a cut, with `Last-Event-ID`, and ends on the server's `shutdown`
// (SPEC.md § 18). This example stops after the first event (the `ready` one) or after the seconds it is given.

import 'dart:async';
import 'dart:io';

import 'package:lantern_protocol/io.dart';
import 'package:lantern_protocol/lantern_protocol.dart';

Future<void> main(List<String> arguments) async {
  if (arguments.isEmpty) {
    stderr.writeln('usage: watch_library.dart <url> [platform] [seconds]');
    exit(2);
  }
  final seconds = arguments.length > 2 ? int.tryParse(arguments[2]) ?? 10 : 10;
  final transport = IoTransport();
  final client = Client(
    arguments[0],
    transport,
    ClientOptions(
      platform: arguments.length > 1 ? arguments[1] : 'switch',
      userAgent: 'WatchLibrary/1.0',
    ),
  );
  try {
    final stream = client.events();
    await for (final event in stream.events.timeout(
      Duration(seconds: seconds),
      onTimeout: (sink) => sink.close(),
    )) {
      stdout.writeln('event: ${event.event} (id ${event.id ?? '-'})');
      break; // a watcher would go on; the example has seen what it came for
    }
    await stream.close();
  } finally {
    transport.close();
  }
}
