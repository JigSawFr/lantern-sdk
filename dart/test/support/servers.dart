// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The servers the tests start: the specification's reference server (over its
// fictional library) and the malicious one (python/tools/hostile_server.py),
// both Python, started from their command lines as every language's CI does.
// LANTERN_PYTHON names a Python with the `cryptography` package; without it
// the tests that need a server are skipped.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// The Python that starts the servers, or `null`.
String? get python => Platform.environment['LANTERN_PYTHON'];

/// Why a test that needs a server is skipped, or `null` when it runs.
String? get skipWithoutPython =>
    python == null ? 'LANTERN_PYTHON is not set: no server to start' : null;

String get _root => File('../python/tools/hostile_server.py').existsSync()
    ? File('..').absolute.path
    : throw StateError('run the tests from the dart/ folder');

/// A process that prints one JSON line, then serves until it is stopped.
class Served {
  /// The process.
  final Process process;

  /// The line it printed.
  final Map<String, Object?> info;

  /// What it printed on its standard error, line by line.
  final List<String> errors;

  Served._(this.process, this.info, this.errors);

  /// Starts [script] with [arguments].
  static Future<Served> start(String script, List<String> arguments) async {
    final process = await Process.start(python!, [
      '$_root/$script',
      ...arguments,
    ]);
    final errors = <String>[];
    process.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(errors.add);
    final ready = Completer<String>();
    process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((line) {
          if (!ready.isCompleted) {
            ready.complete(line);
          }
        });
    final String first;
    try {
      first = await ready.future.timeout(const Duration(seconds: 60));
    } on Object {
      process.kill();
      throw StateError('the server is not ready:\n${errors.join('\n')}');
    }
    final info = (jsonDecode(first) as Map<Object?, Object?>)
        .cast<String, Object?>();
    return Served._(process, info, errors);
  }

  /// Stops it.
  Future<void> stop() async {
    await process.stdin.close().then<void>((_) {}, onError: (_) {});
    process.kill();
    await process.exitCode.timeout(
      const Duration(seconds: 10),
      onTimeout: () {
        process.kill(ProcessSignal.sigkill);
        return -1;
      },
    );
  }

  /// A string of the line it printed.
  String text(String key) => info[key]! as String;

  /// An integer of the line it printed.
  int number(String key) => info[key]! as int;
}

/// The reference server.
Future<Served> reference(List<String> arguments) =>
    Served.start('typescript/test/fixtures/reference.py', arguments);

/// A request the hostile server read.
typedef Seen = ({
  String method,
  String path,
  String? authorization,
  bool injected,
});

/// One scenario of the malicious server.
final class Hostile extends Served {
  Hostile._(Served base) : super._(base.process, base.info, base.errors);

  /// Starts [scenario].
  static Future<Hostile> start(String scenario) async => Hostile._(
    await Served.start('python/tools/hostile_server.py', [
      scenario,
      '--port',
      '0',
    ]),
  );

  /// Its address.
  String get url => text('url');

  /// The token a client sends.
  String get token => text('token');

  /// The key a TLS client pins, for a TLS scenario.
  String? get pin => info['pin'] as String?;

  /// What a client must do.
  String get expect => text('expect');

  /// The requests it has read.
  List<Seen> get requests => [
    for (final line in errors)
      if (line.startsWith('{'))
        (
          method:
              (jsonDecode(line) as Map<Object?, Object?>)['method']! as String,
          path: (jsonDecode(line) as Map<Object?, Object?>)['path']! as String,
          authorization:
              (jsonDecode(line) as Map<Object?, Object?>)['authorization']
                  as String?,
          injected:
              (jsonDecode(line) as Map<Object?, Object?>)['injected'] == true,
        ),
  ];

  /// Waits until the server has logged [n] requests (it logs a moment after
  /// it reads one), then a moment more: a request that a client must not send
  /// has no line to wait for.
  Future<List<Seen>> waitFor(int n) async {
    final end = DateTime.now().add(const Duration(seconds: 10));
    while (requests.length < n && DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await Future<void>.delayed(const Duration(milliseconds: 200));
    return requests;
  }
}
