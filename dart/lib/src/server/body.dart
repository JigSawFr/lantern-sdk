// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

/// Reading a request's body for the server, no further than it will take, and
/// no longer than it will wait.
library;

import 'dart:async';
import 'dart:typed_data';

import 'message.dart' show BodyFault;
import 'server.dart' show LanternServer;

/// The bytes of [stream], at most [limit] + 1 of them: a body above the limit
/// is given as one byte more than it, and the rest is not read, so that the
/// server answers 413 without holding what it will not take.
///
/// With [idle], a stream that stays silent that long is dropped; with [total],
/// so is one that is not over by then: both throw a [TimeoutException] and
/// cancel the stream, so that a body that drips cannot hold the connection.
/// With [keepOpen] the stream is paused instead of cancelled, for a request
/// whose connection must stay up long enough to be answered.
Future<Uint8List> readLimited(
  Stream<List<int>> stream,
  int limit, {
  Duration? idle,
  Duration? total,
  bool keepOpen = false,
}) {
  final done = Completer<Uint8List>();
  final out = BytesBuilder(copy: false);
  var size = 0;
  Timer? idleTimer;
  Timer? totalTimer;
  late final StreamSubscription<List<int>> subscription;

  void finish([Object? error]) {
    if (done.isCompleted) {
      return;
    }
    idleTimer?.cancel();
    totalTimer?.cancel();
    if (keepOpen) {
      // The body is left where it is: a server that cancels the request's
      // stream loses the connection, and with it the answer it owes
      subscription.pause();
    } else {
      unawaited(
        subscription.cancel().then<void>((_) {}, onError: (Object _) {}),
      );
    }
    if (error != null) {
      done.completeError(error);
    } else {
      done.complete(out.takeBytes());
    }
  }

  void armIdle() {
    if (idle != null) {
      idleTimer?.cancel();
      idleTimer = Timer(
        idle,
        () => finish(TimeoutException('body idle', idle)),
      );
    }
  }

  subscription = stream.listen(
    (chunk) {
      final room = limit + 1 - size;
      if (chunk.length >= room) {
        out.add(_head(chunk, room));
        finish();
        return;
      }
      out.add(chunk is Uint8List ? chunk : Uint8List.fromList(chunk));
      size += chunk.length;
      armIdle();
    },
    onError: finish,
    onDone: finish,
    cancelOnError: true,
  );
  armIdle();
  if (total != null) {
    totalTimer = Timer(total, () => finish(TimeoutException('body', total)));
  }
  return done.future;
}

// The first [count] bytes, as a view when the chunk allows it.
Uint8List _head(List<int> chunk, int count) => chunk is Uint8List
    ? Uint8List.sublistView(chunk, 0, count)
    : Uint8List.fromList(chunk.sublist(0, count));

/// What [readRequestBody] gives back: the bytes, or why there are none.
typedef RequestBody = (Uint8List, BodyFault?);

/// The body of a request to [server], read within its limit and its delays:
/// `Content-Length` above the limit is refused without reading a byte, and a
/// body that is too slow is given up on.
Future<RequestBody> readRequestBody(
  LanternServer server,
  Stream<List<int>> stream, {
  int? declared,
}) async {
  final limit = server.requestBodyLimit;
  if (declared != null && declared > limit) {
    // Taken up and left paused: dart:io writes no answer to a request whose
    // body nobody has started to read
    stream.listen((_) {}).pause();
    return (Uint8List(0), BodyFault.tooLarge);
  }
  try {
    final body = await readLimited(
      stream,
      limit,
      idle: server.requestBodyIdleTimeout,
      total: server.requestBodyTimeout,
      keepOpen: true,
    );
    return (body, body.length > limit ? BodyFault.tooLarge : null);
  } on TimeoutException {
    return (Uint8List(0), BodyFault.timedOut);
  }
}
