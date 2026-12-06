// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// The transport over fetch(), run under Node (`dart test -p node`): the
// platform's fetch() is replaced by one that answers from memory, with real
// Response objects (streams included).
@TestOn('js')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:lantern_protocol/lantern_protocol.dart';
import 'package:lantern_protocol/web.dart';
import 'package:test/test.dart';
import 'package:web/web.dart' as web;

typedef _Answer =
    FutureOr<web.Response> Function(String url, web.RequestInit init);

JSAny? _saved;

void _fetchWith(_Answer answer) {
  globalContext['fetch'] =
      ((JSString url, web.RequestInit init) => (() async => answer(
        url.toDart,
        init,
      ))().toJS).toJS;
}

web.Response _text(
  String body, {
  int status = 200,
  Map<String, String> headers = const {},
}) => web.Response(
  body.toJS,
  web.ResponseInit(status: status, headers: headers.jsify()! as web.Headers),
);

Request _get(String url, [Map<String, String> headers = const {}]) =>
    Request(method: 'GET', url: url, headers: Headers.of(headers));

void main() {
  setUp(() => _saved = globalContext['fetch']);
  tearDown(() => globalContext['fetch'] = _saved);

  const transport = FetchTransport();
  const wait = Duration(seconds: 5);

  test(
    'sends the method, the headers and the body, and reads the answer',
    () async {
      String? method;
      String? body;
      String? header;
      String? redirect;
      String? credentials;
      String? cache;
      _fetchWith((url, init) async {
        method = init.method;
        header = web.Headers(init.headers).get('X-Test');
        redirect = init.redirect;
        credentials = init.credentials;
        cache = init.cache;
        body = utf8.decode((init.body! as JSUint8Array).toDart);
        return _text(
          '{"ok":true}',
          headers: {'Content-Type': 'application/json'},
        );
      });
      final answer = await transport.send(
        Request(
          method: 'POST',
          url: 'https://shelf.example.org/x',
          headers: Headers.of({'X-Test': 'yes'}),
          body: Uint8List.fromList(utf8.encode('hello')),
        ),
        timeout: wait,
      );
      expect(method, 'POST');
      expect(header, 'yes');
      expect(body, 'hello');
      expect(redirect, 'manual');
      expect(credentials, 'omit');
      expect(cache, 'no-store');
      expect(answer.status, 200);
      expect(answer.headers['content-type'], 'application/json');
      expect(answer.spki, isNull);
      expect(utf8.decode(await readBody(answer.body, 100, 'x')), '{"ok":true}');
    },
  );

  test('a redirect answer is handed to the client as it is', () async {
    _fetchWith((url, init) => _text('', status: 302));
    // a browser answers an opaque redirect (status 0), Node the real 302: the
    // client refuses either (see tools/web_smoke_run.cjs, over a real server)
    final answer = await transport.send(
      _get('https://a.example.org/'),
      timeout: wait,
    );
    expect(answer.status, 302);
  });

  test(
    'an answer that is cut in the middle of its body is a TransportException',
    () async {
      _fetchWith((url, init) {
        final source = JSObject()
          ..['start'] = ((web.ReadableStreamDefaultController c) {
            c.enqueue(Uint8List.fromList([1, 2, 3]).toJS);
            c.error('boom'.toJS);
          }).toJS;
        return web.Response(web.ReadableStream(source));
      });
      final answer = await transport.send(
        _get('https://a.example.org/'),
        timeout: wait,
      );
      expect(
        readBody(answer.body, 100, 'x'),
        throwsA(isA<TransportException>()),
      );
    },
  );

  test('a body beyond the limit is a DocumentException', () async {
    _fetchWith((url, init) => _text('x' * 50));
    final answer = await transport.send(
      _get('https://a.example.org/'),
      timeout: wait,
    );
    expect(readBody(answer.body, 10, 'x'), throwsA(isA<DocumentException>()));
  });

  test('a fetch that fails is a TransportException', () async {
    _fetchWith((url, init) => throw StateError('network down'));
    expect(
      transport.send(_get('https://a.example.org/'), timeout: wait),
      throwsA(isA<TransportException>()),
    );
  });

  test('no answer within the timeout is a TransportException', () async {
    _fetchWith((url, init) {
      final done = Completer<web.Response>();
      init.signal!.addEventListener(
        'abort',
        ((web.Event _) => done.completeError(StateError('aborted'))).toJS,
      );
      return done.future;
    });
    await expectLater(
      transport.send(
        _get('https://a.example.org/'),
        timeout: const Duration(milliseconds: 50),
      ),
      throwsA(
        isA<TransportException>().having(
          (e) => e.message,
          'message',
          contains('no answer within'),
        ),
      ),
    );
  });
}
