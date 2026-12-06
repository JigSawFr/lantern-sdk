// SPDX-FileCopyrightText: 2026 JigSawFr
// SPDX-License-Identifier: MIT

// Runs the compiled web smoke (tools/web_smoke.dart) under Node, against a real
// HTTP server on this machine, and fails unless the smoke says it got to its
// end.
//
//     node tools/web_smoke_run.cjs web_smoke.js
//
// Why a runner and not `node web_smoke.js`: dart2js schedules what follows an
// `await` on `self`, which Node does not have, so the program stops at its first
// `await` and exits 0 with nothing checked. The runner gives it `self`, serves
// what the transport over fetch() is checked against, and waits for the smoke's
// own word that it ended (`lanternSmokeDone`); an error, or no word, is a
// failure.

'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');

const file = process.argv[2];
if (!file) {
  console.error('usage: node web_smoke_run.cjs <compiled smoke.js>');
  process.exit(2);
}

globalThis.self = globalThis;
// a browser's own: package:web reads the page's window, and the library takes
// WebCrypto where the page is a secure context
globalThis.window = globalThis;
globalThis.isSecureContext = true;

const fileBytes = Buffer.from(Array.from({ length: 3000 }, (_, i) => (i * 7) % 251));
const fileDigest = `sha-256=:${crypto.createHash('sha256').update(fileBytes).digest('base64')}:`;
const handshake = JSON.stringify({
  schema: 1,
  uid: '6f1c2a8e-4b7d-4e2a-9c31-8d5e2f0a7b14',
  name: 'Living room shelf',
  base: '/api/lantern',
  versions: [1],
  platforms: ['switch'],
  account: { state: 'anonymous', scopes: ['library'] },
  features: { library: 1 },
});

const sockets = new Set();
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  switch (url.pathname) {
    case '/.well-known/lantern':
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(handshake);
      return;
    case '/api/lantern/v1/apps':
      // what the client sends must have come through fetch(): the token and the
      // signature of the request
      if (req.headers.authorization !== 'Bearer et_abc' || !req.headers.signature) {
        res.writeHead(401, { 'Content-Type': 'application/problem+json' }).end('{}');
        return;
      }
      res
        .writeHead(200, { 'Content-Type': 'application/json' })
        .end(JSON.stringify({ schema: 1, items: [], next: null }));
      return;
    case '/api/lantern/v1/files/f_one':
      // in pieces, so that the body arrives as more than one chunk
      res.writeHead(200, { 'Repr-Digest': fileDigest, 'Content-Length': String(fileBytes.length) });
      res.write(fileBytes.subarray(0, 1000));
      setTimeout(() => res.end(fileBytes.subarray(1000)), 20);
      return;
    case '/redirect':
      res.writeHead(302, { Location: '/api/lantern/v1/apps' }).end();
      return;
    case '/silent':
      // the answer never comes
      return;
    case '/stall':
      // the headers and a first chunk, then nothing
      res.writeHead(200, { 'Content-Length': '1000' });
      res.write(Buffer.alloc(10));
      return;
    case '/cut':
      res.writeHead(200, { 'Content-Length': '1000' });
      res.write(Buffer.alloc(10), () => req.socket.destroy());
      return;
    default:
      res.writeHead(404).end();
  }
});
server.on('connection', (socket) => {
  sockets.add(socket);
  socket.on('close', () => sockets.delete(socket));
});

function finish(code, message) {
  if (message) {
    console.error(message);
  }
  for (const socket of sockets) {
    socket.destroy();
  }
  server.close();
  process.exit(code);
}

process.on('uncaughtException', (error) => finish(1, `web smoke: ${error && error.stack ? error.stack : error}`));
process.on('unhandledRejection', (error) => finish(1, `web smoke: ${error && error.stack ? error.stack : error}`));

server.listen(0, '127.0.0.1', () => {
  globalThis.lanternSmokeOrigin = `http://127.0.0.1:${server.address().port}`;
  const timer = setTimeout(() => finish(1, 'web smoke: it did not end within 60 s'), 60000);
  const poll = setInterval(() => {
    if (globalThis.lanternSmokeDone === true) {
      clearInterval(poll);
      clearTimeout(timer);
      console.log('web smoke: ok');
      finish(0);
    }
  }, 20);
  require(path.resolve(file));
});
