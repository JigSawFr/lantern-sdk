# lantern_protocol (Dart)

The Dart library of the [Lantern protocol](https://lantern.boreale.dev/), the
open protocol between console homebrews and the library servers people run at
home. Pure Dart: it runs on the Dart VM, in Flutter (Android, iOS, desktop, web)
and, for what does not touch the network, anywhere Dart compiles. Draft 0.11,
published on pub.dev with the SDK's releases. The plan is in the workbench; this README says what is
there.

## What is there

- **The documents** as typed classes, generated from the specification's JSON
  Schemas (`spec/schemas/v1`) by `tools/generate.py`: a class per object, every
  field it does not know kept in `extra` and written back (SPEC.md § 3.2), a
  `null` kept as `null` and an absence as an absence. `roundTrip(name, json)`
  reads a document by its schema's name and writes it back. The vocabularies
  the schemas enumerate (genres, scopes, error codes…) are constants (`genres`,
  `scopes`, `errorCodes`…), and the schemas themselves are embedded (`schemas`).
- A document of the wrong shape is refused with a `FormatException` that says
  where (`AppsPage.items[2].size: expected an integer, got a string`).
- Every example of the specification reads and writes back unchanged
  (`test/examples_test.dart`).

- **The core, with no input or output** (the same tables as the other
  languages, the same test vectors of `spec/vectors/`):
  - canonical JSON (`canonicalJson`, `canonicalBytes`, RFC 8785, SPEC.md § 2.3),
    numbers as ECMAScript writes them, on the VM and on the web;
  - digests: `sha256`, `Sha256Sink` (as the bytes come), `contentDigest`,
    `formatDigest`, `parseDigest`, `digestSha256` (RFC 9530);
  - a server's key: `spkiSha256Pem` and `spkiSha256` (the SHA-256 of the
    certificate's `SubjectPublicKeyInfo`, read with a small DER reader of its
    own), `shortFingerprint`, `checkPin`;
  - the `uid`: `uuidV4`, `uuidV7`, `isUuid`; the random bytes and the clock are
    the caller's;
  - the `schema` rule (SPEC.md § 3.2): `readDocument` and `parseDocument` give
    `null` for a document of a newer `schema` (absent, never written back);
  - error answers (SPEC.md § 12): `problemError` reads a status, a body and a
    `Retry-After` into a `ProblemException` with its `ProblemKind`; a code this
    library does not know is read by its status;
  - the limits of SPEC.md § 13 (`package:lantern_protocol/limits.dart`):
    `loadJson` reads a document within them, as I-JSON (no name given twice, no
    integer beyond 2^53 - 1, no lone surrogate, nested 16 deep at most);
  - the open vocabularies and what a reader makes of a value it does not know:
    `effectiveKind`, `effectiveAssets` and `effectiveGenres` on the documents,
    `package:lantern_protocol/vocabulary.dart`;
  - the platform profiles of Annex A (`package:lantern_protocol/profiles.dart`):
    id forms, version codes, cheat and homebrew paths; whether a client installs
    an app and which variant it prefers, and where a `nup` is placed, in which parts
    (`nupFiles`, Annex A.1; `package:lantern_protocol/variants.dart`);
    rating caps (`hiddenByCap`, `stricterCap`, SPEC.md § 5.6).
- **Device keys and signed requests** (SPEC.md § 5.4, RFC 9421):
  `SigningKey` (from a seed the caller drew; `signRequest` gives
  `Content-Digest`, `Signature-Input` and `Signature`), `verifyRequest` for a
  server (the refusals of § 5.4 in their order, with a `NonceCache`),
  `targetUri`, `acceptSignature`. Ed25519 is the pure-Dart one of `cryptography`
  behind the strict equation of § 8.4: keys and points of small order,
  non-canonical encodings and an `S` not reduced are refused, as the vectors
  `signatures` and `ed25519-refused` check. The operations answer with a `Future`;
  nothing draws random bytes or reads a clock.
- **The client** (`Client`, SPEC.md § 4 to § 7), over a `Transport` it is
  given: the handshake (`handshake`, `offers`), the library (`apps`, `allApps`,
  `missing`, `changes`, `sections`), titles (`title`, `titles`, `titleChanges`)
  and verified downloads (`download`, `downloadApp`: a `DownloadSink` holds what
  arrived, a `Range` resumes it from there, the SHA-256 is computed as the
  bytes come, and nothing is kept as the file until its size and digest are
  right). A token and its device key (`setToken`) sign every request to the
  server's origin and to no other; a clock that was off, or a nonce taken
  twice, is mended once from the server's `Date`, never in a loop; a redirect
  is never followed, plain HTTP goes to a loopback address only, a document
  of a newer `schema` is a `NewerSchemaException`. The client does no input or
  output, draws its random bytes from `ClientOptions.entropy` and reads
  `ClientOptions.clock`.
- **Pairing** (SPEC.md § 5.2 to § 5.5): `pair` starts one anonymous, with the
  device key that will bind the token and, for an invitation, its code
  (`invitationLink` reads the link, with the key it carries); the code it
  gets is checked before anything is shown (`checkPairingCode`: `verify` over
  HTTPS, `verify_complete` and the poll address on the right origin), and the
  key of the server it came over is pinned (`Pairing.fingerprint` is what the
  user compares). `pollPairing` signs with the device key, gives `null` while
  the user has not decided and sets the token on the client once approved.
- **Homebrew** (SPEC.md § 8): `homebrewList`, `homebrewEntry`,
  `homebrewUpdates`, `downloadPackage`. Before it installs anything, a client
  asks `checkPackage` (the manifest follows § 8.2 and is the one
  `manifest_sha256` names, the author's signature verifies by the strict
  equation, a package of the entry is signed by the entry's key) and
  `installPlan` (where each path goes by the roots of the platform's profile,
  those under consent apart; a path outside every root, a `..`, a drive letter
  refuse the whole package with a `RefusedHomebrewException`). `checkAuthorPin`
  says whether the key is the one pinned at the first install of an `id`.
  Two paths that differ only by case or by a decomposed letter are refused
  (`caselessKey`: NFD and case folding).
- **Saves, cheats, requests, administration** (SPEC.md §§ 9 to 11, 5.7):
  `saves`, `saveUpload`, `saveUploadResumable` (chunks, `uploadState` after a
  cut connection, a conflict asks the server's offset), `saveDownload`,
  `saveDelete`; `cheatSets`, `cheatText` (checked), `cheatAdd`,
  `cheatReplace`, `cheatDelete`; `requests`, `requestTitle`,
  `requestWithdraw`; `adminUsers`, `adminDevices`, `adminPairings`,
  `adminInvitations`, `adminRequests` with their `all…` forms and the writes.
  The client sends nothing it knows the specification refuses (a slot, a
  note, a scope, a name that does not fit): a `DocumentException` first.
- **Events, peers, sync** (SPEC.md §§ 18, 8.4, 15): `events` is a `Stream` of
  `ServerEvent` that reconnects with `Last-Event-ID`, waits for the server's
  `retry`, and ends on `shutdown`; `waitChanges` and `pollEvents` are the long
  poll. `grant`, `downloadVia` and `downloadAppVia` fetch from peers and
  mirrors (a grant is verified, a mirror's bytes are checked against the
  digest, a private address is the only one a peer may be at over plain HTTP).
  `syncer(state)` pulls, pushes and deletes the collections of § 15 with
  `If-Match`.
- **Encrypted saves and deltas** (SPEC.md §§ 9.4, 6.7): `SaveKey` (from a
  recovery phrase, a QR text or fresh entropy), `saveUploadEncrypted`,
  `saveUploadEncryptedResumable`, `saveDownloadEncrypted` (XChaCha20-Poly1305,
  nothing sent for a key that does not match), and for a large backup
  `saveUploadEncryptedResumableFrom` (the archive read by range, sealed one
  chunk at a time; [read] is called more than once for a chunk, for the digest
  and the sending, and must give the same bytes each time (L-9.4-10): a
  `SealedSource` keeps each chunk's tag and throws a `RefusedBackupException` when
  a chunk seals to another, L-9.4-11) and `saveDownloadEncryptedTo` (a `FileSink` for the encrypted
  bytes, the archive given to a callback a chunk at a time); `downloadWithSeeds`,
  `downloadAppWithSeeds` and `downloadPackageWithSeeds` read only the chunks
  a file lacks, by `Range`, and fall back to the whole file when the index or
  an answer cannot be trusted.
- **Static libraries** (SPEC.md § 21): `StaticLibrary.open` reads one from a
  `TransportSource` (a web host) or a `FolderSource` (`io.dart`); `findLibrary`
  tells a server from a static library at an address. A newer `schema` is a
  `NewerSchemaException`, never written over.
- **Discovery** (SPEC.md § 14): `discover` and `discoverPeers` over a
  `Datagram` (`UdpDatagram` in `io.dart`), and DNS-SD over mDNS, IPv4 and IPv6
  (`browse`); what is not understood is ignored and nothing reads beyond its
  buffer.
- **On the Dart VM** (`package:lantern_protocol/io.dart`): `IoTransport`,
  over `dart:io`'s `HttpClient`, with the server's key pinned (SPEC.md § 5.3:
  checked as the handshake ends, before a byte of the request is written;
  `verify: false` shows the key of a server no CA vouches for, so that a client
  pins it), and `FileSink` (`<path>.part`, renamed on commit).
  `example/read_library.dart` reads a library with them; CI runs it.
- **On the web** (`package:lantern_protocol/web.dart`): `FetchTransport`, over
  the platform's `fetch()` (Flutter web, a browser, Node). It follows no
  redirect (a redirect is an `UnexpectedResponseException`), sends no cookie
  and no cached answer, cuts an answer that is silent past the client's
  timeout, and reads the body as it arrives. A browser cannot pin a key and
  tells a page nothing of the one it used (`Response.spki` is null): it is
  HTTPS to a server whose certificate the browser's authorities vouch for;
  pinning a server on the local network is `IoTransport`'s, off the web. The
  browser also applies CORS: a server answering a page of another origin must
  allow it and expose the headers the client reads (`Repr-Digest`,
  `Content-Range`, `Retry-After`, `Date`). The signing key is asynchronous
  (`SigningKey`): WebCrypto where the page is a secure context, pure Dart
  elsewhere. `IoTransport` and `dart:io` are not for the web.
- **The server** (`package:lantern_protocol/server.dart`, not for the web): a
  `LanternServer` over a `LanternLibrary` the application implements
  (`MemoryLibrary` holds apps and their bytes for demos, tests and small
  servers). It answers a `ServerRequest` with a `ServerReply`, listens to
  nothing and reads no clock but the one it is given. It serves the family
  `library` (the handshake, the apps with their sealed cursors, `missing`, the
  files with ranges and `Repr-Digest`), `titles` (one by one or many at once, the
  images a title shows, the title changes), `changes` (the apps added and
  removed, by a sealed token of the library's journal), `sections`, `homebrew`
  (the pages, the entry with its manifests, the updates) and `cheats` (the sets,
  their text and, to a token that holds `cheats.write`, writing, replacing and
  deleting them), each leaving out what the caller's rating cap hides (§ 5.6),
  and a `MemoryLibrary` that holds them all (`addTitle`, `addHomebrew`,
  `addCheat`, `addSection`, `addMedia`, and the journal that `changes` reads).
  Given accounts (`ServerAuth`), it also keeps what belongs to them: `saves`
  (SPEC.md § 9: a backup in one request, or an upload in chunks that survives a
  lost connection, kept ten to a title by default, a zip that is checked or,
  for `encrypted_saves`, an encrypted backup kept as it comes) in the
  `SaveStore` of `ServerOptions.saves` (`MemorySaves` for the tests),
  `requests` (§ 11) in a `RequestStore` (`MemoryRequests`) and the family
  `admin` (§ 5.7: accounts, devices, pairings waiting, invitations and the
  requests of every account) over an `AccountAdmin` (`MemoryAccounts` is one),
  with invitations a device pairs with (§ 5.5) and `deleteAccount`, which
  erases an account's devices, backups and requests together. CORS for the
  origins it is told (SPEC.md
  § 2.5), HSTS, gzip, and, given a `ServerAuth` (the accounts and tokens the
  application keeps, `MemoryAccounts` and `MemoryTokens` for the tests), the way
  to a token: pairing (code, poll address, the page where a person types the
  code and, where the application signs them in (`Approver`), approves; limits
  per address; `approvePairing`, `refusePairing`), tokens kept as hashes, bound
  to a device key, and the signature of every request they carry checked in the
  order of § 5.4. Without a `ServerAuth` it serves everyone and refuses a token
  with 401. What listens is `server_io.dart` (`serve`, over `dart:io`) or
  `shelf.dart` (`lanternHandler`, for a shelf application); TLS is the
  application's. `example/serve_io.dart`, `example/serve_shelf.dart` and the
  demo (`example/demo_server.dart`, over a fictional library) show them, and CI
  runs the specification's conformance suite against the demo, in the tests and
  as a program (Lantern Core with titles, homebrew and cheats), and, with a
  device paired and the scopes of a household, over the families of accounts
  (`example/serve_accounts.dart` shows them: an invitation, an admin's token).
  Past the library and the accounts, the server also offers `events` (SPEC.md
  § 18: the stream `GET /events` and the long poll `GET /changes?wait=`, each
  event seen only by a caller whose scope and rating cap allow it, from the
  `EventHub` that `ServerOptions.events` turns on; `LanternServer.emit` adds an
  event of the application's own, `shutdown` ends the streams with `shutdown`),
  `peers` (§ 19: the signed grants, from a seed or a key it draws), `sync`
  (§ 20: the collections of an account, merged item by item, over a `SyncStore`
  that `MemorySyncStore` implements) and `deltas` (§ 22: the chunk indexes a
  `MemoryLibrary` cuts with `addChunkIndex`). Answers are coded in br, zstd or
  gzip, the client's choice. `server_io.dart` also has the two answers of
  discovery (§ 4.1): `DiscoveryResponder` (UDP 47115, local addresses only, ten
  replies a second at most to an address) and `DnssdAdvertiser`
  (`_lantern._tcp`, with probing, announcing and goodbyes), and `io.dart` the
  generator of static libraries (§ 21): `exportStatic(library, folder, uid:,
  name:)`, which the specification's suite then checks (`--static`). The
  conformance suite passes against the demo at every level, anonymous and
  paired, with discovery asked for. A stream that the client closed is noticed at
  the next heartbeat when it runs over `shelf`.
- **The errors** are all a `LanternException` (`DocumentException`,
  `ProblemException`, `PinMismatchException`…); nothing else is thrown on
  purpose.

The core, the client and `FetchTransport` compile for the web too
(`tools/web_smoke.dart` is compiled to JavaScript and run in CI by
`tools/web_smoke_run.cjs`, against a real HTTP server, and fails if it does not
reach its end; `test/web_transport_test.dart` runs under Node with
`dart test -p node`). The server does not (it needs `dart:io`).

## Working on it

```sh
git submodule update --init          # the specification
cd dart
dart pub get
python3 tools/generate.py            # the classes, after the specification moved
dart format . && dart analyze --fatal-infos && dart test
```

The tests that need a server (the reference server, the malicious one in
`python/tools/hostile_server.py`) run when `LANTERN_PYTHON` names a Python with
the `cryptography` package, and are skipped without it:
`LANTERN_PYTHON=python3 dart test --concurrency=1`.

Dart 3.10 or newer. Three runtime dependencies, all pure Dart: [`cryptography`](https://pub.dev/packages/cryptography) (the SHA-256 and ed25519, and the encrypted saves later), [`unorm_dart`](https://pub.dev/packages/unorm_dart) (Unicode normalization, for the paths of a manifest) and [`shelf`](https://pub.dev/packages/shelf) (only `shelf.dart` uses it); `lints` and `test` for development.

## Licence

MIT, like the rest of the SDK.
