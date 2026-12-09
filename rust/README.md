# lantern-protocol (Rust)

The Rust library of the [Lantern protocol](https://lantern.boreale.dev/), the
open protocol between console homebrews and the library servers people run at
home. Draft 0.11, nothing released yet. The plan is in the workbench; this
README says what is there.

## What is there

- **The documents** as typed structs, generated from the specification's JSON
  Schemas (`spec/schemas/v1`) by `tools/generate.py`: a struct per object,
  every field it does not know kept in `extra` and written back (SPEC.md
  § 3.2), a `null` kept as `null`. `generated::round_trip(name, value)` reads a
  document by its schema's name and writes it back. The vocabularies the
  schemas enumerate (genres, scopes, error codes…) are constants.
- Every example of the specification reads and writes back unchanged
  (`tests/examples.rs`).
- **The core, without input or output**: canonical JSON (RFC 8785), SHA-256
  digests, key fingerprints (SPKI), hex and base64; the limits of SPEC.md § 13
  and the I-JSON checks a reader applies; the `schema` rule (an unknown field
  kept, a newer `schema` read as absent); the server's problem+json answers as
  errors by status; the vocabulary, the variants (with `nup_files`, where a client places a `nup`) and the platform profiles
  (title ids, paths, version codes); UUID v4 and v7 from bytes the caller
  draws and a clock the caller reads. The specification's vectors pass
  (`tests/vectors.rs`, `tests/rules.rs`, `tests/profiles.rs`).
- The readers are fuzzed (`fuzz/`, cargo-fuzz): `cargo +nightly fuzz run
  documents` (or `answers`, `fields`), run for 30 seconds each in CI.

- **Signed requests** (SPEC.md § 5.4, RFC 9421): `DeviceKey` (an Ed25519 key
  from a seed the caller draws), `sign_request` and, for a server,
  `verify_request` with its `NonceCache`; the strict Ed25519 equation that
  refuses small-order keys (`tests/signatures.rs`, the specification's
  `signatures` and `ed25519-refused` vectors).
- **The client** over a `Transport` trait that the caller implements (the
  library does no input or output, draws no random bytes and reads no clock
  but the ones it is given): the handshake, the apps list and `missing`, `changes`, `sections` and
  the titles (one, many, changes),
  pairing with a bound key, credentials and signature for the server's origin
  alone, a clock mended after `signature_expired`, downloads resumed with a
  `Range` and committed only once size and SHA-256 are right
  (`tests/client.rs`, against a scripted server). The `os-entropy` feature
  gives `OsEntropy`.

- **An HTTP transport** (feature `http`: `reqwest` blocking, `rustls` with
  `ring`): the server's key pinned as the TLS handshake ends, so that a key
  other than the pinned one fails with `PinMismatch` before a byte of the
  request is written (SPEC.md § 5.3); a server no CA vouches for gives the key
  it showed, to pin at pairing; no redirect is followed; plain HTTP only to
  loopback. Tested against local TLS servers (`tests/http.rs`). The timeout
  bounds connecting (and a TCP keep-alive); `reqwest`'s blocking client has no
  timeout between two reads of a body.

- **LAN discovery** (SPEC.md § 4.1): the datagram on UDP 47115, the replies
  read as hints (`read_reply`, fuzzed), the directed broadcast address, and
  `discover()` over a `Datagram` socket the caller can supply (`UdpDatagram`
  is the standard library's).

- **Homebrew** (SPEC.md § 8): `homebrew_list`, `homebrew`, `homebrew_updates`;
  and `lantern_protocol::homebrew`: device paths and manifests checked by the
  vectors (canonical caseless match for two paths, via `caseless`), the digest
  of a manifest, the bytes an author signs and their strict Ed25519 check,
  the packages for an architecture, and the key pinned at the first install
  (`check_pin`) with both short fingerprints to show on a change.

- **Cheats and requests** (SPEC.md §§ 10, 11): the sets of a build, their text
  checked against `size` and `sha256` (1 MiB at most), adding, replacing and
  deleting a set (scope `cheats.write`), and the account's requests: list,
  ask, withdraw.

- **Encrypted backups** (SPEC.md § 9.4, feature `e2e`, `lantern-save-e2e-1`):
  `e2e::SaveKey` (made from the caller's `Entropy`, its id, its recovery
  phrase and QR text, read back with the check of L-9.4-7), `encrypt` and
  `decrypt` in chunks of 64 KiB sealed by XChaCha20-Poly1305, and on the client
  `save_upload_encrypted`, `save_upload_encrypted_resumable` and
  `save_download_encrypted` (nothing is returned of a backup that does not
  open: `Error::RefusedBackup`). For a large backup, `save_upload_encrypted_resumable_from`
  (a seekable source, sealed one chunk at a time) and `save_download_encrypted_to`
  (a `FileSink` for the encrypted bytes, the archive written to a `Write` a chunk
  at a time) hold neither the archive nor the backup whole; the one-request
  upload keeps its body in memory. The seekable source is read for the digest, then
  to send: its content must stay the same, byte for byte (L-9.4-10), as a chunk's
  nonce is its index alone; `SealedSource` keeps each chunk's tag from its first
  sealing and `read_at` fails with `Error::Integrity` when a chunk seals to another
  (L-9.4-11). Checked byte for byte against
  `vectors/encrypted-saves.json`.

- **Administration** (SPEC.md § 5.7, scope `admin`): accounts (list, make,
  freeze or change scopes, delete with `confirm`), devices (list, revoke),
  waiting pairings (list, approve with its grant, refuse), invitations (list,
  make, revoke) and every account's requests (filter, decline, done). Every
  list has its `all_admin_*` that follows the pages. What the specification
  refuses (a name, a scope, a state, a limit) is refused before it is sent.

- **Events** (SPEC.md § 18): `Client::events` is the stream (an iterator),
  resumed with `Last-Event-ID` after a cut, waiting the server's `retry`
  and backing off while connecting fails, `410` and `429` and `shutdown`
  handled, ended from another thread by its `StopHandle`; `poll_events` is
  the long poll of `changes`. The parser (`events::SseParser`) is pure, bounded
  (a line, an event's `data`) and fuzzed; an event of a type this library does
  not know, or of a newer `schema`, is skipped.

- **Save backups** (SPEC.md § 9):
  the account's backups, download checked against `size` and `sha256`,
  deletion, a backup in one request with its `Content-Digest`, and a
  resumable upload (`save_upload_resumable`) that asks the server where it
  stands after a conflict or a cut connection. An upload address on another
  host is refused.

- **A server that means harm** (`tests/hostile.rs`): a body that never ends,
  a document nested without end, something that is not JSON, a listing that
  never stops (a client follows at most 10 000 pages), a download that never
  ends. Each ends in an error, none hangs or exhausts memory.

- **Mirrors and peers** (SPEC.md § 19): `Client::download_via` reads a file
  from the peers of the network first, then from the file's mirrors, and from
  the server when none gives it; `Sources` says which ones. A source is
  untrusted: its bytes are checked against the server's document as the
  server's own are (size and SHA-256, nothing kept before), a source that
  fails or serves the wrong bytes is passed by, a half-done copy is resumed
  from the next one, and no token, signature or cookie of the server goes to
  it (a peer gets a grant, `Client::grant`, which is checked against the
  server's grant key before it is used; nothing goes over plain HTTP outside a
  private network). Mirrors and peers are reached through transports of their
  own, not the one that pins the server's key. `peers` has the grant's
  payload, signature and verification (against `vectors/grants.json`) and
  the address rules; `discovery` finds peers (`discover_peers`, `PeerFinder`
  looking at most once a minute) and reads DNS-SD records the application's
  mDNS library browses (`from_txt`, `peer_from_txt`; `from_txt_zone` and
  `peer_from_txt_zone` keep the zone of an IPv6 link-local address in the URL,
  `%25eth0`, RFC 6874).

- **Sync** (SPEC.md § 20, scopes `sync.read` and `sync.write`): `Client::syncer`
  works on a profile's `SyncState`, which the application keeps and which
  reads by the schema rule (absent, newer or not a state is `None`; unknown
  fields are kept). Nothing of `/v1/sync` goes before the user agreed to the
  collection by name (`Error::ConsentRequired`); `info` and `pull` (the changes
  since the revision read, deletions included, or the whole collection after
  a `410`, over every page), `push` (checked before it is sent; all or nothing
  with `If-Match` when written from the whole collection; `SYNC_WRITE_LIMIT`
  items a request) and `delete` (no consent needed, L-20.1-3). Another
  generation than the one kept turns sync off and drops the state's copy
  (`Error::GenerationChanged`, L-20.3-2), also when a write is answered `409`.
  `sync::sync_merge` is the merge rule of § 20.4, checked against
  `vectors/sync-merge.json`, with the times of items (`parse_sync_time`,
  `format_sync_time`).

- **Differential updates** (SPEC.md § 22, feature `deltas`): `chunks` is the
  chunker `lantern-cdc-1` (`cut_file`, `gear`, `chunk_bounds`), a file's chunk
  index (`build_chunk_index`, `chunks_ref_for`, `chunk_size_for`), the checks a
  client makes before it uses one (`read_chunk_index`: bytes of the size and
  SHA-256 `chunks` gives, `schema` 1, a chunker it knows, its file's `sha256` and
  `size`, chunks of 1 byte to the chunker's most, 100,000 at most, their sizes
  adding up to the file's: L-22.3-1), the plan of what to take from the bytes
  the client holds (`delta_plan`, `ranges_of`) and `assemble`, which checks each
  chunk and then the whole file as it goes and writes nothing past the file's
  size (L-22.3-2, L-22.3-3). All of it is checked against
  `vectors/chunks.json`. `Client::download_with_seeds` (and
  `download_app_with_seeds`, `download_package_with_seeds`, which first checks
  the package as `check_package` does) takes each chunk it finds in the seeds
  and reads the rest as `Range` requests of the server, each answer checked
  (`206`, the `Content-Range` asked for, no encoding, no byte more); the sink
  commits only once the file's `sha256` is right. It reads the whole file
  instead, and gives `None`, when the app has no index, the server withdrew
  the family, the index cannot be used, no chunk is in the seeds, or a range or
  a chunk fails (L-22.3-4). The ranges are read from the server alone; a mirror
  or a peer is read through `assemble`'s own `read` callback.

- **Static libraries, read** (SPEC.md § 21): `static_library::StaticLibrary`
  reads a library served as files, over a `StaticSource` it is given: a folder
  (`FolderSource`, which refuses a path or a link leading out of its root) or
  a web host (`TransportSource`, over the caller's `Transport`: HTTPS or
  loopback, no credential, no redirect followed, any `Content-Type` read as
  JSON). Its pages are read in their chain (`apps`, `titles`, `homebrew`), a
  title, an entry, cheat sets and their text, every `file` a document names
  must be a path below the root (`relative_ok`, the vectors' paths), and every
  file is checked by its size and SHA-256 as it arrives (nothing is kept
  otherwise). What a static library cannot answer is computed from its pages:
  `missing` by § 6.3's rules (the function `missing::missing` is the server's
  too) and `homebrew_updates` by `build`. Differential updates read its chunk
  indexes and ranges (`download_with_seeds`, the whole file on any failure).
  `find_library(address, transport)` tells a server from a static library in
  the order of L-21.3-3. A newer `schema` is `Error::NewerSchema`. Tested
  against a library written to a folder and read from it and over a scripted
  web host, with the layout vectors (`tests/static_library.rs`). Writing one
  is the server's (`server::static_export`, below).

- **The server** (feature `server`, SPEC.md § 4 to § 6; tokens, pairing and
  signed requests, § 5): a
  `Server` over a `Library` the application implements (or the `MemoryLibrary`
  for demos and small servers) answers a `Request` with a `Reply`, without
  input or output of its own, random bytes or clock but the ones it is given
  (`Options`). It serves the family `library` anonymously: the handshake (at
  `/.well-known/lantern` and under its base), the platforms, the apps with
  their filters, search and sorts, the pages by sealed keyset cursor
  (a cursor of another list, a forged one and an expired one are refused),
  what a device is missing (`missing`, also a function of its own), and the
  files with `Range`, `If-Range`, `ETag` and `Repr-Digest`; br, zstd or gzip as the client weighs them (pure-Rust `brotli` and `ruzstd`), `ETag` and
  `304`, CORS for the origins named and a browser's preflight, `HSTS`,
  problem+json for every error, `Date` on every answer, and `Discovery`, the
  answer to LAN discovery (only to a local address, five a second at most).
  With the feature `axum`, `server::axum_adapter::router` gives a `Router` to
  serve or to nest, files read in blocks on tokio's blocking threads.
  `examples/demo.rs` serves a fictional library; the specification's
  conformance suite runs against it in CI, in the tests and as a program
  (`tests/server_conformance.rs`, `Lantern Core +titles +homebrew +cheats`).
  - **Without `Options::auth`**, the library is served to everyone and a token
    is a 401, as before.
  - **With it** (`Auth`: the `Accounts` and `Tokens` the application keeps,
    `MemoryAccounts` and `MemoryTokens` for tests and small servers, and the
    entropy that makes tokens), the server pairs devices (SPEC.md § 5.2): the
    code (8 symbols, 40 bits), the poll address (192 bits) that gives the
    token once, `verify` and `verify_complete`, `202` while waiting, `410`
    for a refusal, an expiry or a second collection, `slow_down` with a
    `Retry-After` counted from the last poll answered, limits per address on
    pairing requests and on wrong codes, and a page at `/pair` that shows the
    device and the short fingerprint of the server's key. A GET never
    approves (L-5.2-11). With an `Approver` (`Auth::approver`: the
    application's own sign-in, which names the account from a request; no
    password goes through the server's routes) the page holds a form to
    approve, with the scopes to keep, or to refuse; the form carries a token
    sealed over the pairing, the account and the time, good as long as the
    code, and the page sends `form-action 'self'`. Without one, or when the
    application would rather draw its own page, its sign-in calls `Server::pairings`,
    `pairing_by_code` (a typed code read as L-5.2-14 says, its misses
    counted), `approve_pairing` (the scopes are those asked, approved and the
    account's) and `refuse_pairing`. Tokens are kept as SHA-256 hashes
    (L-5.1-3), bound to the device key at pairing, which is refused when it is
    not a canonical key or is of small order; a request that carries a bound
    token is checked as § 5.4 orders it (`signature_required`,
    `signature_invalid`, `signature_expired`, `signature_replayed`, a body
    that does not match its `Content-Digest` is a 422, `Accept-Signature` on
    each 401); the poll of a pairing with a key is signed by it; an
    anonymous call is the `library` scope or a 401 as `Auth::public` says; a
    frozen account is a 403 `account_frozen` with every feature at 0 but
    `pairing` and `signatures`; a token never holds a scope its account lost.
    `Request::remote` (the address; `axum_adapter` reads it when the router is
    served with `into_make_service_with_connect_info`) keys the limits.
    Tested without a network (`tests/server_auth.rs`, the Rust client pairing
    with a key and reading signed included) and by the conformance suite with
    the token and the key of a device the test pairs and approves.
  - **The other families of the library** (`server::Library`'s optional
    methods, each a default that offers nothing): `titles` (one, many up to
    the limit, `titles/changes` and `media/{name}` kept a year), `changes`
    and `titles/changes` over a `Journal` (epoch and position, sealed `since`
    tokens: `400` for a forged one, `410` for another epoch), `sections`,
    `homebrew` (entries, pages, filters, the update check, packages whose
    manifest and root the profile checks) and `cheats` (sets listed and read
    as files; `POST`, `PUT` and `DELETE` with the scope `cheats.write`, only
    on a server that pairs and a library that writes them, `405` otherwise;
    the profile's build id, source, note, 1 MiB and line format are checked).
    `MemoryLibrary` holds all of them for tests and small servers
    (`tests/server_families.rs`); the conformance suite reaches Lantern Core
    +titles +homebrew +cheats.
  - **DNS-SD** (`server::mdns::Responder`, SPEC.md § 4.1, L-4.1-4): the
    service `_lantern._tcp` with the keys `uid`, `path` and `v`, answered to
    the questions for the type, the instance, the host and the list of
    services, by multicast or by unicast to a one-shot query, silent beyond
    the local networks; `reply` is without input or output, `serve` reads the
    socket the application bound to port 5353. IPv4 (`224.0.0.251`, A records)
    and IPv6 (`ff02::fb`, AAAA records): the application binds a socket of
    each family and runs `serve` on each; the records take a list of
    addresses. The suite's `--dns-sd` check passes against it; the multicast
    of IPv6 is tried on loopback only, never on a dual-stack LAN.

  - **Invitations and rating caps** (SPEC.md §§ 5.5, 5.6): an invitation's
    code is redeemed at pairing and approves the device at once, with what the
    invitation and the account hold, counted per device and limited per
    address; a cap (`ratings`: the age of each rating, `stricter_cap`) hides
    what is above it everywhere (titles, apps, cheats, homebrew, files).
  - **The administration** (`AccountAdmin`, `MemoryAccounts`; scope `admin`,
    SPEC.md § 5.7): accounts, devices, waiting pairings, invitations and every
    account's requests. Deleting an account revokes its tokens and invitations
    and erases its backups and requests.
  - **Saves** (`Options::saves`, `SaveStore`, `MemorySaves`; SPEC.md § 9): one
    request, or a resumable upload with the offset and the final digest, the
    most recent backups kept per title, and encrypted ones (§ 9.4) kept as
    they come.
  - **Requests** (`Options::requests`, `RequestStore`, `MemoryRequests`;
    SPEC.md § 11): the table of states, and a request done when its title
    arrives in the library.

  - **Events** (`Options::events`, `EventOptions`; SPEC.md § 18): the stream
    at `<base>/v1/events` (`Body::Stream`: a reader that waits, read by a
    thread of its own, which `axum_adapter` does; `retry`, `ready`, `id`s that
    are tokens of `changes`, `Last-Event-ID` or `?since=`, a heartbeat, an end
    at the lifetime or when the token is revoked or the account frozen) and
    the long poll (`changes?since=&wait=`). `library` events come from the
    library (`Library::on_change`, which `MemoryLibrary` calls; a library that
    does not calls `Server::library_changed`), `request`, `save` and
    `pairing` events from the server itself, each told only to the callers
    that may see it (scope, account, platform, rating cap).
    `Server::shutdown` tells the streams and ends them. A client that is gone
    frees its slot at once (`Body::Stream::close`). The event `sync` tells
    an account's streams of a collection that changed.
  - **Peers** (`Options::peers`, `PeersOptions`; SPEC.md § 19.3): the grant
    key (an Ed25519 key of its own, never a device's), its public part in the
    handshake's `peers.key`, the same for every caller, and
    `GET <base>/v1/grants/sha256/{hex}`: a grant, `peers.lifetime` seconds
    long (300 by default, 900 at most), for an app or a homebrew package the
    caller may read (its platform, its rating cap), `404` for any other file.
    The library names its mirrors itself, in `mirrors`.
  - **Sync** (`Options::sync`, `SyncStore`, `MemorySync`; SPEC.md § 20,
    scopes `sync.read` and `sync.write`): `wishes` and `installed`, read by
    pages and since a revision (`410` when the deletions that far back are
    gone), written by § 20.4's rule (`sync::sync_merge`, the one the client
    uses), with `If-Match`, the generation, the device's own item of
    `installed` (its `d_…` id from the administration), `limits.sync_items`,
    deletions kept 30 days at least, the data erased with a collection, with
    all of them, or with the account that is deleted. The store keeps the
    items and merges; the server checks them.
  - **Differential updates** (SPEC.md § 22, `Library::chunk_index`,
    `MemoryLibrary::with_deltas`): `GET <base>/v1/chunks/sha256/{hex}` gives
    the index of a file that an app or a package the caller may read gives
    `chunks` for (its platform, its rating cap), `404` for any other, in the
    bytes `chunks` gives the size and SHA-256 of, cached for good. A
    `MemoryLibrary` that is asked for `with_deltas` cuts each file as it takes
    it (`lantern-cdc-1`, at the size given or the one the file's length
    suits; none for a file shorter than a chunk), sets the app's or package's
    `chunks` and drops the index with the app. The handshake's `deltas` is
    the index's `schema`.
  - **The generator of static libraries** (`server::static_export`; SPEC.md
    § 21): `export_static_library(&library, &mut sink, &options)` writes a
    `Library` as `lantern.json` and `v1/` into a `StaticSink` (`FolderSink` is
    a folder, written under another name and renamed): pages of
    `page_size`, sorted as a server sorts, every file at
    `v1/blobs/sha256/<hex>` checked once copied, the chunk indexes, the
    cheat sets' texts, `lantern.json` last. It replaces the files of an earlier
    export and nothing else, writes nothing over a `lantern.json` of a newer
    `schema` or beside a `v1/` no export wrote, and keeps the members of the
    earlier `lantern.json` it does not know. Checked by the suite's `--static`
    (`tests/server_conformance.rs`) and read back by `StaticLibrary`
    (`tests/static_export.rs`).

The table of families in the repository's README says where each stands.

## Checks

```sh
python3 tools/generate.py --check   # the generated files are those of the pinned specification
cargo fmt --check
cargo clippy --locked --all-targets --all-features
cargo test --locked --all-features
LANTERN_PYTHON=python cargo test --locked --all-features --test server_conformance  # the conformance suite (needs jsonschema, referencing: spec/tools/requirements.txt)
cargo doc --locked --no-deps
cargo deny check                     # licences and advisories (cargo install cargo-deny)
```

The library forbids `unsafe`, and denies `unwrap`, `expect`, indexing and
`panic!` outside the tests: what comes from the network never panics.

Rust 1.90 or later (`rust-version`); CI also runs the newest stable
(`rust-toolchain.toml`) and builds for `wasm32-unknown-unknown`.
