# Lantern for Go

[Lantern](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) in Go: the documents of the protocol as typed values, and (being built, a family at a time) a client and a server that mounts on any `http.Handler` router.

> [!NOTE]
> **A client that pairs and reads the library, not a whole one yet.** The documents, the handshake, discovery, pairing, the pinned key, signed requests, the library with its titles and changes, and verified downloads are there; the contents, the events, the mirrors, the peers, sync and differential updates are there; the server has its `library`, `titles`, `changes`, `sections`, `homebrew`, `cheats`, `saves` (with `encrypted_saves`), `requests`, `admin`, `events`, `peers`, `sync` and `deltas` families, with tokens, `pairing` (and invitations) and `signatures`, so that it reaches the level `+events +peers +sync +deltas` of the conformance suite; the README's table says which family each language has.

```sh
go get github.com/boreale-labs/lantern-sdk/go
```

Go 1.25 or later. The standard library and three modules: `golang.org/x/crypto` for the XChaCha20-Poly1305 of encrypted saves, `github.com/klauspost/compress` and `github.com/andybalholm/brotli` for the `zstd` and `br` codings of JSON responses (the client asks for `br, zstd, gzip` and reads any; the server answers with the one the client weighs most, `br` then `zstd` then `gzip` on a tie). Their licences: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## What is there

| Package | What it does |
|---|---|
| `lantern` | The specification's documents (`Handshake`, `Homebrew`, `AppsPage`…) generated from its JSON Schemas, with every field they do not know kept and written back; the vocabularies; the errors (`ProblemError`, tested with `errors.Is`); the `schema` rule; canonical JSON (RFC 8785); digests (`Repr-Digest`); the limits of SPEC.md § 13 and a JSON reader that keeps to them |
| `lantern/client` | The handshake, pairing (a code the user approves on the server's side), the token and the device key, the server's key pinned by its SHA-256 (or read on the first use and pinned), requests signed as SPEC.md § 5.4 says, signed again once after `signature_expired` with the server's clock, deprecations noticed; the library: apps by pages (`iter.Seq2`), what a device is `missing`, `changes`, `sections`, titles one by one, a hundred at a time and by their changes, images, and files read and saved checked against their SHA-256 and `Repr-Digest`, resumed with `Range`; the homebrew: entries, updates, packages checked (manifest, roots of the profile, Ed25519 signature with the strict checks of L-8.4-4) before a byte is fetched, the key to pin, a port's data and the requirements; the cheat sets (listed, read checked against their SHA-256, written, replaced, deleted) and the requests for games; the admin API (accounts, devices, waiting pairings, invitations, every account's requests and their decisions); the save backups (listed, read and saved checked against their SHA-256, sent in one request or in resumable chunks, and encrypted on the device with a save key and a recovery phrase that never leave it); the events: a stream read over the client's own transport (token and signature sent), bounded as SPEC.md § 13 says, opened again after `retry` with `Last-Event-ID`, backed off while connecting fails and when nothing came for twice `limits.heartbeat`, and long polling; the mirrors and peers: grants asked of the server and checked, mirrors and peers read with none of the server's credentials, and every byte checked against the document's size and SHA-256, peers found by datagram or DNS-SD, and `DownloadVia`, which passes a bad source by and ends at the server; sync: a `Syncer` that reads and writes nothing before the user agreed to a collection by name, reads the changes since a revision (or all of it when the server no longer keeps the deletions), writes all or nothing with `If-Match`, and turns sync off when the server's generation is not the one kept; the merge rule of SPEC.md § 20.4 for a server; differential updates: the chunker `lantern-cdc-1` and the chunk index (written and read, with the checks of L-22.3-1), the plan of what a device takes from the bytes it holds, and `DownloadWithSeeds` (and `DownloadWithSeedsVia`, which reads the ranges from peers, then mirrors, then the server), which reads only the other chunks as ranges, checks each chunk and then the file, and reads the whole file when anything fails; the version codes of Annex A (`SwitchVersionCode`, `AppVerCode`, `N3DSVersionName`); CI runs the client against every scenario of the malicious test server |
| `lantern/server` | A server that mounts on any `http.Handler` router: `server.New(library, options)` gives a handler for `/.well-known/lantern` and `<base>/v1/` (`Patterns()` lists them). The `library` family, anonymous or for the devices that paired (`Options.Accounts`): the handshake, platforms, apps by keyset pages (`400` for a foreign cursor, `410` for an expired one), `q` and name sort by canonical caseless match, `POST apps/missing`, files with `Range`, `If-Range`, `416`, a strong `ETag` and `Repr-Digest`, problem+json errors, CORS and its preflight, and the `schema` rule (`422 unsupported_schema`). With `Options.Accounts` (an `Accounts` you implement over your store, or `NewMemoryAccounts`): tokens by pairing (SPEC.md § 5.2: a code the user approves on your page through `Server.Pairing()`, the token made at the device's poll and given once, only its hash kept), bound to the device's key, and every request signed as § 5.4 says (strict form, `created` within `Skew`, nonces kept per key for twice the window, `Content-Digest` of a body, `Accept-Signature` on each refusal), the scopes cut back to the account's, frozen accounts, `BoundOnly` for a server that takes no bearer-only token, and a minimal approval page (`Verify`, `SPKI`) that shows the server's fingerprint and approves nothing. The families `titles`, `changes`, `sections`, `homebrew` and `cheats` (SPEC.md § 6.4, § 6.5, § 7, § 8, § 10): a `Library` offers each by implementing its interface (`TitleSource`, `HomebrewSource`, `CheatSource` and `CheatWriter`, `SectionSource`, `Journaled`, `MediaSource`), and `FamilySource` narrows them; titles one by one, a hundred at a time and by their changes (`since` tokens over the journal: `400` for one never given, `410` for one too old), the images of titles on the origin, homebrew listed without its manifests, with its filters and its updates, cheat sets listed, read and, with `Options.CheatWrites` and the scope `cheats.write`, written, replaced and deleted, and, with `Options.Saves` (`NewMemorySaves`, or your own `SaveStore`; `Options.EncryptedSaves` keeps end-to-end encrypted backups as sent, SPEC.md § 9.4) and `Options.Requests` (`NewMemoryRequests` or a `RequestStore`), the save backups (SPEC.md § 9: one request with its `Content-Digest`, or resumable uploads with `PATCH`, `HEAD` and `DELETE`, within `SaveLimits`) and the requests for games (§ 11); with an `Accounts` that also implements `AccountAdmin` (`MemoryAccounts` does), the `admin` family (§ 5.7: accounts, devices, waiting pairings, invitations, rating caps, every account's requests and their decisions, deleting an account) and invitations that pair a device without a sign-in (§ 5.5); and the rating caps of SPEC.md § 5.6 (`lantern.HiddenByCap`): a token with a cap does not see the titles above it, nor their apps, files, cheat sets, images and shelves, nor the homebrew above it, in listings, in `missing`, in updates and in changes. You bring a `Library` (a memory one, `NewMemoryLibrary`, is there for tests and demos: `AddTitle`, `AddHomebrew` with `MakePackage`, `AddCheat`, `AddSection`, `AddMedia`, and `WithJournal`); announcements: `NewDiscovery` answers the UDP datagram and `NewDNSSD` advertises `_lantern._tcp` over mDNS. The families `events`, `peers`, `sync` and `deltas` (SPEC.md § 18 to § 20, § 22): `Options.Events` offers the stream (`text/event-stream`, ids that are `changes` tokens so that `Last-Event-ID` and `?since=` resume, `retry` and heartbeats, `event_streams` per caller with `429 slow_down`, streams ended when an account is revoked, frozen or deleted) and the long poll `changes?since=&wait=`, of the library (`ChangeSource`, which `MemoryLibrary` is), requests, save backups, waiting pairings and sync data, each event only to who may read it (scopes, platform, rating cap); `Options.GrantKey` signs grants (`/grants/sha256/{hex}`, `GrantLifetime`) and the `peers.key` of the handshake, and an app lists its `Mirrors`; `Options.Sync` is a `SyncStore` (`NewMemorySync`) of the wishes and installed apps of each account, merged by `lantern.SyncMerge`, written with `If-Match`, with generation, revisions, `409`, `412`, `413`, deletions kept 30 days (`410` beyond) and erased with the account; a `Library` that implements `ChunkSource` (`WithChunks` for `NewMemoryLibrary`) serves the chunk indexes `lantern-cdc-1` as immutable files. Plain `gzip` only: the standard library has no `zstd` or `br` |
| `lantern/discovery` | The UDP datagram on port 47115 and the replies it reads, and the TXT record of a DNS-SD advertisement |
| `lantern/static` | Static libraries (SPEC.md § 21): a library as plain files, on a web host, a NAS, a USB key or an SD card. `static.Open` reads one from an address (HTTPS, or HTTP on loopback), a `file://` URL or a folder, with no credential and no token: the handshake, the apps, titles, homebrew and cheat sets page by page, `Missing` and `HomebrewUpdates` computed from the pages (L-21.3-2), the chunk indexes checked as L-22.3-1 asks, and files read and saved checked by their size and SHA-256 once decoded. `static.Export` writes one from a `Source` (apps, titles, homebrew, cheat sets and their files; `static.FromServer` takes a `server.Library`), every document checked against its schema and every file against its SHA-256, the same library giving the same pages; `static.FromFolder` builds a `Source` from a folder of files and a metadata file |
| `lantern/schema` | The specification's JSON Schemas, embedded, and a validator for them |

```go
lib := server.NewMemoryLibrary("/lantern") // or your own server.Library
srv, _ := server.New(lib, server.Options{})
mux := http.NewServeMux()
for _, pattern := range srv.Patterns() {
	mux.Handle(pattern, srv)
}
http.ListenAndServe(":8080", mux) // or: go run ./cmd/lantern-demo
```

A server that gives its library to devices that paired (the page that asks the user to sign in, compare the fingerprint and approve is yours; `Pairing()` is how it approves):

```go
accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}}) // or your own server.Accounts
srv, _ := server.New(lib, server.Options{Accounts: accounts, SPKI: spkiHex, Verify: "/pair", Approval: myPairPage})
// myPairPage, once lea signed in and the code matches what the device shows:
granted, err := srv.Pairing().Approve(r.Context(), r.FormValue("code"), "lea", server.ApproveOptions{})
```

```go
c, _ := client.New("https://nas.local:8443/", client.Options{TrustOnFirstUse: true})
p, _ := c.Pair(ctx, "Living room console", []string{"library"}, client.PairOptions{})
fmt.Println(p.Code(), p.Verify(), p.Fingerprint()) // the user approves on the server's page
record, _ := c.WaitForPairing(ctx, p, store)       // keep it: the token, the device key, the pinned key
later, _ := client.Paired(record, client.Options{})
```

Reading, and downloading a file that is checked as it comes (a `.part` file is resumed; only a file with the right size and SHA-256 is renamed to its name):

```go
for app, err := range later.Missing(ctx, client.MissingOptions{
	Platform: "switch", Want: []string{"update", "dlc"},
	Installed: []lantern.InstalledApp{{AppID: "0100ABCD00010000", VersionCode: 0}},
}) {
	if err != nil { return err }
	err = later.Download(ctx, app, app.ID+".nsp", func(done, total int64) { /* progress */ })
}
```

Reading a static library, and writing one (`go run ./cmd/lantern-static FOLDER --out OUT` does it from a folder and a `lantern-static.json`, as Python's `lantern-static` does):

```go
lib, _ := static.Open("https://lea.example.org/library/", static.Options{}) // or file:///media/usb/library, or a folder
for app, err := range lib.Apps(ctx, "switch") { /* … */ }
todo, _ := lib.Missing(ctx, "switch", installed, []string{"update", "dlc"}, nil, nil) // computed from the pages
err := lib.DownloadApp(ctx, todo[0], "frostline.nsz", nil)                          // checked as it comes
parts := lantern.NupFiles("Frostline Tales", app.AppID, app.VersionCode, app.Size, true)        // where a `nup` is placed, and in which parts (Annex A.1)

src, _ := static.FromServer(ctx, library) // a server.Library; or static.Source{Apps: …, Titles: …, File: …}
_, err = static.Export("out/", src, static.ExportOptions{UID: uid, Name: "Living room shelf"})
```

An encrypted backup sent in resumable chunks (`UploadEncryptedSaveResumable`) reads its archive (an `io.ReaderAt`) more than once, for the digest, the sending and each resumption, and the archive must stay the same, byte for byte (SPEC.md § 9.4, L-9.4-10: a snapshot, or a file nothing writes), as a chunk's nonce is its index alone. A `SaveBackup` keeps each chunk's 16-byte tag from its first sealing, and `EncryptedReaderAt` fails with `lantern.ErrArchiveChanged` when a chunk seals to another (L-9.4-11): stop the upload and start another backup, with a new file key.

The token and the key are secrets: `lantern.FileServerStore` keeps them in a file only its owner reads; an application with a keychain implements `lantern.ServerStore` on it. Plain HTTP is spoken to a loopback address only, and the client never follows a redirect.

```go
raw := []byte(`{"schema": 1, "uid": "…", …}`)

h, err := lantern.Parse[lantern.Handshake](raw)
switch {
case errors.Is(err, lantern.ErrNewerSchema):
    // a document of a newer schema is absent, not an error (SPEC.md § 3.2)
case err != nil:
    // not a Handshake, or beyond SPEC.md § 13
default:
    fmt.Println(h.Name, h.Features["library"])
}

v, _ := lantern.LoadJSON(raw, lantern.LoadOptions{})
problems, _ := schema.Validate("handshake", v) // none when the document is valid
```

An optional field is a pointer (`nil` when absent), a required one a value. The fields a version does not know are in `Extra`, and `json.Marshal` writes them back.

## Developing

```sh
git submodule update --init   # the specification
go generate ./...             # the documents, after the schemas change
go test ./...
```

`go run ./internal/gen -check` fails when the generated files are not those of the pinned specification (CI runs it). The module's tags are `go/vX.Y.Z`, the SDK's version ([RELEASING.md](../RELEASING.md)).

MIT, like the rest of the SDK.
