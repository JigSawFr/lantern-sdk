<div align="center">

<img src=".github/readme/banner.png" alt="Lantern SDK" width="100%">

### Lantern SDK — Client and server libraries for Lantern.

**Lantern · SDK · client · server**

[![ci](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/boreale-labs/lantern-sdk/actions/workflows/ci.yml)
[![Coming soon](https://img.shields.io/badge/status-coming%20soon-orange.svg)](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme)
[![Lantern draft 0.11](https://img.shields.io/badge/Lantern-draft%200.11-blue.svg)](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSES/MIT.txt)

[**Try&nbsp;it**](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) ·
[**Documentation**](#-documentation) ·
[**Packages**](#-packages) ·
[**Quick&nbsp;start**](#-quick-start) ·
[**Specification**](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)

</div>

---

Client and server libraries for the [Lantern protocol](https://github.com/boreale-labs/lantern), the open, versioned REST/JSON protocol between console homebrews and the library servers people run at home for their own games. The specification lives at [lantern.boreale.dev](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) and is pinned here as a submodule; the libraries share the same types, generated from its schemas.

> [!WARNING]
> **Coming soon.** The protocol is a draft (0.11) and these APIs change until 1.0. The libraries are complete for the draft and pass its conformance suite in CI, but no package is published before the first release.

## ✨ Features

- 📱 **A whole client** — pairing with a device key, requests signed by it (RFC 9421), listings, `missing`, verified and resumable downloads, writes, events, mirrors and peers, sync, end-to-end encrypted saves, differential updates, static libraries.
- 🖥️ **A server toolkit** — add Lantern to an existing server (Flask, FastAPI, Hono or `node:http`) or to your own, up to **Lantern Core +titles +homebrew +saves +cheats +requests +admin +events +peers +sync +encrypted_saves +deltas**.
- 🧬 **One set of types** — generated from the specification's schemas, the same in every language.
- 🛡️ **Distrustful by default** — HTTPS with the server's key pinned, a `.part` file renamed only when the SHA-256 matches, a `schema` newer than the library's treated as absent.
- 🧪 **Tested against the worst** — every server passes the specification's conformance suite, every client a deliberately malicious test server, in CI, for every language.
- 🔗 **Swift and Kotlin too** — a thin, stable C ABI over the C++ client, checked in CI.
- 🗂️ **Static libraries** — a read-only library as JSON files (GitHub Pages, a NAS, a USB stick), and the generator that writes it.
- 🔏 **Signed releases** — built from the tag by CI, reproducibly, with an SBOM and SLSA provenance.

## 📦 Packages

| Folder | Language | What it is |
|---|---|---|
| [`cpp/`](cpp/README.md) | C++23 | The client of consoles and of apps built with [Aurore](https://github.com/boreale-labs/Aurore), a server core and a peer's side; libcurl and mbedTLS transports |
| [`c/`](c/README.md) | C | A C ABI over the C++ client, for Swift and Kotlin (JNI); documents read through accessors generated from the schemas |
| [`python/`](python/README.md) | Python 3.11+ | `lantern-protocol`: the client (sync and async), a server toolkit with Flask and FastAPI adapters, the generator of static libraries, the malicious test server |
| [`typescript/`](typescript/README.md) | TypeScript | `lantern-protocol`: the client for browsers and Node, with no runtime dependency, and a server toolkit for Node and web Requests (Hono) |
| [`go/`](go/README.md) | Go 1.25+ | `github.com/boreale-labs/lantern-sdk/go`: being built, family by family: a full client; the server's `library`, `pairing` and `signatures`; and static libraries read and written, with a `lantern-static` command |
| [`rust/`](rust/README.md) | Rust 1.90+ | `lantern-protocol`: the documents as typed structs generated from the schemas, the core without input or output (canonical JSON, digests, key fingerprints, limits, problems, profiles), signed requests, and a client over a `Transport` that reads twelve families (the library with its titles and changes, sections, homebrew, cheats, requests, saves and encrypted saves, pairing, signed requests, administration); an HTTP transport with the server's key pinned (feature `http`); LAN discovery (the datagram); the server toolkit (feature `server`: the `library` family with its titles, changes, sections, homebrew and cheats, tokens, pairing with an approval page and invitations, rating caps, signed requests, saves and encrypted saves, requests, the administration, events, the grants of `peers`, `sync`, `deltas` with the chunk indexes it cuts, DNS-SD, over axum with feature `axum`, and the generator of static libraries, written to a folder or any sink); the remaining slices follow |
| [`dotnet/`](dotnet/README.md) | .NET 10+ | `Lantern.Protocol` (NuGet): being built, slice by slice; so far the documents as typed classes generated from the schemas (and a validator of them), the core (limits, a JSON reader that keeps to them, canonical JSON, digests, error answers, rating caps, platform profiles), the device keys and signed requests (Ed25519, RFC 9421, the strict equation) and most of the client: LAN discovery, the handshake, pairing, the token, the server's key pinned, over an `HttpClient` transport, the library, titles, changes, shelves and resumable downloads, homebrew (paths, manifests, the author's signature, the install plan), cheats, requests, saves (resumable and end-to-end encrypted) and the administration; events (Server-Sent Events and long polling), mirrors and peers with their grants, sync (merge, consent, generations) differential downloads and static libraries (read from a folder or a web host, and written from a library), all of it run against the malicious test server in CI; and the server toolkit (`LanternServer`, over ASP.NET Core with `MapLantern`: the `library` family, answering the specification's conformance suite at Lantern Core, with accounts and tokens, pairing with an approval page and invitations, and the signed requests of tokens bound to a device key, with LAN discovery by datagram and DNS-SD), with its titles, changes, sections, homebrew and cheats, saves (encrypted ones too), requests and the administration, events (a stream and a long poll), grants for peers, sync and chunk indexes for differential downloads, with br, zstd and gzip |
| [`dart/`](dart/README.md) | Dart 3.10+ (Flutter included) | `lantern_protocol`: the documents as typed classes generated from the schemas, and the core without input or output (canonical JSON, digests, key fingerprints, the `schema` rule, error answers, limits, profiles) and the device keys and signed requests (ed25519, RFC 9421, the strict equation); the client (handshake, library, titles, downloads, pairing, homebrew, saves, cheats, requests, administration) over a transport it is given, `dart:io`'s (pinned and verified) and `fetch()`'s (Flutter web, the browser); the rest of the client (events, peers, sync, saves, deltas, static libraries, discovery) is there, and the server toolkit (`LanternServer`: the library with its apps, titles, changes, sections, homebrew and cheats, saves (encrypted ones too), requests and the administration with invitations, pairing and signed requests, events (the stream and the long poll), the grants of `peers`, `sync`, `deltas` with the chunk indexes it cuts, answers in br, zstd or gzip, over `dart:io` or `shelf`; answering LAN discovery and advertising over DNS-SD; and the generator of static libraries), so that it offers every family |

Each folder's README has the details: installing, every call, what is not there yet.

## 🚀 Quick start

Read a library, in each language. Servers and names are made up.

<details open>
<summary><b>Python</b></summary>

```sh
pip install lantern-protocol   # at the first release
```

```python
import lantern

with lantern.LanternClient(
    "https://shelf.example.org/", platform="switch", user_agent="MyShelf/1.0", token=TOKEN
) as client:
    hello = client.handshake()                 # the server, the account, the families offered
    for app in client.iter_apps(type="base"):  # every page, cursor by cursor
        print(app.name, app.version_code)
```

</details>

<details>
<summary><b>TypeScript</b></summary>

```sh
npm install lantern-protocol   # at the first release
```

```ts
import { NodeLanternClient } from "lantern-protocol/node";

const client = new NodeLanternClient("https://shelf.example.org/", {
  platform: "switch",
  userAgent: "MyShelf/1.0",
  token: TOKEN,
});
const hello = await client.handshake(); // the server, the account, the families offered
for await (const app of client.iterApps({ type: "base" })) console.log(app.name, app.version_code);
```

</details>

<details>
<summary><b>C++</b></summary>

```sh
cd cpp && cmake --workflow --preset dev   # configure, build, run the tests
```

```cpp
lantern::ClientConfig config;
config.origin     = "https://shelf.example.org";
config.user_agent = "MyShelf/1.0";
config.platform   = "switch";
auto client = lantern::Client::create(transport, config);

const auto server = client->handshake();   // name, base path, features
const auto page   = client->apps();
```

A complete example, with paging and a verified download: [`cpp/examples/read_library.cpp`](cpp/examples/read_library.cpp).

</details>

More: [`python/examples/`](python/examples/), [`typescript/examples/`](typescript/examples/), [`cpp/examples/`](cpp/examples/), [`c/examples/`](c/examples/).

<details>
<summary><b>Add Lantern to a Flask app</b></summary>

```python
from flask import Flask
from lantern.server import Account, LanternApp, MemoryLibrary
from lantern.server.flask import init_app

library = MemoryLibrary(base="/api/lantern")   # or your own Library: apps, titles, files…
app = Flask(__name__)
init_app(app, LanternApp(library, uid=SERVER_UID, name="Living room shelf", authenticate=authenticate, secret=SECRET))
```

FastAPI is `lantern.server.fastapi.include(app, lantern_app)`; in Node, `LanternApp` runs on `node:http` or on any framework of web Requests.

</details>

## 🧩 Families by language

Each family of the specification (SPEC.md § 4.2), read as a client and served (client / server): ✓ yes, – no, ◐ part of it. C++ has a peer's side (`PeerGate`, § 19.4) and a server core, whose conformance runs (ctest's `conformance`, four runs of the specification's suite against the demo server) show every family; the C API wraps the C++ client, and its server (`lantern_server_*`, a library of callbacks over the C++ server core) offers every family: `library`, `titles`, `changes`, `sections`, `homebrew`, `saves` (encrypted ones too), `cheats`, `requests`, `pairing`, `signatures`, `admin`, `events`, `peers` (the grants), `sync` and `deltas` ([`c/`](c/README.md)). Go's server offers the families of its demo (the library with its apps), Dart's (`LanternServer`, over `dart:io` or `shelf`) the library with its titles, changes, sections, homebrew and cheats, pairing and signed requests, saves (encrypted ones too), requests, the administration, events, grants for peers, sync and deltas, Rust's (feature `server`) offers its `library` family with its titles, changes, sections, homebrew and cheats, pairing, signed requests, saves (encrypted ones too), requests, the administration, events, grants for peers and sync, and C#'s (`LanternServer`, over ASP.NET Core) every family: the library with its apps, titles, changes, sections, homebrew and cheats, pairing and signed requests, saves (encrypted ones too), requests, the administration, events, grants for peers, sync and deltas: these are built a slice at a time ([`go/`](go/README.md), [`dart/`](dart/README.md), [`rust/`](rust/README.md), [`dotnet/`](dotnet/README.md)). CI checks the rows against the Python, TypeScript, Go, Rust, Dart and C# libraries' families and against what their demo servers offer, against the checks the C++ conformance runs must pass, and the Rust, Go, Dart and C# clients against the calls that read each family and the tests that call them ([`tools/check_matrix.py`](tools/check_matrix.py)); a server marked ✓ is one whose conformance suite runs in CI, a client marked ✓ one whose calls are all tested.

<!-- families:start -->
| Family | C++ | C | Python | TypeScript | Go | Rust | Dart | C# |
|---|---|---|---|---|---|---|---|---|
| `library` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `titles` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `changes` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `sections` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `homebrew` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `saves` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `cheats` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `requests` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `pairing` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `signatures` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `admin` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ |
| `events` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | – / ✓ | ✓ / ✓ |
| `peers` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | – / ✓ | ✓ / ✓ |
| `sync` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | – / ✓ | ✓ / ✓ |
| `encrypted_saves` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | – / ✓ | ✓ / ✓ |
| `deltas` | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | ✓ / ✓ | – / ✓ | ✓ / ✓ |
<!-- families:end -->

`sdk.json` says all this, and the versions, the levels each server reaches and the examples, to [the site's SDK page](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme); [`tools/site_data.py`](tools/site_data.py) writes it from the sources and CI checks it.

## 📦 Install

**Coming soon**: nothing is released yet, so there is no install line to copy. One version for the whole SDK, the same in every language, with notes by language: the C++ library and the C API as source and as CMake packages built for Linux x86_64, the Python package `lantern-protocol` on PyPI, the npm package `lantern-protocol` and the Dart package `lantern_protocol` on pub.dev, all on [the releases page](https://github.com/boreale-labs/lantern-sdk/releases). Every file is built by this repository's CI from the tag, reproducibly, with its SBOM, and attested (SLSA build provenance, through Sigstore); the packages are published by trusted publishing, without any token. [SECURITY.md](SECURITY.md#verifying-a-release) says how to check a file, [RELEASING.md](RELEASING.md) how a release is made.

## 🎮 Try it first

[The SDK's website](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) runs the TypeScript client and server in your browser, over a made-up library: nothing leaves the page.

## 📖 Documentation

The website first: [sdk.lantern.boreale.dev](https://sdk.lantern.boreale.dev/?utm_source=github&utm_medium=readme) (every library, the families it covers, the same call in each language), then [the protocol's](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme). Each folder's README (see [Packages](#-packages)) has the details, and [RELEASING.md](RELEASING.md) says how a release is made.

## 🤝 Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) · [Releasing](RELEASING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Security](SECURITY.md)

Issues and pull requests go on this repository. A change to the protocol itself is proposed in [the specification's repository](https://github.com/boreale-labs/lantern). A security flaw is reported privately, as [SECURITY.md](SECURITY.md) says.

## 🧭 How it's made

[![Human-led, AI-assisted](https://raw.githubusercontent.com/boreale-labs/boreale/main/branding/badge-ai.svg)](https://boreale.dev/how/?utm_source=github&utm_medium=readme)

Lantern SDK is built by [JigSawFr](https://github.com/JigSawFr), a full-stack
engineer who has shipped production software for years, with AI coding
assistants as part of the toolbox.

- **I decide**: architecture, scope, what ships and what doesn't.
- **AI helps write**: first drafts of code and tests, docs, and the translations.
- **I review everything**: every change is read, tested and signed before it
  reaches `main`.

Nothing in these libraries calls an AI service. More on [boreale.dev](https://boreale.dev/how/?utm_source=github&utm_medium=readme).

## 📜 License and credits

**MIT**, see [`LICENSES/MIT.txt`](LICENSES/MIT.txt); every file says its licence ([REUSE](https://reuse.software/)). Maintained by [JigSawFr](https://github.com/JigSawFr), part of [Boréale](https://boreale.dev/?utm_source=github&utm_medium=readme) with [PlayGuard](https://github.com/boreale-labs/PlayGuard), [PlayShelf](https://github.com/boreale-labs/PlayShelf) and [Aurore](https://github.com/boreale-labs/Aurore).

The C++ library vendors [Monocypher](https://monocypher.org/) (BSD-2-Clause or CC0) and, for its tests, [doctest](https://github.com/doctest/doctest) (MIT): see [`cpp/THIRD_PARTY_NOTICES.md`](cpp/THIRD_PARTY_NOTICES.md).
