# Lantern for C

The C API of the [Lantern protocol](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme)'s
client library: a thin, stable C ABI over the C++23 library of
[`cpp/`](../cpp/README.md), for Swift (iOS, macOS), Kotlin (Android,
through JNI) and any language with a C FFI. One header,
`include/lantern/lantern.h` (C11 or later, and C++), and one library,
`Lantern::c` (shared) or `Lantern::c_static`. It follows the
specification's **draft 0.11** (C API version 21).

**Status: draft 0.11, the C++ client whole.** The handshake, pairing with a
device key, signed requests, invitations, the library and its cursors,
`missing`, `changes`, titles, homebrew (manifest and path checks, install
plans, signatures and pins, ports' data, requirements), cheat sets, verified
downloads, saves (single and resumable), requests, the administration API
(requests decided and accounts deleted included), LAN discovery, and the server key's
fingerprint; and since draft 0.5, events (a stream, or long polling),
grants, mirrors and peers (a peer's gate included), sync with its consent,
end-to-end encrypted saves, and static libraries; and since draft 0.7,
differential updates (a chunk index, a file put together from seeds and
ranges), a library found at an address, the upload's HEAD with its chunk
size, and canonical JSON as RFC 8785 writes it; and since draft 0.9,
packages a device cannot use (an app's `requires` and `includes`, the
format filter, `formats` and `satisfies` of what is missing, the install
decision, the preferred variant): each a C function. Draft 0.11 changes
nothing in the C API (still version 7): `lantern_transport_create_curl()` and
`lantern_transport_create_mbedtls()` offer no protocol older than TLS 1.2
(SPEC.md § 2), as the C++ adapters do; the `uid` shape check of the C++
`is_valid_server_uid()` is not exported. Since C API version 8, a server too
(below): so far Lantern Core, the library of apps and their files, and, since
version 10, the accounts of § 5: tokens, pairing, invitations and signed
requests, and, since version 11, the titles (§ 7) with their images, and the
sections (§ 6.5), and, since version 12, the change journal (§ 6.4, § 7.3), and, since version 13, the homebrew (§ 8), and, since version 14, the cheat sets (§ 10), and, since version 15, the requests for games (§ 11) with the administration API's decisions on them, and, since version 16, the save backups (§ 9), the encrypted ones too, and, since version 17, the differential updates (§ 22) and the peers' grants (§ 19.3), with the mirrors of an app (§ 19.2), and, since version 18, the events (§ 18), and, since version 19, the sync data (§ 20), and, since version 20, the mirrors and chunk indexes of a homebrew's packages. Since version 9, that library can also be written as a static library.

## Building

CMake 3.28 or later, Ninja, a C11 compiler and the C++23 compiler `cpp/`
asks for (GCC 13, clang 19 with libstdc++ or 17 with libc++, MSVC 19.36,
Xcode 15).

```sh
cd c
cmake --workflow --preset dev        # configure, build, run the tests
```

| Preset | What |
|---|---|
| `dev` | Debug, the tests and the example |
| `release` | Optimised, the tests |
| `noexcept` | The C++ inside with `-fno-exceptions -fno-rtti`, as on a console |
| `asan` | AddressSanitizer and UndefinedBehaviorSanitizer |
| `ubsan` | UndefinedBehaviorSanitizer alone, every report fatal |
| `fuzz` | The libFuzzer target of `tests/fuzz/` under ASan and UBSan (clang: `CC=clang CXX=clang++`), no tests |

Built on its own, `c/` adds `../cpp` as a subdirectory, with its libcurl
and mbedTLS transports when it finds them (`LANTERN_CURL`,
`LANTERN_MBEDTLS`: `AUTO`, `ON` or `OFF`, as in `cpp/`), and with libzstd and
libbrotli for the server's JSON (`LANTERN_ZSTD`, `LANTERN_BROTLI`, the same
three values). Without them the server offers gzip, which the library writes
itself; an installed package keeps the absolute paths of the libraries it was
linked with. An app that adds
`cpp/` itself first keeps its `Lantern::lantern`; `-DLANTERN_C_CPP=PACKAGE`
takes an installed one (`find_package(Lantern)`).

| Option | What |
|---|---|
| `LANTERN_C_SHARED` | `Lantern::c`, the shared library (`ON`, but on a console) |
| `LANTERN_C_BUILD_TESTS` | The tests (on when `c/` is the project built for this machine) |
| `LANTERN_C_INSTALL` | Install rules and the CMake package `LanternC` |
| `LANTERN_WERROR` | Warnings are errors, as the CI builds |

The tests need the `spec/` submodule (`git submodule update --init`) and
Python 3, which writes the specification's vectors as a C header and runs
its reference server for the integration tests.

### Before pushing

The CI (`.github/workflows/c.yml`, through `ci.yml`) checks all of these; run what you can:

```sh
cd c
cmake --preset dev -DLANTERN_WERROR=ON && cmake --build --preset dev && ctest --preset dev
python3 tools/gen_c.py --check          # the documents' accessors match the C++ types
python3 tools/abi_dump.py --check       # the ABI is the one kept in abi/lantern.abi
# the compiled library against another build's (RelWithDebInfo, libabigail's abidiff):
python3 tools/abi_compare.py --old-library OLD/liblantern_c.so --old-include OLD/c/include \
  --new-library build/liblantern_c.so --new-include include
git ls-files '*.c' '*.h' '*.cpp' '*.hpp' ':!:src/generated/**' ':!:include/lantern/lantern_documents.h' \
  | xargs clang-format --dry-run --Werror      # clang-format 18, with .clang-format
run-clang-tidy -config-file .clang-tidy -p build/dev 'c/src/[^g].*\.cpp$'   # clang-tidy 22
```

## In an app

```cmake
add_subdirectory(library/lantern-sdk/c)            # or find_package(LanternC 0.5)
target_link_libraries(my_app PRIVATE Lantern::c)   # or Lantern::c_static
```

`liblantern_c.so.1` (`lantern_c.dll`, `liblantern_c.1.dylib`) exports the
functions of `lantern.h` and nothing else; the C++ library and its standard
library are inside, hidden. `Lantern::c_static` is a C++ library inside: a
C program links it with the C++ runtime (CMake does, `LINKER_LANGUAGE CXX`).

### Apple: an XCFramework

`c/tools/xcframework.sh`, from a Mac with Xcode, builds `Lantern.xcframework`
(the C API and the C++ library under it, one static library for iOS, the iOS
simulator and macOS, with the headers) and checks its slices. The CI runs it
(`xcframework` in `c.yml`, not required) and keeps the result for the run.

```sh
c/tools/xcframework.sh [build/xcframework]
```

`bindings/swift` is a Swift package over the library, with a module map
(`module CLantern`): an example of a binding, built and tested by the CI on
macOS against the library installed (see its `Package.swift`). An app on
iOS brings its own transport (URLSession) and keeps credentials in the
keychain through the callbacks below.

`LibraryServer.swift` is the server side of it: a `LibraryServer` over a few
apps held in memory, whose `handle(method:target:headers:body:)` is
`lantern_server_handle()` and sends back an `HTTPResponse`. The app's HTTP
server (`NWListener`, Hummingbird, Vapor) parses a request and hands it over;
`ServerTests.swift` has the client of the package read it through a transport
that calls `handle()` in the process. Like the C server, it must not call
`lantern_library_observer_changed()` from one of the server's own callbacks
(a library that changes by itself tells the observer after the request).

### Android: JNI

`bindings/kotlin` is an example: `Lantern.kt` (a client over the app's HTTP
stack, errors as exceptions; the handshake and a page of apps) and
`lantern_jni.c`, its JNI side, one native method per C call. It is a Gradle
build too: the CI (`kotlin` in `c.yml`) compiles the file with warnings as
errors and runs `src/test` on the JVM against the real library (the
specification's examples answered by a Kotlin `Transport`), and builds the JNI
library with the NDK for `arm64-v8a` and `x86_64`. Nothing of it is published.

`LibraryServer.kt` is the server side: a `LibraryServer` over a few apps held
in memory, one native method per C call (`lantern_server_create()`,
`lantern_server_handle()`), and `HttpServerExample.kt`, the JDK's own HTTP
server handing each request to it (on Android, Ktor or NanoHTTPD call the same
`handle()`). `ServerTest.kt` starts it on the loopback and reads it with the
Kotlin `Client`, a plain download and a `Range`, and an unknown route.

```sh
cmake -S c/bindings/kotlin/src/main/c -B build/jni -G Ninja && cmake --build build/jni
cd c/bindings/kotlin && gradle test -PlanternJniDir=$PWD/../../../build/jni
```

```sh
cmake -S c/bindings/kotlin/src/main/c -B build/jni -G Ninja -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake"
cmake --build build/jni                     # liblantern_jni.so, for jniLibs/arm64-v8a
```

## The rules every function keeps

### Errors

A function that can fail returns a `lantern_status`: `LANTERN_OK` (0), or a
negative `LANTERN_ERROR_*`, one per category of the C++ library's errors
(`PROTOCOL` when the server answered with an error, `TRANSPORT`,
`INVALID_RESPONSE`, `LIMIT`, `INTEGRITY`, `SIGNATURE`, `REFUSED`,
`UNSUPPORTED`, `USAGE`, `STORAGE`, `MEMORY`). Its last argument is a
`lantern_error*`, which may be NULL; when given, it is filled on failure and
cleared on success:

| Member | What |
|---|---|
| `status` | The category |
| `http_status` | The HTTP status, 0 for a local error |
| `code`, `effective_code` | § 12's code as the server wrote it (`LANTERN_CODE_UNKNOWN` for a later version's), and the one to act on (the server's, or what its status implies) |
| `code_text` | The code exactly as written |
| `title`, `detail` | For people: bounded, NUL-terminated, without control characters |
| `retry_after` | Seconds, on a 429 or a 503 |

`LANTERN_ABSENT` (1) is not an error: a document of a newer `schema` than
the library reads (§ 3.2). Its `*out` is NULL, and the app treats the
feature as unavailable. Nothing throws, nothing aborts but an allocator
that returns NULL (below); a NULL where an object is needed is
`LANTERN_ERROR_USAGE`.

### Strings

- **Given to the library**: UTF-8, NUL-terminated `const char*`, borrowed
  for the call; NULL is the empty string. Where a size goes with a text
  (`lantern_read_*`, `lantern_check_device_path`, a transport's headers), the
  size decides and no NUL is needed.
- **Given by the library**: a `lantern_str` (`data`, `size`), UTF-8, also
  NUL-terminated at `data[size]`, `data` never NULL. It is borrowed from the
  object it came from and lives as long as that object (a document, a plan,
  the request a transport was given). A text the library makes for the app
  is a `lantern_string*`, owned, freed with `lantern_string_free()`.

### Ownership

| What | Who frees it |
|---|---|
| An object given through `**out` (a document, a client, a pairing, a plan, a key, a string) | The caller, with its `lantern_*_free()`; each takes NULL |
| A `const T*` a function returns (a nested document, `lantern_client_server()`, `lantern_pairing_get_key()`) | Nobody: borrowed from its owner, valid while the owner lives and is not changed |
| A `lantern_str` | Nobody: borrowed |
| Objects the app passes in (transport, random, clock, trust, stores, sinks) | The app, after everything that holds them: a client holds its transport, random source, clock, trust and log |
| Structs the app passes by pointer (configurations, queries, requests) | The app; the library copies what it keeps |

A document holds a reference to the allocator it was made with, not to the
client: it may outlive the client it came from.

### Memory

Every allocation goes through a `lantern_allocator` (`allocate`,
`deallocate`, a `user` context), given in the client's configuration or to
each function that makes an object, or, when none is given, through the
C++ default resource (`operator new`). It matches the C++ library's
`std::pmr` design: the app's allocator becomes the `memory_resource` of
every document read, and each read stays within `lantern_limits.max_memory`
(SPEC.md § 13), counted before each allocation, so that a document too
large is `LANTERN_ERROR_MEMORY`, not an allocation that fails. An allocator
that returns NULL anyway ends the program (`abort()`), as a C++ allocation
without exceptions does. The allocator is copied; whatever it allocates
from must outlive every object made with it.

### Threads

A `lantern_client` is **not** thread-safe: one thread at a time uses it
(calls may move from one thread to another when the app serializes them).
Two clients are independent and may run at once on two threads, sharing
nothing but an allocator (which must then be thread-safe) and documents.
A document is immutable once given: any number of threads may read it at
once; it is freed once, by one of them, after the others are done. A
callback is called on the thread that called the library, during that call
and never later; a transport's `send()` blocks until the answer is there,
so an app calls the client off its main thread. A `lantern_trust` is used
by the client and its transport, on the client's thread.

## The ABI policy

- **Versions.** `LANTERN_C_API_VERSION` (the header) and
  `lantern_version()` (the library) go up by one with each release that adds
  to the API; an app compiled against version N checks
  `lantern_version() >= N` before it calls what N added.
  `LANTERN_C_ABI_VERSION` is the shared library's SONAME
  (`liblantern_c.so.1`) and its symbols' version node (`LANTERN_C_1`): it
  goes up only when something is removed or changes meaning, which the
  library avoids.
- **Append only.** Functions, constants and enum values are added, never
  removed nor changed. Every enum is a fixed-size `int32_t` typedef with
  explicit values.
- **`struct_size` first.** Every struct passed by pointer begins with
  `size_t struct_size`, set by the caller to the size it was compiled with
  (`LANTERN_INIT(type)` does, the rest zero). A later version only appends
  members, and reads or writes no further than `struct_size`: an old app's
  shorter struct keeps its defaults (zero is always the default), and an
  output struct of an old app gets only what it has room for.
- **Frozen arrays.** Structs passed in arrays (`lantern_header`,
  `lantern_installed_app`, `lantern_version_fact`…) and `lantern_pin`,
  `lantern_datagram`, `lantern_str` never change; a new member makes a new
  struct and new functions.
- **Opaque everything else.** Clients, documents, plans and callbacks
  objects are opaque pointers, made and freed by the library, read through
  functions.
- **Checked.** `tools/abi_dump.py` writes the ABI as text, every
  function's prototype, constant, typedef and struct member, into
  `abi/lantern.abi`. The CI fails when the headers differ from it, says
  whether the change breaks the ABI or only adds to it, and that the right
  version went up; the shared library must export exactly the functions it
  lists. A change to the ABI is a change to that file, reviewed with it. The
compiled library is checked too: `tools/abi_compare.py` runs libabigail's
`abidiff` between the base's build and this one (the `abi` job), and fails on
a removal or a changed type while `LANTERN_C_ABI_VERSION` stays.

## Documents: accessors, and the `schema` rule

The protocol's documents are opaque, read through generated accessor
functions, not exposed as C structs:

```c
const lantern_app* app = lantern_apps_page_get_items_at(page, 0);
lantern_str name       = lantern_app_get_name(app);
uint64_t size          = 0;
bool has_size          = lantern_app_get_size(app, &size);
const lantern_title_players* players = lantern_title_get_players(title);  /* NULL when absent */
```

Why accessors: SPEC.md § 3.2 lets a document gain members without a new
`schema`, and the C++ structs gain them with it. A C struct of a document
would change size with each, and every array of them its stride: each
addition would break the ABI. An accessor is one more function, appended;
an old app never sees the new member and keeps working, as § 3.2 asks of a
reader. They are also what keeps a member a later schema makes optional
from changing a signature: every number, boolean and SHA-256 is read as
`bool get(const T*, X* out)`, false when absent; a string is empty when
absent; an object is NULL. An array has `_count()` and `_at(index)`.
`tools/gen_c.py` generates them from `cpp/tools/gen_types.py`'s own model of
`spec/schemas`, so that each reads the very member the C++ binder fills;
the CI fails when they are stale.

The rule itself is the C++ library's: a document of a newer `schema` is
`LANTERN_ABSENT`, never an error and never bound; one without `schema` is
`LANTERN_ERROR_INVALID_RESPONSE`; unknown members are skipped. Each
document also has a reader from text, `lantern_read_<document>(text, size,
limits, allocator, &out, &error)`, for one an app kept.

What the app keeps to resume after a restart, a download's state and an
upload's progress, is saved by the library as a JSON document with
`schema` 1 (`lantern_download_state_save()`, `lantern_upload_progress_save()`)
and read back with the same rule: a newer one is `LANTERN_ABSENT` (the
download starts over) and is never written over (`save()` then refuses
with `LANTERN_ABSENT`); a member a later version added is kept when the
state is saved again.

## Callbacks

Each callback interface is an opaque object made from a struct of function
pointers and a `user` context the library passes back, with an optional
`release(user)` called when the object is freed. A callback returns
`LANTERN_OK` or an error status, and may say why with `lantern_error_set()`
where it is given a `lantern_error`.

| Object | For |
|---|---|
| `lantern_transport` | HTTP: URLSession, OkHttp, a console's sockets; `send()` gets the request and pushes the answer with `lantern_response_status()`, `_header()`, `_body()` |
| `lantern_random` | Cryptographic bytes: a device key and a nonce per signed request; `lantern_random_create_system()` takes the system's |
| `lantern_clock` | The time a signature says, corrected by the server's `Date` |
| `lantern_request_signer` | The app's own signer of requests (§ 5.4), for a key the library cannot read: `sign()` sees each request and adds its headers with `lantern_header_sink_add()`; given as `signer` in the client's configuration (rarely needed: the client signs with the device key by itself) |
| `lantern_credential_store` | The token, the device key's seed and the pinned server key, by server uid: the keychain, the keystore |
| `lantern_pin_store` | Homebrew authors' keys (§ 8.4) |
| `lantern_deprecation_log` | Each `Deprecation` a server sends (§ 3.4) |
| `lantern_download_sink`, `lantern_upload_source` | Where a download goes, where an upload reads |
| `lantern_data_probe` | What a port finds of its data on the device (§ 8.6) |
| `lantern_udp_socket` | Discovery's datagrams (§ 4.1), servers' and peers', and DNS-SD's one-shot question (`lantern_browse_dnssd()`; `lantern_browse_dnssd_dual()` on an IPv4 and an IPv6 socket, `is_ipv6` in the callbacks) |
| `lantern_event_callbacks` | Each event of a stream (§ 18), for the call of `lantern_client_events()` only |
| `lantern_held_files_callbacks` | What a console that shares holds whole, for its `lantern_peer_gate` (§ 19.4) |
| `lantern_library` | What a server serves (§ 17): its platforms, apps and files; `apps()` and `platforms()` put what they answer in the sink they are given (`lantern_app_sink_add()`), `file()` a file and its reader (`lantern_file_sink_set()`) |
| `lantern_account_store` | Where a server keeps its accounts, devices, pairings and invitations (§ 5): the library's own in memory (`lantern_account_store_create_memory()`), or your database through `lantern_account_callbacks`; each callback answers in a sink (`lantern_account_sink_add()`, `lantern_device_sink_add()`…) |
| `lantern_static_files` | A static library's files (§ 21): the app's own (a USB key, an SD card), pushed into the sink it is lent with `lantern_download_sink_write()`; or `lantern_static_files_create_http()` |
| `lantern_static_sink` | Where a static library is written (§ 21): a folder, a card, memory; `begin()`, `append()`, `end()` for each file, so that a reader never sees half of one |

The library's own transports, `lantern_transport_create_curl()` (libcurl
and its TLS) and `lantern_transport_create_mbedtls()` (mbedTLS, for the
consoles), are there when the build has them (`lantern_has_transport()`);
their functions always are, and give `LANTERN_ERROR_UNSUPPORTED` otherwise.
A transport of the app's that does TLS itself checks the server's key with
`lantern_trust_accept_certificate(trust, leaf_der, size, ca_verified)` once
per connection, and shows `lantern_pairing_get_fingerprint()` (or
`lantern_short_form()` of a pinned SPKI) next to a pairing code.

## A server

`lantern_server` is the C++ server core (`cpp/include/lantern/server.hpp`:
routes, filters, cursors, ranges, validators, errors, CORS, gzip, and zstd and
br when libzstd and libbrotli are linked) behind your
library, with no HTTP framework and no socket of its own: an HTTP server of
yours (a console's, an embedded one, libmicrohttpd, a few lines of sockets)
hands `lantern_server_handle()` each request as it parsed it, and sends what
the answer holds. It serves every family of the specification (the optional
ones, each offered by a callback set or an option, are described below), starting
with **Lantern Core**: the
handshake (`/.well-known/lantern` and `<base>/v1`, which lists only what the
server serves), the platforms, the apps with their filters, sorts, pages and
cursors, what a device is missing, and the files with `Range` and
`Repr-Digest`; anonymously, or, with an account store (below), with the tokens,
the pairing, the invitations and the signed requests of § 5 (`pairing` and
`signatures`). The administration API (§ 5.7) is there too, as the C++ core
offers it with a store that administers. Since version 15 the server also keeps
the requests for games (§ 11, the family `requests`) in a request store, and the
administrators list and decide them (the family `admin` is then whole). Since version 11 the library
may also give `titles` (with `media` for their images) and `sections`: a callback
set is a family offered, none is a family left out (404). Since version 12 it may
give the change journal too, which is the family `changes` and the titles' changes
(`titles/changes`): `journal_position`, `app_changes` and `title_changes` are
offered together (without them `changes` is a 404 and `titles/changes` answers 410
to any token). The library answers by position: `journal_position` says the epoch
(it changes when the journal starts over), the position now and the oldest one it
still answers from (`lantern_journal_position_set`), `app_changes` and
`title_changes` what changed after a position (`lantern_app_changes_sink_added` and
`_removed`, `lantern_title_changes_sink_added`, `_removed` and `_more` for a part of
them); the server seals the positions into the `since` tokens it gives. Since
version 13 it may give homebrew (§ 8, the family `homebrew`) with a `homebrew`
callback: every entry, put with `lantern_homebrew_sink_add` as a `lantern_homebrew_entry`
(its packages as `lantern_package_entry`: the file's name under `<base>/v1/files/`, its
size and SHA-256, the manifest of an archive or the `path` of a single file, the
architectures, the signature; its requirements, its port's data, its ratings). The
package files are served by the library's `file` callback like an app's; the server
names them under its own base, works out `manifest_sha256` when it is not given (a
single file's manifest is itself), reads a kind left out as `app`, and narrows the
entries by platform, kind, genre and name itself. Since version 14 it may give the
cheat sets (§ 10, the family `cheats`) with `cheats` and `cheat_file`, offered together:
`cheats` puts every set with `lantern_cheat_sink_add` as a `lantern_cheat_entry` (its
platform, title, build and source, the size and SHA-256 of its text), `cheat_file` gives
the text of the set of an id as `file` does a package. The server narrows the sets by
platform, title and build, and by the caller's rating cap. A library that also sets
`write_cheat` and `delete_cheat` takes the writes of a client with the scope
`cheats.write` (POST, PUT and DELETE; without them: 405): the server has checked the set
(§ 10, Annex A) and that no other has the same platform, title, build and source, and
`write_cheat` keeps it, new or as the text and note of the set it is told to replace, and
puts the set it kept (its id, size, SHA-256 and time) in its sink; `delete_cheat` says
whether there was a set. The server calls the four one at a time, but a text it has begun
to send is read after the call that gave it: keep it, or a copy, until the library is freed.
Since version 15, `lantern_server_options.requests` is a request store, which also needs
`accounts`: the library's own in memory (`lantern_request_store_create_memory()`) or the
app's callbacks over its database (`lantern_request_store_create()`: `requests`, `request`,
`add`, `set_status`, `remove` and `forget`, each putting what it finds with
`lantern_request_sink_add()` as a `lantern_request_info`). The server does the protocol's
work (the platform and title id, one open request per title, withdrawing, the states of § 11's
table, the limit of open requests, erasing an account's requests with the account); the store
keeps documents, per account, atomically. The open requests whose title arrives in the library
are marked done by the server itself, unless `no_settle_requests`
(`lantern_server_settle_requests()` does it on demand).
Since version 16, `lantern_server_options.saves` is a save store, which also needs `accounts`
and gives the accounts with the scope `saves` their backups (§ 9: the listing, a backup's archive
with its ranges, its removal, a save sent in one request and the resumable upload) and the
encrypted ones (§ 9.4, the family `encrypted_saves`, kept as sent and never decrypted;
`no_encrypted_saves` refuses them with a 400). The store is the library's own in memory
(`lantern_save_store_create_memory()`) or the app's callbacks over its disk or database
(`lantern_save_store_create()`: `saves`, `archive`, `drop`, `open_upload`, `upload`, `uploads`,
`append`, `truncate`, `upload_state`, `keep_upload`, `abandon` and `forget`; the backups and the
uploads go into their sinks as `lantern_stored_save` and `lantern_stored_upload`, an archive is
put with `lantern_file_sink_set()` so that it is read by pieces). The server does the protocol's
work (the platform and the fields, the Content-Digest of a request and the SHA-256 of the whole
archive, the limits `save_body`, `save_size`, `save_chunk`, `saves_kept` and `upload_hours`,
the backups kept per title, erasing an account's backups with the account); the store keeps
bytes and documents, per account, and a body reaches it piece by piece (`append`), so that a
large save is never held in memory by the server.
Since version 17, `lantern_server_options.deltas` offers the chunk indexes of § 22 (the route
`<base>/v1/chunks/sha256/<hex>` and `features.deltas`): an app (`lantern_app_entry`) says `has_chunks` with the `chunks_size` and `chunks_sha256` of its index, the
server names the index's address after the file's SHA-256, and the library's `chunk_index` callback gives
its bytes (put with `lantern_file_sink_set()`, read by pieces). `lantern_chunk_index_cut()` makes one from a file
read by pieces (lantern-cdc-1, the chunker chosen or given): cut it once per file and keep it, as the demo does at
start. `grant_seed` (32 bytes of an Ed25519 key) offers `peers`: the grant key in the handshake and the grants
for the files of the library (`grant_lifetime`, 1 to 900 seconds); `mirrors` (8 at most) of an app
are the other addresses of its bytes (§ 19.2). Since version 20 a homebrew package has them too: `lantern_homebrew_entry.package_extra` and `packages_extra` (one `lantern_package_extra` per package, in order) carry its `mirrors` and its index, because `lantern_package_entry` is passed in an array and stays frozen. The demo serves all of them, and a second server of the same files as the
mirror of its android app and of one homebrew.
Since version 18, `lantern_server_options.events` offers the events of § 18: the stream at `<base>/v1/events`
and the long poll of `changes?since=&wait=`, with `features.events` and the limits `heartbeat`, `event_streams`,
`wait_limit`, `events_kept` and `stream_lifetime` in the handshake. The events of the server's own families
(`request`, `pairing`, `save`, `shutdown`) are recorded by the server; the event `library` is the library's to
tell. A library that changes by itself gives its `observe` callback: the server hands it a
`lantern_library_observer` (and `NULL` when it is freed), and the app calls
`lantern_library_observer_changed()` with what changed (`lantern_library_change`: the family, the platform and the
title, or a homebrew's own ratings), from any thread but never from one of the server's own callbacks; an
app that has no observer to keep calls `lantern_server_library_changed()`. The server does not own a socket, so
the app's HTTP server does two things for events, as the C++ POSIX adapter does: a response that
`lantern_server_response_is_stream()` is stepped (`lantern_server_response_step()`, every few tens of
milliseconds, writing what it says until it gives false or the client leaves), and one that
`lantern_server_response_hold()` is a long poll to hold until `lantern_server_event_mark()` changes or its time is
up, then handed to `lantern_server_handle()` again with `resumed` and `waited_ms` set.
`lantern_server_shutdown()` ends the streams (`shutdown`) and frees the held requests before the server stops. The
events are kept in memory: an id of a previous run is a 410. The demo does all of this (a cheat set written
or deleted is a `library` event).
Since version 19, `lantern_server_options.sync` offers the sync data of § 20 for the scopes `sync.read` and `sync.write`:
the overview with the device's id, the collections `wishes` and `installed` read whole or after a revision, written with
the merge rule of § 20.4 (`If-Match`, the generation, the limit of items), erased by collection or whole, with `features.sync`
and `limits.sync_items` in the handshake and the event `sync` for the account's devices. It needs `accounts`. Where it is
kept is the app's `lantern_sync_store`: the library's own in memory (`lantern_sync_store_create_memory()`: it draws its
generations from the server's `lantern_random`, which outlives it), or `lantern_sync_callbacks` (an overview, a
collection read, items written with the collection's new revision, an erasure that gives the new generation, an account
forgotten) over the app's disk or database, each answering through a `lantern_sync_sink`. The server does the
protocol's work; the store keeps each account's items, deletions included. Deleting an account erases its sync data.
The demo serves it in memory with `--accounts`.
The other families come with the next versions of the API.

```c
lantern_library_callbacks callbacks = LANTERN_INIT(lantern_library_callbacks);
callbacks.platforms = my_platforms;   /* lantern_platform_sink_add(sink, "switch") */
callbacks.apps      = my_apps;        /* lantern_app_sink_add(sink, &entry), once per app */
callbacks.file      = my_file;        /* lantern_file_sink_set(sink, &info, &reader) */
lantern_library* library = NULL;
lantern_library_create(&callbacks, NULL, &library, &error);

lantern_server_options options = LANTERN_INIT(lantern_server_options);
options.uid  = "3d5c7e1a-0b2f-4c6d-9e8a-1f2b3c4d5e6f";  /* a UUID, which never changes */
options.name = "My shelf";
lantern_server* server = NULL;
lantern_server_create(&options, library, random, clock, NULL, &server, &error);

/* In the HTTP server, for each request */
lantern_server_request request = LANTERN_INIT(lantern_server_request);
/* …method, target ("/api/lantern/v1/apps?platform=switch", as sent), headers, body… */
lantern_server_response* response = NULL;
lantern_server_handle(server, &request, &response, &error);
/* lantern_server_response_status(), _header_count() and _header(), then _body()
 * or, for a package, lantern_server_response_file() and _read_file() piece by piece */
lantern_server_response_free(response);
```

- **The library** is yours: every callback is called per request, from
  whichever thread calls `lantern_server_handle()`, and answers with what is
  there now. The server filters, sorts and pages itself, so `apps()` may give
  every app. An app is a `lantern_app_entry` (§ 6.1: its `id`, platform, ids,
  type, version, name, size, format, `requires`, `includes`, SHA-256, `added`,
  and the `file_name` its package is read from; its `file` becomes
  `<base>/v1/files/<file_name>`). A file is its size, its SHA-256 and a reader
  (`read(user, offset, out, size, &read)`), so that a large file is never held
  whole; `release` is called when the answer that holds the file is freed.
  `file()` that puts nothing is a 404. A failing callback is a 500
  `internal` (§ 12), and a reader that fails in `lantern_server_response_read_file()`
  gives its status.
- **The HTTP server** is yours too. It gives the request target as sent (the
  server decodes it, and answers 400 for one it cannot read), the headers
  and, for a route that takes one, the body; it sends the status, the headers
  (`Content-Length` among them, always) and then the body or the file's
  bytes (not for HEAD), and adds `Date` and its own connection headers.
  `examples/demo_server.c` is one, in plain POSIX sockets.
- **Threads.** `lantern_server_handle()` may be called from several threads
  when the library's callbacks can be; nothing of the server changes while
  it serves. `random` and `clock` are borrowed, like the library, and outlive
  the server; a library serves one server (the base it gives its files).

### Accounts, tokens and pairing

An account store (`lantern_account_store`, passed as `options.accounts`) is
where the server keeps its accounts, the devices paired to them, the pairings
waiting for their user and the invitations. Without one the server is anonymous.
Two kinds:

- **The library's own, in memory**, behind a mutex:
  `lantern_account_store_create_memory()`; you set the accounts up with
  `lantern_account_store_add_account()` and, for a token that did not come by
  pairing, `lantern_account_store_add_token()` (a key binds it to a device,
  § 5.4); the server adds the devices and the pairings. All is lost with the
  store, which is for a demo, a test, or a server whose accounts are few and
  set up at start.
- **Your own database**, through `lantern_account_callbacks`: the accounts, the
  devices (by the SHA-256 of their token: the server never keeps a token), the
  pairings and, when you also give the administration callbacks (all of them or
  none), the invitations. Every callback puts what it finds in the sink it is
  given (`lantern_account_sink_add()`, `lantern_device_sink_add()`,
  `lantern_pairing_sink_add()`, `lantern_invitation_sink_add()`,
  `lantern_pairing_poll_sink_set()`): nothing found, nothing added; a callback
  that fails makes the request a 500. They are called from whichever thread calls
  `lantern_server_handle()`: the store must be safe for that, and
  `redeem_invitation()` and `poll_pairing()` atomic (L-5.5-2, L-5.2-15).

```c
lantern_account_store* accounts = NULL;
lantern_account_store_create_memory(NULL, &accounts, &error);
lantern_account_info mira = LANTERN_INIT(lantern_account_info);
mira.name = "mira"; mira.scopes = scopes; mira.scope_count = scope_count;
lantern_account_store_add_account(accounts, &mira, &error);

options.accounts     = accounts;   /* borrowed: it outlives the server */
options.require_auth = false;      /* true: a private server, a token on the library */
options.bound_only   = false;      /* true: only tokens bound to a device key */
```

The server answers `POST <base>/v1/pairing` and the polls itself, and checks the
signed requests (RFC 9421). The approval is the app's: its page, once the user is
signed in there, reads the code the user typed with
`lantern_server_waiting_pairing()` (the device, the scopes it asks for and, with
`lantern_waiting_pairing_get_bound()`, whether it has a key), shows the server's
short fingerprint beside it (`options.spki` says the key), and calls
`lantern_server_approve_pairing()` for an account (and the scopes it agrees to)
or `lantern_server_refuse_pairing()`. The token waits for the device's next poll.
The two functions answer `LANTERN_ABSENT` when nothing waits under that code.

`examples/demo_server.c` serves ten fictional apps, and with `--accounts` the
accounts of the C++ demo (mira, noor and a console's token);  ctest's `c_conformance`
starts it and runs the specification's conformance suite against it
(`tests/conformance/run_conformance.py`): the checks of Lantern Core must
pass, anonymously, with accounts and with a token on a private server. Every check
of what it serves passes, the journal's included.

## Draft 0.5

Each family maps onto the C++ client's, with the rules above:

- **Events (§ 18).** `lantern_client_events()` reads the stream through
  `lantern_event_callbacks` until the server ends it, a callback returns
  false, or the transport is cut: the transport's read timeout is what
  notices a silent stream, `lantern_client_event_silence_limit()` (twice the
  heartbeat). A `lantern_event_stream_state` keeps the last id, the server's
  `retry` and the failures in a row (`_reconnect_delay_ms()`); a 410 forgets
  the position. `lantern_client_wait_changes()` is the long poll. Each
  event's document is read with `lantern_read_<kind>_event()` and the schema
  rule (`LANTERN_ABSENT`: ignore it).
- **Grants, mirrors and peers (§ 19).** `lantern_client_grant()`, then
  `lantern_client_peer_holds()` and `_download_from_peer()` with the grant
  alone; `_download_from_mirror()` and `_download_with_mirrors()`, nothing
  of the server's sent, every byte checked by the server's document. A
  peer's own check is `lantern_verify_grant()`; a console that shares runs
  a `lantern_peer_gate` (synchronous, no networking of its own: the app's
  HTTP server asks it, then streams the file it names, and gives the slot
  back). Discovery finds peers with `lantern_discovery_options.peers` and
  `on_peer`.
- **Sync (§ 20).** Nothing before `lantern_client_set_sync_consent()`, which
  the app keeps per profile and server with `lantern_client_sync_generation()`;
  `installed` only with its own consent; a generation that changed turns
  sync off (`LANTERN_ERROR_REFUSED`). Items are written as
  `lantern_sync_item_input`, their values made with `lantern_write_wish()`
  and `lantern_write_installed()`, read back with `lantern_read_wish()` and
  `lantern_read_installed()`; `lantern_sync_merge_items()` is § 20.4's rule
  for an app that keeps a copy.
- **Encrypted saves (§ 9.4).** A `lantern_save_key` (generated, or from its
  recovery phrase or QR text; a secret, never sent), a header per backup
  (`lantern_make_save_header()`, kept to resume), then
  `lantern_encrypting_source_create()` as the upload source of
  `lantern_client_upload_resumable()` (`_describe()` fills the request's
  size, SHA-256 and `encryption`; the archive your read callback gives is read
  more than once and must be the same, byte for byte, each time, L-9.4-10: a
  chunk that seals to another tag fails with the category `integrity`, L-9.4-11), and `lantern_decrypting_sink_create()` as
  the download sink of `lantern_client_download_save()`: nothing is the
  archive until `lantern_decrypting_sink_finish()` succeeds.
- **Static libraries (§ 21).** `lantern_static_library_open()` over
  `lantern_static_files`, then its pages, titles, homebrew, cheats and
  files; `missing` and homebrew updates computed on the device
  (`lantern_app_list`, `lantern_homebrew_list`).

- **Differential updates (§ 22).** `lantern_client_chunk_index()` (by an
  app's or package's `chunks`) and `lantern_client_chunk_index_of()` (by the
  file's SHA-256) give a `lantern_chunk_index`, checked as L-22.3-1 asks
  (`LANTERN_ABSENT` for a schema or a chunker this version does not know);
  `lantern_client_download_with_seeds()` takes `lantern_seed`s (bytes of an
  older version, borrowed) and reads the other chunks as ranges from the
  `lantern_delta_options`' peers and mirrors, then the server, each chunk
  and the file checked; any failure empties the sink and reads the file
  whole (`lantern_delta_report.whole_file`). To resume an interrupted run,
  keep the bytes already written (a verified prefix) and pass them as one
  more seed: the chunks found there are not read again and are still
  checked (Annex B.4). `lantern_read_chunk_index()`
  reads one the app kept; `lantern_static_library_chunk_index()` and
  `lantern_static_library_download_with_seeds()` do it over files.
- **Writing a static library (§ 21).** `lantern_export_static_library()` reads
  a `lantern_library` (the one of a server's callbacks, no server needed) and
  writes `lantern.json` and `v1/` into a `lantern_static_sink`: the same files
  as the C++ library's `export_static_library()`, in the same order, with
  every package copied by its SHA-256 and checked again once copied, and
  `lantern.json` last. An export replaces an earlier one's files and nothing
  else of the folder, and never writes over a `lantern.json` of a newer
  schema. The app gives the time (`generated`: the core has no clock); the
  summary says how many documents, files and chunk indexes were written, and
  for which platforms. `examples/demo_server.c --export OUT` is a complete
  folder sink in plain POSIX.
- **Where an address leads (§ 21.3).** `lantern_find_library()`: the
  origin's server, else the address's static library
  (`lantern_found_library`).
- **Canonical JSON (§ 2.3).** `lantern_canonical_json()` is RFC 8785's since
  draft 0.7 (before, keys were sorted by their UTF-8 bytes and numbers kept
  as written); `lantern_canonical_number()` writes one number.
- **The upload's HEAD.** `lantern_client_upload_head()` gives its offset,
  length and `Lantern-Chunk-Size`; the resumable upload uses the last when
  the app kept the upload's address alone.

- **Variants and packages a device cannot use (§ 6.1, § 6.2, § 6.3).** An
  app carries `format`, `requires` (`lantern_app_get_requires_*`) and
  `includes` (`lantern_app_get_includes_*`). `lantern_apps_query.format`
  keeps one format; `lantern_missing_request.formats` and `.satisfies` say
  what the device reads and provides (NULL: not sent; not NULL with a count
  of 0: an empty array, which leaves out every app).
  `lantern_app_install_decision()` says whether to install an app (and why
  not: its format or a token it lacks, an update an installed app already
  `lantern_app_included()`), `lantern_prefer_variant()` picks among variants
  of one version (Annex B.15). `lantern_static_library_missing()` applies the
  same filters and the versions an installed app includes.
- **Placed packages (Annex A.1, since version 21).** A `nup` is a package a
  launcher runs from the SD card: a client places it and never installs it,
  and its app says `requires` `sd-launcher`. `lantern_nup_files_create()`
  says where to write one and in which parts (`/Games/<name>
  [<app_id>][v<version_code>].nup`, and on FAT32 parts of
  `LANTERN_NUP_PART` bytes at most, `.nup.001`, `.nup.002`; L-A.1-2,
  L-A.1-4), read with `lantern_nup_files_get_count()`, `_get_path_at()` and
  `_get_size_at()`. The file is written as `<path>.part` and renamed once its
  SHA-256 is checked (L-A.1-3).

Version 7 of the API (draft 0.9) only added to version 6: the variant
functions above (`lantern_app_install_decision()`, `lantern_app_included()`,
`lantern_prefer_variant()`, `lantern_install_decision_*`, `lantern_install`)
and members appended at the end of `lantern_apps_query` (`format`) and
`lantern_missing_request` (`formats`, `formats_count`, `satisfies`,
`satisfies_count`); a program built for version 6 sends neither, as before
(`abi/lantern.abi` shows each).

Version 6 of the API (draft 0.7) only added to version 5: `LANTERN_FAMILY_DELTAS`
(15), `lantern_upload_head`, the differential-update and library-discovery
functions and structs above, and `lantern_canonical_number()`; no existing
struct changed (`abi/lantern.abi` shows each).

Version 2 of the API only added to version 1: functions, the families
`LANTERN_FAMILY_EVENTS` to `_ENCRYPTED_SAVES`, `LANTERN_CODE_PRECONDITION_FAILED`
(20: the C++ library put it among its codes, the C API's values do not
move), and members appended to `lantern_save_info`, `lantern_upload_request`
and `lantern_discovery_options` (`abi/lantern.abi` shows each).

## An example

`examples/read_library.c`, built with the tests, in full: the server's
name, every page of its library by its cursor, and its first app,
downloaded and checked.

```c
/* Reads a Lantern server's library, page by page, and downloads its first
 * app, checked, over libcurl: c/README.md's example.
 *   read_library https://shelf.example.org [TOKEN SEED_HEX] */
#include <lantern/lantern.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static lantern_status write_file(void* user, const uint8_t* bytes, size_t size)
{
    return fwrite(bytes, 1, size, (FILE*)user) == size ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

/* The server sends the file from its start again */
static lantern_status restart_file(void* user)
{
    return fseek((FILE*)user, 0, SEEK_SET) == 0 ? LANTERN_OK : LANTERN_ERROR_STORAGE;
}

static int report(const char* what, const lantern_error* error)
{
    fprintf(stderr, "%s: %s (%s, HTTP %u, %s)\n", what, error->detail, lantern_status_name(error->status),
        (unsigned)error->http_status, error->code_text);
    return EXIT_FAILURE;
}

static bool seed_of(const char* hex, uint8_t seed[32])
{
    return lantern_digest_from_hex(hex, seed); /* 64 lower-case hex digits, as a digest */
}

int main(int argc, char** argv)
{
    if (argc != 2 && argc != 4)
    {
        fprintf(stderr, "usage: %s ORIGIN [TOKEN SEED_HEX]\n", argv[0]);
        return EXIT_FAILURE;
    }
    if (lantern_version() < LANTERN_C_API_VERSION)
    {
        fprintf(stderr, "liblantern_c is older than its header\n");
        return EXIT_FAILURE;
    }
    lantern_error error          = LANTERN_INIT(lantern_error);
    lantern_trust* trust         = NULL;
    lantern_transport* transport = NULL;
    lantern_random* random       = NULL;
    lantern_client* client       = NULL;
    lantern_handshake* server    = NULL;
    lantern_apps_page* first     = NULL;
    int status                   = EXIT_FAILURE;

    /* libcurl's TLS, the server's key checked by the trust (SPEC.md 5.3) */
    lantern_curl_options options = LANTERN_INIT(lantern_curl_options);
    if (lantern_trust_create(NULL, &trust, &error) != LANTERN_OK
        || lantern_curl_global_init(&error) != LANTERN_OK)
        goto done;
    options.trust = trust;
    if (lantern_transport_create_curl(&options, NULL, &transport, &error) != LANTERN_OK
        || lantern_random_create_system(NULL, &random, &error) != LANTERN_OK)
        goto done;

    lantern_client_config config = LANTERN_INIT(lantern_client_config);
    config.origin                = argv[1];
    config.user_agent            = "ReadLibrary/1.0";
    config.platform              = "switch";
    config.transport             = transport;
    config.random                = random;
    config.trust                 = trust;
    if (lantern_client_create(&config, &client, &error) != LANTERN_OK)
        goto done;
    if (argc == 4)
    {
        /* A token bound to a device key (SPEC.md 5.4): every request is signed */
        uint8_t seed[32];
        lantern_device_key* key = NULL;
        if (!seed_of(argv[3], seed) || lantern_device_key_from_seed(seed, NULL, &key, &error) != LANTERN_OK)
            goto done;
        const lantern_status set = lantern_client_set_credentials(client, argv[2], key, &error);
        lantern_device_key_free(key); /* the client keeps a copy */
        if (set != LANTERN_OK)
            goto done;
    }

    const lantern_status shake = lantern_client_handshake(client, &server, &error);
    if (shake == LANTERN_ABSENT)
    {
        fprintf(stderr, "a server of a newer protocol: update the app\n");
        goto done;
    }
    if (shake != LANTERN_OK)
        goto done;
    printf("%s\n", lantern_handshake_get_name(server).data);

    /* Every page, by its cursor; the first page is kept for its first app */
    char cursor[512] = "";
    do
    {
        lantern_apps_query query = LANTERN_INIT(lantern_apps_query);
        query.cursor             = cursor;
        lantern_apps_page* page  = NULL;
        if (lantern_client_apps(client, &query, &page, &error) != LANTERN_OK)
            goto done;
        for (size_t i = 0; i < lantern_apps_page_get_items_count(page); ++i)
        {
            const lantern_app* app = lantern_apps_page_get_items_at(page, i);
            printf("  %s (%s)\n", lantern_app_get_name(app).data, lantern_app_get_app_id(app).data);
        }
        snprintf(cursor, sizeof(cursor), "%s", lantern_apps_page_get_next(page).data);
        if (first == NULL)
            first = page;
        else
            lantern_apps_page_free(page);
    } while (cursor[0] != '\0');

    const lantern_app* app = lantern_apps_page_get_items_at(first, 0);
    if (app == NULL)
    {
        status = EXIT_SUCCESS;
        goto done;
    }
    /* The file, its size and SHA-256 as the listing gave them */
    lantern_download_target target = LANTERN_INIT(lantern_download_target);
    target.url                     = lantern_app_get_file(app).data;
    lantern_app_get_size(app, &target.size);
    lantern_app_get_sha256(app, target.sha256);
    FILE* file = fopen("first-app.part", "wb");
    if (file == NULL)
        goto done;
    lantern_download_callbacks callbacks = LANTERN_INIT(lantern_download_callbacks);
    callbacks.user                       = file;
    callbacks.write                      = write_file;
    callbacks.restart                    = restart_file;
    lantern_download_sink* sink          = NULL;
    lantern_download_state* state        = NULL;
    lantern_status got                   = lantern_download_sink_create(&callbacks, NULL, &sink, &error);
    if (got == LANTERN_OK)
        got = lantern_download_state_create(NULL, &state, &error);
    if (got == LANTERN_OK)
        got = lantern_client_download(client, &target, state, sink, &error);
    lantern_download_sink_free(sink);
    lantern_download_state_free(state);
    fclose(file);
    /* Only now, with the SHA-256 checked, is the file the app's */
    if (got == LANTERN_OK && rename("first-app.part", "first-app.bin") == 0)
        status = EXIT_SUCCESS;

done:
    if (status != EXIT_SUCCESS && error.status != LANTERN_OK)
        report("lantern", &error);
    lantern_apps_page_free(first);
    lantern_handshake_free(server);
    lantern_client_free(client);
    lantern_transport_free(transport);
    lantern_random_free(random);
    lantern_trust_free(trust);
    return status;
}
```

Pairing, in short (`lantern_client_start_pairing()`, then
`lantern_client_poll_pairing()` every `lantern_pairing_get_wait()` seconds
until `LANTERN_POLL_PAIRED`, the token and the device key then kept through
the app's `lantern_credential_store`, and `lantern_client_sign_in()` on the
next start), and every other call, are in `tests/integration/`, against
the reference server.

## Tests

- **Unit** (`tests/unit/`, C11, a small harness of their own): every family
  of functions, against a scripted server of callbacks serving the
  specification's examples; the `schema` rule for every document reader
  (absent, newer, an unknown member); `spec/vectors` (signatures byte for
  byte, refused requests with their codes, SPKI fingerprints, paths, and
  draft 0.5's grants, sync-merge, static-layout and encrypted-saves, and
  draft 0.7's canonical-json and chunks, draft 0.9's app-requires) written
  as a C header by `tests/support/vectors.py`; an allocator that counts,
  back to zero; structs of an older header. Linked once against the shared
  library (what it exports is enough) and once against the static one.
- **Integration** (`tests/integration/`): the C API against the
  specification's reference server on loopback, started by
  `cpp/tests/integration/run_server.py`, through a transport of callbacks:
  pairing approved by an admin, signed requests and the clock's
  correction, invitations, saves whole and resumable, cheat sets, requests,
  downloads cut and resumed, homebrew, discovery; and draft 0.5's events and
  long polling, a grant and the reference peer's file, a mirror, the peer's
  discovery, sync, an encrypted backup sent resumably and opened back, an
  account deleted, and the library as a static library over HTTP and from
  its folder; and draft 0.7's differential update of the reference library
  (an older package as the seed, the ranges read from the server) and the
  library found at an address; and draft 0.9's variants of one game (the
  format filter, `formats` and `satisfies`, the install decision) against
  the same server and the library as files.
- **The server** (`tests/unit/server_tests.c`): the handshake, the apps and
  their files over a library of callbacks (whole, a range, HEAD, unknown), errors as
  problems, CORS, a failing library and reader, a misuse, and nothing left
  live or released twice; and **the conformance suite** of the specification
  (`spec/conformance/run.py`) against `examples/demo_server.c`, which must
  reach Lantern Core (`tests/conformance/run_conformance.py`, ctest's
  `c_conformance`).
- **The static library's generator** (`tests/unit/static_export_tests.c`): a
  library written into a sink of memory, and again over itself, what is
  never written over (a `v1/` no export wrote, a `lantern.json` of a newer
  schema), a package that is missing or lies about its bytes, a failing
  sink, a misuse; and the specification's `run.py --static` over the demo's
  folder (`examples/demo_server.c --export`, in pages of 100 and of 2, a
  second export over the first giving the same files), which must reach
  Lantern Static (ctest's `c_static_export`).
- **The header** compiled alone as C11, C17 and C++23 with every warning,
  and **the ABI** (`tools/abi_dump.py --check`, with the library's exports;
  `tools/abi_compare.py` against the base's build).
- **The bindings**: the Kotlin file compiled and its JVM tests run through
  the JNI library, the Swift package's tests on macOS, the XCFramework built.
- **Fuzzing** (`tests/fuzz/`, libFuzzer, the `fuzz` preset): one target,
  `lantern_c_fuzz_readers`, gives the C functions that read bytes they did
  not write (a digest field, an invitation link, a date, discovery and peer
  datagrams, the six events, a chunk index, a sync time, a wish and an
  installed record) any input; what is read is freed and a chunk index adds
  up. Seeds in `tests/fuzz/corpus/readers`; the `fuzz` job of `c.yml` runs it
  for three minutes. The C++ library's own targets are `cpp/tests/fuzz`.
- ASan and UBSan builds (`asan`, `ubsan` presets), and clang-tidy with
  `.clang-tidy` (`cpp/.clang-tidy`'s checks, the C ABI's arrays aside).

## Not there yet

- What the C++ library leaves for later (DNS-SD, Annex B's retries).
- The server's other slices: a durable event log and a durable sync store (both are in memory); the `chunks` and `mirrors` of homebrew packages; a port's `one_of` data groups.
  Until they are there, `lantern_server_*` offers the families listed above, not these.
- The Swift and Kotlin bindings are examples, not packages: an app copies
  the pattern, or a later binding builds on it.

## Layout

| Path | What |
|---|---|
| `include/lantern/lantern.h` | The API; it includes `lantern_documents.h`, generated |
| `src/` | The library, C++ over `cpp/`; `src/generated/` from `tools/gen_c.py` |
| `abi/lantern.abi` | The ABI as kept, from `tools/abi_dump.py` |
| `examples/` | The example above, and `demo_server.c`, the server over a library of callbacks, which also writes it as a static library (`--export`) |
| `tests/` | Unit, integration and conformance tests, in C (and the Python that runs the suite), and the fuzz target |
| `bindings/swift`, `bindings/kotlin` | The bindings' examples (handshake, a page of apps), tested in CI |
| `tools/abi_compare.py`, `tools/xcframework.sh` | The binary-interface check against the base; the XCFramework's build |
