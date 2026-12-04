<!-- SPDX-License-Identifier: MIT -->
# Third-party notices

The Go library's source is MIT. It depends on modules outside the standard library, fetched by
the Go toolchain and not copied into this repository:

| Module | Used for | Licence |
|---|---|---|
| `golang.org/x/crypto` | XChaCha20-Poly1305, the AEAD of encrypted saves (SPEC.md § 9.4) | BSD-3-Clause, Copyright 2009 The Go Authors |
| `github.com/klauspost/compress` | the `zstd` content coding of responses (SPEC.md § 2.1, RFC 8878) | BSD-3-Clause, Copyright 2012 The Go Authors, 2019 Klaus Post and others |
| `github.com/andybalholm/brotli` | the `br` content coding of responses (SPEC.md § 2.1, RFC 7932) | MIT, Copyright 2017 Andy Balholm (a port of Google's Brotli, MIT) |
| `golang.org/x/sys` | what `x/crypto` itself needs (CPU feature detection) | BSD-3-Clause, Copyright 2009 The Go Authors |

Their licence text is in each module (`LICENSE`), and in the Go module cache next to the sources.
A program that builds on this library should carry it with its own notices.
