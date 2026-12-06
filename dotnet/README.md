# Lantern for C#

[Lantern](https://lantern.boreale.dev/?utm_source=github&utm_medium=readme) on .NET: the documents of the protocol as typed values, and (being built, a family at a time) a client and a server that mounts on ASP.NET Core.

> [!NOTE]
> **A skeleton, not a client yet.** What is there is what every other part builds on: the limits of SPEC.md § 13 and a JSON reader that keeps to them, canonical JSON (RFC 8785) and the digests (`Repr-Digest`), tested against the specification's vectors. The documents generated from the specification's JSON Schemas, the client and the server come next, one slice each; the README's table will say which family C# has once it has one.

```sh
dotnet add package Lantern.Protocol
```

Not published yet: a release is one version for every language, made once all of them are complete ([RELEASING.md](../RELEASING.md)).

.NET 10 or later (the LTS). No dependency beyond the base class library.

## What is there

| Type | What it does |
|---|---|
| `Lantern.Limits` | The limits of SPEC.md § 13 (depth, strings, pages, manifests…) |
| `Lantern.LanternJson` | `Load` reads a JSON document within those limits: UTF-8, 16 deep at most, I-JSON (no integer beyond 2^53 - 1, no member name twice, no lone surrogate), strings within their bounds; a `DocumentException` otherwise |
| `Lantern.Canonical` | The canonical JSON of a value (`Serialize`), and a number as ECMAScript writes it (`Number`) |
| `Lantern.Digests` | SHA-256 (`Sha256Hex`, `Sha256` for a stream), and the `Repr-Digest` / `Content-Digest` field (`FormatDigest`, `ParseDigest`, `DigestSha256`) |
| `Lantern.Text` | What a client shows of a server's text: `Clip` to a number of UTF-8 bytes, `Printable` without control characters |

```csharp
using System.Text;
using Lantern;

var document = LanternJson.Load(Encoding.UTF8.GetBytes("""{ "title_id": "0100ABCD00010000", "platform": "switch" }"""));
byte[] canonical = Canonical.Serialize(document);        // {"platform":"switch","title_id":"0100ABCD00010000"}
string sha256 = Digests.Sha256Hex(canonical);
string field = Digests.FormatDigest(sha256);              // sha-256=:…:
```

## Building

```sh
git submodule update --init   # the specification, for its vectors
cd dotnet
dotnet test
```

Warnings are errors, `dotnet format` is checked, and NuGet packages are restored from their lock files (`packages.lock.json`): a dependency is changed by restoring again (`dotnet restore --force-evaluate`) and committing the new lock file.

MIT.
