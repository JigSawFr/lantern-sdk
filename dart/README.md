# lantern_protocol (Dart)

The Dart library of the [Lantern protocol](https://lantern.boreale.dev/), the
open protocol between console homebrews and the library servers people run at
home. Pure Dart: it runs on the Dart VM, in Flutter (Android, iOS, desktop, web)
and, for what does not touch the network, anywhere Dart compiles. Draft 0.11,
nothing released yet. The plan is in the workbench; this README says what is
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

Nothing else is there yet: the core (canonical JSON, digests, the `schema` rule,
profiles), the client, the server toolkit and the static libraries follow, in
slices (`plans/lantern/sdk-dart.md` of the workbench).

## Working on it

```sh
git submodule update --init          # the specification
cd dart
dart pub get
python3 tools/generate.py            # the classes, after the specification moved
dart format . && dart analyze --fatal-infos && dart test
```

Dart 3.10 or newer. No runtime dependency; `lints` and `test` for development.

## Licence

MIT, like the rest of the SDK.
