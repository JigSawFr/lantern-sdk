#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT
"""Generates the Dart library's models from the specification's JSON Schemas.

    python3 tools/generate.py           # writes lib/src/generated/
    python3 tools/generate.py --check   # exits 1 when what is committed is stale

It reads spec/schemas/v1/*.json (the submodule at the repository's root) and
writes, under lib/src/generated/:

- models.dart: a class per object of the schemas, each with `fromJson` (which
  keeps the fields it does not know, in `extra`) and `toJson`, and the
  vocabularies the schemas enumerate (genres, scopes, error codes…);
- schemas.dart: the schemas themselves, as text the library embeds.

The graph of models (names, nesting, which fields are required) is the Python
generator's (python/tools/generate.py): the libraries agree on it. Only the
types written are Dart's. Standard library only.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
ROOT = PACKAGE.parent
SCHEMAS = ROOT / "spec" / "schemas" / "v1"
OUT = PACKAGE / "lib" / "src" / "generated"

_spec = importlib.util.spec_from_file_location("lantern_python_generate", ROOT / "python" / "tools" / "generate.py")
assert _spec is not None and _spec.loader is not None
py = importlib.util.module_from_spec(_spec)
sys.modules["lantern_python_generate"] = py
_spec.loader.exec_module(py)

# Words a field cannot be called in Dart (reserved words, and what every object has).
RESERVED = {
    "assert", "break", "case", "catch", "class", "const", "continue", "default", "do", "else", "enum", "extends",
    "false", "final", "finally", "for", "if", "in", "is", "new", "null", "rethrow", "return", "super", "switch",
    "this", "throw", "true", "try", "var", "void", "while", "with", "hashCode", "runtimeType", "toString",
    "noSuchMethod", "toJson", "extra", "nulls",
}  # fmt: skip

ANY = "Object?"
OBJECT = "Map<String, Object?>"


def w(t: Any, v: str) -> str:
    """The expression that writes `v`, a value of type `t`, as JSON."""
    return t.writer.replace("@V@", v)


def nullable(f: Any) -> bool:
    """A field whose value may be `null`."""
    return str(f.type.annotation).endswith("?")


def camel(key: str) -> str:
    """`device_id` as `deviceId`; a word Dart reserves gets an underscore at its end."""
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", key) if p]
    name = parts[0][:1].lower() + parts[0][1:] if parts else "field"
    name += "".join(p[:1].upper() + p[1:] for p in parts[1:])
    if name[0].isdigit():
        name = "n" + name
    return name + "_" if name in RESERVED else name


def upper_to_camel(name: str) -> str:
    """`ERROR_CODES` as `errorCodes`."""
    head, *tail = name.lower().split("_")
    return head + "".join(p.capitalize() for p in tail)


def quote(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("$", "\\$") + "'"


def comment(text: str, indent: str = "") -> list[str]:
    text = re.sub(r"([<>\[\]])", r"\\\1", text.replace("\n", " "))
    return [f"{indent}/// {text}"]


class DartGenerator(py.Generator):  # type: ignore[misc]
    """The Python generator's graph of models, with Dart types."""

    def __init__(self, folder: Path) -> None:
        super().__init__(folder)
        self.depth = 0
        self.required_file = ""
        self.required_group = ""

    def fresh(self) -> str:
        self.depth += 1
        return f"e{self.depth}"

    def type_of(self, node: Any, where: str) -> Any:
        """A Type: `annotation` the Dart type, `reader` a `(Object?, String) => T`, `writer` an expression."""
        T = py.Type
        if not isinstance(node, dict):
            return T(ANY, "asAny", "@V@")
        if "$ref" in node:
            target, schema = self.ref(node["$ref"])
            if target == "common#required_data":
                return self.required_data()
            if self.is_model(schema):
                return self.model_type(self.model(target, schema))
            return self.type_of(schema, target)
        if "allOf" in node:
            for part in node["allOf"]:
                if isinstance(part, dict) and "$ref" in part:
                    return self.type_of(part, where)
        if "oneOf" in node:
            options = node["oneOf"]
            rest = [o for o in options if o != {"type": "null"}]
            if len(rest) < len(options) and len(rest) == 1:
                inner = self.type_of(rest[0], where)
                name = self.fresh()
                return T(
                    f"{inner.annotation}?",
                    f"(v, w) => asNullable<{inner.annotation}>(v, w, {inner.reader})",
                    "switch (@V@) { final " + name + "? => " + w(inner, name) + ", _ => null }",
                )
            return T(ANY, "asAny", "@V@")
        if "const" in node:
            return self.scalar(type(node["const"]).__name__)
        if "enum" in node and all(isinstance(e, str) for e in node["enum"]):
            return self.scalar("str")
        kind = node.get("type")
        if kind == "string":
            return self.scalar("str")
        if kind == "integer":
            return self.scalar("int")
        if kind == "boolean":
            return self.scalar("bool")
        if kind == "array":
            item = self.type_of(node.get("items"), where + "[]")
            name = self.fresh()
            return T(
                f"List<{item.annotation}>",
                f"(v, w) => asList<{item.annotation}>(v, w, {item.reader})",
                "[for (final " + name + " in @V@) " + w(item, name) + "]",
            )
        if kind == "object" and isinstance(node.get("additionalProperties"), dict):
            value = self.type_of(node["additionalProperties"], where + "{}")
            name = self.fresh()
            return T(
                f"Map<String, {value.annotation}>",
                f"(v, w) => asMap<{value.annotation}>(v, w, {value.reader})",
                "{for (final " + name + " in @V@.entries) " + name + ".key: " + w(value, name + ".value") + "}",
            )
        if self.is_model(node):
            return self.model_type(self.model(where, node))
        if kind == "object":
            return T(OBJECT, "asObject", "@V@")
        return T(ANY, "asAny", "@V@")

    def scalar(self, name: str) -> Any:
        dart = {"str": "String", "int": "int", "bool": "bool", "float": "double"}.get(name)
        if dart is None:
            return py.Type(ANY, "asAny", "@V@")
        return py.Type(dart, f"as{dart[:1].upper()}{dart[1:]}", "@V@")

    def model_type(self, name: str) -> Any:
        return py.Type(name, f"{name}.fromJson", "@V@.toJson()")

    def required_data(self) -> Any:
        node = self.common["required_data"]["oneOf"]
        file_model = self.type_of(node[0], "common#required_data").annotation
        group = self.model("common#required_data", node[1])
        if "RequiredData" not in self.unions:
            self.unions.append("RequiredData")
        self.required_file = file_model
        self.required_group = group
        return py.Type("RequiredData", "RequiredData.fromJson", "@V@.toJson()")

    # Output.

    def dart(self) -> str:
        out = [
            "// Generated by tools/generate.py from spec/schemas/v1: do not edit.",
            "// dart format off",
            "// ignore_for_file: public_member_api_docs, lines_longer_than_80_chars",
            "",
            "/// Lantern's documents, as typed classes generated from the specification's JSON",
            "/// Schemas (`spec/schemas/v1`). Each keeps the fields it does not know in",
            "/// `extra`, and writes them back (SPEC.md § 3.2).",
            "library;",
            "",
            "import '../json.dart';",
            "import '../vocabulary.dart' as vocabulary;",
            "",
        ]
        for const, path in py.VOCABULARIES.items():
            values = self.vocabulary(path)
            out += comment(path[2])
            out.append(f"const List<String> {upper_to_camel(const)} = <String>[")
            out += [f"  {quote(v)}," for v in values]
            out += ["];", ""]
        out += [
            "final Set<String> _genreWords = genres.toSet();",
            "",
            "/// A file the user supplies, or a group of alternatives (`one_of`) (SPEC.md § 8.6).",
            "sealed class RequiredData {",
            "  const RequiredData();",
            "",
            "  /// A group when `one_of` is there, a file otherwise.",
            "  factory RequiredData.fromJson(Object? data, [String where = 'RequiredData']) {",
            "    final o = asObject(data, where);",
            f"    return o.containsKey('one_of') ? {self.required_group}.fromJson(o, where) : {self.required_file}.fromJson(o, where);",
            "  }",
            "",
            "  Map<String, Object?> toJson();",
            "}",
            "",
        ]
        for model in self.models.values():
            out += self.model_dart(model)
        out += [
            "/// Reads a document of `spec/schemas/v1` by its file's name (without `.json`) into its class and writes",
            "/// it back as JSON; `null` when no document has that name. What it writes keeps every field it did not know.",
            "///",
            "/// Throws a [FormatException] when the document does not have the shape of its schema.",
            "Map<String, Object?>? roundTrip(String document, Object? value) {",
            "  switch (document) {",
        ]
        for doc, model in self.documents.items():
            out.append(f"    case {quote(doc)}:")
            out.append(f"      return {model}.fromJson(value).toJson();")
        out += ["    default:", "      return null;", "  }", "}", ""]
        return "\n".join(out)

    def model_dart(self, model: Any) -> list[str]:
        doc = (model.doc.split(". ")[0].rstrip(".") if model.doc else model.name).replace("\n", " ")
        where = model.where.replace("common#", "common.json#/$defs/")
        union = " implements RequiredData" if model.name in (self.required_file, self.required_group) else ""
        out = comment(f"{doc}.") + [
            "///",
            f"/// From `{where}`.",
            f"final class {model.name}{union} {{",
        ]
        nullables = [f for f in model.fields if not f.required and nullable(f)]
        # The constructor
        params = []
        for f in model.fields:
            name = camel(f.attr.rstrip("_") if f.attr.endswith("_") else f.attr)
            params.append((f, name))
            out.append(f"  final {f.type.annotation if f.required or nullable(f) else f.type.annotation + '?'} {name};")
        out.append("  /// The fields this version does not know, kept (SPEC.md § 3.2).")
        out.append("  final Map<String, Object?> extra;")
        if nullables:
            out += [
                "  /// The optional fields that came as `null`, so that `toJson` writes them as they came.",
                "  final Set<String> nulls;",
            ]
        out += ["", f"  const {model.name}({{"]
        for f, name in params:
            out.append(f"    {'required ' if f.required else ''}this.{name},")
        out.append("    this.extra = const <String, Object?>{},")
        if nullables:
            out.append("    this.nulls = const <String>{},")
        out += ["  });", ""]
        keys = ", ".join(quote(f.key) for f in model.fields)
        out += [f"  static const Set<String> keys = <String>{{{keys}}};", ""]
        # fromJson
        out += [f"  factory {model.name}.fromJson(Object? data, [String where = {quote(model.name)}]) {{", "    final o = asObject(data, where);", f"    return {model.name}("]
        for f, name in params:
            fn = "req" if f.required else "opt"
            out.append(f"      {name}: {fn}<{f.type.annotation}>(o, {quote(f.key)}, where, {f.type.reader}),")
        out.append("      extra: extras(o, keys),")
        if nullables:
            names = ", ".join(quote(f.key) for f in nullables)
            out.append(f"      nulls: nullKeys(o, <String>[{names}]),")
        out += ["    );", "  }", ""]
        # toJson
        out += ["  @override" if union else "  /// The document as JSON, with the fields it did not know.", "  Map<String, Object?> toJson() {", "    final out = <String, Object?>{};"]
        for i, (f, name) in enumerate(params):
            local = f"f{i}"
            value = w(f.type, local)
            out.append(f"    final {local} = {name};")
            if f.required:
                out.append(f"    out[{quote(f.key)}] = {value};")
            elif nullable(f):
                out += [
                    f"    if ({local} != null || nulls.contains({quote(f.key)})) {{",
                    f"      out[{quote(f.key)}] = {value};",
                    "    }",
                ]
            else:
                out += [f"    if ({local} != null) {{", f"      out[{quote(f.key)}] = {value};", "    }"]
        out += ["    out.addAll(extra);", "    return out;", "  }"]
        for (cls, key), (name, vocab, default, section, why) in py.EFFECTIVE.items():
            if cls == model.name:
                field = next(f for f in model.fields if f.key == key)
                optional = not field.required or nullable(field)
                out += [
                    "",
                    f"  /// `{key}` as a reader reads it (SPEC.md § {section}): {why}.",
                    f"  String get {camel(name)} {{",
                    f"    final v = {camel(key)};",
                    f"    return {'v != null && ' if optional else ''}vocabulary.{vocab.lower()}.contains(v) ? v : {default.replace(chr(34), chr(39))};",
                    "  }",
                ]
        if (model.name, "genres") in py.GENRE_FIELDS:
            out += [
                "",
                "  /// `genres` as a reader reads them (SPEC.md § 7.1): one it does not know is other.",
                "  List<String> get effectiveGenres => <String>{",
                "    for (final g in genres ?? const <String>[]) _genreWords.contains(g) ? g : 'other',",
                "  }.toList();",
            ]
        out += ["}", ""]
        return out

    def schemas_dart(self, folder: Path) -> str:
        out = [
            "// Generated by tools/generate.py from spec/schemas/v1: do not edit.",
            "// dart format off",
            "// ignore_for_file: public_member_api_docs",
            "",
            "/// The specification's JSON Schemas, embedded.",
            "library;",
            "",
            "/// Each schema of `spec/schemas/v1`: its file's name (without `.json`) and its text.",
            "const Map<String, String> schemas = <String, String>{",
        ]
        for path in sorted(folder.glob("*.json")):
            text = path.read_text(encoding="utf-8")
            if "'''" in text:
                raise SystemExit(f"generate: {path.name} holds ''' (cannot be embedded)")
            out.append(f"  {quote(path.stem)}: r'''{text}''',")
        out += ["};", ""]
        return "\n".join(out)


def generated(folder: Path) -> dict[str, str]:
    gen = DartGenerator(folder)
    gen.run()
    return {
        "generated.dart": "// Generated by tools/generate.py from the specification's schemas: do not edit.\n"
        "// dart format off\n\nexport 'models.dart';\nexport 'schemas.dart';\n",
        "models.dart": gen.dart(),
        "schemas.dart": gen.schemas_dart(folder),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="exit 1 when the committed files are stale")
    parser.add_argument("--schemas", type=Path, default=SCHEMAS)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args(argv)
    if not (args.schemas / "common.json").exists():
        print(f"generate: no schemas in {args.schemas} (git submodule update --init)", file=sys.stderr)
        return 2
    files = generated(args.schemas)
    stale = []
    for rel, content in files.items():
        path = args.out / rel
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            stale.append(rel)
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8", newline="\n")
    known = set(files)
    for p in sorted(args.out.rglob("*")) if args.out.exists() else []:
        rel = str(p.relative_to(args.out)).replace("\\", "/")
        if p.is_file() and rel not in known:
            stale.append(rel)
            if not args.check:
                p.unlink()
    if args.check:
        for rel in stale:
            print(f"generate: {rel} is stale: run python3 tools/generate.py", file=sys.stderr)
        return 1 if stale else 0
    print(f"generate: {len(files)} files, {len(stale)} written or removed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
