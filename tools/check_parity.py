#!/usr/bin/env python3
"""Requirements (SPEC.md `[L-n-m]`) by library: which tests cite which.

The specification numbers every requirement `L-<section>-<n>`. A library's
tests cite the ones they exercise (in a name or a comment). This prints the
table requirement × library and checks three things:

- every `L-` a test cites exists in SPEC.md (a typo or a removed requirement
  cites nothing);
- no library cites fewer requirements than `tools/parity-baseline.json` says
  (the baseline only goes up: a test that stops citing one is a regression);
- the baseline holds nothing that SPEC.md no longer has.

  tools/check_parity.py            check (CI)
  tools/check_parity.py --table    print the table (Markdown) after the check
  tools/check_parity.py --update   raise the baseline to what the tests cite now

Needs the `spec/` submodule (git submodule update --init spec).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec" / "SPEC.md"
BASELINE = Path(__file__).resolve().parent / "parity-baseline.json"
ID = re.compile(r"\bL-\d+(?:\.\d+)*-\d+\b")
#: Where each library's tests live, and the file suffixes that hold them.
LIBRARIES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "C": (("c/tests",), (".c", ".cpp", ".h", ".py")),
    "C++": (("cpp/tests",), (".cpp", ".h", ".hpp", ".py")),
    "Python": (("python/tests",), (".py",)),
    "TypeScript": (("typescript/test",), (".ts", ".mjs", ".js")),
    "Go": (("go",), ("_test.go",)),
    "Rust": (("rust/tests", "rust/src"), (".rs",)),
    "Dart": (("dart/test",), (".dart",)),
    "C#": (("dotnet/tests",), (".cs",)),
}
SKIP = {"node_modules", "target", "bin", "obj", ".dart_tool", "build", "third_party"}


def spec_ids() -> set[str]:
    return set(ID.findall(SPEC.read_text(encoding="utf-8")))


def cited(lib: str) -> set[str]:
    dirs, suffixes = LIBRARIES[lib]
    found: set[str] = set()
    for d in dirs:
        base = ROOT / d
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or not path.name.endswith(suffixes):
                continue
            if SKIP.intersection(path.relative_to(ROOT).parts):
                continue
            # Rust's src holds the code too: only a test module counts there.
            if d == "rust/src" and "#[cfg(test)]" not in (text := path.read_text(encoding="utf-8", errors="replace")):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            found.update(ID.findall(text))
    return found


def key(i: str) -> tuple:
    return tuple(int(p) for p in re.split(r"[-.]", i[2:]))


def main(argv: list[str]) -> int:
    if not SPEC.exists():
        print("spec/SPEC.md is missing: git submodule update --init spec", file=sys.stderr)
        return 2
    known = spec_ids()
    now = {lib: cited(lib) for lib in LIBRARIES}
    errors: list[str] = []
    for lib, ids in now.items():
        for i in sorted(ids - known, key=key):
            errors.append(f"{lib}: cites {i}, which SPEC.md does not have")
    base = json.loads(BASELINE.read_text()) if BASELINE.exists() else {"schema": 1, "cited": {}}
    for lib, ids in base["cited"].items():
        if lib not in now:
            errors.append(f"baseline: unknown library {lib}")
            continue
        for i in sorted(set(ids) - known, key=key):
            errors.append(f"baseline: {lib} lists {i}, which SPEC.md no longer has (run --update)")
        for i in sorted((set(ids) & known) - now[lib], key=key):
            errors.append(f"{lib}: no longer cites {i} (the baseline has it)")
    if "--update" in argv:
        merged = {lib: sorted((set(base["cited"].get(lib, [])) & known) | (now[lib] & known), key=key) for lib in LIBRARIES}
        BASELINE.write_text(json.dumps({"schema": 1, "cited": merged}, indent=1) + "\n")
        print(f"baseline updated: {', '.join(f'{lib} {len(v)}' for lib, v in merged.items())}")
        return 0
    total = len(known)
    print(f"{total} requirements; cited by: " + ", ".join(f"{lib} {len(ids & known)}" for lib, ids in now.items()))
    if "--table" in argv:
        libs = list(LIBRARIES)
        print("| requirement | " + " | ".join(libs) + " |")
        print("|---|" + "---|" * len(libs))
        for i in sorted(known, key=key):
            print(f"| {i} | " + " | ".join("✓" if i in now[lib] else "–" for lib in libs) + " |")
    for e in errors:
        print("ERROR:", e, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
