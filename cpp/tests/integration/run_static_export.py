#!/usr/bin/env python3
"""Runs the specification's conformance suite against a static library the C++ library wrote.

    python3 run_static_export.py --exporter lantern_export_static --suite spec/conformance/run.py

The C API's demo (c/examples/demo_server.c) writes its library the same way: `--exporter lantern_c_demo_server
--exporter-arg --export`.

The exporter (examples/export_static.cpp) writes the demo's library as a static library (SPEC.md § 21), twice:
in pages of 100 and in pages of 2 (many cursors), and `run.py --static OUT` reads each (the handshake, every
page, title, entry and cheat set, every file by its size and SHA-256, the manifests, the signatures, the chunk
indexes). A second export over the first must give the same files, but for the times the demo library and lantern.json stamp.
Fails when a check is not a pass, or a warning is raised, or Lantern Static is not reached. Standard library
only."""
import argparse
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def tree(root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        name = str(path.relative_to(root))
        data = path.read_bytes()
        if name == "lantern.json":
            doc = json.loads(data)
            doc["static"].pop("generated")  # changes between two exports
            data = json.dumps(doc, sort_keys=True).encode()
        elif name.startswith("v1/cheats/") and name.endswith(".json"):
            doc = json.loads(data)  # the demo library stamps a set with the time it was made
            for cheat in doc["cheats"]:
                cheat.pop("updated", None)
            data = json.dumps(doc, sort_keys=True).encode()
        out[name] = hashlib.sha256(data).hexdigest()
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--exporter", required=True)
    parser.add_argument("--exporter-arg", action="append", default=[], help="an argument before the folder (the C demo's --export)")
    parser.add_argument("--suite", required=True)
    args = parser.parse_args()
    failed = False
    with tempfile.TemporaryDirectory() as work:
        for label, extra in (("pages of 100", []), ("pages of 2", ["--page-size", "2"])):
            out = Path(work) / label.replace(" ", "-")
            print(f"== {label}: {out}", flush=True)
            run = subprocess.run([args.exporter, *args.exporter_arg, str(out), *extra], capture_output=True, text=True)
            print(run.stdout + run.stderr, end="")
            if run.returncode != 0:
                return 1
            first = tree(out)
            command = [sys.executable, args.suite, "--static", str(out)]
            if any(importlib.util.find_spec(m) is None for m in ("jsonschema", "referencing")):
                command.append("--no-schemas")  # the suite's schema checks need them, as run_conformance.py does
            suite = subprocess.run(command, capture_output=True, text=True)
            print(suite.stdout + suite.stderr, end="")
            if suite.returncode != 0 or " 0 failed, 0 warning(s)" not in suite.stdout or "Lantern Static" not in suite.stdout:
                print(f"== {label}: the suite is not all pass, or Lantern Static is not reached", file=sys.stderr)
                failed = True
            again = subprocess.run([args.exporter, *args.exporter_arg, str(out), *extra], capture_output=True, text=True)
            if again.returncode != 0 or tree(out) != first:
                print(f"== {label}: a second export over the first does not give the same files", file=sys.stderr)
                print(again.stdout + again.stderr, end="")
                failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
