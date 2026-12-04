#!/usr/bin/env python3
"""Runs the specification's conformance suite against the C API's demo server.

    python3 run_conformance.py --demo lantern_c_demo_server --suite spec/conformance/run.py [--origin ORIGIN]

The demo (c/examples/demo_server.c) is the C API's server (lantern_server_*) over a fictional library, behind a
few lines of POSIX sockets. It serves Lantern Core, anonymously: the handshake, the platforms, the apps with their
filters, sorts, pages and cursors, what a device is missing, and the files with their ranges. The suite runs once,
and this script fails when a check fails, when a check of what the server serves is not a pass, when an unexpected
warning is raised, or when Lantern Core is not among the levels reached. The families a later slice adds to the C
server (SPEC.md § 17: titles, homebrew, saves... in c/README.md) are not offered, and the suite says so.

The checks that must pass are the C++ demo's for the library (cpp/tests/integration/run_conformance.py, which this
script reads) and those of the apps' listing and of what is missing that this anonymous server also answers.
Warnings allowed: plain HTTP on loopback, and JSON that is not compressed as zstd or br ask (§ 2.1).
"""
import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CPP_RUN = HERE.parent.parent.parent / "cpp" / "tests" / "integration" / "run_conformance.py"

# What this server answers beside the C++ demo's library checks: the apps' search, the formats and the
# requires a device says, the Range and If-Range of files, the answers to a conditional request.
CORE_MORE = [
    "handshake.uid", "handshake.versions", "versions.accept-schema", "caching.not-modified", "apps.search",
    "apps.empty", "routes.query-twice", "routes.query-lenient", "missing.want", "apps.format",
    "missing.formats", "missing.satisfies", "missing.arrays", "missing.includes", "limits.depth",
    "files.if-range", "routes.paths", "routes.head", "routes.content-type", "values.i-json-refused",
    "documents.i-json", "documents.times", "documents.nfc", "routes.no-redirect",
]


def reference():
    # Reading the C++ script must not write a __pycache__ beside it
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("cpp_run_conformance", CPP_RUN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cpp = reference()
# The checks that must pass, not be skipped
REQUIRED = cpp.LIBRARY + CORE_MORE


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--demo", required=True, help="the demo server's executable")
    parser.add_argument("--suite", required=True, help="spec/conformance/run.py")
    parser.add_argument("--origin", default=cpp.ORIGIN, help="the origin the demo allows (CORS)")
    args = parser.parse_args()

    demo = subprocess.Popen([args.demo, "0"], stdout=subprocess.PIPE, text=True)
    try:
        url = demo.stdout.readline().strip()
        if not url.startswith("http://127.0.0.1:"):
            print(f"the demo server did not say where it listens: {url!r}", file=sys.stderr)
            return 1
        command = [sys.executable, args.suite, url, "--origin", args.origin]
        if any(importlib.util.find_spec(m) is None for m in ("jsonschema", "referencing")):
            command.append("--no-schemas")
        run = subprocess.run(command, capture_output=True, text=True, check=False)
    finally:
        demo.terminate()
        demo.wait(timeout=10)
    print(run.stdout)
    print(run.stderr, file=sys.stderr)

    summary = re.search(r"(\d+) passed, (\d+) failed, (\d+) warning\(s\), (\d+) skipped", run.stdout)
    levels = re.search(r"Levels reached[^\n]*:\s*([^\n]*)", run.stdout)
    if summary is None or levels is None:
        print("the suite's report could not be read", file=sys.stderr)
        return 1
    status = {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", run.stdout, re.M)}
    problems = []
    if int(summary.group(2)):
        problems.append(f"{summary.group(2)} check(s) failed")
    if "Lantern Core" not in levels.group(1):
        problems.append(f"levels reached: {levels.group(1)}")
    problems += [f"{check}: {status.get(check, 'absent')}, expected PASS" for check in REQUIRED
                 if status.get(check) != "PASS"]
    problems += [f"{check}: an unexpected warning" for check, s in status.items()
                 if s == "WARN" and check not in cpp.WARNINGS]
    for problem in problems:
        print(f"conformance (C): {problem}", file=sys.stderr)
    if not problems:
        print(f"conformance (C): {summary.group(0)}; levels reached: {levels.group(1)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
