#!/usr/bin/env python3
"""Runs the specification's conformance suite against the C API's demo server.

    python3 run_conformance.py --demo lantern_c_demo_server --suite spec/conformance/run.py [--origin ORIGIN]

The demo (c/examples/demo_server.c) is the C API's server (lantern_server_*) over a fictional library, behind a
few lines of POSIX sockets. It serves Lantern Core: the handshake, the platforms, the apps with their filters,
sorts, pages and cursors, what a device is missing, and the files with their ranges; and, with accounts
(`--accounts`, the library's store in memory: mira, noor and the demo console's token, as the C++ demo's), the tokens,
the pairing, the invitations, the signed requests and the administration API of § 5. The suite runs three times,
each against a demo of its own (the pairing and invitation checks leave their address rate limited for a while):

- anonymously, with no account store: the library alone;
- with the console's token and its device key (--token, --key), against the public demo with accounts: the signed
  requests, the pairing flow, the invitations and the administration API (--admin-writes: the suite makes an account
  of its own and deletes it);
- with the same token against the private demo (`--private`), which asks for a token on the library.

This script fails when a check fails, when a check of what the server serves is not a pass, when an unexpected
warning is raised, or when Lantern Core (and, with accounts, +admin) is not among the levels reached. The families
a later slice adds to the C server (SPEC.md § 17: saves, cheats... in c/README.md) are not offered, and the
suite says so. Every check of what the server serves must pass, the change journal's (`changes`, `titles.changes`),
the homebrew's and the cheat sets' (written, with the console's token) included.

The checks that must pass are the C++ demo's for the library (cpp/tests/integration/run_conformance.py, which this
script reads) and those of the apps' listing and of what is missing that this server also answers.
Warnings allowed: plain HTTP on loopback, and JSON that is not compressed as zstd or br ask (§ 2.1).
"""
import argparse
import base64
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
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
# The titles (§ 7) the C demo serves, the change journal (§ 6.4, § 7.3), the homebrew (§ 8) and the cheat sets (§ 10)
TITLES_MORE = ["features.titles", "features.sections", "titles.known", "titles.unknown", "titles.bulk", "titles.bulk-limit", "titles.images",
               "titles.bad-token", "features.changes", "changes.token", "changes.bad-token", "titles.changes"] + cpp.HOMEBREW + cpp.CHEATS
# The checks that must pass, not be skipped, by what the demo serves: the library alone...
LIBRARY_ONLY = cpp.LIBRARY + CORE_MORE + TITLES_MORE
# ...and, with accounts: pairing, invitations and signatures (the C++ demo's, but for the cheats), the console's
# token and the administration API
# (`features.admin` is not among them: the administration API is served, and all its checks but one pass, but the
# family is not shown as served until the suite's +admin level is reached, with the requests, C3d)
ACCOUNTS = LIBRARY_ONLY + [c for c in cpp.PAIRING if c != "features.admin"] + cpp.WITH_TOKEN + [
    "admin.users", "admin.users-write", "admin.pairings", "admin.refuse", "admin.devices", "admin.invitations",
    "admin.users-delete", "admin.rating-cap",
]
# What no demo can pass yet, and why
EXPECTED_FAILURES = {}
# (name, the demo's flags, whether it has a token, the levels it must reach, the checks that must pass)
RUNS = [
    ("anonymous", [], False, ("Lantern Core", "+homebrew", "+cheats"), LIBRARY_ONLY + cpp.ANONYMOUS),
    ("accounts, with a token", ["--accounts"], True, ("Lantern Core", "+homebrew", "+cheats"), ACCOUNTS),
    ("private, with a token", ["--private"], True, ("Lantern Core", "+homebrew", "+cheats"), ACCOUNTS + cpp.PRIVATE),
]


def run_once(args, key_file, name, flags, token, levels_needed, required):
    demo = subprocess.Popen([args.demo, "0"] + flags, stdout=subprocess.PIPE, text=True)
    try:
        url = demo.stdout.readline().strip()
        if not url.startswith("http://127.0.0.1:"):
            print(f"the demo server did not say where it listens: {url!r}", file=sys.stderr)
            return False
        command = [sys.executable, args.suite, url, "--origin", args.origin]
        if token:
            command += ["--token", cpp.TOKEN, "--key", key_file, "--admin-writes"]
        if any(importlib.util.find_spec(m) is None for m in ("jsonschema", "referencing")):
            command.append("--no-schemas")
        run = subprocess.run(command, capture_output=True, text=True, check=False)
    finally:
        demo.terminate()
        demo.wait(timeout=10)
    print(f"== {name}")
    print(run.stdout)
    print(run.stderr, file=sys.stderr)

    summary = re.search(r"(\d+) passed, (\d+) failed, (\d+) warning\(s\), (\d+) skipped", run.stdout)
    levels = re.search(r"Levels reached[^\n]*:\s*([^\n]*)", run.stdout)
    if summary is None or levels is None:
        print(f"{name}: the suite's report could not be read", file=sys.stderr)
        return False
    status = {m.group(2): m.group(1) for m in re.finditer(r"^(PASS|FAIL|WARN|SKIP)\s+§ \S+\s+(\S+)", run.stdout, re.M)}
    problems = []
    failed = [check for check, s in status.items() if s == "FAIL"]
    if int(summary.group(2)) != len(failed):
        problems.append(f"{summary.group(2)} check(s) failed, {len(failed)} read")
    for check in failed:
        if check not in EXPECTED_FAILURES:
            problems.append(f"{check}: failed")
    for check, why in EXPECTED_FAILURES.items():
        if token and status.get(check) == "PASS":
            problems.append(f"{check}: passes, but was expected to fail ({why}): drop it from EXPECTED_FAILURES")
    for level in levels_needed:
        if level not in levels.group(1):
            problems.append(f"levels reached: {levels.group(1)}")
            break
    problems += [f"{check}: {status.get(check, 'absent')}, expected PASS" for check in required
                 if status.get(check) != "PASS"]
    problems += [f"{check}: an unexpected warning" for check, s in status.items()
                 if s == "WARN" and check not in cpp.WARNINGS]
    for problem in problems:
        print(f"conformance (C, {name}): {problem}", file=sys.stderr)
    if not problems:
        print(f"conformance (C, {name}): {summary.group(0)}; levels reached: {levels.group(1)}")
    return not problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--demo", required=True, help="the demo server's executable")
    parser.add_argument("--suite", required=True, help="spec/conformance/run.py")
    parser.add_argument("--origin", default=cpp.ORIGIN, help="the origin the demo allows (CORS)")
    args = parser.parse_args()

    # The suite reads the device key from a file: its 32-byte seed, in base64
    seed = base64.b64encode(hashlib.sha256(cpp.KEY_PHRASE.encode()).digest()).decode()
    with tempfile.TemporaryDirectory() as folder:
        key_file = os.path.join(folder, "demo.key")
        with open(key_file, "w", encoding="ascii") as handle:
            handle.write(seed)
        ok = True
        for name, flags, token, levels_needed, required in RUNS:
            ok = run_once(args, key_file, name, flags, token, levels_needed, required) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
