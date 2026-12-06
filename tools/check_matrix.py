#!/usr/bin/env python3
"""Checks the table of families by language in README.md.

The table says, for every family of the specification (SPEC.md § 4.2) and
every library, whether it reads the family as a client and whether it serves
it ("client / server": ✓ yes, – no, ◐ part of it). What can be shown is:

- the rows are the families of the Python library's vocabulary, in its order,
  and those of the TypeScript and Go libraries', the same;
- a server toolkit that is checked (Python's, TypeScript's: a caller who holds
  every scope; Go's, Rust's, Dart's and C#'s: their demos' callers) shows ✓ for exactly the
  families its demo offers;
- the C++ server shows ✓ for exactly the families whose checks the conformance runs of ctest must pass
  (cpp/tests/integration/run_conformance.py, which `ctest` runs against the C++ demo server);
- the Rust, Go and Dart clients show ✓ for a family whose calls exist and are called by the library's own tests, ◐ when
  only some are, – when none is (their calls are listed in CLIENTS below);
- the C API's server shows ✓ for exactly the families whose checks the run of ctest's `c_conformance` must pass
  (c/tests/conformance/run_conformance.py, against the C demo server);
- no other server claims ✓: it would have no conformance run to show it.

  tools/check_matrix.py        (from the repository's root; needs uv, node, go, cargo, dart and dotnet)
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
#: The columns of the table, in order, and which of them are servers that are checked.
LIBRARIES = ("C++", "C", "Python", "TypeScript", "Go", "Rust", "Dart", "C#")
CHECKED = ("Python", "TypeScript", "Go", "Rust", "Dart", "C#")
#: The C++ server's conformance runs (ctest's `conformance`): the check that shows each family, as the runner names it.
CPP_CONFORMANCE = {
    "library": "features.library",
    "titles": "features.titles",
    "changes": "features.changes",
    "sections": "features.sections",
    "homebrew": "features.homebrew",
    "saves": "features.saves",
    "cheats": "features.cheats",
    "requests": "features.requests",
    "pairing": "features.pairing",
    "signatures": "signatures.accept-signature",
    "admin": "features.admin",
    "events": "features.events",
    "peers": "features.peers",
    "sync": "features.sync",
    "encrypted_saves": "e2e.upload",
    "deltas": "features.deltas",
}
#: The calls that read each family in the Rust client (`fn name`, under rust/src), the Go client (`func … Name`, under
#: go/), the Dart client (`Future<…> name`, under dart/lib) and the C# client (`public … Name(`, under dotnet/src), which the libraries' tests must call. A family with no
#: entry is not read.
CLIENTS: dict[str, dict[str, list[str]]] = {
    "Rust": {
        "library": ["apps", "all_apps", "missing"],
        "titles": ["title", "titles"],
        "changes": ["changes", "title_changes"],
        "sections": ["sections"],
        "homebrew": ["homebrew_list", "homebrew", "homebrew_updates"],
        "saves": ["saves", "save_upload", "save_download"],
        "cheats": ["cheat_sets", "cheat_text", "cheat_add"],
        "requests": ["requests", "request_title"],
        "pairing": ["pair", "poll_pairing"],
        "signatures": ["sign_request"],
        "admin": ["admin_users", "admin_pairings", "admin_invitations", "admin_requests"],
        "encrypted_saves": ["save_upload_encrypted", "save_download_encrypted"],
        "events": ["events", "poll_events"],
        "peers": ["grant", "download_via"],
        "sync": ["syncer", "pull", "push"],
        "deltas": ["download_with_seeds"],
    },
    "Go": {
        "library": ["AppsPage", "Apps", "MissingPage", "Missing"],
        "titles": ["Title", "Titles"],
        "changes": ["Changes", "TitleChanges"],
        "sections": ["Sections"],
        "homebrew": ["HomebrewEntry", "Homebrew", "HomebrewUpdates"],
        "saves": ["Saves", "DownloadSave", "UploadSave"],
        "cheats": ["Cheats", "CheatText", "AddCheat"],
        "requests": ["Requests", "RequestTitle"],
        "pairing": ["Pair", "WaitForPairing"],
        "signatures": ["SignRequest"],
        "admin": ["AdminUsers", "AdminDevices", "AdminInvitations", "AdminRequests"],
        "encrypted_saves": ["UploadEncryptedSave", "DownloadEncryptedSave"],
        "events": ["Events", "PollEvents"],
        "peers": ["Grant", "OpenMirror"],
        "sync": ["Syncer"],
        "deltas": ["DownloadWithSeeds"],
    },
    # The Dart client grows by slice (plans/lantern/sdk-dart.md of the workbench): a family appears with its calls.
    "Dart": {
        "library": ["apps", "allApps", "missing"],
        "titles": ["title", "titles"],
        "changes": ["changes", "titleChanges"],
        "sections": ["sections"],
        "homebrew": ["homebrewList", "homebrewEntry", "homebrewUpdates"],
        "saves": ["saves", "saveDownload", "saveUpload"],
        "cheats": ["cheatSets", "cheatText", "cheatAdd"],
        "requests": ["requests", "requestTitle"],
        "pairing": ["pair", "pollPairing"],
        "signatures": ["signRequest"],
        "admin": ["adminUsers", "adminDevices", "adminInvitations", "adminRequests"],
    },
    # The C# client grows by slice (plans/lantern/sdk-dotnet.md of the workbench): a family appears with its calls.
    "C#": {
        "library": ["AppsPageAsync", "AppsAsync", "MissingPageAsync", "MissingAsync"],
        "titles": ["TitleAsync", "TitlesAsync"],
        "changes": ["ChangesAsync", "TitleChangesAsync"],
        "sections": ["SectionsAsync"],
        "homebrew": ["HomebrewPageAsync", "HomebrewEntryAsync", "HomebrewUpdatesPageAsync"],
        "saves": ["SavesAsync", "SaveDownloadAsync", "SaveUploadAsync"],
        "cheats": ["CheatSetsAsync", "CheatTextAsync", "CheatAddAsync"],
        "requests": ["RequestsAsync", "RequestTitleAsync"],
        "pairing": ["PairAsync", "PollPairingAsync"],
        "signatures": ["SignRequest"],
        "admin": ["AdminUsersAsync", "AdminDevicesAsync", "AdminPairingsAsync", "AdminInvitationsAsync", "AdminRequestsAsync"],
        "encrypted_saves": ["SaveUploadEncryptedAsync", "SaveDownloadEncryptedAsync"],
        "events": ["Events", "PollEventsAsync"],
        "peers": ["GrantAsync", "DownloadViaAsync"],
        "sync": ["Syncer", "PullAsync", "PushAsync"],
        "deltas": ["DownloadWithSeedsAsync"],
    },
}
#: Where each client's calls are defined, how a definition reads, and where its tests are.
CLIENT_SOURCES = {
    "Rust": ("rust/src", "*.rs", r"\bfn {name}\b", "rust/tests", "*.rs", r"\b{name}\("),
    "Go": ("go", "*.go", r"^func (?:\([^)]*\) )?{name}\b", "go", "*_test.go", r"\b{name}\("),
    "Dart": ("dart/lib", "*.dart", r"\bFuture<.*>\s+{name}\b", "dart/test", "*_test.dart", r"\b{name}\("),
    "C#": ("dotnet/src", "*.cs", r"^\s*public .*\b{name}\(", "dotnet/tests", "*.cs", r"\b{name}\("),
}
CELL = re.compile(r"^(✓|–) / (✓|–|◐)$")


def run(command: list[str], folder: str) -> dict[str, list[str]]:
    done = subprocess.run(command, cwd=ROOT / folder, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        sys.exit(f"{' '.join(command)} (in {folder}) failed:\n{done.stderr}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def client_support(library: str) -> dict[str, str]:
    """For each family, ✓ (every call defined and called by a test), ◐ (some are), – (none)."""
    src, src_glob, define, tests, tests_glob, use = CLIENT_SOURCES[library]
    defined_text = "\n".join(
        f.read_text(encoding="utf-8")
        for f in sorted((ROOT / src).rglob(src_glob))
        if not f.name.endswith("_test.go")
    )
    tests_text = "\n".join(f.read_text(encoding="utf-8") for f in sorted((ROOT / tests).rglob(tests_glob)))
    out: dict[str, str] = {}
    for family, names in CLIENTS[library].items():
        ok = [
            n
            for n in names
            if re.search(define.format(name=re.escape(n)), defined_text, re.M)
            and re.search(use.format(name=re.escape(n)), tests_text)
        ]
        out[family] = "✓" if len(ok) == len(names) else ("◐" if ok else "–")
    return out


def cpp_conformed() -> set[str]:
    """The families whose check every run of the C++ conformance must pass, once ctest has the run."""
    cmake = (ROOT / "cpp/CMakeLists.txt").read_text(encoding="utf-8")
    if "add_test(NAME conformance" not in cmake:
        sys.exit("cpp/CMakeLists.txt no longer adds ctest's `conformance`: the C++ server has no run to show")
    path = ROOT / "cpp/tests/integration/run_conformance.py"
    spec = importlib.util.spec_from_file_location("run_conformance", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    must_pass = [set(required) for (_name, _flags, _token, _levels, required) in module.RUNS]
    everywhere = set.union(*must_pass)
    return {family for family, check in CPP_CONFORMANCE.items() if check in everywhere}


def c_conformed() -> set[str]:
    """The families whose check the C API's conformance must pass in some run, once ctest has the run."""
    cmake = (ROOT / "c/tests/CMakeLists.txt").read_text(encoding="utf-8")
    if "add_test(NAME c_conformance" not in cmake:
        sys.exit("c/tests/CMakeLists.txt no longer adds ctest's `c_conformance`: the C server has no run to show")
    path = ROOT / "c/tests/conformance/run_conformance.py"
    spec = importlib.util.spec_from_file_location("c_run_conformance", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    must_pass = [set(required) for (_name, _flags, _token, _levels, required) in module.RUNS]
    everywhere = set.union(*must_pass)
    return {family for family, check in CPP_CONFORMANCE.items() if check in everywhere}


def table() -> list[tuple[str, dict[str, str]]]:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    found = re.search(r"<!-- families:start -->(.*?)<!-- families:end -->", text, re.S)
    if found is None:
        sys.exit("README.md has no table between <!-- families:start --> and <!-- families:end -->")
    rows = [line for line in found.group(1).splitlines() if line.startswith("|")]
    header = [c.strip() for c in rows[0].strip("|").split("|")]
    if header != ["Family", *LIBRARIES]:
        sys.exit(f"the table's columns are {header}, not {['Family', *LIBRARIES]}")
    out = []
    for row in rows[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        if len(cells) != len(header):
            sys.exit(f"a row with {len(cells)} cells: {row}")
        for library, cell in zip(LIBRARIES, cells[1:], strict=True):
            if CELL.match(cell) is None:
                sys.exit(f"{cells[0]} / {library}: '{cell}' is not '✓ / ✓', '– / –'… (client / server)")
        out.append((cells[0].strip("`"), dict(zip(LIBRARIES, cells[1:], strict=True))))
    return out


def main() -> None:
    python = run(["uv", "run", "python", "tools/families.py"], "python")
    typescript = run(["node", "tools/families.ts"], "typescript")
    go = run(["go", "run", "./internal/tools/families"], "go")
    rust = run(["cargo", "run", "--quiet", "--locked", "--example", "families", "--features", "server"], "rust")
    dart = run(["dart", "run", "tools/families.dart"], "dart")
    dotnet = run(["dotnet", "run", "--configuration", "Release", "--nologo", "--project", "src/Lantern.Demo", "--", "--families"], "dotnet")
    problems: list[str] = []
    if python["families"] != typescript["families"]:
        problems.append(f"Python's families {python['families']} are not TypeScript's {typescript['families']}")
    if python["families"] != go["families"]:
        problems.append(f"Python's families {python['families']} are not Go's {go['families']}")
    rows = table()
    if [name for name, _ in rows] != python["families"]:
        problems.append(f"the table's rows {[n for n, _ in rows]} are not the families {python['families']}")
    if python["families"] != rust["families"]:
        problems.append(f"Python's families {python['families']} are not Rust's {rust['families']}")
    if python["families"] != dart["families"]:
        problems.append(f"Python's families {python['families']} are not Dart's {dart['families']}")
    if python["families"] != dotnet["families"]:
        problems.append(f"Python's families {python['families']} are not C#'s {dotnet['families']}")
    clients = {library: client_support(library) for library in CLIENTS}
    conformed = cpp_conformed()
    c_conformed_families = c_conformed()
    served = {
        "Python": set(python["server"]),
        "TypeScript": set(typescript["server"]),
        "Go": set(go["server"]),
        "Rust": set(rust["server"]),
        "Dart": set(dart["server"]),
        "C#": set(dotnet["server"]),
    }
    for name, cells in rows:
        for library, cell in cells.items():
            server = cell.split(" / ")[1]
            client = cell.split(" / ")[0]
            if library in clients:
                want = clients[library].get(name, "–")
                if client != want:
                    problems.append(f"{name} / {library}: the table says '{client}' as a client, its calls and tests say '{want}'")
            if library == "C++":
                want = "✓" if name in conformed else "–"
                if server != want:
                    problems.append(f"{name} / C++: the table says '{server}', the conformance runs say '{want}'")
            elif library == "C":
                want = "✓" if name in c_conformed_families else "–"
                if server != want:
                    problems.append(f"{name} / C: the table says '{server}', the C conformance run says '{want}'")
            elif library in CHECKED:
                if (server == "✓") != (name in served[library]):
                    problems.append(f"{name} / {library}: the table says '{server}', the demo server {'offers' if name in served[library] else 'does not offer'} it")
            elif server != "–":
                problems.append(f"{name} / {library}: a server marked '{server}' needs a conformance run in CI, and this check knows none for it")
    if problems:
        sys.exit("README.md's table of families:\n  " + "\n  ".join(problems))
    print(f"the table of {len(rows)} families agrees with the servers of Python, TypeScript, Go, Rust, Dart, C#, C++ and C, and the clients of Rust, Go, Dart and C#")


if __name__ == "__main__":
    main()
