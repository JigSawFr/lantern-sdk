#!/usr/bin/env python3
"""The C API's binary interface, compared with an older build's by libabigail's
abidiff (the binary check that goes with abi_dump.py's check of the headers):

    python3 c/tools/abi_compare.py --old-library old/liblantern_c.so --old-include old/include \\
        --new-library new/liblantern_c.so --new-include c/include

Both libraries are built with debug information (CMAKE_BUILD_TYPE=
RelWithDebInfo), which abidiff reads types from; --old-include and
--new-include keep the comparison to the types the public headers declare.

The policy is c/README.md's: nothing is removed or changed while
LANTERN_C_ABI_VERSION stays; an addition is no break. abidiff's own
"incompatible" status only covers removals, and calls a function whose
parameter or return type changed a mere ABI change, so the script reads the
report as well: it fails on a removed function, variable or enumerator, a
changed or deleted data member, a changed return type or parameter, a changed
enumerator value, when LANTERN_C_ABI_VERSION is the same in both headers, and
when abidiff itself fails. A compatible change (a function, an enumerator or
a member appended) passes, its report printed.

Standard library only; abidiff (apt install abigail-tools).
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

# abidiff's exit status is a set of bits (its manual's "Return values")
ERROR, USAGE_ERROR, ABI_CHANGE, INCOMPATIBLE_CHANGE = 1, 2, 4, 8


# What abidiff prints for a change the policy forbids (it prints an addition
# and the growth of a struct by appended members too, which the policy allows)
BREAKING = [
    re.compile(r"^\s*[1-9]\d* Removed", re.M),  # "N Removed, M Changed, K Added functions"
    re.compile(r"\[D\]"),  # a removed function, variable or symbol
    re.compile(r"^\s*\d+ data members? (deletion|change)", re.M),
    re.compile(r"^\s*'.*' (was|were) removed", re.M),
    re.compile(r"return type changed"),
    re.compile(r"^\s*parameter \d+ of type '[^']*' changed", re.M),
    re.compile(r"^\s*\d+ enumerators? (deletion|change)", re.M),
    re.compile(r"^\s*'enum .*' changed", re.M),
]


def breaks(report: str) -> list[str]:
    return [line.strip() for pattern in BREAKING for line in report.splitlines() if pattern.search(line)]


def abi_version(include: Path) -> int:
    text = (include / "lantern" / "lantern.h").read_text(encoding="utf-8")
    found = re.search(r"^#define LANTERN_C_ABI_VERSION (\d+)", text, flags=re.M)
    if not found:
        sys.exit(f"{include}/lantern/lantern.h: no LANTERN_C_ABI_VERSION")
    return int(found.group(1))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("old", "new"):
        parser.add_argument(f"--{name}-library", type=Path, required=True)
        parser.add_argument(f"--{name}-include", type=Path, required=True)
    args = parser.parse_args()
    if shutil.which("abidiff") is None:
        sys.exit("abidiff is not installed (apt install abigail-tools)")
    old_version, new_version = abi_version(args.old_include), abi_version(args.new_include)
    # The headers directories hold lantern/*.h; --drop-private-types keeps
    # to the types they declare
    run = subprocess.run(
        [
            "abidiff", "--no-show-locs", "--drop-private-types",
            "--headers-dir1", str(args.old_include), "--headers-dir2", str(args.new_include),
            str(args.old_library), str(args.new_library),
        ],
        text=True, capture_output=True, check=False,
    )
    sys.stdout.write(run.stdout)
    sys.stderr.write(run.stderr)
    status = run.returncode
    if status & (ERROR | USAGE_ERROR):
        print(f"abidiff failed (status {status})", file=sys.stderr)
        return 1
    broken = breaks(run.stdout)
    if status & INCOMPATIBLE_CHANGE or broken:
        if new_version > old_version:
            print(f"incompatible change, LANTERN_C_ABI_VERSION {old_version} -> {new_version}: allowed")
            return 0
        for line in broken:
            print(f"  {line}", file=sys.stderr)
        print(
            f"error: an incompatible change to the binary interface, and LANTERN_C_ABI_VERSION is still "
            f"{new_version}: nothing is removed or changed within one (c/README.md)",
            file=sys.stderr,
        )
        return 1
    if status & ABI_CHANGE:
        print("compatible change (additions): allowed")
    else:
        print("no change to the binary interface")
    return 0


if __name__ == "__main__":
    sys.exit(main())
