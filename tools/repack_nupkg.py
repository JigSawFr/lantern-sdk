#!/usr/bin/env python3
"""A NuGet package packed again so that the same files give the same bytes (RELEASING.md).

    python3 tools/repack_nupkg.py PACKAGE.nupkg...

`dotnet pack` writes each entry with the time of the build; the files in them
are the same from one build to the next. This reads each package and writes it
back in place: the same entries in the same order, every one dated
SOURCE_DATE_EPOCH (else the commit's time), compressed the same way.
An unsigned package only: a signature covers the bytes.

Standard library only.
"""

from __future__ import annotations

import datetime
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def epoch() -> int:
    if "SOURCE_DATE_EPOCH" in os.environ:
        return int(os.environ["SOURCE_DATE_EPOCH"])
    out = subprocess.run(
        ["git", "-C", str(ROOT), "log", "-1", "--format=%ct"], capture_output=True, text=True, check=False
    )
    if out.returncode != 0 or not out.stdout.strip().isdigit():
        raise SystemExit(
            "repack_nupkg.py: no SOURCE_DATE_EPOCH and no git history to take the date from; set SOURCE_DATE_EPOCH"
        )
    return int(out.stdout.strip())


def repack(path: Path, moment: tuple[int, int, int, int, int, int]) -> None:
    temporary = path.with_suffix(".nupkg.tmp")
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as target:
        if any(name.endswith("/") for name in source.namelist()):
            raise SystemExit(f"repack_nupkg.py: {path.name} holds a folder entry; NuGet writes none")
        if any(info.flag_bits & 0x1 for info in source.infolist()):
            raise SystemExit(f"repack_nupkg.py: {path.name} is encrypted")
        if any(info.filename.endswith(".signature.p7s") for info in source.infolist()):
            raise SystemExit(f"repack_nupkg.py: {path.name} is signed: packing it again would break the signature")
        for info in source.infolist():
            entry = zipfile.ZipInfo(info.filename, moment)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o644 << 16
            entry.create_system = 3
            target.writestr(entry, source.read(info), compresslevel=9)
    temporary.replace(path)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        return 2
    moment = datetime.datetime.fromtimestamp(max(epoch(), 315532800), tz=datetime.UTC).timetuple()[:6]
    for name in argv:
        repack(Path(name), moment)  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
