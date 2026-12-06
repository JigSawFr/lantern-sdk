"""Durable file replacement, shared by the stores: a file is written under a name nobody can guess, synced, then
renamed over the old one, and the folder synced, so that a crash leaves the old file or the new one, never a
truncated one. Internal to `lantern`."""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path


def sync_folder(folder: Path) -> None:
    """Syncs a folder's entries (a rename's durability). Where folders cannot be opened (Windows), nothing."""
    with contextlib.suppress(OSError):
        fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def replace_file(target: Path, data: bytes, *, mode: int = 0o600) -> None:
    """`data` becomes the content of `target`: written to a new file of the same folder (created by
    `mkstemp`: exclusive, never following a link, readable by its owner alone until `mode`), synced, renamed over
    `target`, the folder synced."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    sync_folder(target.parent)
