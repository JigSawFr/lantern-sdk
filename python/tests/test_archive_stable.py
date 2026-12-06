# SPDX-FileCopyrightText: 2026 JigSawFr
# SPDX-License-Identifier: MIT
"""L-9.4-10, L-9.4-11: an archive that changes between two passes of an upload is refused, not sealed again."""

from __future__ import annotations

from itertools import islice
from pathlib import Path

import pytest

from lantern import e2e

pytestmark = pytest.mark.skipif(not e2e.available(), reason="the crypto extra")


def test_a_changed_archive_is_not_sealed_again(tmp_path: Path) -> None:
    key = e2e.SaveKey.generate()
    path = tmp_path / "save.zip"
    path.write_bytes(b"\x07" * (e2e.CHUNK + 600))
    header = e2e.make_header(key)
    tags: dict[int, bytes] = {}
    first = b"".join(e2e.iter_encrypted(key, path, header, tags=tags))  # the digest's pass
    assert len(tags) == 2 and b"".join(e2e.iter_encrypted(key, path, header, tags=tags)) == first
    path.write_bytes(b"\x07" * (e2e.CHUNK + 5) + b"\x08" + b"\x07" * 594)  # the last chunk changes
    passes = e2e.iter_encrypted(key, path, header, 0, tags)
    assert (
        b"".join(islice(passes, 2)) == first[: e2e.HEADER + e2e.CHUNK + 16]
    )  # the header and the first chunk, as before
    with pytest.raises(e2e.ArchiveChanged, match="chunk 1"):
        b"".join(e2e.iter_encrypted(key, path, header, tags=tags))
    # Without the tags kept, nothing is compared (a single pass, or a caller that does not ask).
    assert b"".join(e2e.iter_encrypted(key, path, header)) != first
