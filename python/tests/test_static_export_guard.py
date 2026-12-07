"""The static generator stages its tree and swaps it in whole (audit B14): a failed export leaves the earlier
one as it was, a link at `v1` is replaced and its target kept, and a copied file is never served half-written."""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path

import pytest

from demo import UID, build_library
from lantern import static

posix = pytest.mark.skipif(os.name == "nt", reason="links are POSIX")


def _tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


class _Broken:
    """A library whose file fails to be read midway."""

    def __init__(self, inner: object) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)

    def file(self, ident: str) -> object:
        ref = self._inner.file(ident)  # type: ignore[attr-defined]
        if ref is None:
            return None
        # its bytes are gone by the time it is copied
        return dataclasses.replace(ref, path="/nonexistent/boom", data=None)


def test_a_failed_export_leaves_the_earlier_one_whole(tmp_path: Path) -> None:
    out = tmp_path / "library"
    static.export(build_library(), out, uid=UID, name="Demo shelf")
    before = _tree(out)
    with pytest.raises(OSError):
        static.export(_Broken(build_library()), out, uid=UID, name="Demo shelf")
    assert _tree(out) == before
    assert not [p for p in out.iterdir() if p.name.startswith(".v1-")]


@posix
def test_a_link_at_v1_is_replaced_and_its_target_kept(tmp_path: Path) -> None:
    out = tmp_path / "library"
    static.export(build_library(), out, uid=UID, name="Demo shelf")
    elsewhere = tmp_path / "elsewhere"
    (out / "v1").rename(elsewhere)
    (elsewhere / "mine.txt").write_text("mine")
    (out / "v1").symlink_to(elsewhere, target_is_directory=True)
    static.export(build_library(), out, uid=UID, name="Demo shelf")
    assert not (out / "v1").is_symlink()
    assert (elsewhere / "mine.txt").read_text() == "mine"
