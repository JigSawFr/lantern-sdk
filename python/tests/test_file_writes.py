"""How files are written (L-T5 of the SDK study): a part never follows a link planted at its name, a file that
is published was synced and renamed, and what a user downloads is the owner's alone."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

import lantern
from demo import UID, build_library
from lantern import _files, static
from test_client import FileServer, client

posix = pytest.mark.skipif(os.name == "nt", reason="links and modes are POSIX")


@posix
def test_open_part_refuses_a_link_and_keeps_its_target(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep")
    part = tmp_path / "a.part"
    part.symlink_to(victim)
    with pytest.raises(OSError):
        _files.open_part(part, resume=True)
    # Not resumed, the name is made new: the link goes, its target stays
    with _files.open_part(part, resume=False) as f:
        f.write(b"new")
    assert victim.read_bytes() == b"keep" and part.read_bytes() == b"new" and not part.is_symlink()


@posix
def test_a_part_is_the_owners_alone_and_resumes(tmp_path: Path) -> None:
    part = tmp_path / "a.part"
    with _files.open_part(part, resume=False) as f:
        f.write(b"01")
    with _files.open_part(part, resume=True) as f:
        f.write(b"23")
    assert part.read_bytes() == b"0123"
    assert stat.S_IMODE(part.stat().st_mode) & 0o077 == 0


def test_commit_part_renames(tmp_path: Path) -> None:
    part, dest = tmp_path / "a.part", tmp_path / "a"
    with _files.open_part(part, resume=False) as f:
        f.write(b"data")
    _files.commit_part(part, dest)
    assert dest.read_bytes() == b"data" and not part.exists()


@posix
def test_a_download_does_not_go_through_a_linked_part(tmp_path: Path) -> None:
    data = bytes(range(256)) * 4
    sha = hashlib.sha256(data).hexdigest()
    c, _ = client(FileServer(data), base="/api/lantern")
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep")
    dest = tmp_path / "game.nsp"
    (tmp_path / "game.nsp.part").symlink_to(victim)
    with pytest.raises(OSError):
        c.download("/api/lantern/v1/files/f_1", dest, sha256=sha, size=len(data))
    assert victim.read_bytes() == b"keep"
    (tmp_path / "game.nsp.part").unlink()
    c.download("/api/lantern/v1/files/f_1", dest, sha256=sha, size=len(data))
    assert dest.read_bytes() == data and stat.S_IMODE(dest.stat().st_mode) & 0o077 == 0


@posix
def test_a_static_export_replaces_links_and_a_static_download_is_private(tmp_path: Path) -> None:
    out = tmp_path / "library"
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep")
    out.mkdir()
    (out / "lantern.json").symlink_to(victim)
    static.export(build_library(), out, uid=UID, name="Demo shelf")
    assert victim.read_bytes() == b"keep" and not (out / "lantern.json").is_symlink()
    assert not [p for p in out.rglob("*") if p.name.endswith(".tmp")]
    with static.StaticLibrary(out) as s:
        app = next(iter(s.iter_apps("switch")))
        (tmp_path / "x.bin.part").symlink_to(victim)
        got = s.download(app, tmp_path / "x.bin")
    assert victim.read_bytes() == b"keep"
    assert stat.S_IMODE(got.stat().st_mode) & 0o077 == 0


def test_the_module_is_internal() -> None:
    assert not hasattr(lantern, "open_part")
