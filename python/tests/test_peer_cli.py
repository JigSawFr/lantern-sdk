"""`python -m lantern.peer`: the command line of the minimal peer (SPEC.md § 19.4), against the demo server."""

from __future__ import annotations

from pathlib import Path

import pytest

from demo import DEMO_TOKEN, build_library, make_lantern, serve
from lantern import peer
from lantern.client import LanternClient

pytestmark = pytest.mark.conformance


def test_the_peer_shares_what_its_folder_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("flask")
    folder = tmp_path / "held"
    folder.mkdir()
    (folder / "stray.bin").write_bytes(b"not one of the server's files")
    (folder / ".hidden").write_bytes(b"left out")
    with serve("flask") as url:
        with LanternClient(url, user_agent="PeerCli/1.0", token=DEMO_TOKEN) as c:
            app = min(c.iter_apps(page_size=50), key=lambda a: a.size)
            c.download_app(app, folder / f"{app.app_id}.{app.format}")
        started: list[peer.Peer] = []

        def serve_forever(self: peer.Peer) -> None:
            started.append(self)

        monkeypatch.setattr(peer.Peer, "serve_forever", serve_forever)
        code = peer.main(
            ["--folder", str(folder), "--server", url, "--token", DEMO_TOKEN, "--port", "0", "--name", "Test peer"]
        )
    assert code == 0 and len(started) == 1
    err = capsys.readouterr().err
    assert "peer: 1 file(s) of " in err and "http://127.0.0.1:" in err


def test_a_wrong_number_of_slots_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as stop:
        peer.main(["--folder", str(tmp_path), "--server", "http://127.0.0.1:1/", "--slots", "9"])
    assert stop.value.code == 2


def test_a_server_without_grants_is_refused(tmp_path: Path) -> None:
    pytest.importorskip("flask")
    lantern = make_lantern(build_library(), grant_seed=None)
    with serve("flask", lantern) as url, pytest.raises(SystemExit, match=r"no peers\.key"):
        peer.main(["--folder", str(tmp_path), "--server", url])
