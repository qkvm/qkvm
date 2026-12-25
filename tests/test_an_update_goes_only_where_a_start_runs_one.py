"""An update is installed only into a folder a start runs one from, by the start's own rules (the review of 2026-12-24).

The starter runs no update from a data folder others may write, nor through a link of theirs, nor one whose files are not all
this account's alone. The installer asked none of it: it unpacked the new version there and loaded it in its trial. Now it asks the
starter's own functions (__main__.not_own_place, not_whole): before anything is downloaded, before anything is unpacked, of
all that is staged right before the trial, and again before the version is named. What it refuses is what the next start would
have passed over, said with the same lines; every folder a start runs an update from still takes one.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from qkvm import __main__ as starter
from qkvm import _folders, _libs, vault
from qkvm import update as update_module
from qkvm._version import __version__
from qkvm.cli import main as run_cli
from qkvm.core import Core
from qkvm.server import create_app
from qkvm.update import UpdateError, Updater
from tests.fake_github import FakeGitHub, make_wheel
from tests.printed_lines import run_printed
from tests.test_update import PASSWORD, an_update_that_leaves_a_mark, updater
from tests.test_what_another_account_planted import link

WINDOWS = sys.platform == "win32"
windows = pytest.mark.skipif(not WINDOWS, reason="who may write a folder is kept in its ACL on Windows")
SYSTEM, ADMINISTRATORS, LOCAL_SERVICE = "S-1-5-18", "S-1-5-32-544", "S-1-5-19"
FULL = 0x1F01FF


@pytest.fixture
def github() -> Iterator[FakeGitHub]:
    server = FakeGitHub().start()
    server.publish("9.9.9", make_wheel("9.9.9"))
    yield server
    server.stop()


def granted(folder: Path, entry: str, *more: str) -> None:
    subprocess.run(["icacls", str(folder), "/grant", entry, *more], check=True, capture_output=True)


def opened(folder: Path) -> None:
    """Everybody signed in may change what is in it: an entry of its own, not passed on, on Windows; mode 0777 elsewhere."""
    if WINDOWS:
        granted(folder, "*S-1-5-11:M")
    else:
        os.chmod(folder, 0o777)


def judges() -> list[Any]:
    """Every copy of _folders.py that is asked: the program's, the starter's, and the one of this version's own rules."""
    return [_folders, starter.own_folders(), _libs.rules().own_folders()]


def told(monkeypatch: pytest.MonkeyPatch, name: str, what: Any) -> None:
    for copy in judges():
        monkeypatch.setattr(copy, name, what)


def owned_by(monkeypatch: pytest.MonkeyPatch, sid: str, path: Path | None = None) -> None:
    """What is at `path` (everything, where none is named) stands for what the account `sid` owns, with the entries it has: making
    it so takes an elevated console."""
    real = _folders._security
    told(monkeypatch, "_security", lambda win, at: (sid if path is None or Path(at) == path else real(win, at)[0], real(win, at)[1]))


# --- the same answer as a start's ------------------------------------------------------------------

Folder = Callable[[Path, pytest.MonkeyPatch], Path]


def found(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = tmp_path / "data"
    data.mkdir()  # (as the tests' folders are: this account's alone)
    return data


def made_by_the_wall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    above = tmp_path / "drive"  # (as the root of a drive other than the system's: everybody may change what is made in it)
    above.mkdir()
    if WINDOWS:
        granted(above, "*S-1-5-11:(OI)(CI)M")
    else:
        os.chmod(above, 0o777)
    _folders.own_folder(above / "data")
    return above / "data"


def below_a_folder_others_may_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    above = tmp_path / "shared"
    above.mkdir()
    if WINDOWS:
        granted(above, "*S-1-5-32-545:(OI)(CI)RX")  # (as C:\ gives Users: passed on to what is made in it)
    else:
        os.chmod(above, 0o755)
    data = above / "data"
    data.mkdir()
    if not WINDOWS:
        os.chmod(data, 0o755)
    return data


def through_a_link_of_its_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    found(tmp_path, monkeypatch)
    link(tmp_path / "way", tmp_path / "data")
    return tmp_path / "way"


def named_from_the_folder_it_is_started_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    found(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    return Path("data")


def owned_by_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    owned_by(monkeypatch, SYSTEM)
    return found(tmp_path, monkeypatch)


def owned_by_the_administrators(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    owned_by(monkeypatch, ADMINISTRATORS)
    return found(tmp_path, monkeypatch)


def of_a_wall_that_runs_as_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for copy in judges()[1:]:  # (the two that judge: what is made is still made as this account, which has to use it)
        monkeypatch.setattr(copy, "_me", lambda win: SYSTEM)
        monkeypatch.setattr(copy, "_security", lambda win, at: (ADMINISTRATORS, [(0, 3, FULL, SYSTEM), (0, 3, FULL, ADMINISTRATORS)]))
    return found(tmp_path, monkeypatch)


TAKE_ONE = [
    found, made_by_the_wall, below_a_folder_others_may_list, through_a_link_of_its_own, named_from_the_folder_it_is_started_in,
    *(pytest.param(each, marks=windows) for each in (owned_by_system, owned_by_the_administrators, of_a_wall_that_runs_as_system)),
]  # fmt: skip


@pytest.mark.parametrize("folder", TAKE_ONE)
def test_every_folder_a_start_runs_an_update_from_takes_one(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: Folder) -> None:
    data = folder(tmp_path, monkeypatch)
    an_update_that_leaves_a_mark(data, "9.9.8")
    assert starter.active_update(data) == data / "updates" / "9.9.8" / "qkvm"
    update = updater(github, data)
    asyncio.run(update.check())
    assert asyncio.run(update.install()) == "9.9.9"
    assert update.view()["error"] is None and starter.active_update(data, tell=True) == data / "updates" / "9.9.9" / "qkvm"


def others_may_change_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = found(tmp_path, monkeypatch)
    opened(data)
    return data


def others_may_change_all_that_is_made_in_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    above = tmp_path / "drive"
    above.mkdir()
    granted(above, "*S-1-5-11:(OI)(CI)M")
    (above / "data").mkdir()
    return above / "data"


def a_group_may_change_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = found(tmp_path, monkeypatch)
    os.chmod(data, 0o770)
    return data


def through_a_link_others_may_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    way = through_a_link_of_its_own(tmp_path, monkeypatch)
    granted(way, "*S-1-5-11:M", "/L")
    return way


def on_a_drive_that_keeps_no_permissions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    told(monkeypatch, "_kept", lambda win, path: (False, "exFAT"))
    return found(tmp_path, monkeypatch)


def another_accounts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = found(tmp_path, monkeypatch)
    owned_by(monkeypatch, LOCAL_SERVICE, data)
    return data


TAKE_NONE = [
    pytest.param(others_may_change_it, "can be written to by other"),
    pytest.param(a_group_may_change_it, "can be written to by others", marks=pytest.mark.skipif(WINDOWS, reason="a mode")),
    pytest.param(others_may_change_all_that_is_made_in_it, "can be written to by other users", marks=windows),
    pytest.param(through_a_link_others_may_change, "can be written to by other users", marks=windows),
    pytest.param(on_a_drive_that_keeps_no_permissions, "(exFAT) keeps no permissions", marks=windows),
    pytest.param(another_accounts, "belongs to another user", marks=windows),
]


@pytest.mark.parametrize(("folder", "why"), TAKE_NONE)
def test_where_a_start_runs_no_update_none_is_downloaded(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: Folder, why: str) -> None:
    data = folder(tmp_path, monkeypatch)
    an_update_that_leaves_a_mark(data, "9.9.8")
    assert starter.active_update(data) is None
    pointer = (data / "updates" / "current.json").read_bytes()
    update = updater(github, data)
    asyncio.run(update.check())
    asked = list(github.asked)
    with pytest.raises(UpdateError) as refused:
        asyncio.run(update.install())
    said = str(refused.value)
    assert why in said and str(data) in said and "nothing was installed" in said, said
    assert update.view()["state"] == "failed" and update.view()["error"] == said  # (what Settings > Updates shows)
    assert github.asked == asked  # nothing was downloaded,
    assert sorted(os.listdir(data / "updates")) == ["9.9.8", "current.json"] and (data / "updates" / "current.json").read_bytes() == pointer  # nor written


# --- what it says ----------------------------------------------------------------------------------


def test_the_refusal_gives_the_starts_own_line_and_once_it_is_run_the_update_is_installed(github: FakeGitHub, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = tmp_path / "data"
    data.mkdir()
    if WINDOWS:
        granted(data, "*S-1-5-11:(OI)(CI)M")
        line = f'icacls "{data}" /remove:g *S-1-5-11'
    else:
        os.chmod(data, 0o777)
        line = f"chmod go-w {shlex.quote(str(data.resolve()))}"
    assert run_cli(["--data-dir", str(data), "--disable-2fa", "nobody"]) == 2  # (an offline command: it ends before serving)
    assert line in " ".join(capsys.readouterr().err.split())  # the start's,
    update = updater(github, data)
    asyncio.run(update.check())
    with pytest.raises(UpdateError) as refused:
        asyncio.run(update.install())
    assert line in str(refused.value), refused.value  # and the update's
    assert run_printed(line).returncode == 0
    assert asyncio.run(update.install()) == "9.9.9"
    assert update.view()["error"] is None and starter.active_update(data) == data / "updates" / "9.9.9" / "qkvm"


def test_the_app_says_why_and_what_to_do(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    core = Core(tmp_path / "data")
    core.updater = updater(github, tmp_path / "data", current=__version__)
    with TestClient(create_app(core), headers={"X-QKVM": "1"}, client=("127.0.0.1", 50000)) as client:
        assert client.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        assert client.post("/api/v1/update/check").json()["available"] is True
        opened(tmp_path / "data")
        refused = client.post("/api/v1/update/install", json={"password": PASSWORD})
        assert refused.status_code == 502 and refused.json()["code"] == "update_failed", refused.text
        said = refused.json()["message"]
        assert "can be written to by other" in said and ("icacls" if WINDOWS else "chmod go-w") in said, said
        view = client.get("/api/v1/update").json()
        assert view["error"] == said and view["installed"] is None and core.exit_status is None
        entries = client.get("/api/v1/audit").json()["entries"]
        assert [entry["error"] for entry in entries if entry["event"] == "update_failed"] == [said]


# --- updates/ itself -------------------------------------------------------------------------------


def test_an_updates_folder_that_is_a_link_is_refused_and_nothing_is_written_where_it_leads(github: FakeGitHub, tmp_path: Path) -> None:
    data, elsewhere = tmp_path / "data", tmp_path / "elsewhere"
    data.mkdir()
    elsewhere.mkdir()
    if not WINDOWS:
        os.chmod(elsewhere, 0o755)
    link(data / "updates", elsewhere)
    update = updater(github, data)
    asyncio.run(update.check())
    asked = list(github.asked)
    with pytest.raises(UpdateError, match="is a link") as refused:
        asyncio.run(update.install())
    assert str(data / "updates") in str(refused.value) and ("rmdir" if WINDOWS else "rm ") in str(refused.value), refused.value
    assert github.asked == asked and list(elsewhere.iterdir()) == []
    if not WINDOWS:
        assert elsewhere.stat().st_mode & 0o777 == 0o755  # (closed by the installer, as an updates/ of its own is: not through a link)


@windows
def test_an_updates_folder_others_may_change_is_refused_with_its_own_line(github: FakeGitHub, tmp_path: Path) -> None:
    # (On POSIX the installer closes an updates/ of its own, as it always did: test_installation_is_private_under_a_permissive_umask.)
    data = tmp_path / "data"
    updates = data / "updates"
    updates.mkdir(parents=True)
    opened(updates)
    update = updater(github, data)
    asyncio.run(update.check())
    asked = list(github.asked)
    line = f'icacls "{updates}" /remove:g *S-1-5-11'
    with pytest.raises(UpdateError) as refused:
        asyncio.run(update.install())
    assert f"{updates} can be written to by other users" in str(refused.value) and line in str(refused.value), refused.value
    assert github.asked == asked and list(updates.iterdir()) == []
    assert run_printed(line).returncode == 0
    assert asyncio.run(update.install()) == "9.9.9" and starter.active_update(data) == updates / "9.9.9" / "qkvm"


# --- between the steps -----------------------------------------------------------------------------


def after(monkeypatch: pytest.MonkeyPatch, step: str, then: Callable[[Path], None]) -> None:
    """`then`, given the staged version's folder, right after the installer's `step`."""
    real = getattr(Updater, step)

    def stepped(self: Updater, *args: Any) -> Any:
        done = real(self, *args)
        then(self.directory / "9.9.9.tmp")
        return done

    monkeypatch.setattr(Updater, step, stepped)


def swapped(staged: Path, mark: Path) -> None:
    """Another package in the staged one's place, that says it ran."""
    staged.rename(staged.with_name("aside"))
    (staged / "qkvm").mkdir(parents=True)
    (staged / "qkvm" / "_version.py").write_text('__version__ = "9.9.9"\n', encoding="utf-8")
    (staged / "qkvm" / "cli.py").write_text(f"open({str(mark)!r}, 'w').write('ran')\n", encoding="utf-8")


def in_a_data_folder_opened_meanwhile(staged: Path, mark: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    swapped(staged, mark)
    opened(staged.parent.parent)


def in_an_updates_folder_opened_meanwhile(staged: Path, mark: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    swapped(staged, mark)
    opened(staged.parent)


def another_accounts_folder(staged: Path, mark: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    swapped(staged, mark)
    if WINDOWS:
        owned_by(monkeypatch, LOCAL_SERVICE, staged)
    else:
        real = os.stat

        def stat(at: Any, *args: Any, **how: Any) -> os.stat_result:
            answer = real(at, *args, **how)
            return os.stat_result((*answer[:4], answer.st_uid + 1, *answer[5:])) if not isinstance(at, int) and Path(at) == staged else answer

        monkeypatch.setattr(os, "stat", stat)


def a_file_in_it_others_may_change(staged: Path, mark: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (staged / "qkvm" / "cli.py").write_text(f"open({str(mark)!r}, 'w').write('ran')\n", encoding="utf-8")
    if WINDOWS:
        granted(staged / "qkvm" / "cli.py", "*S-1-5-11:M")
    else:
        os.chmod(staged / "qkvm" / "cli.py", 0o666)


def a_link_in_it(staged: Path, mark: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    swapped(staged, mark)
    elsewhere = mark.with_name("elsewhere")
    (staged / "qkvm").rename(elsewhere)
    link(staged / "qkvm", elsewhere)


MEANWHILE = [
    (in_a_data_folder_opened_meanwhile, "can be written to by other"),
    (in_an_updates_folder_opened_meanwhile, "can be written to by other"),
    (another_accounts_folder, "belongs to another user"),
    (a_file_in_it_others_may_change, "can be written to by other"),
    (a_link_in_it, "is a link"),
]


@pytest.mark.parametrize(("meanwhile", "why"), MEANWHILE)
def test_what_is_put_in_the_staged_versions_place_before_its_trial_is_not_run(
    github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, meanwhile: Callable[[Path, Path, pytest.MonkeyPatch], None], why: str
) -> None:
    data, mark = tmp_path / "data", tmp_path / "it-ran"
    update = updater(github, data)
    asyncio.run(update.check())
    after(monkeypatch, "_stage", lambda staged: meanwhile(staged, mark, monkeypatch))
    with pytest.raises(UpdateError, match=why):
        asyncio.run(update.install())
    assert not mark.exists()
    assert starter.pointer(data) is None and not (data / "updates" / "9.9.9").exists()
    assert update.state == "failed" and update.installed is None


@pytest.mark.parametrize(("meanwhile", "why"), MEANWHILE)
def test_what_is_put_in_its_place_after_the_trial_is_not_named(
    github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, meanwhile: Callable[[Path, Path, pytest.MonkeyPatch], None], why: str
) -> None:
    data = tmp_path / "data"
    update = updater(github, data)
    asyncio.run(update.check())
    after(monkeypatch, "_try", lambda staged: meanwhile(staged, tmp_path / "it-ran", monkeypatch))
    with pytest.raises(UpdateError, match=why):
        asyncio.run(update.install())
    assert starter.pointer(data) is None and not (data / "updates" / "9.9.9").exists()


def test_no_step_by_itself_goes_round_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Each step asks, whoever calls it: not the installation alone, once, at its beginning.)
    data = tmp_path / "data"
    update = Updater(data, "", current="1.0.0")
    staged = update._stage("9.9.9", make_wheel("9.9.9"), None)
    opened(data)

    def started(*args: Any, **how: Any) -> Any:
        raise AssertionError("a trial was started")

    monkeypatch.setattr(update_module, "_Popen", started)
    before = sorted(str(path) for path in data.rglob("*"))
    for step in (
        lambda: update._stage("9.9.9", make_wheel("9.9.9"), None),
        lambda: update._try("9.9.9", staged, None),
        lambda: update._activate("9.9.9", staged),
        lambda: update._activate("9.9.9", make_wheel("9.9.9")),
    ):
        with pytest.raises(UpdateError, match="can be written to by other"):
            step()
    assert sorted(str(path) for path in data.rglob("*")) == before
