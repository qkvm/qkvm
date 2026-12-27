"""On Linux and macOS a start says where somebody else could put another folder in the data folder's place (the review of
2026-12-24).

A folder's place is in the hands of whoever may write the folder above it, or owns that. The start judged the data folder and
not those above. It warns now, once, and refuses nothing: such folders are often meant (a colleague's home, a NAS). What must
stay silent is every ordinary set-up: /tmp, a home its own group may write, /var/lib, a root's mount, /var/local.

On Windows the update is held where it was judged instead (test_an_update_runs_from_where_it_was_judged), and nothing is said.
"""

from __future__ import annotations

import os
import shlex
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import _folders
from qkvm.cli import main as run_cli
from tests.printed_lines import run_printed
from tests.test_what_the_start_says_of_a_data_folder_others_may_write import said_at_start

posix = pytest.mark.skipif(sys.platform == "win32", reason="on Windows an update is held where it was judged instead")


@pytest.fixture
def base(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A folder of the test's own, which everybody can get to; its folders are given back their modes at the end, for pytest to
    remove them."""
    monkeypatch.delenv("QKVM_CONTAINER", raising=False)  # (set where the tests run in the image)
    own, real = Path(os.path.realpath(tmp_path)), os.stat
    os.chmod(own, 0o755)

    def told(path: object, *more: object, **how: object) -> os.stat_result:
        found = real(path, *more, **how)  # type: ignore[arg-type, call-overload]
        # (Those above are pytest's, of mode 0700: nobody else gets to what is below them, and nothing there would be said.)
        return os.stat_result((found[0] | 0o011, *found[1:])) if not isinstance(path, int) and Path(str(path)) in own.parents else found

    monkeypatch.setattr(os, "stat", told)
    yield own
    for folder, _, _ in os.walk(tmp_path):
        os.chmod(folder, 0o700)


def a_wall(at: Path) -> Path:
    at.mkdir(mode=0o700, parents=True)
    return at


def owned(monkeypatch: pytest.MonkeyPatch, **numbers: int) -> None:
    """Folders by these names stand for another account's (making one takes root): every look says so."""
    real = os.stat

    def told(path: object, *more: object, **how: object) -> os.stat_result:
        found = real(path, *more, **how)  # type: ignore[arg-type, call-overload]
        number = numbers.get(Path(str(path)).name)
        return found if number is None else os.stat_result((*found[:4], number, *found[5:]))

    monkeypatch.setattr(os, "stat", told)


@posix
@pytest.mark.parametrize("mode", [0o777, 0o757])
def test_a_folder_above_that_others_may_write_is_said_once_with_lines_that_work(base: Path, mode: int, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "a share" / "walls" / "data")
    share = base / "a share"
    for line, after in (("chmod go-w", 0o755), ("chmod +t", mode | stat.S_ISVTX)):
        os.chmod(share, mode)
        said = said_at_start(data, capsys)
        assert said.count("above the data folder") == 1 and f"{share}, above the data folder, can be written to by other users of this computer." in said, said
        given = f"{line} {shlex.quote(str(share))}"
        assert given in said and run_printed(given).returncode == 0, said
        assert stat.S_IMODE(share.stat().st_mode) == after & 0o7777 if line == "chmod +t" else not share.stat().st_mode & 0o022
        assert "above the data folder" not in said_at_start(data, capsys)


@posix
def test_every_open_folder_above_is_said_at_once_and_so_is_one_above_a_link(base: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "one" / "two" / "data")
    (base / "ways").mkdir()
    (base / "ways" / "way").symlink_to(base / "one" / "two")
    for name in ("one", "one/two", "ways"):
        os.chmod(base / name, 0o777)
    said = said_at_start(base / "ways" / "way" / "data", capsys)
    assert f"{base / 'one'}, {base / 'ways'}, {base / 'one' / 'two'}, above the data folder, can be" in said, said
    assert said.count("above the data folder") == 1, said
    assert "ways" not in said_at_start(data, capsys)  # (given by its own path, that link is not on the way)


@posix
def test_the_folder_of_another_account_is_said_and_the_data_folder_is_to_be_moved(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "alice" / "qkvm")
    owned(monkeypatch, alice=os.getuid() + 1)
    said = said_at_start(data, capsys)
    assert f"{base / 'alice'}, above the data folder, belongs to another user." in said, said
    assert "move the data folder" in said and "chmod" not in said, said


@posix
def test_a_link_on_the_way_that_is_another_accounts_is_said_with_the_folders_own_path(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # In a folder like /tmp each may rename what is their own: whoever owns the link can lead it elsewhere.
    data, shared, real = a_wall(base / "my own" / "data"), base / "shared", os.lstat
    shared.mkdir()
    os.chmod(shared, 0o1777)
    (shared / "way").symlink_to(base / "my own")
    given, whose = shared / "way" / "data", [os.getuid()]

    def told(path: Any, *more: Any, **how: Any) -> os.stat_result:
        found = real(path, *more, **how)
        return os.stat_result((*found[:4], whose[0], *found[5:])) if str(path) == str(shared / "way") else found

    monkeypatch.setattr(os, "lstat", told)
    for whose[0] in (os.getuid(), 0, _folders.UNMAPPED):
        assert "the data folder" not in said_at_start(given, capsys), whose
    whose[0] = os.getuid() + 1
    said = said_at_start(given, capsys)
    assert f"{shared / 'way'}, on the way to the data folder, belongs to another user." in said and "above the data folder" not in said, said
    assert f"--data-dir {shlex.quote(str(data))}" in said, said
    assert "the data folder" not in said_at_start(data, capsys)  # (by its own path, as it says)
    monkeypatch.setattr(_folders, "_others_in", lambda number: False)
    # It is said only where that owner may change it: not in a folder nobody else may write (a restore can have kept the link's
    # owner), nor in one, or below one, that lets nobody else through; and where anybody may, the folder is what is said.
    for mode, above, link in ((0o755, False, False), (0o775, False, False), (0o1755, False, False), (0o777, True, False), (0o1775, False, True), (0o1766, False, False), (0o1777, False, True)):
        os.chmod(shared, mode)
        said = said_at_start(given, capsys)
        assert ("above the data folder" in said, "on the way to the data folder" in said) == (above, link), (oct(mode), said)
    os.chmod(base, 0o700)
    assert "the data folder" not in said_at_start(given, capsys)


@posix
def test_a_folder_a_group_may_write_is_said_where_the_group_has_somebody_else_in_it(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "team" / "data")
    os.chmod(base / "team", 0o775)
    gid = (base / "team").stat().st_gid
    monkeypatch.setattr(_folders, "_others_in", lambda number: number == gid)
    assert f"{base / 'team'}, above the data folder, can be written to by other users" in said_at_start(data, capsys)
    monkeypatch.setattr(_folders, "_others_in", lambda number: False)
    assert "above the data folder" not in said_at_start(data, capsys)


@posix
def test_who_is_in_a_group(monkeypatch: pytest.MonkeyPatch) -> None:
    import grp
    import pwd

    me = pwd.getpwuid(os.getuid()).pw_name
    listed: dict[int, list[str]] = {0: ["root"], 7: [], 8: [me, "root"], 9: ["alice"], 50: []}

    def group(gid: int) -> grp.struct_group:
        if gid not in listed:
            raise KeyError(gid)
        return grp.struct_group(("a group", "x", gid, listed[gid]))

    monkeypatch.setattr(grp, "getgrgid", group)
    monkeypatch.setattr(_folders, "_accounts", lambda: [("root", 0), ("sync", 0), (me, 7), ("carol", 100)])
    # A private group (Debian's, Fedora's), one of oneself and root, staff with nobody in it (/var/local), root's own (Fedora
    # has sync, shutdown and halt in it by their number).
    assert [gid for gid in (0, 7, 8, 50) if _folders._others_in(gid)] == []
    assert _folders._others_in(9) and _folders._others_in(100)  # (a member by name; and one whose first group it is: users)
    listed[0] = ["root", "alice"]
    assert _folders._others_in(0)


@posix
def test_the_accounts_of_this_computer_are_read() -> None:
    assert ("root", 0) in _folders._accounts()


@posix
@pytest.mark.parametrize("mode", [0o1777, 0o755, 0o775, 0o700])
def test_what_is_ordinary_is_not_said(base: Path, mode: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # /tmp; /var/lib and a root's mount; a home its own group may write, and /var/local (root:staff, nobody in it).
    data = a_wall(base / "above" / "data")
    monkeypatch.setattr(_folders, "_others_in", lambda number: False)
    for owner in (None, 0, _folders.UNMAPPED):  # this account; root; one a container or a share has no number for
        with monkeypatch.context() as patch:
            if owner is not None:
                owned(patch, above=owner)
            os.chmod(base / "above", mode)
            assert "above the data folder" not in said_at_start(data, capsys), owner


@posix
@pytest.mark.parametrize(("mode", "said"), [(0o700, False), (0o710, True), (0o701, True), (0o755, True)])
def test_an_open_folder_nobody_else_can_get_to_is_not_said(base: Path, mode: int, said: bool, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "home" / "open" / "data")
    os.chmod(base / "home" / "open", 0o777)
    os.chmod(base / "home", mode)
    assert ("above the data folder" in said_at_start(data, capsys)) is said
    # One above that home, and one a link on the way lies in, are not behind it.
    (base / "ways").mkdir()
    (base / "ways" / "way").symlink_to(base / "home" / "open")
    os.chmod(base / "ways", 0o777)
    assert f"{base / 'ways'}, " in said_at_start(base / "ways" / "way" / "data", capsys)
    os.chmod(base / "ways", 0o755)
    os.chmod(base, 0o777)
    assert f"{base}, " in said_at_start(data, capsys)


@posix
def test_another_accounts_home_is_not_taken_for_closed(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "alice" / "open" / "data")
    os.chmod(base / "alice" / "open", 0o777)
    owned(monkeypatch, alice=os.getuid() + 1)
    said = said_at_start(data, capsys)
    assert f"{base / 'alice'}, above the data folder, belongs" in said and f"{base / 'alice' / 'open'}, above the data folder, can be" in said, said


@posix
def test_a_container_and_an_open_data_folder_are_not_told_of_those_above(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data = a_wall(base / "above" / "data")
    os.chmod(base / "above", 0o777)
    os.chmod(data, 0o777)
    said = said_at_start(data, capsys)
    assert "above the data folder" not in said and "can be written to by other users" in said, said  # (first what lies nearer)
    os.chmod(data, 0o700)
    monkeypatch.setenv("QKVM_CONTAINER", "1")
    run_cli(["--data-dir", str(data), "--disable-2fa", "nobody"])
    assert "above the data folder" not in capsys.readouterr().err


@posix
def test_a_folder_above_that_cannot_be_looked_at_ends_no_start(base: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    data, real = a_wall(base / "above" / "data"), os.stat

    def refused(path: object, *more: object, **how: object) -> os.stat_result:
        if Path(str(path)).name == "above":
            raise PermissionError(13, "refused by the test")
        return real(path, *more, **how)  # type: ignore[arg-type, call-overload]

    monkeypatch.setattr(os, "stat", refused)
    assert "above the data folder" not in said_at_start(data, capsys)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows")
def test_nothing_is_said_of_folders_above_on_windows(tmp_path: Path) -> None:
    assert _folders.open_above(tmp_path) == ([], [])
