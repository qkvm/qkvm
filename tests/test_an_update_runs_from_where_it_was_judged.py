"""On Windows an installed update runs from the very folder that was judged, for as long as it runs (the review of 2026-12-24).

A start judges the data folder and the links on the way to it, and then loads the update by its path. The ordinary folders
above were not judged: whoever may write one of those could put another data folder in its place between the look and the
load, or while the wall ran. Most folders on a drive other than the system's are such ones, so refusing them would refuse
updates that harm nobody. The starter's child holds the update instead (__main__.held_update): it opens the update's own
_version.py before it looks and keeps it open until it ends, and no folder above an open file can be renamed or removed.
What was opened has to be what was judged: whoever may change the way could have the one opened and the other judged, or
nothing opened at all (the second review). Where it is not, it is opened and judged again, and then the installed version runs.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import __main__ as starter
from qkvm import _libs
from qkvm.update import Updater
from tests.fake_github import FakeGitHub, make_wheel
from tests.test_an_update_goes_only_where_a_start_runs_one import granted, of_length, opened
from tests.test_update import FakeChild, updater
from tests.test_what_another_account_planted import link

WINDOWS = sys.platform == "win32"
windows = pytest.mark.skipif(not WINDOWS, reason="an open file holds the folders above it on Windows only")
APP = Path(starter.__file__).resolve().parent.parent

# The starter's child as it is, in a process of its own: `moments` is Python run before it, which can put what another account
# would do at the very moment it would have to be done (the names it can use are above it).
CHILD = """
import os, subprocess, sys
from pathlib import Path
from qkvm import __main__ as starter

folders = starter.own_folders()
data = Path(sys.argv[1])

def exchange(what, by):
    # As whoever may write the folder it lies in does it: `what` renamed away, `by` renamed to where it was.
    try:
        os.rename(what, str(what) + " away")
        os.rename(by, what)
    except OSError as ex:
        print("exchange refused", type(ex).__name__, flush=True)
    else:
        print("exchanged", flush=True)

def around(name, before=lambda: None, after=lambda: None, where=starter):
    real, asked = getattr(where, name), []
    def stand_in(*given, **said):
        asked.append(name)
        if len(asked) == 1:
            before()
        found = real(*given, **said)
        if len(asked) == 1:
            after()
        return found
    setattr(where, name, stand_in)

def opening(before=lambda: None, after=lambda: None, times=1):
    # Around the open of the update's file, the first so many times.
    real, asked = os.open, []
    def stand_in(path, *given, **said):
        if not str(path).endswith("_version.py"):
            return real(path, *given, **said)
        asked.append(path)
        mine = len(asked) <= times
        if mine:
            before()
        try:
            return real(path, *given, **said)
        finally:
            if mine:
                after()
    os.open = stand_in

def refuse(*given, **said):
    raise OSError(5, "refused by the test")

def while_it_runs():
    pass

{moments}

sys.argv = ["qkvm", "--data-dir", str(data), "--tls-cert", "x.pem"]
os.environ[starter.CHILD] = "1"
sys.exit(starter.main())
"""
CLI = """
import subprocess
import sys
from pathlib import Path


def main(argv=None, starter_said=()):
    sys.modules["__main__"].while_it_runs()
    from qkvm import late  # (as the program loads what it needs only later)

    subprocess.run([sys.executable, str(Path(__file__).with_name("worker.py"))], check=True)  # (as it starts its video worker)
    return 0
"""


@pytest.fixture(autouse=True)
def let_go() -> Iterator[None]:
    before = os.umask(0o022)  # (a shell's own may let a group write what is made here, and such an update is refused)
    yield
    os.umask(before)
    held: list[int] = getattr(starter, "HELD", [])
    while held:  # (a real start keeps them until its process ends)
        os.close(held.pop())


def a_data_folder(at: Path, whose: str, version: str = "9.9.9") -> Path:
    """A data folder with an installed update that says `whose` it is: once from what it loads late, once from what it runs."""
    package = at / "updates" / version / "qkvm"
    package.mkdir(parents=True)
    (package / "_version.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
    (package / "cli.py").write_text(CLI, encoding="utf-8")
    for name in ("late", "worker"):
        (package / f"{name}.py").write_text(f"print({f'{whose} {name}'!r}, flush=True)\n", encoding="utf-8")
    (at / "updates" / "current.json").write_text(f'{{"version": "{version}", "previous": null}}', encoding="utf-8")
    return at


def child(tmp_path: Path, data: Path, moments: str) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "child.py"
    script.write_text(CHILD.replace("{moments}", moments), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(APP), "PYTHONDONTWRITEBYTECODE": "1", "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    env.pop("QKVM_CONTAINER", None)
    return subprocess.run([sys.executable, "-P", str(script), str(data)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)


def ran(done: subprocess.CompletedProcess[str]) -> str:
    """Whose code ran: "ours", "theirs", "mixed", or "installed" (which ends at once: --tls-cert without its key)."""
    if done.returncode == 2 and "go together" in done.stderr:
        return "installed" if "late" not in done.stdout else "mixed"
    said = {line.split()[0] for line in done.stdout.splitlines() if line.endswith((" late", " worker"))}
    assert done.returncode == 0 and said, (done.stdout, done.stderr)
    return said.pop() if len(said) == 1 else "mixed"


# ---------------------------------------------------------------------------------------- the folders above


@windows
@pytest.mark.parametrize("what", ["shared/walls/data", "shared/walls"])
@pytest.mark.parametrize("when", ["after the look", "while it runs"])
def test_neither_the_data_folder_nor_one_above_it_is_exchanged_for_another(tmp_path: Path, what: str, when: str) -> None:
    a_data_folder(tmp_path / "shared" / "walls" / "data", "ours")
    a_data_folder(tmp_path / "theirs" / "shared" / "walls" / "data", "theirs")
    exchange = f"exchange(Path({str(tmp_path / what)!r}), Path({str(tmp_path / 'theirs' / what)!r}))"
    done = child(
        tmp_path,
        tmp_path / "shared" / "walls" / "data",
        f"around('active_update', after=lambda: {exchange})" if when == "after the look" else f"def while_it_runs(): {exchange}",
    )
    assert (ran(done), "exchange refused" in done.stdout) == ("ours", True), (done.stdout, done.stderr)


@windows
@pytest.mark.parametrize("what", ["the link", "the folder the link lies in", "the second link"])
@pytest.mark.parametrize("when", ["after the look", "while it runs"])
def test_a_link_on_the_way_led_elsewhere_changes_nothing_of_what_runs(tmp_path: Path, what: str, when: str) -> None:
    a_data_folder(tmp_path / "far" / "data", "ours")
    a_data_folder(tmp_path / "theirs" / "data", "theirs")
    (tmp_path / "shared").mkdir()
    (tmp_path / "middle").mkdir()
    link(tmp_path / "middle" / "second", tmp_path / "far")
    link(tmp_path / "shared" / "first", tmp_path / "middle" / "second")
    (tmp_path / "other").mkdir()
    link(tmp_path / "other" / "first", tmp_path / "theirs")
    of, by = {
        "the link": ("shared/first", "other/first"),
        "the folder the link lies in": ("shared", "other"),
        "the second link": ("middle/second", "other/first"),
    }[what]
    exchange = f"exchange(Path({str(tmp_path / of)!r}), Path({str(tmp_path / by)!r}))"
    done = child(
        tmp_path,
        tmp_path / "shared" / "first" / "data",
        f"around('active_update', after=lambda: {exchange})" if when == "after the look" else f"def while_it_runs(): {exchange}",
    )
    assert ran(done) == "ours", (done.stdout, done.stderr)


@windows
@pytest.mark.parametrize("times", [1, 3])
@pytest.mark.parametrize("where", ["theirs", "a path too long to be written plainly"])
def test_what_was_opened_is_what_is_judged_however_often_the_way_is_changed(tmp_path: Path, where: str, times: int) -> None:
    # Their folder stands there (through a link) as the update is opened, ours as it is judged, theirs again as it is loaded.
    ours, at = a_data_folder(tmp_path / "ours", "ours"), tmp_path / "shared" / "data"
    theirs = tmp_path / "theirs" if where == "theirs" else Path("\\\\?\\" + str(tmp_path) + ("\\" + "t" * 100) * 3)
    a_data_folder(theirs, "theirs")
    opened(theirs)
    at.parent.mkdir()
    link(tmp_path / "way", theirs)
    os.rename(ours, at)
    done = child(
        tmp_path,
        at,
        f"at, ours, way = Path({str(at)!r}), Path({str(ours)!r}), Path({str(tmp_path / 'way')!r})\n"
        "def theirs_stands():\n    os.rename(at, ours)\n    os.rename(way, at)\n"
        "def ours_stands():\n    os.rename(at, way)\n    os.rename(ours, at)\n"
        f"opening(theirs_stands, ours_stands, times={times})\n"
        "around('active_update', after=lambda: exchange(at, way))",
    )
    if times == 1:
        assert (ran(done), "exchange refused" in done.stdout) == ("ours", True), (done.stdout, done.stderr)
    else:
        assert ran(done) == "installed" and "is not used: " in done.stderr and "one and the same" in done.stderr, (done.stdout, done.stderr)


@windows
@pytest.mark.parametrize("stands", ["nothing", "a note and no version"])
def test_where_the_way_leads_nowhere_as_it_is_opened_it_is_opened_again_and_never_run_unheld(tmp_path: Path, stands: str) -> None:
    walls = a_data_folder(tmp_path / "shared" / "walls" / "data", "ours").parent
    a_data_folder(tmp_path / "theirs" / "walls" / "data", "theirs")
    empty = tmp_path / "empty" / "walls"
    (empty / "data" / "updates").mkdir(parents=True)
    if stands != "nothing":
        (empty / "data" / "updates" / "current.json").write_text('{"version": "9.9.9"}', encoding="utf-8")
    done = child(
        tmp_path,
        walls / "data",
        f"walls, empty, ours = Path({str(walls)!r}), Path({str(empty)!r}), Path({str(tmp_path / 'ours')!r})\n"
        "def nowhere():\n    os.rename(walls, ours)\n    os.rename(empty, walls)\n"
        "def back():\n    os.rename(walls, empty)\n    os.rename(ours, walls)\n"
        "opening(nowhere, back)\n"
        f"around('active_update', after=lambda: exchange(walls, Path({str(tmp_path / 'theirs' / 'walls')!r})))",
    )
    assert (ran(done), "exchange refused" in done.stdout, done.stderr) == ("ours", True, ""), (done.stdout, done.stderr)


@windows
@pytest.mark.parametrize("always", [False, True])
def test_the_version_that_is_named_as_it_is_judged_is_the_one_that_is_held(tmp_path: Path, always: bool) -> None:
    data = a_data_folder(tmp_path / "data", "older", "9.9.8")
    a_data_folder(data, "ours")
    name = "def name(version): (data / 'updates' / 'current.json').write_text('{\"version\": \"' + version + '\"}')\nname('9.9.8')\n"
    if always:
        name += "opening(lambda: None, lambda: name('9.9.9'), times=9)\nreal_pointer, asked = starter.pointer, []\n"
        name += "def pointer(data):\n    asked.append(1)\n    if len(asked) % 2: name('9.9.8')\n    return real_pointer(data)\nstarter.pointer = pointer"
    else:
        name += "opening(lambda: None, lambda: name('9.9.9'))"
    done = child(tmp_path, data, name)
    assert ran(done) == ("installed" if always else "ours"), (done.stdout, done.stderr)
    assert ("one and the same" in done.stderr) is always, done.stderr


@windows
def test_another_copy_of_ones_own_is_not_run_for_the_one_that_was_judged(tmp_path: Path) -> None:
    walls = a_data_folder(tmp_path / "shared" / "walls" / "data", "ours").parent
    mine = a_data_folder(tmp_path / "mine", "another copy", "0.1.0")
    planted = tmp_path / "planted" / "walls"
    (planted / "data" / "updates" / "9.9.9").mkdir(parents=True)
    link(planted / "data" / "updates" / "9.9.9" / "qkvm", mine / "updates" / "0.1.0" / "qkvm")
    done = child(
        tmp_path,
        walls / "data",
        f"walls, planted, ours = Path({str(walls)!r}), Path({str(planted)!r}), Path({str(tmp_path / 'ours')!r})\n"
        "def leads_there():\n    os.rename(walls, ours)\n    os.rename(planted, walls)\n"
        "def back():\n    os.rename(walls, planted)\n    os.rename(ours, walls)\n"
        "opening(leads_there, back)",
    )
    assert (ran(done), done.stderr) == ("ours", ""), (done.stdout, done.stderr)


@windows
def test_a_path_is_written_plainly_only_where_that_names_the_same_place() -> None:
    folders = starter.own_folders()
    assert folders.as_written(r"\\?\D:\walls\my data\a.py") == r"D:\walls\my data\a.py"
    assert folders.as_written(r"\\?\UNC\server\share\data\a.py") == r"\\server\share\data\a.py"
    for other in (r"\\?\D:\walls\data.\a.py", r"\\?\D:\walls\a.py.", r"\\?\D:\walls\a.py "):  # (names Windows drops the end of)
        assert folders.as_written(other) is None, other


# --------------------------------------------------------- what cannot be done ends in a wall that starts all the same

FAULTS = {
    "nothing": "",
    "where it lies is not told": "folders._windows().final_path = lambda *given: 0",
    "the call for it is not there": "folders.path_of = refuse",
    "msvcrt is not there": "sys.modules['msvcrt'] = None",
    "this copy's _folders.py is an older one": "del folders.path_of, folders.as_written",
}


@windows
@pytest.mark.parametrize("times", [1, 2, 3])
def test_an_update_whose_file_cannot_be_opened_is_tried_three_times_and_then_the_installed_version_runs(tmp_path: Path, times: int) -> None:
    done = child(tmp_path, a_data_folder(tmp_path / "data", "ours"), f"opening(refuse, times={times})\ndef while_it_runs(): print('held', len(starter.HELD), flush=True)")
    if times < 3:
        assert (ran(done), "held 1" in done.stdout, done.stderr) == ("ours", True, ""), (done.stdout, done.stderr)
    else:
        assert ran(done) == "installed" and "_version.py cannot be opened. This runs the version that was installed" in done.stderr, (done.stdout, done.stderr)


@pytest.mark.parametrize(("version", "missed"), [("0.1.0", False), ("9.9.9", WINDOWS)], ids=["older than the copy installed", "newer"])
def test_a_version_whose_folder_is_gone_is_named_only_where_it_would_be_run(tmp_path: Path, version: str, missed: bool) -> None:
    # (Deleted by hand, long after pip installed a newer one: every start named it.)
    data = tmp_path / "data"
    (data / "updates").mkdir(parents=True)
    (data / "updates" / "current.json").write_text(json.dumps({"version": version, "previous": None}), encoding="utf-8")
    done = child(tmp_path, data, "")
    assert ran(done) == "installed" and ("_version.py cannot be opened" in done.stderr) is missed, (done.stdout, done.stderr)
    assert starter.newer(version) is (version == "9.9.9")


@windows
@pytest.mark.parametrize("told", [r"\\?\D:\_version.py", r"\\?\D:\updates\9.9.9\qkvm\_version.py", r"\\?\D:\a\b\c\d\_version.py", "\\\\?\\D:\\x\0\\a\\b\\c\\_version.py", "", "?"])
def test_a_place_it_cannot_lie_at_ends_no_start(tmp_path: Path, told: str) -> None:
    done = child(tmp_path, a_data_folder(tmp_path / "data", "ours"), f"folders.path_of = lambda held: {told!r}")
    assert ran(done) == "installed" and "is not used: " in done.stderr, (done.stdout, done.stderr)


@windows
@pytest.mark.parametrize("fault", ["folders.way = refuse", "folders.longest_path = refuse", "del folders.longest_path", "starter.lies_in = refuse", "starter.active_update = refuse"])
def test_whatever_else_goes_wrong_ends_in_the_installed_version(tmp_path: Path, fault: str) -> None:
    a_data_folder(tmp_path / "far" / "data", "ours")
    link(tmp_path / "way", tmp_path / "far")
    done = child(tmp_path, tmp_path / "way" / "data", fault)
    assert ran(done) == "installed" and "is not used: " in done.stderr and "cannot be looked at" in done.stderr, (done.stdout, done.stderr)


@pytest.mark.parametrize("way", ["plain", "through a link"])
@pytest.mark.parametrize("fault", list(FAULTS))
def test_where_windows_does_not_say_where_it_lies_the_update_runs_as_it_did(tmp_path: Path, fault: str, way: str) -> None:
    data = a_data_folder(tmp_path / "far" / "data", "ours")
    if way == "through a link":
        link(tmp_path / "way", tmp_path / "far")
        data = tmp_path / "way" / "data"
    if fault != "nothing" and not WINDOWS:
        pytest.skip("nothing is held there")
    done = child(tmp_path, data, FAULTS[fault])
    assert (ran(done), done.stderr) == ("ours", ""), (done.stdout, done.stderr)


@windows
def test_without_ctypes_nothing_can_be_judged_and_the_installed_version_runs_as_it_did(tmp_path: Path) -> None:
    done = child(tmp_path, a_data_folder(tmp_path / "data", "ours"), "sys.modules['ctypes'] = None")
    assert "is not used: " in done.stderr and "cannot be looked at" in done.stderr, done.stderr
    assert "ours" not in done.stdout


@windows
@pytest.mark.parametrize(
    ("access", "shared", "runs"),
    [
        (0x80000000, 7, "ours"),  # read, and everything left to others: how a virus scanner or a backup reads
        (0x80000000, 1, "ours"),  # read, and only reading left to others
        (0x80000000, 0, "installed"),  # nothing left to others: the version cannot be read, before as now
        (0x80010000, 7, "installed"),  # about to delete or rename it: Python's own open does not share that, before as now
    ],
)
def test_a_file_another_program_holds_is_as_it_was(tmp_path: Path, access: int, shared: int, runs: str) -> None:
    data = a_data_folder(tmp_path / "data", "ours")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    held = kernel.CreateFileW(str(data / "updates" / "9.9.9" / "qkvm" / "_version.py"), access, shared, None, 3, 0x80, None)
    assert held not in (None, ctypes.c_void_p(-1).value)
    try:
        done = child(tmp_path, data, "")
    finally:
        kernel.CloseHandle(ctypes.c_void_p(held))
    assert (ran(done), done.stderr if runs == "ours" else "") == (runs, ""), (done.stdout, done.stderr)


@windows
def test_behind_a_link_an_update_runs_from_its_own_path_as_long_as_windows_loads_all_of_it_by_that(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    folders = starter.own_folders()
    in_it = len(r"\updates\9.9.9\qkvm\__pycache__\_version.cpython-314.pyc")  # (the longest of its files, once Python has written it)
    for more in (0, 1):
        deep = of_length(tmp_path, folders.LONGEST - in_it + more)
        a_data_folder(Path("\\\\?\\" + str(deep)), "ours")
        link(tmp_path / f"way {more}", deep)
        given = tmp_path / f"way {more}"
        done = child(tmp_path, given, "")
        if more:
            assert ran(done) == "installed" and starter.held_update(given) is None and starter.HELD == []
            said = done.stderr
            assert f"{deep} is reached by another path, and its own is too long" in said and "251 characters" in said, said
        else:
            assert (ran(done), done.stderr) == ("ours", ""), (done.stdout, done.stderr)
            assert starter.held_update(given) == deep / "updates" / "9.9.9" / "qkvm"
            os.close(starter.HELD.pop())
        # (By its own path, in whatever capitals, with no link on the way, it is as it was: as far as this Windows opens it.)
        for own in (deep, Path(str(deep).swapcase())):
            assert starter.held_update(own) == starter.active_update(deep) == deep / "updates" / "9.9.9" / "qkvm"
            os.close(starter.HELD.pop())
    capfd.readouterr()


class StaysUp(FakeChild):
    def wait(self, timeout: float | None = None) -> int:
        if timeout is not None:
            raise subprocess.TimeoutExpired("qkvm", timeout)  # (still running when the trial is over)
        return self.status


@windows
@pytest.mark.parametrize("child_of_it", [StaysUp(1), FakeChild(1)], ids=["it stays up", "it ends at once"])
@pytest.mark.parametrize("more", [0, 1], ids=["run", "passed over"])
def test_an_update_the_child_passed_over_is_neither_noted_as_one_that_ran_nor_gone_back_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str], more: int, child_of_it: FakeChild
) -> None:
    # (The starter went by the note alone: the installed version ran for half a minute, and the update was proven by it.)
    in_it = len(r"\updates\9.9.9\qkvm\__pycache__\_version.cpython-314.pyc")
    deep, way = of_length(tmp_path, starter.own_folders().LONGEST - in_it + more), tmp_path / "way"
    a_data_folder(Path("\\\\?\\" + str(deep)), "ours")
    link(way, deep)
    note, children = deep / "updates" / "current.json", [child_of_it, FakeChild(0)]
    before, told = note.read_text(encoding="utf-8"), list(starter.TOLD)
    monkeypatch.setattr(starter.subprocess, "Popen", lambda command, **options: children.pop(0))
    status = starter.supervise(["--data-dir", str(way)])
    if more:
        assert (status, len(children), note.read_text(encoding="utf-8")) == (1, 1, before)
    elif isinstance(child_of_it, StaysUp):
        assert (status, len(children), json.loads(note.read_text(encoding="utf-8"))["proven"]) == (1, 1, True)
    else:
        assert (status, children, note.exists()) == (0, [], False)
    # (That it was passed over is the child's to say, and the starter keeps nothing open.)
    assert "is not used" not in capfd.readouterr().err and starter.HELD == [] and starter.TOLD == told


@windows
def test_a_link_on_the_way_that_others_may_change_leads_to_no_update(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a_data_folder(tmp_path / "far" / "data", "ours")
    link(tmp_path / "way", tmp_path / "far")
    granted(tmp_path / "way", "*S-1-5-11:M", "/L")
    assert starter.held_update(tmp_path / "way" / "data") is None and starter.HELD == []
    said = capsys.readouterr().err
    assert f"{tmp_path / 'way'} can be written to by other users" in said and said.count("is not used") == 1, said


@windows
def test_a_library_loads_by_a_path_of_the_length_that_is_taken(tmp_path: Path) -> None:
    import _queue

    file = getattr(_queue, "__file__", None)
    if file is None:
        pytest.skip("this Python has it built in")
    folder = of_length(tmp_path, starter.own_folders().LONGEST - len(r"\_queue.pyd"))
    os.makedirs("\\\\?\\" + str(folder))
    shutil.copy(file, "\\\\?\\" + str(folder / "_queue.pyd"))
    load = "import importlib.util as util, sys; util.module_from_spec(util.spec_from_file_location('_queue', sys.argv[1]))"
    done = subprocess.run([sys.executable, "-c", load, str(folder / "_queue.pyd")], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


@windows
def test_the_path_is_the_one_the_folder_has_and_the_names_in_it_as_they_were_asked_for(tmp_path: Path) -> None:
    near = a_data_folder(tmp_path / "near", "ours")
    link(tmp_path / "way", near)
    for given in (tmp_path / "way", Path(str(near).swapcase())):  # (and one typed in other letters)
        assert str(starter.held_update(given)) == str(near / "updates" / "9.9.9" / "qkvm")
        os.close(starter.HELD.pop())
    os.rename(near / "updates", near / "x")
    os.rename(near / "x", near / "Updates")
    assert str(starter.held_update(near)) == str(near / "updates" / "9.9.9" / "qkvm")


# ------------------------------------------------------------------------------- nothing is held that is not run


def test_a_look_alone_and_an_update_that_is_refused_hold_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data, away = a_data_folder(tmp_path / "data", "ours"), tmp_path / "away"
    assert starter.active_update(data) is not None  # (the starter itself, which only looks which version its child runs)
    os.rename(data, away)
    os.rename(away, data)
    opened(data)
    assert starter.held_update(data) is None and starter.HELD == []
    assert "is not used" in capsys.readouterr().err
    os.rename(data, away)
    assert starter.held_update(data) is None and starter.HELD == []  # (nothing there at all)


def test_one_file_is_held_on_windows_and_none_elsewhere(tmp_path: Path) -> None:
    data = a_data_folder(tmp_path / "data", "ours")
    assert starter.held_update(data) == data / "updates" / "9.9.9" / "qkvm"
    assert len(starter.HELD) == (1 if WINDOWS else 0)


# --------------------------------------------------------------------- what is done while an update runs goes on


def test_the_next_version_is_installed_gone_back_from_and_the_oldest_removed_while_one_is_held(tmp_path: Path) -> None:
    github = FakeGitHub().start()
    try:
        data = a_data_folder(tmp_path / "data", "ours", "9.9.7")
        updates = data / "updates"
        for version, kept in (("9.9.8", {"9.9.7", "9.9.8"}), ("9.9.9", {"9.9.8", "9.9.9"})):
            running = starter.held_update(data)  # (a start: what the one before held is let go with its process)
            assert running is not None
            for each in starter.HELD[:-1]:
                os.close(each)
            del starter.HELD[:-1]
            github.publish(version, make_wheel(version))
            update = updater(github, data, current=running.parent.name)
            asyncio.run(update.check())
            assert asyncio.run(update.install()) == version
            assert {entry.name for entry in updates.iterdir() if entry.is_dir()} == kept
        assert starter.roll_back(data) is True
        assert starter.active_update(data) == updates / "9.9.8" / "qkvm"
    finally:
        github.stop()


@windows
def test_what_reads_the_data_folder_reads_a_held_update_too(tmp_path: Path) -> None:
    data = a_data_folder(tmp_path / "data", "ours")
    assert starter.held_update(data) is not None
    shutil.copytree(data, tmp_path / "by Python")
    copied = subprocess.run(["robocopy", str(data), str(tmp_path / "by robocopy"), "/E", "/R:0"], capture_output=True)
    assert copied.returncode == 1, copied.stdout  # (1: copied, and nothing failed)
    shutil.make_archive(str(tmp_path / "packed"), "zip", data)
    for copy in ("by Python", "by robocopy"):
        assert (tmp_path / copy / "updates" / "9.9.9" / "qkvm" / "_version.py").read_text(encoding="utf-8") == '__version__ = "9.9.9"\n'


def test_the_libraries_of_a_running_update_are_known_for_its_own_through_a_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The update runs by the path it truly lies at, and the updater knows its folder by the path it was given: what a new
    # version would find without the running version's own libraries is asked of every other place on the path.
    data = a_data_folder(tmp_path / "far" / "data", "ours")
    link(tmp_path / "way", tmp_path / "far")
    lib = data / "updates" / "9.9.9" / "lib"
    (lib / "only_brought-1.0.dist-info").mkdir(parents=True)
    (lib / "only_brought-1.0.dist-info" / "METADATA").write_text("Metadata-Version: 2.1\nName: only-brought\nVersion: 1.0\n", encoding="utf-8")
    monkeypatch.setattr(_libs, "placed", lib)
    monkeypatch.setattr(sys, "path", [str(lib), *sys.path])
    for folder in (data, tmp_path / "way" / "data"):
        found: Any = Updater(folder)._lookup()
        assert found is not None and found("only-brought") is None and found("httpx") is not None, folder
