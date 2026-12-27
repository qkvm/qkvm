"""The sweep of the video runtimes that earlier runs left in the temporary folder (Windows), and the removal of this run's
as it ends: only of what is surely a runtime this account made. Its name says nothing of that where several accounts share
the temporary folder, as a service's is shared: whose it is, and who else may write in it, are asked of the folder itself.
(Another account cannot be made here, nor a service: whose a folder is is stood in for, all the rest is real.)"""
from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import ctypes
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

import pytest

if sys.platform != "win32":
    pytest.skip("the runtime folder is made on Windows alone", allow_module_level=True)

import _winapi

from qkvm import _video_windows as windows
from qkvm import _video_worker, video

OWN = f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{windows.user_sid_text()})(A;OICI;GRGX;;;S-1-15-2-1)"  # (a runtime's)
# What tells a runtime's rights from any others', each a folder that is this account's own all the same.
OTHERS_RIGHTS = {
    "as the temporary folder gives them": None,
    "others may change it": OWN + "(A;OICI;0x1301BF;;;BU)",
    "others may put a file in it": OWN + "(A;;0x2;;;BU)",
    "others may put a folder in it": OWN + "(A;CI;0x4;;;WD)",
    "others may remove it": OWN + "(A;;SD;;;AU)",
    "others may remove what is in it": OWN + "(A;;0x40;;;AU)",
    "others may give rights": OWN + "(A;;WD;;;BU)",
    "others may take it over": OWN + "(A;;WO;;;BU)",
    "a worker may write in it": OWN.replace("GRGX", "GRGWGX"),
    "whoever makes something in it may do all": OWN + "(A;OICIIO;GA;;;CO)",
    "a worker may write in what is made in it": OWN + "(A;OICIIO;GW;;;S-1-15-2-1)",
    "somebody is refused": OWN.replace("D:P", "D:P(D;;0x2;;;BG)"),
    "no list at all": "D:NO_ACCESS_CONTROL",
}


def give(path: Path, sddl: str) -> None:
    """Set the DACL of one folder, and of nothing in it."""
    descriptor = ctypes.c_void_p()
    windows.checked(windows.string_to_descriptor(sddl, 1, ctypes.byref(descriptor), None))
    try:
        setting = windows.api(windows.advapi, "SetFileSecurityW", [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p])
        windows.checked(setting(str(path), 4, descriptor))
    finally:
        windows.local_free(descriptor)


def left(folder: Path, name: str, sddl: str | None = OWN) -> Path:
    """What an ended run leaves, with the rights of `sddl`: marked, and held by nobody."""
    root = folder / ("qkvm-video-runtime-" + name)
    root.mkdir(parents=True)
    if sddl is not None:
        give(root, sddl)
    (root / "in").mkdir()
    for each in ("python.exe", "in/_ctypes.pyd", video.RUNTIME_HELD):
        (root / each).write_bytes(b"x")
    return root


def all_in(root: Path) -> list[str]:
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))


@pytest.fixture
def elsewhere(tmp_path: Path) -> Path:
    """A folder that is none of the runtimes' business, and the file in it."""
    folder = tmp_path / "elsewhere"
    folder.mkdir()
    (folder / "x").write_bytes(b"a file of the computer's")
    return folder


@pytest.fixture
def temporary(tmp_path: Path) -> Path:
    folder = tmp_path / "temporary"
    folder.mkdir()
    return folder


@pytest.fixture
def swap() -> Iterator[Callable[[Path, Path], str]]:
    """A real second process of this account, asked to put a junction to a folder in the place of another: what came of it."""
    script = (
        "import _winapi, os, sys\n"
        "for line in sys.stdin:\n"
        "    place, target = line.rstrip('\\n').split('|')\n"
        "    try:\n"
        "        os.rename(place, place + '-away')\n"
        "        _winapi.CreateJunction(target, place)\n"
        "        print('swapped', flush=True)\n"
        "    except OSError as error:\n"
        "        print('refused', error.winerror, flush=True)\n"
    )
    process = subprocess.Popen([sys.executable, "-I", "-X", "utf8", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")

    def ask(place: Path, target: Path) -> str:
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(f"{place}|{target}\n")
        process.stdin.flush()
        return process.stdout.readline().strip()

    try:
        yield ask
    finally:
        assert process.stdin is not None
        process.stdin.close()
        process.wait(timeout=60)


# --- whose it is -------------------------------------------------------------------------------------------------------


def test_a_folder_of_another_account_s_is_left_as_it_is(temporary: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    theirs = [left(temporary, "theirs"), left(temporary, "theirs2" + video.RUNTIME_REMOVING)]
    before = [all_in(root) for root in theirs]
    with pytest.MonkeyPatch.context() as another, caplog.at_level(logging.INFO, logger="qkvm"):
        another.setattr(windows, "own_sids", lambda: {"S-1-5-21-1-2-3-1001"})  # (whose none of these is: this account made them)
        assert video.sweep_runtimes(temporary) == []
    assert [all_in(root) for root in theirs] == before
    said = [record.getMessage() for record in caplog.records]
    assert len(said) == 1 and "2 folder(s)" in said[0], said  # (once for them all, and with nobody's paths in it)
    assert str(temporary) not in said[0] and "theirs" not in said[0] and "\\" not in said[0], said
    assert sorted(video.sweep_runtimes(temporary)) == sorted(theirs) and list(temporary.iterdir()) == []


def test_whose_this_account_s_own_folders_are(tmp_path: Path) -> None:
    """The user's, or whom Windows gives them to instead (the administrators', of an elevated administrator's and a service's
    token: neither can be tried here)."""
    assert windows.user_sid_text() in windows.own_sids() and 1 <= len(windows.own_sids()) <= 2
    assert "S-1-1-0" not in windows.own_sids() and "S-1-5-32-545" not in windows.own_sids()


# --- who else may write in it -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["planted", "planted" + video.RUNTIME_REMOVING])
@pytest.mark.parametrize("rights", OTHERS_RIGHTS.values(), ids=OTHERS_RIGHTS)
def test_one_with_other_rights_than_a_runtime_s_is_left_as_it_is(rights: str | None, name: str, temporary: Path) -> None:
    planted = left(temporary, name, rights and OWN)
    if rights:
        give(planted, rights)  # (it alone: the folder in it stays as a runtime's)
    before = all_in(planted)
    assert video.sweep_runtimes(temporary) == []
    assert list(temporary.iterdir()) == [planted] and all_in(planted) == before
    give(planted, OWN)
    give(planted / "in", OWN)
    assert video.sweep_runtimes(temporary) == [planted] and not planted.exists()  # (it was for its rights alone)


def test_one_with_no_rights_of_its_own_is_left_as_it_is(temporary: Path) -> None:
    """A runtime's are its own (protected): one that has the same from the folder it is in was not made as a runtime is."""
    give(temporary, OWN)
    planted = left(temporary, "planted", None)
    assert video.sweep_runtimes(temporary) == [] and "python.exe" in all_in(planted)


def test_one_with_a_folder_in_it_that_others_may_write_in_is_left_as_it_is(temporary: Path) -> None:
    """Something put into a runtime as it was made, before it had its rights, has none of them."""
    planted = left(temporary, "planted")
    (planted / "in" / "deeper").mkdir()
    give(planted / "in" / "deeper", OWN + "(A;OICI;FA;;;BU)")
    before = all_in(planted)
    assert video.sweep_runtimes(temporary) == [] and all_in(planted) == before


# --- somebody at work in it meanwhile -----------------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["", "in"], ids=["the folder itself", "a folder in it"])
def test_nothing_is_removed_elsewhere_through_a_junction_put_in_meanwhile(where: str, temporary: Path, elsewhere: Path, swap: Callable[[Path, Path], str], monkeypatch: pytest.MonkeyPatch) -> None:
    """The second process waits for the moment in which a folder is about to be looked through, as one that watches it can."""
    planted = left(temporary, "planted")
    give(planted / where, OWN + "(A;OICI;FA;;;BU)")
    asked = []
    real = os.scandir

    def looking(path: Any = ".") -> Any:
        if not asked and isinstance(path, (str, os.PathLike)) and os.path.basename(path) == "in":
            asked.append(swap(Path(path), elsewhere))
        return real(path)

    monkeypatch.setattr(os, "scandir", looking)
    removed = video.sweep_runtimes(temporary)
    assert (elsewhere / "x").exists(), "a file elsewhere on the disk was removed"
    assert removed == asked == [] and list(temporary.iterdir()) == [planted]


def test_nothing_can_be_put_in_a_runtime_s_place_while_it_is_removed(temporary: Path, elsewhere: Path, swap: Callable[[Path, Path], str], monkeypatch: pytest.MonkeyPatch) -> None:
    """Where everybody may remove everybody's things from the temporary folder (as this second process may)."""
    ours = left(temporary, "ours")
    asked = []
    real = shutil.rmtree

    def removing(path: Any, *args: Any, **kwargs: Any) -> None:
        if not asked:
            asked.append(swap(Path(path), elsewhere))
        real(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", removing)
    assert video.sweep_runtimes(temporary) == [ours]
    assert asked == ["refused 32"] and (elsewhere / "x").exists() and list(temporary.iterdir()) == []


def test_what_was_put_in_a_runtime_s_place_as_it_was_renamed_is_left_as_it_is(temporary: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    left(temporary, "ours")
    other = temporary / "of-somebody-else"
    left(other, "", OWN + "(A;OICI;FA;;;BU)").rename(other / "it")
    real = os.rename

    def renaming(path: Any, going: Any) -> None:
        real(path, temporary / "ours-away")
        real(other / "it", going)

    monkeypatch.setattr(os, "rename", renaming)
    before = all_in(other / "it")
    assert video.sweep_runtimes(temporary) == []
    assert all_in(temporary / ("qkvm-video-runtime-ours" + video.RUNTIME_REMOVING)) == before


# --- the look itself ----------------------------------------------------------------------------------------------------


def test_the_look_is_at_the_folder_itself_and_never_through_a_link(temporary: Path, elsewhere: Path) -> None:
    ours = left(temporary, "ours")
    junction, a_file = temporary / "junction", temporary / "file"
    _winapi.CreateJunction(str(ours), str(junction))
    a_file.write_bytes(b"x")
    for path, own in ((ours, True), (junction, False), (a_file, False), (temporary / "none", False), (Path(os.environ["SystemRoot"]), False)):
        with windows.surely_own(path) as found:
            assert found is own, path
    _winapi.CreateJunction(str(elsewhere), str(ours / "in" / "out"))
    with windows.surely_own(ours) as found:
        assert not found  # (none is ever made with a junction in it, whose own rights are the runtime's here)
    os.rmdir(junction)
    os.rmdir(ours / "in" / "out")


# --- one's own ----------------------------------------------------------------------------------------------------------


@pytest.fixture
def installed(tmp_path: Path) -> Path:
    """Where a stand-in of PyAV is installed."""
    package = tmp_path / "installed"
    (package / "av" / "video").mkdir(parents=True)
    (package / "av" / "__init__.py").write_text("MARK = 1\n", encoding="utf-8")
    (package / "av" / "video" / "frame.py").write_text("MARK = 2\n", encoding="utf-8")
    (package / "av.libs").mkdir()
    (package / "av.libs" / "codec-1.dll").write_bytes(b"MZ" * 1000)
    return package


def test_a_runtime_an_ended_qkvm_of_this_account_made_is_still_removed(temporary: Path, installed: Path) -> None:
    """Made as ever by a real process that Windows ends in the midst of it all."""
    script = (
        "import os, sys, tempfile\nfrom pathlib import Path\ntempfile.tempdir = sys.argv[1]\n"
        "from qkvm import _video_windows, _video_worker, video\n"
        "video._hold_runtime(_video_windows.bundle(Path(sys.argv[2]), Path(_video_worker.__file__)))\nos._exit(3)\n"
    )
    ended = subprocess.run([sys.executable, "-c", script, str(temporary), str(installed)], cwd=Path(video.__file__).parents[1], timeout=300)
    (root,) = temporary.iterdir()
    assert ended.returncode == 3 and (root / "site-packages" / "av" / "video" / "frame.py").exists() and (root / video.RUNTIME_HELD).exists()
    assert video.sweep_runtimes(temporary) == [root] and list(temporary.iterdir()) == []


@pytest.fixture
def this_run_s(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(windows, "_bundle", None)
    yield windows.bundle(installed, Path(_video_worker.__file__))


def test_a_runtime_has_its_rights_from_its_first_instant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """They came half a millisecond after it: until then it had what Python gives a new temporary folder, which is, in older
    ones, what the temporary folder gives: where accounts share that, another could put a file in it. A real second process
    looks through the temporary folder as fast as it can, and keeps the rights each new folder has as it first sees it."""
    temporary, base, package = tmp_path / "shared", tmp_path / "base", tmp_path / "installed"
    for folder in (temporary, base / "DLLs", base / "Lib", package / "av", package / "av.libs"):
        folder.mkdir(parents=True)
    (base / "python.exe").write_bytes(b"MZ")
    give(temporary, OWN + "(A;CI;0x1200AF;;;BU)")  # (in which others may make files and folders)
    script = (
        "import ctypes, os, sys\nadvapi = ctypes.WinDLL('advapi32')\nseen, top = {}, sys.argv[1]\n"
        "advapi.GetFileSecurityW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]\n"
        "print('looking', flush=True)\n"
        "while not os.path.exists(os.path.join(top, 'enough')):\n"
        "    for name in os.listdir(top):\n"
        "        if name not in seen:\n"
        "            data, needed = ctypes.create_string_buffer(4096), ctypes.c_uint32()\n"
        "            if advapi.GetFileSecurityW(os.path.join(top, name), 4, data, 4096, ctypes.byref(needed)):\n"
        "                seen[name] = data.raw[:needed.value].hex()\n"
        "print(*(name + '=' + rights for name, rights in seen.items() if name != 'enough'), sep='\\n', flush=True)\n"
    )
    watching = subprocess.Popen([sys.executable, "-I", "-c", script, str(temporary)], stdout=subprocess.PIPE, text=True)
    assert watching.stdout is not None and watching.stdout.readline().strip() == "looking"
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    monkeypatch.setattr(sys, "base_prefix", str(base))
    made = []
    for _ in range(40):
        monkeypatch.setattr(windows, "_bundle", None)
        made.append(windows.bundle(package, Path(_video_worker.__file__)))
    (temporary / "enough").write_bytes(b"")
    first = dict(line.split("=") for line in watching.communicate(timeout=60)[0].splitlines())

    def rights(folder: Path) -> str:
        data, needed = ctypes.create_string_buffer(4096), ctypes.c_uint32()
        asking = windows.api(windows.advapi, "GetFileSecurityW", [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p])
        windows.checked(asking(str(folder), 4, data, 4096, ctypes.byref(needed)))
        return data.raw[: needed.value].hex()

    assert sorted(first) == sorted(root.name for root in made)
    assert [name for name, had in first.items() if had != rights(temporary / name)] == []
    for root in made:
        with windows.surely_own(root) as own:
            assert own, root


def test_this_run_s_runtime_is_removed_as_it_ends(this_run_s: Path) -> None:
    with open(this_run_s / "python.exe", "rb"), pytest.raises(OSError):  # (a worker that is still ending: the caller lets it be)
        windows.cleanup_runtime()
    assert this_run_s.exists() and windows._bundle is None
    windows._bundle = this_run_s
    assert windows.cleanup_runtime() is True
    assert not this_run_s.exists()


def test_this_run_s_runtime_is_left_where_it_is_no_more_as_it_was_made(this_run_s: Path, elsewhere: Path, swap: Callable[[Path, Path], str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    before = all_in(this_run_s)
    give(this_run_s, OWN + "(A;OICI;FA;;;BU)")
    monkeypatch.setattr(video, "close_workers", lambda: None)
    monkeypatch.setattr(video, "_shutdown_deadline", None)
    with caplog.at_level(logging.INFO, logger="qkvm"):
        video.shutdown()
    assert all_in(this_run_s) == before
    assert len(caplog.records) == 1 and "\\" not in caplog.records[0].getMessage(), caplog.text


def test_nothing_can_be_put_in_its_place_while_it_is_removed_as_the_run_ends(this_run_s: Path, elsewhere: Path, swap: Callable[[Path, Path], str], monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []
    real = shutil.rmtree

    def removing(path: Any, *args: Any, **kwargs: Any) -> None:
        if not asked:
            asked.append(swap(this_run_s, elsewhere))
        real(path, *args, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", removing)
    with contextlib.suppress(OSError):
        windows.cleanup_runtime()
    assert asked == ["refused 32"] and (elsewhere / "x").exists() and not this_run_s.exists()


# --- a temporary folder on a drive that keeps no rights ----------------------------------------------------------------

THE_WORLDS = "D:(A;OICI;FA;;;WD)"  # (what Windows answers for each file and folder of a FAT or exFAT drive)
KEEPS_RIGHTS, HAS_LINKS = 0x8, 0x80
A_DISK, A_NETWORK, A_RAM_DISK, REMOTE = 0x7, 0x14, 0x24, 0x10  # (kinds of device, and the mark of one that is another computer's)


@pytest.fixture
def drive(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """What the drive says of itself, and Windows of the device it is on, is stood in for (no FAT or exFAT drive here); all
    the rest is real."""

    def says(system: str, flags: int, device: tuple[int, int] = (A_DISK, 0x220020)) -> None:
        def on(handle: Any, status: Any, about: Any, size: int, kind: int) -> int:
            assert (size, kind) == (8, 4)
            about[0], about[1] = device
            return 0

        monkeypatch.setattr(windows, "volume_device", on, raising=False)

        def answer(handle: Any, name: Any, size: int, serial: Any, longest: Any, said: Any, called: Any, length: int) -> int:
            said._obj.value, called.value = flags, system
            return 1

        monkeypatch.setattr(windows, "volume_information", answer)

    return says


def as_on_fat(root: Path) -> None:
    for path in (root, *(path for path in root.rglob("*") if path.is_dir())):
        give(path, THE_WORLDS)


@pytest.mark.parametrize("system", ["FAT", "FAT32", "exFAT"])
def test_on_a_drive_that_keeps_no_rights_this_run_s_runtime_is_removed_as_it_ends(system: str, this_run_s: Path, drive: Callable[..., None]) -> None:
    """It is nobody's there, as all is: each run left its 120 MB. Nor can anything there be a link that leads elsewhere."""
    as_on_fat(this_run_s)
    drive(system, 0x206)
    assert windows.cleanup_runtime() is True
    assert not this_run_s.exists()


def test_and_what_earlier_runs_left_there_is_swept(temporary: Path, drive: Callable[..., None]) -> None:
    ended, begun = left(temporary, "ended"), left(temporary, "begun" + video.RUNTIME_REMOVING)
    held = left(temporary, "held")
    for root in (ended, begun, held):
        as_on_fat(root)
    drive("exFAT", 0x206)
    with open(held / video.RUNTIME_HELD, "rb"):  # (a running qKVM's)
        assert sorted(video.sweep_runtimes(temporary)) == sorted([ended, begun])
    assert list(temporary.iterdir()) == [held]


@pytest.mark.parametrize(
    ("system", "flags"),
    [("NTFS", KEEPS_RIGHTS | HAS_LINKS), ("exFAT", KEEPS_RIGHTS), ("exFAT", HAS_LINKS), ("a system of another maker's", 0), ("", 0)],
    ids=["NTFS", "rights after all", "links after all", "another system", "no name"],
)
def test_on_any_other_drive_the_world_s_rights_are_not_a_runtime_s(system: str, flags: int, temporary: Path, drive: Callable[..., None]) -> None:
    root = left(temporary, "one")
    as_on_fat(root)
    before = all_in(root)
    drive(system, flags)
    assert video.sweep_runtimes(temporary) == [] and all_in(root) == before


@pytest.mark.parametrize(
    "device", [(A_DISK, REMOTE), (A_NETWORK, REMOTE), (A_NETWORK, 0), (0x2, 0), (0, 0)], ids=["a share as a disk", "a share", "a network", "a CD", "nothing told"]
)
def test_what_another_computer_calls_itself_is_not_taken_for_a_drive_without_links(device: tuple[int, int], temporary: Path, drive: Callable[..., None]) -> None:
    """A share, or a drive that remote desktop brings along: its name is what the other side says, which may follow links of its own."""
    root = left(temporary, "one")
    as_on_fat(root)
    before = all_in(root)
    drive("exFAT", 0x206, device)
    assert video.sweep_runtimes(temporary) == [] and all_in(root) == before


def test_nor_is_a_drive_whose_device_cannot_be_asked(temporary: Path, drive: Callable[..., None], monkeypatch: pytest.MonkeyPatch) -> None:
    root = left(temporary, "one")
    as_on_fat(root)
    drive("exFAT", 0x206)

    def refused(handle: Any, status: Any, about: Any, size: int, kind: int) -> int:
        about[0], about[1] = A_DISK, 0
        return -1073741811  # STATUS_INVALID_PARAMETER

    monkeypatch.setattr(windows, "volume_device", refused, raising=False)
    assert video.sweep_runtimes(temporary) == [] and root.exists()


def test_a_ram_disk_is_a_drive_of_this_computer_s(temporary: Path, drive: Callable[..., None]) -> None:
    root = left(temporary, "one")
    as_on_fat(root)
    drive("FAT32", 0x206, (A_RAM_DISK, 0))
    assert video.sweep_runtimes(temporary) == [root] and not root.exists()


def test_a_link_is_none_whatever_the_drive_says_of_itself(temporary: Path, elsewhere: Path, drive: Callable[..., None]) -> None:
    drive("exFAT", 0)
    link, root = temporary / "qkvm-video-runtime-link", left(temporary, "one")
    _winapi.CreateJunction(str(elsewhere), str(link))
    _winapi.CreateJunction(str(elsewhere), str(root / "in" / "out"))
    with windows.surely_own(link) as own:
        assert not own
    video.sweep_runtimes(temporary)
    assert (elsewhere / "x").exists() and link.exists()


def test_what_this_computer_s_own_drive_says_is_read(temporary: Path) -> None:
    """The call itself, which is stood in for above: of a drive with rights here, by a handle to one of its folders."""
    handle = windows._only_own(left(temporary, "one"), protected=True)
    try:
        flags, system = ctypes.c_uint32(), ctypes.create_unicode_buffer(64)
        assert windows.volume_information(handle, None, 0, None, None, ctypes.byref(flags), system, 64)
        assert system.value and flags.value & KEEPS_RIGHTS and not windows._no_rights_nor_links(handle)
        assert windows._on_a_disk_of_this_computer_s(handle)
    finally:
        windows.close_handle(handle)
