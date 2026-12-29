"""The video workers' runtime on Windows, a folder of the temporary folder with a copy of Python and PyAV, where its making
fails: a scanner keeps one of its files, or the disk is full. Each try left what it had made, 60 to 120 MB, and each device
looked at tried again within 30 seconds, some 14 GB an hour until the disk was full; and the tiles said it with whole paths.
(Elsewhere no such folder is made: the worker runs the installed Python and PyAV.)"""
from __future__ import annotations

from collections.abc import Iterator
import contextlib
import ctypes
import io
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any
import zipfile

import pytest

if sys.platform != "win32":
    pytest.skip("the runtime folder is made on Windows alone", allow_module_level=True)

from qkvm import _video_windows as windows
from qkvm import _video_worker, video

SCRIPT = Path(_video_worker.__file__)


@pytest.fixture
def temporary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A temporary folder of the test's own, no runtime made in it yet, and none of it kept after."""
    folder = tmp_path / "temporary"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    monkeypatch.setattr(windows, "_bundle", None)
    monkeypatch.setattr(windows, "_half_made", [])
    monkeypatch.setattr(windows, "_failed", None)
    monkeypatch.setattr(windows, "_failures", 0)
    monkeypatch.setattr(video, "_swept", True)
    yield folder
    windows.cleanup_runtime()


@pytest.fixture
def installed(tmp_path: Path) -> Path:
    """Where a stand-in of PyAV is installed: a source, and a library beside it."""
    package = tmp_path / "installed"
    (package / "av").mkdir(parents=True)
    (package / "av" / "__init__.py").write_text("MARK = 1\n", encoding="utf-8")
    (package / "av.libs").mkdir()
    (package / "av.libs" / "codec-1.dll").write_bytes(b"MZ" * 1000)
    return package


@contextlib.contextmanager
def kept(path: Path, share: int = 0) -> Iterator[None]:
    """A scanner has `path` open and shares it with nobody (or, `share` 1, for reading alone), until the end of this."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateFileW(str(path), ctypes.c_uint32(0x80000000), share, None, 3, 0, None)
    assert handle != ctypes.c_void_p(-1).value, ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        kernel.CloseHandle(handle)


def runtimes(folder: Path) -> list[Path]:
    return sorted(folder.glob("qkvm-video-runtime-*"))


# --- what a try that failed leaves -------------------------------------------------------------------------------------


def test_a_runtime_whose_making_fails_is_taken_away(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(windows, "MAKE_AGAIN", (0.0,))  # (the pause after a failure has tests of its own below)
    for _ in range(3):
        with kept(installed / "av.libs" / "codec-1.dll"), pytest.raises(OSError):
            windows.bundle(installed, SCRIPT)
        assert runtimes(temporary) == []
    root = windows.bundle(installed, SCRIPT)  # (the scanner has let go of it: it is made, and is there to stay)
    assert runtimes(temporary) == [root] and (root / "site-packages" / "av.libs" / "codec-1.dll").exists() and (root / "worker.py").exists()
    assert windows.bundle(installed, SCRIPT) == root


@pytest.mark.parametrize("reason", [ValueError("ZIP does not support timestamps before 1980"), MemoryError(), KeyboardInterrupt()], ids=lambda reason: type(reason).__name__)
def test_it_is_taken_away_whatever_the_reason(reason: BaseException, temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fails(*args: Any, **kwargs: Any) -> None:
        assert runtimes(temporary), "nothing was made yet: this looks at something else"
        raise reason

    monkeypatch.setattr(windows.zipfile.ZipFile, "writestr", fails)
    with pytest.raises((type(reason), OSError)):
        windows.bundle(installed, SCRIPT)
    assert runtimes(temporary) == [] and windows._bundle is None


def test_what_a_scanner_keeps_of_one_is_tried_again_and_never_more_than_two_stand(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The scanner has a file of each half-made runtime open as well, so it cannot be taken away for now."""
    monkeypatch.setattr(windows, "MAKE_AGAIN", (0.0,))
    with contextlib.ExitStack() as scanner:
        for tries, standing in ((1, 1), (2, 2), (3, 2), (4, 2)):
            with kept(installed / "av.libs" / "codec-1.dll"), pytest.raises(OSError), pytest.MonkeyPatch.context() as patched:
                real = windows.make_runtime_folder

                def watched(root: Path, real: Any = real) -> None:
                    real(root)
                    (root / "scanned").write_bytes(b"x")
                    scanner.enter_context(kept(root / "scanned", share=1))

                patched.setattr(windows, "make_runtime_folder", watched)
                windows.bundle(installed, SCRIPT)
            assert len(runtimes(temporary)) == standing, tries
        # Nothing is left of them but what is held (and nothing new is made beside the two, though the file is free now).
        assert [sorted(path.name for path in root.rglob("*")) for root in runtimes(temporary)] == [["scanned"], ["scanned"]]
        with pytest.raises(OSError, match="kept open by another program"):
            windows.bundle(installed, SCRIPT)
        assert len(runtimes(temporary)) == 2
    root = windows.bundle(installed, SCRIPT)  # (the scanner has let go of them)
    assert runtimes(temporary) == [root]


def test_what_is_left_of_one_is_taken_away_as_qkvm_stops(temporary: Path, installed: Path) -> None:
    left = temporary / "qkvm-video-runtime-half"
    windows.make_runtime_folder(left)
    (left / "python.exe").write_bytes(b"MZ")
    windows._half_made.append(left)
    root = windows.bundle(installed, SCRIPT)
    assert runtimes(temporary) == [root]
    windows.make_runtime_folder(left)
    windows._half_made.append(left)
    windows.cleanup_runtime()
    assert runtimes(temporary) == [] and windows._half_made == []


def test_what_is_left_of_one_is_taken_away_only_as_long_as_it_is_as_it_was_made(temporary: Path) -> None:
    """As any runtime (test_only_a_runtime_of_ones_own_is_removed): it may have stood there for minutes."""
    left = temporary / "qkvm-video-runtime-half"
    windows.make_runtime_folder(left)
    (left / "DLLs").mkdir()
    subprocess.run(["icacls", str(left / "DLLs"), "/grant", "*S-1-5-32-545:(OI)(CI)(M)"], check=True, capture_output=True)  # (others may write in it)
    windows._half_made.append(left)
    windows._clear_half_made()
    assert (left / "DLLs").exists() and windows._half_made == [left]
    subprocess.run(["icacls", str(left / "DLLs"), "/remove:g", "*S-1-5-32-545"], check=True, capture_output=True)
    windows._clear_half_made()
    assert not left.exists() and windows._half_made == []


def test_where_two_are_no_longer_as_they_were_made_it_is_said_so_and_what_to_do(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """They count as well: else each try left another 120 MB there for as long as something changes them. But nothing has
    them open, and they do not go by themselves: said to be "kept open", there was nothing a person could do about it."""
    monkeypatch.setattr(windows, "MAKE_AGAIN", (0.0,))
    others = "*S-1-5-32-545"
    for _ in range(2):
        with kept(installed / "av.libs" / "codec-1.dll"), pytest.raises(OSError), pytest.MonkeyPatch.context() as patched:
            real = windows._fill

            def changed(root: Path, *args: Any, real: Any = real) -> None:
                subprocess.run(["icacls", str(root), "/grant", f"{others}:(OI)(CI)(M)"], check=True, capture_output=True)
                real(root, *args)

            patched.setattr(windows, "_fill", changed)
            windows.bundle(installed, SCRIPT)
    left = runtimes(temporary)
    assert len(left) == 2
    for _ in range(2):
        with pytest.raises(OSError) as why:
            windows.bundle(installed, SCRIPT)
        assert "changed" in why.value.strerror and "kept open" not in why.value.strerror and "\\" not in why.value.strerror
        assert "delete" in why.value.strerror and video.RUNTIME_PREFIX in why.value.strerror and "start qKVM again" in why.value.strerror
        assert runtimes(temporary) == left
    shutil.rmtree(left[0])  # (one of them is enough)
    root = windows.bundle(installed, SCRIPT)
    assert runtimes(temporary) == sorted([left[1], root])


def test_a_runtime_is_held_from_before_its_first_file(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another qKVM of the account sweeps the temporary folder of runtimes nobody holds at any moment: also this one."""
    seen = []
    real = shutil.copyfile

    def copying(source: Any, target: Any, **kwargs: Any) -> Any:
        if not seen:
            (root,) = runtimes(temporary)
            with pytest.raises(PermissionError):
                (root / video.RUNTIME_HELD).unlink()
            seen.append([path.name for path in root.iterdir()])
        return real(source, target, **kwargs)

    monkeypatch.setattr(shutil, "copyfile", copying)
    windows.bundle(installed, SCRIPT)
    assert seen == [[video.RUNTIME_HELD]]


# --- its library, one archive --------------------------------------------------------------------------------------------


def in_library(root: Path) -> set[str]:
    (library,) = root.glob("python*.zip")
    with zipfile.ZipFile(library) as archive:
        return set(archive.namelist())


def test_a_scanner_that_reads_the_library_as_it_is_written_costs_no_video(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """It was closed and opened for writing once more, to add what was compiled: refused, where a scanner had it open
    meanwhile, and with it every worker."""
    seen: list[str] = []
    real = zipfile.ZipFile.close
    with contextlib.ExitStack() as scanner:

        def closed(self: zipfile.ZipFile) -> None:
            real(self)
            if self.mode == "w" and not seen:
                seen.append(str(self.filename))
                scanner.enter_context(kept(Path(seen[0]), share=1))  # (it shares the file for reading alone)

        monkeypatch.setattr(zipfile.ZipFile, "close", closed)
        root = windows.bundle(installed, SCRIPT)
        assert seen and {"enum.py", "enum.pyc"} <= in_library(root)


def test_a_library_that_cannot_be_opened_for_a_moment_is_never_left_empty(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Python's zipfile, refused a file it is to add to, makes it anew. The empty library was kept for as long as qKVM ran."""
    refused: list[Any] = []
    real = io.open

    def once(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if mode == "r+b" and str(file).endswith(".zip") and not refused:
            refused.append(file)
            raise PermissionError(13, "Permission denied", str(file))
        return real(file, mode, *args, **kwargs)

    monkeypatch.setattr(io, "open", once)
    try:
        root = windows.bundle(installed, SCRIPT)
    except OSError:
        return  # (not made, and said: that is all right)
    assert "encodings/__init__.py" in in_library(root)


def test_a_library_what_was_compiled_cannot_be_written_to_is_not_used(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What the disk had no more room for may be missing from its middle."""
    refused: list[str] = []
    real = zipfile.ZipFile.writestr

    def full(self: zipfile.ZipFile, name: Any, *args: Any, **kwargs: Any) -> None:
        if (named := str(getattr(name, "filename", name))).endswith(".pyc"):
            refused.append(named)
            raise OSError(28, "No space left on device")
        real(self, name, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "writestr", full)
    with pytest.raises(OSError, match="No space left on device"):
        windows.bundle(installed, SCRIPT)
    assert len(refused) == 1 and runtimes(temporary) == [] and windows._bundle is None


def test_a_folder_of_the_library_that_cannot_be_read_ends_the_making(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Python on a share, say. The folder was left out without a word, and what lacked it was kept for as long as qKVM ran:
    without this one no worker starts."""
    asked: list[Path] = []
    real = os.scandir

    def looking(path: Any = ".") -> Any:
        if Path(path) == Path(sys.base_prefix) / "Lib" / "encodings":
            asked.append(Path(path))
            raise OSError(59, "An unexpected network error occurred", str(path))
        return real(path)

    with monkeypatch.context() as patched:
        patched.setattr(os, "scandir", looking)
        with pytest.raises(OSError, match=r"An unexpected network error occurred \(encodings\)"):
            windows.bundle(installed, SCRIPT)
    assert asked and runtimes(temporary) == [] and windows._bundle is None
    monkeypatch.setattr(windows, "_not_before", 0.0)  # (the pause after a failure has tests of its own below)
    assert {"encodings/__init__.py", "encodings/utf_8.pyc"} <= in_library(windows.bundle(installed, SCRIPT))


# --- made, and damaged after it -------------------------------------------------------------------------------------------


def test_a_lost_file_no_worker_needs_costs_no_video_however_many_run(temporary: Path) -> None:
    """Something clears old files out of the temporary folder, or takes one out of each runtime as soon as it is made. A runtime
    given up for that, and the pause before another, kept other tiles dark that needed nothing of what was lost."""
    picture, lost = (3, 64, 64, 0, 5, bytes(64 * 64 * 3)), 0
    with contextlib.ExitStack() as running:
        for _ in range(4):
            worker = video.Worker()
            running.callback(worker.close)
            assert worker.request(*picture)[:2] == (64, 64)
            for root in runtimes(temporary):
                if (file := root / "DLLs" / "_sqlite3.pyd").exists():
                    file.unlink()
                    lost += 1
    assert lost and len(runtimes(temporary)) <= 2


# --- the tries ----------------------------------------------------------------------------------------------------------


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The monotonic clock, to be set: it stands still otherwise."""
    at = [time.monotonic()]
    monkeypatch.setattr(time, "monotonic", lambda: at[0])
    return at


@pytest.fixture
def made(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Each runtime that is begun."""
    begun: list[Path] = []
    real = windows.make_runtime_folder

    def making(root: Path) -> None:
        begun.append(root)
        real(root)

    monkeypatch.setattr(windows, "make_runtime_folder", making)
    return begun


def test_after_a_failed_making_the_next_try_waits_longer_each_time(temporary: Path, installed: Path, clock: list[float], made: list[Path]) -> None:
    """Each writes some 90 MB; a device looked at asks for a worker again after half a second to 30."""
    with kept(installed / "av.libs" / "codec-1.dll"):
        with pytest.raises(OSError) as first:
            windows.bundle(installed, SCRIPT)
        for tries, pause in ((1, 10), (2, 60), (3, 300), (4, 300), (5, 300)):
            assert len(made) == tries
            clock[0] += pause - 0.1
            with pytest.raises(OSError) as meanwhile:
                windows.bundle(installed, SCRIPT)
            assert len(made) == tries, "tried again before its time"
            assert (meanwhile.value.errno, meanwhile.value.strerror) == (first.value.errno, first.value.strerror)  # (the last try's reason)
            clock[0] += 0.2
            with pytest.raises(OSError):
                windows.bundle(installed, SCRIPT)
    clock[0] += 301
    root = windows.bundle(installed, SCRIPT)
    assert runtimes(temporary) == [root] and len(made) == 7


def test_all_devices_have_one_try_together(temporary: Path, installed: Path, made: list[Path]) -> None:
    """Sixteen tiles looked at at once: one of them makes the runtime, and all are told what became of it."""
    said = []

    def asks() -> None:
        try:
            windows.bundle(installed, SCRIPT)
        except OSError as error:
            said.append(error.strerror)

    with kept(installed / "av.libs" / "codec-1.dll"):
        tiles = [threading.Thread(target=asks) for _ in range(16)]
        for tile in tiles:
            tile.start()
        for tile in tiles:
            tile.join(timeout=120)
    assert len(made) == 1 and len(said) == 16 and len(set(said)) == 1, (len(made), said)


# --- what is said of it --------------------------------------------------------------------------------------------------


@pytest.fixture
def pyav_there(installed: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The video workers of this process take the stand-in of PyAV for the installed one, and none has been tried yet."""
    found = SimpleNamespace(origin=str(installed / "av" / "__init__.py"))
    monkeypatch.setattr(video, "importlib", SimpleNamespace(util=SimpleNamespace(find_spec=lambda name: found)))
    monkeypatch.setattr(video, "_unavailable", None)
    return installed


def test_it_is_said_in_words_with_no_path_and_once(temporary: Path, pyav_there: Path, caplog: pytest.LogCaptureFixture) -> None:
    """It was the whole list of what could not be copied, from where and to where, the account's own folder in each; and new
    in the log at every try, as the runtime's folder has another name each time."""
    said = []
    with caplog.at_level(logging.INFO, logger="qkvm"):
        with kept(pyav_there / "av.libs" / "codec-1.dll"):
            for _ in range(3):
                with pytest.raises(video.VideoUnavailable) as failed:
                    video.Worker()
                said.append(failed.value.reason)
    assert set(said) == {"the video worker could not be started: the copy of its files in the temporary folder could not be made: Permission denied (codec-1.dll)"}
    assert video.unavailable() == said[0]
    logged = [record.getMessage() for record in caplog.records]
    assert logged == ["Video cannot start on this computer: " + said[0]]


def test_the_first_file_that_cannot_be_copied_ends_it(temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """All the others were tried as well: with the disk full, some three hundred of them."""
    for number in range(20):
        (installed / "av.libs" / f"more-{number}.dll").write_bytes(b"MZ")
    refused = []
    real = shutil.copyfile
    # (Python's own copying as well, by whatever way it takes: a file is made for each.)

    def full(source: Any, target: Any, **kwargs: Any) -> Any:
        if "av.libs" not in str(target):
            return real(source, target, **kwargs)
        refused.append(target)
        raise OSError(28, "No space left on device", str(target))

    monkeypatch.setattr(shutil, "copyfile", full)
    monkeypatch.setattr(shutil, "copy2", full)
    with pytest.raises(OSError) as failed:
        windows.bundle(installed, SCRIPT)
    assert len(refused) == 1 and failed.value.errno == 28
    assert "No space left on device" in failed.value.strerror and str(temporary) not in failed.value.strerror


@pytest.mark.parametrize("reason", [MemoryError(), ValueError("D:\\a folder\\of one's\\x"), FileNotFoundError(2, "No usable temporary directory found in [D:\\a folder\\of one's]")], ids=lambda reason: type(reason).__name__)
def test_whatever_the_reason_no_path_is_said(reason: Exception, temporary: Path, installed: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fails(*args: Any, **kwargs: Any) -> None:
        raise reason

    monkeypatch.setattr(windows.zipfile.ZipFile, "writestr", fails)
    with pytest.raises(OSError) as failed:
        windows.bundle(installed, SCRIPT)
    assert failed.value.strerror == f"the copy of its files in the temporary folder could not be made: {type(reason).__name__}"


# --- what earlier versions left ----------------------------------------------------------------------------------------


def left_by_an_earlier_run(folder: Path, name: str, *files: str) -> Path:
    root = folder / f"qkvm-video-runtime-{name}"
    windows.make_runtime_folder(root)
    (root / "DLLs").mkdir()
    for each in ("python.exe", "DLLs/_ctypes.pyd", *files):
        (root / each).write_bytes(b"x")
    return root


def test_a_half_made_runtime_an_older_qkvm_left_is_removed_an_hour_later(temporary: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Until 0.6.0 the mark came last, so that what a failed making left has none, and was kept until the computer had
    started again. Its worker.py, copied after all the rest, is what tells it from one an older qKVM made and still uses."""
    half = left_by_an_earlier_run(temporary, "half")
    whole = left_by_an_earlier_run(temporary, "whole", "worker.py")
    monkeypatch.setattr(video, "_booted_at", lambda: 0.0)  # (the computer has not started since)
    now = time.time
    for minutes, removed in ((0, []), (59, []), (61, [half])):  # (it may be one being made this moment)
        with pytest.MonkeyPatch.context() as later:
            later.setattr(time, "time", lambda ahead=60 * minutes: now() + ahead)
            assert video.sweep_runtimes(temporary) == removed, minutes
    assert runtimes(temporary) == [whole]
