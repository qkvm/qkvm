"""An update takes its name though another program is reading its files at that moment (found by the 30 rounds of 2026-12-25).

Windows renames no folder in which any program has a file open, and replaces no file that is. What an install just unpacked may
be read by another for a moment, soon after it is written: a search index, a virus scanner, a backup. The one try there was
ended an install with "Access is denied" in two of 60 rounds of the tests that install. It is tried again for a few seconds
now, and what was judged before the first try is judged again before each further one.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import __main__ as starter
from qkvm import update as update_module
from qkvm.update import UpdateError, Updater
from tests.fake_github import FakeGitHub, make_wheel
from tests.test_an_update_goes_only_where_a_start_runs_one import after, opened
from tests.test_update import updater

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="elsewhere an open file keeps nothing from being renamed")
READ, ALL_SHARED = 0x80000000, 7  # how the search index and a virus scanner open a file: to read it, everything left to others


@pytest.fixture
def github() -> Iterator[FakeGitHub]:
    server = FakeGitHub().start()
    server.publish("9.9.9", make_wheel("9.9.9"))
    yield server
    server.stop()


class Reader:
    """Another program that has a file open, until `let_go`."""

    def __init__(self, file: Path, shared: int = ALL_SHARED) -> None:
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel.CreateFileW.restype = ctypes.c_void_p
        self.handle = self.kernel.CreateFileW(str(file), READ, shared, None, 3, 0x80, None)
        assert self.handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()

    def let_go(self) -> None:
        if self.handle is not None:
            self.kernel.CloseHandle(ctypes.c_void_p(self.handle))
        self.handle = None


def refusals(monkeypatch: pytest.MonkeyPatch, method: str, then: Any) -> list[str]:
    """The renames (Path.rename) or replaces (Path.replace) Windows refused, by the name that was to be given; `then` is called after each.
    (The first is the test's own reader's. More may follow: the search index or a virus scanner reads there for a moment too.)"""
    seen: list[str] = []
    real = getattr(Path, method)

    def asked(self: Path, target: Any) -> Any:
        try:
            return real(self, target)
        except PermissionError:
            seen.append(Path(target).name)
            then()
            raise

    monkeypatch.setattr(Path, method, asked)
    return seen


@pytest.mark.parametrize("file", ["qkvm/cli.py", "qkvm/static/index.html", "qkvm-9.9.9.dist-info/METADATA"])
def test_a_version_takes_its_name_once_its_reader_lets_go(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file: str) -> None:
    update = updater(github, tmp_path / "data")
    asyncio.run(update.check())
    readers: list[Reader] = []
    after(monkeypatch, "_try", lambda staged: readers.append(Reader(staged / file)))
    refused = refusals(monkeypatch, "rename", lambda: readers[0].let_go())
    assert asyncio.run(update.install()) == "9.9.9"
    assert refused[0] == "9.9.9" and update.view()["error"] is None
    assert starter.active_update(tmp_path / "data") == tmp_path / "data" / "updates" / "9.9.9" / "qkvm"


@pytest.mark.parametrize("shared", [ALL_SHARED, 3])  # (3: it may not be deleted meanwhile, as where Python reads it)
def test_a_folder_of_the_same_version_steps_aside_once_its_reader_lets_go(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared: int) -> None:
    # (Removed where it lay, it left the file that was read, and the new one's rename onto that was not tried again.)
    data = tmp_path / "data"
    Updater(data, "", current="1.0.0")._activate("9.9.9", make_wheel("9.9.9"))
    update = updater(github, data)
    asyncio.run(update.check())
    reader = Reader(data / "updates" / "9.9.9" / "qkvm" / "cli.py", shared)
    refused = refusals(monkeypatch, "rename", reader.let_go)
    try:
        assert asyncio.run(update.install()) == "9.9.9"
    finally:
        reader.let_go()
    assert refused[0] == "9.9.9.old" and [each.name for each in (data / "updates").iterdir() if each.is_dir()] == ["9.9.9"]


def test_what_an_earlier_one_left_aside_is_waited_for_as_well(tmp_path: Path) -> None:
    data = tmp_path / "data"
    update = Updater(data, "", current="1.0.0")
    update._activate("9.9.9", make_wheel("9.9.9"))
    left = data / "updates" / "9.9.9.old" / "qkvm"
    left.mkdir(parents=True)
    (left / "cli.py").write_text("", encoding="utf-8")
    reader = Reader(left / "cli.py", 3)
    letting_go = threading.Timer(0.25, reader.let_go)
    letting_go.start()
    try:
        update._activate("9.9.9", make_wheel("9.9.9"))
    finally:
        letting_go.join()
    assert [each.name for each in (data / "updates").iterdir() if each.is_dir()] == ["9.9.9"]


def test_the_note_of_the_version_is_written_once_its_reader_lets_go_and_from_what_it_says_by_then(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    first = Updater(data, "", current="1.0.0")
    first._activate("9.9.8", make_wheel("9.9.8"))
    note = data / "updates" / "current.json"
    update = updater(github, data)
    asyncio.run(update.check())
    readers: list[Reader] = []
    after(monkeypatch, "_try", lambda staged: readers.append(Reader(note, 3)))  # (as Python reads a file: not to be deleted meanwhile)

    def lets_go() -> None:
        readers[0].let_go()
        starter.proven(data, "9.9.8")  # (what the starter writes there half a minute into a start)

    refused = refusals(monkeypatch, "replace", lets_go)
    assert asyncio.run(update.install()) == "9.9.9"
    assert refused[0] == "current.json"
    assert json.loads(note.read_text(encoding="utf-8")) == {"version": "9.9.9", "previous": "9.9.8", "previous_proven": True}
    assert not list((data / "updates").glob(".qkvm-update-*"))


def test_one_that_is_held_on_to_is_refused_in_the_end_and_nothing_is_named(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_module, "PLACE_WAITS", (0.01, 0.01))
    update = updater(github, tmp_path / "data")
    asyncio.run(update.check())
    readers: list[Reader] = []
    after(monkeypatch, "_try", lambda staged: readers or readers.append(Reader(staged / "qkvm" / "cli.py")))  # (the first time)
    refused = refusals(monkeypatch, "rename", lambda: None)
    try:
        with pytest.raises(UpdateError, match="denied"):
            asyncio.run(update.install())
    finally:
        readers[0].let_go()
    assert refused == ["9.9.9"] * 3 and update.view()["state"] == "failed"
    assert starter.pointer(tmp_path / "data") is None and not (tmp_path / "data" / "updates" / "9.9.9").exists()
    assert asyncio.run(update.install()) == "9.9.9"  # (and the next time nobody reads it)


def test_what_was_judged_before_it_waited_is_judged_again(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    update = updater(github, data)
    asyncio.run(update.check())
    readers: list[Reader] = []
    after(monkeypatch, "_try", lambda staged: readers.append(Reader(staged / "qkvm" / "cli.py")))

    def lets_go() -> None:
        readers[0].let_go()
        opened(data)  # (whoever may write there now could have put another in its place)

    refused = refusals(monkeypatch, "rename", lets_go)
    with pytest.raises(UpdateError, match="can be written to by other"):
        asyncio.run(update.install())
    assert refused == ["9.9.9"] and starter.pointer(data) is None and not (data / "updates" / "9.9.9").exists()


def test_one_that_is_cut_off_waits_no_longer_and_names_nothing(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (A stop of qKVM waits for the thread: it would for as long as the tries take.)
    monkeypatch.setattr(update_module, "PLACE_WAITS", (30.0,))
    data = tmp_path / "data"
    update = updater(github, data)
    asyncio.run(update.check())
    readers: list[Reader] = []
    after(monkeypatch, "_try", lambda staged: readers.append(Reader(staged / "qkvm" / "cli.py")))
    refused = refusals(monkeypatch, "rename", lambda: None)

    async def cut_off() -> float:
        work = asyncio.ensure_future(update.install())
        while not refused:
            await asyncio.sleep(0.01)
        began = time.monotonic()
        work.cancel()
        with pytest.raises(asyncio.CancelledError):
            await work
        return began

    began = asyncio.run(cut_off())  # (whose end waits for the thread)
    assert time.monotonic() - began < 15
    readers[0].let_go()
    assert update.state == "failed" and refused == ["9.9.9"]
    assert starter.pointer(data) is None and not (data / "updates" / "9.9.9").exists()


def test_it_waits_no_longer_than_a_few_seconds_and_not_on_the_walls_own_loop() -> None:
    assert sum(update_module.PLACE_WAITS) < 5
    threads: list[str] = []

    def refused() -> None:
        threads.append(threading.current_thread().name)
        if len(threads) == 1:
            raise PermissionError(13, "Access is denied", os.devnull)

    asyncio.run(asyncio.to_thread(update_module._put_in_place, refused, threading.Event()))
    assert len(threads) == 2 and threading.main_thread().name not in threads
