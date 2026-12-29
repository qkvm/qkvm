"""An install that is cut off, by a stop or as qKVM listens again, changes nothing more, and what is said of it is what came of it.

What waits for an install is cut off, its thread is not (Python has no way to). It went on and gave the version its name and
the note, and the page and the activity log said that it was stopped and had to be installed again (found by the reviews of
2026-12-25). It asks before each thing it changes now, and the last step is waited for and said as it ended; where it has
not ended by then, that it is not known, and nothing else is begun until it has (the merged review, 2). And one that is killed
over a version that is there already leaves no half of it (3).

Nor does one that failed: where no thread could be started for a step of it, the pool kept that step, and the next thread to come
free did it. The last one so named a version that was said to have failed, and the next start of qKVM ran it.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import os
import random
import shutil
import threading
import time
import zipfile
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from qkvm import __main__ as starter
from qkvm import server, vault
from qkvm import update as update_module
from qkvm.update import UpdateError, Updater
from tests.fake_github import FakeGitHub, make_wheel
from tests.no_threads import FewThreads
from tests.test_update import updater
from tests.test_wall import PASSWORD, wall
from tests.test_what_an_admin_asked_for_is_not_done_once_they_may_not import an_update_to_install, written

NEW = make_wheel("9.9.9", extra={f"qkvm/part{n}.py": f"NUMBER = {n}\n".encode() for n in range(12)})


@pytest.fixture
def github() -> Iterator[FakeGitHub]:
    github = FakeGitHub().start()
    github.publish("9.9.9", NEW)
    yield github
    github.stop()


class Held:
    """The first call of update.py's `what` that `when` picks (by its arguments), held in its thread until `let_go`."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, what: str, when: Callable[..., bool]) -> None:
        self.reached, self.let_go = threading.Event(), threading.Event()
        real = getattr(update_module, what)

        def held(*args: Any, **kwargs: Any) -> Any:
            if not self.reached.is_set() and when(*args):
                self.reached.set()
                assert self.let_go.wait(60)
            return real(*args, **kwargs)

        monkeypatch.setattr(update_module, what, held)


def before_the_name(data: Path) -> Callable[..., bool]:
    return lambda folder: folder.name != "updates"


def after_the_name(data: Path) -> Callable[..., bool]:
    return lambda folder: folder.name == "updates"


def after_the_note(data: Path) -> Callable[..., bool]:
    return lambda folder: folder.name == "updates" and (starter.pointer(data) or {}).get("version") == "9.9.9"


def as_it_writes_the_note(data: Path) -> Callable[..., bool]:
    return lambda file, _said: file.name == "current.json"


def with_the_one_before(github: FakeGitHub, data: Path) -> Updater:
    """An updater that has found 9.9.9, of a wall that runs 9.9.8 from updates/."""
    Updater(data, "", current="1.0.0")._activate("9.9.8", make_wheel("9.9.8"))
    starter.proven(data, "9.9.8")
    update = updater(github, data)
    asyncio.run(update.check())
    return update


def is_whole(data: Path) -> bool:
    """Whether what a start runs is 9.9.9, with every file of its package as it came."""
    version = data / "updates" / "9.9.9"
    package = zipfile.ZipFile(io.BytesIO(NEW))
    return starter.active_update(data) == version / "qkvm" and all((version / name).is_file() and (version / name).read_bytes() == package.read(name) for name in package.namelist())


async def cut_off(update: Updater, held: Held, let_go: Callable[[], None]) -> None:
    """An install that is cut off as `held` has its thread; `let_go` is called then."""
    work = asyncio.ensure_future(update.install())
    while not held.reached.is_set():
        assert not work.done()
        await asyncio.sleep(0.005)
    work.cancel()
    let_go()
    with pytest.raises(asyncio.CancelledError):
        await work


@pytest.mark.parametrize("moment", [before_the_name, after_the_name])
def test_one_that_is_cut_off_before_the_note_names_it_is_not_installed(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: Callable[[Path], Callable[..., bool]]) -> None:
    data = tmp_path / "data"
    update = with_the_one_before(github, data)
    (data / "updates" / "9.9.9").mkdir()  # (as one that was gone back from leaves it)
    held = Held(monkeypatch, "_settle", moment(data))
    asyncio.run(cut_off(update, held, lambda: threading.Timer(0.2, held.let_go.set).start()))  # (the loop's end waits for the thread)
    assert update.state == "failed" and "stopped before it was done" in (update.error or "") and update.available
    assert (data / "updates" / "9.9.9" / "qkvm").exists() is (moment is after_the_name) and (data / "updates" / "9.9.9").exists()
    assert (starter.pointer(data) or {})["version"] == "9.9.8" and starter.active_update(data) == data / "updates" / "9.9.8" / "qkvm"
    assert asyncio.run(update.install()) == "9.9.9" and is_whole(data)


def test_one_that_is_cut_off_once_the_note_names_it_is_installed_and_said_so(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    update = with_the_one_before(github, data)
    (data / "updates" / "9.9.7").mkdir()
    held = Held(monkeypatch, "_settle", after_the_note(data))
    asyncio.run(cut_off(update, held, lambda: threading.Timer(0.2, held.let_go.set).start()))
    said = update.view()
    assert (said["state"], said["installed"], said["error"], said["available"]) == ("ready", "9.9.9", None, False)
    assert is_whole(data) and (data / "updates" / "9.9.7").exists()  # (what is older goes with the next one)


@pytest.mark.parametrize("fails", [False, True])
def test_one_whose_last_step_does_not_end_in_time_is_said_neither_way_until_it_has(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fails: bool) -> None:
    # A disk that takes longer over the note than the wait: it was said to have failed, and the next start ran it.
    data, full, real = tmp_path / "data", [fails], update_module._write_private
    update = with_the_one_before(github, data)
    (data / "updates" / "9.9.9" / "qkvm").mkdir(parents=True)  # (one that is there already steps aside)

    def write(file: Path, said: bytes) -> None:
        if file.name == "current.json" and full[0]:
            raise OSError(28, "No space left on device")
        real(file, said)

    monkeypatch.setattr(update_module, "_write_private", write)
    monkeypatch.setattr(update_module, "LAST_STEP_WITHIN", 0.2)
    held = Held(monkeypatch, "_write_private", as_it_writes_the_note(data))

    async def cut() -> None:
        await cut_off(update, held, lambda: None)
        said = update.view()
        assert (said["state"], said["installed"]) == ("idle", None) and "Whether version 9.9.9 was installed is not known" in said["error"]
        for another in (update.install, update.check):  # (its thread writes there still)
            with pytest.raises(UpdateError, match="already under way"):
                await another()
        assert update.view() == said and (data / "updates" / "9.9.9.old").exists()
        held.let_go.set()

    asyncio.run(cut())  # (whose end waits for the thread, as the wall's does)
    said = update.view()
    if fails:
        assert said["state"] == "failed" and "stopped before it was done" in said["error"] and said["available"]
        assert starter.active_update(data) == data / "updates" / "9.9.8" / "qkvm"
        full[0] = False
        assert asyncio.run(update.install()) == "9.9.9"
        assert sorted(each.name for each in (data / "updates").iterdir()) == ["9.9.8", "9.9.9", "current.json"]
    else:
        assert (said["state"], said["installed"], said["error"], said["available"]) == ("ready", "9.9.9", None, False)
        asyncio.run(update.check())  # (nothing is under way any more)
    assert is_whole(data)


def test_one_that_is_installed_and_has_not_ended_is_said_to_be_and_nothing_else_is_begun_beside_it(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    update = with_the_one_before(github, data)
    monkeypatch.setattr(update_module, "LAST_STEP_WITHIN", 0.2)
    held = Held(monkeypatch, "_settle", after_the_note(data))

    async def cut() -> None:
        await cut_off(update, held, lambda: None)
        assert (update.state, update.view()["state"], update.installed) == ("ready", "ready", "9.9.9")
        with pytest.raises(UpdateError, match="already under way"):
            await update.check()
        held.let_go.set()

    asyncio.run(cut())
    asyncio.run(update.check())
    assert is_whole(data) and update.installed == "9.9.9"


def test_a_last_step_that_had_not_begun_as_it_was_cut_off_changes_nothing_later(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Every thread the loop has was busy.)
    data, busy = tmp_path / "data", threading.Event()
    update = with_the_one_before(github, data)
    monkeypatch.setattr(update_module, "LAST_STEP_WITHIN", 0.2)
    before = sorted(each.name for each in (data / "updates").iterdir())

    async def cut() -> None:
        only = ThreadPoolExecutor(max_workers=1)
        asyncio.get_running_loop().set_default_executor(only)
        asked: list[int] = []

        def still() -> bool:
            asked.append(only.submit(busy.wait, 60) and 1 if asked else 0)  # (asked the second time right before the last step)
            return True

        work = asyncio.ensure_future(update.install(still))
        while len(asked) < 2:
            assert not work.done()
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.05)
        work.cancel()
        with pytest.raises(asyncio.CancelledError):
            await work
        assert update.state == "failed" and "stopped before it was done" in (update.error or "")
        # (The next install has begun as the step gets its thread: it does not go on as that one's.)
        again = asyncio.ensure_future(update.install())
        await asyncio.sleep(0)
        assert update.state == "installing"
        busy.set()
        await asyncio.to_thread(lambda: None)  # (behind the step, in the one thread there is)
        assert sorted(each.name for each in (data / "updates").iterdir()) == sorted([*before, "9.9.9.tmp"])
        assert await again == "9.9.9"

    asyncio.run(cut())
    assert is_whole(data)


class Killed(BaseException):
    """The process ended here."""


def killed_after(patch: pytest.MonkeyPatch, changes: int) -> None:
    """After so many changes to the disk none is made any more, as where the computer lost its power."""
    left = [changes]

    def counted(real: Callable[..., Any]) -> Callable[..., Any]:
        def change(*args: Any, **kwargs: Any) -> Any:
            if left[0] <= 0:
                raise Killed
            left[0] -= 1
            return real(*args, **kwargs)

        return change

    for name in ("rename", "replace", "unlink", "rmdir", "mkdir"):
        patch.setattr(os, name, counted(getattr(os, name)))


def files(version: Path) -> dict[str, bytes]:
    return {file.relative_to(version).as_posix(): file.read_bytes() for file in version.rglob("*") if file.is_file()}


def test_one_over_a_version_that_is_there_already_leaves_no_half_of_it_wherever_it_is_killed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A version a start passed over (its folder was open to others) is offered and installed again. Its old folder was removed
    # first: killed in that, half a version stayed under the name the note named, and the next start ran it.
    base = tmp_path / "base"
    Updater(base, "", current="1.0.0")._activate("9.9.9", make_wheel("9.9.9", extra={f"qkvm/old{n}.py": b"OLD = True\n" for n in range(12)}))
    starter.proven(base, "9.9.9")
    old, new = files(base / "updates" / "9.9.9"), None
    found: list[str] = []
    for changes in range(500):
        data = tmp_path / f"data{changes}"
        shutil.copytree(base, data)
        update = Updater(data, "", current="1.0.0")
        staged = update._stage("9.9.9", NEW, None)
        new = new or files(staged)
        ended = True
        with monkeypatch.context() as patch:
            killed_after(patch, changes)
            try:
                update._activate("9.9.9", staged)
            except Killed:
                ended = False
        runs = starter.active_update(data)
        has = None if runs is None else files(runs.parent)
        found.append("none" if has is None else "old" if has == old else "new" if has == new else f"half, after {changes}")
        if ended:
            break
        Updater(data, "", current="1.0.0")._activate("9.9.9", NEW)  # (and the next one puts it right, and leaves nothing lying about)
        assert files(data / "updates" / "9.9.9") == new and [each.name for each in (data / "updates").iterdir() if each.is_dir()] == ["9.9.9"], changes
    assert [each for each in found if each.startswith("half")] == []
    assert found[0] == "old" and "none" in found and found[-1] == "new" and len(found) > len(old)  # (every step of the removal too)


def test_a_version_that_does_not_get_its_name_leaves_the_one_that_was_there(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(update_module, "PLACE_WAITS", (0.01,))
    data, real = tmp_path / "data", Path.rename
    update = Updater(data, "", current="1.0.0")
    update._activate("9.9.9", make_wheel("9.9.9"))
    old, staged = files(data / "updates" / "9.9.9"), update._stage("9.9.9", NEW, None)

    def refused(self: Path, target: Any) -> Any:
        if self.name == "9.9.9.tmp":
            raise PermissionError(13, "refused by the test")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", refused)
    with pytest.raises(PermissionError):
        update._activate("9.9.9", staged)
    assert files(data / "updates" / "9.9.9") == old and not (data / "updates" / "9.9.9.old").exists()


@pytest.mark.parametrize(
    ("what", "moment", "event"),
    [("_settle", after_the_name, "update_failed"), ("_settle", after_the_note, "update_installed"), ("_write_private", as_it_writes_the_note, "update_cut_off")],
)
def test_the_activity_log_says_what_came_of_one_that_a_stop_cut_off(
    github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str, moment: Callable[[Path], Callable[..., bool]], event: str
) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(update_module, "DEFAULT_REPO", "")
    monkeypatch.setattr(server, "BACKGROUND_OWED", 0.1)
    with ThreadPoolExecutor(max_workers=1) as other_thread:
        with wall(tmp_path) as admin:
            update = an_update_to_install(admin, github, tmp_path)
            held = Held(monkeypatch, what, moment(tmp_path))
            asked = other_thread.submit(lambda: admin.post("/api/v1/update/install", json={"password": PASSWORD}))
            assert held.reached.wait(30)
            if event == "update_cut_off":

                def once_it_is_waited_for_no_longer() -> None:
                    while update.state == "installing" and not held.let_go.wait(0.01):
                        pass
                    held.let_go.set()

                monkeypatch.setattr(update_module, "LAST_STEP_WITHIN", 0.2)
                threading.Thread(target=once_it_is_waited_for_no_longer, daemon=True).start()
            else:
                threading.Timer(1.0, held.let_go.set).start()  # (by then the stop has cut it off)
        with contextlib.suppress(Exception):  # (what whoever asked is told as the wall goes is not looked at here)
            asked.result(timeout=30)
    with wall(tmp_path) as admin:
        (entry,) = written(admin, "update_failed", "update_installed", "update_cut_off")
        assert entry["event"] == event and ("is not known" in entry.get("note", "")) is (event == "update_cut_off"), entry


def test_whatever_the_moment_what_is_said_is_what_came_of_it(github: FakeGitHub, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed = random.randrange(10**9)
    chance = random.Random(seed)

    def slowed(what: str) -> None:
        real = getattr(update_module, what)

        def later(*args: Any, **kwargs: Any) -> Any:
            time.sleep(chance.uniform(0, 0.008))
            return real(*args, **kwargs)

        monkeypatch.setattr(update_module, what, later)

    for what in ("_settle", "_write_private"):
        slowed(what)
    monkeypatch.setattr(Updater, "_try", lambda self, *args: None)  # (a process each: too long for this many)

    async def cut_at_some_moment(update: Updater) -> None:
        work = asyncio.ensure_future(update.install())
        while not work.done() and not (update.progress or "").startswith("Installing"):
            await asyncio.sleep(0.001)
        await asyncio.sleep(chance.uniform(0, 0.12))
        work.cancel()
        with contextlib.suppress(asyncio.CancelledError):  # (or it was done by then)
            await work

    for n in range(25):
        data = tmp_path / f"data{n}"
        update = with_the_one_before(github, data)
        asyncio.run(cut_at_some_moment(update))  # (whose end waits for the thread, as the wall's does)
        now = (update.state, update.installed, (starter.pointer(data) or {})["version"])
        assert now in {("ready", "9.9.9", "9.9.9"), ("failed", None, "9.9.8")}, (seed, n, now)
        if update.state == "failed":
            assert starter.active_update(data) == data / "updates" / "9.9.8" / "qkvm", (seed, n)
            assert asyncio.run(update.install()) == "9.9.9", (seed, n)
        assert is_whole(data), (seed, n)


@pytest.mark.parametrize("step", ["the unpacking", "the last one"])
def test_a_step_that_found_no_thread_is_not_done_by_the_next_one_that_comes_free(github: FakeGitHub, tmp_path: Path, step: str) -> None:
    data = tmp_path / "data"
    update = with_the_one_before(github, data)
    before = starter.pointer(data)

    async def fails() -> Exception:
        pool, asked = FewThreads(1), []

        def still() -> bool:  # (asked right before the unpacking, and right before the last step)
            asked.append(1)
            if len(asked) == (1 if step == "the unpacking" else 2):
                pool.hold()
                asyncio.get_running_loop().set_default_executor(pool)
            return True

        try:
            with pytest.raises((UpdateError, RuntimeError)) as failed:
                await update.install(still)
            assert pool.refused
            return failed.value
        finally:
            pool.came_free()

    error = asyncio.run(fails())
    assert starter.pointer(data) == before, "said to have failed, and the next start runs it"
    assert step == "the last one" or not (data / "updates" / "9.9.9.tmp").exists(), "unpacked after all, maybe into the next install"
    assert isinstance(error, UpdateError) and update.state == "failed" and "can't start new thread" in (update.error or ""), update.error
    assert asyncio.run(update.install()) == "9.9.9" and is_whole(data)
    assert sorted(each.name for each in (data / "updates").iterdir()) == ["9.9.8", "9.9.9", "current.json"]
