"""On Windows with an older Python, the wall's loop keeps its last read until Windows is finished with it (qkvm/_loop.py).

Two test runs of qKVM ended by an access violation, on Python 3.11.4 both: as a loop ended, Python gave the memory of the
read it always has waiting back too early, and Windows' answer went into whatever had it by then (Python's issue 116773).
By itself that comes about once in ten thousand ends of a loop. Here it is forced: the first time a loop asks after it
ended, Windows' answer is not there yet, as on a busy computer. Python's own loop then warns ("the process may crash"),
or the process ends there.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import uvicorn

from qkvm import _loop, cli
from qkvm.core import Core
from tests.own_ports import port_to_listen_on

APP = Path(__file__).resolve().parents[1]
here = _loop.lacks_it(sys.platform, sys.version_info[:3])
only_there = pytest.mark.skipif(not here, reason="only Windows with a Python before 3.11.9, or 3.12.0 to 3.12.2, has the fault")

# Windows' answer a moment late, once after each end of a loop's run, and Python's warning counted. (On the class below the
# one whose code qKVM looks at.)
LATE = """
import _overlapped, asyncio, os, sys, threading
from asyncio import base_events, windows_events
late, warned, ends = threading.local(), [], []
class Overlapped:
    def __getattr__(self, name):
        return getattr(_overlapped, name)
    def GetQueuedCompletionStatus(self, port, ms):
        if getattr(late, "now", False):
            late.now = False
            return None
        return _overlapped.GetQueuedCompletionStatus(port, ms)
windows_events._overlapped = Overlapped()
runs = base_events.BaseEventLoop.run_forever
def run_forever(self):
    try:
        return runs(self)
    finally:
        late.now = True
        ends.append(1)
base_events.BaseEventLoop.run_forever = run_forever
sys.unraisablehook = lambda it: warned.append(str(it.exc_value))
"""

LOOPS = LATE + """
from qkvm import _loop
async def work():
    left = [asyncio.ensure_future(asyncio.sleep(60)) for _ in range(40)]  # (ended, and gathered, as the loop closes)
    await asyncio.to_thread(int)
for _ in range(20):
    with asyncio.Runner(loop_factory=_loop.factory() if sys.argv[1] == "own" else asyncio.ProactorEventLoop) as runner:
        runner.run(work())
print("ended", len(ends), "warned", len(warned))
"""

# The program itself: started, its listeners opened again three times as after a change of where it listens, and stopped.
WALL = LATE + """
import http.client, time
from qkvm import cli
port, folder = int(sys.argv[1]), sys.argv[2]
cores, serve = [], cli._serve
def _serve(core, running):
    cores.append(core)
    return serve(core, running)
cli._serve = _serve
def opened_again():
    for again in range(4):
        end = time.monotonic() + 60
        while True:
            try:
                asked = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                asked.request("GET", "/api/v1/session")
                asked.getresponse().read()
                asked.close()
                break
            except (OSError, http.client.HTTPException):
                if time.monotonic() > end:
                    os._exit(3)
                time.sleep(0.05)
        if again < 3:
            cores[0].request_restart()
            time.sleep(0.5)
    cores[0].stop()
threading.Thread(target=opened_again, daemon=True).start()
status = cli.main(["--data-dir", folder, "--bind", "local", "--port", str(port)])
print("status", status, "ended", len(ends), "warned", len(warned))
"""


def child(program: str, *said: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", program, *said], cwd=APP, env=os.environ | {"PYTHONPATH": str(APP)}, capture_output=True, text=True, timeout=180)


@pytest.mark.parametrize(
    ("version", "lacks"),
    [((3, 11, 0), True), ((3, 11, 4), True), ((3, 11, 8), True), ((3, 11, 9), False), ((3, 11, 15), False), ((3, 12, 0), True), ((3, 12, 2), True), ((3, 12, 3), False), ((3, 13, 0), False), ((3, 14, 4), False)],
)
def test_which_pythons_have_the_fault(version: tuple[int, int, int], lacks: bool) -> None:
    assert _loop.lacks_it("win32", version) is lacks
    assert _loop.lacks_it("linux", version) is False and _loop.lacks_it("darwin", version) is False


@pytest.mark.skipif(here, reason="this Python has the fault")
def test_any_other_python_has_its_own_loop_and_nothing_is_said() -> None:
    assert _loop.factory() is None and _loop.options() == {"loop": "asyncio"} and _loop.said() is None


@only_there
def test_a_loop_that_ends_while_windows_is_not_finished_with_its_read_keeps_it() -> None:
    plain = child(LOOPS, "Python's")
    assert plain.returncode != 0 or int(plain.stdout.split()[-1]) > 0, "Python's own loop did not show the fault: nothing is proven here"
    own = child(LOOPS, "own")
    assert own.returncode == 0 and own.stdout.split()[-2:] == ["warned", "0"], (own.returncode, own.stdout[-500:], own.stderr[-2000:])


@only_there
def test_the_wall_opens_its_listeners_again_and_stops_without_it(tmp_path: Path) -> None:
    done = child(WALL, str(port_to_listen_on()), str(tmp_path / "data"))
    said = done.stdout.splitlines()
    assert done.returncode == 0 and said[-1].startswith("status 0 ended ") and said[-1].endswith(" warned 0"), (done.returncode, said[-3:], done.stderr[-2000:])
    assert int(said[-1].split()[3]) >= 4  # (it did end so often)
    # Said once, at the start, and in the log.
    assert len([line for line in said if "has a fault on Windows" in line]) == 1
    assert (tmp_path / "data" / "qkvm.log").read_text(encoding="utf-8").count("qKVM works around it") == 1


@only_there
def test_pythons_own_classes_stay_as_they_are() -> None:
    from asyncio import windows_events  # type: ignore[attr-defined,unused-ignore]

    before = dict(vars(windows_events.IocpProactor)), dict(vars(windows_events.ProactorEventLoop))  # type: ignore[attr-defined,unused-ignore]
    loop = _loop.make()
    try:
        assert isinstance(loop, asyncio.ProactorEventLoop)  # type: ignore[attr-defined,unused-ignore]
        assert (dict(vars(windows_events.IocpProactor)), dict(vars(windows_events.ProactorEventLoop))) == before  # type: ignore[attr-defined,unused-ignore]
    finally:
        loop.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own event loop")
def test_a_python_whose_loop_is_another_one_is_left_as_it_is_and_that_is_said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # A Python that counts as an older one by its version, with other code than the one this was written for.
    from asyncio import windows_events  # type: ignore[attr-defined,unused-ignore]

    monkeypatch.setattr(_loop, "lacks_it", lambda platform, version: True)
    monkeypatch.setattr(windows_events.IocpProactor, "_unregister", lambda self, ov: self._unregistered.add(ov))  # type: ignore[attr-defined,unused-ignore]
    assert _loop.factory() is None and _loop.options() == {"loop": "asyncio"}
    served: list[uvicorn.Config] = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets=None: served.append(self.config))
    core = Core(tmp_path / "data", bind_override=["local"], port_override=port_to_listen_on())
    core.unlock_at_start()
    assert cli.serve(core) == 0
    assert "qKVM could not work around it here" in capsys.readouterr().out
    assert served[0].loop == "asyncio"


def test_the_wall_runs_on_pythons_own_loop_whatever_is_installed_beside_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As it comes, the web server takes uvloop where that is installed in the same environment, for something else say. qKVM was
    # never run on it. On Windows it is the Proactor loop, as before: the selector one there can start no process.
    beside: Any = ModuleType("uvloop")
    beside.Loop = beside.new_event_loop = lambda: pytest.fail("the wall would run on uvloop")
    monkeypatch.setitem(sys.modules, "uvloop", beside)
    served: list[uvicorn.Config] = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets=None: served.append(self.config))
    core = Core(tmp_path / "data", bind_override=["local"], port_override=port_to_listen_on())
    core.unlock_at_start()
    assert cli.serve(core) == 0
    loop = served[0].get_loop_factory()()  # type: ignore[misc]
    try:
        assert isinstance(loop, asyncio.ProactorEventLoop if sys.platform == "win32" else asyncio.SelectorEventLoop)  # type: ignore[attr-defined,unused-ignore]
    finally:
        loop.close()


@only_there
def test_every_loop_of_the_tests_is_the_walls_too() -> None:
    # (tests/conftest.py: a test client's and asyncio.run's come from Python's policy, a stand-in's web server's from uvicorn.)
    made: list[Any] = [asyncio.new_event_loop(), uvicorn.Config("qkvm:none").get_loop_factory()()]  # type: ignore[misc]
    try:
        assert [type(loop._proactor).__qualname__ for loop in made] == ["make.<locals>.Keeps"] * 2
    finally:
        for loop in made:
            loop.close()


@only_there
def test_the_web_server_is_given_the_walls_own_loop() -> None:
    config = uvicorn.Config("qkvm:none", **_loop.options())  # type: ignore[arg-type]
    assert config.get_loop_factory() is _loop.make
