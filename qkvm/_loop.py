"""On Windows with an older Python, an event loop of qKVM's own that does not end by writing over the program's memory.

A loop on Windows always has one read waiting, on a socket of its own by which other threads wake it. As the loop ends, a
Python before 3.11.9, and 3.12.0 to 3.12.2, gives that read's memory back although Windows may not be finished with it:
where a thread woke the loop at that moment, Windows writes its answer into whatever object has the memory by then, and
the process ends by an access violation a little later (Python's issue 116773, seen in two test runs of qKVM's). The
wall's loop ends as qKVM stops, and as it opens its listeners again after a change of where it listens. While a loop runs
it is not hit: a read that was given up is kept until Windows has answered.

So there the wall runs on a loop that keeps the read until Windows is finished with it, as Python's own does since. It is
the wall's loop alone: Python's classes stay as they are, for whatever else runs in the process. Only for the versions
that lack it, and only where the code there is the code this was written for; the start says which of the two it is.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Coroutine
from importlib import import_module
from typing import Any, TypeVar

T = TypeVar("T")
WINDOWS = "asyncio.windows_events"  # (Windows only: named here, so that the types are checked on every system)
NEEDS = "Python 3.11.9 or a later 3.11, or 3.12.3 or newer"


def lacks_it(platform: str, version: tuple[int, ...]) -> bool:
    """Whether that Python gives the read's memory back too early."""
    return platform == "win32" and (version < (3, 11, 9) or (3, 12) <= version < (3, 12, 3))


def as_expected() -> bool:
    """Whether the loop there is the one this was written for: it lets go of its read as it ends, asking nothing first, by
    the one method that is held back below."""
    try:
        windows: Any = import_module(WINDOWS)
        ends = vars(windows.ProactorEventLoop)["run_forever"].__code__.co_names
        lets_go = vars(windows.IocpProactor)["_unregister"].__code__.co_names
    except Exception:  # (named otherwise, or not there)
        return False
    return {"_self_reading_future", "_ov", "_proactor", "_unregister"} <= set(ends) and "pending" not in ends and lets_go == ("_check_closed", "_unregistered", "append")


def make() -> asyncio.AbstractEventLoop:
    """Such a loop."""
    windows: Any = import_module(WINDOWS)

    class Keeps(windows.IocpProactor):  # type: ignore[misc]
        def _unregister(self, ov: Any) -> None:
            if not ov.pending:  # (else it stays in the loop's list, which lets go of it as Windows' answer comes)
                super()._unregister(ov)

    return windows.ProactorEventLoop(Keeps())  # type: ignore[no-any-return]


def factory() -> Callable[[], asyncio.AbstractEventLoop] | None:
    """What makes the wall's loop; None where Python's own does."""
    return make if lacks_it(sys.platform, sys.version_info[:3]) and as_expected() else None


def options() -> dict[str, Any]:
    """The same for the web server (uvicorn.Config). Python's own by its name: as it comes, the web server takes uvloop where
    that happens to be installed beside it, which qKVM was never run on."""
    return {"loop": f"{__name__}:{make.__name__}" if factory() is not None else "asyncio"}


def run(work: Coroutine[Any, Any, T]) -> T:
    """asyncio.run on such a loop where it is needed."""
    with asyncio.Runner(loop_factory=factory()) as runner:
        return runner.run(work)


def said() -> str | None:
    """What the start says of it, if anything."""
    if not lacks_it(sys.platform, sys.version_info[:3]):
        return None
    fault = f"Python {sys.version.split()[0]} has a fault on Windows that can end qKVM as it stops or starts listening again"
    return f"{fault}. qKVM works around it; {NEEDS} does not have it." if factory() is not None else f"{fault}. Use {NEEDS}: qKVM could not work around it here."
