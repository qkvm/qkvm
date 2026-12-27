"""How long the computer of a test stood still while the program was timed (its own test: tests/test_rfb_costs.py).

"Answered within half a second" is said of the program. A computer that runs many things at once lets every process on it
stand still for a second now and then, and by the wall's clock that second is the program's. Taken off, the bound stays as
tight as it is and is not passed for a second in which nobody worked:

    with Standstills() as stood:
        ...  # (what is timed: from `began` to `ended`)
    assert ended - began - stood.between(began, ended) < 0.5

Only where the time is what the test is about: whatever can be seen to happen is waited for instead. And not around a
stand-in with a clock of its own: that clock has gone on. For the few tests made of several such clocks, see
`once_more_where_it_stood_still`."""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable
from typing import Any, TypeVar, cast

import pytest

Test = TypeVar("Test", bound=Callable[..., None])
MOST_RUNS = 3  # the first, and two more


class Standstills:
    """When the whole computer stood still: what no server and no share can help. A thread looks every 5 ms, and a small
    process of its own does.

    (A program that waits, or holds its event loop only, does not hold this thread. One that holds Python's lock does: a late
    look is the program's where it was given time to work in and the other process was on time. Not where it worked for half
    of it or more: with two processes to each processor one that holds the lock gets less. And its own time alone does not
    tell: a virtual machine that stood still for 0.91 s had charged a process in it with 0.91 s of work.)"""

    OTHER = (
        "import json, sys, threading, time\n"
        "over = threading.Event()\n"
        "threading.Thread(target=lambda: (sys.stdin.read(), over.set()), daemon=True).start()\n"
        "print('looking', flush=True)\n"
        "late, looked, ended = [], time.monotonic(), False\n"
        "while not ended:\n"
        "    ended, now = over.wait(0.005), time.monotonic()\n"
        "    if now - looked >= 0.05:\n"
        "        late.append((looked, now))\n"
        "    looked = now\n"
        "print(json.dumps(late))\n"
    )

    def __init__(self) -> None:
        self._late: list[tuple[float, float, float]] = []  # when a look of ours was late: from, until, the program's own time in it
        self._others: list[tuple[float, float]] = []  # when one of the other process was
        self._over = threading.Event()
        self._thread = threading.Thread(target=self._look, daemon=True)

    def _look(self) -> None:
        looked, worked, over = time.monotonic(), time.process_time(), False
        while not over:
            over = self._over.wait(0.005)  # (and once more as it ends: it may have stood still until just now)
            now, work = time.monotonic(), time.process_time()
            if now - looked >= 0.05:
                self._late.append((looked, now, work - worked))
            looked, worked = now, work

    def __enter__(self) -> Standstills:
        self._other = subprocess.Popen([sys.executable, "-I", "-c", self.OTHER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert self._other.stdout is not None and self._other.stdout.readline() == "looking\n"
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._over.set()
        self._thread.join()
        self._others = [(start, end) for start, end in json.loads(self._other.communicate(timeout=60)[0])]

    def between(self, earlier: float, later: float) -> float:
        """How long it stood still in this time."""
        still = 0.0
        for start, end, worked in self._late:
            since, until = max(start, earlier), min(end, later)
            if worked < 0.1 * (end - start):
                still += max(0.0, until - since)
            else:
                still += sum(max(0.0, min(until, theirs) - max(since, they)) for they, theirs in self._others)
        return still

    def times(self, earlier: float, later: float) -> int:
        """How many times it did."""
        return sum(self.between(max(start, earlier), min(end, later)) > 0 for start, end, _ in self._late if start < later and end > earlier)


def once_more_where_it_stood_still(because: str) -> Callable[[Test], Test]:
    """For the few tests that are about a real length of time and have several clocks at once, each to run out in its turn (what
    a second of standstill does to them cannot be taken off afterwards): run again where the test failed and the computer
    stood still in it, twice at the most. `because`: which length of time it is about, for whoever reads the test.

    A fault of the program fails it at the first run in which nothing stood still. One that shows only where something does is
    hidden by this, so it is never silent (a warning, in the summary of the run), and STANDSTILLS_ONCE=1 switches it off.

    Each run has its own `tmp_path` and `monkeypatch`, where the test asks for them; whatever other fixture it asks for is the
    same in each, so only for a test that begins anew with it."""
    assert because

    def made(test: Test) -> Test:
        @functools.wraps(test)
        def runs(*args: Any, **given: Any) -> None:
            most = 1 if os.environ.get("STANDSTILLS_ONCE") else MOST_RUNS
            for run in range(1, most + 1):
                its_own = dict(given)
                if run > 1 and "tmp_path" in given:
                    its_own["tmp_path"] = given["tmp_path"] / f"run-{run}"
                    its_own["tmp_path"].mkdir()
                failed: Exception | None = None
                with Standstills() as stood, pytest.MonkeyPatch.context() as patches:
                    if "monkeypatch" in given:
                        its_own["monkeypatch"] = patches
                    began = time.monotonic()
                    try:
                        test(*args, **its_own)
                    except Exception as ex:
                        failed = ex
                    ended = time.monotonic()
                if failed is None:
                    return
                still = stood.between(began, ended)
                if run == most or still < 0.1:
                    raise failed
                warnings.warn(f"run {run} failed, the computer having stood still for {still:.2f} s in it: {type(failed).__name__}: {str(failed)[:300]}", stacklevel=2)

        return cast(Test, runs)

    return made
