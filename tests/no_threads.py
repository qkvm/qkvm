"""A computer without threads left, for the few threads a test names. Every other one starts as ever: the test's own and the
rest of the wall's. (No real shortage of threads on any machine: what is raised is what Python raises for one.)"""

from __future__ import annotations

import asyncio
import math
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any, TypeVar

import pytest
from fastapi.testclient import TestClient

from tests.test_wall import wait_until

T = TypeVar("T")

HOW = ("made", "started")  # the two ways in which there is none: the thread cannot even be made (it takes locks), or not be started


class NoThreads:
    """The threads of these names do not start: `times` times, or until it is over.

    `how`: refused as it is "made", as it is "started", or "said" only: it runs, and its start says all the same that it failed
    (Python waits for the thread to say that it runs, and that wait takes a lock of its own, which can be refused)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *names: str, times: float = math.inf, how: str = "started") -> None:
        self.left = times
        self.refused = 0  # how often one was asked for and not had
        make, start = threading.Thread.__init__, threading.Thread.start

        def refuses(name: Any) -> bool:
            if name not in names or self.left <= 0:
                return False
            self.left -= 1
            self.refused += 1
            return True

        def make_or_not(thread: threading.Thread, *args: Any, **kwargs: Any) -> None:
            if refuses(kwargs.get("name")):
                raise RuntimeError("can't allocate lock")
            make(thread, *args, **kwargs)

        def start_or_not(thread: threading.Thread) -> None:
            if how == "said":
                start(thread)
                if refuses(thread.name):
                    raise MemoryError
            elif refuses(thread.name):
                raise RuntimeError("can't start new thread")
            else:
                start(thread)

        if how == "made":
            monkeypatch.setattr(threading.Thread, "__init__", make_or_not)
        else:
            monkeypatch.setattr(threading.Thread, "start", start_or_not)

    def over(self) -> None:
        self.left = 0


def one_left(name: str, before: int = 0) -> None:
    """One thread of this name is there in the end, beside those that were `before`."""

    def alive() -> int:
        return sum(thread.name == name for thread in threading.enumerate()) - before

    wait_until(lambda: alive() == 1, f"not one thread {name} in the end", 30)


class FewThreads(ThreadPoolExecutor):
    """The pool of the wall's loop (asyncio.to_thread) on a computer that has `most` threads for it and no more. Asked for one
    more it does what Python's own does: the work is in its queue already, and then the start of the thread raises. The first
    thread to come free takes that work.

    Its threads are held (`hold`) until `let_go` is set. `refusing`: called as one more is refused, before that is said."""

    def __init__(self, most: int, refusing: Callable[[], None] = lambda: None) -> None:
        super().__init__(8)
        self.most, self.refusing, self.let_go, self.refused = most, refusing, threading.Event(), 0
        self.under_way, self._counting = 0, threading.Lock()  # what was taken and is not done: with less of it than threads, one is free

    def submit(self, work: Callable[..., T], /, *given: Any, **named: Any) -> Future[T]:  # type: ignore[override]
        # (Counted here, and done before its answer is out. Python's own count has a thread busy until it is back at the queue, a
        # moment after that: whoever had the answer and asked for the next thing was refused by a thread that was free.)
        def counted() -> T:
            try:
                return work(*given, **named)
            finally:
                with self._counting:
                    self.under_way -= 1

        with self._counting:
            self.under_way += 1
        return super().submit(counted)

    def _adjust_thread_count(self) -> None:
        with self._counting:
            if self.under_way <= len(self._threads):
                return  # (this one is counted: there is a thread for it)
        if len(self._threads) < self.most:
            while self._idle_semaphore.acquire(timeout=0):
                pass  # (none is free, whatever it says: a new one is started)
            super()._adjust_thread_count()
        elif not self.let_go.is_set():  # (let go of, they come free in a moment)
            self.refused += 1
            self.refusing()
            raise RuntimeError("can't start new thread")

    def hold(self) -> None:
        """Every thread is held, as soon as it is done with what it does now: from here on there is none to be had."""
        for _ in range(self.most):
            try:
                self.submit(self.let_go.wait, 300)
            except RuntimeError:
                self.refused -= 1  # (this one's own: it is in the queue, and first there)

    def held_after(self, work: Callable[..., T]) -> Callable[..., T]:
        """`work`, and once it is done there is no thread for whatever comes after it. (A pool of one thread.)"""

        def done(*given: Any) -> T:
            try:
                return work(*given)
            finally:
                self.hold()

        return done

    def came_free(self) -> None:
        """Every thread let go of, and everything that lay in the queue done."""
        self.let_go.set()
        together = threading.Barrier(self.most)  # (as many at once as there are threads: each has come to the queue's end)
        for each in [self.submit(together.wait, 300) for _ in range(self.most)]:
            each.result(300)


@contextmanager
def few_threads(admin: TestClient, most: int, refusing: Callable[[], None] = lambda: None, held: bool = True) -> Iterator[FewThreads]:
    """The wall's loop with FewThreads, all of them held from the first (`held`), or from where the test says so."""

    async def its_pool(pool: ThreadPoolExecutor) -> None:
        asyncio.get_running_loop().set_default_executor(pool)

    pool = FewThreads(most, refusing)
    if held:
        pool.hold()
    admin.portal.call(its_pool, pool)  # type: ignore[union-attr]
    try:
        yield pool
    finally:
        pool.let_go.set()
        admin.portal.call(its_pool, ThreadPoolExecutor())  # type: ignore[union-attr]
        pool.shutdown()
