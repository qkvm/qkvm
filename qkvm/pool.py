"""Work for a worker thread that is done, or is not: never refused and then done all the same.

asyncio.to_thread hands its work to the event loop's pool, and the pool takes it before it asks for a thread. Where none can be
started (a computer out of threads or memory) it raises, keeps the work, and the first thread to come free does it. Settings
whose saving was refused, and which were taken back for that, were written a moment later. For what only reads, or works
something out, that is no harm, and for the closing of something it is what is wanted: those stay with asyncio.to_thread."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import functools
from collections.abc import Callable
from typing import Any, TypeVar

T = TypeVar("T")


async def done_or_not(work: Callable[..., T], *given: Any) -> T:
    """`work(*given)` in a worker thread, as asyncio.to_thread has it done, and not at all where this raises that there was none
    for it: the work is taken back then; and where a thread has it already, its end is waited for and is the answer."""
    turn = [functools.partial(contextvars.copy_context().run, work, *given)]
    ended = concurrent.futures.Future[T]()

    def once() -> None:
        try:
            mine = turn.pop()
        except IndexError:
            return  # (taken back)
        try:
            answer = mine()
        except BaseException as ex:
            ended.set_exception(ex)
            raise
        ended.set_result(answer)

    try:
        handed = asyncio.get_running_loop().run_in_executor(None, once)
    except (RuntimeError, MemoryError):
        try:
            turn.pop()
        except IndexError:
            return await asyncio.wrap_future(ended)
        raise
    await handed
    return ended.result()
