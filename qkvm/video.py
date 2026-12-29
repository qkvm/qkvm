"""Bounded IPC to a native-video worker with no access to application credentials."""
from __future__ import annotations

import atexit
import asyncio
import contextlib
import importlib.metadata
import logging
import math
import os
import queue
import importlib.util
from pathlib import Path
import re
import struct
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

log = logging.getLogger("qkvm")

HEADER = struct.Struct("!4sIIIIII")
MAGIC = b"QKV1"
MAX_SIDE, MAX_PIXELS = 8192, 16_000_000
MAX_BYTES, MAX_COMPRESSED = 48_000_000, 16 * 1024 * 1024
START_WITHIN, WORK_WITHIN = 15.0, 5.0
RESPAWN_PAUSE, RESPAWN_PAUSE_MAX = 0.5, 30.0  # growing pause before a dead session's worker is started again
RESPAWN_STEPS = 1 + math.ceil(math.log2(RESPAWN_PAUSE_MAX / RESPAWN_PAUSE))  # deaths at which the pause is longest
RESPAWN_CALM = 60.0  # each minute without a death takes the pause one step back down
RESPAWN_WARN_EVERY = 600.0  # a session says its worker stopped at most this often
# A session's worker that its device has had no use for this long (nobody has looked at its pictures) is let rest, and the
# next picture starts another: see VideoSession.rest. A device whose connection is kept open (a VNC server's, for as long as
# it is on the wall) held one per server anyone had ever looked at (the soak farm).
WORKER_REST = 90.0


STARTING, MAX_REASON = 254, 512  # in place of the handshake: why a worker could not start (_video_worker.could_not)


class VideoError(ValueError):
    """The sandbox is unavailable, stopped, or returned invalid video data."""


class VideoUnavailable(VideoError):
    """No video worker could be started: `reason` says why, in one line fit to show to a person (and to log). It is of the
    worker's own start, said before it has read anything a device sent, or of what the wall saw of that start. Not
    `lasting`: a start that only took too long, which a computer under load may take now and then ("not yet")."""

    def __init__(self, reason: str, lasting: bool = True) -> None:
        super().__init__(reason)
        self.reason, self.lasting = reason, lasting


class _OutOfTime(VideoError):
    """An exchange ended by its own deadline (its timer fired), not by the worker."""


SLOW_STARTS = 3  # starts in a row that only took too long, with no worker started between, before video is said not to start
_unavailable: str | None = None  # why the last worker that was to start could not; None once one has started
_slow_starts = 0  # starts in a row, in this process, that only took too long (START_WITHIN); 0 once a worker has started
_last_started = float("-inf")  # monotonic: when the last worker that started had done so
_last_slow_ended = float("-inf")  # monotonic: when the last start that took too long and was counted ended
_unavailable_lock = threading.Lock()


def unavailable() -> str | None:
    """Why video cannot start on this computer, as the last worker that was to start said it; None where one has started
    since, or none was tried."""
    return _unavailable


def _could_not_start(reason: str) -> None:
    """Kept for unavailable(), and logged once: not again for the same reason, however many sessions meet it, until a
    worker has started (where every worker fails alike, every tile asks for one again and again)."""
    global _unavailable
    with _unavailable_lock:
        said, _unavailable = _unavailable, reason
    if said != reason:
        log.error("Video cannot start on this computer: %s", reason)


def _started() -> None:
    global _unavailable, _slow_starts, _last_started
    with _unavailable_lock:
        said, _unavailable, _slow_starts, _last_started = _unavailable, None, 0, time.monotonic()
    if said is not None:
        log.info("Video works again: a video worker started")


def _too_slow(reason: str, began: float) -> VideoUnavailable:
    """A start that only took too long: "not yet" (not lasting), until SLOW_STARTS of them have come in a row with no
    worker started in between. A computer under load can take that long now and then, and the next start go through:
    one such start is no sign that video cannot start here. In a row: a start counts only where it began after the last
    worker that started had, and after the last one counted ended; starts that ran out of time together (tiles of a busy
    computer asking at once) count as one."""
    global _slow_starts, _last_slow_ended
    with _unavailable_lock:
        if began >= _last_started and began >= _last_slow_ended:
            _slow_starts += 1
            _last_slow_ended = time.monotonic()
        lasting = _slow_starts >= SLOW_STARTS
    return VideoUnavailable(reason, lasting=lasting)


def _one_line(data: bytes) -> str:
    """What a worker said, as one line of printable ASCII: anything else is a space, or a question mark."""
    text = data.decode("ascii", "replace").replace(chr(0xFFFD), "?")
    return " ".join("".join(c if " " <= c <= "~" else " " for c in text).split())


def _ending(code: int | None) -> str:
    """How a process ended, as the wall says it: Windows' codes in hexadecimal where they are of that kind."""
    if code is None:
        return ""
    if code < 0:
        return f", ended by signal {-code}"
    return f", with exit code 0x{code:X}" if code > 0xFFFF else f", with exit code {code}"


def dimensions(width: int, height: int) -> None:
    if type(width) is not int or type(height) is not int or not (0 < width <= MAX_SIDE and 0 < height <= MAX_SIDE and width * height <= MAX_PIXELS):
        raise VideoError("video dimensions exceed limit")


@dataclass(frozen=True)
class RGBFrame:
    width: int
    height: int
    rgb: bytes


@dataclass(frozen=True)
class VideoFrame:
    width: int
    height: int
    worker: Worker
    ident: int
    received_at: float = 0.0  # parent clock: when the first packet of its picture came (before waiting for isolated decoding)


_workers: weakref.WeakSet[Worker] = weakref.WeakSet()
_workers_lock = threading.Lock()

_reaping: set[Any] = set()
_reaping_lock = threading.Lock()


REAP_STEP = 0.25  # a reaper's wait at a time: short, so that at shutdown it hands over at once


def _reap(process: Any) -> None:
    """Wait for a killed worker to exit, then let its wait() free its handles, job, profile and
    processor pair. A worker thread raised to a high priority can delay teardown by seconds; the
    process is never dropped with its resources unfreed. Once qKVM stops, this daemon thread would
    be cut off at exit, so it leaves the process in _reaping and shutdown() waits for it in place."""
    while _shutdown_deadline is None:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=REAP_STEP)
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            pass
        with _reaping_lock:
            _reaping.discard(process)
        return


REAP_IN_PLACE = 3.0  # where no reaper thread can be started, how long more a killed worker is waited for
SHUTDOWN_WITHIN = 5.0  # at shutdown, all the workers together are waited for this long; what remains is left
_shutdown_deadline: float | None = None  # monotonic, set by shutdown(): every wait from then on shares it


def _left(default: float) -> float:
    """How long a wait may last: `default`, or at shutdown what is left of the one shared deadline."""
    deadline = _shutdown_deadline
    return default if deadline is None else max(0.0, deadline - time.monotonic())


def _reap_in_place(process: Any) -> None:
    try:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=_left(REAP_IN_PLACE))
        except (OSError, subprocess.TimeoutExpired):
            pass  # left as SECURITY.md says: its job's kill-on-close ends it as qKVM exits; its profile stays
    finally:
        with _reaping_lock:
            _reaping.discard(process)


def _reap_later(process: Any) -> None:
    with _reaping_lock:
        _reaping.add(process)  # a strong reference, so the pending cleanup is never garbage-collected
    if _shutdown_deadline is not None:  # a daemon reaper would be cut off as the interpreter ends: wait here
        _reap_in_place(process)
        return
    try:
        threading.Thread(target=_reap, args=(process,), name="qkvm-video-reaper", daemon=True).start()
    except RuntimeError:  # no new thread (Python 3.12.0 to 3.12.2 at interpreter shutdown, or none left)
        _reap_in_place(process)


def _proc_cpu_seconds(pid: int) -> float | None:
    """A Linux process's time on a processor so far: /proc/PID/schedstat (nanoseconds), else /proc/PID/stat (user and system
    time in clock ticks); None where neither can be read."""
    if sys.platform != "linux":
        return None
    try:
        with open(f"/proc/{pid}/schedstat", "rb") as stream:
            return int(stream.read().split()[0]) / 1e9
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            fields = stream.read().rsplit(b")", 1)[1].split()  # (after the name, which may hold anything)
        ticks: int = os.sysconf("SC_CLK_TCK")
        return (int(fields[11]) + int(fields[12])) / ticks
    except (OSError, ValueError, IndexError):
        return None


class Worker:
    def __init__(self, avoid: int | None = None) -> None:
        """`avoid`: the processor pair (Windows) of a worker that has just died, not to go back to. One that cannot be
        started raises VideoUnavailable, saying why, kept for unavailable() and logged once; one that starts clears that."""
        self._lock = threading.Lock()
        self._process: Any = None
        self.pair: int | None = None  # the processor pair it runs on (Windows), kept after it ends
        try:
            self._start(avoid)
        except VideoUnavailable as unable:
            if unable.lasting:
                _could_not_start(unable.reason)
            raise
        _started()
        with _workers_lock:
            _workers.add(self)

    def _start(self, avoid: int | None) -> None:
        spec = importlib.util.find_spec("av")
        if spec is None or spec.origin is None:
            raise VideoUnavailable("the video library PyAV is not installed in the Python that runs qKVM")
        script = Path(__file__).with_name("_video_worker.py").resolve()
        package = str(Path(spec.origin).resolve().parent.parent)
        # A fresh exec, not a forked Python worker: application memory is not copied
        # into the interpreter which will ever handle device-controlled video.
        try:
            if sys.platform == "win32":
                from ._video_windows import AppProcess
                _sweep_soon()  # (once a run, as its first worker makes its runtime: those of earlier runs nobody holds)
                self._process = AppProcess(Path(package), script, avoid)
                self.pair = self._process._pair
            elif sys.platform == "linux":
                environment = {"LANG": "C.UTF-8", "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1"}
                self._process = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-u", str(script), package],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    cwd="/", env=environment, close_fds=True, start_new_session=True,
                )
            else:
                raise VideoUnavailable("verified video isolation is unavailable on this platform")
        except OSError as error:  # (its sandbox could not be made: the words of the system's error, without file names)
            raise VideoUnavailable(f"the video worker could not be started: {_one_line(str(error.strerror or error).encode('ascii', 'replace'))}") from None
        process, began = self._process, time.monotonic()
        try:
            answer = self._exchange(None, START_WITHIN)
        except _OutOfTime:  # (its deadline ended it: told by the deadline, not by reading the clock again)
            raise _too_slow(f"the video worker did not answer within {START_WITHIN:g} seconds", began) from None
        except VideoError:  # (it was closed, and waited for: how it ended is known)
            raise VideoUnavailable("the video worker stopped before it was ready" + _ending(process.returncode)) from None
        except BaseException:
            self.close()
            raise
        if answer == (0, 0, 0, 1, b""):
            return
        self.close()
        op, said = answer[0], answer[4]
        reason = _one_line(said) if op == STARTING else ""
        if reason:
            raise VideoUnavailable(f"the video worker {reason}")
        if op == STARTING:
            raise VideoUnavailable("the video worker stopped before it was ready" + _ending(process.returncode))
        raise VideoUnavailable("the video worker answered its start with something else")

    def _exchange(self, request: bytes | None, within: float) -> tuple[int, int, int, int, bytes]:
        process = self._process
        if process is None:
            raise VideoError("video worker is closed")
        expired = threading.Event()

        def expire() -> None:
            expired.set()
            stalled = getattr(process, "mark_stalled", None)  # Windows: its pair is passed over for a while
            if stalled is not None:
                stalled()
            try:
                process.kill()
            except OSError:
                pass

        timer = threading.Timer(within, expire)
        timer.daemon = True
        timer.start()
        try:
            if request is not None:
                process.stdin.write(request)
                process.stdin.flush()
            header = process.stdout.read(HEADER.size)
            if len(header) != HEADER.size:
                raise VideoError("video worker stopped or isolation could not be established")
            magic, op, width, height, ident, reserved, length = HEADER.unpack(header)
            if op == 1:
                dimensions(width, height)
                limit = width * height * 3
            elif op in {3, 4}:
                limit = MAX_COMPRESSED
            elif op in {0, 2, 255}:
                limit = 0
            elif op == STARTING and request is None:  # (in place of the handshake alone: why it could not start)
                limit = MAX_REASON
            else:
                raise VideoError("invalid video worker operation")
            if magic != MAGIC or reserved or length > limit:
                raise VideoError("invalid video worker response")
            # A compromised worker is untrusted: validate length before allocating.
            data = process.stdout.read(length)
            if len(data) != length:
                raise VideoError("truncated video worker response")
            if expired.is_set():
                raise VideoError("video worker exceeded its deadline")
            return op, width, height, ident, data
        except (OSError, ValueError):
            self.close()
            if expired.is_set():  # (set before the kill that ended the read: a deadline's end is known as that)
                raise _OutOfTime("video worker failed, timed out, or returned invalid data") from None
            raise VideoError("video worker failed, timed out, or returned invalid data") from None
        finally:
            timer.cancel()
            timer.join(timeout=1)

    def request(self, op: int, width: int = 0, height: int = 0, target: int = 0, quality: int = 0, data: bytes = b"") -> tuple[int, int, int, bytes]:
        if op not in {1, 2, 3, 4} or len(data) > (MAX_BYTES if op == 3 else MAX_COMPRESSED):
            raise VideoError("video request exceeds limit")
        if op in {1, 3}:
            dimensions(width, height)
        if op == 3 and len(data) != width * height * 3:
            raise VideoError("incorrect RGB size")
        if any(type(v) is not int or not 0 <= v <= 0xFFFFFFFF for v in (width, height, target, quality)):
            raise VideoError("invalid video request")
        if not self._lock.acquire(timeout=WORK_WITHIN):
            raise VideoError("video worker is busy")
        try:
            answer, w, h, ident, output = self._exchange(HEADER.pack(MAGIC, op, width, height, target, quality, len(data)) + data, WORK_WITHIN)
            if answer != op:
                raise VideoError("video frame could not be processed")
            if op == 2 and (w, h, ident, output) == (0, 0, 0, b""):
                return w, h, ident, output
            dimensions(w, h)
            if op == 1 and ((w, h) != (width, height) or len(output) != width * height * 3 or ident):
                raise VideoError("invalid decoded rectangle")
            if op == 2 and (not ident or output):
                raise VideoError("invalid decoded video handle")
            if op in {3, 4} and (ident or not 4 <= len(output) <= MAX_COMPRESSED or not output.startswith(b"\xff\xd8") or not output.endswith(b"\xff\xd9")):
                raise VideoError("invalid encoded image")
            return w, h, ident, output
        except VideoError:
            self.close()
            raise
        finally:
            self._lock.release()

    def cpu_seconds(self) -> float | None:
        """The processor time this worker has used, by the system's count (Windows: the process's kernel and user time;
        Linux: its time on a processor, from /proc); None where it cannot be told (ended, or not readable)."""
        process = self._process
        if process is None:
            return None
        counted = getattr(process, "cpu_seconds", None)  # (Windows: the AppProcess counts its own)
        if counted is not None:
            seconds: float | None = counted()
            return seconds
        return _proc_cpu_seconds(process.pid)

    def interrupt(self) -> None:
        """End its process at once and wait for nothing: from the event loop, where a stream stops. The thread in an
        exchange with it then reads its end and lets go, rather than holding the loop (the receiver joins that thread there)
        for up to WORK_WITHIN twice: the wait for the worker, then the exchange (the review of 0.4.1's aiortc move, L1).
        Whoever used it still closes it."""
        process = self._process
        if process is not None:
            try:
                process.kill()
            except OSError:
                pass

    def close(self) -> None:
        process, self._process = getattr(self, "_process", None), None
        if process is None:
            return
        try:
            process.kill()
        except OSError:
            pass
        # Closing stdin lets a cooperative worker exit on EOF, so the wait below is usually immediate.
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            process.wait(timeout=_left(2.0))  # at shutdown: what is left of the deadline all workers share
        except subprocess.TimeoutExpired:
            # A worker slow to die (a thread it raised to a high priority can delay teardown) is not
            # dropped: a reaper finishes freeing its handles, job, profile and processor pair when it ends.
            _reap_later(process)
        except OSError:
            pass

    def __del__(self) -> None:
        self.close()


class VideoSession:
    """A lazy worker owned by one device or stream, never a process-wide pool.

    A worker that dies mid-session (a deadline kill, out of memory, a stall cleared by a kill) is
    started again for the next request, away from the pair it died on, so a long-lived decoder or
    encoder heals itself instead of giving no_stream until the console cycles. A worker that keeps
    dying, or cannot be started, is not restarted in a tight loop: the pause before each start
    doubles with each death up to RESPAWN_PAUSE_MAX, and comes back down one step for each
    RESPAWN_CALM without a death, not at the first request that gets through (a worker that dies
    every other request would otherwise be started again every half second for good). Only a
    worker that ended is a death: a request refused before it reached the worker leaves it running.
    The log says so once a run of deaths, and at most every RESPAWN_WARN_EVERY."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._worker: Worker | None = None
        self._closed = False
        self._deaths = 0  # steps of the pause: up one at each death, down one each quiet RESPAWN_CALM
        self._last_death = 0.0
        self._retry_at = 0.0  # monotonic time before which a dead worker is not started again
        self._warned = False  # this run of deaths has been logged
        self._last_warning = -math.inf
        self._avoid: int | None = None  # the pair the last worker died on, kept through failed starts
        self._unable: VideoUnavailable | None = None  # why its last worker could not start: said again while it waits to try
        self.starting = 0.0  # seconds spent starting workers, in all (a request that started one took that much longer)

    def request(self, *args: Any, **kwargs: Any) -> tuple[int, int, int, bytes]:
        if not self._lock.acquire(timeout=WORK_WITHIN):
            raise VideoError("video session is busy")
        try:
            if self._closed:
                raise VideoError("video session is closed")
            if self._worker is None or self._worker._process is None:
                self._restart()
            worker = self._worker
            assert worker is not None
            try:
                return worker.request(*args, **kwargs)
            except VideoError:
                if worker._process is None:  # the request ended the worker: the next one starts another
                    self._note_death()
                raise  # refused before it reached the worker (a size that changed): the worker runs on
        finally:
            self._lock.release()

    @property
    def running(self) -> bool:
        """Whether it has a worker that runs now (read without its lock: as of the moment it is asked)."""
        worker = self._worker
        return worker is not None and worker._process is not None

    def rest(self) -> bool:
        """Stop its worker for now, where no request is under way (where one is, nothing is done): a worker nobody uses holds
        its memory (some 35 MB) for as long as its session lives. Not a death: the next request starts another at once, as
        the first one did, with no pause. True where one was stopped. Waits for the worker's process to end: see
        `rest_soon`."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            worker, self._worker = self._worker, None
        finally:
            self._lock.release()
        if worker is None:
            return False
        try:
            worker.close()
        except Exception as error:  # (closed as far as it can be: a worker's end is no concern of whoever let it rest)
            log.debug("a video worker that was let rest did not close cleanly: %s", error)
        return True

    def rest_soon(self) -> None:
        """`rest`, in a thread of the event loop's where one runs (it waits for a process to end), else here."""
        if not self.running:
            return
        try:
            asyncio.get_running_loop().run_in_executor(None, self.rest)
        except RuntimeError:  # (no loop runs here, or it is ending)
            self.rest()

    def cpu_seconds(self) -> tuple[Worker | None, float | None]:
        """Its worker now, and the processor time that worker has used so far by the system's count (Worker.cpu_seconds):
        read where a wait for pictures begins and ends, the difference is what the worker worked meanwhile, where it is the
        same worker at both ends. Not what the thread that waited took to see the answer: a stall that holds Python's lock (a
        collection of garbage) kept that thread from it, and a starved container slowed the worker's clock but not its work.
        Read without the session's lock (a request may be under way), and not at every request: on a busy wall, each such
        read where the thread let go of Python's lock and waited to have it back made every picture slower."""
        worker = self._worker
        if worker is None:
            return None, None
        return worker, worker.cpu_seconds()

    def _restart(self) -> None:
        if self._deaths and time.monotonic() < self._retry_at:
            if self._unable is not None:
                raise VideoUnavailable(self._unable.reason, self._unable.lasting)
            raise VideoError("video worker is recovering")
        if self._worker is not None:
            self._avoid = getattr(self._worker, "pair", None)  # not back beside whatever stalled the one that died
        self._worker = None
        began = time.monotonic()
        try:
            self._worker = Worker() if self._avoid is None else Worker(avoid=self._avoid)
            self._unable = None
        except VideoUnavailable as unable:  # waits out the same pause; one that lasts is said once for every session
            self._unable = unable
            self._note_death(say=not unable.lasting)
            raise
        except (VideoError, OSError):  # a worker that cannot start waits out the same pause
            self._unable = None
            self._note_death()
            raise
        finally:
            self.starting += time.monotonic() - began

    def _note_death(self, say: bool = True) -> None:
        now = time.monotonic()
        if self._deaths:
            self._deaths = max(0, self._deaths - int((now - self._last_death) // RESPAWN_CALM))
        if not self._deaths:
            self._warned = False  # a new run of deaths
        self._deaths = min(RESPAWN_STEPS, self._deaths + 1)
        self._last_death = now
        self._retry_at = now + min(RESPAWN_PAUSE_MAX, RESPAWN_PAUSE * 2 ** (self._deaths - 1))
        if say and not self._warned and now - self._last_warning >= RESPAWN_WARN_EVERY:
            self._warned, self._last_warning = True, now
            log.warning("a video worker stopped mid-session or could not be started; it is started again after a pause")

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._worker is not None:
                self._worker.close()

    def __del__(self) -> None:
        self.close()


# A device's picture whose session has no worker running (its first, or the first after the worker rested: WORKER_REST)
# is made, its worker started with it, in this many threads of their own at the most, not in the event loop's: a wall of
# many VNC tiles looked at again after their workers rested started one in each of those threads at once, and every
# other thing the program hands to a thread waited behind them (the review of the hold round, L4: 24 tiles 1.2 s, 500
# tens of seconds). (Started with the picture, under the session's lock, as before: a console that ends a moment after
# it opened closes its session, and a worker started apart from its first picture was closed before that was made.)
STARTS_AT_ONCE = max(2, min(8, (os.cpu_count() or 2) // 2))
_starts: Any = None
_starts_lock = threading.Lock()
_Made = TypeVar("_Made")


async def in_a_thread(session: VideoSession, work: Callable[..., _Made], *args: Any) -> _Made:
    """`work(*args)`, which asks `session` for a picture, in a thread: one of the event loop's where the session's worker
    runs, else one of those that start workers (STARTS_AT_ONCE)."""
    global _starts
    if session.running:
        return await asyncio.to_thread(work, *args)
    with _starts_lock:
        if _starts is None:
            from concurrent.futures import ThreadPoolExecutor

            _starts = ThreadPoolExecutor(max_workers=STARTS_AT_ONCE, thread_name_prefix="qkvm-video-start")
        starts = _starts
    return await asyncio.get_running_loop().run_in_executor(starts, work, *args)


def decode_jpeg(data: bytes, width: int, height: int, session: VideoSession | None = None) -> bytes:
    owned = session if session is not None else VideoSession()
    try:
        return owned.request(1, width, height, data=data)[3]
    finally:
        if session is None:
            owned.close()


def encode_jpeg(frame: RGBFrame | VideoFrame, width: int | None, quantizer: int, session: VideoSession | None = None) -> bytes:
    if isinstance(frame, RGBFrame):
        owned = session if session is not None else VideoSession()
        try:
            return owned.request(3, frame.width, frame.height, width or 0, quantizer, frame.rgb)[3]
        finally:
            if session is None:
                owned.close()
    if isinstance(frame, VideoFrame):
        return frame.worker.request(4, frame.ident, 0, width or 0, quantizer)[3]
    raise VideoError("native frames must remain inside the video worker")


class H264Decoder:
    def __init__(self, worker: Worker | None = None) -> None:
        self.worker = worker if worker is not None else Worker()

    def decode(self, encoded: Any) -> list[VideoFrame]:
        w, h, ident, _ = self.worker.request(2, target=int(encoded.timestamp) & 0xFFFFFFFF, data=encoded.data)
        return [VideoFrame(w, h, self.worker, ident)] if ident else []

    def __del__(self) -> None:
        if hasattr(self, "worker"):
            self.worker.close()


# The one aiortc whose receiver this boundary was written and reviewed against: its decoder thread's arguments, its jitter
# buffer's `add` and `give_up`, what it takes for a key frame, the decoder queue it fills (see jetkvm's `_hold`). Another is
# refused until it has been read the same way.
AIORTC_REVIEWED = "1.18.0"


# How many sources (SSRCs) the packets of one connection may come from: a JetKVM sends its picture and its resends of it,
# from one each. Every new one cost the wall a libsrtp stream (they are looked up one by one, so each packet's cost grew
# with them) and an entry in each of the receiver's tables, for as long as the connection lasted (the review of 0.4.1's
# aiortc move, M1).
SOURCES_PER_CONNECTION = 8
# The largest packet opened: pylibsrtp's own buffer. It raised ValueError for a longer one, which aiortc does not take as a
# packet refused: the connection ended, at one datagram from anybody who could send from the device's address and port
# (the recheck of 0.4.1's aiortc move, L2). A packet on a network of 1500-byte frames is never longer.
MOST_PACKET = 1500


def install_aiortc_boundary() -> None:
    """aiortc has no public decoder factory hook; fail closed for every video codec."""
    receiver: Any = importlib.import_module("aiortc.rtcrtpreceiver")
    dtls: Any = importlib.import_module("aiortc.rtcdtlstransport")

    if importlib.metadata.version("aiortc") != AIORTC_REVIEWED:
        raise VideoError("this WebRTC version has not been verified for video isolation")
    # (Where each of the library's own is looked up, by name, when it is used: so that each put in its place below is the
    # one used, in a copy that says it is the reviewed version too. The review of 0.4.1's aiortc move, L2.)
    rate: Any = importlib.import_module("aiortc.rate")
    _looks_up(receiver.RTCRtpReceiver.__init__, "JitterBuffer", "NackGenerator", "RemoteBitrateEstimator", "_RTCRtpReceiver__decoder_queue")
    _looks_up(receiver.RTCRtpReceiver.receive, "decoder_worker")
    _looks_up(receiver.RTCRtpReceiver._handle_encoded_frames, "is_keyframe", "_RTCRtpReceiver__keyframe_required", "_RTCRtpReceiver__decoder_queue")
    _looks_up(receiver.RTCRtpReceiver._handle_rtp_packet, "_RTCRtpReceiver__last_packet", "_handle_encoded_frames")
    _looks_up(receiver.RTCRtpReceiver._retry_feedback, "give_up", "_handle_encoded_frames")
    _looks_up(dtls.RTCDtlsTransport._setup_srtp, "Session")
    _looks_up(dtls.RTCDtlsTransport.start, "_create_ssl_context")
    _looks_up(dtls.RTCCertificate._create_ssl_context, "set_verify")
    _looks_up(rate.RemoteBitrateEstimator.__init__, "RateCounter")

    # Never preserve an alternate video fallback, including a future codec added by
    # aiortc. qKVM only negotiates H.264; no audio receiver is configured here.
    receiver.get_decoder = isolated_decoder
    receiver.decoder_worker = decoder_worker
    receiver.is_keyframe = _begins_a_picture
    receiver.JitterBuffer = _stamping(importlib.import_module("aiortc.jitterbuffer").JitterBuffer)
    receiver.NackGenerator = _bounded_nack(receiver.NackGenerator, receiver)
    rate.RateCounter = _bounded_rate(rate.RateCounter)
    pylibsrtp: Any = importlib.import_module("pylibsrtp")
    dtls.Session = _from_few_sources(pylibsrtp.Session, pylibsrtp.Error)
    dtls.RTCCertificate._create_ssl_context = _taking_its_own_alone(dtls.RTCCertificate._create_ssl_context)
    sctp: Any = importlib.import_module("aiortc.rtcsctptransport")
    if not isinstance(sctp.asyncio, _SctpAsyncio):
        sctp.asyncio = _SctpAsyncio()


def _looks_up(function: Any, *names: str) -> None:
    """Refuse a WebRTC library whose `function` does not look up each of `names` (a global, or an attribute, by name)."""
    code = getattr(function, "__code__", None)
    if code is None or not set(names) <= set(code.co_names):
        raise VideoError("this WebRTC version has not been verified for video isolation")


_NACKING: Any = None


def _bounded_nack(base: Any, receiver: Any) -> Any:
    """aiortc's tracker of the packets missing from a stream (`base`: `receiver`'s `NackGenerator`), but for a jump of the sequence
    number past what it keeps track of (the last RTP_HISTORY_SIZE, 512): it went through every number jumped over, up to
    32,766 a packet, then through each again to forget all but those last 512. About 10 ms of the event loop a packet,
    which a JetKVM could send a hundred times a second (the review of 0.4.1's aiortc move, H1). What lies before them is
    now passed over at once: what it keeps track of after each packet, and what it asks to be sent again, are as before."""
    global _NACKING
    if _NACKING is None:
        history = receiver.RTP_HISTORY_SIZE
        later, step = receiver.uint16_gt, receiver.uint16_add
        _looks_up(base.add, "max_seq", "missing", "truncate")

        class BoundedNackGenerator(base):  # type: ignore[misc]
            max_seq: int | None  # (the newest sequence number it has had: the library's own)

            def add(self, packet: Any) -> bool:
                if self.max_seq is not None:
                    kept_from = step(packet.sequence_number, -history)  # (the oldest number it would keep track of)
                    if later(packet.sequence_number, self.max_seq) and later(kept_from, self.max_seq):
                        self.max_seq = step(kept_from, -1)
                return bool(super().add(packet))

        _NACKING = BoundedNackGenerator
    return _NACKING


_RATING: Any = None


def _bounded_rate(base: Any) -> Any:
    """aiortc's rate counter (`base`: rate.RateCounter, of the bitrate estimator the receiver keeps), but for the first
    packet after a silence of its whole window or more: it went through every millisecond of the silence, one by one, on
    the event loop. A JetKVM sends nothing while its computer's screen is dark: 3 s of the wall's loop after a night of
    that (the recheck of 0.4.1's aiortc move, M1). Its window is now emptied at once, as the library leaves it."""
    global _RATING
    if _RATING is None:
        _looks_up(base._erase_old, "_buckets", "_origin_index", "_origin_ms", "_total", "_window_size")

        class BoundedRateCounter(base):  # type: ignore[misc]
            _origin_ms: int | None  # (the library's own: the first millisecond its window holds, and where it is kept)
            _origin_index: int

            def _erase_old(self, now_ms: int) -> None:
                origin = now_ms - self._window_size + 1  # (what the library moves its window's start to)
                if self._origin_ms is not None and origin - self._origin_ms >= self._window_size:
                    for bucket in self._buckets:  # (each a millisecond of the window: all of them pass)
                        self._total.count -= bucket.count
                        self._total.value -= bucket.value
                        bucket.count = bucket.value = 0
                    self._origin_index = (self._origin_index + origin - self._origin_ms) % self._window_size
                    self._origin_ms = origin
                    return
                super()._erase_old(now_ms)

        _RATING = BoundedRateCounter
    return _RATING


_ITS_OWN_ALONE: Any = None


def _taking_its_own_alone(made: Any) -> Any:
    """aiortc's making of the TLS context of a connection (`made`: RTCCertificate's `_create_ssl_context`), but of the certificates
    the other side shows, its own alone is taken: one shown with its issuers is refused. The library takes any, as the
    fingerprint decides who it is; but that is looked at after the handshake, and OpenSSL looked at each issuer shown before
    it, on the event loop (CVE-2026-120664: a JetKVM could hold the wall with them, at each connection). A JetKVM shows
    one certificate, signed by itself, and so does every WebRTC there is reason to expect.
    (By the level at which OpenSSL says what is wrong, 0 for the certificate itself: with an issuer in the chain it always says
    something at a level above, for the wall trusts none here, and says it before it looks at what the certificates hold.
    Not by a depth limit, set_verify_depth(0), which looks like the same and is not: one issuer is let in at a depth of 0.)"""
    global _ITS_OWN_ALONE
    if _ITS_OWN_ALONE is None:

        def its_own_alone(connection: Any, certificate: Any, error: int, level: int, fine: int) -> bool:
            return level == 0

        def create_ssl_context(self: Any, srtp_profiles: Any) -> Any:
            context = made(self, srtp_profiles)
            context.set_verify(context.get_verify_mode(), its_own_alone)
            return context

        _ITS_OWN_ALONE = create_ssl_context
    return _ITS_OWN_ALONE


_FEW_SOURCES: Any = None


def _from_few_sources(base: Any, refused: type[Exception]) -> Any:
    """pylibsrtp's session (`base`) as aiortc's DTLS transport makes it (its module's `Session`), but the packets it opens
    come from SOURCES_PER_CONNECTION sources at the most: a packet from one more is refused (`refused`, as libsrtp refuses
    one: aiortc lets go of it and goes on) before libsrtp sees it. A source counts once a packet from it has opened, so
    packets made up by somebody on the way, which never open, take up none of the places."""
    global _FEW_SOURCES
    if _FEW_SOURCES is None:

        class FewSourcesSession(base):  # type: ignore[misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.sources: set[int] = set()

            def unprotect(self, packet: bytes) -> bytes:
                return self._from_few(packet, 8, super().unprotect)

            def unprotect_rtcp(self, packet: bytes) -> bytes:
                return self._from_few(packet, 4, super().unprotect_rtcp)

            def _from_few(self, packet: bytes, at: int, unprotect: Callable[[bytes], bytes]) -> bytes:
                if len(packet) > MOST_PACKET:
                    raise refused(f"longer than {MOST_PACKET} bytes")
                # (Where a packet says its source, in the clear: RTP in its bytes 8 to 12, RTCP in 4 to 8.)
                source = int.from_bytes(packet[at : at + 4], "big") if len(packet) >= at + 4 else None
                if source is not None and source not in self.sources and len(self.sources) >= SOURCES_PER_CONNECTION:
                    raise refused(f"from more than {SOURCES_PER_CONNECTION} sources")
                opened = unprotect(packet)
                if source is not None:
                    self.sources.add(source)
                return opened

        _FEW_SOURCES = FewSourcesSession
    return _FEW_SOURCES


def _sctp_task_ended(task: asyncio.Future[Any]) -> None:
    """A task aiortc's SCTP transport set going and kept no hold of (a timer's resend, a flush of what a data channel was
    given, a transmission: `_SctpAsyncio`) has ended. Where its connection was cut off under it (the DTLS or ICE transport
    under it no longer connected, as when a connection is torn down on a busy computer while one of them was under way:
    `_cut_off_under_it`), its error is taken and said at debug: asyncio wrote "Task exception was never retrieved" and a traceback at ERROR for
    each, when it was collected (the soak farm). Any other error is said as asyncio says one nobody took, at once."""
    if task.cancelled():
        return
    error = task.exception()
    if error is None:
        return
    if _cut_off_under_it(error):
        log.debug("the WebRTC library's SCTP transport was cut off as its connection closed: %s", str(error) or type(error).__name__)
        return
    task.get_loop().call_exception_handler({"message": "Task exception was never retrieved", "exception": error, "future": task})


_CUT_OFF_BY = ("aiortc.rtcdtlstransport", "aioice.ice")  # (where the WebRTC library says its transport is not connected)


def _cut_off_under_it(error: BaseException) -> bool:
    """Whether `error` is the WebRTC library's own word that the DTLS or ICE transport under the SCTP transport is not
    connected: a ConnectionError raised in one of those (_send_data, sendto). Not one raised by anything else that ran in
    such a task: a data channel's handlers run in one as it opens, qKVM's among them (the review of the hold round, L5)."""
    if not isinstance(error, ConnectionError):
        return False
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    return trace is not None and trace.tb_frame.f_globals.get("__name__") in _CUT_OFF_BY


class _SctpAsyncio:
    """asyncio as aiortc's SCTP transport sees it (its module's `asyncio`): the same, but each task it sets going has its end
    looked at (`_sctp_task_ended`). It keeps no hold of them, and nothing else ever looks at how they ended."""

    @staticmethod
    def ensure_future(coroutine: Any, *, loop: asyncio.AbstractEventLoop | None = None) -> asyncio.Future[Any]:
        future: asyncio.Future[Any] = asyncio.ensure_future(coroutine, loop=loop)
        future.add_done_callback(_sctp_task_ended)
        return future

    def __getattr__(self, name: str) -> Any:
        return getattr(asyncio, name)


_STAMPING: Any = None


def _stamping(base: Any) -> Any:
    """aiortc's jitter buffer, whose every picture says when its first packet came (`came_at`, the parent's clock).

    The buffer lets a picture go to the decoder once its last packet has come (the marker bit), or, from a sender that sets
    none, once the first packet of the next picture has come; a picture missing a packet waits for it up to a second of
    RTP time. A JetKVM sends nothing while its computer's screen is dark, so a picture let go of late (the last from
    before, where no marker ended it; or one waiting for a lost packet) bore, stamped as it was let go of, the moment the
    screen came back, and was taken for that screen until the next one was let go of (found for 0.4.0: 2.03 s after the
    screen came back, with the stand-in). Only a packet the buffer keeps counts (one that came too late for its picture is
    let go of, as is one whose picture was given up on), and the first one: a stamp errs early, which can make a picture
    count as from before, never one from before count as new. (Since aiortc 1.18 pictures are let go of by a timer of the
    receiver's too, which gives up on a packet that never came while nothing else comes: `give_up`, not `add`.)"""
    global _STAMPING
    if _STAMPING is None:

        class StampingJitterBuffer(base):  # type: ignore[misc]
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.came: dict[int, float] = {}  # a picture's RTP timestamp -> when the first packet of it that was kept came

            def add(self, packet: Any, retransmitted: bool = False) -> Any:
                first = packet.timestamp not in self.came
                if first:
                    self.came[packet.timestamp] = time.monotonic()
                asked, frames = super().add(packet, retransmitted=retransmitted)  # (`give_up` may be called from within it)
                # (Kept: it is in the buffer, or its picture was made whole and went with those let go of. Not kept: it came
                # too late, or its picture was given up on.)
                kept = self._packets[packet.sequence_number % self._capacity] is packet or any(
                    frame.timestamp == packet.timestamp for frame in frames
                )
                self._stamp(frames)
                if first and not kept:
                    del self.came[packet.timestamp]
                if frames or len(self.came) > self._capacity:
                    held = {waiting.timestamp for waiting in self._packets if waiting is not None}
                    self.came = {timestamp: at for timestamp, at in self.came.items() if timestamp in held}
                return asked, frames

            def give_up(self, timestamp: int) -> Any:
                asked, frames = super().give_up(timestamp)
                self._stamp(frames)
                return asked, frames

            def _stamp(self, frames: list[Any]) -> None:
                now = time.monotonic()
                for frame in frames:
                    if not hasattr(frame, "came_at"):
                        frame.came_at = self.came.get(frame.timestamp, now)

        _STAMPING = StampingJitterBuffer
    return _STAMPING


def isolated_decoder(codec: Any) -> H264Decoder:
    if codec.mimeType.lower() != "video/h264":
        raise VideoError("video codec is not permitted")
    return H264Decoder()


KEY_FRAME_ASK_EVERY = 1.0  # seconds between asks for a key frame while one is awaited (an ask goes over UDP: it can be lost)
# ...and between any two asks, answered or not: a computer that is behind for hours asks for no more than four a second (a
# key frame is many times the size of another picture, and the way to a JetKVM may be a slow one).
KEY_FRAME_ASK_APART = 0.25
# What may wait to be decoded. Eight units are 133 ms of a JetKVM's 60 a second. The check of a password, as somebody signs
# in, takes a processor for a third of a second: on a computer with few of them one exchange with the worker then takes 50
# to 100 ms in place of 3, and four units (67 ms) were let go of for it. What waited is decoded in a few milliseconds each
# once the worker has its turn, and only the newest picture is shown: the room is no delay but while decoding is behind.
MOST_WAITING = 8
MOST_BYTES_WAITING = 4 * MAX_COMPRESSED  # (no more memory than four units of the largest that is decoded)


# The first NAL unit that tells a key frame from a picture that needs others: a slice (1 to 5), or a sequence parameter set (7).
_TELLS = re.compile(b"\x00\x00\x01([" + b"".join(b"\\x%02x" % byte for byte in range(256) if byte & 0x1F in (1, 2, 3, 4, 5, 7)) + b"])")


def key_frame(data: bytes) -> bool:
    """Whether a unit of H.264, as the WebRTC library puts it together (Annex B: each NAL unit after a start code), is a
    picture that needs none before it: an IDR slice, or the sequence parameter set a key frame begins with. Its NAL units
    are read up to the first slice only (a picture's slices are all of one kind), never through the picture itself.
    (Looked for as one pattern: a unit made of nothing but start codes held the event loop for each of them.)"""
    told = _TELLS.search(data)
    return told is not None and told[1][0] & 0x1F in (5, 7)


def _begins_a_picture(codec: Any, data: bytes) -> bool:
    """aiortc's `is_keyframe`, by `key_frame`. Since 1.18 the receiver lets go of every unit up to a key frame, as a stream
    begins and after a packet lost for good. Its own takes an IDR slice alone for one: parameter sets sent as a unit of
    their own were let go of, and no picture after them could be decoded; and it looks through each unit NAL unit by NAL unit.
    A unit of any other codec goes on to `decoder_worker`, which ends the stream for it."""
    return str(codec.mimeType).lower() != "video/h264" or key_frame(data)


STILL_COMES = 2.0  # seconds since a stream's newest packet, up to which it is said to come (a JetKVM sends all the time)


def held_back(receiver: Any) -> bool:
    """Whether aiortc's receiver lets go of what comes, up to the next key frame (after a packet that was lost for good), as
    BoundedDecoderQueue does where decoding fell behind. Whether anything comes at all is `newest_packet`'s to say."""
    return bool(receiver._RTCRtpReceiver__keyframe_required)


def newest_packet(receiver: Any) -> float:
    """When the stream's newest packet came (time.monotonic(); -inf where none has): of the receiver, which sees each, where the
    decoder's queue is given whole units only."""
    newest = receiver._RTCRtpReceiver__last_packet
    return float("-inf") if newest is None else float(newest[0])


class BoundedDecoderQueue(queue.Queue[Any]):
    """Never block the event loop, nor let a backlog build: where decoding falls behind (MOST_WAITING units waiting, or
    MOST_BYTES_WAITING), what waits is let go of, and what comes after it up to the next key frame (each picture between
    needs the ones before it), and the sender is asked for one (`ask_key_frame`: again after each KEY_FRAME_ASK_EVERY while
    none has come, and never sooner than KEY_FRAME_ASK_APART after the ask before). The stream, and the connection it comes
    over, go on: ending them, as this did, made the connection anew, its keys, the buttons it held and the JetKVM's one
    viewer with it, each time a busy computer fell behind."""
    def __init__(self, worker: Worker | None = None, ask_key_frame: Callable[[], None] | None = None) -> None:
        self.worker = worker
        super().__init__(maxsize=MOST_WAITING)
        self.stopped = False
        # Why decoding stopped, once it has, for whoever hears the track end to say which: "ended" where the receiver ended
        # the stream (the sender said it ended it, or the connection ended), "too_large" where a unit too large to decode
        # came, "failed" where the isolated decoder failed (see decoder_worker).
        self.ended: str | None = None
        self.ask_key_frame = ask_key_frame
        self.awaiting_key_frame = False  # decoding fell behind: what comes is let go of until a key frame
        self.let_go = 0  # units let go of, in all
        # What `waiting_since` answers from: the unit being decoded (when it was taken, and whether it is a key frame), when the
        # last unit came that gave a picture (which bears that moment, and may not have reached its connection yet), and how
        # many came to nothing since: units that need the one before, and key frames.
        self._at_work: tuple[float, bool] | None = None
        self._gave = float("-inf")
        self._came_to_nothing = [0, 0]
        self._asked_at = float("-inf")
        self._answered = False  # a key frame came since the last ask

    def waiting_since(self) -> float:
        """Since when a picture is on its way out of what has come: since the unit at work was taken to be decoded, or the one
        waiting to be taken came; -inf where none is. Not by the newest that came: a decoder that hangs would be at work for
        ever, as key frames go on coming. After a unit that gave no picture a key frame alone may bring one, and after three of
        those nothing is waited for (not after one: parameter sets sent by themselves pass for one, see `key_frame`)."""
        with self.not_full:
            now = self._at_work
            if now is None and self.queue and self.queue[0] is not None:
                now = (self.queue[0][2], key_frame(self.queue[0][1].data))
            others, keys = self._came_to_nothing
            if now is None or (keys >= 3 if now[1] else others or keys):
                return self._gave
            return max(self._gave, now[0])

    def _get(self) -> Any:
        item = super()._get()
        if item is not None:
            self._at_work = (time.monotonic(), key_frame(item[1].data))
        return item

    def decoded(self, came: float, picture: bool) -> None:
        """The unit taken last, which came at `came`, is decoded: it gave a picture, or none."""
        with self.not_full:
            if picture:
                self._gave, self._came_to_nothing = came, [0, 0]
            elif self._at_work is not None:
                self._came_to_nothing[self._at_work[1]] += 1
            self._at_work = None

    def put(self, item: Any, block: bool = True, timeout: float | None = None) -> None:
        ask, kept, stopping = False, True, False
        with self.not_full:
            if self.stopped:
                return
            if item is None or len(item[1].data) > MAX_COMPRESSED:
                self.ended = self.ended or ("ended" if item is None else "too_large")  # (the first word on it stands)
                self.stopped = stopping = True
                self.queue.clear()
                item = None
            else:
                if self._qsize() >= self.maxsize or sum(len(task[1].data) for task in self.queue) + len(item[1].data) > MOST_BYTES_WAITING:
                    self.let_go += self._qsize()
                    self.queue.clear()
                    self.awaiting_key_frame = True
                if self.awaiting_key_frame and key_frame(item[1].data):
                    self.awaiting_key_frame, self._answered = False, True
                if self.awaiting_key_frame:
                    self.let_go += 1
                    now = time.monotonic()
                    # (A key frame came since the last ask: this is another fall, not an ask that was lost. Held back for the
                    # whole second as well, it left the picture standing for the rest of it, twice in one sign-in.)
                    if now - self._asked_at >= (KEY_FRAME_ASK_APART if self._answered else KEY_FRAME_ASK_EVERY):
                        self._asked_at, self._answered, ask = now, False, True
                    kept = False  # (let go of: nothing is put)
                else:
                    came = getattr(item[1], "came_at", None)  # (when its first packet came: see _stamping)
                    item = (*item, came if isinstance(came, float) else time.monotonic())
            if kept:
                self._put(item)
                self.unfinished_tasks += 1
                self.not_empty.notify()
        if stopping:
            # (The decoder thread may be in an exchange with the worker, or waiting for it: the receiver that stops the
            # stream then joins that thread on the event loop. Its worker is ended here, so that it lets go at once.)
            interrupt = getattr(self.worker, "interrupt", None)
            if interrupt is not None:
                interrupt()
        if ask and self.ask_key_frame is not None:
            # (Outside the lock the decoder takes units under. Whatever asking meets is not the receiver's to hear: it puts
            # units from the middle of its handling of a packet.)
            try:
                self.ask_key_frame()
            except Exception:  # (see above)
                pass


def decoder_worker(loop: asyncio.AbstractEventLoop, input_q: Any, output_q: Any, decode_error: Any = None) -> None:
    """The receiver's decoder thread, in aiortc's place: each unit to the isolated decoder, each picture to the track.

    (`decode_error` is the receiver's flag for a unit that failed to decode, on which it asks the sender for a key frame and
    lets go of everything up to one. It is left alone: the isolated decoder says of such a unit only that no picture came of
    it, as it says of a unit that makes none yet, and BoundedDecoderQueue asks for key frames where decoding falls behind.)"""
    decoder = None

    def deliver(frame: VideoFrame | None) -> None:
        # Only the newest screen matters. Never let a slow viewer retain a backlog.
        while not output_q.empty():
            output_q.get_nowait()
        output_q.put_nowait(frame)

    try:
        while True:
            task = input_q.get()
            if task is None:
                break
            codec, encoded, received_at = task
            if codec.mimeType.lower() != "video/h264":
                raise VideoError("video codec is not permitted")
            if decoder is None:
                decoder = H264Decoder(getattr(input_q, "worker", None))
            pictures = decoder.decode(encoded)
            for frame in pictures:
                stamped = VideoFrame(frame.width, frame.height, frame.worker, frame.ident, received_at)
                loop.call_soon_threadsafe(deliver, stamped)
            if isinstance(input_q, BoundedDecoderQueue):
                input_q.decoded(received_at, bool(pictures))
    except (VideoError, OSError, RuntimeError):
        # Fail closed and tell the track it ended; no alternate native decoder. (Said to be the decoder's doing, where the
        # queue says why decoding stopped and has not said so already.)
        if getattr(input_q, "ended", "") is None:
            input_q.ended = "failed"
    finally:
        if decoder is not None:
            if getattr(input_q, "stopped", False):
                # (The receiver stopped the stream, and joins this thread on the event loop: the worker, ended already,
                # is waited for and given back apart. The recheck of 0.4.1's aiortc move, L3.)
                worker = decoder.worker
                del decoder.worker  # (or the decoder, let go of as this thread ends, closes it here: H264Decoder.__del__)
                threading.Thread(target=worker.close, name="qkvm-video-close", daemon=True).start()
            else:
                decoder.worker.close()
        try:
            loop.call_soon_threadsafe(deliver, None)
        except RuntimeError:
            pass  # event loop already closed during application shutdown


def close_workers() -> None:
    with _workers_lock:
        workers = list(_workers)
    for worker in workers:  # every worker is told to end first, so the slow ones are waited for together
        try:
            process = worker._process
            if process is not None:
                process.kill()
        except Exception:  # one worker's failure never stops the others' cleanup
            pass
    for worker in workers:
        try:
            worker.close()
        except Exception:  # one worker's failure never stops the others' cleanup
            pass


# The video workers' runtime on Windows (_video_windows.bundle: some 90 MB of Python and PyAV) is a folder of the account's
# temporary folder, removed as qKVM stops (`shutdown`). A qKVM that Windows ended as it restarted left its runtime there,
# and the next start made another (Builder D's soak, 0.4.0). The qKVM that made a runtime holds a file in it open for as
# long as it runs (RUNTIME_HELD), which Windows lets nobody remove meanwhile: at its first worker, a run removes the
# runtimes of earlier runs that nobody holds (`sweep_runtimes`).
RUNTIME_PREFIX = "qkvm-video-runtime-"  # (the name _video_windows.bundle gives them)
RUNTIME_HELD = "qkvm-held-while-running"
RUNTIME_REMOVING = ".removing"  # (what a runtime found nobody's is renamed to, its name and this, before it is removed)
# A runtime without that file (made by a qKVM before 0.4.0, or one being made this moment) is removed only where it was
# made before the computer last started, this long before at the least (the clock may have been set since).
RUNTIME_BEFORE_BOOT = 600.0
# Or, one that was never made to the end (its worker.py, copied last, is not there), this long after: until 0.6.0 what a
# making that failed had made stayed, with no such file, and each try left another.
HALF_MADE_FOR = 3600.0
_held_runtimes: dict[Path, Any] = {}  # this run's runtimes, each with the file of it this run holds open
_runtimes_lock = threading.Lock()
_swept = False


def _hold_runtime(root: Path | None) -> None:
    """Mark this run's runtime as held for as long as it runs (Windows): its RUNTIME_HELD kept open. Where that cannot be
    made, the runtime is only taken for nobody's once the computer has started again (see `sweep_runtimes`)."""
    if root is None or sys.platform != "win32":
        return
    with _runtimes_lock:
        if root in _held_runtimes:
            return
        try:
            _held_runtimes[root] = open(root / RUNTIME_HELD, "ab")  # (held open for as long as qKVM runs)
        except OSError:
            pass


def _let_go_of_runtime(root: Path | None) -> None:
    """Close the held file of this run's runtime `root`, so that it can be removed: only as it is removed (a runtime still
    in use whose file is let go of may be taken for nobody's)."""
    with _runtimes_lock:
        stream = _held_runtimes.pop(root, None) if root is not None else None
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _booted_at() -> float | None:
    """When the computer last started (time.time()), where it can be told (Windows)."""
    if sys.platform != "win32":
        return None
    import ctypes

    try:
        ticks = ctypes.windll.kernel32.GetTickCount64  # type: ignore[attr-defined,unused-ignore]
        ticks.restype = ctypes.c_ulonglong
        return time.time() - int(ticks()) / 1000
    except (AttributeError, OSError):
        return None


def _runtimes_folder() -> Path:
    """Where the runtimes are made: the account's temporary folder."""
    import tempfile

    return Path(tempfile.gettempdir())


def sweep_runtimes(folder: Path) -> list[Path]:
    """Remove from `folder` the video runtimes of earlier runs that no running qKVM holds (Windows), and return them: each
    folder of qKVM's own naming whose RUNTIME_HELD can be removed (no process holds it open), or that has none and was made
    before the computer last started (RUNTIME_BEFORE_BOOT) or never made to the end (HALF_MADE_FOR), and that has nothing
    open in it: each is renamed first (to its name and RUNTIME_REMOVING), which Windows refuses while anything in it is open
    (a running worker's program, its working folder, the held file), and removed only once that rename went through.
    (Without it, an unmarked runtime of a wall that runs, whose making a clock set forward since put before the start, was
    emptied but for the files open in it: the review of the hold round, L1.) One left partly removed is said in the log, and
    removed by the next run that can. Nothing else:
    not a file, a link or a junction of that name, not one this run holds, and never one a running qKVM holds (a second
    wall's); and nothing that is not surely a runtime this account made (_video_windows.surely_own), looked at before
    anything in it is touched and again as it is removed: how many were left for that is said in the log. Elsewhere nothing
    is made there, and nothing is removed."""
    if sys.platform != "win32":
        return []
    import shutil
    import stat

    from ._video_windows import surely_own

    booted = _booted_at()
    removed: list[Path] = []
    not_ours = 0
    try:
        entries = [entry for entry in os.scandir(folder) if entry.name.startswith(RUNTIME_PREFIX)]
    except OSError:
        return []
    for entry in entries:
        path = Path(entry.path)
        with _runtimes_lock:
            mine = path in _held_runtimes
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if mine or not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            continue
        with surely_own(path) as own:
            pass
        if not own:
            not_ours += 1
            continue
        marked = False
        if not entry.name.endswith(RUNTIME_REMOVING):  # (one an earlier sweep found nobody's, and removed only in part)
            try:
                (path / RUNTIME_HELD).unlink()
                marked = True
            except FileNotFoundError:
                made = getattr(info, "st_birthtime", info.st_ctime)  # (on Windows before Python 3.12 st_ctime is when it was made)
                half_made = not os.path.lexists(path / "worker.py") and max(made, info.st_mtime) < time.time() - HALF_MADE_FOR
                if not half_made and (booted is None or made > booted - RUNTIME_BEFORE_BOOT):
                    continue  # (a running qKVM's may be such a one: an older one's, or one being made now)
            except OSError:
                continue  # held open: a running qKVM's
            going = path.with_name(entry.name + RUNTIME_REMOVING)
            try:
                os.rename(path, going)
            except OSError:  # (something in it is open: it is somebody's)
                if marked:
                    with contextlib.suppress(OSError):
                        (path / RUNTIME_HELD).touch()  # (marked as it was)
                continue
        else:
            going = path
        with surely_own(going) as own:
            if own:
                shutil.rmtree(going, ignore_errors=True)
        if not own:
            not_ours += 1
            continue
        with contextlib.suppress(OSError):
            os.rmdir(going)  # (the emptied folder itself, which nobody could remove as long as it was held)
        if os.path.lexists(going):
            log.warning("A video runtime folder that an earlier run of qKVM left in the temporary folder was removed only in part: %s", going)
        else:
            removed.append(path)
    if removed:
        log.info("Removed %d video runtime folder(s) that earlier runs of qKVM left in the temporary folder", len(removed))
    if not_ours:
        log.info("Left %d folder(s) named like a video runtime of qKVM's in the temporary folder: not surely made by the account qKVM runs as", not_ours)
    return removed


def _sweep_soon() -> None:
    """`sweep_runtimes` of the temporary folder, once a run, in a thread of its own (removing one takes a moment)."""
    global _swept
    with _runtimes_lock:
        if _swept:
            return
        _swept = True

    def sweep() -> None:
        try:
            sweep_runtimes(_runtimes_folder())
        except Exception as error:  # (nothing of it may stop a worker from starting)
            log.debug("the temporary folder's old video runtimes could not be looked through: %s", error)

    try:
        threading.Thread(target=sweep, name="qkvm-video-runtimes", daemon=True).start()
    except RuntimeError:  # (no new thread at the interpreter's end)
        pass


def shutdown() -> None:
    """At exit: close every worker, then remove the runtime bundle. All the workers are told to end
    at once and waited for together within one SHUTDOWN_WITHIN, not each in turn, with any that a
    reaper was still waiting for (its daemon thread would be cut off at exit). A worker that has
    not ended by then is left: the job's kill-on-close ends its process as qKVM exits, but its empty
    AppContainer profile (qkvm.video.<id>) stays, as may the runtime bundle if a worker still held
    its files. The profiles are not swept at the next start: another qKVM on the same computer may own
    them (SECURITY.md). A bundle is, where nobody holds it (`sweep_runtimes`)."""
    global _shutdown_deadline
    _shutdown_deadline = time.monotonic() + SHUTDOWN_WITHIN  # from now on the reapers leave their work to us
    try:
        close_workers()
        # Workers closed before the stop (qKVM's own shutdown closes every device first) whose reaper
        # was still waiting: reaped here, in place, within the same deadline.
        with _reaping_lock:
            pending = list(_reaping)
        for process in pending:
            try:
                _reap_in_place(process)
            except Exception:  # one worker's failure never stops the others' cleanup
                pass
    finally:
        windows = sys.modules.get("qkvm._video_windows")
        if windows is not None:
            try:
                if windows.cleanup_runtime() is False:
                    log.info("Left this run's video runtime folder in the temporary folder: it is no longer as qKVM made it")
            except OSError:
                pass  # a file still in use by a worker that is ending: the bundle stays (see above)


atexit.register(shutdown)
