"""The program proper: options, logging, and the loop that keeps the web server up."""

from __future__ import annotations

# First of all: an update installed in place puts the libraries it brought first on the path here, before anything outside
# the standard library is loaded (or steps back to the version before it). Nothing to do for any other copy.
from . import _libs  # noqa: F401
from . import _allocator  # (its apply() runs in main, before the wall starts a thread)

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import logging.handlers
import os
import queue
import re
import secrets
import shlex
import signal
import ssl
import stat
import sys
import threading
import time
import weakref
from collections import OrderedDict
from operator import attrgetter
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast
from urllib.parse import urlsplit

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
from websockets.exceptions import InvalidState
from websockets.frames import Frame

from . import _loop, activity, backup, doors, history, live, unlock, vault_migration
from ._version import __version__
from ._folders import GENERAL, READ, folder_judged, for_consoles, in_powershell, judged as one_judged, keeps_no_permissions, not_alone, not_ours, open_above, open_private, own_folder, private, private_folder, setowner_line
from ._where import default_data_dir
from .core import Core
from .kvm import WarningsOnly
from .netbind import BindError, normalize, open_sockets, resolve, sent_at_once
from .server import SentOnlyWhile, create_app
from .store import AuditLog, InstanceLock, ServerSettings, Store, StoreError, holds_nothing, sealed_beside
from .tailcert import START_WITHIN
from .tlscert import NotOurs
from .update import UpdateError, check_startup_requirements
from .vault_storage import MAGIC, MigrationRequired

if TYPE_CHECKING:
    # (In an annotation only: the web server keeps it to itself, and a later version may keep it elsewhere. See Http.)
    from uvicorn.server import ServerState

log = logging.getLogger("qkvm")
MAX_CRASHES = 5  # restarts allowed within CRASH_WINDOW before giving up
CRASH_WINDOW = 60.0
# Seconds a command run where the wall is stopped waits for its line of the activity log to be written: at the first start of
# 0.4.0 the writer reads the whole log once before it (chain.py: some seconds for a large one), and the program does not end
# before that is done.
CLOSE_LOG_WITHIN = 120.0


# Minimum library versions for the reviewed security/runtime baseline. These floors do not
# certify that every bundled component is vulnerability-free. The same floors are in
# pyproject.toml; this warns about environments maintained outside the normal installer. (av 19 needs Python 3.12: on 3.11
# the floor is the newest there is for it, as pyproject.toml says.)
SAFE_FROM = {"starlette": (1, 3, 1), "websockets": (17, 4, 0), "cryptography": (51, 0, 1), "anyio": (4, 14, 2), "idna": (3, 15, 0), "dnspython": (2, 9, 0), "certifi": (2026, 10, 19), "h11": (0, 16, 0), "aiortc": (1, 18, 0), "av": (19, 1, 0) if sys.version_info >= (3, 12) else (18, 1, 1), "pylibsrtp": (1, 2, 0)}


def _plain_file(path: Path) -> bool:
    found = path.stat()
    return stat.S_ISREG(found.st_mode) and found.st_nlink == 1


def _legacy_vault_update_trial(data_dir: Path) -> bool:
    """Only an unproven in-app update over untouched legacy data may return to its old binary."""
    if os.environ.get("QKVM_CHILD") != "1" or os.environ.get("QKVM_CONTAINER") == "1":
        return False
    package = data_dir / "updates" / __version__ / "qkvm"
    if Path(__file__).resolve().parent != package.resolve():
        return False
    try:
        current = json.loads((data_dir / "updates" / "current.json").read_text(encoding="utf-8"))
        if not isinstance(current, dict) or current.get("version") != __version__ or current.get("proven") is True:
            return False
        # No automatic rollback after migration has left an archive, encrypted copy or remnant.
        remnants = [data_dir / vault_migration.ARCHIVE, *data_dir.glob("qkvm.*.migration-*"), *data_dir.glob("vault-migration.recovery.migration-*")]
        if any(path.exists() or path.is_symlink() for path in remnants):
            return False
        # What 0.1.x itself leaves and passes over is no remnant of a migration (L-W7): a write's leftover that holds
        # nothing (what a power cut leaves: store.holds_nothing), and a damaged copy it set aside, which is never sealed.
        # A leftover that holds settings, or anything sealed, still keeps the trial where it is.
        for path in (data_dir / "qkvm.tmp", data_dir / "qkvm.bak.new"):
            if path.is_symlink() or (path.exists() and not (_plain_file(path) and holds_nothing(path.read_bytes()))):
                return False
        for path in data_dir.glob("qkvm.damaged-*.json"):
            if path.is_symlink() or not _plain_file(path):
                return False
            with path.open("rb") as stream:
                if stream.read(len(MAGIC)).startswith(b"QKVM-VAULT-"):
                    return False
        # The settings, or their second copy alone (0.1.x starts from it where a start was cut off): each there is
        # 0.1.x's own, or holds nothing.
        primary = data_dir / "qkvm.json"
        if not (primary.exists() or (data_dir / "qkvm.bak").exists()):
            return False
        for path in (primary, data_dir / "qkvm.bak"):
            if path.is_symlink():
                return False
            if path.exists():
                if not _plain_file(path):
                    return False
                raw = path.read_bytes()
                if not (holds_nothing(raw) or raw.lstrip().startswith(b"{")):
                    return False
        # Validate without writing, and never return an existing owner to a first-run setup.
        return bool(Store(primary, read_only=True).users)
    except (OSError, StoreError, ValueError, RecursionError):
        return False


def outdated_libraries() -> dict[str, str]:
    """Installed libraries that are older than SAFE_FROM: the name of each, and a line about it fit for showing.

    Compared as pip compares versions (PEP 440): a release candidate, an alpha or a dev release of the floor itself is
    older than it, and has its hole ("17.4" is 17.4.0, not older than it). The first three numbers alone took 17.4rc1 and
    50.0+local3 to be past their floors. A version that is no version by PEP 440 is not known to be past its floor."""
    from importlib.metadata import PackageNotFoundError, version

    from packaging.version import InvalidVersion, Version

    from .video import AIORTC_REVIEWED

    found = {}
    for name, minimum in SAFE_FROM.items():
        try:
            installed = version(name)
        except PackageNotFoundError:
            continue
        floor = ".".join(str(part) for part in minimum)
        try:
            older, unread = Version(installed) < Version(floor), False
        except InvalidVersion:
            older, unread = True, True
        if name == "aiortc" and installed != AIORTC_REVIEWED:
            found[name] = f"{name} {installed} (video isolation requires reviewed version {AIORTC_REVIEWED})"
        elif unread:
            found[name] = f"{name} {installed} ({UNREAD}: not known to be past the required minimum {floor})"
        elif older:
            found[name] = f"{name} {installed} (required minimum {floor})"
    return found


UNREAD = "not a version by PEP 440"  # (what a line of outdated_libraries says of a version it cannot read)


def outdated_headline(outdated: dict[str, str]) -> str:
    """The line qKVM says at start where outdated_libraries found some: below the required minimum versions, or, where a
    version could not be read (a distribution's own spelling, 17.4-1ubuntu2), not known to be past them."""
    which = " ".join(outdated)
    if any(UNREAD in line for line in outdated.values()):
        return f"qkvm: these libraries are below the required minimum versions, or not known to be past them - update them with: pip install --upgrade {which}"
    return f"qkvm: these libraries are below the required minimum versions - update them with: pip install --upgrade {which}"


# The open files allowed, as raise_file_limit left them: None where there is no such allowance (Windows, or none set), or
# where it was not asked (a web server started some other way than by `qkvm`, as the tests start one).
files_allowed: int | None = None


def raise_file_limit() -> int | None:
    """Allow as many open connections as the system will give. The number allowed then, also kept in files_allowed (None:
    there is no such allowance), a quarter of which the connections kept between requests are held to (idle_kept_most).

    Every KVM on the wall takes several, and so does every browser looking at it. The usual
    starting allowance on Linux and macOS (1024, 256) is used up by a wall of a hundred KVMs.
    """
    global files_allowed
    files_allowed = _more_files()
    if idle_kept_most() < IDLE_KEPT_MOST:
        log.warning(
            "open files allowed: %d, and no more: connections kept between requests are held to %d at once, a quarter of them, not %d",
            files_allowed, idle_kept_most(), IDLE_KEPT_MOST,
        )  # fmt: skip
    return files_allowed


def _more_files() -> int | None:
    if sys.platform == "win32":  # Windows has no such allowance
        return None
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    for wanted in (65536, 10240, 4096):  # macOS refuses more than 10240, whatever it claims to allow
        if hard != resource.RLIM_INFINITY:
            wanted = min(wanted, hard)
        if soft == resource.RLIM_INFINITY or soft >= wanted:
            break  # enough as it is
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        except (ValueError, OSError):
            continue
        log.info("open files allowed: %d (was %d)", wanted, soft)
        break
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]  # (as it stands now, whatever was asked)
    return None if soft == resource.RLIM_INFINITY else soft


def idle_kept_most() -> int:
    """How many connections are kept between requests at once, at the most (Http): IDLE_KEPT_MOST, or a quarter of the open
    files allowed (files_allowed) where that is fewer. Where the allowance could not be raised (a hard limit of 1024), a
    thousand of them took all but a few of the files a hundred KVMs and their browsers need, kept so by some eight requests a
    second that nobody signs in for (the independent review of 0.3.2): three quarters are left for those now."""
    if files_allowed is None:
        return IDLE_KEPT_MOST
    return max(1, min(IDLE_KEPT_MOST, files_allowed // 4))


HEADERS_WITHIN = 20.0  # seconds a connection has to say what it wants: a request's first line and its headers
STALLED_AFTER = 20.0  # seconds an answer may wait for its caller to take some more of it
IN_LUMPS = 4  # ...and so many times as long where that is only seen a lump at a time (Http._wait_for_the_taker)
TAKEN_AT_LEAST = 4096  # bytes of a waiting answer that have to be taken in that time for the wait to go on
# Connections kept between requests (answered, and waiting for their next request: timeout_keep_alive) at once, at the most;
# past it, the one kept longest is let go (Http). One cheap request that nobody has to sign in for keeps a connection, an open
# file, for 130 s: without a number, some 500 requests a second used up a file limit of 65,536 (the review of 0.3.2). A large
# wall never comes near it: a browser keeps six connections to one address at the most, and a proxy in front as many as had
# requests under way through it at once (Traefik keeps 200 idle ones to an address at the most as it comes, cloudflared
# 100), so that a hundred people watching one wall, through one proxy or not, keep a few hundred. And it is a small part of
# the open files raise_file_limit asks for; where the system allows fewer than four times as many, a quarter of those
# (idle_kept_most).
IDLE_KEPT_MOST = 1000
# What the number of them uses of the web server's own HTTP, of a connection of it (and its server_state, which they are
# counted by: see lacks): nothing the web server promises, and pyproject.toml gives it no upper bound.
KEPT_USES = ("timeout_keep_alive_task", "_unset_keepalive_if_required", "timeout_keep_alive_handler", "conn.trailing_data")
# What of those the time for a request sent with the beginning of the next uses (HEADERS_WITHIN from the end of the answer
# before it), the number kept or not: whether the connection is kept for its next request, and what of that request is here.
AHEAD_USES = ("timeout_keep_alive_task", "conn.trailing_data")
# Seconds a connection is kept for its next request where the web server has not got AHEAD_USES: the web server's own as it
# comes (timeout_keep_alive's default), in place of SERVER_OPTIONS's. A request begun with the one before it is let go then
# too, a long way within HEADERS_WITHIN, where nothing tells it apart from a connection that waits for its next.
KEPT_SHORT = 5.0


def lacks(connection: H11Protocol) -> list[str]:
    """What the number of connections kept between requests (Http) uses of the web server that this connection of it has not
    got: none of it, with the web server it was tried with (tests/test_hardening.py)."""
    missing = []
    for name in KEPT_USES:
        try:
            attrgetter(name)(connection)
        except AttributeError:
            missing.append(name)
    try:
        weakref.WeakKeyDictionary({connection.server_state: None})  # (as Http._KEPT keeps them: by it, weakly)
    except (AttributeError, TypeError):
        missing.append("server_state")
    return missing


class _Ended(asyncio.Transport):
    """In place of the transport of a connection that is gone: nothing goes out by it, and it is closed."""

    def is_closing(self) -> bool:
        return True

    def close(self) -> None:
        pass

    abort = close

    def write(self, data: object) -> None:
        pass


_ENDED = _Ended()


class Http(H11Protocol):
    """The web server's HTTP, with two clocks added: for a connection that does not ask, and for one that does not listen.

    As it comes, a connection may stay open for ever without sending a request, or after sending half of
    one (the web server keeps time only between two requests). And one that asks for something large and
    then takes nothing of the answer is kept for as long as it likes: an answer is not given up on, and a
    connection is not closed, while there is something left to send. Anybody who can reach the port could
    hold as many as the system gives out, and leave none for a browser, or for qKVM to reach a device with.

    And a number: a connection kept between requests (answered, waiting for its next one, timeout_keep_alive) is
    held by whoever asked once, for as long as that. Those are held to idle_kept_most() at once, the one kept
    longest let go first, as the keep-alive's end lets it go. A connection on which a request or an answer is
    under way is not one of them, nor is a WebSocket (the live line: not this protocol from its upgrade on).
    That number uses what the web server keeps to itself (KEPT_USES): where a later version has not got it, no
    number is kept (every connection is kept for the whole keep-alive), and the log says so once.

    A request sent with the beginning of the next has HEADERS_WITHIN for the rest of that one from the end of its
    answer, whether the number is kept or not (it had none where the number was not: the reviews of 0.3.2). That
    uses less of the web server (AHEAD_USES). Where a later version has not got that either, every connection
    is kept KEPT_SHORT for its next request, the web server's own time as it comes, and the log says so instead.
    """

    _asking: asyncio.TimerHandle | None = None  # runs while a request is awaited or arriving
    _handing_over: asyncio.TimerHandle | None = None  # runs while an answer waits to be taken
    _still_to_take = 0  # how much of it was waiting when that clock was started
    # The connections each web server keeps between requests (by its ServerState, which all of its connections share),
    # the one kept longest first; and this connection's web server's (None: not counted).
    _KEPT: ClassVar[weakref.WeakKeyDictionary[ServerState, OrderedDict[Http, None]]] = weakref.WeakKeyDictionary()
    _kept: OrderedDict[Http, None] | None = None
    # Whether the web server has what that number uses (lacks): found out at its first connection. (It raised otherwise, at
    # every connection or every answer for some of it: "Exception in ASGI application", and the connection closed.)
    _counting: ClassVar[bool | None] = None
    # Whether it has what the time for a request begun with the one before it uses (AHEAD_USES): found out with _counting.
    _ahead_timed: ClassVar[bool] = True
    _resting: asyncio.TimerHandle | None = None  # where it has not: runs while the connection is kept for its next request

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        doors.made(self, transport)
        sent_at_once(transport)
        if Http._counting is None:
            missing = lacks(self)
            Http._ahead_timed = not any(name in AHEAD_USES for name in missing)
            Http._counting = not missing
            if missing and not Http._ahead_timed:
                log.warning(
                    "connections are kept %g s between requests, as uvicorn keeps them as it comes, not for the whole keep-alive, "
                    "and are not held to %d at once: uvicorn %s has not got %s, which the time for a request begun with the one "
                    "before it and that number use",
                    KEPT_SHORT, idle_kept_most(), uvicorn.__version__, ", ".join(missing),
                )  # fmt: skip
            elif missing:
                log.warning(
                    "connections kept between requests are not held to %d at once: uvicorn %s has not got %s, which that uses",
                    idle_kept_most(), uvicorn.__version__, ", ".join(missing),
                )  # fmt: skip
        if not Http._ahead_timed:
            self.timeout_keep_alive = KEPT_SHORT  # type: ignore[assignment]
        if Http._counting:
            self._kept = Http._KEPT.setdefault(self.server_state, OrderedDict())
        self._expect_a_request()

    def data_received(self, data: bytes) -> None:
        self._in_use()  # (the beginning of its next request, or of a WebSocket's)
        super().data_received(data)
        if self._handed_over():
            return
        if self.cycle is not None and not self.cycle.response_complete:
            self._stop_the_clock()  # a whole request is here and being answered (its body has a clock of its own)
        else:
            # The beginning of a request. The time for the rest of it runs from its first byte, and is not
            # started afresh by every further one: a byte every few seconds would keep it open for ever.
            self._expect_a_request()

    def connection_lost(self, exc: Exception | None) -> None:
        doors.lost(self, exc)
        self._in_use()
        self._stop_the_clock()
        self._taken()
        super().connection_lost(exc)
        # The web server stops its own clock, of a connection kept for its next request, only where the connection was closed as
        # it should be. Where it was reset the clock ran on, for the whole keep-alive, and held the connection: some 300 KB over
        # HTTPS, for 130 s, for every request with a reset after it. (Not one of those kept any more, so no number held them.)
        if hasattr(self, "timeout_keep_alive_task"):
            if self.timeout_keep_alive_task is not None:
                self.timeout_keep_alive_task.cancel()
        else:
            # A later web server that calls that clock something else (the log says so, see lacks, and tests/test_hardening.py is
            # red): it runs on, for KEPT_SHORT there, and what is large of what it holds is let go of.
            self.transport, self.flow, self.cycle = _ENDED, None, None  # type: ignore[assignment]

    def send_400_response(self, msg: str) -> None:
        """What came is no HTTP request. The web server's own line says neither who sent it nor why it is none: said here, in a
        line of the same log (its lines are written once a minute, _OnceAMinute), and nothing of what came, which may hold a
        session or a password."""
        failed = sys.exc_info()[1]  # (called where the web server catches h11's error)
        why = str(failed or "")
        doors.without_traces(failed)  # (h11's holds itself by its trace, and so the connection)
        if self.cycle is None:
            before = "the first on it"
        elif self.cycle.response_complete:
            before = "after a request that was answered"
        else:
            before = "after a request that was not answered yet"
        # (In h11's words what came stands behind a colon, or as b'...': what is left of the first of either is its reason.)
        reason = re.split(r":|\bb['\"]|\bbytearray\b", why, maxsplit=1)[0].strip()[:80]
        self.logger.warning(
            "a connection from %s was closed, as what came on it is no HTTP request: %s, %s", self.client[0] if self.client else "a local socket", reason or "no reason given", before
        )
        super().send_400_response(msg)

    def pause_writing(self) -> None:
        super().pause_writing()  # more is waiting than is kept ready: the answer stops until some of it is taken
        self._wait_for_the_taker()

    def resume_writing(self) -> None:
        self._taken()
        super().resume_writing()

    def on_response_complete(self) -> None:
        super().on_response_complete()
        if self._handed_over():
            return  # (a WebSocket asked for with the request answered: taken up as that answer ended)
        # An answer may be finished and its end still here, with a caller that takes nothing. A connection
        # is closed only once everything was sent, so this one would not be: not after the pause the web
        # server allows between two requests, and not when the answer said it was the last.
        if self.transport.get_write_buffer_size():
            self._wait_for_the_taker()
        self._kept_now()

    def _kept_now(self) -> None:
        """An answer is over: where the connection is kept for its next request (timeout_keep_alive), it is one of those kept,
        the newest; where they are more than idle_kept_most() then, the one kept longest is let go."""
        if self.transport.is_closing():
            return  # (closed after its answer)
        if not Http._ahead_timed:
            # Nothing here tells a connection with a request begun with the one before it from one that waits for its next:
            # both are kept KEPT_SHORT from this answer's end, and no number of them is kept.
            self._rest()
            return
        if self.timeout_keep_alive_task is None:
            return  # (its next request, sent before the answer was over, is here and answered)
        if self.conn.trailing_data[0]:
            # The beginning of its next request came with the one before it: in use, and given the time a request has to say
            # what it wants, from here, the number kept or not. (It had none, and stayed the whole keep-alive, 130 s since
            # 0.3.2, outside the number too; and where the number was not kept, until the reviews of 0.3.2.)
            self._expect_a_request()
            return
        if self._kept is None:
            return  # (no number is kept: the web server has not got what it uses)
        kept, most = self._kept, idle_kept_most()
        kept[self] = None
        while len(kept) > most:
            longest, _ = kept.popitem(last=False)
            # As the keep-alive's end lets it go (close: what is left of its last answer is sent first). Nothing of a request
            # had come on it since (data_received takes it out of those kept).
            longest._unset_keepalive_if_required()
            longest.timeout_keep_alive_handler()

    def _ours(self) -> bool:
        """Whether the connection is still this HTTP's: not the WebSocket's that a request on it was for (`Line`)."""
        return self.transport.get_protocol() is self

    def _handed_over(self) -> bool:
        """Where the connection became a WebSocket's (a request for the live line, taken up as its bytes came or as the
        answer before it ended): every clock of this HTTP's stopped, and True. `Line` keeps time of its own; left running,
        these closed the line: twenty seconds after it opened (HEADERS_WITHIN), and, where the web server has not got
        AHEAD_USES, KEPT_SHORT after it opened where it was asked for with the request before it (the second round of the
        reviews of 0.3.2)."""
        if self._ours():
            return False
        self._in_use()
        self._stop_the_clock()
        self._taken()
        return True

    def _in_use(self) -> None:
        if self._kept is not None:
            self._kept.pop(self, None)
        if self._resting is not None:
            self._resting.cancel()
            self._resting = None

    def _rest(self) -> None:
        """Kept KEPT_SHORT for its next request, from now (the end of an answer): where the web server has not got AHEAD_USES.
        Its first byte ends it (data_received), and that request has HEADERS_WITHIN for the rest from there."""
        if self._resting is not None:
            self._resting.cancel()
        self._resting = self.loop.call_later(KEPT_SHORT, self._rested)

    def _rested(self) -> None:
        self._resting = None
        self._close_unless_answering()

    def _wait_for_the_taker(self) -> None:
        if self._handing_over is None:
            self._still_to_take = self.transport.get_write_buffer_size()
            # Over HTTPS, and on Windows, that number stands still until up to 115 KB beneath it are taken. An answer to somebody
            # who is not signed in goes out in pieces, so some of it always waits here: at 3 KB a second they were let go of
            # while they took it steadily. (What takes nothing is held to a number meanwhile, see doors.py.)
            in_lumps = sys.platform == "win32" or self.transport.get_extra_info("ssl_object") is not None
            within = STALLED_AFTER * (IN_LUMPS if in_lumps and doors.nobodys(self) else 1)
            self._handing_over = self.loop.call_later(within, self._taken_anything)

    def _taken(self) -> None:
        if self._handing_over is not None:
            self._handing_over.cancel()
            self._handing_over = None

    def _taken_anything(self) -> None:
        self._handing_over = None
        if not self._ours():
            return  # (what waits is the WebSocket's now, which has a clock of its own for it: `Line`)
        left = self.transport.get_write_buffer_size()
        if not left:
            return
        if 0 <= self._still_to_take - left < TAKEN_AT_LEAST:
            # Dropped, not closed: closing waits for what is left to be taken, which is what does not happen.
            doors.dropped(self)
            return
        self._wait_for_the_taker()  # slow, and getting somewhere (or there is more to take than before: it asked again)

    def _expect_a_request(self) -> None:
        if self._asking is None:
            self._asking = self.loop.call_later(HEADERS_WITHIN, self._waited_long_enough)

    def _stop_the_clock(self) -> None:
        if self._asking is not None:
            self._asking.cancel()
            self._asking = None

    def _waited_long_enough(self) -> None:
        self._asking = None
        self._close_unless_answering()

    def _close_unless_answering(self) -> None:
        # (Never a connection that became a WebSocket's: the last answer on it is complete, and was not what it waited for.)
        answering = self.cycle is not None and not self.cycle.response_complete
        if not answering and not self.transport.is_closing() and self._ours():
            self.transport.close()


# What the WebSocket library logs of a connection at its finer levels is every frame: the pass in a live line's first
# message, and every key after it. A live line's connection logs through a logger that says nothing finer than a warning,
# whatever any level says (`--log-level debug` included: kvm.WarningsOnly); to the web server's logger, so that what it
# does say goes where its other lines go.
_LINE_FRAMES = WarningsOnly(logging.getLogger("uvicorn.error"), {})


# How the web server is run, whatever it listens on.
class Line(WebSocketsSansIOProtocol):
    """The web server's WebSocket, for the live line (live.py), with what it does not do by itself: hang up on a viewer that stops taking what is sent.

    As it comes, it answers every ping straight into what waits to be sent, without a bound, and it keeps a
    connection whose viewer takes nothing off it for as long as the viewer keeps it: a viewer that sent pings by
    the million and read nothing had the answers held for it without end, and one that read nothing at all kept
    a machine's keyboard and mouse, the keys it had down with them, for as long as its connection lived. So the
    pings are counted, what waits to be sent is looked at, and a connection that has not drained for a while is
    dropped: the program is told that the line is gone, as it is, and lets go of what it held.

    And it reads, before any pass was shown, every frame anybody who reaches the port sends: a pong nobody asked for,
    a piece of a message that never ends (kept, every one, for the message: two million pieces of no bytes in four
    seconds, eighty megabytes in twenty, the program's loop at a sixth of its pace meanwhile). The program counts the
    messages it is handed (live.MOST_A_SECOND); every other frame is counted here, and so are the pieces of a message.
    """

    _second = 0.0  # the second being counted in, and the pings and other frames that came in it
    _pings = 0
    _frames = 0
    _pieces = 0  # of the message that is coming
    _paused_since: float | None = None  # since when more waits to be sent than is kept ready, and the viewer has taken none of it
    _hung_up = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # The connection the web server made, logging through the logger above: whatever it asks to say finer than a warning
        # is dropped there, unformatted, whether or not it found out at its making that the web server's logger is finer.
        self.conn.logger = _LINE_FRAMES
        self.conn.debug = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        super().connection_made(transport)
        doors.made(self, cast("asyncio.Transport", transport))

    def data_received(self, data: bytes) -> None:
        if self._hung_up:
            return
        super().data_received(data)
        if not self._hung_up and self.transport.get_write_buffer_size() > live.MOST_UNSENT_TO_VIEWER:
            self._hang_up()

    def _counted(self) -> bool:
        """One more frame of those the program does not count itself: False, and hung up on, where that is more in a second than a viewer has reason to send."""
        if self._hung_up:
            return False
        now = time.monotonic()
        if now - self._second >= 1.0:
            self._second, self._pings, self._frames = now, 0, 0
        self._frames += 1
        if self._frames > live.MOST_FRAMES_A_SECOND:
            self._hang_up()
            return False
        return True

    def handle_ping(self) -> None:
        if not self._counted():
            return
        self._pings += 1
        if self._pings > live.MOST_PINGS_A_SECOND or self.transport.get_write_buffer_size() > live.MOST_UNSENT_TO_VIEWER:
            self._hang_up()
            return
        super().handle_ping()

    def handle_pong(self, event: Frame) -> None:
        if self._counted():
            super().handle_pong(event)

    def handle_text(self, event: Frame) -> None:
        # A whole message the program is handed, it counts; the first piece of one in pieces, or one that comes after the
        # line was closed (thrown away unread, and read on all the same), is counted here.
        if self._hung_up:
            return  # (the rest of what came in one read, after the hang-up: nobody's)
        if (event.fin and not self.close_sent) or self._counted():
            self._pieces = 1
            super().handle_text(event)

    def handle_bytes(self, event: Frame) -> None:
        if self._hung_up:
            return
        if (event.fin and not self.close_sent) or self._counted():
            self._pieces = 1
            super().handle_bytes(event)

    def handle_cont(self, event: Frame) -> None:
        if not self._counted():
            return
        self._pieces += 1
        if self._pieces > live.MOST_PIECES:
            self._hang_up()  # (a message in more pieces than any client sends one: the web server keeps what came, piece by piece)
            return
        super().handle_cont(event)

    def shutdown(self) -> None:
        # The web server is stopping, and says goodbye on every connection. On one that is closing already (its viewer said
        # goodbye, or the line did, and the answer still waits to be taken) the library refuses to say it twice, and the
        # web server's stop went no further: not to the connections after this one, and not to the program's own stop
        # (every line letting go of what it held, every device's connection closed). Dropped as it stands instead; and so is
        # one where anything else goes wrong in that goodbye, for the same reason.
        try:
            super().shutdown()
        except InvalidState:
            doors.dropped(self)
        except Exception:
            log.debug("saying goodbye on a live line as the web server stopped failed", exc_info=True)
            doors.dropped(self)

    def keepalive_timeout(self) -> None:
        # The viewer answered none of the pings: it is gone. Dropped as the connection stands, and not closed: closing waits
        # for what is still to be sent to be taken, which is what a viewer that is gone never does, and the program would
        # hear of the end only then (minutes on, for a computer that vanished with something unsent), keeping the
        # machine's keyboard and mouse for it meanwhile, and the keys it had down.
        self.pong_timer = None
        self.pending_ping_payload = None
        if not self._hung_up:
            self._hang_up()

    # What is sent waits while more waits to be sent than is kept ready (`writable`), so that a viewer that falls behind is
    # brought forward to the next key frame, and one that is not read at all ends (`slow`), instead of everything sent to it
    # piling up in this program's memory. The web server does this itself from some version after 0.46, which this
    # program still runs on (pyproject.toml), and which does not: so it is done here as well, in the same three places.
    def pause_writing(self) -> None:
        super().pause_writing()
        self.writable.clear()
        since = self._paused_since = time.monotonic()
        self.loop.call_later(live.STUCK_AFTER, self._still_stuck, since)

    def resume_writing(self) -> None:
        self._paused_since = None
        super().resume_writing()
        self.writable.set()

    def connection_lost(self, exc: Exception | None) -> None:
        doors.lost(self, exc)
        super().connection_lost(exc)
        self.writable.set()  # (a send that waits is let go, and finds the line gone: a lost connection is never resumed)

    def _still_stuck(self, since: float) -> None:
        if self._paused_since == since and not self._hung_up:
            self._hang_up()

    def _hang_up(self) -> None:
        self._hung_up = True
        doors.dropped(self)  # the connection is lost, and the program is told so (a disconnect), as for a viewer that went away


SERVER_OPTIONS: dict[str, Any] = {
    "http": Http,
    # The live line (live.py) is the one thing in qKVM that is talked to over a WebSocket: let in by a pass of its own,
    # every message from it bounded, asked by the web server every few seconds whether it is there (a line that has
    # answered none of three such askings is gone, and what it held down on a machine is let go of), and hung up on
    # when it stops taking what is sent (`Line` above).
    "ws": Line,
    "ws_max_size": live.MOST_WORD,
    "ws_ping_interval": live.ASK_EVERY,
    "ws_ping_timeout": live.ASK_EVERY * 3,
    "ws_per_message_deflate": False,  # pictures do not pack; and what a client sent packed would be unpacked before it is counted
    "log_config": None,  # keep the handlers set up in setup_logging
    "log_level": "warning",
    "access_log": False,  # tiles poll for a frame every second; an access log would be nothing but noise
    "server_header": False,
    # Seconds a connection is kept after an answer for its next request. As it comes, five: a client that sent a request
    # on a pooled connection at the moment it was let go lost it (the desktop's joint test against 0.3.0). Longer than
    # the proxies in common use keep an idle one to the server behind them by default (nginx and AWS's load balancers a
    # minute, Traefik and cloudflared a minute and a half, Caddy two), so that the one in front lets go first; not for
    # ever, every connection kept being an open file (raise_file_limit), and IDLE_KEPT_MOST of them at once at the most
    # (Http). One that asks for nothing goes after HEADERS_WITHIN (Http), and a stop closes the idle ones at once.
    "timeout_keep_alive": 130,
    "timeout_graceful_shutdown": 3,
    # Who is calling, and whether over HTTPS, is worked out in one place (security.client_ip, is_secure)
    # from the proxies named with --trusted-proxy. Left on, the web server would rewrite both by itself,
    # for whatever an environment variable of its own (FORWARDED_ALLOW_IPS) happens to say.
    "proxy_headers": False,
}


def served_as(core: Core, certfile: str | None, keyfile: str | None) -> dict[str, Any]:
    """How the web server serves HTTPS (its options): with the wall's own certificate or --tls-cert's, and with Tailscale's
    for this computer's name in its tailnet where --tls-tailscale asked for it (tailcert.py). Plain HTTP where `certfile` is
    None."""
    said: dict[str, Any] = {"ssl_certfile": certfile, "ssl_keyfile": keyfile}
    if certfile is not None and core.tailscale_cert is not None:
        said["ssl_context_factory"] = core.tailscale_cert.factory
    return said


def tls_pair(cert: str | None, key: str | None) -> tuple[Path, Path] | None:
    """The certificate and key given at start, as files that belong together. None: none were given.

    ValueError says, for whoever started it, what is wrong with them: found out here, and not by the
    web server failing to start, or by the first browser.
    """
    if not cert and not key:
        return None
    if not cert or not key:
        raise ValueError("--tls-cert and --tls-key go together: a certificate is of no use without its key, nor a key without its certificate")
    for name in (cert, key):
        if not Path(name).is_file():
            raise ValueError(f"{name}: there is no such file")
    try:
        if "ENCRYPTED" in Path(key).read_text(encoding="ascii", errors="replace"):
            # The library would stop and ask for it on the terminal, at every start, where a service has nobody.
            raise ValueError(f"{key} is protected by a passphrase, and there is nobody to type it when qKVM starts: use a key without one")
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password=lambda: "")
    except ssl.SSLError as ex:
        raise ValueError(f"{cert} and {key} do not belong together, or are not a certificate and its key ({ex.reason or ex})") from None
    except OSError as ex:  # the key is another user's, more often than not
        raise ValueError(f"{ex.filename or key} cannot be read by the user qKVM runs as ({ex.strerror or ex})") from None
    return Path(cert), Path(key)


def networks_said(option: str, value: str | None) -> list[str]:
    """The addresses given with --allow-from or --trusted-proxy. ValueError when the option is there and they are not.

    `--allow-from "$OFFICE"` with nothing in OFFICE would otherwise start a qKVM that answers everybody,
    by the very option that was to prevent it.
    """
    if value is None:
        return []
    names = [name.strip() for name in value.split(",") if name.strip()]
    if not names:
        raise ValueError(f"{option} was given without an address. Leave the option out if it is not wanted.")
    return names


def listening_as(settings: ServerSettings) -> tuple[list[str], int, bool]:
    """Where and how qKVM listens, of everything that is set: what has to be taken back if the next try fails."""
    return list(settings.bind), settings.port, settings.https


def listen_again_as(settings: ServerSettings, before: tuple[list[str], int, bool]) -> None:
    """Take back where it listens, and nothing else that was changed meanwhile."""
    settings.bind, settings.port, settings.https = list(before[0]), before[1], before[2]


# The files qKVM writes in its data folder, each its owner's alone from its first moment (_folders.private). One made before
# (by 0.2.0, in a folder that gave others its entries) is kept as it is, and a start says that others may read it.
OWN_FILES = (
    unlock.OWN, "qkvm.json", "qkvm.bak", "qkvm.log", "qkvm.log.1", "qkvm.log.2", "qkvm.log.3", "audit.log",
    *(f"audit.log.{number}" for number in range(1, AuditLog.OLD_FILES + 1)), "audit.sqlite", "audit.sqlite-wal", "audit.sqlite-shm",
    "history.sqlite", "history.sqlite-wal", "history.sqlite-shm", "sessions.json", "watch.json", "screens.json",
)  # fmt: skip


def _read_by_others(folder: Path, names: list[str]) -> str:
    """How a start names the files of its own that others may read: the log, which holds what a start printed (a setup code
    among it), said so."""
    held = " (the log holds what a start printed, a setup code among it)" if any(name.startswith("qkvm.log") for name in names) else ""
    return f"qkvm: in {folder}, {', '.join(names)} can be read by other users of this computer{held}."


_DAMAGED = re.compile(r"qkvm\.damaged-.*\.json")  # settings set aside as damaged, which a start reads (store.Store.remnants)


def _own_name(entry: Path) -> bool:
    """Whether what is at `entry` has a name qKVM gives what it keeps in its data folder: its files, what it makes of them on
    the way (a file being written, the request to a running copy, the lock), `tls`, `updates` and `alert-pictures` (the
    screen watching's, screens.py); and what else it reads
    there (the round 5 review): SQLite's rollback journals (a hot one is played into its database when that is opened), the
    migration's recovery archive, the settings set aside as damaged. By any case where the file system ignores case: on
    Windows, and elsewhere where the name qKVM opens leads to this very entry (macOS's)."""
    own = (
        *OWN_FILES, "tls", "updates", "alert-pictures", "qkvm.lock", ASK_FILE, "qkvm.tmp", "qkvm.bak.new", "sessions.json.new",
        "watch.json.new", "screens.json.new",
        "audit.sqlite-journal", "history.sqlite-journal", vault_migration.ARCHIVE,
    )  # fmt: skip
    name, lowered = entry.name, entry.name.lower()
    if name in own or _DAMAGED.fullmatch(name) or backup.HISTORY_COPIES.fullmatch(name):  # (and a backup's copy of the history)
        return True
    if not (lowered in own or _DAMAGED.fullmatch(lowered) or backup.HISTORY_COPIES.fullmatch(lowered)):
        return False
    if sys.platform == "win32":
        return True
    try:
        return os.path.samestat(os.lstat(entry), os.lstat(entry.with_name(lowered)))
    except OSError:
        return False


def _planted(folder: Path) -> list[tuple[Path, str]]:
    """What is at the top of the data folder and is a link, or another account's (not this one, root; on Windows not this
    one, SYSTEM, the Administrators), with which of the two: what another account may have put there (_folders.not_ours)."""
    kinds = {"is a link": "a link", "belongs to another account": "another account's"}
    try:
        entries = sorted(folder.iterdir())
    except OSError:
        return []
    return [(entry, kinds[found]) for entry in entries if (found := not_ours(entry)) in kinds]


def _log_read_by_others(folder: Path) -> str | None:
    """Why the log in `folder` (or the file it goes to) may be read by others than its owner, SYSTEM and the Administrators
    (root), as the start's warning of the data folder's files judges it; None where it may not. Where that cannot be told,
    it is taken as may: what the setup code is kept out of. (A start of the wall, with the log open.)"""
    log_file = folder / "qkvm.log"
    try:
        files = list(dict.fromkeys((log_file, log_file.resolve())))
    except (OSError, RuntimeError):
        return "cannot be looked at"
    if sys.platform == "win32":
        for each in files:
            if (why := not_alone(each, READ)) is not None:
                return why
        return None
    try:
        if any(_others_read(each) for each in files) and stat.S_IMODE(folder.stat().st_mode) & 0o055:
            return "can be read by other users of this computer"
    except OSError:
        return "cannot be looked at"
    return None


def _lines(advice: str) -> str:
    """What to do, as a start gives it: on Windows with the console its lines are for (_folders.for_consoles)."""
    return for_consoles(advice) if sys.platform == "win32" else advice


def _removal(entry: Path) -> str:
    """The line that removes what is at `entry` and not where it leads (a link itself; a folder another account put there
    with what is in it, links in it removed as links: neither rmdir /S nor rm -r goes through one)."""
    if sys.platform == "win32":
        attributes = getattr(os.lstat(entry), "st_file_attributes", 0)
        if attributes & 0x10:  # FILE_ATTRIBUTE_DIRECTORY: a folder, or a link to one (a junction), which rmdir removes as a link
            return f'rmdir "{entry}"' if attributes & 0x400 else f'rmdir /S /Q "{entry}"'
        return f'del "{entry}"'
    if entry.is_dir() and not entry.is_symlink():
        return f"rm -r {shlex.quote(str(entry))}"
    return f"rm {shlex.quote(str(entry))}"


def _take_over(entry: Path) -> list[str]:
    """The lines that make what is at `entry` (not a link) the account qKVM runs as here, and nothing in it: icacls /setowner
    with the account's own entry on Windows (two lines: see setowner_line), chown elsewhere (no /T, no -R). In the image, the
    account by its number: the host knows no "qkvm"."""
    if sys.platform == "win32":
        return setowner_line(entry)
    if os.environ.get("QKVM_CONTAINER") == "1":
        return [f"chown {os.getuid()} {shlex.quote(str(entry))}"]
    try:
        import pwd

        name = pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        name = str(os.getuid())
    return [f"chown {shlex.quote(name)} {shlex.quote(str(entry))}"]


# What each of qKVM's own names holds, by how the name begins: what deleting it loses (the refusal of another account's).
_HOLDS = (
    (("qkvm.json", "qkvm.bak", "qkvm.tmp"), "every account and saved password"),
    (("qkvm.damaged-",), "settings set aside as damaged"),
    ((vault_migration.ARCHIVE,), "the settings as they were before the migration"),
    ((unlock.OWN,), "the key that opens the saved passwords at a restart"),
    (("audit.",), "the activity log"),
    (("history.",), "the history"),
    (("qkvm.log",), "the log"),
    (("sessions.json",), "the sign-ins"),
    (("watch.json",), "what each device was last known to be"),
    (("screens.json",), "the screen alerts that stand"),
    (("alert-pictures",), "the pictures of the alerts"),
    (("tls",), "the HTTPS certificate browsers know"),
    (("updates",), "the update installed and the version to go back to"),
)


def _lost(names: list[str]) -> str:
    """What deleting the files and folders of qKVM's own `names` loses, each with the names that hold it; "" for nothing."""
    held = [
        f"{what} ({', '.join(name for name in names if name.lower().startswith(starts))})"
        for starts, what in _HOLDS
        if any(name.lower().startswith(starts) for name in names)
    ]
    return " and ".join(held) if len(held) < 3 else f"{', '.join(held[:-1])} and {held[-1]}"


# What whoever may write the data folder can do: stop qKVM (the file `stop` leaves there) and change what is in it. Not run
# their code: the starter runs no update from a folder others may write (every file of it judged, r4-I3).
WHOEVER_WRITES = "Whoever can write there can stop qKVM and change its files; it runs no update from a folder others may write"


def _open_above(data_dir: Path) -> list[str]:
    """What a start says of the folders above the data folder in which somebody else could put another in its place, and what
    to do; nothing where there is none (Linux and macOS: on Windows an update is held where it was judged, __main__.held_update).
    Nothing is refused for it: such a folder is often meant (the home of whoever looks after the wall, a NAS). Not in a
    container, whose folders are the image's and the mount's, nor of a data folder that is another account's itself."""
    if sys.platform == "win32" or os.environ.get("QKVM_CONTAINER") == "1" or data_dir.stat().st_uid != os.getuid():
        return []
    written, owned = open_above(data_dir)
    links, owned = [place for place in owned if place.is_symlink()], [place for place in owned if not place.is_symlink()]
    said = []
    if written:
        paths = " ".join(shlex.quote(str(folder)) for folder in written)
        them = "it" if len(written) == 1 else "them"
        said += [
            f"qkvm: {', '.join(map(str, written))}, above the data folder, can be written to by other users of this computer.",
            f"      Whoever can write there can put another folder in the data folder's place, with other settings and other code (chmod go-w {paths} makes {them} yours alone to write; where others have to write there, chmod +t {paths} leaves each what is their own).",
        ]
    if owned:
        said += [
            f"qkvm: {', '.join(map(str, owned))}, above the data folder, belong{'s' if len(owned) == 1 else ''} to another user.",
            f"      Whoever owns {'it' if len(owned) == 1 else 'them'} can put another folder in the data folder's place, with other settings and other code: move the data folder to where every folder above it is root's or your own{', /var/lib/qkvm for example' if sys.platform == 'linux' else ''}.",
        ]
    if links:
        said += [
            f"qkvm: {', '.join(map(str, links))}, on the way to the data folder, belong{'s' if len(links) == 1 else ''} to another user.",
            f"      Whoever owns a link may lead it to another folder, with other settings and other code: start qKVM with the folder's own path (--data-dir {shlex.quote(str(_in_full(data_dir)))}).",
        ]
    return said


def _in_full(folder: Path) -> Path:
    """The folder with everything that leads to it, where that can be said: not from a current folder that is gone."""
    try:
        return folder.resolve()
    except (OSError, RuntimeError):  # (RuntimeError: a link that leads to itself, as Python before 3.13 says it)
        return folder


def say(text: str = "", error: bool = False) -> None:
    """A line for whoever started qKVM, if there is anybody to read it."""
    try:
        # flush: when output goes to a log file, the addresses should show up right away
        print(text, file=sys.stderr if error else sys.stdout, flush=True)
    except (OSError, ValueError):
        # Started without a window, or from a terminal that is gone since: there is nowhere to print to.
        # Everything that matters is in qkvm.log as well, and a wall does not stop for want of a reader.
        pass


_listener: logging.handlers.QueueListener | None = None  # the thread that writes what is logged
_others: logging.Handler | None = None  # what takes the lines that are not this program's own (see setup_logging)
OURS = ("qkvm", "uvicorn")  # whose lines are this program's own to say

# For a line in the log that whoever started qKVM is told in words of their own (see `say`): it is kept
# out of the terminal, where the same thing twice, the second time in the middle of the first, helps nobody.
SAID = {"said": True}


class _Unsaid(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # (Nor what a library or the event loop has to say, which a device can make them say as often as it
        # likes: that is for the log, which is kept to a size.)
        return not getattr(record, "said", False) and record.name.split(".", 1)[0] in OURS


class _CutShort(logging.Filter):
    """An answer that ended before the length it said: h11 refuses that end, and the web server writes "Exception in
    ASGI application" with a traceback, which reads as a fault of qKVM's. qKVM ends an answer so on purpose, a
    download whose reader lost the right to the rest, and it is said in a line. Told by the note SentOnlyWhile puts on
    the error then, not by its words: an answer that ends short by a fault is written as it was, with its traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        error = record.exc_info[1] if record.exc_info else None
        if error is not None and SentOnlyWhile.CUT_OFF in getattr(error, "__notes__", ()):
            record.msg, record.args, record.exc_info, record.exc_text = "a download was cut off before its end: whoever was reading it may no longer have the rest", (), None, None
            record.levelno, record.levelname = logging.WARNING, "WARNING"
        return True


class _OnceAMinute(logging.Filter):
    """Lets each kind of line through once a minute, and no more than `MOST` kinds in one.

    What a library, the event loop or the web server says, it says for every connection it happens on: a
    line (with a traceback, some of them) for each connection that a device broke in a way the library had
    not thought of, and for each request that is none, which anybody who reaches the port can send by the
    thousand. The log is kept to a size, so that is its history gone in minutes; the terminal is not.
    """

    MOST = 200
    _NUMBERS = re.compile(r"0x[0-9a-fA-F]+|[0-9]+")  # which task, which object, at what address: not what makes a kind

    def __init__(self) -> None:
        super().__init__()
        self._last: dict[str, float] = {}

    def filter(self, record: logging.LogRecord) -> bool:
        # A kind is who says it, the first line of what is said before anything is filled in, and for an
        # error the kind of error and where it was raised. (Of what the event loop says about a task that
        # failed, the lines after the first name the task: by those, every one was a kind of its own.)
        kind, now = f"{record.name}: {self._NUMBERS.sub('#', (str(record.msg).splitlines() or [''])[0][:120])}", time.monotonic()
        error = record.exc_info[1] if record.exc_info else None
        if error is not None:
            at = error.__traceback__
            while at is not None and at.tb_next is not None:
                at = at.tb_next
            kind += f" {type(error).__name__}" + (f" {at.tb_frame.f_code.co_filename}:{at.tb_lineno}" if at is not None else "")
        if now - self._last.get(kind, float("-inf")) < 60:
            return False
        if len(self._last) >= self.MOST:
            self._last = {said: when for said, when in self._last.items() if now - when < 60}
            if len(self._last) >= self.MOST:
                return False  # so many kinds within the minute are no kinds any more: nothing further until one is a minute old
        self._last[kind] = now
        return True


class _PrivateLog(logging.handlers.RotatingFileHandler):
    """The log, each of its files made its owner's alone from its first moment (_folders.private: it holds the setup code).
    The files it is moved on to keep what they had; the new one is made so."""

    def _open(self) -> Any:
        return private(self.baseFilename, self.mode, encoding=self.encoding, errors=self.errors)


def setup_logging(data_dir: Path, level: str) -> None:
    """Everything goes to qkvm.log in the data folder (rotated); warnings and worse also reach the terminal.

    Both are written by a thread of their own. A line is logged from wherever something happens, which is
    the thread that serves every browser and looks at every device, and that one must not wait: not for a
    disk that stalls, and not for a terminal that holds its output back (a click into a Windows console
    window does, until a key is pressed).
    """
    global _listener, _others
    stop_logging()
    formatter = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    to_file = _PrivateLog(data_dir / "qkvm.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    to_file.setFormatter(formatter)
    handlers: list[logging.Handler] = [to_file]
    if sys.stderr is not None:  # there is no terminal when started with pythonw or as a scheduled task
        to_terminal = logging.StreamHandler()
        to_terminal.setLevel(logging.WARNING)
        to_terminal.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        to_terminal.addFilter(_Unsaid())
        handlers.append(to_terminal)
    waiting: queue.SimpleQueue[logging.LogRecord] = queue.SimpleQueue()
    _listener = logging.handlers.QueueListener(waiting, *handlers, respect_handler_level=True)
    _listener.start()
    for name in ("qkvm", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.setLevel(level.upper())
        ours = logging.handlers.QueueHandler(waiting)
        if name != "qkvm":
            # The web server writes a line for every request that is none, and for every one that asks for
            # something it does not do: requests anybody can send who reaches the port, signed in or not.
            ours.addFilter(_CutShort())
            ours.addFilter(_OnceAMinute())
        logger.handlers[:] = [ours]
        logger.propagate = False
    # What anybody else has to say (the event loop, the libraries that talk to devices, whatever is
    # installed beside them) goes the same way: to the thread that writes, into the log, which is kept to a
    # size, each kind of line once a minute; and not to the terminal (see _Unsaid). Given no place at all,
    # such a line is written to the terminal by Python itself, there and then, by the thread that logged
    # it: a traceback for every connection a device broke in the right way, and the wall standing still
    # where the terminal held its output back.
    _others = logging.handlers.QueueHandler(waiting)
    _others.setLevel(logging.WARNING)  # whatever level one of them sets for itself: at their finer levels they name what they ask (see below)
    _others.addFilter(_OnceAMinute())
    logging.getLogger().addHandler(_others)
    # Of the event loop, errors only. What it warns of is an answer sent into a connection that is gone,
    # two thousand times for a device that had that many pings answered before it hung up: at this level
    # the loop does not so much as put the line together.
    loop_says = logging.getLogger("asyncio")
    loop_says.setLevel(logging.ERROR)
    loop_says.handlers[:], loop_says.filters[:], loop_says.propagate = [], [], True
    # The libraries that talk to devices and to the alert address log, at their finer levels, the addresses
    # they ask, and those carry a device's session and the token in an alert address: warnings and worse only.
    for name in ("httpx", "httpcore", "websockets", "aiortc", "aioice"):
        logging.getLogger(name).setLevel(logging.WARNING)


def stop_logging() -> None:
    """Write what is still waiting to be logged, and close the log file."""
    global _listener, _others
    if _others is not None:
        logging.getLogger().removeHandler(_others)
        _others = None
    if _listener is not None:
        _listener.stop()
        for handler in _listener.handlers:
            handler.close()
        _listener = None


def stop_with_starter(core: Core) -> None:
    """Stop when the process that started us disappears (it holds the other end of our stdin)."""

    def watch() -> None:
        try:
            # os.read on the bare descriptor, not sys.stdin: a thread parked inside Python's
            # buffered reader makes the interpreter abort when the program exits normally.
            descriptor = sys.stdin.fileno()
            while os.read(descriptor, 1024):
                pass  # nothing is ever sent; an empty read means the other end is closed
        except (OSError, ValueError, AttributeError):
            return  # no usable stdin: nothing to watch
        log.warning("the process that started the wall is gone; stopping")
        core.exit_status = 0
        if core.stop:
            core.stop()
        time.sleep(10)
        if core.audit.left_behind():
            time.sleep(1.0)  # (the program's own log is written by a thread as well: its line gets there)
        os._exit(0)  # the web server did not wind down in time

    threading.Thread(target=watch, name="starter-watch", daemon=True).start()


def _others_read(path: Path) -> bool:
    """Whether the file there can be read by other users of this computer than its owner (False where there is none)."""
    try:
        return bool(stat.S_IMODE(path.stat().st_mode) & 0o044)
    except OSError:
        return False


def _stopped_by_sigterm(number: int, _frame: object) -> None:
    raise KeyboardInterrupt  # (as Python makes of Ctrl+C: see serve)


def serve(core: Core, running: InstanceLock | None = None) -> int:
    """Run the wall, re-opening the listeners whenever the network settings change.

    SIGTERM (`docker stop`, a service manager, the starter passing it on) ends it as Ctrl+C does. uvicorn takes the
    signal while it serves, shuts down cleanly and then raises it again, for whoever had it before; nobody had, and the
    process ended there and then, by the signal: "stopped" never logged, and what still waited to be written to the
    log lost (register row 23 of 0.2.1). Python makes KeyboardInterrupt of Ctrl+C, which is caught below and in main;
    this makes the same of SIGTERM, for as long as the wall runs here."""
    before = None
    if threading.current_thread() is threading.main_thread():  # (signals can be listened to there only)
        before = signal.signal(signal.SIGTERM, _stopped_by_sigterm)
    try:
        return _serve(core, running)
    finally:
        if before is not None:
            signal.signal(signal.SIGTERM, before)


def _serve(core: Core, running: InstanceLock | None) -> int:
    working = None  # where it last listened, and could
    restarted = False
    crashes: list[float] = []
    while True:
        try:
            addresses, core.missing = resolve(core.bind)
            # After a restart the previous sockets may take a moment to let go of the port.
            # (Started again by the starter, after an update: the copy that was running until a moment ago may
            # be a moment more in letting go of it as well.)
            sockets = open_sockets(addresses, core.port, wait=5.0 if restarted else 2.0 if core.supervised else 0.0)
        except BindError as ex:
            say(f"qkvm: {ex}", error=True)
            log.error("cannot listen: %s", ex)
            if working is None:
                return 2
            # New settings from the app don't work: say so there, and go back to the old ones. To where it
            # listened, that is, and to nothing else that was set then: a token that has been withdrawn
            # since stays withdrawn.
            core.bind_error = str(ex)
            listen_again_as(core.store.server, working)
            try:
                core.store.save()
            except OSError as failed:  # it listens where it did; that this is not written down is said, and nothing more
                log.error("going back to where qKVM listened before could not be saved: %s", failed)
            working = None
            continue
        working = listening_as(core.store.server)
        first, restarted = not restarted, True
        core.addresses = addresses
        core.ports = sorted({int(sock.getsockname()[1]) for sock in sockets})

        certfile = keyfile = None
        if core.https:
            try:
                cert, key = core.prepare_tls(addresses)
            except (OSError, ValueError) as ex:
                log.error("the certificate for HTTPS could not be made or read: %s", ex)
                had = (core.data_dir / "tls" / "cert.pem", core.data_dir / "tls" / "key.pem")
                # (Not the pair of before where the folder is refused as another account's or a link: theirs, not the wall's.)
                if first or core.tls_files is not None or isinstance(ex, NotOurs) or not all(file.is_file() for file in had):
                    # "Could not start", like a data folder that takes no writes: not a version that does not
                    # work, for which the starter would take an installed update back.
                    where = f": {ex.filename}" if isinstance(ex, OSError) and ex.filename else ""
                    why = ex.strerror if isinstance(ex, OSError) and ex.strerror else ex
                    say(f"qkvm: the certificate for HTTPS could not be made or read ({why}{where}); qKVM was not started", error=True)
                    return 2
                # The listeners are being opened again while it runs (an address of the computer changed):
                # with the certificate it had, which may not name the new address, rather than not at all.
                cert, key = had
            certfile, keyfile = str(cert), str(key)
            if first and core.tailscale_cert is not None:
                # Tailscale's certificate for this computer's name: the copy kept, and asked for, within some seconds (what
                # has not come by then is served when it comes: see the wall's keeper of it, server.py).
                core.tailscale_cert.resume()
                _loop.run(core.tailscale_cert.renew(START_WITHIN))
        core.listening = core.urls(addresses, core.port, core.https)
        log.info("listening on %s", ", ".join(core.listening))
        if running is not None:
            running.say(listening=core.listening)  # for `qkvm status`

        count = len(core.store.devices)
        say(f"qKVM {__version__} - {count} device{'' if count == 1 else 's'}")
        for url in core.listening:
            say(f"  {url}")
        say(f"  settings in {_in_full(core.data_dir)}")  # the first thing asked when something is not where it was expected
        for name in core.missing:
            say(f"  ({name}: no address yet, will start listening when it appears)")
        if first and (fault := _loop.said()) is not None:
            say(f"  {fault}")
            log.warning("%s", fault, extra=SAID)
        if core.https:
            say(f"  certificate SHA-256: {core.cert_fingerprint}")
            for line in core.tailscale_cert.lines(core.port) if core.tailscale_cert is not None else []:
                say(line)
        if core.updater.allow_unsigned and core.updater.keys:
            # Asked for, and without effect here: said, so that nobody takes an unsigned release to be let in.
            say("  --allow-unsigned-updates changes nothing: this copy has a release key built in, and installs only what that key signed.")
        if core.initialized and not core.vault.unlocked:
            # The first thing to know after a power cut: it is up, and it is watching nothing yet.
            say("  Locked: no device is looked at, and no alert sent, until somebody signs in.")
        if not core.initialized:
            say("  First run: open the address above to choose a password.")
            if core.setup_code is not None:
                say(f"  Setup code (asked for when setting up from another machine): {core.setup_code}")
                if (readers := _log_read_by_others(core.data_dir)) is None:
                    # Also in the log, for a wall started without a terminal. It stops working once setup is done.
                    log.info("first run - setup code for setting up from another machine: %s", core.setup_code)
                elif sys.stdout is not None and os.environ.get("QKVM_NO_CONSOLE") != "1":  # (its starter has none: __main__)
                    # Not into a log others may read (one made by 0.2.0 as the folder gave it, kept as it is): whoever reads it
                    # would set the wall up first. Where it was shown instead is said.
                    log.info("first run - the setup code was shown where qKVM was started and not written here: qkvm.log %s", readers)
                else:
                    log.warning(
                        "first run - the setup code was shown nowhere: qkvm.log %s, and qKVM was started without a console. "
                        "Make qkvm.log its owner's alone (the start says how), or start qKVM from a console, and start it again", readers,
                    )  # fmt: skip
            elif any(urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1") for url in core.listening):
                # Easy by default, and said as it is: until then the wall is whoever's comes first.
                say("  Whoever opens it first chooses that password, so do it now. (Started with --setup-code, qKVM asks for a code printed here first.)")

        config = uvicorn.Config(create_app(core), **served_as(core, certfile, keyfile), **SERVER_OPTIONS, **_loop.options())
        # (By the wall's own doors, which hold those on whom nobody has signed in to a number: doors.py.)
        server = doors.Server(config, files_allowed, doors.passes_on(core.trusted_proxies))
        core.stop = lambda server=server: setattr(server, "should_exit", True)
        core.deaf = server.deaf
        core.restart_requested = False
        try:
            server.run(sockets=sockets)
        except KeyboardInterrupt:
            # Ctrl+C, or SIGTERM (see serve). The web server has closed what was open and then handed the signal on, as
            # it does. Somebody asked for this: it ends as any other stop does, and not in a page of traceback.
            core.restart_requested = False
        except Exception:
            # Not expected to happen. Come back up rather than leave the wall dark, unless it keeps happening.
            log.exception("the web server stopped unexpectedly")
            now = time.monotonic()
            crashes = [t for t in crashes if now - t < CRASH_WINDOW] + [now]
            if len(crashes) > MAX_CRASHES:
                say("qkvm: the web server keeps failing, giving up (see qkvm.log)", error=True)
                return 1
            core.restart_requested = True
            time.sleep(1)
        finally:
            core.stop = None
            for sock in sockets:
                sock.close()
        if core.exit_status is not None:
            # Asked to leave with a particular status: after an update, that tells the starter to run us again.
            log.info("stopping with status %s", core.exit_status)
            return core.exit_status
        if not core.restart_requested:
            log.info("stopped")
            return 0
        say("qKVM - restarting listeners")


# `start` is what it does without a word: run here, in this window, until it is stopped. The others are
# about the copy that runs already with the same data folder, from whatever window that was started in.
COMMANDS = ("start", "stop", "restart", "status")
ASK_FILE = "qkvm.ask"
ASK_PATIENCE = 25.0  # how long `qkvm stop` and `qkvm restart` wait for the running copy to do as it was asked
# A wall counts as stopped once nothing has held its lock for this long. For a moment nothing holds it either
# while a wall is being started again, and the copy that comes up does not know what was asked of the one before.
GONE_FOR = 1.5


class Asks:
    """What another `qkvm` on this computer asks of this one: to stop, or to be started again.

    It is a file in the data folder, looked for once a second by a thread of its own. No port is opened
    for it and no signal is needed, so it works the same on every system, also for a wall that was started
    without a window. Whoever may write to the data folder can do worse to the wall than stop it.
    """

    def __init__(self, data_dir: Path, core: Core) -> None:
        self.path, self.core = data_dir / ASK_FILE, core

    def look(self) -> None:
        stop = self.core.stop
        if stop is None:
            return  # between two sets of listeners: it is answered when there is something to stop
        try:
            with self.path.open("rb") as file:
                asked = file.read(16).decode("ascii", "replace").strip()  # one word; whatever else is there is not read
            self.path.unlink()
        except OSError:
            return  # nothing asked
        # Said in the window it runs in as well: whoever sits at that one did not ask for this. Done first and
        # said after: a window that is not taking what is printed to it would hold the saying, and the doing with it.
        if asked == "stop":
            self.core.exit_status = 0
            stop()
            log.info("asked to stop, by `qkvm stop`")
            say("qkvm: stopping, as asked by `qkvm stop`")
        elif asked == "restart" and self.core.supervised:  # (run without its starter, nothing would start it again)
            self.core.restart_program()
            log.info("asked to start again, by `qkvm restart`")
            say("qkvm: starting again, as asked by `qkvm restart`")

    def listen(self) -> None:
        def watch() -> None:
            while True:
                time.sleep(1.0)
                self.look()

        threading.Thread(target=watch, name="asks", daemon=True).start()


KNOWN = "elsewhere.json"  # in the folder qKVM keeps at home: the other folders walls were started with


def home_folder() -> Path | None:
    """The folder qKVM keeps at home, without a word where there is no home (a service, a container)."""
    try:
        Path.home()
    except RuntimeError:
        return None
    return default_data_dir()


def known_folders() -> list[Path]:
    """The data folders walls were started with, other than the one at home (see `remember`)."""
    home = home_folder()
    try:
        listed = json.loads((home / KNOWN).read_text(encoding="utf-8")) if home else []
    except (OSError, ValueError, RecursionError):
        return []
    return [Path(entry) for entry in listed if isinstance(entry, str)][:50] if isinstance(listed, list) else []


def remember(data_dir: Path) -> None:
    """Note, at home, that a wall was started with a folder that is somewhere else.

    `qkvm stop` typed without saying where then finds it: whoever types that means the wall they run, and
    not a folder. The note is a list of places to look, no more: whether a wall runs there is asked of the
    lock in each. A courtesy, too: where there is no home, or none to write to, it is left.
    """
    home = home_folder()
    try:
        folder = _in_full(data_dir)
        if home is None or folder == _in_full(home):
            return
        others = [known for known in known_folders() if known != folder and known.is_dir()]  # one that is gone is forgotten
        own_folder(home)
        being_written = home / (KNOWN + ".new")
        being_written.unlink(missing_ok=True)
        with private(being_written, "x", encoding="utf-8") as fh:
            fh.write(json.dumps([str(folder), *(str(other) for other in others)][:50]))
        os.replace(being_written, home / KNOWN)
    except OSError:
        pass


def running_with(folder: Path) -> InstanceLock | None:
    """The lock of the copy that runs with `folder`, if one does. OSError: the folder cannot be looked into.

    Only looked at: nothing is made or changed in a folder for having been asked about.
    """
    lock = InstanceLock(folder)
    # (Asked for a moment longer than once: another `qkvm status` may be having the same look just now.)
    return lock if folder.is_dir() and lock.held_elsewhere(patience=0.2) else None


def leave_request(folder: Path, command: str) -> None:
    """Put what is asked where the running copy looks for it: there in one piece, or not at all.

    Written under a name nobody could have put a link at beforehand, and never through one: the folder may
    be somebody else's, and whoever asks may be allowed more than they are. OSError: it could not be written.
    """
    being_written = folder / f"{ASK_FILE}.{secrets.token_hex(8)}"
    fd = open_private(being_written, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0))
    try:
        with os.fdopen(fd, "w", encoding="ascii") as file:
            file.write(command)
        os.replace(being_written, folder / ASK_FILE)  # a link by that name is replaced, not followed
    except OSError:
        try:
            being_written.unlink()
        except OSError:
            pass
        raise


def running_elsewhere() -> list[tuple[Path, InstanceLock]]:
    """The walls that run with a folder other than the one at home, as far as the note at home leads to them."""
    found = []
    for folder in known_folders():
        try:
            # The note outlives the folders in it. One that is somebody else's by now (made again under /tmp,
            # say) is not looked into for not having been named: to ask about it, it is named with --data-dir.
            if sys.platform != "win32" and folder.stat().st_uid != os.geteuid():
                continue
            held = running_with(folder)
        except (OSError, ValueError):  # (the second: a name no folder can have, with a zero byte in it)
            continue
        if held is not None:
            found.append((folder, held))
    return found


def who(holder: dict[str, Any] | None) -> str:
    """' (process 4321, since 21:51)', as far as the running copy said."""
    if not holder or not isinstance(holder.get("pid"), int):
        return ""
    started, when = holder.get("since"), ""
    if isinstance(started, (int, float)):
        try:
            then = time.localtime(started)
            when = time.strftime(", since %H:%M" if then[:3] == time.localtime()[:3] else ", since %Y-%m-%d %H:%M", then)
        except (OverflowError, OSError, ValueError):
            when = ""  # not a date this system has
    return f" (process {holder['pid']}{when})"


def by_hand(holder: dict[str, Any] | None) -> str:
    """How to end a running copy that does not do as it is asked."""
    pid = holder.get("pid") if holder else None
    if not isinstance(pid, int):
        return "Ctrl+C in the window it runs in"
    return f"Ctrl+C in the window it runs in, or: {'taskkill /F /T /PID' if sys.platform == 'win32' else 'kill'} {pid}"


def history_said(folder: Path) -> None:
    """What `qkvm status` says of the history kept in `folder` (what the wall saw of its machines): how large it is. Only looks."""
    size = history.size_of(folder)
    if size:
        say(f"  the history takes {history.said_size(size)} ({history.FILE})")
    count, aside = history.aside_in(folder)
    if count:
        # Left for somebody to look at, and gone by themselves once older than the history is kept.
        say(f"  and {count} {'copy' if count == 1 else 'copies'} of it that could not be read {'takes' if count == 1 else 'take'} {history.said_size(aside)} (history.damaged-*.sqlite)")
    # ...and so does the activity log: its files (the record), and its index beside them.
    text, files, index = activity.size_of(folder)
    if files:
        made = f", and its index {history.said_size(index)} ({activity.FILE})" if index else ""
        say(f"  the activity log takes {history.said_size(text)} in {files} {'file' if files == 1 else 'files'} (audit.log){made}")


def describe(where: Path, holder: dict[str, Any] | None) -> None:
    """What `qkvm status` says of one running copy."""
    version = holder.get("version") if holder else None
    say(f"qKVM{f' {version}' if isinstance(version, str) else ''} is running with {where}{who(holder)}")
    for url in (holder.get("listening") if holder else None) or []:
        say(f"  {url}")
    history_said(where)


def ask(command: str, data_dir: Path, folder_said: bool) -> int:
    """`qkvm status`, `stop` and `restart`: about, and to, the copy that runs with this data folder."""
    where = _in_full(data_dir)
    try:
        lock = running_with(data_dir)
    except OSError as ex:
        say(f"qkvm: cannot look into {where}: {ex.strerror or ex}", error=True)
        return 1
    found: Path | None = None  # the folder, where it was not named and had to be looked for
    if lock is None and not folder_said:
        # No folder was named, and nothing runs with the one at home: the walls that were started with
        # another are looked for. One of them is the one meant; of two, nobody can tell which.
        elsewhere = running_elsewhere()
        if command == "status" and elsewhere:
            for folder, held in elsewhere:
                describe(folder, held.holder())
            return 0
        if len(elsewhere) > 1:
            say(f"qkvm: more than one qKVM is running. Say which one to {command} with --data-dir:", error=True)
            for folder, held in elsewhere:
                say(f"      {folder}{who(held.holder())}", error=True)
            return 2
        if elsewhere:
            (where, lock), = elsewhere
            data_dir = found = where
    if lock is None:
        hint = ""
        if not folder_said:
            others = [str(folder) for folder in known_folders()]
            hint = f", nor with {', '.join(others)}" if others else " (settings kept elsewhere? Say where: --data-dir FOLDER)"
        if command == "restart":
            say(f"qkvm: qKVM is not running with {where}{hint}: there is nothing to restart", error=True)
            return 1
        say(f"qKVM is not running with {where}{hint}")
        if command == "status":
            history_said(data_dir)
        return 3 if command == "status" else 0  # 3: what a service manager expects of "not running"
    holder = lock.holder()
    if command == "status":
        describe(where, holder)
        return 0
    request = data_dir / ASK_FILE
    try:
        leave_request(data_dir, command)
    except OSError as ex:
        say(f"qkvm: cannot write to {where}: {ex.strerror or ex}", error=True)
        return 1
    before = holder.get("since") if holder else None
    asked = time.monotonic()
    waiting_said = False
    free_since: float | None = None
    while time.monotonic() - asked < ASK_PATIENCE:
        time.sleep(0.1)
        if command == "stop":
            try:
                taken = lock.held_elsewhere()
            except OSError:
                taken = True  # what cannot be looked at just now is not taken for gone
            if not taken:
                free_since = time.monotonic() if free_since is None else free_since
                if time.monotonic() - free_since >= GONE_FOR:
                    say(f"qKVM stopped{who(holder)}{f', which ran with {found}' if found else ''}")
                    return 0
            elif free_since is not None:
                # It let go and holds the lock again: it was being started again when it was asked, and the
                # copy that came up has thrown away what was asked of the one before. It is asked anew.
                free_since = None
                try:
                    leave_request(data_dir, command)
                except OSError:
                    pass
        else:
            # The lock is not tried for here: in the moment between the old one and the new, it would be had.
            now = lock.holder()
            if now and now.get("since") != before and now.get("listening"):
                say(f"qKVM restarted{who(now)}{f', which runs with {found}' if found else ''}")
                return 0
        if not waiting_said and time.monotonic() - asked > 4:
            # It answers within a second or two. Past that, whoever typed this is told that it is waited for.
            say(f"qkvm: waiting for the running copy{who(holder)} to {command} ...")
            waiting_said = True
    try:
        request.unlink(missing_ok=True)  # what was asked is not left lying, to be done whenever
    except OSError:
        pass
    say(f"qkvm: the running copy{who(holder)} did not {command} within {ASK_PATIENCE:.0f} seconds.", error=True)
    say(f"      It may be an older version, which does not listen for this. To end it: {by_hand(holder)}", error=True)
    return 1


def _mount_of(folder: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> tuple[str, str] | None:
    """What is mounted at `folder`, as Linux says it: (the root within its source, the file system). None where nothing
    is said (no such file, or nothing mounted there)."""
    try:
        lines = mountinfo.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    target, found = (os.path.realpath(folder) if os.name == "posix" else folder.as_posix()), None  # (a path as Linux writes it)

    def unescaped(text: str) -> str:  # (a space and a few others are written as octal: \040)
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)

    for line in lines:
        mounted, _, described = line.partition(" - ")
        fields, kind = mounted.split(" "), described.split(" ")
        if len(fields) >= 5 and kind[0] and unescaped(fields[4]) == target:
            found = (unescaped(fields[3]), kind[0])  # (the last one there wins: it is the one mounted over the rest)
    return found


def _key_would_go_with_the_container(key: Path) -> str | None:
    """In a container: why no new storage key may be made at `key`, or None where it may (or need not be made).

    The image names /keys/vault.key. A folder that is no mount of its own lives in the container, and the only key that
    opens the settings went with it at `docker rm` (or at once, under --rm): every account, authenticator secret and
    device password then stays sealed for good. A named volume or a bind mount there keeps it. Only the making of a new
    key is held to this: a key that is there (an earlier container's volume, a secret handed in) is read as before.
    """
    if os.environ.get("QKVM_CONTAINER") != "1" or key.exists() or key.is_symlink():
        return None
    what = "no volume of its own"
    if os.path.ismount(key.parent):
        # A mount of its own, and still none that outlasts the container: a tmpfs (memory), an anonymous volume (one
        # named by Docker or Podman with 64 hexadecimal digits: no later container is given it, and --rm removes it),
        # or a pod's emptyDir. Told apart by what Linux says is mounted there; where it says nothing, a mount it is.
        mount = _mount_of(key.parent)
        if mount is None:
            return None
        root, kind = mount
        if kind in ("tmpfs", "ramfs"):
            what = f"a {kind}, which holds nothing past the container"
        elif re.search(r"/volumes/[0-9a-f]{64}/_data$", root):
            what = "an anonymous volume, which no later container is given"
        elif "/kubernetes.io~empty-dir/" in root:
            what = "an emptyDir, which goes with the pod"
        else:
            return None
    return (
        f"qkvm: the server storage key would be made in {key.parent}, which is {what}: it would be lost with "
        "the container, and with it everything the settings hold. Mount a named volume there and run this again, for "
        "example: -v qkvm-keys:/keys . Keep a separate private backup of the key."
    )


def _keys_folder(data_dir: Path, selected: str | None) -> Path | None:
    """The folder the storage key is kept in (vault_storage.key_path): <data>.keys, or that of the key given. None where
    that cannot be said (a key file named inside the data folder, which is refused where the key is read)."""
    from .vault_storage import key_path

    try:
        return key_path(data_dir, Path(selected) if selected else None).parent
    except (OSError, ValueError):  # (StorageError is a ValueError)
        return None


def restore_from(args: argparse.Namespace, data_dir: Path) -> int:
    """`--restore BACKUP`: a wall brought back from its backup into an empty data folder (backup.restore), and what came
    back said. The key from its recovery kit (`--backup-key`), or typed where there is a terminal to type it at: never from
    the command line, which other users of a computer may see. Nothing is started; the wall is started as ever after it."""
    from . import backup
    from .vault_storage import StorageError, key_path

    if command_conflicts := [name for name, given in (("--reset-password", args.reset_password), ("--disable-2fa", args.disable_2fa), ("--roll-back", args.roll_back)) if given]:
        say(f"qkvm: --restore cannot be combined with {', '.join(command_conflicts)}", error=True)
        return 2
    # (A folder that holds only what a restore into it left when it was stopped before it finished is gone into as an empty
    # one: the restore takes that over, or is refused while it is still under way. backup.restore.)
    if data_dir.exists() and (not data_dir.is_dir() or (any(data_dir.iterdir()) and not backup.left_by_a_restore(data_dir))):
        say(f"qkvm: {_in_full(data_dir)} is not empty: a backup is restored into an empty data folder only (whatever is there would be mixed with it). Name a new folder with --data-dir, or move this one aside.", error=True)
        return 2
    try:
        if args.backup_key:
            with open(args.backup_key, "rb") as kit:
                text = kit.read(65_536).decode("utf-8", errors="replace")
            key = backup.key_in_kit(text)
        elif not sys.stdin.isatty():
            say("qkvm: give the backup key's recovery kit with --backup-key KIT_FILE: there is no terminal here to type the key at", error=True)
            return 2
        else:
            key = backup.key_of(getpass.getpass("Backup key, as its recovery kit writes it: "))
    except OSError as ex:
        say(f"qkvm: the kit {args.backup_key} cannot be read ({ex.strerror or ex})", error=True)
        return 2
    except ValueError as ex:
        say(f"qkvm: {ex}", error=True)
        return 2
    vault_key = args.vault_key_file or os.environ.get("QKVM_VAULT_KEY_FILE") or None
    made = not data_dir.exists()

    def nothing_left() -> int:
        if made:
            with contextlib.suppress(OSError):
                data_dir.rmdir()  # (made here, and empty again: what the restore wrote, it took away)
        return 2

    try:
        own_folder(data_dir)  # (where the storage key may lie is judged by the folder itself: it is to be there)
        selected = key_path(data_dir, Path(vault_key) if vault_key else None)
    except (StorageError, OSError) as ex:
        say(f"qkvm: {ex}", error=True)
        return nothing_left()
    if refusal := _key_would_go_with_the_container(selected):
        say(refusal, error=True)
        return nothing_left()
    try:
        done = backup.restore(Path(args.restore), key, data_dir, Path(vault_key) if vault_key else None)
    except backup.BackupError as ex:
        say(f"qkvm: nothing was restored: {ex.message}", error=True)
        return nothing_left()
    except (OSError, ValueError) as ex:  # (StorageError is a ValueError)
        said = ex.strerror if isinstance(ex, OSError) and ex.strerror else str(ex)
        say(f"qkvm: nothing was restored: {said}{f' ({ex.filename})' if isinstance(ex, OSError) and ex.filename else ''}", error=True)
        return nothing_left()
    held = done.held
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(held.made))
    parts = [
        f"{held.devices} {'machine' if held.devices == 1 else 'machines'}", f"{held.accounts} {'account' if held.accounts == 1 else 'accounts'} ({held.admins} admin{'' if held.admins == 1 else 's'})",
        f"{held.tokens} {'token' if held.tokens == 1 else 'tokens'}", f"{held.actions} saved {'action' if held.actions == 1 else 'actions'}",
        f"{held.destinations} alert {'destination' if held.destinations == 1 else 'destinations'}",
    ]
    parts += ["sign-in through an identity provider"] if held.signin else []
    parts += ["the history"] if held.history is not None else []
    say(f"qkvm: restored {Path(args.restore).name}, made {when} by qKVM {held.program}, into {_in_full(data_dir)}:")
    say(f"      {', '.join(parts)}.")
    if done.cleared:
        say(f"      A restore into this folder had been stopped before it finished: what it had written ({len(done.cleared)} {'file' if len(done.cleared) == 1 else 'files'}) was taken away first.")
    if held.not_opening:
        say(f"      {held.not_opening} of its {held.secrets} saved secrets do not open with its key (damaged, or from before a reset of the accounts): they are as not saved.", error=True)
    verdict = done.verdict
    if verdict is None:
        say(f"      The activity log was not checked: {done.unchecked}.")
    elif verdict.intact and not verdict.unchained:
        say(f"      The activity log checks intact: {verdict.entries} lines, up to line {verdict.last}, with this restore's own line at its end.")
    else:
        say(f"      The activity log: {verdict.summary()}", error=not verdict.intact)
        for problem in verdict.problems[:10]:
            say(f"        {f'line {problem.line}' if problem.line is not None else 'a line'}: {problem.said}", error=True)
    say(f"      The server storage key is {done.key_file}: a new one, this folder's own. Keep a separate private backup of it.")
    folder = f" to {done.folder}" if done.folder else ""
    say(
        "      Backups are off on the restored wall, and it has no backup key (a backup holds none): make a new backup key in Settings > Backups, "
        f"keep its kit, and switch them on once it is the only wall writing{folder}. The kit you used opens only the backups made with it."
    )
    started = f"qkvm --data-dir {shlex.quote(str(_in_full(data_dir)))}" if args.data_dir else "qkvm"
    say(f"      Start it ({started}) and sign in as before: until somebody signs in, it watches nothing and sends no alert.")
    return 0 if verdict is None or verdict.intact else 1


class _Once(argparse.Action):
    """An option that is given once. --data-dir given twice was read as the first by the starter (__main__.data_dir) and
    as the last here: an update of one folder was run for the wall of the other. Both refuse it."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{'/'.join(self.option_strings)} is given more than once: give it once")
        setattr(namespace, self.dest, values)


def main(argv: list[str] | None = None, starter_said: tuple[str, ...] = ()) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv.pop(0) if argv and argv[0] in COMMANDS else "start"
    parser = argparse.ArgumentParser(
        prog="qkvm",
        allow_abbrev=False,  # an option is its whole name: the starter reads --data-dir before this does, and has to read the same
        usage="qkvm [start|stop|restart|status] [options]",
        description="qKVM: a self-hosted screen wall and command center for IP KVMs and servers. "
        "Without a command, or with `start`, it runs here until it is stopped (Ctrl+C). The other commands are "
        "about the copy that runs already with the same data folder, whatever window it was started in: "
        "`status` says whether there is one and where it listens, `stop` ends it, `restart` has it started again.",
        epilog="Documentation: https://qkvm.com/docs/web",
    )
    parser.add_argument("-d", "--data-dir", action=_Once, help="where settings are kept (default: the folder .qkvm in your home folder)")
    parser.add_argument(
        "-b",
        "--bind",
        help="where to listen, comma separated: local, lan, tailscale, all or an IP address "
        "(overrides what is set in the app)",
    )
    parser.add_argument("-p", "--port", type=int, help="port to listen on (overrides what is set in the app)")
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["debug", "info", "warning", "error"],
        help="how much is written to qkvm.log in the data folder (default: info)",
    )
    parser.add_argument(
        "--trusted-proxy",
        metavar="ADDRESS",
        help="a reverse proxy in front of qKVM, as an address or a network (10.0.0.5, 172.18.0.0/16), comma separated: "
        "it is believed about who is calling (X-Forwarded-For) and whether over HTTPS (X-Forwarded-Proto). "
        "Where none is named, a proxy on this computer is believed; once one is named, only what was named",
    )
    parser.add_argument(
        "--allow-from",
        metavar="NETWORK",
        help="answer only these addresses or networks (192.168.1.0/24, 100.64.0.0/10), comma separated, and this computer itself; "
        "anybody else is turned away before the sign-in page",
    )
    parser.add_argument(
        "--audit-syslog",
        metavar="COLLECTOR",
        help="send every entry of the activity log on to a syslog collector as it is written: host, host:port (UDP), or tcp://host:port",
    )
    parser.add_argument(
        "--sso-header",
        metavar="HEADER",
        help="sign in whoever the reverse proxy named with --trusted-proxy says it has signed in, in this header "
        "(Remote-User, X-Forwarded-User, X-authentik-username ...), as the qKVM account of that name. Not together with --locked-start",
    )
    parser.add_argument("--https", action="store_true", help="serve HTTPS from the first request, whatever the settings say (with a certificate made here)")
    parser.add_argument("--tls-cert", metavar="FILE", help="serve HTTPS with this certificate (PEM, with the chain that leads to it) instead of one made here")
    parser.add_argument("--tls-key", metavar="FILE", help="the private key of --tls-cert (PEM, without a passphrase)")
    parser.add_argument(
        "--tls-tailscale",
        action="store_true",
        help="serve HTTPS, and Tailscale's certificate for this computer's name in its tailnet to whoever asks for that name "
        "(https://NAME.TAILNET.ts.net, where HTTPS certificates are on in the tailnet), renewed before it ends; the wall's own "
        "certificate, or --tls-cert's, for every other name and address. Never Funnel",
    )
    parser.add_argument(
        "--unlock-file",
        metavar="FILE",
        help="open the saved device passwords at start with the key in this file, so that qKVM watches, alerts and answers "
        "a collector after a restart without anybody signing in. The file is kept outside the data folder (it is made if it "
        "is not there): whoever has both has the passwords. Also read from the environment variable QKVM_UNLOCK_FILE",
    )
    parser.add_argument(
        "--update-repo",
        metavar="OWNER/NAME",
        help="GitHub repository to get updates from (overrides the one built in)",
    )
    parser.add_argument(
        "--allow-unsigned-updates",
        action="store_true",
        help="for a copy built without a release key: let the app install an update checked by its checksum only (a copy with a key built in, as published ones are, installs signed releases only, with this or without)",
    )
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="forget every account and its password; the saved KVM passwords are encrypted for them and are erased too",
    )
    parser.add_argument(
        "--disable-2fa", metavar="NAME", help="switch two-factor sign-in off for this account (a lost phone)"
    )
    parser.add_argument(
        "--roll-back", action="store_true", help="go back to the version that ran before the last in-app update"
    )
    parser.add_argument(
        "--locked-start",
        action="store_true",
        help="keep no key that opens the saved device passwords: after every restart nothing is watched until somebody signs in, "
        "with the separate server storage key still required to load settings",
    )
    parser.add_argument(
        "--setup-code",
        action="store_true",
        help="ask whoever sets qKVM up from another computer for a code that is printed here at start (where others could reach a new wall before you do)",
    )
    parser.add_argument("--vault-key-file", metavar="FILE", help="private server storage key outside the data folder (or QKVM_VAULT_KEY_FILE); back it up separately")
    migration = parser.add_mutually_exclusive_group()
    migration.add_argument("--migrate-vault", action="store_true", help="offline: protect an existing legacy vault with a separate server key, preserving accounts and credentials")
    migration.add_argument("--verify-vault", action="store_true", help="offline: verify the protected settings, backup and matching storage key without contacting devices")
    migration.add_argument("--configure-server", metavar="FILE", help="offline: apply allowed_hosts/history_days/history_mb/activity_mb from a JSON object; other vault fields cannot be edited")
    migration.add_argument("--restore", metavar="BACKUP", help="bring a wall back from a backup (Settings > Backups) into an empty data folder (--data-dir), with its recovery kit (--backup-key); nothing is started")
    parser.add_argument("--backup-key", metavar="KIT", help="with --restore: the backup key's recovery kit, saved as a text file. Without it the key is asked for; it is never given on the command line")
    parser.add_argument("--version", action="version", version=f"qkvm {__version__}")
    args = parser.parse_args(argv)

    if os.name == "posix":
        # What qKVM writes is its owner's alone, also where the folder it writes to was made by somebody
        # else and is open to more: the settings with the accounts in them, the logs, the activity log.
        os.umask(0o077)
    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    if args.restore is not None:
        return restore_from(args, data_dir)  # (before anything is made in the folder, or a lock taken there: it is to be empty)
    if args.backup_key is not None:
        say("qkvm: --backup-key goes with --restore", error=True)
        return 2
    if command != "start":
        return ask(command, data_dir, bool(args.data_dir))
    try:
        check_startup_requirements(Path(__file__).resolve().parent, __version__)
    except UpdateError as ex:
        say(f"qkvm: {ex}", error=True)
        # A trial update installed by an older updater must fail before any settings migration. Status 1
        # lets even the original supervisor roll it back; status 2 is reserved for configuration errors.
        return 1
    if backup.unfinished_restore(data_dir):
        # (The review of 0.4.0's last round, L5.) What a restore under way, or stopped, has written is no wall yet: started on
        # it, this was a first start beside the old wall's activity log (which then checked broken), and what the start wrote
        # (its lock first) kept the same --restore from finishing. Nothing is written here.
        say(f"qkvm: a restore into {_in_full(data_dir)} has not finished ({backup.RESTORING} is there, and no settings yet): it is under way, or it was stopped.", error=True)
        say("      Run the same `qkvm --restore BACKUP --backup-key KIT --data-dir ...` command again: it takes over what the stopped one wrote and finishes it. Then start qKVM. Nothing was started.", error=True)
        return 2
    # glibc's malloc held to two arenas and a fixed trim threshold, before the first thread (the log's): for a wall that came to
    # this version from inside the app, whose starter sets neither in its environment (_allocator). Said in the log below.
    _, malloc_said = _allocator.apply()
    if sys.platform == "win32":
        # The same for the quieting of a connection reset as Windows' event loop closes it, which a starter from before 0.4.0
        # does not put on (the last look at the hold round, L3): its own module, not the starter's (_resets).
        from . import _resets

        _resets.quiet_resets()
    lock = InstanceLock(data_dir)
    core: Core | None = None
    try:
        # A folder made here is its owner's alone: what is in it is not for the others who use this computer. (On Windows by
        # its ACL, from its first instant.) One that is found is used as it is found, on every system, and what it lets others
        # do is said below: "Not refused: it may be meant ... But said."
        made = not data_dir.exists()
        if sys.platform == "win32":
            private_folder(data_dir)
        else:
            data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        # The storage key's folder of a data folder made here is made with it, its own, before anything names the folder
        # (remember, below): made later, with the key, its name was there for another account to take first in a folder above
        # that is open (the round 4 review, L5).
        if made and (keys := _keys_folder(data_dir, args.vault_key_file or os.environ.get("QKVM_VAULT_KEY_FILE") or None)) is not None:
            own_folder(keys)
        # What has the name of a file or folder of qKVM's own and is a link, or another account's, is not its own: another
        # account may have put it there while the folder was open, or since (the round 4 review, M2: named only while the
        # folder was open, and written through: the setup code went into another account's file through a planted
        # qkvm.log). Refused at every start, as `tls` is, before anything is opened in the folder.
        # (A link with the name of a copy set aside as damaged is not among them: no copy is read through a link
        # (store.Store, sealed_beside), and the start that clears them out takes it away, the link alone.)
        refused = [
            (entry, kind) for entry, kind in _planted(data_dir) if _own_name(entry) and not (kind == "a link" and _DAMAGED.fullmatch(entry.name.lower()))
        ]
        free = False if refused else lock.acquire(patience=0.5)
    except OSError as ex:
        # Usually a folder mounted into a container that belongs to another user than the one qKVM runs as.
        say(f"qkvm: cannot keep settings in {_in_full(data_dir)}: {ex.strerror or ex}", error=True)
        if os.environ.get("QKVM_CONTAINER"):
            say("      The folder has to be writable by the user qKVM runs as (in the container: uid 10001).", error=True)
        else:
            say("      The folder has to be one the account qKVM runs as may write (one made by another account, or by an elevated run of the program, may not be).", error=True)
        return 2
    if refused:
        # The lock asked first, without taking it or writing a byte (held_elsewhere: never through a link on POSIX): a copy that
        # runs wins, and nothing of the refusal is said (the round 5 review, M2: it came first, and its lines deleted a running
        # service's qkvm.lock; run as printed, a second copy wrote the same folder).
        try:
            if lock.held_elsewhere(patience=0.5):
                refused = []
        except OSError:
            pass  # (what is there cannot be looked at: refused as it is)
    if refused:
        named = ", ".join(f"{entry.name} ({kind})" for entry, kind in refused)
        say(f"qkvm: in {os.path.abspath(data_dir)}, {named} {'is' if len(refused) == 1 else 'are'} not qKVM's own: another account may have put {'it' if len(refused) == 1 else 'them'} there, and nothing is written through {'it' if len(refused) == 1 else 'them'}. qKVM was not started.", error=True)
        # A link is removed (the link alone, never what it leads to), and qKVM makes its own. What another account owns may
        # be the wall's own (a folder restored with its owners kept, a service's folder where an administrator or root runs a
        # command): taken over, never deleted (the round 5 review, M1: the lines deleted qkvm.json and qkvm.bak, and with
        # them every account and saved password).
        # No line touches qkvm.lock: it is what a copy that runs holds, and one may start between this and the line (M2).
        lock_kind = next((kind for entry, kind in refused if entry.name.lower() == "qkvm.lock"), None)
        refused = [(entry, kind) for entry, kind in refused if entry.name.lower() != "qkvm.lock"]
        links = [entry for entry, kind in refused if kind == "a link"]
        owned = [entry for entry, kind in refused if kind != "a link"]
        if lock_kind is not None:
            stopped = f"qkvm status{f' --data-dir {args.data_dir}' if args.data_dir else ''} says whether one does"
            say(f"      qkvm.lock is what a copy that runs holds, and no line is given for it: once no copy of qKVM runs with this folder ({stopped}), {'delete the link alone' if lock_kind == 'a link' else 'take it over'}.", error=True)
        if links:
            them, lead = ("it", "it leads") if len(links) == 1 else ("them", "they lead")
            say(f"      Whoever put {them} there may change where {lead}: delete {them} while qKVM is stopped (the link{'' if len(links) == 1 else 's'} alone: what {lead} to is left as it is), and it makes its own ({_lines('; '.join(_removal(entry) for entry in links))}).", error=True)
        if owned:
            them = "it" if len(owned) == 1 else "them"
            lost = _lost([entry.name for entry in owned])
            keep = f"do not delete {them}, that loses {lost}. " if lost else ""
            taking = [line for entry in owned for line in _take_over(entry)]
            if sys.platform == "win32":
                # (A line each, below: Command Prompt has no ";" between two commands, and a file takes two, one after the other.)
                say(f"      {'It' if len(owned) == 1 else 'They'} may be the wall's own (a folder restored with its owners kept, a service's): {keep}Take {them} over while qKVM is stopped, in an elevated console, with the lines below, each by itself in Command Prompt: they make {them} the account qKVM runs as here (where it runs as a service, name the service's account instead). Or run qKVM as the account that owns {them}.", error=True)
                for line in taking:
                    say(f"        {line}", error=True)
                if any(sign in line for line in taking for sign in "$`"):
                    say("      In PowerShell, the same lines:", error=True)  # (where a path holds what it would expand: see for_consoles)
                    for line in taking:
                        say(f"        {in_powershell(line)}", error=True)
            else:
                say(f"      {'It' if len(owned) == 1 else 'They'} may be the wall's own (a folder restored with its owners kept, a service's): {keep}Take {them} over while qKVM is stopped, as root ({'; '.join(taking)}), which makes {them} the account qKVM runs as here (where it runs as a service, name the service's account instead); or run qKVM as the account that owns {them}.", error=True)
        if os.environ.get("QKVM_CONTAINER") == "1" and (links or owned):
            # (The lines name paths inside the container, which has stopped: on the host they are under the folder or the
            # volume mounted at the data folder, and a container of the image with that mount can run them as they are.)
            say(f"      These are paths inside the container: run the lines as root in a container of the image with the same mount (docker run --rm -u root --entrypoint sh, the mount, the image, then -c and the line), or on the host with the mounted folder's path in place of {_in_full(data_dir)}.", error=True)
        return 2
    if not free:
        say(f"qkvm: another copy is already running with {_in_full(data_dir)}{who(lock.holder())}", error=True)
        say(f"      Stop it with: qkvm stop{f' --data-dir {args.data_dir}' if args.data_dir else ''}   (or Ctrl+C in the window it runs in)", error=True)
        return 2
    try:
        # The process to stop is the one that started this one, where there is one: it would only start it again.
        lock.say(pid=os.getppid() if os.environ.get("QKVM_CHILD") == "1" else os.getpid(), since=time.time(), version=__version__)
        # What the start warns of below is written into the log as well, once that is set up: a wall without a console (a
        # task at log-on, a service) says there why, with what its starter said (`starter_said`: an update not used). The round 5
        # review, a LOW.
        warned = list(starter_said)

        def warn(text: str) -> None:
            say(text, error=True)
            line = " ".join(text.split()).removeprefix("qkvm: ")
            if text[:1].isspace() and warned:  # (what to do about the line before: with it)
                warned[-1] += " " + line
            else:
                warned.append(line)

        remember(data_dir)
        try:
            if os.name == "posix" and stat.S_IMODE(data_dir.stat().st_mode) & 0o022:
                # Not refused: it may be meant (a folder shared with a group that looks after the wall). But said.
                warn(f"qkvm: {_in_full(data_dir)} can be written to by other users of this computer.")
                warn(f"      {WHOEVER_WRITES} (chmod go-w {shlex.quote(str(_in_full(data_dir)))} makes it yours alone).")
            else:
                for text in _open_above(data_dir):
                    warn(text)
            no_permissions = keeps_no_permissions(data_dir)  # (FAT, exFAT: the name of the file system; None elsewhere)
            keys = _keys_folder(data_dir, args.vault_key_file or os.environ.get("QKVM_VAULT_KEY_FILE") or None)
            keys_too = keys is not None and keys.is_dir() and keeps_no_permissions(keys) is not None
            if no_permissions is not None:
                # A drive that keeps no permissions: no setting of a folder or a file there changes who may read and change
                # them. Said once at every start, plainly; nothing is refused for owners or ACLs there (the round 5 review, M3:
                # a new wall's key folder was refused, and an existing wall at every start, its own files "another account's").
                with_key = f", and the storage key in {os.path.abspath(keys)}" if keys is not None and keys_too else ""
                warn(f"qkvm: {os.path.abspath(data_dir)} is on a drive whose file system ({no_permissions}) keeps no permissions: anybody who uses this computer may read and change what qKVM keeps there{with_key}.")
                warn(f"      {WHOEVER_WRITES} (keep it on an NTFS drive).")
            elif sys.platform == "win32":
                # The same, by the folder's ACL: a folder that is found is left as it is (never changed), and said.
                if (judged := folder_judged(data_dir)) is not None:
                    why, advice = judged  # (named as given, not where it leads: the words say which is open, link or folder)
                    warn(f"qkvm: {os.path.abspath(data_dir)} {why}.")
                    if why.startswith("cannot be looked at") or " cannot be looked at" in why:
                        # (Who may write it cannot be told: not said as if others may. The starter runs no update from it.)
                        warn(f"      Who may write there cannot be told, and no update is run from it ({_lines(advice or GENERAL)}).")
                    else:
                        warn(f"      {WHOEVER_WRITES} ({_lines(advice or GENERAL)}).")
                judged_files = {name: not_alone(data_dir / name, READ) for name in OWN_FILES if (data_dir / name).exists()}
                readable = [name for name, why in judged_files.items() if why not in (None, "cannot be looked at")]
                unseen = [name for name, why in judged_files.items() if why == "cannot be looked at"]
                if unseen:
                    warn(f"qkvm: in {_in_full(data_dir)}, who may read {', '.join(unseen)} cannot be told: {'its' if len(unseen) == 1 else 'their'} ACL cannot be looked at.")
                if readable:
                    # (Each file's own lines, as for the folder: what it takes from the folder, what was granted on it itself.)
                    lines = dict.fromkeys(said[1] for said in (one_judged(data_dir / name, READ) for name in readable) if said is not None and said[1])
                    warn(_read_by_others(_in_full(data_dir), readable))
                    warn(f"      Restrict data-folder access and keep its separate server storage key private ({_lines('; '.join(lines) or GENERAL)}).")
            if sys.platform == "win32" and not (no_permissions is not None and keys_too):
                if keys is not None and keys.is_dir() and (judged := folder_judged(keys)) is not None:
                    why, advice = judged
                    warn(f"qkvm: {os.path.abspath(keys)}, where the storage key is kept, {why}.")  # (as given, as the data folder)
                    if why.startswith("cannot be looked at") or " cannot be looked at" in why:
                        warn(f"      Who may change it cannot be told ({_lines(advice or GENERAL)}).")
                    else:
                        warn(f"      Whoever can change it can take the key away or put another in its place, and qKVM does not start ({_lines(advice or GENERAL)}).")
            # What another account may have put in it stays that account's (whoever owns a file may change its permissions):
            # named at every start (not only while the folder is open: put there before it was closed, it stays), each entry
            # at its top that is a link or another account's. (Those with a name of qKVM's own were refused above.)
            folder_open = (os.name == "posix" and bool(stat.S_IMODE(data_dir.stat().st_mode) & 0o022)) or (sys.platform == "win32" and folder_judged(data_dir) is not None)
            planted = _planted(data_dir)
            if planted:
                named = ", ".join(f"{entry.name} ({kind})" for entry, kind in planted)
                where = f"in {os.path.abspath(data_dir)}, which others may write," if folder_open else f"in {os.path.abspath(data_dir)},"
                warn(f"qkvm: {where} {named} may have been put there by somebody else.")
                warn(f"      Whoever put them there may still read and change them: delete what is not meant ({_lines('; '.join(_removal(entry) for entry, _ in planted))}).")
            if os.name == "posix" and not os.environ.get("QKVM_CONTAINER"):
                # What qKVM writes there is its owner's alone from the first byte. A folder that came back from
                # a copy (through a share, out of an archive that kept no modes) is used as it is found.
                readable = [name for name in OWN_FILES if _others_read(data_dir / name)]
                if readable and stat.S_IMODE(data_dir.stat().st_mode) & 0o055:
                    # (The folder and the files named, no -R: nothing it would go into beyond them, through a link or not.)
                    folder = _in_full(data_dir)
                    line = f"chmod go-rwx {shlex.quote(str(folder))} && chmod 600 {' '.join(shlex.quote(str(folder / name)) for name in readable)}"
                    warn(_read_by_others(folder, readable))
                    warn(f"      Restrict data-folder access and keep its separate server storage key private ({line} makes them yours alone).")
            # The key of the HTTPS certificate, where others may read it (made by 0.2.0 in a folder that gave others its entries,
            # kept as it is): whoever read it can pose as this wall. A new pair is made where the folder is gone (the round 4
            # review, L3).
            tls = data_dir / "tls"
            if (tls / "key.pem").is_file() and not_ours(tls) is None:
                if sys.platform == "win32":
                    open_key = not_alone(tls / "key.pem", READ) not in (None, "cannot be looked at")
                else:
                    open_key = _others_read(tls / "key.pem") and all(stat.S_IMODE(folder.stat().st_mode) & 0o055 for folder in (data_dir, tls))
                if open_key and no_permissions is None:  # (on a drive that keeps no permissions: said once, above)
                    warn(f"qkvm: {os.path.abspath(tls / 'key.pem')}, the key of the certificate for HTTPS, can be read by other users of this computer: whoever read it can pose as this wall.")
                    warn(f"      Delete the tls folder while qKVM is stopped, and a new pair is made, its own ({_lines(_removal(tls))}).")
        except OSError:
            pass
        try:
            (data_dir / ASK_FILE).unlink(missing_ok=True)  # what was asked of a copy that ran before is not for this one
        except OSError:
            pass
        setup_logging(data_dir, args.log_level)
        for line in warned:
            log.warning("%s", line, extra=SAID)  # (said above, in words of its own)
        for line in malloc_said:
            log.warning("%s", line)
        vault_key = args.vault_key_file or os.environ.get("QKVM_VAULT_KEY_FILE") or None
        # A key is made by a migration, and by the start of a wall that has no settings yet.
        # (Not beside files sealed with a key: the key that is not found there is asked for, never made. See sealed_beside.)
        makes_key = (args.migrate_vault or not ((data_dir / "qkvm.json").exists() or (data_dir / "qkvm.bak").exists())) and not sealed_beside(data_dir)
        if vault_key and makes_key and not args.verify_vault and not args.configure_server and (refusal := _key_would_go_with_the_container(Path(vault_key))):
            say(refusal, error=True)
            return 2
        if args.migrate_vault or args.verify_vault or args.configure_server:
            if not vault_key:
                say("qkvm: specify --vault-key-file outside the data directory; keep a separate private backup of that key", error=True)
                return 2
            if args.reset_password or args.disable_2fa or args.roll_back:
                say("qkvm: offline vault operations cannot be combined with account reset or rollback", error=True)
                return 2
            try:
                if args.configure_server:
                    result = vault_migration.configure(data_dir, Path(vault_key), Path(args.configure_server))
                else:
                    result = (vault_migration.migrate if args.migrate_vault else vault_migration.verify)(data_dir, Path(vault_key))
            except (OSError, StoreError, ValueError) as ex:
                say(f"qkvm: vault operation did not complete: {ex}", error=True)
                return 2
            say(f"qkvm: protected vault verified ({result['accounts']} accounts, {result['devices']} devices); no devices were contacted")
            say(f"      The server storage key is {Path(vault_key).absolute()}: keep a separate private backup of it.")  # (its place, never its contents)
            say("      Keep the server storage key backed up separately. Account recovery codes cannot replace a lost storage key.")
            return 0
        try:
            bind = normalize(args.bind.split(",")) if args.bind else None
            unlock_file = args.unlock_file or os.environ.get("QKVM_UNLOCK_FILE") or None
            if args.sso_header is not None:
                # What it takes is said here, and not found out by the first person who is not let in.
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", args.sso_header):
                    raise ValueError("--sso-header: that is not the name of a header (letters, digits and dashes, as in Remote-User)")
                if not networks_said("--trusted-proxy", args.trusted_proxy):
                    raise ValueError("--sso-header needs --trusted-proxy: who somebody is, is believed of a proxy that was named, and of nobody else")
                if args.locked_start:
                    raise ValueError(
                        "--sso-header cannot be had with --locked-start: whoever signs in elsewhere brings no password here, "
                        "and without a key of its own qKVM cannot open the saved device passwords"
                    )
            if args.locked_start and unlock_file:
                raise ValueError("--locked-start and --unlock-file say opposite things: one keeps no key that opens the saved passwords, the other says where it is")
            secret, key_made = unlock.secret_in(Path(unlock_file), data_dir) if unlock_file else (None, False)
            core = Core(
                data_dir,
                bind_override=bind,
                port_override=args.port,
                update_repo=args.update_repo,
                allow_unsigned_updates=args.allow_unsigned_updates,
                trusted_proxies=networks_said("--trusted-proxy", args.trusted_proxy),
                allow_from=networks_said("--allow-from", args.allow_from),
                https=args.https,
                tls_files=tls_pair(args.tls_cert, args.tls_key),
                tailscale_cert=args.tls_tailscale,
                unlock_secret=secret,
                sso_header=args.sso_header,
                audit_syslog=args.audit_syslog,
                setup_code=args.setup_code,
                locked_start=args.locked_start,
                vault_key_file=Path(vault_key) if vault_key else None,
            )
        except MigrationRequired as ex:
            say(f"qkvm: {ex}", error=True)
            if _legacy_vault_update_trial(data_dir):
                say("      This trial update requires an offline vault migration. Returning to the previous version with the legacy data unchanged; follow SECURITY.md before upgrading.", error=True)
                return 1  # understood by the original supervisor; never used with protected migration state
            return 2
        except (BindError, StoreError, ValueError) as ex:
            say(f"qkvm: {'--audit-syslog: ' if args.audit_syslog is not None and 'collector' in str(ex) else ''}{ex}", error=True)
            return 2
        except OSError as ex:
            # A disk that is full, a file something else holds: said as what it is, and as "could not start".
            # Left to end in a traceback, it would be taken for a version that does not work, and a version
            # that had just been installed would be taken back for it.
            say(f"qkvm: the data folder {data_dir} could not be read or written ({ex.strerror or ex}{f': {ex.filename}' if ex.filename else ''}); qKVM was not started", error=True)
            return 2
        say(f"qkvm: server storage key: {core.store.key_file}; back it up separately from the data folder")
        # Started by `python -m qkvm`, which can start us again; a bare `python -m qkvm.cli` cannot.
        core.supervised = os.environ.get("QKVM_CHILD") == "1"
        if core.supervised and not (args.reset_password or args.disable_2fa):
            stop_with_starter(core)
        if core.store.restored:
            aside = core.store.recovered_from
            message = "the settings file could not be used; the settings were taken from its second copy, which holds what was saved last " + (
                f"(the file is kept as {aside.name}; what was wrong with it: {core.store.damage[:200] or 'not said'})" if aside else "(there was no settings file, only the copy)"
            )
            say(f"qkvm: {message}", error=True)
            log.warning(message, extra=SAID)

        if args.disable_2fa:
            account = core.store.user_named(args.disable_2fa)
            if account is None:
                say(f"qkvm: there is no account called {args.disable_2fa}", error=True)
                return 2
            account.totp, account.totp_codes, account.totp_step, account.totp_changes = None, [], 0, account.totp_changes + 1
            try:
                core.store.save()
            except OSError as ex:
                say(f"qkvm: the data folder {data_dir} could not be written ({ex.strerror or ex}); nothing was changed", error=True)
                return 2
            log.warning("two-factor sign-in switched off for %s from the command line", account.name)
            # ...and in the activity log, where whoever looks into what happened looks: an account's second step taken away is
            # one of the first things asked after an incident. (Written before the program ends: the log's writer is a thread.)
            core.audit.write("totp_disabled", "", account=account.name, note="from the command line where qKVM runs")
            core.audit.close(CLOSE_LOG_WITHIN)
            say(f"Two-factor sign-in is off for {account.name}. Their password is unchanged.")
            return 0
        if args.reset_password:
            try:
                left = core.reset_password()
            except OSError as ex:
                say(f"qkvm: the data folder {data_dir} could not be written ({ex.strerror or ex}); nothing was changed", error=True)
                return 2
            log.warning("accounts reset from the command line")
            core.audit.write("accounts_reset", "", note="from the command line where qKVM runs: every account and every saved password erased")
            core.audit.close(CLOSE_LOG_WITHIN)
            say("Accounts cleared. Start qKVM and open it to create the first one again, then re-enter the KVM passwords.")
            if left:
                names = ", ".join(left)
                say(f"qkvm: in {data_dir}, {names} could not be removed, and still holds the accounts and the saved passwords: remove it by hand", error=True)
                return 1
            return 0
        log.info("qkvm %s starting, data in %s", __version__, _in_full(data_dir))
        outdated = outdated_libraries()
        if outdated:
            log.warning("libraries below the required minimum versions, or not known to be past them: %s", "; ".join(outdated.values()), extra=SAID)
            # By name: upgrading qKVM itself leaves a library alone that still meets what an older qKVM asked for.
            say(outdated_headline(outdated), error=True)
            for line in outdated.values():
                say(f"  {line}", error=True)
        raise_file_limit()
        if unlock_file:
            if key_made:
                log.info("made a new unlock key in %s", _in_full(Path(unlock_file)))
                say(f"qkvm: made a new unlock key in {_in_full(Path(unlock_file))}")
            # (Changed by somebody else, it is their key that the next sign-in fits the data folder to: said as well.)
            if not core.container and (said := unlock.warning(Path(unlock_file))):
                log.warning("%s", said, extra=SAID)
                say(f"qkvm: {said}", error=True)
        try:
            told = core.unlock_at_start()
        except OSError as ex:
            # (As above: a disk that takes no writes is "could not start", not a version that does not work.)
            say(f"qkvm: the data folder {data_dir} could not be written ({ex.strerror or ex}{f': {ex.filename}' if ex.filename else ''}); qKVM was not started", error=True)
            return 2
        if told:
            say(f"qkvm: {told}", error=True)
        Asks(data_dir, core).listen()
        return serve(core, lock)
    except KeyboardInterrupt:
        log.info("stopped")  # Ctrl+C before it was serving, or after it had stopped
        return 0
    finally:
        if core is not None:
            core.audit.left_behind()  # (here, where nothing follows any more: entries the disk did not take are lost, and that is said)
        lock.release()
        stop_logging()


if __name__ == "__main__":
    sys.exit(main())
