"""The wall's own door: every connection is taken in here, and those on which nobody has signed in are held to a number.

As the web server comes, Python takes the connections in for it: as many as come, and for one over HTTPS some 300 KB are set
aside at that moment, before a byte of it has arrived. Nobody has to sign in for that, and a connection that says nothing was
kept for a minute: some three thousand of them, from one computer, took a gigabyte (measured over 0.6.0: 310 KB
each). Nor is it the silent ones alone. A request sent by half, a sign-in whose body never comes, a live line that shows no
pass, a page's file taken a few bytes at a time: each costs as much or more, and none of them needs an account.

So a connection is counted from the moment it is taken in, before anything is set aside for it, until somebody signed in asks
for something on it (the guard in server.py says so, and the live line, once its pass was good). Over the number, the one
that came first goes, never the new one: whoever fills the places keeps nobody out, and nobody signed in is ever let go of for
it. One address has fewer places than all of them together, so that one computer can only push out its own.

And with the taking in done here, one that fails is one connection's end. Python's own on Windows closes the listening socket
for good at the first that fails, which a caller that hangs up at once brings about: ten to sixty such callers, and the wall
ran on and answered nobody (tried with 3.11, 3.12, 3.13 and 3.14). And where a listening socket ends for whatever other reason,
that is seen, said in the log and in the settings, and another is opened in its place.

What this uses of the web server is in USES and USES_LATER: nothing the web server promises (see pyproject.toml, where its version stands).
Where a later one lacks any of it, the web server listens by itself as before, without this number, and the log says so once.
"""

from __future__ import annotations

import asyncio
import errno
import functools
import logging
import socket
import struct
import sys
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from contextvars import ContextVar
from ipaddress import ip_address
from operator import attrgetter
from typing import Any

import uvicorn

from .netbind import bound
from .security import Limiter

if sys.platform == "linux":
    import fcntl
    import termios

log = logging.getLogger("qkvm")

# Connections on which nobody has signed in, at once: from everybody together, and from one address (an IPv6 network, a /64,
# counts as one, as for wrong passwords). A connection is one of them until its first request of somebody signed in, a few
# hundredths of a second on a near line, so a hundred browsers that come back at once after a restart stay below it. Full of
# silent ones over HTTPS, qKVM takes up to 150 MB more. The very worst is all of them asking for a page's largest file and taking
# next to nothing of it: with what the system holds for them, up to 400 MB more on Windows and 250 MB on Linux (see
# WAITS_AT_MOST). Part of that stays with qKVM afterwards, and with Windows itself for some minutes, and is used again: a further
# flood does not add to it.
MOST = 300
MOST_OF_ONE = 100
# Seconds a connection has to agree on its encryption (Python's own: 60). Measured: under 0.1 s on a twentieth of a processor,
# 4.4 s there with two hundred at once, and 6.9 s over a line with 3 s there and back at 9.6 kbit/s.
HANDSHAKE_WITHIN = 10.0
AGAIN_AFTER = 1.0  # seconds from a connection that the system would not let in to the next try, as Python's own
SAID_AFTER = 5.0  # seconds from the first one let go of to the line in the log about it, so that the line can say how many
SAID_EVERY = 600.0  # ...and from that line to the next, at the least (and so for each of the lines a door has to say)
WHOSE_KEPT = 1000  # addresses whose connections are counted for that line
# What a caller has not taken yet as its connection ends stays with the system, up to some MB of it, for as long as the system
# likes: so the connection keeps its place until it is taken (Strangers.keeps). Looked at every so many seconds, and given up on
# where not this many bytes were taken in so many seconds, as with an answer that is under way (cli.STALLED_AFTER).
LOOK_AT_ENDED_EVERY = 0.5
STALLED_AFTER = 20.0
TAKEN_AT_LEAST = 4096
# How much of an answer to somebody nobody has signed in as waits at each of its stations until the caller takes some: that is as
# much as one piece of it (server.InPieces), as waits with Python (which has 512 KB over HTTPS, as it comes), and as the system
# takes over before it can send it, where it can be told so (Linux: 2.4 MB, as it comes). With all of these as they come, 300
# callers who asked for a large file several times in one go, and took nothing of it, cost a gigabyte.
WAITS_AT_MOST = 65536

PLACE = "qkvm.place"  # where a connection's place is found: in the web server's `app_state`, and so in every request's scope ("state")

# What is used of the web server, uvicorn.Server and what it is made with (see `Server`): what it has from its making on, and
# what it has by the time it starts the program. tests/test_the_walls_own_door.py holds the version installed to it.
USES = ("startup", "shutdown", "started", "server_state")
USES_LATER = ("lifespan.state", "config.http_protocol_class", "config.ssl", "config.backlog")

LOOK_EVERY = 10.0  # seconds between two looks at whether a listening socket still listens (closed, nothing says so by itself)
PAUSE_MOST = 60.0  # seconds between two tries to open one again, at the most: from AGAIN_AFTER on, twice as long each time
ODD_MOST = 10  # connections in a row that could not be taken in for a reason nobody knows: each one a second longer to wait, up to this

_NONE_LEFT = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}  # the system has no more files, or no room, to give
_NONE_LEFT_ON_WINDOWS = {8, 14, 1450, 1455}
# The caller's end of a connection that was still waiting to be taken in (Linux says a network's errors of it here too).
_GONE = {
    getattr(errno, name)
    for name in ("ECONNABORTED", "ECONNRESET", "ENOTCONN", "EPIPE", "EPROTO", "ENETDOWN", "ENETUNREACH", "EHOSTDOWN", "EHOSTUNREACH", "ENONET", "ENOPROTOOPT", "EOPNOTSUPP", "EPERM", "ETIMEDOUT")
    if hasattr(errno, name)
}
_NO_SOCKET = {errno.EBADF, errno.ENOTSOCK}
_AT_ONCE = struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)  # SO_LINGER: on, for no time at all
_GONE_ON_WINDOWS = {64, 121, 1225, 1231, 1236, 10053, 10054, 10057, 10060}  # (the same, as Windows numbers them)


class Taken(socket.socket):
    """A connection that was taken in. Whatever ends it, over HTTP and over HTTPS alike, Python closes it at last: here, and by
    that it gives back its place, or keeps it a while longer (Strangers.keeps)."""

    place: Place | None = None

    def close(self) -> None:
        if self.place is None or not self.place.keeps():
            self.gone()

    def gone(self) -> None:
        place, self.place = self.place, None
        if place is not None:
            place.sock = None
        super().close()

    def shutdown(self, how: int) -> None:
        """Windows resets no connection any more by the handle that said its end, so what its caller does not take would stay
        with it. By another handle of the same connection that is said here, and this one can still reset it."""
        if sys.platform != "win32":
            super().shutdown(how)
            return
        if self.place is None or not self.place.counted:
            # (Its caller had reset it already. Python before 3.14.11 logs that as an error as it closes the connection, and does
            # not close it: `__main__.quiet_resets` knows that line only where the error comes from no function of ours.)
            with suppress(ConnectionResetError):
                super().shutdown(how)
            return
        with suppress(OSError), self.dup() as other:  # (it is gone already)
            super(Taken, other).shutdown(how)


def most(files: int | None) -> int:
    """How many connections on which nobody has signed in are held at once: MOST, or an eighth of the open files allowed
    (`files`) where that is fewer."""
    return MOST if files is None else max(3, min(MOST, files // 8))


class Place:
    """One connection's place among those on which nobody has signed in yet, from its being taken in until it ends or
    somebody signed in asks for something on it."""

    __slots__ = ("_end", "_strangers", "address", "busy", "made", "of", "sock", "transport")

    def __init__(self, strangers: Strangers, address: str, port: int, of: str | None) -> None:
        self._strangers = strangers
        self._end: Callable[[], object] | None = None
        self.sock: Taken | None = None  # the connection itself, until it is closed
        self.transport: asyncio.Transport | None = None  # ...and Python's of it, while it is one of the web server's
        self.address = (address, port)
        self.made = False  # whether it is a connection of the web server's yet (its encryption agreed on, where it has one)
        # Its password is being checked, which takes a second and more: not let go of meanwhile, or nobody would get in while
        # many come. (Few at a time by what bounds those checks: MAX_PASSWORD_CHECKS in all, one of an address.)
        self.busy = False
        self.of = of  # what it is counted with; None: with everybody's alone

    @property
    def counted(self) -> bool:
        return self in self._strangers

    def ends_by(self, end: Callable[[], object]) -> None:
        """How the connection is ended at this moment: another way before its encryption is agreed on than after."""
        self._end = end

    def known(self) -> None:
        """Somebody signed in uses the connection. It is counted no more, until it closes: signing out does not bring it back
        among those counted (it was somebody's with an account here, and it is held to IDLE_KEPT_MOST as before)."""
        if self.counted and self not in self._strangers.ended:  # (else it is over, and its place is given back when that is)
            self._strangers.left(self)
            hands_over(self.sock, 0)  # (as much as the system likes, from here on, and as Python does)
            if self.transport is not None:
                self.transport.set_write_buffer_limits()
                self.transport = None

    def let_go(self) -> None:
        """Ended here and now: as one too many, or as its caller takes nothing of an answer."""
        has_ended = self in self._strangers.ended
        self._strangers.left(self)
        keeps_nothing(self.sock)
        end, self._end, self.transport = self._end, None, None
        if end is not None:
            end()
        # And underneath, as well: Python's ends nothing where the web server had closed the connection twice before, over
        # HTTPS. That then waited up to 30 s for its caller's farewell, and was in no number any more.
        if self.sock is not None and (self.made or has_ended):
            if has_ended or sys.platform == "win32":  # (Windows says nothing of a shutdown to who waits for the caller's next word)
                self.sock.gone()
            else:
                with suppress(OSError):  # (it is gone already)
                    self.sock.shutdown(socket.SHUT_RDWR)

    def ended(self) -> None:
        """The web server's connection is gone. (How it was ended is forgotten with it: that holds the connection, which holds
        its place, and Python takes such a ring apart only now and then. With the 300 KB of each in it, a flood took a gigabyte.)"""
        self._end = self.transport = None
        if self.sock is None:
            self._strangers.left(self)

    def keeps(self) -> bool:
        """Python closes the connection. Whether that waits: what the system holds of it then is in no number any more."""
        self._end = self.transport = None
        return self._strangers.keeps(self)


class Strangers:
    """The connections on which nobody has signed in yet, the one that came first first."""

    def __init__(self, most: int, passes_on: Callable[[str], bool]) -> None:
        self.most = most
        self.most_of_one = max(1, min(MOST_OF_ONE, most // 3))
        self._passes_on = passes_on
        self._all: OrderedDict[Place, None] = OrderedDict()
        self._of: dict[str, OrderedDict[Place, None]] = {}
        self._gone = 0  # let go of since the last line in the log, and whose they were
        self._whose: Counter[str] = Counter()
        self._saying: asyncio.TimerHandle | None = None
        self._pause: asyncio.TimerHandle | None = None
        # Those that ended with something of it not taken yet: how much was taken at the last count, and when that was.
        self.ended: OrderedDict[Place, tuple[int, float]] = OrderedDict()
        self._looking: asyncio.TimerHandle | None = None
        self._closed = False

    def __len__(self) -> int:
        return len(self._all)

    def __contains__(self, place: object) -> bool:
        return place in self._all

    def came(self, address: str, port: int) -> Place:
        """A connection was taken in: its place. Where that is one too many, the oldest goes, of that address or of all."""
        # (What passes others on, a proxy, comes from one address for everybody: it is held to everybody's number alone.)
        place = Place(self, address, port, None if self._passes_on(address) else Limiter.counted_as(address))
        self._all[place] = None
        if place.of is not None:
            theirs = self._of.setdefault(place.of, OrderedDict())
            theirs[place] = None
            if len(theirs) > self.most_of_one:
                self._too_many(theirs, place.of)
        if len(self._all) > self.most:
            self._too_many(self._all)
        return place

    def left(self, place: Place) -> None:
        if place not in self._all:
            return
        del self._all[place]
        self.ended.pop(place, None)
        if place.of is not None:
            theirs = self._of[place.of]
            del theirs[place]
            if not theirs:
                del self._of[place.of]

    def keeps(self, place: Place) -> bool:
        """A connection is closed. Whether it keeps its place instead: where the system holds something of it that its caller has
        not taken yet, until that is taken, or nothing of it is any more. Not a connection of somebody signed in."""
        if place in self.ended:
            return True
        if place not in self._all or place.sock is None:
            return False
        over, taken = is_over(place.sock)
        if not over and not self._closed and self._looking is None:
            try:
                self._looking = asyncio.get_running_loop().call_later(LOOK_AT_ENDED_EVERY, self._look)
            except RuntimeError:  # (closed as Python collects it, in whatever thread that is: nobody would look)
                over = True
        if over or self._closed:
            self.left(place)
            return False
        self.ended[place] = (taken, time.monotonic())
        return True

    def _look(self) -> None:
        now = time.monotonic()
        for place, (before, since) in list(self.ended.items()):
            assert place.sock is not None
            over, taken = is_over(place.sock)
            if over:
                self._let_end(place)
            elif taken - before >= TAKEN_AT_LEAST:
                self.ended[place] = (taken, now)
            elif now - since >= STALLED_AFTER:
                place.let_go()
        self._looking = asyncio.get_running_loop().call_later(LOOK_AT_ENDED_EVERY, self._look) if self.ended else None

    def _let_end(self, place: Place) -> None:
        self.left(place)
        if place.sock is not None:
            place.sock.gone()

    def _too_many(self, places: OrderedDict[Place, None], of: str | None = None) -> None:
        # (One that has ended goes before every one that is still open: its caller had its answer, or does not take it.)
        place = next((each for each in self.ended if of is None or each.of == of), None)
        if place is not None and place.sock is not None and is_over(place.sock)[0]:
            self._let_end(place)
            return
        place = place or next((each for each in places if not each.busy), None)
        if place is None:
            return
        self._gone += 1
        whose = place.of or place.address[0]
        if whose in self._whose or len(self._whose) < WHOSE_KEPT:
            self._whose[whose] += 1
        if self._saying is None and self._pause is None:
            self._saying = asyncio.get_running_loop().call_later(SAID_AFTER, self._say)
        place.let_go()

    def _say(self) -> None:
        self._saying = None
        if self._gone:
            (whose, theirs), *_ = self._whose.most_common(1)
            log.warning(
                "%d connection%s on which nobody had signed in %s closed, the oldest first: qKVM holds %d of them at once, and %d from one "
                "address. Most of those closed came from %s (%d). A connection on which somebody is signed in is not cut off for that",
                self._gone, "" if self._gone == 1 else "s", "was" if self._gone == 1 else "were", self.most, self.most_of_one, whose, theirs,
            )  # fmt: skip
            self._gone = 0
            self._whose.clear()
            self._pause = asyncio.get_running_loop().call_later(SAID_EVERY, self._again)

    def _again(self) -> None:
        self._pause = None
        self._say()

    def close(self) -> None:
        """The web server ends. What it still answers is closed as it comes, and what has ended is not waited for."""
        self._closed = True
        for place in list(self.ended):
            self._let_end(place)
        for timer in (self._saying, self._pause, self._looking):
            if timer is not None:
                timer.cancel()
        self._saying = self._pause = self._looking = None


class Door:
    """One address and port the wall listens on, and the connections being taken in by it."""

    def __init__(self, sock: socket.socket, strangers: Strangers, protocol: Callable[[Place], asyncio.Protocol], tls: Mapping[str, Any], backlog: int) -> None:
        self._sock = sock
        self._family, self._address, self._backlog = sock.family, sock.getsockname(), backlog
        host, port = str(self._address[0]), int(self._address[1])
        self.at = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self.deaf: str | None = None  # why nobody can listen there just now
        self._strangers = strangers
        self._protocol = protocol
        self._tls = tls
        self._loop = asyncio.get_running_loop()
        self._coming: dict[asyncio.Task[None], Place] = {}  # taken in, their encryption not agreed on yet
        self._accepting: asyncio.Task[str] | None = None
        self._keeping: asyncio.Task[None] | None = None
        self._pause = 0.0  # before the next try to open it again, and when it was opened last
        self._opened = 0.0
        self._said: dict[str, float] = {}  # the lines in the log, and when each was written last

    def open(self) -> None:
        self._opened = time.monotonic()
        self._keeping = self._loop.create_task(self._keep_open())

    async def shut(self) -> None:
        """No connection is taken in from here on, and those whose encryption is not agreed on yet are dropped: nothing was
        asked on them. (The socket it was given stays its owner's to close as well.)"""
        ending = [task for task in (self._accepting, self._keeping) if task is not None]
        self._accepting = self._keeping = None
        for task in ending:
            task.cancel()  # (the taking in at once, not in a moment by way of what keeps it)
        for place in list(self._coming.values()):
            if not place.made:  # (else it may be answering already: the web server ends it as it ends every other)
                place.let_go()
        await asyncio.gather(*ending, *self._coming, return_exceptions=True)
        self._sock.close()

    async def _keep_open(self) -> None:
        """Takes in what comes, and where the listening ended, whatever ended it, opens it again."""
        why = ""
        while True:
            try:
                if why:
                    await self._open_again(why)
                why = await self._taking_in()
            except Exception as ex:  # (no memory for a task, say. Ended by it, the wall would run on and answer nobody.)
                self._say(logging.ERROR, "the listening on %s was interrupted", self.at, exc_info=True)
                why = "" if listens(self._sock) else f"{type(ex).__name__}: {ex}"
                await asyncio.sleep(AGAIN_AFTER)

    async def _taking_in(self) -> str:
        """Takes in what comes until the socket listens no more: why."""
        taking = self._accepting = self._loop.create_task(self._accept())
        try:
            while listens(self._sock) and not taking.done():
                await asyncio.wait({taking}, timeout=LOOK_EVERY)
        finally:
            taking.cancel()
        (ended,) = await asyncio.gather(taking, return_exceptions=True)
        return ended if isinstance(ended, str) else "its socket was closed"

    async def _open_again(self, why: str) -> None:
        told = self._say(logging.ERROR, "qKVM does not listen on %s any more (%s): it is opened again", self.at, why)
        self.deaf = why
        ended = time.monotonic()
        # (One that ends again soon after it was opened is opened less and less often as well.)
        self._pause = 0.0 if ended - self._opened > PAUSE_MOST else self._longer()
        while True:
            await asyncio.sleep(self._pause)
            with suppress(OSError):
                self._sock.close()
            try:
                self._sock = bound(self._family, self._address)
                listen(self._sock, self._backlog)
            except Exception as ex:
                self.deaf = getattr(ex, "strerror", None) or str(ex) or type(ex).__name__
                self._pause = self._longer()
                told = self._say(logging.ERROR, "qKVM cannot listen on %s (%s): it is tried again, less and less often, up to once in %d s", self.at, self.deaf, PAUSE_MOST) or told
                continue
            self.deaf = None
            self._opened = time.monotonic()
            log.log(logging.WARNING if told else logging.DEBUG, "qKVM listens on %s again, after %.0f s", self.at, self._opened - ended)
            return

    def _say(self, level: int, line: str, *words: Any, **how: Any) -> bool:
        """A line in the log, unless it had this one a short while ago: what goes wrong here may do so every second for days,
        and the log is kept to a size. Whether it is in it."""
        now = time.monotonic()
        lately = now - self._said.get(line, -SAID_EVERY) < SAID_EVERY
        if not lately:
            self._said[line] = now
        log.log(logging.DEBUG if lately else level, line, *words, **how)
        return not lately

    def _longer(self) -> float:
        return min(PAUSE_MOST, max(AGAIN_AFTER, self._pause * 2))

    async def _accept(self) -> str:
        """Takes in one connection after the other. It ends only where its socket is of no use any more: why."""
        odd = 0
        while True:
            try:
                conn, address = await self._loop.sock_accept(self._sock)
                self._take_in(conn, address)
                odd = 0
            except Exception as ex:  # (whatever it is: ended by it, the wall would run on and answer nobody)
                number, of_windows = (ex.errno, getattr(ex, "winerror", None)) if isinstance(ex, OSError) else (None, None)
                if number in _GONE or of_windows in _GONE_ON_WINDOWS:
                    pass  # that caller's doing, and its own end: the next, at once
                elif number in _NONE_LEFT or of_windows in _NONE_LEFT_ON_WINDOWS or isinstance(ex, MemoryError):
                    self._say(logging.WARNING, "no connection can be taken in on %s: the system allows no more open files, or has no memory for one (%s). It is tried again every second", self.at, ex)
                    await asyncio.sleep(AGAIN_AFTER)
                else:
                    why = f"{type(ex).__name__}: {ex}"
                    # (Where a system does not say of a socket whether it listens, its refusal does: see `listens`.)
                    if not listens(self._sock) or (number == errno.EINVAL and sys.platform != "win32"):
                        return why if self._sock.fileno() != -1 else "its socket was closed"
                    # One that listens is not closed, however often this comes: each time it is only waited a second longer.
                    odd = min(ODD_MOST, odd + 1)
                    self._say(logging.WARNING, "a connection could not be taken in on %s (%s)", self.at, why)
                    await asyncio.sleep(odd * AGAIN_AFTER)
            # One at a time, and then everything else that is ready has its turn: those taken in before go on with their
            # encryption, and are not the oldest that wait only because so many came at once.
            await asyncio.sleep(0)

    def _take_in(self, taken: socket.socket, address: Any) -> None:
        if not address:  # (as macOS says of one that was reset before it was taken in: its caller is gone)
            taken.close()
            return
        # (Taken over from here on, before Python has begun to use it.)
        conn = Taken(taken.family, taken.type, taken.proto, fileno=taken.detach())
        conn.setblocking(False)
        hands_over(conn, WAITS_AT_MOST)
        place = conn.place = self._strangers.came(str(address[0]), int(address[1]))
        place.sock = conn
        task = self._loop.create_task(self._connect(conn, place))
        self._coming[task] = place

        def end() -> None:
            task.cancel()

        def ended(_: asyncio.Task[None]) -> None:
            del self._coming[task]
            if not place.made:  # (also where the task had not begun)
                conn.close()
            elif task.cancelled():
                # Let go of in the very moment its encryption was agreed on: Python then closed it, which waits for its caller.
                place.let_go()

        place.ends_by(end)
        task.add_done_callback(ended)

    async def _connect(self, conn: socket.socket, place: Place) -> None:
        try:
            # (The web server's connection tells the place that it is one now, and later that it ended: see `made`, `lost`.)
            await self._loop.connect_accepted_socket(lambda: self._protocol(place), conn, **self._tls)
            if not place.made:  # (an HTTP that is not the wall's own, which says neither: it is held to no number)
                place.made = True
                place.known()
        except BaseException as ex:
            # It hung up, said nothing in time, or what it said was no encryption: as many as like to. Or it was let go of.
            if not isinstance(ex, (OSError, EOFError, asyncio.CancelledError)):
                log.debug("a connection was not taken in", exc_info=True)
            without_traces(ex)
            if not isinstance(ex, Exception):
                raise


def without_traces(failed: BaseException | None) -> None:
    """What failed on a connection, dealt with, no longer holds what was under way. By its trace it does, with all that was set
    aside for the connection, and that often holds what failed: such a ring stays until Python looks for them (Place.ended)."""
    while failed is not None:
        failed.__traceback__, failed = None, failed.__context__


def is_over(sock: socket.socket) -> tuple[bool, int]:
    """Asked as a connection is closed, and after that: whether its caller has all that was sent on it, or is gone; and a number
    that grows by every byte it takes. The first time, where something is left, this says to the caller that nothing more comes."""
    try:
        over, taken = _asked(sock)
        if not over:
            sock.shutdown(socket.SHUT_RDWR)  # (as closing it would: what is sent already still goes out)
            over, taken = _asked(sock)
        return over, taken
    except OSError:
        return True, 0


def said_by_windows(info: bytes) -> tuple[bool, int]:
    """What `is_over` wants to know, out of Windows' answer: State, BytesInFlight and BytesOut of TCP_INFO_v0 (its mstcpip.h).
    What was sent again is counted in the last one too, and is left there: a few KB in the favour of a caller who is gone."""
    state, on_its_way, sent = struct.unpack_from("<I24xI16xQ", info)
    # Closed, or our end is acknowledged, and so all that came before it (FIN_WAIT_2, TIME_WAIT).
    return state in (0, 6, 10), sent - on_its_way


if sys.platform == "win32":

    @functools.cache
    def _ioctl() -> Any:
        import ctypes

        asks, p, n = ctypes.WinDLL("ws2_32").WSAIoctl, ctypes.c_void_p, ctypes.c_ulong
        asks.argtypes = [ctypes.c_size_t, n, p, n, p, n, p, p, p]
        return asks

    def _asked(sock: socket.socket) -> tuple[bool, int]:
        """By Windows' TCP_INFO (SIO_TCP_INFO, since Windows 10 1703). Before that nothing says it: no, and nothing taken."""
        import ctypes

        if sock.fileno() == -1:
            return True, 0
        version, said, length = ctypes.c_ulong(0), ctypes.create_string_buffer(256), ctypes.c_ulong()
        if _ioctl()(sock.fileno(), 0xD8000027, ctypes.byref(version), 4, said, len(said), ctypes.byref(length), None, None):
            return False, 0
        return said_by_windows(said.raw)

elif sys.platform == "linux":

    def _asked(sock: socket.socket) -> tuple[bool, int]:
        state = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
        left: int = struct.unpack("i", fcntl.ioctl(sock, termios.TIOCOUTQ, bytes(4)))[0]
        if state in (4, 9, 11):  # FIN_WAIT_1, LAST_ACK, CLOSING: our end is one of them until it is acknowledged
            left -= 1
        # FIN_WAIT_2, TIME_WAIT, closed (where it was reset the number stays as it was)
        return left <= 0 or state in (5, 6, 7), -left

else:

    def _asked(sock: socket.socket) -> tuple[bool, int]:
        """(Not asked of this system: such a connection is given STALLED_AFTER.)"""
        return sock.fileno() == -1, 0


def keeps_nothing(sock: socket.socket | None) -> None:
    """Closed from here on, this connection ends by a reset, and the system forgets what its caller has not taken yet. Else it
    keeps that and offers it for minutes more, up to some MB a connection, in no number of qKVM's: callers who asked for a
    large file and took nothing of it had the system end qKVM for its memory though it held 300 of them."""
    with suppress(OSError):  # (it is gone already)
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _AT_ONCE)


def hands_over(sock: socket.socket | None, most: int) -> None:
    """At most so much of what is sent on it waits with the system, and the rest with qKVM, which counts it. 0: as it comes."""
    if sys.platform == "linux" and sock is not None:
        with suppress(OSError):  # (it is gone already)
            sock.setsockopt(socket.IPPROTO_TCP, 25, most)  # TCP_NOTSENT_LOWAT, which not every Python has a name for


def listen(sock: socket.socket, backlog: int) -> None:
    sock.listen(backlog)
    sock.setblocking(False)


def listens(sock: socket.socket) -> bool:
    """Whether the system still listens by this socket. Not every system says so of one (macOS does not): there it does for as
    long as it is a socket at all."""
    if sock.fileno() == -1:
        return False
    try:
        return bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
    except OSError as ex:
        return ex.errno not in _NO_SOCKET and getattr(ex, "winerror", None) != 10038


# The place of the connection the request under way came on (set by the guard): for what is counted in the middle of one.
came_by: ContextVar[Place | None] = ContextVar("came_by", default=None)


def busy() -> None:
    """From here to its answer the request under way is not cut off for others that come (Place.busy)."""
    if (place := came_by.get()) is not None:
        place.busy = True


def place_of(state: Mapping[str, Any] | None) -> Place | None:
    """A connection's place, from its app_state or a request's scope["state"]. None: it did not come by a door of ours."""
    return state.get(PLACE) if state else None


def nobodys(connection: Any) -> bool:
    """Whether nobody has signed in on this connection of the web server's: it is counted."""
    place = place_of(connection.app_state)
    return place is not None and place.counted


_NOBODY = asyncio.Protocol()  # for a transport whose connection ended


def made(connection: Any, transport: asyncio.Transport) -> None:
    """A connection is one of the web server's now (its HTTP, or the WebSocket it became): how it is ended from here on, and
    whose it is, which Python asks the system for only now, when the caller may be gone already."""
    place = place_of(connection.app_state)
    if place is not None:
        place.made = True
        place.ends_by(transport.abort)  # (never close: that waits for what is left to be taken)
        if place.counted:
            place.transport = transport
            transport.set_write_buffer_limits(WAITS_AT_MOST)
        if connection.client is None:
            connection.client = place.address


def lost(connection: Any, why: BaseException | None) -> None:
    """It ended. `why`: what Python says it failed by, if it did."""
    without_traces(why)
    # Python on Windows lets go of nothing here: the connection and its transport held each other (see Place.ended). Over HTTPS
    # there may be nothing left to tell, and it then has no such name.
    with suppress(AttributeError):
        connection.transport.set_protocol(_NOBODY)
    place = place_of(connection.app_state)
    if place is not None:
        place.ended()


def dropped(connection: Any) -> None:
    """Ended here and now, whatever of an answer is still on its way."""
    place = place_of(connection.app_state)
    if place is not None:
        place.let_go()
    else:
        connection.transport.abort()


def reads_keep_nothing(loop: Any) -> None:
    """On Windows, where a connection fails while something is sent on it, the read that waits on it fails too, and Python tells of
    the first of the two alone. The second error is told to nobody, and it holds itself: by its trace what asked for the read,
    and by that the read and the error, with all that was set aside for the connection. Anybody who asked for a page and hung up
    before the answer was out left 300 KB there over HTTPS. So a read of ours that failed loses its trace, once Python has
    dealt with it. (What was sent and failed second is not asked for its error, and holds nothing. By a name Python promises
    nothing of: where a later one has it no more, the tests on Windows are red.)"""
    proactor = getattr(loop, "_proactor", None)
    reads = getattr(proactor, "recv_into", None)
    if proactor is None or reads is None:
        return

    def ended(reading: asyncio.Future[Any]) -> None:
        failed = None if reading.cancelled() else reading.exception()
        if failed is not None:
            loop.call_soon(without_traces, failed)  # (after Python's own, which is told right after this)

    def recv_into(*what: Any, **how: Any) -> asyncio.Future[Any]:
        reading: asyncio.Future[Any] = reads(*what, **how)
        if what and isinstance(what[0], Taken):
            reading.add_done_callback(ended)
        return reading

    proactor.recv_into = recv_into


def _not_what_the_door_knows(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """What the event loop says goes to the log as before, but for one thing on Windows: a connection that could not be taken
    in is said there once more, by a task of Python's own that nobody asks, as an error with its traceback. The door was told
    the same and has dealt with it (and a health check that hangs up at once would fill the log with it)."""
    found = context.get("exception")
    if isinstance(found, OSError):
        last = found.__traceback__
        while last is not None and last.tb_next is not None:
            last = last.tb_next
        if last is not None and last.tb_frame.f_code.co_name in ("finish_accept", "accept_coro"):
            return
    loop.default_exception_handler(context)


class Server(uvicorn.Server):
    """The web server, with the wall's own doors in place of its listening: it starts the program and listens nowhere
    (its startup given no sockets), the doors take in what comes and hand each connection to its HTTP, and at its end the
    doors are shut first and it then ends as it always does.

    `files`: the open files allowed. `passes_on`: whether an address is one that passes others on (a proxy).
    """

    def __init__(self, config: uvicorn.Config, files: int | None = None, passes_on: Callable[[str], bool] = lambda address: False) -> None:
        self._program_started: bool | None = None
        self._listening = False
        self._doors: list[Door] = []
        self.strangers = Strangers(most(files), passes_on)
        super().__init__(config)
        self._lacks = [name for name in ("startup", "shutdown") if not hasattr(uvicorn.Server, name)]
        if self._program_started is None:  # (it says so some other way)
            self._lacks.append("started")
        if not hasattr(self, "server_state"):
            self._lacks.append("server_state")
        if self._lacks:
            self._listening = True  # (it listens by itself, and says it as it does)
            self._say_what_it_lacks()

    def _say_what_it_lacks(self) -> None:
        log.warning(
            "connections on which nobody has signed in are not held to %d at once: uvicorn %s has not got %s, which that uses",
            self.strangers.most, uvicorn.__version__, ", ".join(self._lacks),
        )  # fmt: skip

    # Started once it listens, and not between the program's start and that.
    @property
    def started(self) -> bool:
        return self._program_started is not False and self._listening

    @started.setter
    def started(self, value: bool) -> None:
        self._program_started = value

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        if not self._lacks:
            for name in USES_LATER:
                try:
                    attrgetter(name)(self)
                except AttributeError:
                    self._lacks.append(name)
            if self._lacks:
                self._say_what_it_lacks()
        if self._lacks or not sockets:
            self._listening = True
            await super().startup(sockets=sockets)
            return
        await super().startup(sockets=[])
        loop, config, program = asyncio.get_running_loop(), self.config, self.lifespan.state
        tls: dict[str, Any] = {"ssl": config.ssl, "ssl_handshake_timeout": HANDSHAKE_WITHIN} if config.ssl else {}

        def protocol(place: Place) -> asyncio.Protocol:
            made_so: Any = config.http_protocol_class
            connection: asyncio.Protocol = made_so(config=config, server_state=self.server_state, app_state={**program, PLACE: place}, _loop=loop)
            return connection

        for sock in sockets:
            listen(sock, config.backlog)
        self._doors = [Door(sock, self.strangers, protocol, tls, config.backlog) for sock in sockets]
        loop.set_exception_handler(_not_what_the_door_knows)
        reads_keep_nothing(loop)
        for door in self._doors:
            door.open()
        self._listening = True

    def deaf(self) -> list[str]:
        """Where it was to listen and cannot just now, and why: for the settings page."""
        return [f"{door.at} ({door.deaf})" for door in self._doors if door.deaf is not None]

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        await asyncio.gather(*(door.shut() for door in self._doors))
        self._doors = []
        self.strangers.close()
        await super().shutdown(sockets=sockets)


def passes_on(trusted: Iterable[Any]) -> Callable[[str], bool]:
    """Whether an address stands for others behind it: this computer itself, where a proxy on it connects from, and the
    proxies named with --trusted-proxy."""
    networks = tuple(trusted)

    def asked(address: str) -> bool:
        try:
            found = ip_address(address.split("%", 1)[0])
        except ValueError:
            return False
        found = getattr(found, "ipv4_mapped", None) or found
        return found.is_loopback or any(found in network for network in networks)

    return asked
