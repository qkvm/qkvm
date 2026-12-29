"""On Windows, a connection that the other end reset as it was being closed is no ERROR in the log (the Windows soak of 0.4.0).

Windows' event loop closes a connection with a shutdown() of its socket first, in its connection-lost callback, and that
raises WinError 10054 where a browser or a device had reset the connection already: the loop logged "Exception in callback
_ProactorBasePipeTransport._call_connection_lost()" with a traceback, three times an hour, about nothing the program did or
could do. The wall's process lets exactly that case pass; every other error the loop meets is logged as before.

Python 3.14.11 on lets that error pass in the loop itself (gh-160429): the callback logs nothing for it, and the wall
has nothing to quiet; every other error is still logged. Both kinds of loop are tried on every Windows Python.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import struct
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import __main__ as starter
from qkvm import doors

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own event loop, which closes a connection with a shutdown() first")


@contextlib.contextmanager
def a_reset_connection() -> Iterator[socket.socket]:
    """A connected socket whose other end reset the connection: what it is asked raises WinError 10054, from Windows itself."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    reset = socket.create_connection(listener.getsockname())
    peer, _ = listener.accept()
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # (closed so, a connection is reset)
    peer.close()
    listener.close()
    time.sleep(0.2)
    with reset:
        with pytest.raises(ConnectionResetError) as said:
            reset.recv(1)
        assert said.value.winerror == 10054
        yield reset


class Failing(asyncio.Protocol):
    """A protocol whose own connection_lost() fails: an error of the program's, which the loop logs."""

    def connection_lost(self, exc: Exception | None) -> None:
        raise RuntimeError("the program's own error in connection_lost")


def closed(shutdown: Callable[[int], Any], protocol: type[asyncio.Protocol] = asyncio.Protocol) -> None:
    """A connection of the event loop's own, closed as the program closes one, its socket's shutdown() being `shutdown`: a
    function of Windows' (no frame of Python's), as a socket's own is. `protocol`: the program's side of it."""

    async def run() -> None:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        sock = Sock(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(listener.getsockname())
        sock.shutdown = shutdown  # type: ignore[method-assign]
        peer, _ = listener.accept()
        try:
            transport, _ = await asyncio.get_running_loop().create_connection(protocol, sock=sock)
            transport.close()
            await asyncio.sleep(0.2)  # (its connection-lost callback runs in a turn of the loop of its own)
        finally:
            peer.close()
            sock.close()

    asyncio.run(run())


class Sock(socket.socket):
    """A socket whose shutdown() may be another function."""


def an_error_elsewhere(fails: Callable[[int], Any]) -> None:
    """The same error, raised in a callback of the loop's that is not its closing of a connection."""

    async def run() -> None:
        asyncio.get_running_loop().call_soon(fails, 1)
        await asyncio.sleep(0.1)

    asyncio.run(run())


def lets_resets_pass(callback: Any) -> bool:
    """Whether the loop's own connection-lost callback lets a ConnectionError of its socket's shutdown() pass itself, as
    Python 3.14.11 on does (gh-160429): its code names that error. (Not by what is logged: a reset this test failed to make
    must not pass for such a Python.)"""
    return "ConnectionError" in callback.__code__.co_names


def as_3_14_11_call_connection_lost(self: Any, exc: Exception | None) -> None:
    """The loop's connection-lost callback as Python 3.14.11 has it (gh-160429): a ConnectionError of the socket's
    shutdown() is let pass, the other end having reset the connection already."""
    if self._called_connection_lost:
        return
    try:
        self._protocol.connection_lost(exc)
    finally:
        if hasattr(self._sock, "shutdown") and self._sock.fileno() != -1:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except ConnectionError:
                pass
        self._sock.close()
        self._sock = None
        server = self._server
        if server is not None:
            server._detach(self)
            self._server = None
        self._called_connection_lost = True


def errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    found = [f"{record.getMessage()} {record.exc_info[1]!r} {record.exc_info[1].__context__!r}" for record in caplog.records if record.name == "asyncio" and record.levelno >= logging.ERROR and record.exc_info and record.exc_info[1]]
    caplog.clear()
    return found


@pytest.mark.parametrize("loop", ["of this Python", "as from 3.14.11"])
def test_a_reset_as_a_connection_closes_is_no_error_in_the_wall_and_every_other_error_still_is(loop: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    from asyncio import base_events, proactor_events

    # (What the wall's process sets is set for this test alone: the loop's own handler is put back after it.)
    monkeypatch.setattr(proactor_events.BaseProactorEventLoop, "default_exception_handler", base_events.BaseEventLoop.default_exception_handler, raising=False)
    if loop == "as from 3.14.11":
        monkeypatch.setattr(proactor_events._ProactorBasePipeTransport, "_call_connection_lost", as_3_14_11_call_connection_lost)
    passes = lets_resets_pass(proactor_events._ProactorBasePipeTransport._call_connection_lost)
    caplog.set_level(logging.ERROR, logger="asyncio")
    gone = socket.socket()
    gone.close()
    with a_reset_connection() as reset:
        closed(reset.recv)
        said = errors(caplog)
        if passes:
            assert said == [], said  # (the loop lets it pass itself: there is nothing for the wall to quiet)
        else:
            assert len(said) == 1 and "_call_connection_lost" in said[0] and "ConnectionResetError(10054" in said[0], said  # (as it comes: the soak's line)

        # As the wall's process starts (the starter's child), the program proper stood in for.
        import qkvm.cli

        ran: list[Any] = []
        monkeypatch.setenv(starter.CHILD, "1")
        monkeypatch.setattr(sys, "argv", ["qkvm", "--data-dir", str(tmp_path)])
        monkeypatch.setattr(qkvm.cli, "main", lambda *given, **said: ran.append(given) or 0)
        assert starter.main() == 0 and ran

        closed(reset.recv)
        assert errors(caplog) == []
        # Anything else is said as before: another error of the same callback, the same error from anywhere else.
        closed(gone.recv)  # (WinError 10038: not a socket)
        said = errors(caplog)
        assert len(said) == 1 and "_call_connection_lost" in said[0] and "10038" in said[0], said
        an_error_elsewhere(reset.recv)
        said = errors(caplog)
        assert len(said) == 1 and "ConnectionResetError(10054" in said[0] and "_call_connection_lost" not in said[0], said
        # (The review of this round, L1.) An error of the program's own connection_lost(), which the shutdown's 10054 in the
        # callback's finally then replaced (it is the 10054's __context__): logged, as ever.
        closed(reset.recv, Failing)
        said = errors(caplog)
        if passes:  # (the loop let the 10054 pass: the program's error is logged by itself)
            assert len(said) == 1 and "the program's own error" in said[0] and "10054" not in said[0], said
        else:
            assert len(said) == 1 and "ConnectionResetError(10054" in said[0] and "the program's own error" in said[0], said


class Counting:
    """A server of the loop's, for what it is told of its connections."""

    def __init__(self) -> None:
        self.has = 0

    def _attach(self, *_: object) -> None:
        self.has += 1

    def _detach(self, *_: object) -> None:
        self.has -= 1


def closed_by_the_wall(whose: str, protocol: type[asyncio.Protocol] = asyncio.Protocol) -> tuple[doors.Taken, doors.Place, int, int]:
    """A connection as the wall's door takes one in (doors.Taken), closed by the wall. What is left of it: the socket, its
    place, how many are still in the door's number, and how many the loop's server still has."""

    async def run() -> tuple[doors.Taken, doors.Place, int, int]:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            caller = socket.create_connection(listener.getsockname())
            came, address = listener.accept()
        conn = doors.Taken(came.family, came.type, came.proto, fileno=came.detach())
        conn.setblocking(False)
        strangers, server = doors.Strangers(3, lambda _: False), Counting()
        place = conn.place = strangers.came(address[0], address[1])
        place.sock = conn
        if whose == "of somebody signed in":
            place.known()
            assert not place.counted
        elif whose == "that has no place any more":
            strangers.left(place)
            conn.place = place.sock = None
        loop: Any = asyncio.get_running_loop()
        transport = loop._make_socket_transport(conn, protocol(), server=server)
        await asyncio.sleep(0.1)
        assert server.has == 1 and conn.fileno() != -1
        transport.close()
        await asyncio.sleep(0.2)
        caller.close()
        strangers.close()
        return conn, place, len(strangers), server.has

    return asyncio.run(run())


@pytest.mark.parametrize("loop", ["of this Python", "as from 3.14.11"])
@pytest.mark.parametrize("whose", ["of somebody signed in", "that has no place any more", "of nobody signed in"])
def test_a_connection_of_the_walls_door_that_is_reset_as_it_closes_is_closed_and_no_error(whose: str, loop: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """The door's connections have a shutdown() of the wall's own: the error comes from there, and not from the loop's callback,
    by which the wall's process knows the line it lets pass. It was in the log for every connection of somebody signed in that
    a browser reset as it closed, and the connection was left as it was, neither closed nor given back."""
    from asyncio import base_events, proactor_events

    monkeypatch.setattr(proactor_events.BaseProactorEventLoop, "default_exception_handler", base_events.BaseEventLoop.default_exception_handler, raising=False)
    if loop == "as from 3.14.11":
        monkeypatch.setattr(proactor_events._ProactorBasePipeTransport, "_call_connection_lost", as_3_14_11_call_connection_lost)
    starter.quiet_resets()  # (as the wall's process has it)
    caplog.set_level(logging.ERROR, logger="asyncio")
    with a_reset_connection() as reset:
        # (What a socket's own shutdown() is, a function of Windows': the door's connections call it as every socket's.)
        monkeypatch.setattr(socket.socket, "shutdown", reset.recv, raising=False)
        conn, place, counted, has = closed_by_the_wall(whose)
        assert errors(caplog) == []
        assert conn.fileno() == -1 and conn.place is None and place.sock is None
        assert (counted, has) == (0, 0)
        # An error of the program's own connection_lost() is said as before, and the connection is closed all the same.
        conn, place, counted, has = closed_by_the_wall(whose, Failing)
        said = errors(caplog)
        assert len(said) == 1 and "the program's own error" in said[0] and "10054" not in said[0], said
        assert conn.fileno() == -1 and place.sock is None and (counted, has) == (0, 0)
