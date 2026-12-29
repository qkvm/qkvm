"""What the wall said last leaves its socket before the socket is closed, and the socket is closed.

Windows' event loop sends one datagram a turn. Where some still waited as a connection's socket was closed, it threw them away
and never said that the socket was closed. Seen as a tile closed while its pointer dragged something, on a busy Windows
computer: the letting go of the mouse button was among them, and a JetKVM keeps a button down for good; the JetKVM heard of
the end only as its own wait ran out, some 27 seconds later; and the wall kept the socket, and a close that never ended.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import jetkvm
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.test_a_jetkvm_over_hidrpc import fast, the_wall  # noqa: F401  (`fast` is a fixture of every test here)

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own event loop, which sends one datagram a turn")


async def until(happened: Any, within: float) -> bool:
    give_up = time.monotonic() + within
    while not happened() and time.monotonic() < give_up:
        await asyncio.sleep(0.01)
    return bool(happened())


@windows
@pytest.mark.parametrize("ends", ["the tile closes", "made anew", "its video stops"])
def test_a_button_held_as_the_connection_ends_is_let_go_of_whatever_waits_before_it(monkeypatch: pytest.MonkeyPatch, ends: str) -> None:
    # (Sixty datagrams before the letting go, as many as had piled up in the runs that showed it; and no time for them to leave
    # but what the wall gives them, as where its loop stood still in the moment it waits for the JetKVM to let go.)
    monkeypatch.setattr(jetkvm, "LET_GO_SETTLE", 0)
    real = jetkvm.JetKvmDevice._send_let_go
    piled: list[int] = []

    def after_sixty(self: Any, session: Any, keyboard: bool = True) -> Any:
        if not piled:
            piled.append(60)
            chosen = session.pc.sctp.transport.transport._connection._nominated[1]
            for _ in range(60):
                chosen.protocol.transport.sendto(b"\x00" * 60, chosen.remote_addr)
        return real(self, session, keyboard)

    monkeypatch.setattr(jetkvm.JetKvmDevice, "_send_let_go", after_sixty)
    jet = FakeJetKvm(JetState(width=640, height=360)).start()

    async def run() -> None:
        wall = the_wall(jet)
        try:
            held: Any = await wall.input_ready()
            its = jet._app.state.current["pc"]
            sockets = [each.transport for each in jetkvm._sockets(held.pc)] if hasattr(jetkvm, "_sockets") else [held.pc.sctp.transport.transport._connection._nominated[1].protocol.transport]
            wall.say("keyboardReport", {"modifier": 0, "keys": [4]}, on=held)
            wall.say("absMouseReport", {"x": 100, "y": 200, "buttons": 1}, on=held)
            assert await until(lambda: jet.state.buttons == 1 and jet.state.down == [4], 10), "never pressed"
            if ends == "the tile closes":
                await wall.close()
            elif ends == "made anew":
                wall._make_anew(held, "a test")
            else:
                monkeypatch.setattr(jetkvm, "FRAME_STALE", 1.0)  # (from now on: a busy computer may show none for a second before)
                jet.state.pictures_left = 0
            assert await until(held.done.is_set, 20) and piled, "the connection never ended"
            assert await until(lambda: jet.state.buttons == 0 and jet.state.down == [], 5), "the button stayed down"
            assert await until(lambda: its.sctp.state == "closed" or its.connectionState == "closed", 5), "the JetKVM never heard of the end"
            assert await until(lambda: not jetkvm._CLOSING, 5), "the close never came to its end"
            assert [each for each in sockets if each._sock is not None] == [], "a socket stayed open"
        finally:
            await wall.close()

    try:
        asyncio.run(run())
    finally:
        jet.stop()


class Line:
    """A datagram transport as Windows' event loop has them: one datagram a turn (`a_turn`, 0 where the system says nothing is
    sent), and a close with some waiting that throws them away and never says that it is closed."""

    def __init__(self, waiting: int, a_turn: int = 1) -> None:
        self.waiting, self.a_turn, self.sent = waiting, a_turn, 0
        self.closed = asyncio.Event()
        self.threw_away: int | None = None
        self._send()

    def _send(self) -> None:
        if self.threw_away is None and self.waiting:
            self.waiting -= self.a_turn
            self.sent += self.a_turn
            asyncio.get_running_loop().call_soon(self._send) if self.a_turn else None

    def get_write_buffer_size(self) -> int:
        return self.waiting

    def close(self) -> None:
        if self.threw_away is None:
            self.threw_away = self.waiting
            if not self.waiting:
                self.closed.set()

    def abort(self) -> None:
        self.threw_away = self.waiting
        self.closed.set()


class Sock:
    def __init__(self, line: Line) -> None:
        self.transport = line

    async def close(self) -> None:
        self.transport.close()
        await self.transport.closed.wait()


def over(*socks: Sock) -> Any:
    """A video connection over these sockets, held the way the libraries hold them."""
    way = SimpleNamespace(transport=SimpleNamespace(_connection=SimpleNamespace(_protocols=list(socks))))
    return SimpleNamespace(getTransceivers=lambda: [SimpleNamespace(receiver=SimpleNamespace(transport=way))], sctp=SimpleNamespace(transport=way))


def test_a_socket_is_closed_once_all_that_waits_has_left_and_at_once_where_nothing_does() -> None:
    async def run() -> None:
        quiet, busy = Sock(Line(0)), Sock(Line(250))
        jetkvm._leave_first(over(quiet, busy))
        with pytest.raises(StopIteration):  # (done without giving the loop a single turn)
            quiet.close().send(None)
        await asyncio.wait_for(busy.close(), 10)
        assert (busy.transport.sent, busy.transport.threw_away) == (250, 0)

    asyncio.run(run())


def test_a_socket_the_system_never_sends_on_is_closed_all_the_same_a_second_later(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        stuck = Sock(Line(3, a_turn=0))
        jetkvm._leave_first(over(stuck))
        began = time.monotonic()
        await asyncio.wait_for(stuck.close(), 10)
        assert time.monotonic() - began >= jetkvm.SOCKET_EMPTY_WITHIN - 0.1 and stuck.transport.threw_away == 3

    asyncio.run(run())


def test_nor_does_a_loop_whose_every_turn_is_slow_wait_a_hundred_of_them_for_it(monkeypatch: pytest.MonkeyPatch) -> None:
    # (Counted, not timed: a computer that stands still meanwhile has fewer turns, not more.)
    monkeypatch.setattr(jetkvm, "SOCKET_EMPTY_WITHIN", 0.2)
    turns = 0

    async def slow() -> None:
        nonlocal turns
        while True:
            turns += 1
            time.sleep(0.05)  # noqa: ASYNC251  (it holds the loop on purpose)
            await asyncio.sleep(0)

    async def run() -> None:
        stuck = Sock(Line(3, a_turn=0))
        jetkvm._leave_first(over(stuck))
        beside = asyncio.create_task(slow())
        try:
            await stuck.close()
        finally:
            beside.cancel()
        assert stuck.transport.threw_away == 3

    asyncio.run(run())
    assert turns < 50, turns  # (three times 0.2 s are some twelve of them)


@pytest.mark.parametrize("gone", ["its sockets' names", "what waits in one"])
def test_a_library_that_holds_its_sockets_otherwise_costs_no_connection(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, gone: str) -> None:
    # Another version of aioice, or another event loop, may not have the names that are used: said once in the log, and the
    # connection is made, used and closed as before 0.6.1. (Without that every JetKVM's tile was "The video connection to the
    # JetKVM failed". Found in the review of 0.6.1.)
    def otherwise(_: Any) -> Any:
        raise AttributeError("'Connection' object has no attribute '_protocols'")

    monkeypatch.setattr(jetkvm, "_sockets" if gone == "its sockets' names" else "_waits", otherwise)
    monkeypatch.setattr(jetkvm, "_HELD_OTHERWISE", [])
    caplog.set_level(logging.WARNING, logger="qkvm")
    jet = FakeJetKvm(JetState(width=640, height=360)).start()

    async def run() -> None:
        for _ in range(2):
            wall = the_wall(jet)
            try:
                held: Any = await wall.input_ready()
                sockets = [each.transport for each in held.pc.sctp.transport.transport._connection._protocols]
                wall.say("keyboardReport", {"modifier": 0, "keys": [4]}, on=held)
                assert await until(lambda: jet.state.down == [4], 10), "never pressed"
                await wall.close()
                if sys.platform == "win32":
                    continue  # (closed with something waiting, a socket may stay open there: what the waiting is for)
                assert await until(lambda: jet.state.down == [], 5), "the key stayed down"
                assert await until(lambda: not jetkvm._CLOSING, 5), "the close never came to its end"
                assert sockets and [each for each in sockets if each._sock is not None] == [], "a socket stayed open"
            finally:
                await wall.close()

    try:
        asyncio.run(run())
    finally:
        jet.stop()
    said = [record.getMessage() for record in caplog.records if "aioice" in record.getMessage()]
    assert len(said) == 1 and "AttributeError" in said[0], said


def test_every_socket_of_a_real_connection_is_among_them() -> None:
    # (Held by names of the libraries' own: a version of theirs with others is to be seen here.)
    jet = FakeJetKvm(JetState(width=640, height=360)).start()

    async def run() -> None:
        wall = the_wall(jet)
        try:
            held: Any = await wall.input_ready()
            sockets = jetkvm._sockets(held.pc)
            chosen = held.pc.sctp.transport.transport._connection._nominated[1].protocol
            assert chosen in sockets and all(each.transport.get_write_buffer_size() >= 0 and "close" in vars(each) for each in sockets)
            await wall.close()
            assert not jetkvm._CLOSING and all(each.transport._sock is None for each in sockets)
        finally:
            await wall.close()

    try:
        asyncio.run(run())
    finally:
        jet.stop()
