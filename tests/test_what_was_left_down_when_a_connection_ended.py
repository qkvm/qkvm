"""A key or a mouse button that was down as the connection to its machine ended (0.6.0), over RFB: a VNC server, a PC with
Intel AMT, a Proxmox console.

A key let go of between two connections was told to nobody, and one let go of as the line died went into a connection that
was gone already, which no write says. Servers differ in what they let go of by themselves as a viewer leaves (some of
nothing): the key stayed down on the machine until somebody pressed it again. The next connection, whatever it is opened
for, takes it over: it lets go of what nobody holds any more, leaves alone what somebody still holds, and never puts anything
down by itself. Where qKVM ends a connection itself, it lets go of everything on it first.

Against the stand-ins, which let go of nothing by themselves and keep every key and pointer event over all their
connections (`VncState.events`, `VncState.still_down`).
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import logging
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import amt, kvm, live, proxmox, rfb, update, vault, vncdevice
from qkvm.kvm import REJECTED, DeviceSpec, KvmError
from qkvm.openbmc import OpenBmcScreen
from qkvm.vncdevice import VncDevice
from tests.fake_amt import FakeAmt
from tests.fake_kvm import make_device_certificate
from tests.fake_proxmox import SECRET, TOKEN_ID, FakeProxmox
from tests.fake_vnc import FakeVnc, VncState
from tests.test_live import Wall
from tests.test_live_letting_go import Owed
from tests.test_proxmox import two_guests
from tests.test_what_a_tile_keeps_of_its_kvms_inputs import a_manager
from tests.test_wall import wait_until

CTRL, SHIFT, KEY_C, KEY_L, KEY_S, ENTER, KEYPAD_1 = 0xE0, 0xE1, 0x06, 0x0F, 0x16, 0x28, 0x59  # (as a live line names them: USB HID usages)
XK_CTRL, XK_SHIFT, XK_C, XK_L, XK_S, XK_ENTER, XK_KP_1 = 0xFFE3, 0xFFE1, 0x63, 0x6C, 0x73, 0xFF0D, 0xFFB1  # (as RFB's key events carry them: X11 keysyms)
MIDDLE = live.FARTHEST // 2
# (A line is opened and held by a `Viewer` for as long as a test wants it, not in a `with`: as in test_live.py.)
pytestmark = pytest.mark.filterwarnings(r"ignore:connect\(\) must be used as a context manager:DeprecationWarning")


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 20)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 10)
    monkeypatch.setattr(amt, "LOOK_EVERY", 0)
    monkeypatch.setattr(amt, "FOLLOW_UP", ())
    monkeypatch.setattr(amt.AmtScreen, "LOOK_PACE", 0.05)
    monkeypatch.setattr(proxmox, "LOOK_EVERY", 0)
    monkeypatch.setattr(proxmox, "FOLLOW_UP", ())
    monkeypatch.setattr(proxmox.ProxmoxConsole, "LOOK_PACE", 0.05)
    monkeypatch.setattr(proxmox, "CONSOLE_RETRY", (0.1, 0.1, 0.1))
    monkeypatch.setattr(update, "DEFAULT_REPO", "")
    REJECTED.clear()
    vncdevice._PACED.clear()
    vncdevice._STILL_PACED.clear()


@pytest.fixture
def vnc() -> Iterator[FakeVnc]:
    server = FakeVnc(VncState(width=160, height=100)).start()
    yield server
    server.stop()


@pytest.fixture
def pc() -> Iterator[FakeAmt]:
    machine = FakeAmt().start()
    yield machine
    machine.stop()


async def until(so: Callable[[], bool], otherwise: Callable[[], str], within: float = 20.0) -> None:
    deadline = time.monotonic() + within
    while not so():
        assert time.monotonic() < deadline, otherwise()
        await asyncio.sleep(0.01)


@contextlib.asynccontextmanager
async def on_the_wall(server: FakeVnc, kind: type[VncDevice] = VncDevice) -> AsyncIterator[VncDevice]:
    device = kind(DeviceSpec(id="v1", name="server", base_url=server.url, username="", password="secret", kind="vnc"))
    try:
        yield device
    finally:
        await device.close()


async def held_down(device: Any, screen: VncState) -> live.RfbHid:
    """Ctrl and the left button held down on the machine, by somebody who has its keyboard and mouse: the start of a drag."""
    hid = live.RfbHid(device)
    await hid.open()
    await hid.key(CTRL, True)
    await hid.place(MIDDLE, MIDDLE)
    await hid.button(1, True)
    await until(lambda: screen.still_down() == ({XK_CTRL}, 1), lambda: f"Ctrl and the button did not go down: {screen.events}")
    return hid


def drops(screen: VncState) -> list[int]:
    """Where the mouse's button came up on the machine, each time it did: how far from the left."""
    return [x for (_, _, before), (x, _, now) in itertools.pairwise(screen.pointers) if before and not now]


def pixels_asked(screen: VncState) -> int:
    """How often one pixel was asked for, as qKVM does to hear that what it said was read."""
    return sum(1 for asked in screen.requests if asked[3:] == (1, 1))


def left_on(server: FakeVnc, *keys: int) -> None:
    """As if a connection to this server had ended with these keys down."""
    vncdevice._LEFT_DOWN[f"{VncDevice.kind}\0{server.url}"] = (None, ""), rfb.LeftDown(keys, None)


async def cut(server: FakeVnc, screen: VncDevice) -> None:
    server.drop_everybody()
    await until(lambda: screen._connected_or_none() is None, lambda: "the connection did not end")


def test_a_key_and_a_button_let_go_of_between_two_connections_are_let_go_of_on_the_next(vnc: FakeVnc) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            await cut(vnc, device)
            before, (x, y, _) = len(vnc.state.events), vnc.state.pointers[-1]
            await hid.key(CTRL, False)  # (nothing is open: neither goes anywhere, and nothing is opened for them)
            await hid.button(1, False)
            await asyncio.sleep(0.2)
            assert vnc.state.connections == 1 and vnc.state.still_down() == ({XK_CTRL}, 1)
            await hid.key(KEY_C, True)  # the next key opens the next connection: after what was down was let go of, not beside Ctrl
            await hid.key(KEY_C, False)
            await until(lambda: len(vnc.state.events) >= before + 4, lambda: f"the server got {vnc.state.events}")
            assert vnc.state.events[before:] == [("key", (XK_CTRL, False)), ("pointer", (x, y, 0)), ("key", (XK_C, True)), ("key", (XK_C, False))]
            assert vnc.state.still_down() == (set(), 0)

    asyncio.run(run())


def test_what_somebody_holds_all_the_while_is_left_alone(vnc: FakeVnc) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            await cut(vnc, device)
            before = len(vnc.state.events)
            await device.ready(10)  # (a picture is asked for: a browser says a held key once, and says nothing now)
            await until(lambda: vnc.state.connections == 2 and not vncdevice._LEFT_DOWN, lambda: "it was not taken over")
            await asyncio.sleep(0.2)
            assert vnc.state.events[before:] == [], "neither let go of nor pressed again"
            await hid.release_all()  # (and then it comes up as ever)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"something was left down: {vnc.state.events}")
            assert vnc.state.keys == [(XK_CTRL, True), (XK_CTRL, False)] and len(drops(vnc.state)) == 1
            # Who has given keyboard and mouse back holds nothing any more, whatever they had down.
            hid._went.add(CTRL)
            hid.end()
            assert hid.held() == (set(), False) and device.hands == [hid.held]
            await hid.close()
            assert device.hands == []

    asyncio.run(run())


def test_ls_typed_over_the_end_of_a_connection_is_typed_once(vnc: FakeVnc) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = live.RfbHid(device.rfb_input())
            await hid.open()
            await hid.key(KEY_L, True)
            await until(lambda: vnc.state.keys == [(XK_L, True)], lambda: f"the server got {vnc.state.keys}")
            await cut(vnc, device)
            await hid.key(KEY_S, True)  # (typed quickly: s goes down before l comes up, and waits for the next connection with l's letting go behind it)
            await hid.key(KEY_L, False)
            await hid.key(KEY_S, False)
            await until(lambda: vnc.state.still_down() == (set(), 0) and len(vnc.state.keys) >= 4, lambda: f"the server got {vnc.state.keys}")
            assert vnc.state.keys == [(XK_L, True), (XK_S, True), (XK_L, False), (XK_S, False)]

    asyncio.run(run())


def test_enter_held_while_the_mouse_moves_between_two_connections_goes_down_once(vnc: FakeVnc) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = live.RfbHid(device.rfb_input())
            await hid.open()
            await hid.key(ENTER, True)
            await until(lambda: vnc.state.keys == [(XK_ENTER, True)], lambda: f"the server got {vnc.state.keys}")
            await cut(vnc, device)
            await hid.place(MIDDLE, MIDDLE)  # (this waits for the next connection, and Enter's letting go behind it)
            await hid.key(ENTER, False)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"the server got {vnc.state.keys}")
            assert vnc.state.keys == [(XK_ENTER, True), (XK_ENTER, False)]

    asyncio.run(run())


@pytest.mark.parametrize("way", [(live.FARTHEST // 4, live.FARTHEST), (MIDDLE + 300,)], ids=["a drag", "a click, and the mouse moved by a pixel"])
def test_a_button_held_over_the_end_of_a_connection_comes_up_once_and_where_it_was_meant_to(vnc: FakeVnc, way: tuple[int, ...]) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            await cut(vnc, device)
            for x in way:
                await hid.place(x, MIDDLE)
            await hid.button(1, False)
            await until(lambda: vnc.state.still_down() == ({XK_CTRL}, 0), lambda: f"the server got {vnc.state.pointers}")
            assert drops(vnc.state) == [way[-1] * (vnc.state.width - 1) // live.FARTHEST], vnc.state.pointers

    asyncio.run(run())


def test_what_is_dropped_on_a_dead_line_is_dropped_where_the_button_was_let_go_of(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    # (And not where the mouse went after that: a file fell into a folder nobody chose.)
    monkeypatch.setattr(vncdevice, "HEARTBEAT", 1.0)
    monkeypatch.setattr(rfb, "MESSAGE_WITHIN", 5.0)

    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            vnc.go_dead()
            await hid.place(live.FARTHEST // 4, MIDDLE)
            await hid.button(1, False)
            await hid.place(live.FARTHEST, MIDDLE)
            await hid.until_through()
            await until(lambda: device._connected_or_none() is None, lambda: "a line that is dead was never found out", within=30)
            await a_picture(device)
            await until(lambda: vnc.state.still_down()[1] == 0, lambda: f"the button was left down: {vnc.state.pointers}")
            assert drops(vnc.state) == [live.FARTHEST // 4 * (vnc.state.width - 1) // live.FARTHEST], vnc.state.pointers

    asyncio.run(run())


@pytest.mark.parametrize("lost", ["given back", "not allowed any more"])
def test_nothing_is_pressed_anew_for_a_line_that_lost_the_keyboard_between_two_connections(vnc: FakeVnc, lost: str) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            lines = Owed()
            machine = live.Machine(lines, "v1", device)  # type: ignore[arg-type]
            line = live.Line(SimpleNamespace(), live.Holder("olga", "olga", True, "127.0.0.1", "s"), machine, frozenset({"jpeg"}), 640, 30.0)  # type: ignore[arg-type]
            machine.viewers.add(line)
            assert (await machine.control(line, True))["on"] is True
            await machine.input(line, {"t": "k", "u": CTRL, "d": True})
            await until(lambda: vnc.state.still_down() == ({XK_CTRL}, 0), lambda: f"Ctrl did not go down: {vnc.state.keys}")
            await cut(vnc, device)
            if lost == "given back":
                assert (await machine.control(line, False))["on"] is False
            else:
                lines.standing = lambda holder, device_id: (None, False)  # type: ignore[method-assign]  # (nobody has asked since: the next connection does)
            await device.ready(10)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"something was left down: {vnc.state.keys}")
            await lines.settled()
            assert vnc.state.keys[0] == (XK_CTRL, True)
            assert not any(down for _, down in vnc.state.keys[1:]), f"pressed anew for nobody: {vnc.state.keys}"
            assert line.control is False and device.hands == []

    asyncio.run(run())


def test_a_key_let_go_of_on_a_line_that_is_dead_already_is_let_go_of_on_the_next_and_then_forgotten(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    # The cable is pulled: nothing says that the connection is over, and what is written into it looks sent.
    monkeypatch.setattr(vncdevice, "HEARTBEAT", 1.0)
    monkeypatch.setattr(rfb, "MESSAGE_WITHIN", 5.0)

    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            before, (x, y, _) = len(vnc.state.events), vnc.state.pointers[-1]
            vnc.go_dead()
            await hid.key(CTRL, False)
            await hid.button(1, False)
            await until(lambda: device._connected_or_none() is None, lambda: "a line that is dead was never found out", within=30)
            assert vnc.state.still_down() == ({XK_CTRL}, 1)  # (neither arrived)
            await a_picture(device)
            await until(lambda: len(vnc.state.events) >= before + 2, lambda: f"the server got {vnc.state.events}")
            assert vnc.state.events[before:] == [("key", (XK_CTRL, False)), ("pointer", (x, y, 0))]
            # Said once and read, it is forgotten: the connection after that begins with nothing.
            client = device._connected_or_none()
            assert client is not None
            await until(lambda: client.left_down() is None, lambda: f"kept on: {client.left_down()}")
            await cut(vnc, device)
            asked = len(vnc.state.requests)
            await a_picture(device)
            await until(lambda: len(vnc.state.requests) > asked, lambda: "the third connection asked for nothing")
            await asyncio.sleep(0.3)
            assert len(vnc.state.events) == before + 2, vnc.state.events

    asyncio.run(run())


def test_a_connection_that_ends_in_the_middle_of_the_letting_go_leaves_it_to_the_one_after(vnc: FakeVnc) -> None:
    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            await hid.key(KEY_C, True)
            await until(lambda: len(vnc.state.keys) == 2, lambda: f"the server got {vnc.state.keys}")
            await cut(vnc, device)
            await hid.release_all()
            vnc.state.hangs_up_after_keys = 3  # (the next connection: at the first of what it is told)
            await device.ready(10)
            await until(lambda: len(vnc.state.keys) == 3 and device._connected_or_none() is None, lambda: f"the server got {vnc.state.events}")
            assert vnc.state.still_down() == ({XK_CTRL}, 1)  # (C, the last one pressed, was the first to go)
            before = len(vnc.state.events)
            await a_picture(device)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"something was left down: {vnc.state.events}")
            assert sorted(event for event in vnc.state.events[before:] if event[0] == "key") == [("key", (XK_C, False)), ("key", (XK_CTRL, False))]

    asyncio.run(run())


def test_a_text_cut_in_the_middle_of_a_shift_leaves_no_shift_down(vnc: FakeVnc) -> None:
    class Shifting(VncDevice):
        US_SHIFT = True  # (as OpenBMC's console: Shift down around what needs it)

    vnc.state.hangs_up_after_keys = 1

    async def run() -> None:
        async with on_the_wall(vnc, Shifting) as device:
            with contextlib.suppress(KvmError):  # (written before the server hung up: whether it was told so is not what this is about)
                await device.act("text", text="C")
            await until(lambda: vnc.state.keys == [(XK_SHIFT, True)] and device._connected_or_none() is None, lambda: f"the server got {vnc.state.keys}")
            await device.ready(10)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"Shift was left down: {vnc.state.keys}")
            assert not any(down for _, down in vnc.state.keys[1:]), vnc.state.keys  # (nothing is typed anew)

    asyncio.run(run())


def test_the_wall_keeps_what_was_down_over_an_edit_of_the_tile_and_for_that_address_alone(vnc: FakeVnc) -> None:
    other = FakeVnc(VncState(width=160, height=100)).start()

    async def run() -> None:
        async with on_the_wall(vnc) as device:
            hid = await held_down(device.rfb_input(), vnc.state)
            await cut(vnc, device)
            await hid.release_all()
        async with on_the_wall(other) as elsewhere:
            await elsewhere.act("keys", keys="KeyC")
            await until(lambda: len(other.state.events) >= 2, lambda: f"the other server got {other.state.events}")
            assert other.state.events == [("key", (XK_C, True)), ("key", (XK_C, False))]
        async with on_the_wall(vnc) as anew:  # (the tile made anew, as an edit makes it)
            await anew.ready(10)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"something was left down: {vnc.state.events}")

    try:
        asyncio.run(run())
    finally:
        other.stop()


def test_a_letting_go_counts_once_the_server_answered_what_was_asked_after_it(vnc: FakeVnc) -> None:
    async def run() -> None:
        client = rfb.Client(await rfb.open_tcp("127.0.0.1", vnc.port, None, 5.0), "secret")
        await client.handshake()
        serving = asyncio.create_task(client.serve())
        try:
            await client.request(incremental=False)
            await until(lambda: client.updates == 1, lambda: "no first picture")
            await client.key(XK_CTRL, True)
            await client.pointer(5, 6, 1)
            assert client.left_down() == ((XK_CTRL,), (5, 6), 0)
            await client.request()  # (asked before the letting go, and open: nothing changes on the screen)
            await client.key(XK_CTRL, False)
            await client.pointer(7, 8, 0)
            await until(lambda: vnc.state.still_down() == (set(), 0), lambda: f"the server got {vnc.state.events}")
            vnc.state.dirty.append((0, 0, 8, 8))
            await until(lambda: client.updates == 2, lambda: "no answer to what was asked first")
            assert client.left_down() == ((XK_CTRL,), (7, 8), 0)  # (an answer to what was asked before says nothing of it)
            assert await client.read_by_now(10.0) is True
            assert client.left_down() is None
            await client.keys([(XK_SHIFT, True), (XK_C, True), (XK_C, False)])
            assert await client.read_by_now(10.0) is True
            assert client.left_down() == ((XK_SHIFT,), None, 0)  # (what is still held stays, however often it is answered)
        finally:
            serving.cancel()
            await asyncio.gather(serving, return_exceptions=True)
            await client.close()

    asyncio.run(run())


def test_an_answer_counts_whenever_it_comes_and_nothing_waits_for_it(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vncdevice, "HEARTBEAT", 1.0)
    vnc.state.keeps_silent = True

    async def run() -> None:
        left_on(vnc, XK_CTRL)
        async with on_the_wall(vnc) as device:
            client = await device.ready(10)
            await until(lambda: vnc.state.keys == [(XK_CTRL, False)], lambda: f"the server got {vnc.state.keys}")
            await device.act("keys", keys="KeyC")
            await until(lambda: len(vnc.state.keys) == 3, lambda: f"a key waited for the answer: {vnc.state.keys}")
            assert client.left_down() is not None
            vnc.state.keeps_silent = False  # (slow, and not dead)
            await until(lambda: client.left_down() is None, lambda: f"still kept: {client.left_down()}", within=30)
            await cut(vnc, device)
            await device.ready(10)
            await until(lambda: vnc.state.connections == 2, lambda: "no second connection")
            await asyncio.sleep(0.3)
            assert len(vnc.state.keys) == 3, f"said again: {vnc.state.keys}"

    asyncio.run(run())


@pytest.mark.parametrize("another", [True, False])
def test_after_a_yes_to_another_certificate_no_character_is_said(tmp_path: Path, another: bool) -> None:
    # What was cut short may have been a password, typed for the server before. Whoever has the address since shows another
    # certificate, and somebody said yes to it: the next connection let go of every key there, characters too.
    server = FakeVnc(VncState(width=160, height=100), tls_dir=tmp_path / "before").start()
    seen = server.state

    async def run() -> None:
        async with on_the_wall(server) as device:
            hid = await held_down(device.rfb_input(), seen)
            for usage in (KEY_C, KEYPAD_1):
                await hid.key(usage, True)
            await until(lambda: seen.still_down() == ({XK_CTRL, XK_C, XK_KP_1}, 1), lambda: f"the server got {seen.events}")
            if another:
                assert server._tls is not None
                server._tls.load_cert_chain(*make_device_certificate(tmp_path / "since"))
            await cut(server, device)
        before, (x, y, _) = len(seen.events), seen.pointers[-1]
        for _ in range(2):  # (what is not said is forgotten, not kept for a later one)
            async with on_the_wall(server) as anew:  # (as the yes makes it anew: whatever the address shows now is remembered)
                await a_picture(anew)
                await until(lambda: not vncdevice._LEFT_DOWN and seen.still_down()[1] == 0, lambda: f"the server got {seen.events[before:]}")
                client = anew._connected_or_none()
                assert client is not None and await client.read_by_now(20)  # (so that nothing is owed to the next)
        characters = [] if another else [("key", (XK_KP_1, False)), ("key", (XK_C, False))]
        assert seen.events[before:] == [*characters, ("key", (XK_CTRL, False)), ("pointer", (x, y, 0))]
        assert not vncdevice._LEFT_DOWN

    try:
        asyncio.run(run())
    finally:
        server.stop()


@pytest.mark.parametrize("kind", [VncDevice, amt.AmtScreen, proxmox.ProxmoxConsole, OpenBmcScreen])
def test_whose_characters_are_said_to_whom(tmp_path: Path, kind: type[VncDevice]) -> None:
    ours, theirs = (make_device_certificate(tmp_path / name)[0].read_text() for name in ("ours", "theirs"))
    left = rfb.LeftDown((XK_CTRL, XK_C, XK_KP_1), (5, 6))
    behind_a_door = (None,) if issubclass(kind, vncdevice.DoorScreen) else ()  # (its tile's own driver, which nothing here asks)

    class Next:
        """The connection after it: what it is told is still down."""

        told: rfb.LeftDown | None = None

        async def take_over(self, left: rfb.LeftDown, held: Any, button_held: bool) -> None:
            self.told = left

    def at(cert_pem: str | None, tls: str = "pinned", machine: str = "") -> VncDevice:
        spec = DeviceSpec("v1", "server", "https://10.0.0.5", "", "secret", tls=tls, cert_pem=cert_pem, kind=kind.kind, machine=machine)
        return kind(spec, *behind_a_door)

    async def told(before: list[VncDevice], since: VncDevice) -> rfb.LeftDown | None:
        for screen in before:
            screen._note_left_down(left)
        connection = Next()
        await since._take_over(connection)  # type: ignore[arg-type]
        assert not vncdevice._LEFT_DOWN
        return connection.told

    async def run() -> None:
        whole, names_alone = (set(left.keys), (5, 6)), ({XK_CTRL}, (5, 6))
        for before, since, expected in (
            ([at(ours)], at(ours), whole),
            ([at(ours), at(ours)], at(ours), whole),
            ([at(ours)], at(theirs), names_alone),
            ([at(ours, machine="one")], at(ours, machine="another"), names_alone),
            ([at(ours)], at(None, "system"), names_alone),  # (known by its name from now on: another one's word)
            ([at(None, "insecure")], at(ours), names_alone),
            ([at(ours), at(theirs)], at(ours), names_alone),  # (of two that ended, no character is said to either's follower)
        ):
            got = await told(before, since)
            assert got is not None and (set(got.keys), got.place) == expected

    asyncio.run(run())


@pytest.mark.parametrize("together", [False, True], ids=["one removed", "several removed at once"])
def test_what_was_left_down_is_forgotten_with_the_last_tile_at_the_address(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch, together: bool) -> None:
    # Whatever is added there later may be another machine, and one that shows neither a certificate nor a number.
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 0.2)

    def at(name: str, url: str = vnc.url) -> VncDevice:
        return VncDevice(DeviceSpec(id=name, name=name, base_url=url, username="", password="secret", kind="vnc"))

    async def run() -> None:
        manager = a_manager([])

        async def remove(name: str) -> None:
            if together:
                await manager.retire_all(manager.take([name]))
            else:
                await manager.remove(name)

        try:
            one, two = at("one"), at("two")
            manager.devices = {"one": one, "two": two}
            left_on(vnc, XK_C)
            await remove("one")
            assert vncdevice._LEFT_DOWN, "another tile is at this address"
            await a_picture(two)
            await until(lambda: vnc.state.keys == [(XK_C, False)], lambda: f"the server got {vnc.state.keys}")
            # The last one goes, and its server answers nothing any more: nobody knows whether Ctrl came up.
            vnc.state.keeps_silent = True
            await two.press(CTRL, True)
            await until(lambda: (XK_CTRL, True) in vnc.state.keys, lambda: f"the server got {vnc.state.keys}")
            await remove("two")
            assert not vncdevice._LEFT_DOWN
            # An edit: kept at the same address, forgotten at one the tile has left.
            await manager.adopt(at("three"))
            left_on(vnc, XK_C)
            await manager.adopt(at("three"))
            assert vncdevice._LEFT_DOWN
            await manager.adopt(at("three", "vnc://192.0.2.1"))
            assert not vncdevice._LEFT_DOWN
        finally:
            await manager.close()

    asyncio.run(run())


def test_which_keys_are_characters() -> None:
    # (As the desktop app has it, key for key.)
    for char in " aA0!~\xa0\xe4\xff\u20ac\U0001f511":
        keysym = rfb.keysym_of(char)
        assert keysym is not None and not rfb.types_nothing(keysym), char
    names = {0x28, 0x29, 0x2A, 0x2B, *range(0x39, 0x54), 0x58, *range(0x68, 0x74), *range(0xE0, 0xE8)}  # (Return to Tab; the locks, F1 to F24, the keys between; KP_Enter)
    keypad = {*range(0x54, 0x58), *range(0x59, 0x64), 0x67, 0x85, 0x86, 0xCD}
    characters = {*range(0x04, 0x28), *range(0x2C, 0x39), 0x64, *keypad}
    assert {usage for usage, (keysym, _) in rfb.KEYSYMS.items() if not rfb.types_nothing(keysym)} == characters
    assert all(rfb.types_nothing(rfb.KEYSYMS[usage][0]) for usage in names) and rfb.types_nothing(0xFE03)


def test_whoever_cannot_be_asked_what_they_hold_holds_nothing(vnc: FakeVnc, caplog: pytest.LogCaptureFixture) -> None:
    # (Nothing was let go of then, though the record of it was taken out already: Ctrl stayed down for good.)
    def raises() -> tuple[set[int], bool]:
        raise RuntimeError("nobody thought of this")

    left_on(vnc, XK_CTRL, XK_SHIFT)

    async def run() -> None:
        async with on_the_wall(vnc) as device:
            device.hands += [raises, lambda: ({SHIFT}, False)]
            await device.act("keys", keys="KeyC")
            await until(lambda: len(vnc.state.keys) >= 3, lambda: f"the server got {vnc.state.keys}")
            assert vnc.state.keys == [(XK_CTRL, False), (XK_C, True), (XK_C, False)], "what somebody else holds is left alone all the same"
        assert vnc.state.connections == 1 and "asking who holds a key or a button failed" in caplog.text

    asyncio.run(run())


def test_a_server_that_hangs_up_at_the_letting_go_is_told_three_times_and_then_shown(vnc: FakeVnc, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="qkvm")
    vnc.state.hangs_up_at_a_letting_go = True
    left_on(vnc, XK_CTRL)

    async def once_more(times: int) -> None:
        async with on_the_wall(vnc) as device:
            await device.ready(10)
            await until(lambda: len(vnc.state.keys) == times and device._connected_or_none() is None, lambda: f"the server got {vnc.state.keys}")

    async def run() -> None:
        for times in (1, 2, 3):
            await once_more(times)
        assert not vncdevice._LEFT_DOWN
        async with on_the_wall(vnc) as device:
            await a_picture(device)
            assert vnc.state.keys == [(XK_CTRL, False)] * 3
        assert sum("it is not told again" in record.getMessage() for record in caplog.records) == 1

    asyncio.run(run())


def test_a_server_that_answers_nothing_is_told_again_for_as_long_as_qkvm_ends_the_connections(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Counted too, a key that is really down was given up after three ends that said nothing of it.)
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 0.2)
    vnc.state.keeps_silent = True
    left_on(vnc, XK_CTRL)

    async def once_more(times: int) -> None:
        async with on_the_wall(vnc) as device:
            await device.ready(10)
            await until(lambda: len(vnc.state.keys) == times, lambda: f"the server got {vnc.state.keys}")

    async def run() -> None:
        for times in (1, 2, 3, 4):
            await once_more(times)
        assert vnc.state.keys == [(XK_CTRL, False)] * 4 and [left.keys for _, left in vncdevice._LEFT_DOWN.values()] == [(XK_CTRL,)]

    asyncio.run(run())


def test_only_a_hang_up_right_after_the_letting_go_is_counted_and_not_once_something_new_is_owed(vnc: FakeVnc) -> None:
    vnc.state.keeps_silent = True

    async def run() -> None:
        client = rfb.Client(await rfb.open_tcp("127.0.0.1", vnc.port, None, 5.0), "secret")
        await client.handshake()
        try:
            await client.take_over(rfb.LeftDown((XK_CTRL,), None, 2), set(), False)
            assert client.left_down(hung_up=True) == ((XK_CTRL,), None, 3)
            assert client.left_down() == ((XK_CTRL,), None, 2)  # (qKVM ended it)
            client._told_at -= rfb.HANG_UP_WITHIN - 5
            assert client.left_down(hung_up=True) == ((XK_CTRL,), None, 3)
            client._told_at -= 6  # (clearly past it: the clock of Python 3.11 on Windows stands still for 16 ms at a time)
            assert client.left_down(hung_up=True) == ((XK_CTRL,), None, 2)  # (it hung up later, at something else)
            client._told_at = time.monotonic()
            await client.key(XK_C, True)
            assert client.left_down(hung_up=True) == ((XK_C, XK_CTRL), None, 0)
        finally:
            await client.close()

    asyncio.run(run())


def test_an_edited_tile_lets_go_of_what_its_connection_before_the_edit_left_down_only_later(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    # As an edit goes: the new connection is there first, and only then is the old one closed, whose line is dead.
    monkeypatch.setattr(vncdevice, "HEARTBEAT", 1.0)
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 0.2)

    async def run() -> None:
        async with on_the_wall(vnc) as anew, on_the_wall(vnc) as old:
            hid = await held_down(old.rfb_input(), vnc.state)
            await hid.key(KEY_C, True)
            await until(lambda: vnc.state.still_down() == ({XK_CTRL, XK_C}, 1), lambda: f"the server got {vnc.state.events}")
            vnc.go_dead()
            anew.takes_over(old)
            theirs = live.RfbHid(anew.rfb_input())
            await theirs.open()
            await theirs.key(KEY_C, True)  # (somebody holds C on the new one by then)
            await until(lambda: vnc.state.keys.count((XK_C, True)) == 2, lambda: f"the server got {vnc.state.keys}")
            await hid.release_all()
            await old.close()
            await until(lambda: vnc.state.still_down() == ({XK_C}, 0), lambda: f"the server got {vnc.state.events}")
            await asyncio.sleep(0.2)
            assert (XK_C, False) not in vnc.state.keys, "a key that is held on this connection was let go of"

    asyncio.run(run())


def test_a_key_pressed_right_after_an_edit_goes_after_the_letting_go(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch) -> None:
    # On a screen that stands still the pacer's next turn is a minute away: c landed beside the Ctrl of before the edit.
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 0.2)

    async def run() -> None:
        async with on_the_wall(vnc) as anew, on_the_wall(vnc) as old:
            hid = await held_down(old.rfb_input(), vnc.state)
            vnc.go_dead()
            await a_picture(anew)
            # (Its asking for what changes is out, and nothing does: the pacer is not back before HEARTBEAT.)
            await until(lambda: vnc.state.requests[-1][0], lambda: f"asked for last: {vnc.state.requests[-1]}")
            await hid.release_all()
            await old.close()
            before, (x, y, _) = len(vnc.state.events), vnc.state.pointers[-1]
            theirs = live.RfbHid(anew.rfb_input())
            await theirs.open()
            await theirs.key(KEY_C, True)
            await until(lambda: len(vnc.state.events) >= before + 3, lambda: f"the server got {vnc.state.events}")
            assert vnc.state.events[before:] == [("key", (XK_CTRL, False)), ("pointer", (x, y, 0)), ("key", (XK_C, True))]

    asyncio.run(run())


class SlowToTakeKeys(VncDevice):
    """As OpenBMC's console: it drops what is typed in the first second of a connection, and qKVM waits for longer than that."""

    INPUT_AFTER = OpenBmcScreen.INPUT_AFTER


def test_a_console_that_takes_no_keys_at_first_is_kept_until_the_letting_go_was_said(vnc: FakeVnc) -> None:
    vnc.state.pushes, vnc.state.drops_keys_for, vnc.state.drops_pointer_for = True, 1.0, 1.0
    left_on(vnc, XK_CTRL, XK_C)

    async def run() -> None:
        async with on_the_wall(vnc, SlowToTakeKeys) as device:
            await device.ready(10)  # (a short look, closed at once: it would be owed for ever)
        await until(lambda: len(vnc.state.keys) == 2, lambda: f"closed before it was said: {vnc.state.keys}")
        assert vnc.state.keys == [(XK_C, False), (XK_CTRL, False)] and vnc.state.connections == 1

    asyncio.run(run())


@pytest.mark.parametrize("held", [False, True], ids=["nothing pressed", "Ctrl held down"])
def test_the_programs_stop_waits_only_where_something_is_down_and_for_all_at_once(vnc: FakeVnc, monkeypatch: pytest.MonkeyPatch, held: bool) -> None:
    # Twenty machines whose server answers nothing any more. Where nothing was pressed, a wait would take a minute here; where
    # something is down, one second is waited for all of them, and not twenty.
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 1.0 if held else 60.0)

    async def run() -> None:
        manager = a_manager([])
        devices = [VncDevice(DeviceSpec(id=f"v{n}", name=f"server {n}", base_url=vnc.url, username="", password="secret", kind="vnc")) for n in range(20)]
        manager.devices = {device.spec.id: device for device in devices}
        for device in devices:
            await a_picture(device)
        vnc.state.keeps_silent = True
        if held:
            for device in devices:
                await device.press(CTRL, True)
        async with asyncio.timeout(15):
            await manager.close()
        assert all(device._connected_or_none() is None for device in devices)
        if held:
            assert vnc.state.keys.count((XK_CTRL, False)) >= 20  # (they are at one address here: one may say it for another)
        else:
            assert vnc.state.keys == [] and pixels_asked(vnc.state) == 0, vnc.state.requests

    asyncio.run(run())


# --- a PC with Intel AMT, whose engine ends every session at its own time --------------------------------------------------


@contextlib.asynccontextmanager
async def a_pc_held(pc: FakeAmt, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[tuple[amt.AmtDevice, live.RfbHid]]:
    """The PC on the wall with Ctrl and the left button held down, and the session that took them ended by the engine at its time."""
    pc.state.session_timeout = 1
    monkeypatch.setattr(amt, "TIMEOUT_SLACK", 60.0)  # (whenever it ends, it is an end at its time: a minute said, and none left)
    over = pc.state.next_session_ends_when = threading.Event()
    device = amt.AmtDevice(DeviceSpec(id="ab12", name="PC", base_url=pc.url, username="admin", password="secret", kind="amt"))
    try:
        await device.status()
        hid = await held_down(device, pc.state.screen)
        over.set()
        await until(lambda: device._screen._connected_or_none() is None, lambda: "the session did not end")
        yield device, hid
    finally:
        await device.close()


async def a_picture(device: Any, live_now: Callable[[], None] = lambda: None) -> None:
    """A picture of the machine, asked for as a tile asks until it comes: whatever opens the next session."""
    deadline = time.monotonic() + 20
    while True:
        live_now()
        try:
            await device.snapshot(4000)
            return
        except KvmError as ex:
            assert time.monotonic() < deadline, ex
        await asyncio.sleep(0.05)


def test_a_still_alone_lets_go_of_what_a_pcs_last_session_left_down(pc: FakeAmt, monkeypatch: pytest.MonkeyPatch) -> None:
    # Nobody looks and nobody types any more: the next session is a still's, a short one, which was closed with its picture,
    # sooner than the engine takes keys. It is held for as long as this takes, and no other is opened for it.
    async def run() -> None:
        async with a_pc_held(pc, monkeypatch) as (device, hid):
            screen = pc.state.screen
            before = len(screen.events)
            await hid.release_all()
            await hid.close()
            # (An engine that takes keys only after longer than the one second: that counts from the letting go, not from the picture.)
            monkeypatch.setattr(amt.AmtScreen, "INPUT_AFTER", 2.5)
            screen.drops_keys_for = screen.drops_pointer_for = 2.0
            await a_picture(device)
            await until(lambda: screen.still_down() == (set(), 0), lambda: f"something was left down: {screen.events}")
            assert [kind for kind, _ in screen.events[before:]] == ["key", "pointer"], screen.events
            await until(lambda: pc.state.redirection_open == 0, lambda: "the still's session was held on")
            assert pc.state.kvm_sessions == 2

    asyncio.run(run())


def test_what_is_held_on_a_pc_as_its_engine_ends_the_session_is_left_alone_on_the_next(pc: FakeAmt, monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        async with a_pc_held(pc, monkeypatch) as (device, hid):
            screen = pc.state.screen
            before = len(screen.events)
            await a_picture(device, live_now=device._screen.live_seen)  # (the live view goes on, and has the next session opened)
            await until(lambda: not vncdevice._LEFT_DOWN, lambda: "it was not taken over")
            await asyncio.sleep(0.2)
            assert screen.events[before:] == [], "neither let go of nor pressed again"
            await hid.release_all()
            await until(lambda: screen.still_down() == (set(), 0), lambda: f"something was left down: {screen.events}")
            assert pc.state.kvm_sessions == 2

    asyncio.run(run())


@contextlib.asynccontextmanager
async def a_pc(pc: FakeAmt) -> AsyncIterator[amt.AmtDevice]:
    device = amt.AmtDevice(DeviceSpec(id="ab12", name="PC", base_url=pc.url, username="admin", password="secret", kind="amt"))
    try:
        await device.status()
        yield device
    finally:
        await device.close()


def test_a_pcs_still_is_closed_with_its_picture_where_nothing_was_left_down(pc: FakeAmt, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 60.0)

    async def run() -> None:
        async with a_pc(pc) as device:
            await a_picture(device)
            await until(lambda: pc.state.redirection_open == 0, lambda: "the still's session was held on")
            assert pixels_asked(pc.state.screen) == 0 and pc.state.kvm_sessions == 1

    asyncio.run(run())


def test_a_pc_set_to_health_only_is_let_go_of_before_its_session_is_closed(pc: FakeAmt, monkeypatch: pytest.MonkeyPatch) -> None:
    # (No session comes after this one: what was down on it stayed down.)
    monkeypatch.setattr(vncdevice, "LAST_WORDS_WITHIN", 20.0)

    async def run() -> None:
        async with a_pc(pc) as device:
            await held_down(device, pc.state.screen)
            device.set_view("health")
            await until(lambda: pc.state.redirection_open == 0, lambda: "its session was held on", within=30)
            assert pc.state.screen.still_down() == (set(), 0) and not vncdevice._LEFT_DOWN

    asyncio.run(run())


def test_a_pcs_power_is_cut_all_the_same_where_a_key_is_down_and_its_engine_answers_nothing(pc: FakeAmt) -> None:
    async def run() -> None:
        async with a_pc(pc) as device:
            await held_down(device, pc.state.screen)
            pc.state.screen.keeps_silent = True
            await device.act("atx_power_long")
            assert (pc.state.actions, pc.state.power) == ([8], 8)
            assert pc.state.screen.still_down() == (set(), 0), pc.state.screen.events

    asyncio.run(run())


# --- a guest of Proxmox ------------------------------------------------------------------------------------------------


def test_a_guests_next_console_lets_go_of_what_the_last_one_left_down(tmp_path: Path) -> None:
    pve = FakeProxmox(two_guests(), tls_dir=tmp_path / "pve").start()

    async def run() -> None:
        guest = proxmox.ProxmoxGuest(DeviceSpec(id="ab12", name="guest", base_url=pve.guest_url(100), username=TOKEN_ID, password=SECRET, kind="proxmox"))
        screen = pve.state.guests[100].screen
        try:
            await guest.status()
            hid = await held_down(guest, screen)
            pve.end_consoles(100)
            await until(lambda: guest._console._connected_or_none() is None, lambda: "the console did not end")
            before, (x, y, _) = len(screen.events), screen.pointers[-1]
            await hid.key(CTRL, False)
            await hid.button(1, False)
            await a_picture(guest)
            await until(lambda: screen.still_down() == (set(), 0), lambda: f"something was left down: {screen.events}")
            assert screen.events[before:] == [("key", (XK_CTRL, False)), ("pointer", (x, y, 0))]
        finally:
            await guest.close()

    try:
        asyncio.run(run())
    finally:
        pve.stop()


# --- over a live line --------------------------------------------------------------------------------------------------


def test_a_live_line_whose_server_was_cut_off_lets_go_of_what_its_viewer_no_longer_holds(tmp_path: Path, vnc: FakeVnc) -> None:
    with Wall(tmp_path) as wall:
        admin = wall.browser()
        device = wall.add(admin, vnc.url)
        line = wall.line(admin, device, max_fps=5)
        line.say(t="control", on=True)
        assert line.word("control", timeout=15) == {"t": "control", "on": True}
        for usage in (CTRL, KEY_C):
            line.say(t="k", u=usage, d=True)
        line.say(t="m", x=MIDDLE, y=MIDDLE)
        line.say(t="mb", b=1, d=True)
        wait_until(lambda: vnc.state.still_down() == ({XK_CTRL, XK_C}, 1), f"Ctrl, C and the button did not go down: {vnc.state.events}")
        before, connections = len(vnc.state.keys), vnc.state.connections
        vnc.drop_everybody()
        line.say(t="mb", b=1, d=False)
        line.say(t="k", u=KEY_C, d=False)
        wait_until(lambda: vnc.state.connections > connections, "the live view had no new connection opened", timeout=30)
        # (Whether C was let go of before the next connection or after it began: Ctrl is held still, and nothing else is.)
        wait_until(lambda: vnc.state.still_down() == ({XK_CTRL}, 0), f"the server got {vnc.state.events[-12:]}", timeout=15)
        assert set(vnc.state.keys[before:]) == {(XK_C, False)}, "nothing is pressed anew, and Ctrl not let go of"
        line.say(t="control", on=False)
        assert line.word("control", timeout=15) == {"t": "control", "on": False}
        wait_until(lambda: vnc.state.still_down() == (set(), 0), f"something was left down: {vnc.state.events[-12:]}", timeout=15)
