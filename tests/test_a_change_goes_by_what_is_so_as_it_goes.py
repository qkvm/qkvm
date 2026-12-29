"""What a change is sent for is looked at right before it goes, on a line that is there already.

A mount, an unmount, the power button of a restart after a mount, a reset and a power command to a guest of Proxmox each go by
something read a moment before: which computer the KVM shows, which image is in its drive, that the machine is off, that nobody
else is pressing a button, which guest has the number. Their own request then waited for a free connection as long as any may, or
signed in anew first, and what was read could be another by then: the image reached the other computer, a running machine was shut
down by its power button.

A line of its own is made first, then it is read, then it is sent: so a KVM far off, whose every new line takes a second, is
refused nothing for that.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import kvm
from qkvm.kvm import KvmError
from tests.fake_kvm import FakeKvm, FakeState
from tests.fake_proxmox import SECRET, TOKEN_ID, FakeProxmox, PveState

TWO = [(150, 80, 40), (40, 110, 130)]
DEBIAN, ALPINE = "debian-13.iso", "alpine-3.21.iso"


def images() -> dict[str, dict[str, Any]]:
    return {name: {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""} for name in (DEBIAN, ALPINE)}


async def until(so: Callable[[], bool], what: str) -> None:
    give_up = time.monotonic() + 10
    while not so():
        assert time.monotonic() < give_up, what
        await asyncio.sleep(0.01)


async def as_it_was_answered(doing: Awaitable[Any]) -> tuple[str, str]:
    """("done", the note), or the code and the words it was refused with."""
    try:
        return "done", str(await doing)
    except KvmError as ex:
        return ex.code, ex.message


async def changed_while_it_waits(
    doing: Coroutine[Any, Any, Any], last: Callable[[], bool], another: Callable[[], Coroutine[Any, Any, Any]], change: Callable[[], None]
) -> tuple[str, str]:
    """`doing`, and a `change` while what it has to send waits for a free connection: seven of the device's eight are in use with
    `another`, and one more of them comes for the eighth while the last request before (`last`: it is there) is answered."""
    busy = [asyncio.create_task(another()) for _ in range(7)]
    await asyncio.sleep(0.4)
    task = asyncio.create_task(as_it_was_answered(doing))
    await until(last, "the last request before it never came")
    busy.append(asyncio.create_task(another()))
    await asyncio.sleep(0.8)  # (that last one takes half a second)
    change()
    try:
        return await task
    finally:
        await asyncio.gather(*busy, return_exceptions=True)


# --- a kvmd KVM ----------------------------------------------------------------------------------------------------


@pytest.fixture
def comet() -> Iterator[FakeKvm]:
    fake = FakeKvm(FakeState(ports=TWO, msd=True, msd_images=images())).start()
    yield fake
    fake.state.slow.clear()
    fake.stop()


@contextlib.asynccontextmanager
async def client_of(url: str, **spec: Any) -> AsyncIterator[kvm.KvmDevice]:
    device = kvm.KvmDevice(kvm.DeviceSpec("0", "rack 1", url, "admin", "secret", **spec))
    try:
        await device._read_ports()  # (signed in, and known to have two inputs)
        yield device
    finally:
        await device.close()


def an_info(device: kvm.KvmDevice) -> Callable[[], Coroutine[Any, Any, Any]]:
    return lambda: device._get_result("/api/info", vital=False)


def test_an_image_is_not_connected_to_the_computer_that_came_on_screen_meanwhile(comet: FakeKvm) -> None:
    state = comet.state

    async def run() -> tuple[str, str]:
        async with client_of(comet.url) as device:
            state.slow.update({"/api/info": 3.0, "/api/msd/set_params": 0.5})
            return await changed_while_it_waits(
                device.media_mount(DEBIAN, drive="cd", writable=False, by="ann"), lambda: "POST /api/msd/set_params" in state.asked, an_info(device), lambda: setattr(state, "active_port", 1)
            )

    code, message = asyncio.run(run())
    assert not state.msd_drive["connected"] and "set_connected 1" not in state.msd_calls, state.msd_calls
    assert code == "changed" and "input 2 is on screen now" in message and "Nothing was connected" in message and "keys" not in message, message


def test_a_mount_where_the_kvm_does_not_say_which_computer_is_on_screen_connects_nothing(comet: FakeKvm) -> None:
    async def run() -> tuple[str, str]:
        async with client_of(comet.url) as device:
            comet.state.switch_reply = "bad_gateway"
            return await as_it_was_answered(device.media_mount(DEBIAN, drive="cd", writable=False, by="ann"))

    code, message = asyncio.run(run())
    assert code == "changed" and "could not tell which computer" in message and "Nothing was connected" in message and "keys" not in message, message
    assert not any(one.startswith("set_") for one in comet.state.msd_calls)


def test_the_image_that_came_into_the_drive_meanwhile_is_not_taken_out(comet: FakeKvm) -> None:
    state = comet.state
    state.msd_drive = {"image": DEBIAN, "connected": True, "cdrom": True, "rw": False}
    taken: list[str] = []

    def another_image() -> None:
        if not state.msd_drive["connected"]:
            taken.append(DEBIAN)
        state.msd_drive = {"image": ALPINE, "connected": True, "cdrom": True, "rw": False}

    async def run() -> tuple[str, str]:
        async with client_of(comet.url) as device:
            state.slow.update({"/api/info": 3.0, "/api/msd": 0.5})
            return await changed_while_it_waits(device.media_unmount(DEBIAN), lambda: "GET /api/msd" in state.asked, an_info(device), another_image)

    code, message = asyncio.run(run())
    assert state.msd_drive == {"image": ALPINE, "connected": True, "cdrom": True, "rw": False}, (code, message, state.msd_calls)
    # (The one that was asked for is out already, or nothing was taken out and that is said.)
    assert taken == [DEBIAN] or (code == "changed" and "nothing was taken out" in message), (code, message)


def test_a_machine_that_was_switched_on_while_qkvm_signed_in_again_is_not_shut_down(comet: FakeKvm) -> None:
    """Its power button is for a machine that is off. (Read as off, the press was refused for a session that had ended; signed in anew a
    second later it went out as it was, and the machine had come on by then.)"""
    state = comet.state
    state.ports, state.atx, state.computer_on, state.signal = [], True, False, False

    async def run() -> tuple[str, str]:
        async with client_of(comet.url) as device:
            await device.status()
            signed_in, state.forgets_at, state.slow_login = state.logins, "POST /api/atx/click", 5.0
            restarting = asyncio.create_task(as_it_was_answered(device.media_restart()))
            await until(lambda: state.logins > signed_in, "it never signed in again")
            state.computer_on = state.signal = True
            state.slow_login = 0.0
            return await restarting

    said = asyncio.run(run())
    assert state.actions == ["atx reset"], said


# --- a reset, which reads the screen and makes its line after it has looked at the board ------------------------------


@pytest.fixture
def board() -> Iterator[FakeKvm]:
    fake = FakeKvm(FakeState(atx=True)).start()
    yield fake
    fake.state.slow.clear()
    fake.stop()


async def reset_while(fake: FakeKvm, happens: Callable[[], Awaitable[None]], letting_go: list[Any] | None = None) -> tuple[str, str]:
    """A reset, what `happens` once it has looked at the board and waits for the screen's picture, and how it was answered.
    (`letting_go`: what it goes by after the press, as whether the machine was on before.)"""
    state = fake.state
    async with client_of(fake.url) as device:
        await device.status()
        await device.live_picture("640")
        await until(lambda: device._board_heard() is not None, "the line for its events was never there")
        if letting_go is not None:
            let_go = device._let_go

            async def noted(action: str, before: bool | None, *more: Any) -> None:
                letting_go.append(before)
                await let_go(action, before, *more)

            device._let_go = noted  # type: ignore[method-assign]
        shown, pictures = threading.Event(), len(state.snapshots_at)
        state.snapshot_holds.append(shown)
        resetting = asyncio.create_task(as_it_was_answered(device.act("atx_reset")))
        try:
            await until(lambda: len(state.snapshots_at) > pictures, "the screen was never read")
            await happens()
            shown.set()
            return await resetting
        except kvm.AlreadySo as so:
            return "done", str(so)
        finally:
            shown.set()


def test_a_reset_does_not_go_into_a_press_that_began_at_the_kvms_own_page_meanwhile(board: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "RESET_BEFORE_WITHIN", 10.0)  # (a busy computer is not what this is about)
    board.state.holds, board.state.busy_for = {**board.state.holds, "power_long": 30.0}, 30.0

    board.state.tokens.add("its-own-page")

    async def held_at_its_own_page() -> None:
        async with httpx.AsyncClient(base_url=board.url, cookies={"auth_token": "its-own-page"}) as page:
            assert (await page.post("/api/atx/click", params={"button": "power_long"})).status_code == 200

    code, message = asyncio.run(reset_while(board, held_at_its_own_page))
    assert board.state.actions == ["atx power_long"], (code, message)
    assert code == "busy" and "pressing a button at this moment" in message, (code, message)


def test_a_light_that_is_not_wired_is_no_witness_of_a_reset_for_being_looked_at_twice(board: FakeKvm) -> None:
    state = board.state
    state.atx_words, state.computer_on, state.signal = False, False, True  # (its light is out, and the machine sends its picture)
    before: list[Any] = []
    looks: list[int] = []

    async def nothing() -> None:
        looks.append(state.asked.count("GET /api/atx"))

    said = asyncio.run(reset_while(board, nothing, before))
    assert state.actions == ["atx reset"] and said == ("done", kvm.NOT_LOOKED_AT)
    assert before == [None]  # (not known, and not "it was off")
    assert state.asked.count("GET /api/atx") > looks[0]


@pytest.mark.parametrize("says", ["nothing", "no board", "nothing, and busy on its line"])
def test_a_board_without_an_answer_to_the_second_look_holds_no_reset_up(board: FakeKvm, monkeypatch: pytest.MonkeyPatch, says: str) -> None:
    monkeypatch.setattr(kvm, "WAITS", httpx.Timeout(60.0, connect=4.0))
    monkeypatch.setattr(kvm, "RESET_BEFORE_WITHIN", 1.0)
    state = board.state
    looks: list[int] = []

    async def the_board_goes_quiet() -> None:
        looks.append(state.asked.count("GET /api/atx"))
        if says == "no board":
            state.atx_none_next = 2
        else:
            state.slow["/api/atx"] = 60.0
        state.atx_event_busy = "busy" in says

    began = time.monotonic()
    code, message = asyncio.run(reset_while(board, the_board_goes_quiet))
    assert state.asked.count("GET /api/atx") > looks[0]
    if "busy" in says:
        assert state.actions == [] and code == "busy", (code, message)
    else:
        assert state.actions == ["atx reset"] and code == "done", (code, message)
    assert time.monotonic() - began < 45, "it waited for the board's answer"


# --- a guest of Proxmox --------------------------------------------------------------------------------------------


@pytest.fixture
def pve(tmp_path: Path) -> Iterator[FakeProxmox]:
    fake = FakeProxmox(PveState(), tls_dir=tmp_path / "pve").start()
    yield fake
    fake.stop()


@contextlib.asynccontextmanager
async def guest_of(url: str) -> AsyncIterator[Any]:
    from qkvm.proxmox import ProxmoxGuest

    guest = ProxmoxGuest(kvm.DeviceSpec("0", "guest", url, TOKEN_ID, SECRET, kind="proxmox", tls="insecure"))
    try:
        await guest._same_guest(urgent=True)  # (known by its own number from now on)
        yield guest
    finally:
        await guest.close()


def another_guest(pve: FakeProxmox) -> None:
    """The guest is deleted and another is made: it has the number."""
    pve.delete_guest(100)
    assert pve.make_guest("another").vmid == 100


def test_a_guest_made_under_the_number_meanwhile_gets_no_power_command(pve: FakeProxmox) -> None:
    async def run() -> tuple[str, str]:
        async with guest_of(pve.guest_url()) as guest:
            reads = pve.state.requests.count("GET /nodes/pve1/qemu/100/config")
            pve.state.slow.update({"/cluster/resources": 3.0, "/100/config": 0.5})
            return await changed_while_it_waits(
                guest.act("atx_power_long"), lambda: pve.state.requests.count("GET /nodes/pve1/qemu/100/config") > reads,
                lambda: guest._call("GET", "/cluster/resources"), lambda: another_guest(pve),
            )  # fmt: skip

    code, message = asyncio.run(run())
    assert pve.state.tasks == [] and pve.state.guests[100].status == "running", (code, message)
    assert code == "another_machine", (code, message)


def test_a_power_command_that_is_sent_again_after_a_401_asks_again_whose_number_it_is(pve: FakeProxmox) -> None:
    async def run() -> tuple[str, str]:
        async with guest_of(pve.guest_url()) as guest:
            signed_in, pve.state.refuses_once, pve.state.version_takes = pve.state.requests.count("GET /version"), "/status/stop", 1.0
            stopping = asyncio.create_task(as_it_was_answered(guest.act("atx_power_long")))
            await until(lambda: pve.state.requests.count("GET /version") > signed_in, "it never signed in again")
            another_guest(pve)
            return await stopping

    code, message = asyncio.run(run())
    assert pve.state.tasks == [] and pve.state.guests[100].status == "running", (code, message)
    assert code == "another_machine", (code, message)


@pytest.mark.parametrize("lost", [502, 504, 596, 597, "timeout", "dropped"])
def test_a_power_command_whose_last_question_got_no_answer_was_not_sent_and_is_said_so(pve: FakeProxmox, lost: int | str) -> None:
    """The question is asked in the command's own request: its lost answer was taken for the command's, which "may have been done"."""

    async def run() -> tuple[str, str]:
        async with guest_of(pve.guest_url()) as guest:
            asks, answered = guest._same_guest, list[None]()

            async def no_answer(urgent: bool) -> None:
                if answered:
                    raise KvmError(str(lost), "Device did not respond in time", 504)
                await asks(urgent=urgent)
                answered.append(None)

            if isinstance(lost, int):
                pve.state.config_answers = [0, lost]
            else:
                guest._same_guest = no_answer
            return await as_it_was_answered(guest.act("atx_power_long"))

    code, message = asyncio.run(run())
    assert pve.state.tasks == [] and not [one for one in pve.state.requests if one.startswith("POST")]
    assert (code, message[:17]) == ("action_failed", "Nothing was sent:"), (code, message)


# --- one that is far off -------------------------------------------------------------------------------------------


@contextlib.asynccontextmanager
async def far_off(port: int, takes: float) -> AsyncIterator[int]:
    """The device at `port` over a way on which every new line takes `takes` seconds to be there: the port to use."""
    flows: set[asyncio.Task[Any]] = set()

    async def carry(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        with contextlib.suppress(OSError):
            writer.close()

    async def line(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(takes)
        there, on = await asyncio.open_connection("127.0.0.1", port)
        for one in (asyncio.create_task(carry(reader, on)), asyncio.create_task(carry(there, writer))):
            flows.add(one)
            one.add_done_callback(flows.discard)

    server = await asyncio.start_server(line, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        for one in list(flows):
            one.cancel()
        await asyncio.gather(*flows, return_exceptions=True)


def test_a_kvm_far_off_is_refused_none_of_it(tmp_path: Path) -> None:
    fake = FakeKvm(FakeState(ports=TWO, msd=True, msd_images=images(), atx=True, computer_on=False, computer_follows=True), tls_dir=tmp_path / "kvm").start()

    async def run() -> list[tuple[str, str]]:
        async with far_off(fake.port, 0.8) as port, client_of(f"https://127.0.0.1:{port}", tls="insecure") as device:
            return [
                await as_it_was_answered(device.media_mount(DEBIAN, drive="cd", writable=False, by="ann")),
                await as_it_was_answered(device.act("atx_power", if_off=True)),
                await as_it_was_answered(device.media_unmount(DEBIAN)),
            ]

    try:
        said = asyncio.run(run())
        assert [code for code, _ in said] == ["done"] * 3, said
        assert fake.state.actions == ["atx power"] and [one.split("?")[0].split(" ")[0] for one in fake.state.msd_calls] == ["set_params", "set_connected", "set_connected"]
    finally:
        fake.stop()


def test_a_proxmox_far_off_is_refused_none_of_it(pve: FakeProxmox) -> None:
    async def run() -> tuple[str, str]:
        async with far_off(pve.port, 0.8) as port, guest_of(pve.guest_url().replace(str(pve.port), str(port))) as guest:
            return await as_it_was_answered(guest.act("atx_power_long"))

    assert asyncio.run(run())[0] == "done" and pve.state.guests[100].status == "stopped"
