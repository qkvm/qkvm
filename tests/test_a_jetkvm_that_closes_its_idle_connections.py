"""A JetKVM that closed the connections the wall keeps to it while they sat idle is there, and says which it is.

The wall asks a JetKVM a few things over HTTP: which one it is, before every connection for its picture, and whether it is
there at all, for the alerts. Such a question that went out on a connection the JetKVM had closed got no answer, and that
was taken for the JetKVM's: its picture did not come at the first try, and an alert's look found it gone. Seen on Windows
over HTTPS, where the HTTP library does not notice such an end by itself. A question that changes nothing is asked again now,
until it goes out on a connection made for it, as a kvmd KVM's is. What may have been done is never sent twice.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import jetkvm, kvm
from qkvm.kvm import DeviceSpec
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.test_a_kvm_that_closes_its_idle_connections_together import Closer

CLOSED = pytest.mark.parametrize("reset", [False, True], ids=["closed", "reset"])


def behind_a_closer(reset: bool, test: Any, password: str = "secret", set_up: bool = True) -> FakeJetKvm:
    fake = FakeJetKvm(JetState(password=password, setup=set_up)).start()

    async def inside() -> None:
        box = Closer(fake.port, reset)
        port = await box.start()
        device = jetkvm.JetKvmDevice(DeviceSpec("jet", "jet", f"http://127.0.0.1:{port}", "", password, kind="jetkvm"))
        try:
            await test(device, box)
        finally:
            await device.close()
            await box.close()

    try:
        asyncio.run(inside())
    finally:
        fake.stop()
    return fake


async def keep_two(device: jetkvm.JetKvmDevice, box: Closer) -> None:
    """Two connections kept: two questions at once, each on one of its own."""
    await asyncio.gather(device._said_to_anybody(), device._said_to_anybody())
    assert len(box.flows) >= 2, "two questions at once went out on a connection each, both kept from then on"


@CLOSED
def test_every_question_after_the_jetkvm_closed_its_kept_connections_is_answered(reset: bool) -> None:
    async def test(device: jetkvm.JetKvmDevice, box: Closer) -> None:
        token = await device._login()
        for question in (
            lambda: device._own_number(token),  # which it is, before every connection for its picture
            lambda: device._said_to_anybody(),  # which kind it is, and whether it was ever set up
        ):
            await keep_two(device, box)
            before = box.ended
            box.close_kept()
            assert await question()
            assert box.ended - before == 2, "both kept connections were tried, and then one made for it"

    behind_a_closer(reset, test)


@CLOSED
def test_a_jetkvm_nobody_has_set_up_says_so_after_it_closed_its_kept_connections(reset: bool) -> None:
    async def test(device: jetkvm.JetKvmDevice, box: Closer) -> None:
        await keep_two(device, box)
        box.close_kept()
        assert await device._fresh_from_its_box()
        assert box.ended == 2

    behind_a_closer(reset, test, set_up=False)


@CLOSED
def test_the_look_for_the_alerts_finds_a_jetkvm_that_closed_its_kept_connections_there(reset: bool) -> None:
    async def test(device: jetkvm.JetKvmDevice, box: Closer) -> None:
        await keep_two(device, box)
        there = await device.probe()
        assert there != "offline"
        await keep_two(device, box)
        box.close_kept()
        assert await device.probe() == there
        assert box.ended == 2

    behind_a_closer(reset, test)


@CLOSED
def test_a_jetkvm_without_a_password_says_its_number_after_it_closed_its_kept_connections(reset: bool) -> None:
    async def test(device: jetkvm.JetKvmDevice, box: Closer) -> None:
        await keep_two(device, box)
        box.close_kept()
        assert await device._number_to_anybody()
        assert box.ended == 2

    behind_a_closer(reset, test, password="")


@CLOSED
def test_a_sign_in_on_a_connection_the_jetkvm_closed_is_never_sent_twice(reset: bool) -> None:
    async def test(device: jetkvm.JetKvmDevice, box: Closer) -> None:
        await keep_two(device, box)
        before = box.ended
        real = device._number_to_anybody

        async def asked_first() -> str | None:
            said = await real()
            await keep_two(device, box)
            box.close_kept()  # (closed between the question before a sign-in and the sign-in)
            return said

        device._number_to_anybody = asked_first  # type: ignore[method-assign]
        with pytest.raises(kvm.KvmError):
            await device._login()
        assert box.ended - before == 1  # (tried once: the password may have been taken)

    assert behind_a_closer(reset, test).state.logins == 0


def test_a_jetkvm_that_ends_a_connection_made_for_the_question_is_not_asked_again() -> None:
    # It is not one that sat idle: that is what the JetKVM says now, and it is taken at its word at once.
    asked = 0

    async def ends(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal asked
        await reader.readuntil(b"\r\n\r\n")
        asked += 1
        writer.close()

    async def check() -> None:
        server = await asyncio.start_server(ends, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        device = jetkvm.JetKvmDevice(DeviceSpec("jet", "jet", f"http://127.0.0.1:{port}", "", "secret", kind="jetkvm"))
        try:
            with pytest.raises(httpx.RemoteProtocolError):
                await device._ask("/device/status", kvm.MAX_PROBE)
            assert asked == 1
            assert await device.probe() == "offline"
            assert asked == 2
        finally:
            await device.close()
            server.close()

    asyncio.run(check())


def test_over_https_a_question_after_its_web_server_ended_an_idle_connection_is_answered(tmp_path: Path) -> None:
    # A web server that ends a connection by its own time (uvicorn's is five seconds idle; one here). On Windows the next question
    # went out on it and came to nothing.
    fake = FakeJetKvm(JetState(), tls_dir=tmp_path)
    fake._server.config.timeout_keep_alive = 1
    fake.start()

    async def check() -> None:
        device = jetkvm.JetKvmDevice(DeviceSpec("jet", "jet", fake.url, "", "secret", kind="jetkvm", tls="off"))
        try:
            token = await device._login()
            assert await device._own_number(token)
            await asyncio.sleep(2.5)
            assert await device._own_number(token)
        finally:
            await device.close()

    try:
        asyncio.run(check())
    finally:
        fake.stop()
