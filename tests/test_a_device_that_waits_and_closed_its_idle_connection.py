"""A device whose password was refused is asked every half minute whether it is there. Where that question goes out on a
connection kept from before that the device has closed, nothing comes back, which says nothing of whether it is there: the
question is asked again on a connection made for it, by the rule every look has (kvm.Device._ask).

As the program's times are, the HTTP library has let such a connection go by then (both are thirty seconds), and the question
goes out on a new one. This holds whatever those two are. What is asked again is that question alone: nobody is signed in, and
neither the password nor a session goes out.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from qkvm import kvm
from tests.test_a_kvm_that_closes_its_idle_connections_together import Closer
from tests.test_a_password_a_device_rejects_again_and_again import KINDS

SECRETS = {"authorization", "cookie", "x-auth-token"}  # the headers a password, its answer or a session goes out in, by kind


def half_a_minute_later(device: kvm.Device) -> None:
    assert device._heard_at is not None
    device._heard_at -= kvm.STILL_THERE_EVERY


@pytest.mark.parametrize("reset", [False, True], ids=["closed", "reset"])
@pytest.mark.parametrize("kind", list(KINDS))
def test_a_device_that_refused_its_password_and_closed_its_idle_connection_is_there(kind: str, reset: bool) -> None:
    stand_in, make = KINDS[kind]
    server = stand_in().start()

    async def run() -> None:
        box = Closer(server.port, reset)
        port = await box.start()
        device, logins, set_password = make(SimpleNamespace(url=f"http://127.0.0.1:{port}", state=server.state))
        set_password("changed on the device")
        sent: list[httpx.Request] = []
        real = device._send

        async def send(client: httpx.AsyncClient, request: httpx.Request, limit: int, within: float | None = None) -> httpx.Response:
            sent.append(request)
            return await real(client, request, limit, within)

        device._send = send  # type: ignore[method-assign]
        try:
            first = await device._read_status()
            assert first["state"] == "auth", first
            offered = logins()
            assert offered >= 1  # (it was asked with the password, and said no)
            half_a_minute_later(device)
            assert (await device._read_status())["state"] == "auth"  # (and the connection that went out on is kept)
            for _ in range(2):  # (the next one kept, too)
                box.close_kept()
                half_a_minute_later(device)
                sent.clear()
                before = box.ended
                said = await device._read_status()
                assert (said["state"], said["error"]["code"]) == (first["state"], first["error"]["code"]), said
                assert device._down_error is None, "and nothing was noted as a failure"
                ended = box.ended - before
                assert 1 <= ended <= (device.LIMITS.max_keepalive_connections or 0), "it went out on what was kept"
                # The same question again, and nothing else.
                assert len(sent) == ended + 1 and len({(each.method, str(each.url)) for each in sent}) == 1
                for each in sent:
                    assert each.method == "GET" and not each.content and not SECRETS & {name.lower() for name in each.headers}, each.headers
                assert logins() == offered
        finally:
            await device.close()
            await box.close()

    try:
        asyncio.run(run())
    finally:
        server.stop()


@pytest.mark.parametrize("kind", list(KINDS))
def test_a_device_that_ends_a_connection_made_for_the_question_is_taken_at_its_word(kind: str) -> None:
    asked = 0

    async def ends(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal asked
        await reader.readuntil(b"\r\n\r\n")
        asked += 1
        writer.close()

    async def run() -> None:
        server = await asyncio.start_server(ends, "127.0.0.1", 0)
        state: Any = SimpleNamespace(logins=0, password="")
        device = KINDS[kind][1](SimpleNamespace(url=f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}", state=state))[0]
        try:
            gone = await device._gone_meanwhile("/")
            assert gone is not None and gone.code == "dropped" and asked == 1
        finally:
            await device.close()
            server.close()

    asyncio.run(run())
