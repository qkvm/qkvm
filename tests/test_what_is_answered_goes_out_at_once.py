"""What the wall writes to a browser goes out at once (TCP_NODELAY on every connection that comes in), and what it writes to a
KVM too (on those it makes and keeps for keys, pointer and pictures).

Without it the system keeps a small last piece of an answer back until the browser has said that it has the piece before,
40 ms late or more: found in the two versions run side by side before 0.5.0, where one picture in twenty came that much later.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import ssl
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from qkvm import cli, kvm, netbind, redfish, rfb
from tests import ServerThread
from tests.fake_kvm import make_device_certificate
from tests.fake_redfish import FakeBmc
from websockets.asyncio.server import serve


async def _app(scope: Any, receive: Any, send: Any) -> None:
    if scope["type"] == "http":
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"2")],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("secure", [False, True], ids=["plain", "https"])
def test_every_connection_that_comes_in_sends_what_is_written_at_once(
    address: str, secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    said: list[int] = []
    made = cli.Http.connection_made

    def noted(self: cli.Http, transport: asyncio.Transport) -> None:
        made(self, transport)
        said.append(
            transport.get_extra_info("socket").getsockopt(
                socket.IPPROTO_TCP, socket.TCP_NODELAY
            )
        )

    monkeypatch.setattr(cli.Http, "connection_made", noted)
    try:
        (listening,) = netbind.open_sockets(
            [address], 0
        )  # (as the program opens its own)
    except netbind.BindError as ex:
        if address != "::1":
            raise
        pytest.skip(f"no IPv6 on this computer: {ex}")
    port = listening.getsockname()[1]
    tls: dict[str, Any] = {}
    if secure:
        certificate, key = make_device_certificate(tmp_path)
        tls = {"ssl_certfile": str(certificate), "ssl_keyfile": str(key)}
    web = uvicorn.Server(
        uvicorn.Config(_app, **{**cli.SERVER_OPTIONS, "log_level": "error"}, **tls)
    )
    serving = ServerThread(
        "the web server", lambda: web.run(sockets=[listening]), lambda: web.started
    )
    serving.start()
    try:
        host = f"[{address}]" if ":" in address else address
        with httpx.Client(verify=False, timeout=10, trust_env=False) as browser:
            assert (
                browser.get(f"{'https' if secure else 'http'}://{host}:{port}/").text
                == "ok"
            )
    finally:
        web.should_exit = True
        serving.join(timeout=10)
    assert said and all(said), said


@pytest.fixture
def a_name_as_windows_gives_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """A host's name leads to its addresses without a word of TCP, as in Windows: asyncio then leaves the option off."""
    asked = socket.getaddrinfo

    def told(host: Any, *more: Any, **said: Any) -> Any:
        found = asked(host, *more, **said)
        if host != "localhost":
            return found
        return [
            (family, kind, 0, name, address)
            for family, kind, _, name, address in found
            if family == socket.AF_INET
        ]

    monkeypatch.setattr(socket, "getaddrinfo", told)


def at_once(transport: asyncio.BaseTransport) -> bool:
    sock = transport.get_extra_info("socket")
    return bool(sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))


def with_tls(folder: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """TLS for a stand-in, and for whoever connects to it."""
    here = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    here.load_cert_chain(*make_device_certificate(folder))
    return here, kvm.unverified_context()


async def by_websocket(folder: Path, secure: bool) -> bool:
    here, there = with_tls(folder) if secure else (None, None)

    async def stay(ws: Any) -> None:
        await ws.wait_closed()

    async with serve(stay, "127.0.0.1", 0, ssl=here) as server:
        port = server.sockets[0].getsockname()[1]
        address = f"{'wss' if secure else 'ws'}://localhost:{port}/"
        async with kvm.ws_connect(address, ssl=there) as ws:
            return at_once(ws.transport)


async def by_vnc(folder: Path, secure: bool) -> bool:
    here, there = with_tls(folder) if secure else (None, None)

    async def stay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(OSError):
            await reader.read()
        writer.close()

    async with await asyncio.start_server(stay, "127.0.0.1", 0, ssl=here) as server:
        port = server.sockets[0].getsockname()[1]
        stream = await rfb.open_tcp("localhost", port, there, 10)
        try:
            return at_once(stream._writer.transport)
        finally:
            await stream.close()


async def by_redfish(folder: Path, secure: bool) -> bool:
    bmc = FakeBmc(tls_dir=folder if secure else None).start()
    try:
        url = bmc.url.replace("127.0.0.1", "localhost")
        device = redfish.RedfishDevice(
            kvm.DeviceSpec(
                id="ab12",
                name="Server",
                base_url=url,
                username="admin",
                password="secret",
                kind="redfish",
            )
        )
        try:
            connection = (await device._open_line()).give()
            found = at_once(connection)
            connection.abort()
            return found
        finally:
            await device.close()
    finally:
        await asyncio.to_thread(bmc.stop)  # (not on this loop: the server ends once the connection is closed, which this loop does)


@pytest.mark.usefixtures("a_name_as_windows_gives_it")
@pytest.mark.parametrize("secure", [False, True], ids=["plain", "https"])
@pytest.mark.parametrize("made", [by_websocket, by_vnc, by_redfish])
def test_a_line_to_a_kvm_by_its_name_sends_what_is_written_at_once(
    made: Callable[[Path, bool], Awaitable[bool]], secure: bool, tmp_path: Path
) -> None:
    async def run() -> bool:
        return await made(tmp_path, secure)

    assert asyncio.run(run())
