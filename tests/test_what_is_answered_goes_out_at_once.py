"""What the wall writes to a browser goes out at once (TCP_NODELAY on every connection that comes in).

Without it the system keeps a small last piece of an answer back until the browser has said that it has the piece before,
40 ms late or more: found in the two versions run side by side before 0.5.0, where one picture in twenty came that much later.
"""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from qkvm import cli, netbind
from tests import ServerThread
from tests.fake_kvm import make_device_certificate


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
