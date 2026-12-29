"""Things that must hold however the outside world behaves: hostile devices, simultaneous changes, unsigned updates."""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn

from qkvm import cli, kvm, netbind, server, update, vault
from tests.conftest import THE_COMPUTERS_OWN
from qkvm.core import Core
from qkvm.kvm import KvmError, bounded
from qkvm.server import _CHANGES, create_app
from qkvm.update import UpdateError, Updater
from tests import PREPARING, ServerThread
from tests.test_discover import searched
from tests.fake_github import FakeGitHub, make_wheel
from tests.fake_kvm import FakeKvm
from tests.own_ports import no_more_calls
from tests.standstills import once_more_where_it_stood_still
from tests.test_users import OTHER, visitor
from tests.test_wall import CSRF, PASSWORD, add, snap, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "FRAME_MIN_AGE", 0)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 10)
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    server = FakeKvm().start()
    yield server
    server.stop()


class AsItCame(httpx.AsyncByteStream):
    """A body handed over the way a device's arrives: as it was sent, unpacked by nobody yet."""

    def __init__(self, body: bytes) -> None:
        self._body = body

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._body


def answer_with(body: bytes, headers: dict[str, str] | None = None, asked: list[httpx.Request] | None = None) -> httpx.AsyncClient:
    """A client whose every request is answered with `body`, as a device of our choosing would. `asked`: the requests it got."""

    def reply(request: httpx.Request) -> httpx.Response:
        if asked is not None:
            asked.append(request)
        return httpx.Response(200, stream=AsItCame(body), headers={"content-length": str(len(body)), **(headers or {})})

    return httpx.AsyncClient(transport=httpx.MockTransport(reply), base_url="http://device")


def test_an_answer_is_read_only_up_to_the_limit() -> None:
    async def run() -> None:
        async with answer_with(b"x" * 500) as client:
            reply = await bounded(client, client.build_request("GET", "/"), 500)
            assert reply.content == b"x" * 500 and reply.status_code == 200
            with pytest.raises(KvmError):
                await bounded(client, client.build_request("GET", "/"), 499)
        # A few bytes on the wire that unpack to megabytes are measured by what they unpack to.
        bomb = gzip.compress(b"\0" * 5_000_000)
        assert len(bomb) < 10_000
        async with answer_with(bomb, {"content-encoding": "gzip"}) as client:
            with pytest.raises(KvmError):
                await bounded(client, client.build_request("GET", "/"), 100_000)
            small = gzip.compress(b'{"ok": true}')
        async with answer_with(small, {"content-encoding": "gzip", "set-cookie": "auth_token=abc"}) as client:
            reply = await bounded(client, client.build_request("GET", "/"), 100_000)
            assert reply.json() == {"ok": True}  # unpacked once, not twice
            assert reply.cookies.get("auth_token") == "abc"

    asyncio.run(run())


def test_a_packed_answer_is_unpacked_no_further_than_the_limit() -> None:
    # The HTTP library unpacks whatever arrives in one go, however much comes out of it, and hands that
    # over to be counted: a hundred bytes on the wire were megabytes in memory before anything was refused.
    # So unpacking is not left to it. A device is asked not to pack; what one packs all the same is
    # unpacked here, a piece at a time, and never beyond what is accepted.
    import tracemalloc
    import zlib

    async def refused(body: bytes, packing: str) -> str:
        async with answer_with(body, {"content-encoding": packing}) as client:
            with pytest.raises(KvmError) as error:
                await bounded(client, client.build_request("GET", "/"), 100_000)
        return error.value.code

    async def run() -> None:
        once = gzip.compress(bytes(16 << 20))
        assert len(once) < 20_000
        asked: list[httpx.Request] = []
        async with answer_with(once, {"content-encoding": "gzip"}, asked) as client:
            tracemalloc.start()
            try:
                with pytest.raises(KvmError) as error:
                    await bounded(client, client.build_request("GET", "/"), 100_000)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        assert error.value.code == "dropped"
        assert peak < 1_000_000, f"{peak} bytes were held while an answer of at most 100 000 was read"
        assert [request.headers.get("accept-encoding") for request in asked] == ["identity"]  # asked not to pack at all

        # Packed twice, or in a way nobody offers to unpack: not unpacked at all. ("dropped", like a connection
        # that broke off: what is tried again after it is tried with a pause that grows, a sign-in above all.)
        assert await refused(gzip.compress(once), "gzip, gzip") == "dropped"
        assert await refused(once, "gzip, deflate") == "dropped"
        assert await refused(zlib.compress(b'{"ok": true}'), "deflate") == "dropped"
        assert await refused(once, "br") == "dropped"
        # Said to be packed, and is not: the device's mistake, and said as that.
        assert await refused(b"this was never packed", "gzip") == "dropped"
        assert await refused(gzip.compress(b"x" * 5000)[:-12], "gzip") == "dropped"  # ...or it stops before its end
        assert await refused(once[: len(once) // 2], "gzip") == "dropped"  # (half of too much is still too much)
        # What arrives and yields nothing is read no further than a little over the limit, not for as long as there is time.
        nothing = bytes([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]) + bytes([0, 0, 0, 255, 255]) * 60_000  # a gzip header, then 300 kB of blocks with nothing in them
        assert await refused(nothing, "gzip") == "dropped"
        # Nothing at all, said to be packed, is an answer with nothing in it.
        async with answer_with(b"", {"content-encoding": "gzip"}) as client:
            assert (await bounded(client, client.build_request("GET", "/"), 100_000)).content == b""

        # gzip under its other name, "identity" said out loud, and something after the end of what was packed: all read.
        small = gzip.compress(b'{"ok": true}')
        for body, packing in ((small, "x-gzip"), (small, "GZip"), (b'{"ok": true}', "identity"), (small + b"and more", "gzip")):
            async with answer_with(body, {"content-encoding": packing}) as client:
                reply = await bounded(client, client.build_request("GET", "/"), 100_000)
                assert reply.json() == {"ok": True}, packing
        # Exactly as much as is accepted is accepted, packed or not.
        async with answer_with(gzip.compress(b"x" * 500), {"content-encoding": "gzip"}) as client:
            assert (await bounded(client, client.build_request("GET", "/"), 500)).content == b"x" * 500
            with pytest.raises(KvmError):
                await bounded(client, client.build_request("GET", "/"), 499)

    asyncio.run(run())


def test_a_download_is_counted_as_it_is_sent_and_not_taken_packed(tmp_path: Path) -> None:
    # The same for what an update is made of: its size is that of what was sent, and nothing unpacks it on the way.
    updater = Updater(tmp_path, "someone/qkvm", keys=())

    async def run() -> None:
        async with answer_with(gzip.compress(bytes(16 << 20)), {"content-encoding": "gzip"}) as client:
            with pytest.raises(UpdateError, match="packed"):
                await updater._fetch(client, "http://files/wheel", 100_000)
        async with answer_with(b"x" * 501) as client:
            assert await updater._fetch(client, "http://files/wheel", 501) == (200, b"x" * 501)
            with pytest.raises(UpdateError, match="larger"):
                await updater._fetch(client, "http://files/wheel", 500)

    asyncio.run(run())


def test_a_kvm_that_sends_too_much_is_cut_off(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    with wall(tmp_path) as client:
        device = add(client, fake.url)
        assert client.get(snap(device)).status_code == 200
        monkeypatch.setattr(kvm, "MAX_PICTURE", 300)  # smaller than any picture the stand-in sends
        refused = client.get(snap(device))
        assert refused.status_code == 502 and refused.json()["code"] == "dropped"
        monkeypatch.setattr(kvm, "MAX_PICTURE", 32 * 1024 * 1024)
        monkeypatch.setattr(kvm, "MAX_REPLY", 20)  # ...and smaller than any status it sends
        assert client.get("/api/v1/status").json()[device]["state"] == "offline"
        assert client.get("/api/v1/wall").status_code == 200  # the wall itself is unharmed


def test_what_a_device_says_about_itself_is_not_taken_at_face_value(tmp_path: Path, fake: FakeKvm) -> None:
    fake.state.hostname = "rack-3" + chr(10) + "2026-10-07 qkvm WARNING admin signed in from 6.6.6.6" + chr(27) + "[31m"
    fake.state.model = {"not": "a name"}
    with wall(tmp_path) as client:
        made = client.post("/api/v1/devices", json={"url": fake.url, "password": "secret"}).json()
        device = made["device"]["id"]
        name = made["device"]["name"]
        assert chr(10) not in name and chr(27) not in name and name.startswith("rack-3 2026")  # one line: nothing to forge a log entry with
        assert made["about"]["model"] is None
        assert client.get("/api/v1/status").json()[device]["about"]["model"] is None

        # A "picture" that is a web page would be shown to whoever opens the picture's address.
        fake.state.picture_type = "text/html"
        refused = client.get(snap(device))
        assert refused.status_code == 502 and "not a picture" in refused.json()["message"]
        fake.state.picture_type = "image/png; charset=binary"
        assert client.get(snap(device)).headers["content-type"] == "image/png"


class LiveWall:
    """The app on a real localhost port, for what needs a real connection: a request that stops halfway."""

    def __init__(self, data: Path, **options: Any) -> None:
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self.port: int = self._sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.core = Core(data)
        config = uvicorn.Config(create_app(self.core), **{"log_level": "error", "access_log": False, **options})
        self._server = uvicorn.Server(config)
        self._serving = ServerThread("the wall", lambda: self._server.run(sockets=[self._sock]), lambda: self._server.started)

    def __enter__(self) -> LiveWall:
        self._serving.start()  # (as every stand-in: a minute on a loaded computer, and why, where its thread ended)
        return self

    def __exit__(self, *_: object) -> None:
        self._server.should_exit = True
        self._serving.join(timeout=10)


# How a wall started for the pages' tests (test_in_a_browser.a_wall) keeps a connection between requests: as the program
# does (cli.SERVER_OPTIONS), longer than the script beside it (httpx: five seconds), so that the script lets go first, as
# the program means whoever is in front of it to. Uvicorn's own is five seconds as well: the script's request on a
# connection that had sat idle while a browser ran, 5.4 s on the PC this was written on, was reset as the wall let go of
# it, on a loaded runner (the push test, GitHub's Linux runner, 2026-11-16: httpx.ReadError, ECONNRESET).
KEPT_AS_THE_PROGRAM: dict[str, Any] = {"timeout_keep_alive": cli.SERVER_OPTIONS["timeout_keep_alive"]}


def test_a_wall_started_for_the_pages_keeps_a_connection_longer_than_the_script_beside_it(tmp_path: Path) -> None:
    script_keeps = httpx.Limits().keepalive_expiry  # (httpx's own, as every script of the tests has it)
    assert script_keeps is not None
    longer = httpx.Limits(keepalive_expiry=script_keeps + 60)  # (this one holds on: what the wall does is seen)
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, timeout=10, limits=longer) as holding:
        first = holding.get("/healthz").extensions["network_stream"].get_extra_info("client_addr")
        time.sleep(script_keeps + 0.5)  # idle a little longer than a script keeps a connection
        again = holding.get("/healthz").extensions["network_stream"].get_extra_info("client_addr")
        assert again == first, "the wall let go of the connection before a script beside it would have"


def test_a_request_sent_only_halfway_holds_up_nobody_else(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "BODY_TIMEOUT", 6.0)
    with LiveWall(tmp_path) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=10) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}, timeout=PREPARING).status_code == 200
        # Somebody who is not signed in starts a request that changes things, and never finishes sending it.
        stalled = socket.create_connection(("127.0.0.1", live.port))
        head = "POST /api/v1/recover HTTP/1.1|Host: 127.0.0.1|X-QKVM: 1|Content-Type: application/json|Content-Length: 60000||{"
        stalled.sendall(head.replace("|", chr(13) + chr(10)).encode())
        time.sleep(0.3)
        started = time.monotonic()
        assert admin.put("/api/v1/alerts", json={"enabled": False}).status_code == 200  # changes still go through
        assert admin.post("/api/v1/users", json={"name": "olga", "role": "viewer", "password": OTHER}).status_code == 201
        assert time.monotonic() - started < 5.0  # ...at once, not when the other gives up
        stalled.settimeout(30)
        assert stalled.recv(32).startswith(b"HTTP/1.1 408")  # and the unfinished request is not waited for forever
        stalled.close()


def test_odd_input_before_sign_in_is_refused_not_crashed_on(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path, sign_in=False, address="10.0.0.9", setup_code=True) as stranger:
        # A setup code with a character outside ASCII: wrong like any other wrong code.
        reply = stranger.post("/api/v1/setup", json={"password": PASSWORD, "setup_code": "1234567" + chr(233)})
        assert (reply.status_code, reply.json()["code"]) == (403, "bad_setup_code")
        # An Origin header that is not an address: a cross-site request like any other, security headers and all.
        reply = stranger.post("/api/v1/login", json={"password": PASSWORD}, headers={"origin": "http://["})
        assert (reply.status_code, reply.json()["code"]) == (403, "forbidden")
        assert "frame-ancestors 'none'" in reply.headers["content-security-policy"]
        assert reply.headers["x-content-type-options"] == "nosniff"
    with wall(tmp_path / "second") as admin:
        device = add(admin, fake.url)
        odd = admin.post(f"/api/v1/devices/{device}/trust", json={"fingerprint": "AB:" + chr(233)})
        assert odd.status_code in (200, 409, 502)  # http device: nothing to trust; the point is that it is not a 500


def test_a_device_cannot_hand_out_a_session_token_that_breaks_requests(tmp_path: Path, fake: FakeKvm) -> None:
    fake.state.token_reply = "t" + chr(0x20AC) + chr(10) + "x"  # a euro sign and a line break
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/devices", json={"url": fake.url, "password": "secret"})
        assert (reply.status_code, reply.json()["code"]) == (422, "no_sign_in") and "no session token" in reply.json()["message"]
        fake.state.token_reply = None
        assert admin.post("/api/v1/devices", json={"url": fake.url, "password": "secret"}).status_code == 201


def test_two_simultaneous_changes_cannot_both_win(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        second = visitor(admin, 50040)
        assert second.post("/api/v1/login", json={"password": "correct horse battery"}).status_code == 200
        new_account = {"name": "olga", "role": "operator", "password": OTHER}
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda browser: browser.post("/api/v1/users", json=new_account), [admin, second]))
        assert sorted(reply.status_code for reply in replies) == [201, 409]
        assert [u["name"] for u in admin.get("/api/v1/users").json()["users"]] == ["admin", "olga"]


def test_which_requests_are_handled_one_at_a_time() -> None:
    for change in (
        "POST /api/v1/users", "PUT /api/v1/users/ab12", "DELETE /api/v1/users/ab12", "DELETE /api/v1/devices/ab12",
        "POST /api/v1/actions", "PUT /api/v1/actions/ab12", "DELETE /api/v1/actions/ab12", "PUT /api/v1/settings", "PUT /api/v1/update",
        "PUT /api/v1/alerts", "POST /api/v1/setup", "POST /api/v1/totp/enable",
    ):  # fmt: skip
        assert _CHANGES.fullmatch(change), change
    for other in (
        "POST /api/v1/devices/ab12/actions",  # typing a long text on one KVM must not hold up everything else
        # These talk to the KVM first, which can take seconds, and take their turn only for what they save
        # (see tests/test_load.py).
        "POST /api/v1/devices", "PUT /api/v1/devices/ab12", "POST /api/v1/devices/ab12/trust",
        # These check a password or the recovery key first (a deliberate half second, and anybody may send /recover), and
        # take their turn only for the change (see tests/test_a_password_being_checked_holds_up_no_change.py).
        "POST /api/v1/password", "POST /api/v1/recover", "POST /api/v1/recovery", "POST /api/v1/totp/disable", "POST /api/v1/totp/codes",
        "POST /api/v1/login", "POST /api/v1/logout", "POST /api/v1/discover", "POST /api/v1/update/install", "GET /api/v1/users",
        "POST /api/v1/alerts/test",
    ):  # fmt: skip
        assert not _CHANGES.fullmatch(other), other


def test_an_update_nobody_signed_is_not_installed_unasked(tmp_path: Path) -> None:
    github = FakeGitHub().start()
    try:
        github.publish("2.0.0", make_wheel("2.0.0"))
        cautious = Updater(tmp_path, github.repo, api=github.url, keys=(), current="1.0.0")

        async def run() -> None:
            await cautious.check()
            assert cautious.available and cautious.view()["installable"] is False
            with pytest.raises(UpdateError, match="--allow-unsigned-updates"):
                await cautious.install()

        asyncio.run(run())
        assert not (tmp_path / "updates").exists() or not any((tmp_path / "updates").iterdir())  # nothing was unpacked
        assert Updater(tmp_path, github.repo, api=github.url, keys=(), allow_unsigned=True).view()["installable"] is True
    finally:
        github.stop()


def test_the_tailscale_tool_is_never_taken_from_the_current_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "tailscale.exe" if os.name == "nt" else "tailscale"
    here = tmp_path / "started-here"
    here.mkdir()
    (here / name).write_text("not the real one")
    monkeypatch.chdir(here)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "nothing-installed"))
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "relative/bin"]))
    monkeypatch.setattr(netbind, "tailscale_command", THE_COMPUTERS_OWN["tailscale_command"])  # (the real lookup, over conftest's nothing)
    if os.name != "nt" and Path("/Applications/Tailscale.app").exists():
        pytest.skip("a real Tailscale is installed in its standard place")
    assert netbind.tailscale_command() is None
    installed = tmp_path / "bin"
    installed.mkdir()
    (installed / name).write_text("the installed one")
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(installed)]))
    assert netbind.tailscale_command() == str(installed / name)


# --- behind a proxy ------------------------------------------------------------------------------------


def test_a_proxy_that_was_named_is_believed_about_who_is_calling_and_no_other(tmp_path: Path) -> None:
    # Behind a reverse proxy on another address every visitor arrives from the proxy's address. Unless
    # qKVM is told that it is one, five wrong passwords by anybody lock everybody out, and the cookie
    # goes out as if the visitor had come without HTTPS.
    from tests.test_wall import PASSWORD, wall

    def sign_in(client: Any, password: str, came_from: str) -> Any:
        return client.post("/api/v1/login", json={"password": password}, headers={"X-Forwarded-For": came_from, "X-Forwarded-Proto": "https"})

    with wall(tmp_path):
        pass  # set up, from this computer
    with wall(tmp_path, sign_in=False, address="172.18.0.2") as client:  # not named: what it says about its visitors is not believed
        assert [sign_in(client, "wrong", "198.51.100.7").status_code for _ in range(5)] == [401] * 5
        assert sign_in(client, PASSWORD, "203.0.113.9").status_code == 429  # one address, as far as qKVM can tell

    core_options = {"trusted_proxies": ("172.18.0.0/16",)}
    with wall(tmp_path, sign_in=False, address="172.18.0.2", **core_options) as client:
        assert [sign_in(client, "wrong", "198.51.100.7").status_code for _ in range(5)] == [401] * 5
        assert sign_in(client, "wrong", "198.51.100.7").status_code == 429  # the one who guessed is locked out
        welcome = sign_in(client, PASSWORD, "203.0.113.9")  # and nobody else is
        assert welcome.status_code == 200
        assert "secure" in welcome.headers["set-cookie"].lower()  # the visitor came over HTTPS, the proxy says
        # Read from the right: what the visitor wrote into the header themselves comes before what the proxy added.
        assert sign_in(client, "wrong", "203.0.113.50, 198.51.100.7").status_code == 429
        entries = client.core.audit.tail(50)  # type: ignore[attr-defined]
        seen_from = [entry["ip"] for entry in entries if entry["event"] == "login_failed"]
        # The log, newest first: it names the one who guessed, and the proxy for as long as that was not believed.
        assert seen_from == ["198.51.100.7"] * 5 + ["172.18.0.2"] * 5


def test_once_a_proxy_is_named_this_computer_is_not_believed_as_one_unasked(tmp_path: Path) -> None:
    # A proxy on the same computer is believed without an option, so that one works as it comes. But so is
    # any program there that says it is one: each wrong guess "from" another address, never locked out, and
    # the activity log naming addresses of its choosing. Whoever names their proxies has said who is believed.
    from tests.test_wall import PASSWORD, wall

    def sign_in(client: Any, password: str, came_from: str) -> Any:
        return client.post("/api/v1/login", json={"password": password}, headers={"X-Forwarded-For": came_from})

    with wall(tmp_path):
        pass
    with wall(tmp_path, sign_in=False, address="127.0.0.1", trusted_proxies=("172.18.0.0/16",)) as client:
        assert [sign_in(client, "wrong", f"198.51.100.{number}").status_code for number in range(5)] == [401] * 5
        assert sign_in(client, PASSWORD, "203.0.113.9").status_code == 429  # all of them were this computer, and it is locked out
        assert {entry["ip"] for entry in client.core.audit.tail(50) if entry["event"] == "login_failed"} == {"127.0.0.1"}  # type: ignore[attr-defined]
    with wall(tmp_path, sign_in=False, address="127.0.0.1", trusted_proxies=("172.18.0.0/16", "127.0.0.1")) as client:
        assert [sign_in(client, "wrong", "198.51.100.7").status_code for _ in range(5)] == [401] * 5
        assert sign_in(client, PASSWORD, "203.0.113.9").status_code == 200  # named, it is believed as before
    with wall(tmp_path, sign_in=False, address="127.0.0.1") as client:  # and where none is named, as it comes
        assert [sign_in(client, "wrong", "198.51.100.8").status_code for _ in range(5)] == [401] * 5
        assert sign_in(client, PASSWORD, "203.0.113.9").status_code == 200


def test_the_addresses_of_one_ipv6_network_count_as_one(tmp_path: Path) -> None:
    # Whoever has one IPv6 address has the 18 million million million others of its /64 to guess from next.
    from qkvm.security import Limiter

    limiter = Limiter()
    for last in range(Limiter.FREE):
        limiter.fail(f"2001:db8:1:2::{last + 1:x}")
    assert limiter.retry_after("2001:db8:1:2:ffff::9") > 0  # the same /64
    assert limiter.retry_after("2001:db8:1:3::1") == 0  # the one next door
    assert limiter.retry_after("::ffff:192.0.2.1") == 0 and limiter.retry_after("192.0.2.1") == 0
    for _ in range(Limiter.FREE):
        limiter.fail("::ffff:192.0.2.1")  # an IPv4 address written the IPv6 way is that IPv4 address
    assert limiter.retry_after("192.0.2.1") > 0 and limiter.retry_after("192.0.2.2") == 0


def test_the_web_server_does_not_read_the_forwarding_headers_by_itself(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # It would, for a proxy on this computer and for whatever FORWARDED_ALLOW_IPS says in its environment:
    # a second opinion on who is calling, that nothing in qKVM's settings or documentation knows of.
    from qkvm import cli

    assert cli.SERVER_OPTIONS["proxy_headers"] is False
    # What is not an address is said at the start, not found out when the first visitor is misjudged.
    assert cli.main(["--data-dir", str(tmp_path), "--trusted-proxy", "the-proxy", "--disable-2fa", "nobody"]) == 2
    assert "the-proxy" in capsys.readouterr().err
    assert cli.main(["--data-dir", str(tmp_path), "--trusted-proxy", "10.0.0.5, 172.18.0.0/16", "--disable-2fa", "nobody"]) == 2  # no such account
    assert "no account called nobody" in capsys.readouterr().err


# --- what a device cannot make qKVM do -----------------------------------------------------------------


class Elsewhere:
    """An address that is not the device's: it counts who comes, and may give every caller the same answer."""

    def __init__(self, answer: bytes = b"") -> None:
        from tests import local_socket

        self._sock = local_socket()
        self._sock.listen()
        self.port: int = self._sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.callers = 0
        self._answer = answer
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                caller, _ = self._sock.accept()
            except OSError:
                return
            self.callers += 1
            with caller:
                try:
                    caller.settimeout(2)
                    caller.recv(65536)
                    if self._answer:
                        caller.sendall(self._answer)
                except OSError:
                    pass

    def close(self) -> None:
        no_more_calls(self._sock)


def test_a_device_cannot_send_qkvm_on_to_another_address(fake: FakeKvm) -> None:
    # The connection that keeps a KVM's video awake is a websocket, and the library that makes it follows a
    # redirect, to any host, taking the KVM's session cookie along. A device does not get to point qKVM,
    # from where qKVM sits in the network, at something else.
    elsewhere = Elsewhere()
    fake.state.ws_moved = f"ws://127.0.0.1:{elsewhere.port}/any/path"

    async def connect() -> BaseException | None:
        try:
            async with kvm.ws_connect(f"ws://127.0.0.1:{fake.port}/api/ws", additional_headers={"Cookie": "auth_token=x"}, open_timeout=3):
                return None
        except Exception as ex:  # whatever it is, it is looked at below
            return ex

    refused = asyncio.run(connect())
    elsewhere.close()
    assert refused is not None and "302" in str(refused)
    assert elsewhere.callers == 0


def test_devices_are_talked_to_directly_whatever_proxy_this_computer_is_set_to_use(
    tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A KVM is on the local network. Where the computer qKVM runs on is told to use a proxy for the web (in
    # a company, as a rule; Docker hands such settings on to its containers), the KVM's password must not
    # be sent there, and the KVM must not be "unreachable" because the proxy cannot see it.
    from tests.test_wall import add, snap, wall

    proxy = Elsewhere(b"HTTP/1.1 502 Bad Gateway" + bytes([13, 10]) + b"Content-Length: 0" + bytes([13, 10, 13, 10]))
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "WS_PROXY", "WSS_PROXY"):
        monkeypatch.setenv(name, proxy.url)
        monkeypatch.setenv(name.lower(), proxy.url)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    with wall(tmp_path) as client:
        device = add(client, fake.url)
        assert client.get(snap(device)).status_code == 200

    async def keep_awake() -> None:
        token = next(iter(fake.state.tokens))
        async with kvm.ws_connect(f"ws://127.0.0.1:{fake.port}/api/ws", additional_headers={"Cookie": f"auth_token={token}"}, open_timeout=3):
            pass

    asyncio.run(keep_awake())
    proxy.close()
    assert proxy.callers == 0


class Talkative:
    """The signalling connection of a JetKVM that says what it is told to, and then the same thing for ever (`again`: called
    each time it says that)."""

    def __init__(self, first: list[dict[str, Any]], then: dict[str, Any], pause: float = 0.002, again: Callable[[], None] = lambda: None) -> None:
        self.first, self.then, self.said, self.pause, self.again = list(first), then, 0, pause, again

    async def recv_streaming(self) -> AsyncIterator[str]:  # (a message is read as the pieces it arrives in: here, one)
        import json

        await asyncio.sleep(self.pause)
        self.said += 1
        if not self.first:
            self.again()
        yield json.dumps(self.first.pop(0) if self.first else self.then)


def test_a_jetkvm_that_never_stops_talking_does_not_fill_the_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    # After the request for video a JetKVM sends its answer and then the addresses it can be reached at, one
    # message each. Every one was kept, for as long as they kept coming: whoever answers for a JetKVM (it
    # serves plain HTTP by default) could send them until the computer qKVM runs on had no memory left.
    import base64
    import json

    from qkvm import jetkvm

    address = {"type": "new-ice-candidate", "data": {"candidate": "candidate:1 1 udp 1 192.0.2.1 9 typ host " + "x" * 100_000}}

    async def within(seconds: float, ws: Talkative) -> Any:
        return await asyncio.wait_for(jetkvm._await_answer(kvm.Listening(ws, 2**20), jetkvm._Session()), seconds)

    # No answer, only addresses, without end: given up on when the time for an answer is over.
    monkeypatch.setattr(jetkvm, "CONNECT_TIMEOUT", 0.3)
    endless = Talkative([], address)
    with pytest.raises(KvmError) as gave_up:
        asyncio.run(within(60, endless))
    assert gave_up.value.code == "timeout"

    # From here on it answers, and none of the times below is waited for: a computer that stood still for a moment gave the
    # answer less than it takes ("The JetKVM did not answer the request for video", once in thirty on Windows).
    monkeypatch.setattr(jetkvm, "CONNECT_TIMEOUT", 60.0)
    monkeypatch.setattr(jetkvm, "CANDIDATE_WAIT", 60.0)
    monkeypatch.setattr(jetkvm, "CANDIDATE_QUIET", 60.0)

    # An answer, and then addresses without end: taken as answered, with a few of them and each of a sane length.
    answer = {"type": "answer", "data": base64.b64encode(json.dumps({"sdp": "v=0"}).encode()).decode()}
    sdp, addresses = asyncio.run(within(60, Talkative([answer], address)))
    assert sdp == "v=0" and 0 < len(addresses) <= jetkvm.MAX_CANDIDATES and max(map(len, addresses)) <= 1000

    # Not shaped the way it should be, it is not an address, and not a reason to fall over either. What it says without end
    # is given up on as the time for addresses is over (a second goes by here with each of them).
    odd = {"type": "new-ice-candidate", "data": ["not", "a", "dictionary"]}
    ahead = [0.0]

    def a_second() -> None:
        ahead[0] += 1.0

    with monkeypatch.context() as quicker:
        quicker.setattr(jetkvm, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + ahead[0]))
        chatter = Talkative([answer, odd, odd], {"type": "none of the above"}, again=a_second)
        assert asyncio.run(within(60, chatter))[1] == [] and 60 <= ahead[0] <= 121, ahead

    # Its refusal is one short line, whatever it sent: it ends up in the tile, the status and the activity log.
    refusal = Talkative([{"error": "no" + chr(10) + "video " + "x" * 500_000}], address)
    with pytest.raises(KvmError) as refused:
        asyncio.run(within(60, refusal))
    assert len(refused.value.message) < 300 and chr(10) not in refused.value.message and "no video" in refused.value.message


def test_an_answer_nested_too_deep_to_read_is_just_a_wrong_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Sixty thousand opening brackets are valid as the start of JSON and more than the reader can follow.
    # What it raises then is not the error for "this is not JSON", and went uncaught: any machine on the
    # network, asked "are you a KVM?" during a search, could make every search end in an error.
    from qkvm import discover
    from tests.test_wall import wall

    body = b"[" * 60_000
    head = "HTTP/1.1 200 OK|Content-Type: application/json|Content-Length: %d|Connection: close||" % len(body)
    deep = Elsewhere(head.replace("|", chr(13) + chr(10)).encode() + body)
    monkeypatch.setattr(discover, "targets", searched([discover.Target("127.0.0.1", deep.url, deep.url)], ["test network"]))
    with wall(tmp_path) as admin:
        result = admin.post("/api/v1/discover")
        assert result.status_code == 200 and result.json()["found"] == []
        # Typed in as an address to add, the same machine is "not a KVM", not a crash.
        added = admin.post("/api/v1/devices", json={"url": deep.url, "password": "secret"})
        assert added.status_code == 422, added.text
    deep.close()
    assert deep.callers > 0

    assert kvm.plain("a" + chr(10) + "b" * 1_000_000, 20) == "a " + "b" * 18  # and a megabyte of "text" is cut before it is looked at


def test_a_picture_that_says_it_is_enormous_is_not_handed_to_a_browser(tmp_path: Path, fake: FakeKvm) -> None:
    # Sixteen thousand pixels square, all one colour: a hundred kilobytes to send, and a gigabyte for the
    # browser that unpacks it to see how to fit it into a tile. Every second, on every screen that shows
    # the wall. What a picture says its size is stands in its first bytes, and is read before it is passed on.
    from tests.fake_kvm import _png
    from tests.test_wall import add, snap, wall

    with wall(tmp_path) as client:
        device = add(client, fake.url)
        assert client.get(snap(device)).status_code == 200
        fake.state.picture = _png(16000, 16000, b"")
        refused = client.get(snap(device))
        assert refused.status_code == 502 and "16000 by 16000" in refused.json()["message"]
        fake.state.picture = b"GIF89a" + bytes(200)  # called a PNG by the device, and not one
        assert "not a picture" in client.get(snap(device)).json()["message"]
        fake.state.picture = b""
        assert client.get(snap(device)).status_code == 200

    assert kvm.picture_size(_png(1920, 1080, b"")) == (1920, 1080)
    # A JPEG: its start, a part to skip, a table to skip, and the part that says 1080 lines of 1920 pixels.
    jpeg = bytes.fromhex("ffd8" "ffe000104a46494600010100000100010000" "ffdb00040000" "ffc0001108" "0438" "0780" "03012200021101031101")
    assert kvm.picture_size(jpeg) == (1920, 1080)
    for not_one in (b"", bytes.fromhex("ffd8ff"), bytes.fromhex("ffd8ffe0"), b"<html>", jpeg[:20]):
        assert kvm.picture_size(not_one) is None


def test_a_connection_that_asks_for_nothing_is_not_kept_for_ever(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Nobody has to sign in to open a connection. One that then sends nothing, or the first half of a request
    # and no more, was kept for as long as its maker liked: enough of them, and there is no connection left
    # for a browser, or for qKVM to reach a device with. The web server only kept time between two requests.
    from qkvm import cli

    monkeypatch.setattr(cli, "HEADERS_WITHIN", 2.5)  # (whoever asks properly has to within it, too)
    with LiveWall(tmp_path, **cli.SERVER_OPTIONS) as live, httpx.Client(base_url=live.url, timeout=10) as browser:
        silent = socket.create_connection(("127.0.0.1", live.port))
        halfway = socket.create_connection(("127.0.0.1", live.port))
        halfway.sendall("GET /healthz HTTP/1.1|Host: 127.0.0.1|X-Slow: ".replace("|", chr(13) + chr(10)).encode())
        assert browser.get("/healthz").status_code == 200
        for stalled in (silent, halfway):
            stalled.settimeout(15)
            assert stalled.recv(100) == b""  # closed, by qKVM
            stalled.close()
        # Whoever asks properly is served as before, a second time on the connection they have, and after a
        # pause longer than the clock for asking.
        assert browser.get("/healthz").status_code == 200
        time.sleep(3.0)
        assert browser.get("/healthz").json()["status"] == "ok"
        # One thing in qKVM is talked to over a websocket, the live line (live.py, tests/test_live.py), and it is let in
        # by a pass of its own; a websocket to anything else is refused before any of the program is reached.
        upgrade = {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
        assert browser.get("/api/ws", headers=upgrade).status_code == 403


def asked_on(connection: socket.socket, path: str) -> int:
    """GET `path` on a connection that is kept between requests; the answer's status, its body read to the end. 0: closed."""
    head = b""
    try:
        connection.sendall(f"GET {path} HTTP/1.1|Host: 127.0.0.1||".replace("|", chr(13) + chr(10)).encode())
        while b"\r\n\r\n" not in head:
            more = connection.recv(4096)
            if not more:
                return 0
            head += more
    except ConnectionError:  # (closed by the other end, as Windows says it)
        return 0
    head, body = head.split(b"\r\n\r\n", 1)
    length = next(int(line.split(b":", 1)[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:"))
    while len(body) < length:
        more = connection.recv(4096)
        assert more, "closed in the middle of an answer"
        body += more
    return int(head.split(b" ", 2)[1])


def test_a_connection_kept_between_requests_is_kept_longer_than_a_proxy_in_front_keeps_one(tmp_path: Path) -> None:
    # The web server let a connection go five seconds after its last answer, as it comes: a client that sent a request
    # on a pooled connection at that very moment lost it (the desktop's joint test against 0.3.0). A browser may send it
    # again by itself, a press of a power button too; a program or a proxy in front does not. qKVM keeps one longer than
    # the proxies in common use keep one by default (a minute for nginx and AWS's load balancers, a minute and a half for
    # Traefik and cloudflared, two minutes for Caddy), so that the one in front lets go first, and not for ever: every
    # connection kept is an open file (cli.raise_file_limit), and a client that opens a new one for every request and
    # leaves the old ones open has as many as it asked in that time. One that asks for nothing goes after HEADERS_WITHIN
    # as before (the test above).
    from qkvm import cli

    with LiveWall(tmp_path, **cli.SERVER_OPTIONS) as live:
        pooled = socket.create_connection(("127.0.0.1", live.port))
        pooled.settimeout(10)
        try:
            assert asked_on(pooled, "/healthz") == 200
            time.sleep(6)  # (longer than the web server's own five seconds)
            assert asked_on(pooled, "/healthz") == 200, "the connection was let go between two requests six seconds apart"
        finally:
            pooled.close()
    kept = cli.SERVER_OPTIONS["timeout_keep_alive"]
    assert 120 < kept <= 180, f"an idle connection is kept {kept} s"


def let_go(connection: socket.socket, within: float = 5.0) -> bool:
    """Whether qKVM closes this connection (it has sent nothing on it since its last answer) within the time."""
    was = connection.gettimeout()
    connection.settimeout(within)
    try:
        return connection.recv(100) == b""
    except TimeoutError:
        return False
    except ConnectionError:  # (closed by the other end, as Windows may say it)
        return True
    finally:
        connection.settimeout(was)


def test_connections_kept_between_requests_are_held_to_a_number_and_the_one_kept_longest_goes_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Since 0.3.2 a connection is kept 130 s after its answer (the test above), and one cheap request nobody has to sign in
    # for (/healthz, the page) bought that long an open file, with nothing to say how many (the review of 0.3.2): a file
    # limit of 65,536 was used up by some 500 requests a second, where it took some 3,300 new connections a second before.
    # Those kept between requests are held to cli.IDLE_KEPT_MOST at once (made 3 here), the one kept longest let go first, as
    # the keep-alive's end would let it go. One whose next request has begun is in use, and never let go for it.
    from qkvm import cli

    most = cli.IDLE_KEPT_MOST
    monkeypatch.setattr(cli, "IDLE_KEPT_MOST", 3)
    with LiveWall(tmp_path, **cli.SERVER_OPTIONS) as live:
        busy, *kept = connections = [socket.create_connection(("127.0.0.1", live.port)) for _ in range(6)]
        for connection in connections:
            connection.settimeout(10)
        try:
            assert asked_on(busy, "/healthz") == 200  # (the first kept; then its next request begun, the head halfway)
            busy.sendall("GET /healthz HTTP/1.1|Host: 127.0.0.1|".replace("|", chr(13) + chr(10)).encode())
            for connection in kept:  # (five kept, one after the other)
                assert asked_on(connection, "/healthz") == 200
            assert let_go(kept[0]) and let_go(kept[1]), "five were kept at once where three may be"
            assert not let_go(kept[2], 0.3) and not let_go(busy, 0.3), "more were let go than the three kept longest, or one in use"
            busy.sendall(b"\r\n")  # (the rest of its request: answered, and kept from then on, the newest)
            assert answer_on(busy) == 200, "the request under way was cut off"
            assert let_go(kept[2]), "the one kept longest stayed where one more was kept"
            for connection in (kept[3], kept[4], busy):
                assert asked_on(connection, "/healthz") == 200, "one of the three newest was let go"
        finally:
            for connection in connections:
                connection.close()
    assert 600 <= most <= 2000  # (a hundred browsers of six connections each, a proxy's few hundred: why, at IDLE_KEPT_MOST)


class Allowance:
    """The system's allowance for open files as the standard library's `resource` says it, for raise_file_limit: what it
    allows (soft) and how far it may be raised (hard), and the most a raise is let up to (None: up to hard)."""

    RLIM_INFINITY = -1
    RLIMIT_NOFILE = 7

    def __init__(self, soft: int, hard: int, most: int | None = None) -> None:
        self.limits, self.most = (soft, hard), most

    def getrlimit(self, which: int) -> tuple[int, int]:
        assert which == self.RLIMIT_NOFILE
        return self.limits

    def setrlimit(self, which: int, limits: tuple[int, int]) -> None:
        assert which == self.RLIMIT_NOFILE and limits[1] == self.limits[1]
        if (self.most is not None and limits[0] > self.most) or (self.limits[1] != self.RLIM_INFINITY and limits[0] > self.limits[1]):
            raise ValueError("not allowed")
        self.limits = limits


def allowed(monkeypatch: pytest.MonkeyPatch, allowance: Allowance | None) -> int | None:
    """What raise_file_limit leaves allowed on a system that says `allowance` (None: Windows, which has none)."""
    from qkvm import cli

    with monkeypatch.context() as system:
        system.setattr(sys, "platform", "win32" if allowance is None else "linux")
        if allowance is not None:
            system.setitem(sys.modules, "resource", allowance)
        return cli.raise_file_limit()


INF = Allowance.RLIM_INFINITY


@pytest.mark.parametrize(
    ("soft", "hard", "most", "files", "kept"),
    [
        (1024, 1024, None, 1024, 256),  # a hard limit of 1024: nothing to raise it to (the review of 0.3.2)
        (1024, 1024 * 1024, 1024, 1024, 256),  # a raise refused, whatever the hard limit says
        (1024, 3000, None, 3000, 750),
        (1024, 524288, None, 65536, 1000),  # (systemd's, raised)
        (256, 10240, None, 10240, 1000),  # (macOS's)
        (1048576, 1048576, None, 1048576, 1000),  # (Docker's: enough as it is)
        (INF, INF, None, None, 1000),
        (8, 8, None, 8, 2),
    ],
)  # fmt: skip
def test_where_the_system_allows_few_open_files_fewer_connections_are_kept_between_requests(
    monkeypatch: pytest.MonkeyPatch, soft: int, hard: int, most: int | None, files: int | None, kept: int
) -> None:
    # Up to cli.IDLE_KEPT_MOST (1000) connections are kept between requests at once, each an open file. Where the allowance
    # for open files could not be raised (a hard limit of 1024), that number of them took all but a few, which a hundred KVMs
    # and the browsers watching them need, and some eight requests a second that nobody signs in for kept it so (the
    # independent review of 0.3.2). They are held to a quarter of what is allowed once raise_file_limit has asked for more,
    # where that is fewer; and to IDLE_KEPT_MOST on Windows, which has no such allowance.
    from qkvm import cli

    monkeypatch.setattr(cli, "files_allowed", None, raising=False)
    assert allowed(monkeypatch, Allowance(soft, hard, most)) == files
    assert cli.files_allowed == files and cli.idle_kept_most() == kept
    assert allowed(monkeypatch, None) is None and cli.idle_kept_most() == cli.IDLE_KEPT_MOST == 1000


def test_the_connections_kept_between_requests_are_held_to_a_quarter_of_the_open_files_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The test above, at the web server: twelve open files allowed, three kept at once, the one kept longest let go first.)
    from qkvm import cli

    monkeypatch.setattr(cli, "files_allowed", None, raising=False)
    assert allowed(monkeypatch, Allowance(12, 12)) == 12
    with LiveWall(tmp_path, **cli.SERVER_OPTIONS) as live:
        kept = [socket.create_connection(("127.0.0.1", live.port), timeout=10) for _ in range(5)]
        try:
            for connection in kept:
                assert asked_on(connection, "/healthz") == 200
            assert let_go(kept[0]) and let_go(kept[1]), "five were kept at once where twelve open files are allowed"
            assert not any(let_go(connection, 0.3) for connection in kept[2:]), "more were let go than the two kept longest"
        finally:
            for connection in kept:
                connection.close()


def test_a_proxys_connections_under_the_number_are_kept_and_used_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A proxy in front keeps its connections to qKVM and sends request after request on them, each within the 120 s it keeps
    # one idle (the test above it). As many as the number, none is let go, however often each is used and however long it
    # waits between two (within the keep-alive): the number counts connections, not time.
    from qkvm import cli

    monkeypatch.setattr(cli, "IDLE_KEPT_MOST", 4)
    with LiveWall(tmp_path, **cli.SERVER_OPTIONS) as live:
        pool = [socket.create_connection(("127.0.0.1", live.port), timeout=10) for _ in range(4)]
        try:
            for turn in range(3):
                for connection in reversed(pool) if turn % 2 else pool:
                    assert asked_on(connection, "/healthz") == 200, f"a connection of the pool was let go (turn {turn})"
                time.sleep(1.5 if turn == 0 else 0.2)
            assert not any(let_go(connection, 0.3) for connection in pool)
        finally:
            for connection in pool:
                connection.close()


def answer_on(connection: socket.socket) -> int:
    """The status of the next answer on a connection whose request was sent, its body read to the end. 0: closed."""
    head = b""
    while b"\r\n\r\n" not in head:
        try:
            more = connection.recv(4096)
        except ConnectionError:
            return 0
        if not more:
            return 0
        head += more
    head, body = head.split(b"\r\n\r\n", 1)
    length = next(int(line.split(b":", 1)[1]) for line in head.split(b"\r\n") if line.lower().startswith(b"content-length:"))
    while len(body) < length:
        more = connection.recv(65536)
        assert more, "closed in the middle of an answer"
        body += more
    return int(head.split(b" ", 2)[1])


def test_an_answer_under_way_is_never_let_go_for_the_number_of_connections_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    # The same with an answer on its way, half of it sent and the rest to come (a web server of the program's options and an
    # app that holds its answer, so that it is under way for as long as the test says, whatever a system's buffers take).
    # And a request sent with the beginning of the next one: kept for that one as before 0.3.2 it was not, its head had no
    # HEADERS_WITHIN and could stay the whole keep-alive, past the number as well. It has HEADERS_WITHIN from its answer's end.
    from qkvm import cli

    monkeypatch.setattr(cli, "IDLE_KEPT_MOST", 3)
    monkeypatch.setattr(cli, "HEADERS_WITHIN", 3.0)
    go_on = threading.Event()

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        held = scope["path"] == "/held"
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"200000" if held else b"2")]})
        if held:
            await send({"type": "http.response.body", "body": b"x" * 100_000, "more_body": True})
            await asyncio.to_thread(go_on.wait, 20)
            await send({"type": "http.response.body", "body": b"y" * 100_000})
        else:
            await send({"type": "http.response.body", "body": b"ok"})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, **{**cli.SERVER_OPTIONS, "log_level": "error"}))
    serving = ServerThread("the web server", lambda: server.run(sockets=[sock]), lambda: server.started)
    serving.start()
    connections: list[socket.socket] = []

    def connected() -> socket.socket:  # (each just before it asks: a connection that asks nothing goes after HEADERS_WITHIN)
        connection = socket.create_connection(("127.0.0.1", port), timeout=10)
        connections.append(connection)
        return connection

    try:
        under_way = connected()
        assert asked_on(under_way, "/") == 200  # (kept first, the longest of all; then asked for the long answer)
        under_way.sendall("GET /held HTTP/1.1|Host: 127.0.0.1||".replace("|", chr(13) + chr(10)).encode())
        ahead = connected()
        ahead.sendall("GET / HTTP/1.1|Host: 127.0.0.1||GET / HTTP/1.1|Host: 127".replace("|", chr(13) + chr(10)).encode())
        assert answer_on(ahead) == 200
        kept: list[socket.socket] = []
        for _ in range(4):  # (four kept, one after the other)
            kept.append(connected())
            assert asked_on(kept[-1], "/") == 200
        assert let_go(kept[0]), "four were kept at once where three may be"
        assert let_go(ahead, 12), "a request's head begun with the one before it was waited for past HEADERS_WITHIN"
        go_on.set()
        assert answer_on(under_way) == 200, "the answer under way was cut off"
        assert asked_on(under_way, "/") == 200, "the connection whose answer was under way was let go"
    finally:
        go_on.set()
        for connection in connections:
            connection.close()
        server.should_exit = True
        serving.join(timeout=10)


@pytest.mark.parametrize("counting", [True, False], ids=["with the number", "where the number is not kept"])
def test_a_request_begun_with_the_one_before_it_has_its_own_time_whatever_else_goes_on(monkeypatch: pytest.MonkeyPatch, counting: bool) -> None:
    # The test above shows it among others: past the number, the eviction of the one kept longest closed that connection all
    # the same, and it passed with the time for it taken out (the third review of 0.3.2, by a mutation). Here it is the one
    # connection there is. And where the number is not kept (a later web server's ServerState is no weak key, as
    # tests/later_web_server.py makes it), it was given no such time at all: it stayed for the whole keep-alive, 130 s (the
    # second and third reviews of 0.3.2). Whether the number is kept, its time is its own.
    from qkvm import cli

    monkeypatch.setattr(cli, "HEADERS_WITHIN", 2.5)
    monkeypatch.setattr(cli.Http, "_counting", None)  # (found out anew at the first connection of this web server)
    monkeypatch.setattr(cli.Http, "_ahead_timed", True, raising=False)
    if not counting:
        monkeypatch.setattr(uvicorn.server.ServerState, "__hash__", None)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, **{**cli.SERVER_OPTIONS, "lifespan": "off", "log_level": "error"}))
    serving = ServerThread("the web server", lambda: server.run(sockets=[sock]), lambda: server.started)
    serving.start()
    try:
        with socket.create_connection(("127.0.0.1", sock.getsockname()[1]), timeout=10) as ahead:
            ahead.sendall("GET / HTTP/1.1|Host: 127.0.0.1||GET / HTTP/1.1|Host: 127".replace("|", chr(13) + chr(10)).encode())
            assert answer_on(ahead) == 200
            began = time.monotonic()
            assert let_go(ahead, 12.0), "a request's head begun with the one before it was waited for past HEADERS_WITHIN"
            assert time.monotonic() - began < 10
        assert cli.Http._counting is counting
    finally:
        server.should_exit = True
        serving.join(timeout=10)


@pytest.mark.parametrize(
    ("came", "said"),
    [
        (b"hunter2 is no request\r\n\r\n", "illegal request line, the first on it"),
        (b"\x16\x03\x01\x02hunter2", "illegal request line, the first on it"),  # (HTTPS spoken to a wall that serves none)
        (b"GET / HTTP/1.1\r\nHost: x\r\nCookie hunter2\r\n\r\n", "illegal header line, the first on it"),
        (b"GET / HTTP/1.1\r\nCookie: hunter2\r\n\r\n", "Missing mandatory Host, the first on it"),
        (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n|hunter2\r\n\r\n", "illegal request line, after a request that was answered"),
    ],
)
def test_what_is_no_request_is_said_with_who_sent_it_and_why_and_nothing_of_what_came(came: bytes, said: str) -> None:
    # "Invalid HTTP request received." was all the log had (the joint test of 0.6.0 saw one, and nobody could tell whose).
    from qkvm import cli

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})

    lines: list[str] = []

    class Kept(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, **{**cli.SERVER_OPTIONS, "lifespan": "off", "log_level": "warning"}))
    web, kept = logging.getLogger("uvicorn.error"), Kept()
    web.addHandler(kept)
    serving = ServerThread("the web server", lambda: server.run(sockets=[sock]), lambda: server.started)
    serving.start()
    try:
        with socket.create_connection(("127.0.0.1", sock.getsockname()[1]), timeout=60) as sender:
            *before, last = came.split(b"|")
            for request in before:
                sender.sendall(request)
                assert answer_on(sender) == 200
            sender.sendall(last)
            answer = b""
            while more := sender.recv(4096):  # (until it is closed)
                answer += more
            assert answer.startswith(b"HTTP/1.1 400 "), answer
    finally:
        server.should_exit = True
        serving.join(timeout=10)
        web.removeHandler(kept)
    assert f"a connection from 127.0.0.1 was closed, as what came on it is no HTTP request: {said}" in lines, lines
    assert "hunter2" not in "".join(lines), lines


@pytest.mark.parametrize("ahead_timed", [True, False], ids=["as the web server comes", "a later one without what the time ahead uses"])
def test_a_websocket_asked_for_with_the_request_before_it_keeps_its_line_past_that_answer(monkeypatch: pytest.MonkeyPatch, ahead_timed: bool) -> None:
    # A WebSocket asked for with the request before it, both sent at once, is taken up by the web server as that answer
    # ends (on_response_complete), not as its bytes come (data_received, which stops Http's clocks where the connection
    # became the WebSocket's). Where the web server has not got AHEAD_USES, the answer's end then started Http's own clock
    # for the next request (KEPT_SHORT) on a connection that was the WebSocket's by then, and it closed the live line
    # KEPT_SHORT after it opened (the second round of the reviews of 0.3.2: 0.37 s with KEPT_SHORT 0.35 s; 5 s as it comes).
    # Whichever web server, the line stays past every clock of Http's, and answers.
    from qkvm import cli

    monkeypatch.setattr(cli, "KEPT_SHORT", 0.3)
    monkeypatch.setattr(cli, "HEADERS_WITHIN", 2.5)
    # (As the web server installed is found to be at its first connection; or as one that has not got AHEAD_USES, nor
    # what the number of connections kept uses, is: test_a_later_web_server_without_what_..., which has no WebSocket.)
    monkeypatch.setattr(cli.Http, "_counting", None if ahead_timed else False)
    monkeypatch.setattr(cli.Http, "_ahead_timed", ahead_timed, raising=False)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
            await send({"type": "http.response.body", "body": b"ok"})
        elif scope["type"] == "websocket":
            assert (await receive())["type"] == "websocket.connect"
            await send({"type": "websocket.accept"})
            while (said := await receive())["type"] == "websocket.receive":
                await send({"type": "websocket.send", "text": said["text"]})

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, **{**cli.SERVER_OPTIONS, "lifespan": "off", "log_level": "error"}))
    serving = ServerThread("the web server", lambda: server.run(sockets=[sock]), lambda: server.started)
    serving.start()
    try:
        with socket.create_connection(("127.0.0.1", sock.getsockname()[1]), timeout=10) as line:
            line.sendall(
                "GET / HTTP/1.1|Host: 127.0.0.1||GET /line HTTP/1.1|Host: 127.0.0.1|Upgrade: websocket|Connection: Upgrade|"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==|Sec-WebSocket-Version: 13||".replace("|", chr(13) + chr(10)).encode()
            )  # fmt: skip
            came = b""
            while b" 101 " not in came or not came.endswith(b"\r\n\r\n"):
                more = line.recv(4096)
                assert more, came
                came += more
            assert came.startswith(b"HTTP/1.1 200 "), came
            assert cli.Http._ahead_timed is ahead_timed
            assert not let_go(line, 3.5), "the live line was closed by a clock of the HTTP it was asked for over"
            line.sendall(bytes([0x81, 0x84, 0, 0, 0, 0]) + b"ping")  # (a text frame, masked as a browser sends it)
            assert line.recv(4096) == bytes([0x81, 0x04]) + b"ping", "the live line does not answer"
    finally:
        server.should_exit = True
        serving.join(timeout=10)


@pytest.mark.parametrize("what",["as_it_is", "moved", "_unset_keepalive_if_required", "timeout_keep_alive_handler", "timeout_keep_alive_task", "server_state", "conn", "unhashable"])
@once_more_where_it_stood_still("how soon the web server lets go of a connection, measured in a process of its own")
def test_a_later_web_server_without_what_the_number_of_connections_kept_uses_is_run_as_before_the_number(what: str) -> None:
    # The number (the tests above) uses what the web server keeps to itself, which any later version may rename or move, and
    # pyproject.toml gives it no upper bound. Where one of those is not there, qKVM is run as it was before the number
    # (every connection kept its whole keep-alive), says so once in its log, and that is all. It raised: at every answer or
    # every connection for some of them ("Exception in ASGI application", and the connection closed), at the first one let
    # go for the others; and qKVM did not start where ServerState was not in uvicorn.server (the review of 0.3.2's fixes).
    # A web server of the program's options, in a process of its own made into such a later one: tests/later_web_server.py.
    # And a request sent with the beginning of the next has HEADERS_WITHIN (made 1 s there) whether the number is kept or not:
    # it was given none where the number was not (the second and third reviews of 0.3.2), and stayed the whole keep-alive.
    # Where what tells it apart is not there either (cli.AHEAD_USES), every connection is kept cli.KEPT_SHORT (made 1 s
    # there) for its next request, the web server's own time as it comes, which lets that one go too; and the log says so.
    from qkvm import cli

    app_folder = Path(__file__).resolve().parent.parent
    done = subprocess.run(
        [sys.executable, "-m", "tests.later_web_server", what],
        cwd=app_folder, env={**os.environ, "PYTHONPATH": str(app_folder)}, capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr[-3000:]
    came = json.loads(done.stdout.splitlines()[-1])
    assert not [line for line in came["logged"] if line[1] >= logging.ERROR], came["logged"]
    assert came["first"] == [200] * 4, came
    said = [line[2] for line in came["logged"] if line[0] == "qkvm"]
    if what in ("as_it_is", "moved"):
        assert came["let_go"] == [True, True, False, False] and came["again"] == [None, None, 200, 200], came
        assert not said, said
    else:
        assert came["let_go"] == [False] * 4 and came["again"] == [200] * 4, came
        assert len(said) == 1 and {"unhashable": "server_state"}.get(what, what) in said[0], said
    assert came["ahead"] is not None and came["ahead"] < 2.5, came  # (let go within so many seconds of its answer)
    if what in ("timeout_keep_alive_task", "conn"):
        assert came["idle"] is not None and came["idle"] < 2.5, came
        assert f"connections are kept {cli.KEPT_SHORT:g} s between requests" in said[0], said
    else:
        assert came["idle"] is None, came  # (not let go within three seconds: kept for the whole keep-alive)
        assert not [line for line in said if "s between requests" in line], said


def test_the_web_server_installed_has_what_the_number_of_connections_kept_uses() -> None:
    # The other side of the test above: with the web server installed, the number is kept. This fails where a later version no
    # longer has what cli.Http uses of it, which would leave every connection kept its whole keep-alive, said once in the log.
    from qkvm import cli

    async def app(scope: Any, receive: Any, send: Any) -> None:
        pass

    async def lacking() -> list[str]:
        # (A connection as the web server makes one, in its loop.)
        config = uvicorn.Config(app, **cli.SERVER_OPTIONS)
        config.load()
        return cli.lacks(config.http_protocol_class(config=config, server_state=uvicorn.Server(config).server_state, app_state={}))  # type: ignore[call-arg]

    missing = asyncio.run(lacking())
    assert not missing, f"uvicorn {uvicorn.__version__} has not got {', '.join(missing)}, which the number of connections kept uses"


# --- who may come, and how -----------------------------------------------------------------------------


def test_only_the_addresses_that_were_named_get_an_answer(tmp_path: Path) -> None:
    # "Only from the management network": with --allow-from, anybody else is turned away before there is a
    # sign-in page to guess at. This computer itself is always let in; a monitor's check, and the way back
    # in for whoever got the list wrong, depend on that.
    from fastapi.testclient import TestClient

    from tests.test_wall import CSRF, PASSWORD, wall

    def from_address(admin: Any, address: str, **headers: str) -> Any:
        client = TestClient(admin.app, headers={**CSRF, **headers}, client=(address, 40000))
        client.portal = admin.portal
        return client

    with wall(tmp_path, allow_from=("192.0.2.0/24", "2001:db8::/32"), trusted_proxies=("10.0.0.5",)) as admin:  # set up from this computer
        assert admin.get("/healthz").status_code == 200
        inside = from_address(admin, "192.0.2.77")
        assert inside.get("/healthz").status_code == 200 and inside.get("/").status_code == 200
        assert inside.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        assert from_address(admin, "2001:db8:5::1").get("/healthz").status_code == 200
        outside = from_address(admin, "198.51.100.9")
        for path in ("/", "/healthz", "/api/v1/session", "/static/app.js", "/metrics"):
            turned_away = outside.get(path)
            assert turned_away.status_code == 403 and "not allowed" in turned_away.text, path
        assert outside.post("/api/v1/login", json={"password": PASSWORD}).status_code == 403
        # Through the proxy that was named, it is the visitor's address that counts, not the proxy's.
        assert from_address(admin, "10.0.0.5", **{"X-Forwarded-For": "192.0.2.8"}).get("/healthz").status_code == 200
        assert from_address(admin, "10.0.0.5", **{"X-Forwarded-For": "198.51.100.9"}).get("/healthz").status_code == 403
        assert from_address(admin, "10.0.0.5").get("/healthz").status_code == 403  # the proxy itself is nobody
        # A proxy may add a line of its own to a header the visitor has already sent one of (HAProxy does):
        # the visitor's line comes first, and is the visitor's word, however many lines it is spread over.
        forged = from_address(admin, "10.0.0.5").get("/healthz", headers=[("X-Forwarded-For", "192.0.2.8"), ("X-Forwarded-For", "198.51.100.9")])
        assert forged.status_code == 403
        # An IPv4 address written the IPv6 way is that IPv4 address.
        assert from_address(admin, "::ffff:192.0.2.77").get("/healthz").status_code == 200
        assert from_address(admin, "::ffff:198.51.100.9").get("/healthz").status_code == 403
        # A proxy on this computer passing somebody on is not "this computer".
        assert from_address(admin, "127.0.0.1", **{"X-Forwarded-For": "198.51.100.9"}).get("/healthz").status_code == 403

    with wall(tmp_path, sign_in=False) as anybody:  # without the option, as before
        assert from_address(anybody, "198.51.100.9").get("/healthz").status_code == 200


def test_https_from_the_first_request_with_a_certificate_of_ones_own(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Switched on in the settings, HTTPS begins after the first password has been chosen over plain HTTP. In a
    # container, where the port is published to the whole network, that password and the setup code went out
    # in clear. --https has it encrypted from the first request; --tls-cert and --tls-key bring a certificate
    # the company's browsers trust already.
    import ssl

    from qkvm import cli
    from qkvm.tlscert import ensure_certificate
    from tests.test_wall import wall

    cert, key, fingerprint = ensure_certificate(tmp_path / "own", ["127.0.0.1"])
    data = tmp_path / "data"
    with wall(data, https=True) as client:
        settings = client.get("/api/v1/settings").json()
        assert settings["https"] is True and settings["https_forced"] is True
        assert client.core.https is True and client.core.tls_files is None  # type: ignore[attr-defined]
        # It was said at start; the page cannot take it back.
        saved = client.put("/api/v1/settings", json={"bind": ["local"], "port": 8787, "https": False, "interval": 1})
        assert saved.status_code == 200 and client.get("/api/v1/settings").json()["https"] is True
    with wall(data, sign_in=False, tls_files=(cert, key)) as client:
        assert client.core.https is True and client.core.cert_fingerprint == fingerprint  # type: ignore[attr-defined]
    with wall(data, sign_in=False) as client:
        assert client.core.https is False  # type: ignore[attr-defined]

    # What does not fit together is said at start, not found out by the first browser.
    stray_key = ensure_certificate(tmp_path / "other", ["127.0.0.1"])[1]
    for options, complaint in (
        (["--tls-cert", str(cert)], "--tls-key"),
        (["--tls-cert", str(tmp_path / "nothing.pem"), "--tls-key", str(key)], "nothing.pem"),
        (["--tls-cert", str(cert), "--tls-key", str(stray_key)], "do not belong together"),
        (["--allow-from", "the-office"], "the-office"),
        (["--allow-from", ","], "--allow-from"),  # a list that turned out empty must not mean "everybody"
        (["--allow-from", ""], "--allow-from"),
        (["--trusted-proxy", " "], "--trusted-proxy"),
    ):
        assert cli.main(["--data-dir", str(data), *options, "--disable-2fa", "nobody"]) == 2
        assert complaint in capsys.readouterr().err, options
    assert isinstance(cli.tls_pair(str(cert), str(key)), tuple)
    with pytest.raises((ssl.SSLError, ValueError, OSError)):
        cli.tls_pair(str(cert), str(stray_key))


def test_the_health_check_says_when_nothing_is_being_watched(tmp_path: Path) -> None:
    # After a restart qKVM cannot reach a single device until somebody signs in: that is what keeps the saved
    # passwords from whoever takes the disk. It is also the moment (the power was out) when being told matters
    # most, and until now nothing said so: a monitor asking /healthz heard "ok".
    # (Started to keep no key of its own, which is where a restart leaves it locked. As it comes qKVM
    # keeps one and carries on by itself; this test ran that way, and passed only where the first wall was
    # closed before its key had been made to fit, which is a matter of a moment. A reviewer saw it fail.)
    from tests.test_wall import PASSWORD, wait_until, wall

    with wall(tmp_path, locked_start=True) as client:
        assert client.get("/healthz").json()["locked"] is False
    with wall(tmp_path, sign_in=False, locked_start=True) as client:
        assert client.get("/healthz").json()["locked"] is True
        assert client.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        assert client.get("/healthz").json()["locked"] is False
    with wall(tmp_path / "new", sign_in=False) as client:  # not set up yet: nothing to be locked out of
        assert client.get("/healthz").json()["locked"] is False
    # As it comes: once its own key fits, a restart leaves nothing locked, and the health check says that too.
    with wall(tmp_path / "as it comes") as client:
        wait_until(lambda: client.core.store.unlock is not None, "qKVM's own key was never made to fit")  # type: ignore[attr-defined]
    with wall(tmp_path / "as it comes", sign_in=False) as client:
        assert client.get("/healthz").json()["locked"] is False


# --- what a second reading of the fixes found in the fixes -----------------------------------------------------


def test_a_key_that_cannot_be_read_is_said_at_start_in_a_sentence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import ssl

    from qkvm import cli
    from qkvm.tlscert import ensure_certificate

    cert, key, _ = ensure_certificate(tmp_path, ["127.0.0.1"])

    def not_for_you(self: ssl.SSLContext, *args: Any, **options: Any) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", not_for_you)
    with pytest.raises(ValueError, match="cannot be read"):  # and not a traceback: the key belongs to root, the service does not
        cli.tls_pair(str(cert), str(key))
    monkeypatch.undo()

    # A key with a passphrase: the library would stop and ask for it on the terminal, where a service has nobody.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    locked = tmp_path / "locked.pem"
    locked.write_bytes(ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"open sesame")))
    with pytest.raises(ValueError, match="passphrase"):
        cli.tls_pair(str(cert), str(locked))


def test_settings_that_could_not_be_listened_on_take_back_only_where_it_listens() -> None:
    # A port that turns out to be taken: qKVM goes back to where it listened before. It used to go back to
    # everything that was set at that time, a metrics token that had since been withdrawn included.
    from qkvm import cli
    from qkvm.store import ServerSettings

    settings = ServerSettings(bind=["local", "lan"], port=8787, https=True, metrics_token="the one that leaked")
    before = cli.listening_as(settings)
    settings.bind, settings.port, settings.https = ["local"], 80, False
    settings.metrics_token, settings.update_check = "its replacement", False
    cli.listen_again_as(settings, before)
    assert (settings.bind, settings.port, settings.https) == (["local", "lan"], 8787, True)
    assert settings.metrics_token == "its replacement" and settings.update_check is False


def test_ten_thousand_wrong_guesses_do_not_break_the_count() -> None:
    from qkvm.security import Limiter

    limiter = Limiter()
    for _ in range(1100):  # the lock doubles each time; left to itself, the sum stopped being a number at the 1029th
        limiter.fail("192.0.2.1", "admin")
    assert 0 < limiter.retry_after("192.0.2.1") <= Limiter.LONGEST


def test_the_wait_said_is_never_longer_than_the_lock_whatever_the_clock_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    # The lock's end is "now plus the lock", and the wait said is "that minus now". Where the clock stands
    # still between the two, as it does for sixteen thousandths of a second at a time on Windows before Python
    # 3.13, that is the same now, and for one value of it in five floating point makes (now + 900.0) - now a
    # hair more than 900.0: the wait said was 900.0000000000005 s, "try again in 901 s", and the test above
    # failed by what the clock happened to read. The same for the first lock of thirty seconds
    # (30.000000000000455: "try again in 31 s") and every length between. The clock here reads a value that
    # does both, and stands still.
    from qkvm import security
    from qkvm.security import Limiter

    standing_still = 4066.002
    for lock in (Limiter.BASE, Limiter.LONGEST):
        assert (standing_still + lock) - standing_still > lock  # a value that does what it is here for

    class Clock:
        monotonic = staticmethod(lambda: standing_still)
        time = staticmethod(time.time)

    monkeypatch.setattr(security, "time", Clock)
    limiter = Limiter()
    for _ in range(Limiter.FREE):
        limiter.fail("192.0.2.1", "admin")
    assert limiter.retry_after("192.0.2.1") == Limiter.BASE
    for _ in range(1100):
        limiter.fail("192.0.2.1", "admin")
    assert limiter.retry_after("192.0.2.1") == Limiter.LONGEST


def test_a_sign_in_beside_a_running_lock_and_a_wrong_guess_after_it_never_shorten_the_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    # Register row 21 of 0.2.1 (w1-ci-timing, third review). Sign-ins from one address that were let through before its
    # lock began are still being checked when it begins: one of them right, at an account of its own, takes that
    # account's slips off the address (Limiter.reset); one wrong, after it, was counted from the smaller sum and set a
    # lock of that sum in place of the one still running, here none at all.
    from qkvm import security
    from qkvm.security import Limiter

    now = [5000.0]

    class Clock:
        monotonic = staticmethod(lambda: now[0])
        time = staticmethod(time.time)

    monkeypatch.setattr(security, "time", Clock)
    limiter = Limiter()
    for _ in range(3):
        limiter.fail("192.0.2.1", "bob")
    for _ in range(4):
        limiter.fail("192.0.2.1", "admin")
    running = limiter.retry_after("192.0.2.1")
    assert running == Limiter.BASE * 4  # seven wrong guesses: the third lock, of two minutes
    now[0] += 10.0
    limiter.reset("192.0.2.1", "admin")  # admin's own sign-in, let through before the lock, was right
    assert limiter.retry_after("192.0.2.1") == running - 10.0  # (what reset does not do either)
    now[0] += 1.0
    limiter.fail("192.0.2.1", "bob")  # ...and one more wrong one at bob's, let through with it
    assert limiter.retry_after("192.0.2.1") == running - 11.0
    now[0] += running
    assert limiter.retry_after("192.0.2.1") == 0.0  # the lock ends when it was going to
    limiter.fail("192.0.2.1", "bob")  # bob's fifth: a lock of its own, as before
    assert limiter.retry_after("192.0.2.1") == Limiter.BASE


def test_a_picture_is_judged_by_its_beginning_and_quickly(fake: FakeKvm) -> None:
    # Whether something is a picture, and of what size, stands in its first bytes. Thirty-two megabytes of
    # nothing that go on claiming to be the start of a JPEG were walked through byte by byte, on the thread
    # that serves every browser: seconds of nothing else happening, for every such "picture", every second.
    endless = bytes.fromhex("ffd8") + bytes([255]) * (32 * 2**20)
    segments = bytes.fromhex("ffd8") + bytes.fromhex("ffe00002") * (8 * 2**20)
    for data in (endless, segments):
        began = time.monotonic()
        assert kvm.picture_size(data) is None
        assert time.monotonic() - began < 0.3


def test_a_caller_who_never_reads_the_answer_is_let_go(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Asking properly and then not taking the answer is the same nuisance as not asking: the page's script is
    # there for anybody, and a connection waiting to hand it over is held for as long as its taker likes.
    from qkvm import cli

    monkeypatch.setattr(cli, "STALLED_AFTER", 3.0)
    # Windows' own buffers take the whole of the page's script all the same (see the test below): qKVM then holds nothing
    # of the answer, which is over, and the connection is an answered one, kept for its next request as every one is
    # (timeout_keep_alive). It went within the time below by the web server's five seconds as it comes; with the 130 s
    # qKVM keeps one now, it is let go here after two, so that this test is of what it was always of, everywhere.
    live = LiveWall(tmp_path, **{**cli.SERVER_OPTIONS, "timeout_keep_alive": 2})
    # As over a network, where the system keeps little of an answer ready for a caller that takes none of it.
    # (On this computer alone it would swallow all of it, and nothing would be left waiting to be seen.)
    live._sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    with live, httpx.Client(base_url=live.url, timeout=10) as browser:
        greedy = socket.socket()
        greedy.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
        greedy.connect(("127.0.0.1", live.port))
        greedy.sendall("GET /static/app.js HTTP/1.1|Host: 127.0.0.1||".replace("|", chr(13) + chr(10)).encode())
        mine = greedy.getsockname()[1]

        def held() -> bool:
            return any(getattr(connection, "client", None) and connection.client[1] == mine for connection in live._server.server_state.connections)

        time.sleep(0.3)
        assert held()
        deadline = time.monotonic() + 15
        while held():
            assert time.monotonic() < deadline, "the connection was kept although nothing of the answer was taken"
            time.sleep(0.2)
        greedy.close()
        # Somebody who takes what is sent, however large, is served as before.
        assert len(browser.get("/static/app.js").content) > 100_000


def test_an_answer_that_is_not_taken_is_not_waited_with_for_ever(monkeypatch: pytest.MonkeyPatch) -> None:
    # The same, without a system's own buffers in between: how much of an answer those swallow before the
    # web server notices that nobody is taking it differs from one system to the next (Windows takes all of
    # the page's script), and with it what the test above is able to show.
    from uvicorn.server import ServerState

    from qkvm import cli

    monkeypatch.setattr(cli, "STALLED_AFTER", 0.1)

    class Line(asyncio.Transport):
        """What waits on a connection whose caller takes `pace` bytes a second of it, by the clock: what is taken is so
        whenever the program looks. (Taken a little at each of the test's own turns of the loop, a busy computer held
        the loop past the program's look, nothing was taken by then, and the slow caller was let go of.)"""

        def __init__(self, waiting: int, pace: float) -> None:
            super().__init__()
            self.waiting, self.pace, self.began, self.dropped = waiting, pace, time.monotonic(), False
            self.protocol: asyncio.BaseProtocol | None = None

        def get_protocol(self) -> asyncio.BaseProtocol:  # (the HTTP's still: no WebSocket was asked for on it)
            assert self.protocol is not None
            return self.protocol

        def set_protocol(self, protocol: asyncio.BaseProtocol) -> None:
            self.protocol = protocol

        def get_write_buffer_size(self) -> int:
            return max(0, self.waiting - int(self.pace * (time.monotonic() - self.began)))

        def is_closing(self) -> bool:
            return self.dropped

        def abort(self) -> None:
            self.dropped = True

        def close(self) -> None:
            pass

    async def nothing(scope: Any, receive: Any, send: Any) -> None:
        return None

    async def handed_over(pace: float) -> bool:
        """Whether a connection with 200,000 bytes waiting is still there after half a second."""
        config = uvicorn.Config(nothing, **cli.SERVER_OPTIONS)
        line, http = Line(200_000, pace), cli.Http(config, ServerState(), {})
        line.protocol = http
        http.connection_made(line)
        http.pause_writing()  # what the system says when more is waiting than it keeps ready
        await asyncio.sleep(0.5)
        http.connection_lost(None)
        return not line.dropped

    assert asyncio.run(handed_over(0)) is False  # takes nothing: let go
    assert asyncio.run(handed_over(1_000)) is False  # a few bytes now and then, to look alive: let go
    assert asyncio.run(handed_over(250_000)) is True  # slow, and getting there: waited for
    assert asyncio.run(handed_over(2_500_000)) is True  # took it all: nothing to wait for


def test_https_said_at_start_is_what_is_served(tmp_path: Path) -> None:
    # Not only a flag that says so: the program as it listens, asked the way a browser asks.
    from qkvm import cli
    from tests import local_socket

    with local_socket() as probe:
        port = probe.getsockname()[1]
    core = Core(tmp_path, bind_override=["local"], port_override=port, https=True)
    served = threading.Thread(target=cli.serve, args=(core,), daemon=True)
    served.start()
    try:
        deadline = time.monotonic() + 15
        while True:
            try:
                reply = httpx.get(f"https://127.0.0.1:{port}/healthz", verify=False, timeout=2)
                break
            except httpx.HTTPError:
                assert time.monotonic() < deadline, "nothing was served over HTTPS"
                time.sleep(0.2)
        assert reply.status_code == 200 and reply.json()["status"] == "ok"
        with pytest.raises(httpx.HTTPError):  # and nothing answers in clear
            httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=2)
    finally:
        core.exit_status = 0
        while core.stop is None and served.is_alive():
            time.sleep(0.05)
        if core.stop:
            core.stop()
        served.join(timeout=10)


def test_an_address_that_is_locked_out_adds_nothing_more_to_the_activity_log(tmp_path: Path) -> None:
    # Each wrong guess is written down. Once an address is locked out its guesses are no longer looked at,
    # and no longer written down either: the log is not a thing a stranger gets to fill at will.
    from fastapi.testclient import TestClient

    with wall(tmp_path) as admin:
        stranger = TestClient(admin.app, headers=CSRF, client=("198.51.100.7", 40000))
        stranger.portal = admin.portal
        guesses = [stranger.post("/api/v1/login", json={"password": "not the password"}).status_code for _ in range(5)]
        assert guesses == [401] * 5
        audit = admin.core.audit  # type: ignore[attr-defined]

        def theirs() -> int:
            # (Counted by where it came from. Counted as everything in the log, this failed once on a slow
            # run: what a sign-in sets going and does not wait for, the key for the next start, was written
            # down between the two counts.)
            return len([entry for entry in audit.tail(500) if entry.get("ip") == "198.51.100.7"])

        written = theirs()
        assert written == 5
        for _ in range(40):
            assert stranger.post("/api/v1/login", json={"password": "not the password"}).status_code == 429
            assert stranger.post("/api/v1/recover", json={"recovery_key": "x" * 20, "new_password": OTHER}).status_code == 429
            assert stranger.post("/api/v1/logout", json={}).status_code in (200, 401)
        assert theirs() == written


def test_a_message_on_a_websocket_has_a_limit_on_its_pieces_and_on_how_many_come() -> None:
    # The library limits a message's bytes, counted piece by piece. A piece of no bytes counts for nothing and is
    # kept until the message ends: a device that sent empty pieces without end filled a gigabyte in a quarter
    # of a minute. And messages that are whole and tiny, by the hundred thousand, kept the one thread there is
    # busy reading them.
    import tracemalloc

    from websockets.asyncio.server import serve

    async def pieces_without_end(ws: Any) -> None:
        async def pieces() -> AsyncIterator[str]:
            yield "x"
            while True:
                await asyncio.sleep(0)  # (it shares this test's one thread with whoever it talks to)
                yield ""

        await ws.send(pieces())

    async def a_flood(ws: Any) -> None:
        while True:
            await asyncio.sleep(0)
            await ws.send("{}")

    async def as_a_device_does(ws: Any) -> None:
        await ws.send(iter(["he", "llo"]))
        await ws.send(bytes(5))
        await ws.wait_closed()

    async def talk(ws: Any) -> None:
        how = {"/pieces": pieces_without_end, "/flood": a_flood, "/device": as_a_device_does}[ws.request.path]
        try:
            await how(ws)
        except Exception:  # hung up on, as it is meant to be
            pass

    async def run() -> None:
        async with serve(talk, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            async with kvm.ws_connect(f"ws://127.0.0.1:{port}/device") as ws:
                heard = kvm.Listening(ws, 1000)
                assert await heard.message(30) == "hello" and await heard.message(30) == bytes(5)
                with pytest.raises(TimeoutError):
                    await heard.message(0.05)  # nothing comes: no harm done, the connection is as good as before
            tracemalloc.start()
            try:
                async with kvm.ws_connect(f"ws://127.0.0.1:{port}/pieces", max_size=2**20) as ws:
                    with pytest.raises(KvmError) as refused:
                        await asyncio.wait_for(kvm.Listening(ws, 2**20).message(30), 60)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            # (For its pieces, not for the time a message may take: a slow computer had not taken eight megabytes by then.)
            assert refused.value.code == "dropped" and "pieces" in refused.value.message and peak < 8_000_000, (refused.value.message, peak)
            async with kvm.ws_connect(f"ws://127.0.0.1:{port}/flood") as ws:
                heard, taken, began = kvm.Listening(ws, 2**20), 0, time.monotonic()
                with pytest.raises(KvmError) as refused:
                    while True:
                        await heard.message(30)
                        taken += 1
                seconds = 1 + int(time.monotonic() - began)  # (more than one where the computer stood still in the first: so many are taken in each)
                assert refused.value.code == "dropped" and taken <= kvm.MOST_A_SECOND * seconds, (taken, seconds)

    asyncio.run(run())


def test_a_device_gets_to_keep_no_cookies_here() -> None:
    # The HTTP library keeps every cookie an answer sets, and goes through all of them at every request: a
    # device that set new ones with each answer had a hundred megabytes of them within minutes.
    answers = 0

    def reply(request: httpx.Request) -> httpx.Response:
        nonlocal answers
        answers += 1
        cookies = [("set-cookie", f"c{answers}x{number}=1") for number in range(200)]
        return httpx.Response(200, stream=AsItCame(b"{}"), headers=[("content-length", "2"), *cookies])

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(reply), base_url="http://device") as client:
            for _ in range(5):
                got = await bounded(client, client.build_request("GET", "/"), 1000)
            assert len(client.cookies.jar) == 0
            assert got.cookies.get("c5x0") == "1"  # what an answer sets is read out of that answer, as the drivers do

    asyncio.run(run())
    assert "dropped" in kvm.DOWN_CODES  # (what `bounded` refuses counts as the device being down: tried again with a growing pause)


def test_a_packed_answer_leaves_its_connection_fit_for_the_next_request() -> None:
    # Read to its end, and not only as far as what was packed ends: a connection with something left unread on
    # it is closed, and a device that packs its answers then cost a new connection for every request.
    connections = 0
    packed = gzip.compress(b'{"ok": true}')

    async def serve_one(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        try:
            while await reader.readuntil(bytes([13, 10, 13, 10])):
                head = f"HTTP/1.1 200 OK|Content-Encoding: gzip|Content-Length: {len(packed)}||".replace("|", chr(13) + chr(10))
                writer.write(head.encode() + packed)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def run() -> None:
        server = await asyncio.start_server(serve_one, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server, httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            for _ in range(5):
                assert (await bounded(client, client.build_request("GET", "/"), 1000)).json() == {"ok": True}
        assert connections == 1

    asyncio.run(run())


def test_what_an_update_is_sent_on_from_is_not_read(tmp_path: Path) -> None:
    # The address of a download sends on to where the file is. Left to the HTTP library, the whole of that
    # first answer was read, and unpacked, before any limit was asked: 300 kB there were 600 MB in memory.
    updater = Updater(tmp_path, "someone/qkvm", keys=())

    class Watched(AsItCame):
        read = False

        async def __aiter__(self) -> AsyncIterator[bytes]:
            Watched.read = True
            yield self._body

    def reply(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/asset":
            return httpx.Response(302, stream=Watched(gzip.compress(bytes(8 << 20))), headers={"location": "http://files/there", "content-encoding": "gzip"})
        if request.url.path == "/round":
            return httpx.Response(302, stream=AsItCame(b""), headers={"location": "http://files/round"})
        return httpx.Response(200, stream=AsItCame(b"the wheel"), headers={"content-length": "9"})

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(reply), follow_redirects=False) as client:
            assert await updater._fetch(client, "http://files/asset", 1000) == (200, b"the wheel")
            assert Watched.read is False
            with pytest.raises(UpdateError, match="too many times"):
                await updater._fetch(client, "http://files/round", 1000)

    asyncio.run(run())
