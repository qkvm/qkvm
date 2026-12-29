"""Connections on which nobody has signed in are held to a number, by the wall's own door (qkvm/doors.py).

As it was, whoever reached the port could open connections that said nothing, each of which cost the wall 310 KB over HTTPS
and was kept for a minute, and nothing counted them. Against real ports throughout: what a connection costs, and who of two
hundred is let go of, is only seen on real sockets.
"""

from __future__ import annotations

import asyncio
import asyncio.sslproto
import errno
import gc
import itertools
import json
import logging
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn

from qkvm import activity, cli, doors, kvm, live, netbind, store
from qkvm.core import Core
from qkvm.healthcheck import healthy
from qkvm.server import InPieces, create_app
from tests import PREPARING, ServerThread, local_socket
from tests.fake_kvm import FakeKvm, FakeState, make_device_certificate
from tests.own_ports import port_to_listen_on
from tests.test_live import Raw, Viewer
from tests.test_wall import CSRF, PASSWORD, wait_until

APP = Path(__file__).resolve().parents[1]
CRLF = "\r\n"
MOST, OF_ONE = 24, 8  # the numbers most of these run with
pytestmark = pytest.mark.filterwarnings(r"ignore:connect\(\) must be used as a context manager:DeprecationWarning")


@pytest.fixture
def as_it_is() -> Iterator[None]:
    """With the program's own numbers, and more open files for this test than many systems give a program to start with: both
    ends of a thousand connections are its own."""
    if sys.platform == "win32":
        yield
        return
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 4096) if hard == resource.RLIM_INFINITY else min(max(soft, 4096), hard), hard))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.fixture(autouse=True)
def fewer(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if "as_it_is" not in request.fixturenames:
        monkeypatch.setattr(doors, "MOST", MOST)
        monkeypatch.setattr(doors, "MOST_OF_ONE", OF_ONE)


STAYS = httpx.Limits(keepalive_expiry=None)  # (else the client itself gives a connection up after five idle seconds)


class Served:
    """An app served by the wall's own door, with the web server's options as the program starts it. This computer's own
    address, 127.0.0.1, passes others on here, as in the program; 127.0.0.2 and the others count as one address each."""

    def __init__(self, app: Any, tls: Path | None = None, passes_on: Callable[[str], bool] = lambda address: address == "127.0.0.1", sock: socket.socket | None = None, others: Iterable[socket.socket] = ()) -> None:
        self.sock = sock or local_socket()
        self.socks = [self.sock, *others]
        self.port: int = self.sock.getsockname()[1]
        self.tls = tls
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.port}"
        pair = make_device_certificate(tls) if tls else None
        said = {"ssl_certfile": str(pair[0]), "ssl_keyfile": str(pair[1])} if pair else {}
        self.server = doors.Server(uvicorn.Config(app, **{**cli.SERVER_OPTIONS, "log_level": "error", **said}), passes_on=passes_on)
        self.serving = ServerThread("the wall", lambda: self.server.run(sockets=self.socks), lambda: self.server.started)
        self.opened: list[socket.socket] = []

    def __enter__(self) -> Served:
        self.serving.start()
        return self

    def __exit__(self, *_: object) -> None:
        for each in self.opened:
            each.close()
        self.server.should_exit = True
        self.serving.join(15)

    def connect(self, sent: str | None = None, whose: str = "127.0.0.1") -> socket.socket:
        """A connection from `whose`, that sends this and nothing more; None: that says nothing at all."""
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=20, source_address=(whose, 0))
        if sent is not None:
            if self.tls:
                sock = kvm.unverified_context().wrap_socket(sock)
            sock.sendall(sent.encode())
        self.opened.append(sock)
        return sock

    def counted(self) -> set[int]:
        """The connections counted, by the port each comes from."""
        return {place.address[1] for place in list(self.server.strangers._all)}


def hung_up(sock: socket.socket, within: float = 15.0) -> bool:
    """Whether the other side ends this connection in that time, whatever it still sends before that."""
    sock.settimeout(within)
    try:
        while sock.recv(65536):
            pass
        return True
    except (TimeoutError, ssl.SSLWantReadError):
        return False
    except OSError:
        return True


def request(path: str, port: int, *more: str, method: str = "GET") -> str:
    return CRLF.join([f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", *more, "", ""])


def a_line(port: int) -> str:
    return request("/api/v1/devices/none/live", port, "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")


WAYS: dict[str, Callable[[int], str | None]] = {
    "says nothing": lambda port: None,
    "half a request": lambda port: request("/healthz", port)[:-2] + "X-Half: ",
    "a body that does not come": lambda port: request("/api/v1/login", port, "X-QKVM: 1", "Content-Type: application/json", "Content-Length: 60000", method="POST") + "{",
    "a live line without a pass": a_line,
    "an answer that is not taken": lambda port: request("/static/app.js", port),
    "asked once, and kept": lambda port: request("/healthz", port),
}


async def _plain(scope: dict[str, Any], receive: Any, send: Any) -> None:
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})


@contextmanager
def a_wall(folder: Path, **how: Any) -> Iterator[tuple[Served, httpx.Client]]:
    """A wall served so, and a browser signed in on it."""
    with Served(create_app(Core(folder / "data")), **how) as served, httpx.Client(base_url=served.url, headers=CSRF, timeout=PREPARING, verify=False, trust_env=False, limits=STAYS) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        assert admin.get("/api/v1/wall").status_code == 200
        yield served, admin


# --- the number, and who goes ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
@pytest.mark.parametrize("way", list(WAYS))
def test_connections_nobody_signed_in_on_are_held_to_a_number_whatever_they_do_and_the_oldest_goes(way: str, secure: bool, tmp_path: Path) -> None:
    with Served(create_app(Core(tmp_path / "data")), tls=tmp_path if secure else None) as served:
        came = [served.connect(WAYS[way](served.port)) for _ in range(MOST + 10)]
        ports = [sock.getsockname()[1] for sock in came]
        wait_until(lambda: served.counted() == set(ports[10:]), "the newest of them are not the ones held", 20)
        assert all(hung_up(sock) for sock in came[:10])
        assert len(served.counted()) <= MOST


def test_one_address_pushes_out_only_its_own(tmp_path: Path) -> None:
    with Served(_plain) as served:
        quiet = served.connect(whose="127.0.0.3")  # the oldest of all
        many = [served.connect(whose="127.0.0.2") for _ in range(OF_ONE + 30)]
        wait_until(lambda: served.counted() == {sock.getsockname()[1] for sock in [quiet, *many[30:]]}, "others were pushed out", 20)
        assert all(hung_up(sock) for sock in many[:30])
        # What passes others on, a proxy on this computer, comes from one address for everybody: held to everybody's alone.
        everybodys = [served.connect() for _ in range(MOST - OF_ONE - 1)]
        wait_until(lambda: len(served.counted()) == MOST, "a proxy is held to one address's number", 20)
        assert {sock.getsockname()[1] for sock in everybodys} <= served.counted()


def test_what_counts_as_one_address() -> None:
    passes = doors.passes_on([ip_network("10.0.0.0/24")])
    assert [passes(a) for a in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.7", "::ffff:10.0.0.7")] == [True] * 5
    assert [passes(a) for a in ("10.0.1.7", "2001:db8::1", "fe80::1%eth0", "not an address")] == [False] * 4
    strangers = doors.Strangers(MOST, passes)
    of = [strangers.came(a, 1).of for a in ("2001:db8::1", "2001:db8::2:3", "2001:db8:0:1::1", "::ffff:192.0.2.1", "192.0.2.1", "10.0.0.7")]
    assert of[0] == of[1] != of[2] and of[3] == of[4] == "192.0.2.1" and of[5] is None
    for place in list(strangers._all):
        place.ended()
        place.ended()  # (said twice, as where it ended while it was let go of)
    assert not len(strangers) and not strangers._of


@pytest.mark.usefixtures("as_it_is")
def test_the_numbers_and_fewer_where_the_system_allows_few_open_files() -> None:
    assert (doors.MOST, doors.MOST_OF_ONE) == (300, 100)
    assert [doors.most(files) for files in (None, 65536, 1024, 256, 8)] == [300, 300, 128, 32, 3]
    few = doors.Strangers(doors.most(1024), lambda address: False)
    assert (few.most, few.most_of_one) == (128, 42)


def test_an_encryption_not_agreed_on_in_time_ends_the_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert doors.HANDSHAKE_WITHIN == 10.0
    monkeypatch.setattr(doors, "HANDSHAKE_WITHIN", 4.0)  # (and the one who does agree on it, below, has to within it)
    with Served(_plain, tls=tmp_path) as served:
        silent, half = served.connect(), served.connect()
        half.sendall(b"\x16\x03\x01")
        came = time.monotonic()
        assert hung_up(silent) and hung_up(half) and 0.5 < time.monotonic() - came < 10
        wait_until(lambda: not served.counted(), "still counted")
        assert httpx.get(served.url, verify=False, trust_env=False).text == "ok"


# --- somebody signed in, and somebody who comes to sign in ----------------------------------------------------------


@pytest.mark.usefixtures("as_it_is")
@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_somebody_signed_in_is_never_pushed_out_by_a_thousand_silent_ones(secure: bool, tmp_path: Path) -> None:
    """A browser's connection, a script's with a token (as the desktop's) and one that has asked for nothing since."""
    with a_wall(tmp_path, tls=tmp_path if secure else None) as (served, admin):
        token = admin.post("/api/v1/tokens", json={"name": "a program"}).json()["token"]
        with httpx.Client(base_url=served.url, headers={"Authorization": f"Bearer {token}"}, timeout=30, verify=False, trust_env=False, limits=STAYS) as program:

            def at(client: httpx.Client) -> Any:
                reply = client.get("/api/v1/wall")
                assert reply.status_code == 200
                return reply.extensions["network_stream"].get_extra_info("client_addr")

            before = at(admin), at(program)
            assert not {address[1] for address in before} & served.counted()
            failed: list[str] = []
            over = threading.Event()

            def goes_on() -> None:
                while not over.is_set():
                    if at(program) != before[1]:
                        failed.append("the program's connection was closed")
                    time.sleep(0.02)

            beside = threading.Thread(target=goes_on)
            beside.start()
            try:
                for _ in range(1000):
                    served.connect()
                wait_until(lambda: len(served.counted()) == doors.MOST, "not held to the number", 30)
            finally:
                over.set()
                beside.join(30)
            assert not failed and (at(admin), at(program)) == before


@pytest.mark.usefixtures("as_it_is")
def test_a_live_line_goes_on_beside_a_thousand_silent_ones(tmp_path: Path) -> None:
    fake = FakeKvm(FakeState(media=True, fps=15.0)).start()
    try:
        with a_wall(tmp_path) as (served, admin):
            device = admin.post("/api/v1/devices", json={"url": fake.url, "password": "secret"}).json()["device"]["id"]
            ticket = admin.post(f"/api/v1/devices/{device}/live").json()["ticket"]
            viewer = Viewer(served, device, ticket)  # type: ignore[arg-type]  # (its port is all that is asked)
            viewer.picture(timeout=30)
            port = viewer.ws.local_address[1]
            assert port not in served.counted()
            for _ in range(1000):
                served.connect()
            wait_until(lambda: len(served.counted()) == doors.MOST, "not held to the number", 30)
            for _ in range(20):
                viewer.picture(timeout=30)
            viewer.ws.close()
    finally:
        fake.stop()


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_somebody_comes_in_while_silent_ones_hold_every_place(secure: bool, tmp_path: Path) -> None:
    """The sign-in page, a sign-in, then the wall, each on a connection of its own, while every place let go of is taken again."""
    with a_wall(tmp_path, tls=tmp_path if secure else None) as (served, _):
        over = threading.Event()

        def fill() -> None:
            while not over.is_set():
                sock = served.connect()
                served.opened.remove(sock)
                kept.append(sock)
                if len(kept) > 4 * MOST:
                    kept.pop(0).close()
                time.sleep(0.02)  # (some fifty a second: each place is taken anew twice a second)

        kept: list[socket.socket] = []
        filling = threading.Thread(target=fill)
        filling.start()
        try:
            wait_until(lambda: len(served.counted()) == MOST, "the places are not all taken", 30)
            began, cookies = time.monotonic(), httpx.Cookies()

            def asked(method: str, path: str, **what: Any) -> httpx.Response:
                while True:  # (as a person whose page did not come: once more)
                    try:
                        with httpx.Client(base_url=served.url, headers=CSRF, cookies=cookies, timeout=30, verify=False, trust_env=False) as anew:
                            reply = anew.request(method, path, **what)
                            cookies.update(reply.cookies)
                            return reply
                    except httpx.TransportError:
                        assert time.monotonic() - began < 60, "nobody comes in"

            for page in ("/", "/static/app.css", "/static/app.js", "/api/v1/session"):
                assert asked("GET", page).status_code == 200
            assert asked("POST", "/api/v1/login", json={"password": PASSWORD}).status_code == 200
            assert asked("GET", "/api/v1/wall").status_code == 200
            assert time.monotonic() - began < 60
        finally:
            over.set()
            filling.join(30)
            for sock in kept:
                sock.close()


def test_a_connection_is_somebodys_by_what_it_shows_being_good_and_not_by_showing_something(tmp_path: Path) -> None:
    with a_wall(tmp_path) as (served, admin):
        token = admin.post("/api/v1/tokens", json={"name": "a program"}).json()["token"]
        collector = admin.post("/api/v1/metrics/token").json()["token"]
        cookie = "; ".join(f"{name}={value}" for name, value in admin.cookies.items())
        name = next(iter(admin.cookies))
        out = httpx.Client(base_url=served.url, headers=CSRF, timeout=30, trust_env=False)
        assert out.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        ended = f"{name}={out.cookies[name]}"

        def counted_after(sent: str) -> bool:
            sock = served.connect(sent)
            assert sock.recv(12).startswith(b"HTTP/1.1 ")
            return sock.getsockname()[1] in served.counted()

        for password, counts in (("not the password", True), (PASSWORD, False)):  # whoever signs in is somebody from then on
            signs = json.dumps({"password": password})
            sock = served.connect(f"POST /api/v1/login HTTP/1.1\r\nHost: 127.0.0.1:{served.port}\r\nX-QKVM: 1\r\nContent-Type: application/json\r\nContent-Length: {len(signs)}\r\n\r\n{signs}")
            assert sock.recv(12) == (b"HTTP/1.1 401" if counts else b"HTTP/1.1 200")
            assert (sock.getsockname()[1] in served.counted()) == counts

        wall, page = "/api/v1/wall", "/static/app.css"
        assert not counted_after(request(wall, served.port, f"Cookie: {ended}"))  # (while that sign-in is good)
        stays = served.connect(request(wall, served.port, f"Cookie: {ended}"))
        assert stays.recv(12).startswith(b"HTTP/1.1 200")
        assert out.post("/api/v1/logout", json={}).status_code == 200
        # A sign-out on a connection that lives on: it was somebody's, and stays out of the number until it closes.
        assert stays.getsockname()[1] not in served.counted()

        for path in (wall, page):
            for shown in ((), (f"Cookie: {name}=made-up-by-somebody",), (f"Cookie: {ended}",), ("Authorization: Bearer qkvm_not_a_token",), ("X-Forwarded-User: admin",)):
                assert counted_after(request(path, served.port, *shown)), (path, shown)
            for shown in ((f"Cookie: {cookie}",), (f"Authorization: Bearer {token}",)):
                assert not counted_after(request(path, served.port, *shown)), (path, shown)
        assert counted_after(request("/metrics", served.port, "Authorization: Bearer wrong"))
        assert not counted_after(request("/metrics", served.port, f"Authorization: Bearer {collector}"))
        assert counted_after(request("/media/no-such-token/image.iso", served.port))
        assert counted_after(a_line(served.port))


# --- what is left of one that ended ------------------------------------------------------------------------------------


SOME = 48 * 1024  # an answer that the system takes over whole, whatever the caller takes of it


async def _everything(scope: dict[str, Any], receive: Any, send: Any) -> None:
    """An answer larger than what a connection takes at once (/large, /file), one that is not (/some, /known), a request read to its end, a line that is refused or let in."""
    if scope["type"] == "websocket":
        await receive()
        if scope["path"] == "/refused":
            await send({"type": "websocket.close", "code": 1008})
            return
        await send({"type": "websocket.accept"})
        while (await receive())["type"] != "websocket.disconnect":
            pass
    elif scope["type"] == "http":
        while (said := await receive())["type"] == "http.request" and said.get("more_body"):
            pass
        if scope["path"] == "/known":  # (as the guard says it of a request of somebody signed in)
            place = doors.place_of(scope["state"])
            assert place is not None
            place.known()
        pieces = {"/large": [b"x" * 65_536] * 80, "/file": [b"x" * 65_536] * 6, "/some": [b"x" * SOME], "/known": [b"x" * SOME]}.get(scope["path"], [b"ok"])  # (as a file is sent: a piece at a time)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", str(sum(map(len, pieces))).encode())]})
        for piece in pieces:
            await send({"type": "http.response.body", "body": piece, "more_body": True})
        await send({"type": "http.response.body"})


def _for_a_line(path: str) -> str:
    return CRLF.join([f"GET {path} HTTP/1.1", "Host: a", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "", ""])


# What a connection does before it goes: what it sends (None: it does not even agree on the encryption), and whether an answer
# is waited for. A way nobody thought of yet is a line more here.
DID: dict[str, tuple[str | None, bool]] = {
    "nothing at all": (None, False),
    "one byte": ("\x16", False),  # (over HTTPS: the first of its encryption, and no more)
    "its encryption, and nothing more": ("", False),
    "half a request": (f"GET / HTTP/1.1{CRLF}Host: a{CRLF}X: ", False),
    "a request": (f"GET / HTTP/1.1{CRLF}Host: a{CRLF * 2}", True),
    "a request, and the beginning of the next": (f"GET / HTTP/1.1{CRLF}Host: a{CRLF * 2}GET / HT", True),
    "a request nobody waits for": (f"GET / HTTP/1.1{CRLF}Host: a{CRLF * 2}", False),
    "a request whose body does not come": (f"POST / HTTP/1.1{CRLF}Host: a{CRLF}Content-Length: 100{CRLF * 2}x", False),
    "a request whose answer it does not take": (f"GET /large HTTP/1.1{CRLF}Host: a{CRLF * 2}", True),
    "what is no request": (f"what is this{CRLF * 2}", True),
    "a line nobody waits for": (_for_a_line("/"), False),
    "a line that is let in": (_for_a_line("/"), True),
    "a line that is refused": (_for_a_line("/refused"), True),
}


def _alive() -> dict[str, int]:
    kinds = (asyncio.sslproto.SSLProtocol, cli.Http, cli.Line, doors.Place, live.Line)
    here = gc.get_objects()
    found = {f"{kind.__module__}.{kind.__name__}": sum(type(each) is kind for each in here) for kind in kinds}
    # (By its type, as above: isinstance() asks the thing itself as well, and a weak proxy of what has gone, which the
    # websockets library leaves in the logger of a connection, answers that with an error.)
    found["tasks under way"] = sum(issubclass(type(each), asyncio.Task) and not each.done() for each in here)
    here.clear()  # (Python 3.11's list of everything has in it what holds the list: it would keep all of this itself)
    return found


def _nothing_more_than(before: dict[str, int], made: int) -> None:
    """Of so many connections made since, all of them ended, nothing is there any more."""
    end = time.monotonic() + 5
    while max((left := {kind: now - before[kind] for kind, now in _alive().items()}).values()) > 0 and time.monotonic() < end:
        time.sleep(0.05)
    assert max(left.values()) <= 2, f"of {made}: {left}"  # (one may be on its way still)


def _done(served: Served) -> None:
    """The wall is through with what it was at. It gives a place back first and closes the connection last, and Python calls a
    socket closed before the system has closed it: a caller who reads in between is given the rest and an ordinary end."""
    done = threading.Event()
    served.server._doors[0]._loop.call_soon_threadsafe(done.set)
    assert done.wait(10), "the wall's loop stands still"


def _reset(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0))
    sock.close()


@pytest.mark.usefixtures("as_it_is")
@pytest.mark.parametrize("goes", ["reset", "closed", "let go of"])
@pytest.mark.parametrize("did", list(DID))
@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_nothing_is_left_of_a_connection_that_ended(secure: bool, did: str, goes: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Python takes things that hold each other apart only now and then, and a clock that runs on holds what it was for: with
    the 300 KB of a connection over HTTPS in it, either took a gigabyte in a quarter of a minute. So with that collecting
    switched off, nothing of a connection may be there a moment after its end, whatever it did and however it went."""
    sent, answered = DID[did]
    if not secure and did == "its encryption, and nothing more":
        pytest.skip("there is none")
    came, takes_in = list[int](), doors.Strangers.came

    def counts(strangers: doors.Strangers, address: str, port: int) -> doors.Place:
        came.append(port)
        return takes_in(strangers, address, port)

    monkeypatch.setattr(doors.Strangers, "came", counts)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        held: list[socket.socket] = []

        def one() -> None:
            sock = socket.create_connection(("127.0.0.1", served.port), timeout=20)
            held.append(sock)
            if sent is None:
                return
            if secure and did != "one byte":
                sock = held[-1] = kvm.unverified_context().wrap_socket(sock)
            sock.sendall(sent.encode())
            if answered:
                assert sock.recv(1)
                time.sleep(0.01)  # (its answer is over, for the wall as well)

        one()  # (what is made once is made)
        held.pop().close()
        time.sleep(0.3)
        gc.collect()
        gc.disable()
        try:
            before = _alive()
            for _ in range(20):
                one()
            if goes == "let go of":
                wait_until(lambda: len(came) == 21, "they were not all taken in", 20)  # (one that is not is not let go of)
                time.sleep(0.3)
                served.server._doors[0]._loop.call_soon_threadsafe(lambda: [place.let_go() for place in list(served.server.strangers._all)])
            else:
                for sock in held:
                    _reset(sock) if goes == "reset" else sock.close()
            _nothing_more_than(before, 20)
        finally:
            gc.enable()
            for sock in held:
                sock.close()


def _hello() -> bytes:
    """What a caller says first to agree on the encryption."""
    into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    with suppress(ssl.SSLWantReadError):
        kvm.unverified_context().wrap_bio(into, out).do_handshake()
    return out.read()


# What Python itself leaves to its collecting of every connection, on every system but Windows: its transport holds one of its
# own methods. With what it noted of the connection (a dict, and in it the addresses) 1.4 KB, and nothing else hangs on it.
PYTHONS_OWN = set() if sys.platform == "win32" else {"_SelectorSocketTransport", "TransportSocket", "Taken", "method", "deque", "dict", "tuple"}


@pytest.mark.parametrize("whole", [False, True], ids=["a small app", "the wall"])
@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_no_connection_leaves_anything_to_the_collecting(secure: bool, whole: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The case above knows what to look for, and by floods the rest is found only by luck: that a request whose caller hung up
    at its answer left 300 KB on Windows showed in one that did not wait 20 ms before it did. Here Python says itself what it
    could take apart by its collecting alone, whatever that is, after a hundred connections of each kind, eight at a time."""
    each = 40 if whole else 100
    for module in (activity, store):  # (else the wall leaves a few things of its own every second on Windows, by how it opens its activity log there)
        monkeypatch.setattr(module, "open_shared", lambda path: path.open("rb"))
    # (And no log of an earlier test's wall writes its hourly seal meanwhile: to write a file, Windows is asked which account
    # this is, and that leaves a class made for the question, which is nothing of a connection.)
    monkeypatch.setattr(store.AuditLog, "_seal_every", lambda log: setattr(log, "_sealed_at", time.monotonic()))
    app = create_app(Core(tmp_path / "data")) if whole else _everything
    did = {what: (None if sent is None else sent.encode(), answered) for what, (sent, answered) in DID.items() if secure or not what.startswith("its")}
    if whole:
        did = {what: (sent and sent.replace(b" / HTTP", b" /healthz HTTP").replace(b"/large", b"/static/app.js").replace(b"Host: a", b"Host: 127.0.0.1"), answered) for what, (sent, answered) in did.items()}
    underneath = {"half of its first word of the encryption": _hello()[:100], "its first word of the encryption": _hello()} if secure else {}
    did.update({what: (sent, False) for what, sent in underneath.items()})
    encrypts, found = kvm.unverified_context(), {}
    came: list[str] = []

    def one(what: str, goes: str, held: list[socket.socket]) -> None:
        sent, answered = did[what]
        sock = socket.create_connection(("127.0.0.1", served.port), timeout=20)
        came.append(what)
        with suppress(OSError):  # (let go of meanwhile, as one too many)
            if secure and sent is not None and what != "one byte" and what not in underneath:
                sock = encrypts.wrap_socket(sock)
            if sent:
                sock.sendall(sent)
            if answered:
                sock.recv(1)
            if goes == "half closed":
                sock.shutdown(socket.SHUT_WR)
                sock.settimeout(0.02)
                sock.recv(1)
        if goes == "one too many":
            held.append(sock)
        elif goes == "closed" or goes == "half closed":
            sock.close()
        else:
            time.sleep(0.02 if goes == "reset a moment later" else 0)
            _reset(sock)

    def many(what: str, goes: str) -> None:
        held: list[socket.socket] = []
        callers = [threading.Thread(target=lambda n=n: [one(what, goes, held) for _ in range(n)]) for n in [each // 8 + (k < each % 8) for k in range(8)]]
        for caller in callers:
            caller.start()
        for caller in callers:
            caller.join()
        for sock in held:
            sock.close()
        assert len(came) == each, f"{what}, {goes}: not every connection came about"
        wait_until(lambda: not served.counted(), f"{what}, {goes}: not over", 15)
        time.sleep(0.1)

    with Served(app, tls=tmp_path if secure else None) as served:
        for what in did:  # (what is made once is made)
            one(what, "closed", [])
        gc.disable()
        try:
            for _ in range(20):  # (in its first second the wall writes its settings, log and history: until it leaves nothing by itself)
                gc.collect()
                gc.set_debug(gc.DEBUG_SAVEALL)
                time.sleep(0.5)
                quiet = gc.collect() < 10
                gc.set_debug(0)
                gc.garbage.clear()
                if quiet:
                    break
            for what, goes in itertools.product(did, ("reset", "reset a moment later", "closed", "half closed", "one too many")):
                gc.collect()
                gc.set_debug(gc.DEBUG_SAVEALL)
                came.clear()
                many(what, goes)
                gc.collect()
                kinds = Counter(type(thing).__name__ for thing in gc.garbage)
                weight = sum(sys.getsizeof(thing) for thing in [*gc.garbage, *(more for more in gc.get_referents(*gc.garbage) if isinstance(more, bytes | bytearray))])
                gc.set_debug(0)
                gc.garbage.clear()
                left = {kind: number for kind, number in kinds.items() if number > each // 10 and kind not in PYTHONS_OWN}
                if left or weight > 3000 * each:
                    found[f"{what}, {goes}"] = (left, weight)
        finally:
            gc.set_debug(0)
            gc.garbage.clear()
            gc.enable()
    assert not found, f"of {each} connections each"


def test_a_loop_that_starts_its_reads_in_another_way_is_left_as_it_is() -> None:
    """On other systems, and with a later Python on Windows, there may be nothing to hold on to: the wall runs all the same."""
    doors.reads_keep_nothing(SimpleNamespace())
    doors.reads_keep_nothing(other := SimpleNamespace(_proactor=SimpleNamespace()))
    assert not vars(other._proactor)


@pytest.mark.parametrize("by", ["the number", "its time"])
@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_the_system_keeps_nothing_for_a_caller_that_takes_nothing(secure: bool, by: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Closed as it comes, a connection's answer stays with the system, which offers it for minutes: some MB each, counted by
    nobody. So one that is let go of ends by a reset, and what its caller had not taken yet is not to be had any more."""
    monkeypatch.setattr(cli, "STALLED_AFTER", 0.5 if by == "its time" else 60.0)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        slow = _a_slow_caller(served, "/large")
        assert slow.recv(1)  # (it was taken in, and its answer has begun)
        time.sleep(0.3)
        if by == "the number":
            served.server._doors[0]._loop.call_soon_threadsafe(lambda: [place.let_go() for place in list(served.server.strangers._all)])
        wait_until(lambda: not served.counted(), "it is not let go of", 10)
        _done(served)
        time.sleep(0.3)
        assert _the_rest(slow)[1] == "reset"


def _a_slow_caller(served: Served, path: str, *more: str, whose: str = "127.0.0.1") -> socket.socket:
    """It asks, and takes nothing: next to nothing of the answer is on its side already."""
    slow = socket.socket()
    slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    slow.settimeout(20)
    slow.bind((whose, 0))
    slow.connect(("127.0.0.1", served.port))
    served.opened.append(slow)
    if served.tls:
        slow = kvm.unverified_context().wrap_socket(slow)
        served.opened.append(slow)
    slow.sendall(request(path, served.port, *more).encode())
    return slow


def _the_rest(slow: socket.socket, at_once: int = 65536, every: float = 0.0) -> tuple[int, str]:
    """What it takes from here on, so much at a time, and how that ends. (Read beneath the encryption: Python 3.12's and older
    say of a reset there that it was an end.)"""
    taken = 0
    with socket.socket(fileno=socket.dup(slow.fileno())) as beneath:
        beneath.settimeout(10)
        try:
            while part := beneath.recv(at_once - taken % at_once):
                taken += len(part)
                if taken % at_once == 0:
                    time.sleep(every)
        except ConnectionResetError:
            return taken, "reset"
        return taken, "end"


def _ends(served: Served, way: str, whose: str = "127.0.0.1", path: str = "/some") -> tuple[socket.socket, doors.Place]:
    """A connection that ended with its last answer not taken: the caller, and its place."""
    before = set(served.server.strangers._all)
    slow = _a_slow_caller(served, path, *(["Connection: close"] if way == "it was the last by its own word" else []), whose=whose)
    if way == "the caller said its own end":
        assert slow.recv(1)
        slow.shutdown(socket.SHUT_WR)
    wait_until(lambda: any(place not in before for place in served.server.strangers.ended), "it did not end, or its place was given back", 10)
    (place,) = [place for place in served.server.strangers.ended if place not in before]
    return slow, place


# (Over HTTPS Python closes the connection after the last answer only when its caller has said its end too: till then it is one
# that is still open, in its number and with its time as every other.)
ENDED = [("it was the last by its own word", False), ("the caller said its own end", False), ("the caller said its own end", True)]
as_it_ended = pytest.mark.parametrize(("way", "secure"), ENDED, ids=["last", "says", "says-https"])


@as_it_ended
def test_a_connection_that_ended_keeps_its_place_until_its_last_answer_is_taken(way: str, secure: bool, tmp_path: Path) -> None:
    """The system goes on offering that answer for minutes: with its place given back, any number of them were held."""
    with Served(_everything, tls=tmp_path if secure else None) as served:
        slow, place = _ends(served, way)
        sock = place.sock
        time.sleep(4 * doors.LOOK_AT_ENDED_EVERY)  # (three looks at the least, each of which says the end once more)
        assert sock is not None and place.counted and list(served.server.strangers.ended) == [place]
        taken, end = _the_rest(slow)
        assert end == "end" and taken >= SOME - (17_000 if secure else 0)  # (one part of the encrypted was taken as it was asked for one byte)
        wait_until(lambda: not served.counted(), "its place is not given back", 5)
        _done(served)
        assert not served.server.strangers.ended and sock.fileno() == -1 and place.sock is None


def test_what_windows_says_of_a_connection_is_read_where_it_stands() -> None:
    """On a line that loses packets more of it counts up than ever does on one computer: by the wrong four bytes a caller who
    took its answer steadily had taken nothing."""
    # TCP_INFO_v0 as Windows' own header has it: the state, the segments' size, how long, the stamps, the round trip and its
    # least, on its way, the congestion window, both windows, the buffer; bytes out and in; what came out of order, was sent
    # again, was sent again fast, repeated acknowledgements, times out; the first packet sent again.
    layout = "<IIQB3xIIIIIIIQQIIIIIB3x"
    assert struct.calcsize(layout) == 88

    def said(state: int, out: int, on_its_way: int, again: int) -> bytes:
        return struct.pack(layout, state, 1460, 90_000, 1, 80_000, 70_000, on_its_way, 14_600, 65_535, 64_240, 65_536, out, 512, 11, again, 7, 23, 3, 1).ljust(256, b"\0")

    assert doors.said_by_windows(said(5, 500_000, 20_000, 3_000)) == (False, 480_000)
    assert doors.said_by_windows(said(5, 5_000_000_000, 20_000, 3_000)) == (False, 4_999_980_000)
    assert [doors.said_by_windows(said(state, 9, 0, 0))[0] for state in range(12)] == [state in (0, 6, 10) for state in range(12)]


@as_it_ended
def test_a_caller_that_takes_nothing_of_its_last_answer_is_given_up_on(way: str, secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert (doors.STALLED_AFTER, doors.TAKEN_AT_LEAST, doors.LOOK_AT_ENDED_EVERY) == (20.0, 4096, 0.5)
    monkeypatch.setattr(doors, "STALLED_AFTER", 1.0)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        slow, place = _ends(served, way)
        sock = place.sock
        wait_until(lambda: not served.counted(), "it is not let go of", 10)
        _done(served)
        assert sock is not None and sock.fileno() == -1 and not served.server.strangers.ended
        assert _the_rest(slow)[1] == "reset"


@as_it_ended
def test_a_slow_caller_gets_the_whole_of_its_last_answer(way: str, secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The time is for one that takes nothing: whoever takes some of it in that time has it anew."""
    if sys.platform not in ("linux", "win32"):
        pytest.skip("this system does not say what was taken")
    monkeypatch.setattr(doors, "STALLED_AFTER", 5.0)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        slow, _ = _ends(served, way)
        began = time.monotonic()
        taken, end = _the_rest(slow, at_once=8192, every=2.0)
        assert end == "end" and taken >= SOME - (17_000 if secure else 0) and time.monotonic() - began > 5.5


@pytest.mark.parametrize(("whose", "most"), [("127.0.0.2", OF_ONE), ("127.0.0.1", MOST)], ids=["of an address", "of all"])
def test_a_connection_that_ended_goes_before_every_one_still_open(whose: str, most: int) -> None:
    with Served(_everything) as served:

        def here(sock: socket.socket) -> bool:
            return sock.getsockname()[1] in served.counted()

        first = served.connect(whose=whose)
        slow, place = _ends(served, "the caller said its own end", whose)
        others = [served.connect(whose=whose) for _ in range(most - 2)]
        wait_until(lambda: len(served.counted()) == most, "they are not all counted", 20)
        assert here(first) and place.counted

        def comes() -> None:
            others.append(served.connect(whose=whose))
            wait_until(lambda: here(others[-1]) and len(served.counted()) == most, "the new one is not in, or nobody went for it", 20)

        comes()
        assert here(first) and not place.counted
        _done(served)
        assert _the_rest(slow)[1] == "reset"
        comes()  # and with none left that ended, the oldest goes
        assert not here(first) and hung_up(first) and all(map(here, others))


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_ordinary_short_questions_give_their_places_back_at_once(secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Four hundred of them from one address, one after the other, push out nobody: not even a connection of the same address
    that has not asked for anything yet, where only so few are held at once."""
    monkeypatch.setattr(cli, "HEADERS_WITHIN", 120.0)
    kept: list[bool] = []
    keeps = doors.Strangers.keeps

    def counting(self: doors.Strangers, place: doors.Place) -> bool:
        kept.append(keeps(self, place))
        return kept[-1]

    monkeypatch.setattr(doors.Strangers, "keeps", counting)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        waits = served.connect("", whose="127.0.0.2")
        for _ in range(400):
            sock = served.connect(request("/", served.port, "Connection: close"), whose="127.0.0.2")
            answer = b""
            while part := sock.recv(4096):
                answer += part
            assert answer.startswith(b"HTTP/1.1 200") and answer.endswith(b"ok")
            sock.close()
            served.opened.remove(sock)
        waits.sendall(request("/", served.port).encode())
        assert waits.recv(12) == b"HTTP/1.1 200"
        assert len(kept) >= 399 and sum(kept) <= 20, f"{sum(kept)} of {len(kept)} were not given back at once"


def test_nothing_of_it_is_for_somebody_signed_in_and_a_stop_waits_for_none(tmp_path: Path) -> None:
    with Served(_everything) as served:
        hers = _a_slow_caller(served, "/known", "Connection: close")
        time.sleep(1.0)
        assert not served.counted() and not served.server.strangers.ended
        assert _the_rest(hers)[1] == "end"
        slow, place = _ends(served, "the caller said its own end")
        sock = place.sock
        served.server.should_exit = True
        served.serving.join(5)
        assert not served.serving.is_alive() and sock is not None and sock.fileno() == -1 and not len(served.server.strangers)
        taken, end = _the_rest(slow)  # (what was sent already still arrives: the system's to do, and not this program's any more)
        assert end == "end" and taken >= SOME


# --- how much of an answer waits for its caller ------------------------------------------------------------------------


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_of_an_answer_only_so_much_waits_for_a_caller_nobody_signed_in_as(secure: bool, tmp_path: Path) -> None:
    """A page's largest file eight times in one go, and nothing taken: 300 such callers cost a gigabyte."""
    of_the_system = 25  # TCP_NOTSENT_LOWAT
    with Served(create_app(Core(tmp_path / "data")), tls=tmp_path if secure else None) as served:
        slow = _a_slow_caller(served, "/healthz")
        assert slow.recv(12) == b"HTTP/1.1 200"
        slow.sendall(request("/static/app.js", served.port).encode() * 8)
        (place,) = served.server.strangers._all
        transport, sock = place.transport, place.sock
        assert transport is not None and sock is not None
        wait_until(lambda: transport.get_write_buffer_size() > 0, "nothing waits for it", 20)
        time.sleep(1.0)
        assert 0 < transport.get_write_buffer_size() < 4 * doors.WAITS_AT_MOST
        assert transport.get_write_buffer_limits()[1] == doors.WAITS_AT_MOST
        if sys.platform == "linux":
            assert sock.getsockopt(socket.IPPROTO_TCP, of_the_system) == doors.WAITS_AT_MOST
        told = threading.Event()
        served.server._doors[0]._loop.call_soon_threadsafe(lambda: (place.known(), told.set()))
        assert told.wait(10) and place.transport is None
        assert transport.get_write_buffer_limits()[1] == (512 * 1024 if secure else 64 * 1024)  # as Python has them
        if sys.platform == "linux":
            assert sock.getsockopt(socket.IPPROTO_TCP, of_the_system) == 0  # as the system has it


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_on_a_slow_line_a_file_comes_through_for_somebody_not_signed_in(secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What was taken is seen only a lump at a time over HTTPS, and on Windows: up to 115 KB, 38 s at 3 KB a second. The clock for
    an answer that nobody takes ran out meanwhile, and whoever was on such a line never got as far as the sign-in."""
    assert (cli.STALLED_AFTER, cli.IN_LUMPS) == (20.0, 4)
    monkeypatch.setattr(cli, "STALLED_AFTER", 4.5)
    with Served(_everything, tls=tmp_path if secure else None) as served:
        slow = _a_slow_caller(served, "/file")
        began = time.monotonic()
        with socket.socket(fileno=socket.dup(slow.fileno())) as beneath:
            beneath.settimeout(10)
            taken = 0
            while taken < 6 * 65_536:  # 12 KB a second
                part = beneath.recv(4096)
                assert part, f"ended after {taken}"
                taken += len(part)
                time.sleep(max(0.0, began + taken / 12_288 - time.monotonic()))
        assert time.monotonic() - began > 30


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_an_answer_in_pieces_is_the_same_answer(secure: bool, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    with a_wall(tmp_path, tls=tmp_path if secure else None) as (served, admin), httpx.Client(base_url=served.url, verify=False, trust_env=False, limits=STAYS) as hers:
        hers.get("/healthz")
        assert len(served.counted()) == 1  # (hers: the other's is somebody's)
        for encoding in ("identity", "gzip"):
            whole, pieces = (each.get("/static/app.js", headers={"Accept-Encoding": encoding}) for each in (admin, hers))
            assert whole.content == pieces.content and int(pieces.headers["content-length"]) == pieces.num_bytes_downloaded > 2 * doors.WAITS_AT_MOST
            assert {**whole.headers, "date": ""} == {**pieces.headers, "date": ""} and "transfer-encoding" not in pieces.headers
        asked = hers.head("/static/app.js", headers={"Accept-Encoding": "identity"})
        assert asked.status_code == admin.head("/static/app.js").status_code and asked.content == b""
        again = hers.get("/static/app.js", headers={"If-None-Match": pieces.headers["etag"], "Accept-Encoding": "gzip"})
        assert (again.status_code, again.content) == (304, b"")
        assert hers.get("/healthz").status_code == 200 and len(served.counted()) == 1  # (on the one connection, throughout)
        # Cut off in the middle by its caller: an end like every other, and nothing in the log.
        for how in (_reset, socket.socket.close):
            cut = _a_slow_caller(served, "/static/app.js")
            assert cut.recv(1000)
            how(cut)
        wait_until(lambda: len(served.counted()) == 1, "they are counted still", 10)
    assert [record.getMessage() for record in caplog.records if record.name in ("asyncio", "qkvm", "uvicorn.error") and record.levelno >= logging.WARNING] == []


def test_the_pieces_go_out_one_by_one_and_stop_as_soon_as_somebody_signed_in() -> None:
    body = bytes(range(256)) * 1024  # (four pieces)
    sent: list[tuple[bytes, bool]] = []
    state: dict[str, Any] = {}
    place = doors.Strangers(MOST, lambda address: False).came("192.0.2.9", 4711)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": body, "more_body": True})
        await send({"type": "http.response.body"})

    async def out(message: Any) -> None:
        if message["type"] == "http.response.body":
            sent.append((message.get("body", b""), message.get("more_body", False)))
            if state.get("known after") == len(sent):
                place.known()

    cases: list[tuple[dict[str, Any], list[int]]] = [
        ({doors.PLACE: place}, [65536] * 4 + [0]),
        ({doors.PLACE: place, "known after": 1}, [65536, 3 * 65536, 0]),
        ({doors.PLACE: place}, [4 * 65536, 0]),  # (somebody's from here on)
        ({}, [4 * 65536, 0]),
    ]
    for state, lengths in cases:
        sent.clear()
        asyncio.run(InPieces(app)({"type": "http", "state": state}, None, out))
        assert [len(piece) for piece, _ in sent] == lengths and b"".join(piece for piece, _ in sent) == body
        assert [more for _, more in sent] == [True] * (len(sent) - 1) + [False]


@pytest.mark.usefixtures("as_it_is")
@pytest.mark.parametrize("when", ["it is asked for", "it is let in", "it said its hello", "its pictures come"])
def test_nothing_is_left_of_a_live_line_reset_as(when: str, tmp_path: Path) -> None:
    """The same for the wall's own live line, with a pass: what the program itself keeps for one, and does for it, is over too."""
    fake = FakeKvm(FakeState(media=True, fps=15.0)).start()
    with a_wall(tmp_path, tls=tmp_path) as (served, admin):
        device = admin.post("/api/v1/devices", json={"url": fake.url, "password": "secret"}).json()["device"]["id"]

        def one(pictures: bool = when == "its pictures come") -> None:
            ticket = admin.post(f"/api/v1/devices/{device}/live").json()["ticket"]
            line = Raw(SimpleNamespace(port=served.port), device, secure=True, wait=when != "it is asked for")
            if when in ("it said its hello", "its pictures come"):
                line.say(t="hello", v=2, video=["h264", "jpeg"], max_w=1920, max_fps=30, ticket=ticket)
            while pictures and line.next()[0] != 2:
                pass
            _reset(line.sock)

        # (What is made once is made. The connection by which the wall holds the KVM's stream for half a minute is, too: one of
        # the ten that say their hello may get as far as that, and one connection is four tasks here, of both its ends.)
        one(pictures=when in ("it said its hello", "its pictures come"))
        time.sleep(0.5)
        gc.collect()
        gc.disable()
        try:
            before = _alive()
            for _ in range(10):
                one()
            _nothing_more_than(before, 10)
        finally:
            gc.enable()
    fake.stop()


# --- the end, and the listeners opened anew ----------------------------------------------------------------------------


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_a_stop_takes_in_nobody_more_and_loses_nothing_that_is_being_answered(secure: bool, tmp_path: Path) -> None:
    asked, answer, seen = threading.Event(), threading.Event(), []

    async def slow(scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        seen.append(scope["path"])
        if scope["path"] == "/slow":
            asked.set()
            while not answer.is_set():
                await asyncio.sleep(0.01)
        await _plain(scope, receive, send)

    closed: list[int] = []

    class Counting(socket.socket):
        def close(self) -> None:
            if self.fileno() != -1:
                closed.append(self.fileno())
            super().close()

    own = Counting()
    if os.name == "posix":
        own.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # (as the program opens its own)
    own.bind(("127.0.0.1", 0))
    with Served(slow, tls=tmp_path if secure else None, sock=own) as served:
        silent = [served.connect() for _ in range(6)]
        waiting = served.connect(request("/slow", served.port))
        assert asked.wait(20)
        served.server.should_exit = True
        assert all(hung_up(sock) for sock in silent)  # at once, not when their time is up
        with pytest.raises(httpx.TransportError):
            httpx.get(f"{served.url}/late", verify=False, trust_env=False, timeout=2)
        answer.set()
        said = b""
        while not said.endswith(b"ok"):
            part = waiting.recv(4096)
            assert part, said
            said += part
        assert said.startswith(b"HTTP/1.1 200")
        waiting.close()
        served.serving.join(15)
        assert not served.serving.is_alive()
    assert own.fileno() == -1 and len(closed) == 1 and "/late" not in seen
    assert not len(served.server.strangers) and not served.server._doors
    again = local_socket(served.port)  # (the port is free)
    again.close()


# The program itself, with the port it starts on set in its settings: one said at start (`--port`) is not left for another by
# a change of them.
PROGRAM = """
import sys
from qkvm import cli
from qkvm.store import DEFAULT_PORT
serve = cli._serve
def _serve(core, running):
    if core.store.server.port == DEFAULT_PORT:
        core.store.server.port = int(sys.argv[1])
    return serve(core, running)
cli._serve = _serve
sys.exit(cli.main(["--data-dir", sys.argv[2], "--bind", "local"]))
"""


class Program:
    """The program itself, in a process of its own."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.port = folder / "data", port_to_listen_on()
        self.asked = os.environ | {"PYTHONPATH": str(APP), "PYTHONIOENCODING": "utf-8"}
        self.command = [sys.executable, "-P", "-m", "qkvm"]
        self.said = open(folder / "said", "w", encoding="utf-8")  # (closed as it ends)
        self.process = subprocess.Popen(
            [sys.executable, "-P", "-c", PROGRAM, str(self.port), str(self.folder)], env=self.asked, stdin=subprocess.DEVNULL, stdout=self.said, stderr=subprocess.STDOUT
        )

    def client(self, port: int, secure: bool) -> httpx.Client:
        return httpx.Client(base_url=f"http{'s' if secure else ''}://127.0.0.1:{port}", headers=CSRF, timeout=PREPARING, verify=False, trust_env=False)

    def answers(self, port: int, secure: bool, within: float = 90.0) -> bool:
        end = time.monotonic() + within
        while time.monotonic() < end:
            assert self.process.poll() is None, (self.folder.parent / "said").read_text(encoding="utf-8")[-2000:]
            try:
                with self.client(port, secure) as anew:
                    if anew.get("/healthz", timeout=5).status_code == 200:
                        return True
            except httpx.TransportError:
                time.sleep(0.1)
        return False

    def word(self, *words: str) -> int:
        return subprocess.run([*self.command, *words, "--data-dir", str(self.folder)], env=self.asked, stdin=subprocess.DEVNULL, capture_output=True, timeout=120).returncode

    def __enter__(self) -> Program:
        assert self.answers(self.port, False), "it did not come up"
        return self

    def __exit__(self, *_: object) -> None:
        if self.process.poll() is None:
            self.word("stop")
        try:
            self.process.wait(60)
        finally:
            self.process.kill()
            self.said.close()


@pytest.mark.usefixtures("as_it_is")
def test_the_program_opens_its_listeners_anew_elsewhere_and_goes_back_from_a_port_that_is_taken(tmp_path: Path) -> None:
    """The program itself, with silent connections on it all along: to HTTPS on another port by its settings, to a port that is
    taken and back, to where it was at first, and stopped. A thousand silent ones are held to its number."""
    with Program(tmp_path) as program, program.client(program.port, False) as first:
        assert first.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        quiet = [socket.create_connection(("127.0.0.1", program.port), timeout=20) for _ in range(20)]
        there = port_to_listen_on()
        moved = first.put("/api/v1/settings", json={"bind": ["local"], "port": there, "https": True, "interval": 1})
        assert moved.status_code == 200 and moved.json()["restart"]
        assert program.answers(there, True), (program.folder / "qkvm.log").read_text(encoding="utf-8")[-3000:]
        assert all(hung_up(sock) for sock in quiet)
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", program.port), timeout=3)

        many = [socket.create_connection(("127.0.0.1", there), timeout=20) for _ in range(1000)]
        try:
            end = time.monotonic() + 8  # (before the time to agree on the encryption is up: that would end them all)
            while time.monotonic() < end and sum(not hung_up(sock, 0.0001) for sock in many) > doors.MOST:
                time.sleep(0.1)
            assert sum(not hung_up(sock, 0.0001) for sock in many) <= doors.MOST
            with program.client(there, True) as second:
                assert second.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
                with socket.socket() as taken:
                    taken.bind(("127.0.0.1", 0))
                    taken.listen()
                    refused = second.put("/api/v1/settings", json={"bind": ["local"], "port": taken.getsockname()[1], "https": True, "interval": 1})
                    if refused.status_code == 200:  # (found out only as it opens them)
                        time.sleep(1.0)
                        assert program.answers(there, True)
                        wait_until(lambda: str(taken.getsockname()[1]) in (second.get("/api/v1/settings").json().get("bind_error") or ""), "not said", 60)
                assert program.answers(there, True)
        finally:
            for sock in many:
                sock.close()
        with program.client(there, True) as third:
            assert third.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
            back = third.put("/api/v1/settings", json={"bind": ["local"], "port": program.port, "https": False, "interval": 1})
            assert back.status_code == 200 and back.json()["restart"]
        assert program.answers(program.port, False)
        assert not _stands(there)
        assert program.word("stop") == 0
        assert program.process.wait(60) == 0


# --- what cannot be taken in, and the log -------------------------------------------------------------------------------


def test_a_connection_that_cannot_be_taken_in_does_not_end_the_listening(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Python's own on Windows closes the listening socket for good at the first that fails."""
    of_windows = OSError(errno.EINVAL, "The specified network name is no longer available")
    of_windows.winerror = 64  # type: ignore[attr-defined,unused-ignore]
    no_files, no_room = OSError(errno.EMFILE, "Too many open files"), MemoryError()
    tried: list[float] = []

    def fails(*with_: BaseException) -> None:
        """The next to be taken in fail so, before anything of the system's is asked."""
        waiting = list(with_)

        async def fails_first(self: Any, sock: Any) -> Any:
            tried.append(time.monotonic())
            if waiting:
                raise waiting.pop(0)
            return await taking(self, sock)

        monkeypatch.setattr(accepts, "sock_accept", fails_first)

    accepts = asyncio.selector_events.BaseSelectorEventLoop if sys.platform != "win32" else asyncio.ProactorEventLoop  # type: ignore[attr-defined,unused-ignore]
    taking = accepts.sock_accept  # type: ignore[attr-defined,unused-ignore]

    def said() -> list[str]:
        return [record.getMessage() for record in caplog.records if record.name == "qkvm"]

    # Its caller's doing: the next at once, and nothing said.
    assert doors.AGAIN_AFTER == 1.0
    monkeypatch.setattr(doors, "AGAIN_AFTER", 10.0)
    fails(of_windows, ConnectionResetError(errno.ECONNRESET, "reset"))
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        assert httpx.get(served.url, trust_env=False).text == "ok"
        assert said() == [] and tried[2] - tried[0] < 8
    # No more files, or no memory: it waits a while each time, and does not spin.
    monkeypatch.setattr(doors, "AGAIN_AFTER", 0.3)
    tried.clear()
    fails(no_files, no_room, no_files)
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        assert [round(then - now, 1) >= 0.3 for now, then in itertools.pairwise(tried[:4])] == [True] * 3
        assert len(said()) == 1 and "no more open files" in said()[0] and not served.server.deaf()  # (said once, not every second)
    # Something nobody knows, however often in a row: a socket that listens is not closed for it, it is only waited longer.
    caplog.clear()
    monkeypatch.setattr(doors, "AGAIN_AFTER", 0.1)
    tried.clear()
    fails(*[ValueError("odd")] * 5)
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        assert len(said()) == 1 and "ValueError: odd" in said()[0] and served.sock.fileno() != -1 and served.server._doors[0]._sock is served.sock
        assert tried[5] - tried[4] >= 0.45 and tried[5] - tried[0] >= 1.4
    # Gone before it was taken in, as macOS says it: a connection, and nobody's address.
    caplog.clear()
    monkeypatch.setattr(doors, "AGAIN_AFTER", 1.0)
    came: list[socket.socket] = []

    async def without_an_address(self: Any, sock: Any) -> Any:
        conn, address = await taking(self, sock)
        came.append(conn)
        return conn, (address if len(came) > 1 else None)

    monkeypatch.setattr(accepts, "sock_accept", without_an_address)
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        assert hung_up(served.connect(), 5) and came[0].fileno() == -1
        assert httpx.get(served.url, trust_env=False).text == "ok" and said() == []


def test_one_let_go_of_in_the_moment_its_encryption_is_agreed_on_ends_too(tmp_path: Path) -> None:
    """Python then closed it as it should be, which waits for the caller's farewell: half a minute, in no number any more."""
    with Served(_plain, tls=tmp_path) as served:
        sock = served.connect()
        into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        encrypts = kvm.unverified_context().wrap_bio(into, out)
        while True:
            try:
                encrypts.do_handshake()
                break
            except ssl.SSLWantReadError:
                sock.sendall(out.read())
                into.write(sock.recv(65536))
        (place,) = served.server.strangers._all
        assert out.pending and not place.made  # (the last word is still here)
        loop, there = served.server._doors[0]._loop, threading.Event()
        loop.call_soon_threadsafe(lambda: (loop.call_soon(place.let_go), there.set(), time.sleep(0.5)))
        assert there.wait(10)
        sock.sendall(out.read())
        assert hung_up(sock, 5) and place.made  # (that moment it was)
        wait_until(lambda: place.sock is None, "its socket is open still", 5)
        assert not served.counted() and not served.server._doors[0]._coming


def _stands(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
        return True
    except OSError:
        return False


def test_a_listening_that_ends_is_noticed_said_and_opened_again(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """Its socket closed under it, which nothing says by itself; then the port taken by somebody else meanwhile."""
    assert (doors.LOOK_EVERY, doors.PAUSE_MOST) == (10.0, 60.0)
    monkeypatch.setattr(doors, "LOOK_EVERY", 0.2)
    monkeypatch.setattr(doors, "AGAIN_AFTER", 0.1)
    monkeypatch.setattr(doors, "PAUSE_MOST", 0.8)
    monkeypatch.setattr(doors, "SAID_EVERY", 60.0)

    def said() -> list[str]:
        return [record.getMessage() for record in caplog.records if record.name == "qkvm" and "listen" in record.getMessage()]

    # (By a socket as the program opens its own, and with a connection that stays: where a system would not let the port be had
    # again beside one, the wall answered nobody new from then on.)
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain, sock=netbind.bound(socket.AF_INET, ("127.0.0.1", 0))) as served:
        (door,) = served.server._doors
        kept = httpx.Client(base_url=served.url, trust_env=False, timeout=30, limits=STAYS)
        assert kept.get("/").text == "ok"
        loop = door._loop

        def ends() -> None:
            loop.call_soon_threadsafe(door._sock.close)

        ends()
        wait_until(lambda: any("again, after" in line for line in said()), "it was not opened again", 30)
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        gone, again = said()
        assert gone == f"qKVM does not listen on 127.0.0.1:{served.port} any more (its socket was closed): it is opened again"
        before, after = again.split(", after ")
        assert before == f"qKVM listens on 127.0.0.1:{served.port} again" and after.removesuffix(" s").isdigit(), again
        assert served.server.deaf() == []

        caplog.clear()
        door._said.clear()  # (as if that was long ago: else it is not said again so soon, see below)
        opened, taken = doors.bound, threading.Event()

        def not_now(family: int, address: Any) -> socket.socket:
            tries.append(time.monotonic())
            waited.append(door._pause)
            if taken.is_set():
                raise OSError(errno.EADDRINUSE, "Address already in use")
            return opened(family, address)

        tries: list[float] = []
        waited: list[float] = []  # (as the door meant it: a computer that stands still waits longer)
        monkeypatch.setattr(doors, "bound", not_now)
        taken.set()
        ends()
        wait_until(lambda: len(tries) >= 6, "it is not tried again", 30)
        assert not _stands(served.port)
        assert served.server.deaf() == [f"127.0.0.1:{served.port} (Address already in use)"]
        assert len(said()) == 2 and "tried again, less and less often" in said()[1]  # once, however often it is tried
        assert all(now <= then for now, then in itertools.pairwise(waited)) and waited[0] < waited[-1] == doors.PAUSE_MOST, waited
        assert tries[5] - tries[4] >= 0.75
        assert kept.get("/").text == "ok"  # who is here goes on
        taken.clear()
        wait_until(lambda: served.server.deaf() == [], "it was not opened again", 30)
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        kept.close()

        caplog.clear()
        before = door._opened
        ends()  # a third time within that while: it is opened again, and the log is not filled with it
        wait_until(lambda: door._opened > before, "it was not opened again", 30)
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        assert said() == []


def test_what_keeps_the_listening_open_is_not_ended_by_what_goes_wrong_in_it(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(doors, "AGAIN_AFTER", 0.1)
    taking_in, tries = doors.Door._taking_in, []

    async def fails_first(self: doors.Door) -> str:
        tries.append(self)
        if len(tries) == 1:
            raise MemoryError
        return await taking_in(self)

    monkeypatch.setattr(doors.Door, "_taking_in", fails_first)
    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        assert httpx.get(served.url, trust_env=False, timeout=30).text == "ok"
        assert len(tries) == 2 and "was interrupted" in caplog.text and served.server.deaf() == []


def test_whether_a_socket_listens_where_the_system_does_not_say() -> None:
    """macOS does not: a wall there is not to open its listening again and again for that."""

    class Kept:
        def __init__(self, number: int, answer: int | OSError) -> None:
            self.number, self.answer = number, answer

        def fileno(self) -> int:
            return self.number

        def getsockopt(self, *_: int) -> int:
            if isinstance(self.answer, OSError):
                raise self.answer
            return self.answer

    here: list[tuple[Any, bool]] = [
        (Kept(5, 1), True),
        (Kept(5, 0), False),
        (Kept(-1, 1), False),
        (Kept(5, OSError(errno.ENOPROTOOPT, "Protocol not available")), True),
        (Kept(5, OSError(errno.EBADF, "Bad file descriptor")), False),
    ]
    assert [doors.listens(sock) for sock, _ in here] == [so for _, so in here]
    with local_socket() as real:
        assert not doors.listens(real)
        real.listen()
        assert doors.listens(real)
    assert not doors.listens(real)


def test_where_it_cannot_listen_is_told_to_the_settings_page(tmp_path: Path) -> None:
    core = Core(tmp_path / "data")
    with Served(create_app(core)) as served, httpx.Client(base_url=served.url, headers=CSRF, timeout=PREPARING, trust_env=False) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        assert admin.get("/api/v1/settings").json()["not_listening"] == []
        core.deaf = lambda: ["192.0.2.1:8787 (Address already in use)"]
        assert admin.get("/api/v1/settings").json()["not_listening"] == ["192.0.2.1:8787 (Address already in use)"]


@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_a_container_is_not_healthy_while_it_does_not_listen_where_it_is_to(secure: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Its health check asks at 127.0.0.1: with that gone nobody answers it, and with another address gone it is told so."""
    monkeypatch.setattr(doors, "LOOK_EVERY", 0.2)
    monkeypatch.setattr(doors, "AGAIN_AFTER", 0.1)
    monkeypatch.setattr(doors, "PAUSE_MOST", 0.2)
    core, other = Core(tmp_path / "data"), local_socket()
    with Served(create_app(core), tls=tmp_path if secure else None, others=[other]) as served:
        core.deaf = served.server.deaf  # (as the program does: cli._serve)
        opened, kept = doors.bound, set[int]()

        def not_this(family: int, address: Any) -> socket.socket:
            if address[1] in kept:
                raise OSError(errno.EADDRINUSE, "Address already in use")
            return opened(family, address)

        monkeypatch.setattr(doors, "bound", not_this)
        asked = httpx.Client(base_url=served.url, trust_env=False, verify=False, timeout=30, limits=STAYS)
        assert healthy(served.port) and "listening" not in asked.get("/healthz").json()
        for door in reversed(served.server._doors):
            kept.add(door._address[1])
            door._loop.call_soon_threadsafe(door._sock.close)
            wait_until(lambda door=door: door.deaf is not None, "it is not noticed", 30)
            assert not healthy(served.port)
            answer = asked.get("/healthz").json()  # (on a connection that is there still)
            assert answer["listening"] == "not everywhere" and answer["status"] == "ok" and str(door._address[1]) not in json.dumps(answer)
            kept.clear()
            wait_until(lambda: served.server.deaf() == [], "it was not opened again", 30)
            assert healthy(served.port) and "listening" not in asked.get("/healthz").json()
        asked.close()


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
@pytest.mark.parametrize("secure", [False, True], ids=["http", "https"])
def test_callers_that_hang_up_at_once_do_not_end_the_listening(secure: bool, address: str, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """On Windows ten to sixty of them ended it for good, with every Python."""
    try:
        (sock,) = netbind.open_sockets([address], 0)
    except netbind.BindError as ex:
        if address != "::1":
            raise
        pytest.skip(f"no IPv6 on this computer: {ex}")
    with caplog.at_level(logging.WARNING), Served(_plain, tls=tmp_path if secure else None, sock=sock) as served:

        def resets() -> None:
            for _ in range(500):
                caller = socket.socket(sock.family)
                caller.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0))
                caller.settimeout(20)
                with suppress(OSError):
                    caller.connect((address, served.port))
                caller.close()

        callers = [threading.Thread(target=resets) for _ in range(4)]
        for caller in callers:
            caller.start()
        url = f"{'https' if secure else 'http'}://{f'[{address}]' if ':' in address else address}:{served.port}/"
        while any(caller.is_alive() for caller in callers):
            assert httpx.get(url, verify=False, trust_env=False, timeout=30).text == "ok"  # (beside them, too)
        assert httpx.get(url, verify=False, trust_env=False, timeout=30).text == "ok"
        assert sock.fileno() != -1 and served.server.deaf() == []  # (the socket it was given, all along)
        wait_until(lambda: len(served.counted()) <= 1, "connections that ended are counted still", 20)
    assert [record.getMessage() for record in caplog.records if record.name in ("asyncio", "qkvm")] == []


def test_whose_a_connection_is_when_its_caller_has_gone_already() -> None:
    place = doors.Strangers(MOST, lambda address: False).came("192.0.2.9", 4711)
    connection = SimpleNamespace(app_state={doors.PLACE: place}, client=None)
    transport = SimpleNamespace(abort=lambda: None, set_write_buffer_limits=lambda most: None)
    doors.made(connection, transport)  # type: ignore[arg-type]
    assert connection.client == ("192.0.2.9", 4711) and place.made and place.counted
    doors.lost(connection, None)
    assert not place.counted
    doors.lost(SimpleNamespace(app_state={}), ConnectionResetError())  # (a connection that came by no door of the wall's)


def test_a_connection_that_python_collects_is_closed_and_not_kept() -> None:
    """Outside the event loop, where nobody would look whether its caller took the rest."""
    with local_socket() as listening, socket.socket() as caller:
        listening.listen()
        caller.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        caller.connect(listening.getsockname())
        taken, address = listening.accept()
        conn = doors.Taken(taken.family, taken.type, taken.proto, fileno=taken.detach())
        strangers = doors.Strangers(MOST, lambda address: False)
        place = conn.place = strangers.came(*address)
        place.sock = conn
        conn.setblocking(False)
        assert conn.send(b"x" * SOME)
        conn.close()
        assert conn.fileno() == -1 and place.sock is None and not len(strangers) and not strangers.ended


def test_the_log_says_it_once_in_a_while_and_never_for_each(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(doors, "SAID_EVERY", 2.0)  # (and not SAID_AFTER: all of them have to come within it)

    def said() -> list[logging.LogRecord]:
        return [record for record in caplog.records if "nobody had signed in" in record.getMessage()]

    with caplog.at_level(logging.WARNING, "qkvm"), Served(_plain) as served:
        for _ in range(OF_ONE + 7):
            served.connect(whose="127.0.0.2")
        wait_until(lambda: bool(said()), "nothing is said", 20)
        assert [record.getMessage() for record in said()] == [
            f"7 connections on which nobody had signed in were closed, the oldest first: qKVM holds {MOST} of them at once, and {OF_ONE} from one address. "
            "Most of those closed came from 127.0.0.2 (7). A connection on which somebody is signed in is not cut off for that"
        ]
        served.connect(whose="127.0.0.2")
        wait_until(lambda: len(said()) == 2, "the next is not said", 20)
        first, second = said()
        assert second.getMessage().startswith("1 connection on which nobody had signed in was closed")
        assert second.created - first.created > 1.5  # (and not at once)
        time.sleep(2.5)
        assert len(said()) == 2  # nothing since: nothing said


# --- the web server ------------------------------------------------------------------------------------------------------


def test_the_web_server_installed_has_what_the_door_uses() -> None:
    with Served(_plain) as served:
        assert served.server._lacks == [] and served.server._doors
        assert served.server.servers == []  # (its startup, given no sockets, listens nowhere of itself)


# A later web server, made by renaming one thing it has: it listens by itself then, as before, and says so once.
LATER = """
import json, logging, re, socket, sys, threading, time, types
import uvicorn, uvicorn.server
old, new = sys.argv[1:3]
with open(uvicorn.server.__file__, encoding="utf-8") as file:
    source = file.read()
assert re.search(old, source), old
later = types.ModuleType("uvicorn.server")
later.__file__ = uvicorn.server.__file__
exec(compile(re.sub(old, new, source), later.__file__, "exec"), later.__dict__)
sys.modules["uvicorn.server"] = uvicorn.server = later
uvicorn.Server = later.Server
said = []
class Kept(logging.Handler):
    def emit(self, record):
        said.append(record.getMessage())
logging.getLogger("qkvm").addHandler(Kept())
from qkvm import cli, doors
import httpx
async def app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
server = doors.Server(uvicorn.Config(app, **cli.SERVER_OPTIONS))
running = threading.Thread(target=lambda: server.run(sockets=[sock]))
running.start()
answer, end = "", time.monotonic() + 60
while not answer and time.monotonic() < end:
    try:
        answer = httpx.get(f"http://127.0.0.1:{sock.getsockname()[1]}", trust_env=False).text
    except httpx.TransportError:
        time.sleep(0.05)
server.should_exit = True
running.join(30)
print(json.dumps({"answer": answer, "ended": not running.is_alive(), "said": said}))
"""


@pytest.mark.parametrize(
    ("old", "new", "name"),
    [
        (r"(def |await self\.)startup\(", r"\1start_the_program(", "startup"),
        (r"(def |await self\.)shutdown\(", r"\1end(", "shutdown"),
        (r"self\.started", "self.is_up", "started"),
        (r"self\.server_state", "self.shared", "server_state"),
        (r"self\.lifespan", "self.span", "lifespan.state"),
    ],
    ids=["startup", "shutdown", "started", "server_state", "lifespan"],
)
def test_a_later_web_server_without_what_the_door_uses_listens_by_itself_and_that_is_said_once(old: str, new: str, name: str) -> None:
    done = subprocess.run([sys.executable, "-c", LATER, old, new], cwd=APP, env=os.environ | {"PYTHONPATH": str(APP)}, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
    assert done.returncode == 0, done.stderr[-2000:]
    said = json.loads(done.stdout.splitlines()[-1])
    assert said["answer"] == "ok" and said["ended"]
    assert len(said["said"]) == 1 and f"has not got {name}, which that uses" in said["said"][0]
