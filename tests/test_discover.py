from __future__ import annotations

import asyncio
import contextlib
import errno
import gc
import ipaddress
import logging
import socket
import sys
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import discover, kvm, networks, tailnet, update, vault
from qkvm.discover import Target, Wanted
from qkvm.networks import Interface
from tests.fake_github import FakeGitHub
from tests.fake_kvm import FakeKvm
from tests.own_ports import closed_port
from tests.test_users import OTHER, account, visitor
from tests.test_wall import add, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


def searched(targets: list[Target], networks: list[str], notes: list[str] | None = None) -> Callable[..., Awaitable[Wanted]]:
    """In place of discover.targets: these addresses, of these networks, and nothing else is asked (no tailnet either)."""

    async def wanted(netbird: object = None) -> Wanted:
        return Wanted(list(targets), list(networks), list(notes or []))

    return wanted


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    server = FakeKvm().start()
    yield server
    server.stop()


def test_finds_kvms_and_nothing_else(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    other = FakeGitHub().start()  # some web server that is not a KVM
    nowhere = "http://127.0.0.1:9"
    wanted = [
        Target("127.0.0.1", fake.url, nowhere, "rack-kvm"),
        Target("127.0.0.2", other.url, other.url),
        Target("127.0.0.3", nowhere, nowhere),
    ]
    monkeypatch.setattr(discover, "targets", searched(wanted, ["test network"]))
    with wall(tmp_path) as admin:
        result = admin.post("/api/v1/discover").json()
        assert result["scanned"] == 3 and result["networks"] == ["test network"] and result["notes"] == []
        assert result["found"] == [
            {"address": "127.0.0.1", "kind": "kvmd", "url": fake.url, "name": "rack-kvm", "known": False, "known_as": None, "known_id": None, "moved_from": None, "also": []}
        ]
        assert fake.state.logins == 0  # looking is not logging in

        add(admin, fake.url)
        assert admin.post("/api/v1/discover").json()["found"][0]["known"] is True  # already on the wall

        account(admin, "olga", "operator")
        operator = visitor(admin, 50012)
        assert operator.post("/api/v1/login", json={"name": "olga", "password": OTHER}).status_code == 200
        assert operator.post("/api/v1/discover").status_code == 403  # searching the network is for admins


def peers(*found: tuple[str, str]) -> object:
    async def listed(*given: object) -> list[tuple[str, str]]:
        return list(found)

    return listed


def test_only_this_computers_own_network_is_searched(monkeypatch: pytest.MonkeyPatch) -> None:
    def at(address: str) -> None:
        monkeypatch.setattr(networks, "interfaces", lambda: [Interface(ipaddress.IPv4Address(address), 24, "Ethernet", way_out=25)])

    at("192.168.7.20")
    monkeypatch.setattr(tailnet, "tailscale_peers", peers(("100.64.0.9", "nas"), ("192.168.7.30", "dup")))
    monkeypatch.setattr(tailnet, "netbird_peers", peers())
    asked = asyncio.run(discover.targets())
    wanted = asked.targets
    hosts = [target.host for target in wanted]
    assert asked.networks == ["192.168.7.0/24", "Tailscale"]
    assert len(hosts) == 254 and "192.168.7.20" not in hosts  # the /24 without this computer, plus one peer
    assert hosts.count("192.168.7.30") == 1 and hosts[-1] == "100.64.0.9"
    assert next(t for t in wanted if t.host == "100.64.0.9") == Target("100.64.0.9", "https://100.64.0.9", "http://100.64.0.9", "nas")

    at("8.8.8.8")  # a public address: its neighbours are not ours to ask
    monkeypatch.setattr(tailnet, "tailscale_peers", peers())
    nobody = asyncio.run(discover.targets())
    assert (nobody.targets, nobody.networks) == ([], []) and nobody.notes[0].startswith("The main network of the computer qKVM runs on (8.8.8.0/24) is not looked through")


def test_an_error_of_the_programs_own_in_a_search_is_said_and_the_search_is_made(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # Whatever goes wrong in asking a tailnet, or one address, is no unhandled error of the whole search (a 500 with nothing
    # said): the rest is asked, and the search says what could not be, by the kind of the error alone; the log has the rest.
    async def broken(*given: object) -> list[tuple[str, str]]:
        raise RuntimeError("a bug, with words of its own")

    async def what_is(client: object, target: Target) -> dict[str, object] | None:
        if target.host == "100.92.0.8":
            raise TypeError("another bug")
        return {"address": target.host, "kind": "kvmd", "url": target.kvmd, "name": target.name}

    monkeypatch.setattr(tailnet, "tailscale_peers", broken)
    monkeypatch.setattr(tailnet, "netbird_peers", peers(("100.92.0.7", "rack-kvm"), ("100.92.0.8", "odd")))
    monkeypatch.setattr(discover, "_what_is", what_is)
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/discover")
        assert reply.status_code == 200, reply.text
        result = reply.json()
    assert [entry["address"] for entry in result["found"]] == ["100.92.0.7"] and result["networks"] == ["NetBird"]
    assert result["notes"] == [
        "Tailscale could not be asked: an error of qKVM's own (RuntimeError); qkvm.log has it",
        "1 address could not be asked: an error of qKVM's own (TypeError); qkvm.log has it",
    ]
    told = [record for record in caplog.records if record.levelname == "ERROR" and record.exc_info]
    assert {type(record.exc_info[1]).__name__ for record in told if record.exc_info} == {"RuntimeError", "TypeError"}


# --- a search that does not miss what is there (0.5.0) -----------------------------------------------------------------
# On GitHub's runners two searches of 0.4.2's tests came back empty, with a stand-in KVM up on loopback, and nothing said why.


def held_as_it_connects(monkeypatch: pytest.MonkeyPatch, seconds: float, times: int) -> list[str]:
    """This program's event loop stands still for so long, each of the first `times` times a KVM is asked (/api/auth/check), at
    the moment its connection is being made: a loaded computer, or a garbage collection of a large program. Which were held."""
    held: list[str] = []
    real = discover.bounded

    async def bounded(client: Any, request: httpx.Request, *given: Any) -> httpx.Response:
        async def seen(event: str, info: Any) -> None:
            if event == "connection.connect_tcp.started" and len(held) < times:
                held.append(str(request.url))
                asyncio.get_running_loop().call_soon(time.sleep, seconds)  # (as the connection is on its way)

        if request.url.path == "/api/auth/check":
            request.extensions["trace"] = seen
        return await real(client, request, *given)

    monkeypatch.setattr(discover, "bounded", bounded)
    return held


def looked_for(targets: list[Target], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """One search of these addresses."""
    monkeypatch.setattr(discover, "targets", searched(targets, ["test network"]))
    return asyncio.run(discover.scan())


async def counted(seconds: float, held_for: float = 0.0) -> tuple[float, float]:
    """How much standing still a search of `seconds` counts, and how much there was as this test sees it: `held_for` of it is
    the loop held by the test."""
    held, seen = discover._HeldUp(), 0.0
    watching = asyncio.create_task(held.watch())
    try:
        if held_for:
            asyncio.get_running_loop().call_later(0.25, time.sleep, held_for)
        until = time.monotonic() + seconds
        while (looked := time.monotonic()) < until:
            await asyncio.sleep(0.01)
            took = time.monotonic() - looked
            seen += took if took > 0.04 else 0.0  # (the whole of it: never less than the search may count of it)
        return held.so_far(), seen
    finally:
        watching.cancel()


def test_a_search_counts_no_standing_still_where_there_was_none() -> None:
    # Found on 0.5.0's release day: Windows ends every sleep some milliseconds late, and a search added them up. Its log said that
    # the program had stood still, for seconds in a long search, on a computer with nothing to do. (Red before on Windows with
    # Python 3.13 and newer, whose clock shows them.)
    told, seen = asyncio.run(counted(4.0))
    assert told <= seen + 0.1, f"{told:.3f} s counted, {seen:.3f} s seen"


@pytest.mark.parametrize("held_for", [0.3, 2.5])
def test_a_search_counts_the_whole_of_a_real_standstill(held_for: float) -> None:
    # The note that an address could not be heard rests on it: of the four seconds an address has, at least a second and a half
    # must have been listened (LISTENED). As before, but for the part of the look it began in.
    told, seen = asyncio.run(counted(held_for + 1.0, held_for))
    assert seen >= held_for - 0.02
    assert held_for - discover.LOOK_EVERY - 0.02 <= told <= seen + 0.1, f"{told:.3f} s counted, {seen:.3f} s seen"


def test_a_kvm_is_asked_once_more_where_the_program_stood_still_as_it_looked_whether_anybody_is_there(
    fake: FakeKvm, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(discover, "CONNECT_WITHIN", 0.5)
    monkeypatch.setattr(discover, "LISTENED", 0.3)
    looked: list[OSError | None] = []
    real = discover._Asked._connected

    async def connected(host: str, port: int) -> OSError | None:
        if not fake.url.endswith(f":{port}"):
            return await real(host, port)
        if not looked:
            asyncio.get_running_loop().call_soon(time.sleep, 1.0)  # (as the connection is on its way)
        looked.append(await real(host, port))
        return looked[-1]

    monkeypatch.setattr(discover._Asked, "_connected", staticmethod(connected))
    result = looked_for([Target("127.0.0.1", fake.url, "http://127.0.0.1:9")], monkeypatch)
    assert [type(each) for each in looked] == [TimeoutError, type(None)]
    assert [entry["url"] for entry in result["found"]] == [fake.url] and result["notes"] == []


def test_a_kvm_is_found_though_the_program_stands_still_as_it_is_asked(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    held = held_as_it_connects(monkeypatch, 1.0, 1)
    result = looked_for([Target("127.0.0.1", fake.url, "http://127.0.0.1:9")], monkeypatch)
    assert held and [entry["url"] for entry in result["found"]] == [fake.url] and result["notes"] == []


def test_a_kvm_asked_while_the_program_stood_still_too_long_to_hear_it_is_asked_once_more(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discover, "CONNECT_WITHIN", 0.5)
    monkeypatch.setattr(discover, "LISTENED", 0.3)
    held = held_as_it_connects(monkeypatch, 1.0, 1)
    result = looked_for([Target("127.0.0.1", fake.url, "http://127.0.0.1:9")], monkeypatch)
    assert len(held) == 1 and [entry["url"] for entry in result["found"]] == [fake.url] and result["notes"] == []


def test_a_search_says_which_addresses_the_computer_was_too_busy_to_hear(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # Asked twice, and unheard both times: nothing is found, and that is said, never left to be taken for "no KVM there".
    caplog.set_level(logging.DEBUG, logger="qkvm")
    monkeypatch.setattr(discover, "CONNECT_WITHIN", 0.5)
    monkeypatch.setattr(discover, "LISTENED", 0.3)
    held = held_as_it_connects(monkeypatch, 1.0, 2)
    result = looked_for([Target("127.0.0.1", fake.url, "http://127.0.0.1:9")], monkeypatch)
    assert len(held) == 2 and result["found"] == []
    assert result["notes"] == ["1 address could not be heard: the computer qKVM runs on was too busy while it was asked, twice (127.0.0.1). Search again."]
    # The log says which question it was, and why it failed.
    [first, second] = [said for said in caplog.messages if "/api/auth/check" in said]
    for said in (first, second):
        assert f"{fake.url}/api/auth/check: no connection in time" in said and "stood still" in said, said


def test_an_address_that_is_silent_is_asked_once_and_is_no_note(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # What takes a connection and never answers (or an address nobody is at) is the ordinary case: asked once, and no sentence
    # for the person who searched. The log's one line on the search names it; which question it was is there at debug.
    caplog.set_level(logging.DEBUG, logger="qkvm")
    monkeypatch.setattr(discover, "ANSWER_WITHIN", 0.6)
    monkeypatch.setattr(discover, "LISTENED", 0.3)
    stood: list[float] = []  # how long the search's loop stood still at a time, as this test sees it

    async def searching() -> dict[str, Any]:
        async def look() -> None:
            while True:
                looked = time.monotonic()
                await asyncio.sleep(0.01)
                if (late := time.monotonic() - looked - 0.01) > 0.03:
                    stood.append(late)

        looking = asyncio.create_task(look())
        try:
            return await discover.scan()
        finally:
            looking.cancel()

    # (A computer that stood still for a moment is not the ordinary case: the log says so, rightly, and it is searched once more.
    # GitHub's Windows runner, 0.5.0. Said with nothing of it seen here is a fault.)
    for _ in range(50):
        caplog.clear()
        stood.clear()
        with socket.create_server(("127.0.0.1", 0), backlog=50) as silent:
            url = f"http://127.0.0.1:{silent.getsockname()[1]}"
            monkeypatch.setattr(discover, "targets", searched([Target("127.0.0.1", url, "http://127.0.0.1:9")], ["test network"]))
            result = asyncio.run(searching())
        if not (said := [each for each in caplog.messages if "/api/auth/check" in each and "stood still" in each]):
            break
        assert sum(stood) > 0.05, f"nothing stood still: {said}"
    else:
        pytest.fail("this computer never ran for a second without standing still")
    assert result["found"] == [] and result["notes"] == []
    [asked] = [said for said in caplog.messages if "/api/auth/check" in said]
    assert "a connection, and no answer in time" in asked, asked
    [refused] = [said for said in caplog.messages if "http://127.0.0.1:9/device/status" in said]
    assert "no connection (ConnectionRefusedError)" in refused, refused
    [line] = [record.getMessage() for record in caplog.records if record.levelno == logging.INFO and record.getMessage().startswith("a search asked")]
    assert "1 address" in line and "0 found" in line and "127.0.0.1 took a connection and did not answer in time" in line, line


def test_a_kvm_among_many_silent_addresses_is_asked_and_not_left_waiting_for_a_connection(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    # 64 addresses are asked at once, six questions each, and the HTTP library made 100 connections at the most: the rest
    # waited two seconds for a free one and were then given up unasked, with nothing said. On a network where nobody answers
    # at most addresses, a KVM that was up was missed 3 times in 12.
    monkeypatch.setattr(discover, "VNC_PORTS", ())
    sockets = [socket.create_server(("127.0.0.1", 0), backlog=100) for _ in range(8)]
    try:
        silent = [f"http://127.0.0.1:{each.getsockname()[1]}" for each in sockets]
        wanted = [Target(f"127.0.1.{number}", silent[number % 8], silent[number % 8]) for number in range(1, 64)]
        result = looked_for([*wanted, Target("127.0.0.1", fake.url, silent[0], "last")], monkeypatch)
    finally:
        for each in sockets:
            each.close()
    assert [entry["name"] for entry in result["found"]] == ["last"] and result["notes"] == []


def test_a_search_leaves_the_program_to_its_other_work(monkeypatch: pytest.MonkeyPatch) -> None:
    # Everybody's live video goes through the same event loop. The 64 addresses asked at once were begun in one turn of it, some
    # five hundred questions, and so ran out of time together as well, round after round: the program stood still for up to
    # a tenth of a second at a time, longer on a small computer, and the video with it. (Counted, not timed: a busy runner
    # stands still by itself. Each address lasts until as many are under way as may be, however long it takes to begin them,
    # and half a second longer, in which one too many would begin.)
    begun = under_way = most_under_way = most_in_a_turn = 0
    all_under_way = asyncio.Event()

    async def what_is(asked: Any, target: Target) -> None:
        nonlocal begun, under_way, most_under_way
        begun += 1
        under_way += 1
        most_under_way = max(most_under_way, under_way)
        if under_way >= discover.AT_ONCE:
            all_under_way.set()
        try:
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(60):
                    await all_under_way.wait()
            all_under_way.set()  # (fewer than that in a minute: said below, and none waits for it again)
            await asyncio.sleep(0.5)
        finally:
            under_way -= 1

    async def other_work() -> None:
        nonlocal most_in_a_turn
        while True:
            before = begun
            await asyncio.sleep(0)
            most_in_a_turn = max(most_in_a_turn, begun - before)

    async def beside() -> dict[str, Any]:
        working = asyncio.create_task(other_work())
        try:
            return await discover.scan()
        finally:
            working.cancel()

    monkeypatch.setattr(discover, "_what_is", what_is)
    monkeypatch.setattr(discover, "targets", searched([Target(f"127.0.1.{number}", "", "") for number in range(100)], ["test network"]))
    result = asyncio.run(beside())
    assert result["scanned"] == 100 and result["notes"] == []
    assert most_in_a_turn == 1, f"{most_in_a_turn} addresses were begun in one turn of the event loop"
    assert most_under_way == discover.AT_ONCE  # (as many at once as ever)


def test_all_the_questions_to_a_port_find_out_with_one_connection_that_nobody_is_there(monkeypatch: pytest.MonkeyPatch) -> None:
    # Six connections of the HTTP library's to each address that answers nothing were most of what a search had to do.
    monkeypatch.setattr(discover, "CONNECT_WITHIN", 30.0)  # (Windows takes two seconds to say that a port refuses, a busy one longer)
    requests: list[str] = []
    connections: list[int] = []
    connected = discover._Asked._connected

    async def counted(host: str, port: int) -> OSError | None:
        connections.append(port)
        return await connected(host, port)

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        return httpx.Response(200, stream=httpx.ByteStream(b"{}"))

    async def three_questions(port: int) -> list[httpx.Response | BaseException]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
            asked = discover._Asked(client, discover._HeldUp())
            return await asyncio.gather(*(asked.get(f"http://127.0.0.1:{port}/{number}") for number in range(3)), return_exceptions=True)

    monkeypatch.setattr(discover._Asked, "_connected", staticmethod(counted))
    with socket.create_server(("127.0.0.1", 0)) as somebody:
        port = somebody.getsockname()[1]
        answers = asyncio.run(three_questions(port))
    assert [getattr(each, "status_code", each) for each in answers] == [200] * 3
    assert sorted(requests) == ["/0", "/1", "/2"] and connections == [port]
    requests.clear()
    connections.clear()
    nobodys = closed_port()  # (not the one above, let go of: any other program on this computer may have it by now)
    refused = asyncio.run(three_questions(nobodys))
    assert [type(each) for each in refused] == [httpx.ConnectError] * 3 and requests == [] and connections == [nobodys]
    monkeypatch.setattr(discover, "CONNECT_WITHIN", 0.0)
    late = asyncio.run(three_questions(nobodys))
    assert [type(each) for each in late] == [httpx.ConnectTimeout] * 3 and requests == []


@pytest.mark.parametrize("silent", [False, True], ids=["refuses", "is silent"])
def test_an_address_with_nobody_there_leaves_nothing_to_the_garbage_collector(monkeypatch: pytest.MonkeyPatch, silent: bool) -> None:
    # The collector looks through much of what a program has at once, and the oftener the more there is for it: each question
    # left a ring of twenty to forty objects, its error and the list or the task it was put in, each leading to the other.
    async def nothing_comes(host: str, port: int, **given: Any) -> Any:
        await asyncio.sleep(60)

    async def left() -> int:
        port = closed_port()  # (held: one let go of was another test's before the second question, once in thirty on Windows)
        async with httpx.AsyncClient() as client:

            async def asks() -> None:
                asked = discover._Asked(client, discover._HeldUp())
                assert not await asked.greeted("127.0.0.1", port)
                with pytest.raises(httpx.ConnectTimeout if silent else httpx.ConnectError):
                    await asked.get(f"http://127.0.0.1:{port}")

            await asks()
            gc.collect()
            gc.disable()
            try:
                await asks()
                return gc.collect()
            finally:
                gc.enable()

    monkeypatch.setattr(discover, "CONNECT_WITHIN", 0.05 if silent else 30.0)  # (Windows takes two seconds to say that a port refuses)
    if silent:
        monkeypatch.setattr(discover, "ANSWER_WITHIN", 0.05)
        monkeypatch.setattr(asyncio, "open_connection", nothing_comes)
    assert asyncio.run(left()) == 0


def test_silent_addresses_cost_one_wait_for_a_vnc_server_and_not_one_for_each_of_its_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    # The two ports were asked one after the other, four seconds each: 32 s for a /24 of silent addresses, 40 s with a tailnet
    # beside it, and the page had given up on the search after 30 s, though it found what was there.
    monkeypatch.setattr(discover, "ANSWER_WITHIN", 6.0)
    monkeypatch.setattr(discover, "AMT_PORTS", ())
    with socket.create_server(("127.0.0.1", 0), backlog=100) as first, socket.create_server(("127.0.0.1", 0), backlog=100) as second:
        monkeypatch.setattr(discover, "VNC_PORTS", (first.getsockname()[1], second.getsockname()[1]))
        nowhere = "http://127.0.0.1:9"
        began = time.monotonic()
        result = looked_for([Target("127.0.0.1", nowhere, nowhere)] * discover.AT_ONCE, monkeypatch)
        took = time.monotonic() - began
    assert result["scanned"] == 64 and result["found"] == [] and result["notes"] == []
    assert 5.9 < took < 11.5, f"{took:.1f} s for 64 addresses that take the connection and say nothing: one wait is 6 s, two are 12"


@pytest.mark.parametrize(("greets_after", "port"), [({5900: 0.4, 5901: 0.0}, 5900), ({5900: 0.0, 5901: None}, 5900), ({5900: None, 5901: 0.0}, 5901)])
def test_a_vnc_server_is_listed_at_its_first_port_where_both_greet(monkeypatch: pytest.MonkeyPatch, greets_after: dict[int, float | None], port: int) -> None:
    # Both are asked at once. The first display is the one listed, though the second is quicker; and where it has greeted,
    # nobody waits for a second one that is silent.
    monkeypatch.setattr(discover, "AMT_PORTS", ())
    monkeypatch.setattr(discover, "ANSWER_WITHIN", 8.0)
    under_way: set[int] = set()
    together: list[set[int]] = []

    async def greeting(host: str, asked: int, within: float, **_: Any) -> str | None:
        under_way.add(asked)
        try:
            await asyncio.sleep(0.05)
            together.append(set(under_way))
            after = greets_after[asked]
            await asyncio.sleep(3.0 if after is None else after)
            return None if after is None else "3.8"
        finally:
            under_way.discard(asked)

    monkeypatch.setattr(discover, "greeting", greeting)
    result = looked_for([Target("127.0.0.1", "http://127.0.0.1:9", "http://127.0.0.1:9")], monkeypatch)
    assert [(entry["kind"], entry["url"]) for entry in result["found"]] == [("vnc", discover.vnc_url(f"127.0.0.1:{port}"))] and result["notes"] == []
    assert {5900, 5901} in together and not under_way


def test_a_vnc_server_asked_while_the_program_stood_still_is_asked_once_more(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discover, "AMT_PORTS", ())
    monkeypatch.setattr(discover, "ANSWER_WITHIN", 0.5)
    monkeypatch.setattr(discover, "LISTENED", 0.3)
    asked: list[int] = []

    async def greeting(host: str, port: int, within: float, **_: Any) -> str | None:
        asked.append(port)
        if len(asked) > 2:
            return "3.8"
        asyncio.get_running_loop().call_soon(time.sleep, within)  # (this program stands still for the whole wait)
        await asyncio.sleep(0)
        return None

    monkeypatch.setattr(discover, "greeting", greeting)
    result = looked_for([Target("127.0.0.1", "http://127.0.0.1:9", "http://127.0.0.1:9")], monkeypatch)
    assert asked == [5900, 5901, 5900, 5901] and [entry["kind"] for entry in result["found"]] == ["vnc"] and result["notes"] == []


@pytest.mark.skipif(sys.platform != "linux", reason="a full queue of connections drops the next one's first packet on Linux alone")
def test_a_kvm_whose_first_packet_was_lost_is_found(monkeypatch: pytest.MonkeyPatch) -> None:
    # The system sends the first packet of a connection again after a second: a search that waited 0.7 s never saw that answered.
    with socket.create_server(("127.0.0.1", 0), backlog=0) as listening:
        port = listening.getsockname()[1]
        filling = []
        for _ in range(3):  # (its queue is full: what comes now is dropped, as a packet lost on the way)
            one = socket.socket()
            one.setblocking(False)
            one.connect_ex(("127.0.0.1", port))
            filling.append(one)
        time.sleep(0.2)
        over = threading.Event()

        def answer(taken: socket.socket) -> None:
            with taken:
                taken.settimeout(5)
                try:
                    asked = taken.recv(65536)
                    body = b'{"ok": true, "result": {}}' if b" /api/auth/check " in asked else b"{}"
                    taken.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                except OSError:
                    pass

        def serve() -> None:
            time.sleep(0.5)  # (the first packets of the search's questions are lost by now)
            listening.listen(50)
            listening.settimeout(0.2)
            while not over.is_set():
                try:
                    taken, _ = listening.accept()
                except TimeoutError:
                    continue
                threading.Thread(target=answer, args=(taken,), daemon=True).start()

        serving = threading.Thread(target=serve, daemon=True)
        serving.start()
        try:
            url = f"http://127.0.0.1:{port}"
            result = looked_for([Target("127.0.0.1", url, "http://127.0.0.1:9")], monkeypatch)
        finally:
            over.set()
            serving.join(10)
            for one in filling:
                one.close()
    assert [(entry["kind"], entry["url"]) for entry in result["found"]] == [("kvmd", url)]


def test_a_computer_with_no_connection_to_give_a_question_is_not_taken_for_a_refusal(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    async def none_left(client: Any, request: httpx.Request, *given: Any) -> httpx.Response:
        # (As the library says it: its own error, made of the system's.)
        raise httpx.ConnectError("All connection attempts failed") from OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(discover, "bounded", none_left)
    result = looked_for([Target("127.0.0.1", fake.url, "http://127.0.0.1:9")], monkeypatch)
    assert result["found"] == []
    assert result["notes"] == ["1 address could not be asked: the computer qKVM runs on had no connection to give just now (EMFILE). Search again in a moment."]


@pytest.mark.parametrize("short_of_files", ["both ports", "the first alone", "the first alone, and the second greets"])
def test_a_computer_with_no_connection_to_give_for_a_vnc_server_says_so(monkeypatch: pytest.MonkeyPatch, short_of_files: str) -> None:
    # The questions over HTTP had their connections, and were refused: an address with nothing there, as far as they say. The
    # one for a VNC server had none, and it was not said: the address looked as if nothing were there.
    monkeypatch.setattr(discover, "AMT_PORTS", ())
    connect = asyncio.open_connection

    async def none_left(host: str, port: int, **given: Any) -> Any:
        if port not in discover.VNC_PORTS:
            return await connect(host, port, **given)
        if port == 5900 or short_of_files == "both ports":
            raise OSError(errno.EMFILE, "Too many open files")
        if "greets" not in short_of_files:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
        return await connect(host, greets.getsockname()[1], **given)

    def greet() -> None:
        taken, _ = greets.accept()
        with taken:
            taken.sendall(b"RFB 003.008\n")
            taken.recv(1)

    with socket.create_server(("127.0.0.1", 0)) as greets:
        if "greets" in short_of_files:
            threading.Thread(target=greet, daemon=True).start()
        monkeypatch.setattr(asyncio, "open_connection", none_left)
        nobody = f"http://127.0.0.1:{closed_port()}"
        result = looked_for([Target("127.0.0.1", nobody, nobody)], monkeypatch)
    if "greets" in short_of_files:
        assert [entry["kind"] for entry in result["found"]] == ["vnc"] and result["notes"] == []
    else:
        assert result["found"] == []
        assert result["notes"] == ["1 address could not be asked: the computer qKVM runs on had no connection to give just now (EMFILE). Search again in a moment."]


def test_kvms_can_be_put_in_groups(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, group="  Rack   A ")
        listed = admin.get("/api/v1/wall").json()["devices"][0]
        assert listed["group"] == "Rack A"
        edit = {"name": "NAS", "url": fake.url, "group": "Office"}
        assert admin.put(f"/api/v1/devices/{device}", json=edit).json()["device"]["group"] == "Office"
        assert admin.put(f"/api/v1/devices/{device}", json={"name": "NAS", "url": fake.url}).json()["device"]["group"] == ""
        assert admin.put(f"/api/v1/devices/{device}", json={**edit, "group": "x" * 41}).status_code == 422
