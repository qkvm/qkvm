"""A PiKVM (or a Comet) with two-factor login switched on, as its driver signs in to it.

kvmd takes the code right behind the password, answers a missing code as it answers a wrong password, and never says that
two-factor is on: a person says so of the tile. From then on the password alone is never sent, a code is sent once and
forgotten, and the session it gave is kept in memory for as long as the KVM takes it. The stand-in does as kvmd's public
source does it (fake_kvm.py); no real KVM was asked.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import devicecode, kvm, totp
from qkvm.kvm import DeviceSpec, KvmDevice, KvmError
from qkvm.store import DeviceRecord
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_what_a_tile_keeps_of_its_kvms_inputs import a_manager

SECRET = totp.new_secret()
Work = Callable[[KvmDevice], Awaitable[None]]


@pytest.fixture(autouse=True)
def at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_TTL", 3600)  # (a look is taken where a test takes one: see `looked`)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "STILL_THERE_EVERY", 0)


@pytest.fixture(params=["stock", "glinet"])
def fake(request: pytest.FixtureRequest) -> Iterator[FakeKvm]:
    server = FakeKvm(FakeState(stock=request.param == "stock", totp_secret=SECRET)).start()
    yield server
    server.stop()


def code(ahead: int = 0) -> str:
    """The code an authenticator app shows now, or so many steps later."""
    return totp.code_at(SECRET, int(time.time() // totp.STEP) + ahead)


def wrong() -> str:
    """Six digits the KVM does not take now, nor in the next minutes."""
    near = {code(ahead) for ahead in range(-3, 12)}
    return next(digits for digits in (f"{number:06}" for number in range(100)) if digits not in near)


def spec_of(server: FakeKvm, **more: Any) -> DeviceSpec:
    said: dict[str, Any] = {"id": "ab12", "name": "Rack KVM", "base_url": server.url, "username": "admin", "password": "secret", "two_factor": True}
    return DeviceSpec(**{**said, **more})


def with_a_kvm(server: FakeKvm, work: Work, **more: Any) -> None:
    async def run() -> None:
        device = KvmDevice(spec_of(server, **more))
        try:
            await work(device)
        finally:
            await device.close()

    asyncio.run(run())


async def looked(device: KvmDevice) -> dict[str, Any]:
    """The tile by a look begun now, not by one that was under way."""
    if device._status_task is not None:
        await device._status_task
    await device._refresh_soon()
    return await device.status()


async def refused(asked: Awaitable[Any]) -> KvmError:
    with pytest.raises(KvmError) as caught:
        await asked
    return caught.value


def test_the_password_alone_is_never_sent_and_the_tile_says_what_is_needed(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        for _ in range(4):
            said = await looked(device)
            assert said["state"] == "auth"
            assert said["error"] == {"code": "code_needed", "message": devicecode.FIRST}
        for asked in (device.snapshot(640), device.act("ctrl_alt_del"), device.input_line(), device.media_line(), device.identify()):
            assert (await refused(asked)).code == "code_needed"

    with_a_kvm(fake, work)
    assert fake.state.offered == []


def test_a_code_goes_out_once_behind_the_password_and_the_kvm_is_there(fake: FakeKvm) -> None:
    typed = code()

    async def work(device: KvmDevice) -> None:
        await looked(device)
        await device.give_code(f" {typed[:3]} {typed[3:]} ")
        assert (await looked(device))["state"] == "online"
        assert (await device.snapshot(640)).data
        await device.act("ctrl_alt_del")
        for _ in range(3):
            assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert fake.state.offered == [f"secret{typed}"]
    assert fake.state.signed_out == 0  # (a stock kvmd signs out everybody of the same user with it)


@pytest.mark.parametrize("typed", ["", "12345", "1234567", "12345a", "123-456", "\u0661\u0662\u0663\u0664\u0665\u0666", "123456\x00"])
def test_what_is_not_six_digits_is_not_sent(fake: FakeKvm, typed: str) -> None:
    async def work(device: KvmDevice) -> None:
        said = await refused(device.give_code(typed))
        assert (said.code, said.status) == ("invalid", 422)

    with_a_kvm(fake, work)
    assert fake.state.offered == []


def test_a_code_the_kvm_does_not_take_is_said_and_not_tried_again(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        said = await refused(device.give_code(wrong()))
        assert (said.code, said.status) == ("code_refused", 422)
        for _ in range(3):
            assert (await looked(device))["error"]["code"] == "code_needed"
        await device.give_code(code())  # the next one is taken, with nothing to wait for
        assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 2


def restarted(state: FakeState) -> None:
    state.tokens.clear()


def past_its_limit(state: FakeState) -> None:
    state.session_lasts = 0.0001


def signed_out_there(state: FakeState) -> None:
    state.tokens.clear()  # (stock kvmd: every session of the user goes with the one that signs out)


@pytest.mark.parametrize("ended", [restarted, past_its_limit, signed_out_there])
def test_a_session_the_kvm_ended_is_said_and_no_password_goes_out(fake: FakeKvm, ended: Callable[[FakeState], None]) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        assert (await looked(device))["state"] == "online"
        await asyncio.sleep(0.05)
        ended(fake.state)
        for _ in range(3):
            said = await looked(device)
            assert said["state"] == "auth"
            assert said["error"] == {"code": "code_needed", "message": devicecode.ENDED}
        fake.state.session_lasts = 0.0
        await device.give_code(code())
        assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 2


def test_the_lines_find_a_session_the_kvm_ended_and_send_no_password(fake: FakeKvm) -> None:
    fake.state.media = True

    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        await looked(device)
        fake.state.tokens.clear()
        said = await refused(device.media_line())
        assert (said.code, said.message) == ("code_needed", devicecode.ENDED)

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


def test_one_request_that_is_refused_does_not_cost_the_session(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        fake.state.forbids = {"/api/atx", "/api/streamer/snapshot"}
        assert (await looked(device))["state"] == "online"  # (what the power board says is a detail of the look)
        assert (await refused(device.snapshot(640))).code != "code_needed"
        fake.state.forbids = set()
        assert (await looked(device))["state"] == "online"
        assert (await device.snapshot(640)).data

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


def test_the_kvm_is_asked_once_for_all_that_it_refused_together(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        await looked(device)
        fake.state.forbids = {"/api/atx"}
        asked = fake.state.asked.count("GET /api/auth/check")
        for reply in await asyncio.gather(*(device._request("GET", "/api/atx") for _ in range(4))):
            assert reply.status_code == 403
        assert fake.state.asked.count("GET /api/auth/check") == asked + 1

    with_a_kvm(fake, work)


def test_a_look_under_way_at_the_sign_in_is_not_the_last_word(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        fake.state.slow["/api/auth/check"] = 10.0  # the look's question, held until after the sign-in
        look = asyncio.create_task(device._refresh_status())
        while "GET /api/auth/check" not in fake.state.asked:
            await asyncio.sleep(0.01)
        fake.state.slow["/api/auth/check"] = 0.0  # (the sign-in's own is answered at once)
        assert await device.give_code(code()) is True
        if device._status_task is not None:
            await device._status_task
        fake.state.slow.clear()
        await look  # it found a KVM that needs a code: so it was, before the code came
        assert (await device.status())["state"] == "online"

    with_a_kvm(fake, work)


ISO = b"an image of a few bytes"


async def uploaded(device: KvmDevice) -> dict[str, Any]:
    async def pieces() -> Any:
        yield ISO

    return await device.media_upload("small.iso", kvm.Carried(pieces(), len(ISO)), by="admin")


def test_an_upload_that_is_refused_costs_the_session_only_where_it_is_over(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        fake.state.forbids = {"/api/msd/write"}
        said = await refused(uploaded(device))
        assert said.code == "action_failed" and said.message.startswith("The KVM did not take the image whole (Forbidden).")
        fake.state.forbids = set()
        assert (await looked(device))["state"] == "online"  # (that one request was refused, and no more)

        fake.state.slow["/api/msd/write"] = 10.0
        upload = asyncio.create_task(refused(uploaded(device)))
        while fake.state.asked.count("POST /api/msd/write") < 2:
            await asyncio.sleep(0.01)
        fake.state.tokens.clear()
        fake.state.slow.clear()
        said = await upload
        assert said.code == "code_needed" and devicecode.ENDED in said.message
        assert (await looked(device))["error"] == {"code": "code_needed", "message": devicecode.ENDED}

    fake.state.msd = True
    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


def test_a_session_of_no_tile_is_let_go_of_after_a_while(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(devicecode.time, "monotonic", lambda: now[0])
    codes, spec = devicecode.Codes(), DeviceSpec(id="ab12", name="Rack KVM", base_url="http://127.0.0.1", username="admin", password="secret", two_factor=True)
    assert codes.keep(spec, "a session", codes.era)
    for tiles in ([], [spec], []):  # it had none for nearly so long, then had one again, and had none for nearly so long
        now[0] += devicecode.UNUSED_KEPT - 1
        codes.tidy(tiles)
        assert codes.session(spec) == "a session"
    now[0] += 2
    codes.tidy([])
    assert codes.session(spec) is None and codes.why(spec) == devicecode.FIRST


@pytest.mark.parametrize("way", ["remove", "take"])
def test_a_session_stays_while_another_tile_is_signed_in_the_same_way(way: str) -> None:
    async def work() -> None:
        records = [DeviceRecord(id=each, name=each, url="http://127.0.0.1", two_factor=True) for each in ("one", "two")]
        manager = a_manager(records)
        manager.load()
        spec = manager.devices["one"].spec
        codes = devicecode.CODES
        assert codes.keep(spec, "a session", codes.era)
        for each, left in (("one", "a session"), ("two", None)):
            if way == "remove":
                await manager.remove(each)
            else:
                await manager.retire_all(manager.take([each]))
            assert codes.session(spec) == left, each

    asyncio.run(work())


def test_an_answer_that_says_nothing_of_the_session_does_not_end_it(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        fake.state.forbids, fake.state.check_status = {"/api/streamer"}, 502  # its web server alone, for a moment
        said = await looked(device)
        assert said["error"]["code"] != "code_needed"
        fake.state.forbids, fake.state.check_status = set(), 200
        assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


def test_a_kvm_that_needs_a_code_can_go_offline_and_come_back() -> None:
    server = FakeKvm(FakeState(totp_secret=SECRET)).start()
    port = server.port

    async def work(device: KvmDevice) -> None:
        nonlocal server
        assert (await looked(device))["error"]["code"] == "code_needed"
        await asyncio.to_thread(server.stop)
        assert (await looked(device))["state"] == "offline"
        server = await asyncio.to_thread(FakeKvm(server.state, port=port).start)
        said = await looked(device)
        assert (said["state"], said["error"]["code"]) == ("auth", "code_needed")

    try:
        with_a_kvm(server, work)
    finally:
        server.stop()
    assert server.state.offered == []


def test_wrong_codes_are_paced_for_the_kvm_whoever_types_them(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    async def work(device: KvmDevice) -> None:
        for _ in range(devicecode.TRIES):
            assert (await refused(device.give_code(wrong()))).code == "code_refused"
        said = await refused(device.give_code(code()))
        assert (said.code, said.status) == ("rate_limited", 429)
        assert said.retry_after is not None and devicecode.TRIES_WITHIN - 60 < said.retry_after <= devicecode.TRIES_WITHIN
        assert "10 minutes" in said.message
        # Neither an edit of the tile nor a wall that was locked begins the count again.
        devicecode.CODES.lock()
        for other in ({"name": "Another name", "password": "another"}, {"username": "root"}):  # (the KVM counts sign-ins, whoever's)
            anew = KvmDevice(spec_of(fake, **other))
            assert (await refused(anew.give_code(code()))).code == "rate_limited"
            await anew.close()
        assert len(fake.state.offered) == devicecode.TRIES
        # Once they are old enough, more go out.
        monkeypatch.setattr(devicecode, "TRIES_WITHIN", 0.0)
        await device.give_code(code())
        monkeypatch.setattr(devicecode, "TRIES_WITHIN", 600.0)
        fake.state.tokens.clear()
        await looked(device)
        for _ in range(devicecode.TRIES):
            assert (await refused(device.give_code(wrong()))).code == "code_refused"

    with_a_kvm(fake, work)


def test_a_code_that_is_taken_does_not_clear_the_count(fake: FakeKvm) -> None:
    # A Comet counts ten wrong sign-ins in ten minutes, and a right one between them clears nothing of that. Four wrong, one
    # right, four wrong, one right, two wrong: ten there, and never five here for as long as a right one cleared this count.
    async def work(device: KvmDevice) -> None:
        for _ in range(devicecode.TRIES - 1):
            assert (await refused(device.give_code(wrong()))).code == "code_refused"
        assert await device.give_code(code()) is True
        taken = time.monotonic()
        while time.monotonic() <= taken:  # (its steps are 15.6 ms on Windows before Python 3.13: what is refused within the
            await asyncio.sleep(0.001)  # step its session was given in is taken for that one request's own refusal)
        fake.state.tokens.clear()  # (the KVM's own time limit, a minute later)
        assert (await looked(device))["error"]["code"] == "code_needed"
        assert (await refused(device.give_code(wrong()))).code == "code_refused"  # the fifth
        went = len(fake.state.offered)
        assert (await refused(device.give_code(code()))).code == "rate_limited"
        assert len(fake.state.offered) == went == devicecode.TRIES + 1

    with_a_kvm(fake, work)


@pytest.mark.parametrize("reading", [3573.886, 7828.521, 65448.956])  # (at these, an hour and ten minutes both come out longer)
def test_a_wait_just_begun_is_told_as_long_as_it_is_and_not_a_minute_longer(monkeypatch: pytest.MonkeyPatch, reading: float) -> None:
    # A clock that has not moved since (Windows before Python 3.13: a step of a sixty-fourth of a second).
    monkeypatch.setattr(devicecode.time, "monotonic", lambda: reading)
    codes, spec = devicecode.Codes(), a_tile("http://127.0.0.1")
    codes.lock_out(spec, 10**9)
    for _ in range(devicecode.TRIES):
        codes.sent(spec)
    assert (codes.locked_out(spec), codes.wait_left(spec)) == (3600, 600)
    assert devicecode.minutes(codes.locked_out(spec)) == "60 minutes" and devicecode.minutes(codes.wait_left(spec)) == "10 minutes"


def a_tile(url: str, **more: Any) -> DeviceSpec:
    return DeviceSpec(id="ab12", name="Rack KVM", base_url=url, username="admin", password="secret", two_factor=True, **more)


def test_codes_are_counted_by_the_address_asked_and_by_nothing_else() -> None:
    codes = devicecode.Codes()
    here, there = a_tile("https://127.0.0.1", cert_pem="one"), a_tile("https://localhost", cert_pem="one")
    for _ in range(devicecode.TRIES):
        codes.sent(here)
    codes.lock_out(here, 300)
    # One certificate says nothing of which KVM it is: two behind one front door show the same, and so do two of one maker's.
    assert codes.wait_left(here) > 590 and codes.locked_out(here) > 290
    assert codes.wait_left(there) == 0 and codes.locked_out(there) == 0
    # The same host and port, however they are written, whoever signs in there and whatever is known of its certificate.
    for same in ("https://127.0.0.1:443", "https://127.0.0.1/", "http://127.0.0.1:443"):
        assert codes.wait_left(a_tile(same, tls="insecure")) > 590 and codes.locked_out(a_tile(same)) > 290
    assert codes.wait_left(a_tile("https://127.0.0.1:8443")) == 0 and codes.wait_left(a_tile("http://127.0.0.1")) == 0
    # A code that is taken lets go of the KVM's own lockout, of its own address and of no other, and of nothing of the count.
    codes.taken(there, codes.sent(there))
    assert codes.wait_left(here) > 590 and codes.locked_out(here) > 290
    codes.taken(here, codes.sent(here))
    assert codes.wait_left(here) > 590 and codes.locked_out(here) == 0


def test_a_code_that_is_taken_is_not_counted_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    now, codes, tile = at_a_time(monkeypatch), devicecode.Codes(), a_tile("https://127.0.0.1")
    for _ in range(3 * devicecode.TRIES):  # (a KVM that is restarted, and signed in to anew, as often as one likes)
        codes.taken(tile, codes.sent(tile))
        now[0] += 1
    for _ in range(devicecode.TRIES - 1):
        codes.sent(tile)
    codes.taken(tile, codes.sent(tile))
    assert codes.wait_left(tile) == 0
    codes.sent(tile)
    assert codes.wait_left(tile) == devicecode.TRIES_WITHIN
    now[0] += devicecode.TRIES_WITHIN
    assert codes.wait_left(tile) == 0


def test_a_name_is_the_same_address_with_capitals_and_a_dot_after_it() -> None:
    assert {devicecode.place(url) for url in ("https://kvm.lan", "https://KVM.lan.", "HTTPS://kvm.LAN:443/")} == {"kvm.lan:443"}


def at_a_time(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The clock the codes are counted by, stood still: its reading, for a test to change."""
    now = [1000.0]
    monkeypatch.setattr(devicecode.time, "monotonic", lambda: now[0])
    return now


def test_the_count_of_a_tile_comes_along_to_its_new_address(monkeypatch: pytest.MonkeyPatch) -> None:
    now, codes = at_a_time(monkeypatch), devicecode.Codes()
    first, second = a_tile("https://127.0.0.1"), a_tile("https://localhost")
    for tile, count in ((first, 3), (second, 1)):
        for _ in range(count):
            codes.sent(tile)
            now[0] += 1
    codes.moved(first.base_url, second.base_url)
    assert codes.wait_left(second) == 0
    codes.sent(second)
    assert codes.wait_left(second) == 1000 + devicecode.TRIES_WITHIN - now[0]  # (three that came along and two of its own)
    assert codes.wait_left(first) == 0
    # There and back again: each counts once at an address, and what went to the first one counts there still.
    codes.moved(second.base_url, first.base_url)
    assert codes.wait_left(first) == codes.wait_left(second) > 0
    codes.moved(first.base_url, second.base_url)
    now[0] = 1001 + devicecode.TRIES_WITHIN  # (two of the five are too old by now)
    assert codes.wait_left(first) == codes.wait_left(second) == 0
    codes.sent(first)
    codes.sent(first)
    assert codes.wait_left(first) == 1 and codes.wait_left(second) == 0


def test_the_count_comes_along_also_where_the_new_address_took_a_code(monkeypatch: pytest.MonkeyPatch) -> None:
    now, codes = at_a_time(monkeypatch), devicecode.Codes()
    first, second = a_tile("https://127.0.0.1"), a_tile("https://localhost")
    for _ in range(devicecode.TRIES - 1):
        codes.sent(first)
    now[0] += 1
    sent = codes.sent(second)
    assert codes.wait_left(second, first.base_url) > 0  # (it would be the sixth)
    codes.taken(second, sent)
    assert codes.wait_left(second, first.base_url) == 0  # (and is none of them, as it was taken)
    codes.moved(first.base_url, second.base_url)
    assert codes.wait_left(second) == 0
    codes.sent(second)
    assert codes.wait_left(second) > 0  # the fifth: the KVM may be the same one, and counts on over a right one


def test_a_code_that_went_to_the_old_address_meanwhile_counts_before_one_goes_to_the_new(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    before = "https://127.0.0.1:1"  # (where the tile is yet, with four that were not taken)

    async def work(device: KvmDevice) -> None:
        for _ in range(devicecode.TRIES - 1):
            devicecode.CODES.sent(a_tile(before))
        asked = device._check

        async def and_another_goes_there(token: str | None, by: float) -> int:
            devicecode.CODES.sent(a_tile(before))
            return await asked(token, by)

        monkeypatch.setattr(device, "_check", and_another_goes_there)
        said = await refused(device.give_code(code(), before=before))
        assert (said.code, said.code_sent) == ("rate_limited", False)

    with_a_kvm(fake, work)
    assert fake.state.offered == []


NOT_A_TIME = [("soon", 600.0), (None, 600.0), (-5, 600.0), (-(10**400), 600.0), (float("nan"), 600.0), (True, 600.0)]


def test_a_lockout_is_kept_for_a_time_within_bounds_whatever_the_kvm_says() -> None:
    codes, spec = devicecode.Codes(), DeviceSpec(id="ab12", name="Rack KVM", base_url="http://127.0.0.1", username="admin", password="secret", two_factor=True)
    for said, kept in [(120, 120.0), (90.5, 90.5), (1e-9, 1.0), (3601, 3600.0), (10**400, 3600.0), (float("inf"), 3600.0), *NOT_A_TIME, ([5], 600.0)]:
        assert codes.lock_out(spec, said) == kept, said
        assert kept - 5 < codes.locked_out(spec) <= kept, said


@pytest.mark.parametrize(("left", "about"), [(120, 120.0), (1e9, 3600.0), (10**400, 3600.0), (float("inf"), 3600.0), *NOT_A_TIME])
def test_the_kvms_own_lockout_is_waited_out(left: Any, about: float) -> None:
    server = FakeKvm(FakeState(totp_secret=SECRET, locks_out_after=1, lockout_left=left)).start()

    async def work(device: KvmDevice) -> None:
        await refused(device.give_code(wrong()))
        for _ in range(3):  # the first is answered by the KVM, the others by qKVM
            said = await refused(device.give_code(code()))
            assert (said.code, said.status) == ("no_sign_in", 503)
            assert said.retry_after is not None and about - 5 <= said.retry_after <= about
        assert (await looked(device))["error"]["code"] == "code_needed"

    try:
        with_a_kvm(server, work)
    finally:
        server.stop()
    assert len(server.state.offered) == 2


def test_one_code_at_a_time_and_none_where_the_kvm_is_signed_in_already(fake: FakeKvm) -> None:
    typed = code()

    async def work(device: KvmDevice) -> None:
        fake.state.slow_login = 0.5
        first = asyncio.create_task(device.give_code(typed))
        while not fake.state.offered:
            await asyncio.sleep(0.01)
        second = await refused(device.give_code(code()))
        assert (second.code, second.status) == ("busy", 409)
        await first
        await device.give_code(wrong())  # late, and wrong: the KVM is signed in to, and this one is not sent
        await device.give_code(code())

    with_a_kvm(fake, work)
    assert fake.state.offered == [f"secret{typed}"]


def test_a_session_that_ended_unseen_does_not_pass_for_signed_in(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        fake.state.tokens.clear()  # restarted a moment ago: no look has found it yet
        await device.give_code(code())
        assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 2


def test_no_answer_is_said_as_that_and_the_code_does_not_go_out_again(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "sign_in_waits", lambda: kvm.httpx.Timeout(0.3))

    async def work(device: KvmDevice) -> None:
        await looked(device)
        fake.state.slow_login = 1.5
        said = await refused(device.give_code(code()))
        assert said.code == "timeout" and "type the next one" in said.message
        fake.state.slow_login = 0.0
        fake.state.tokens.clear()  # (whatever the KVM made of it: nobody was told)
        for _ in range(3):
            assert (await looked(device))["error"]["code"] == "code_needed"
        assert len(fake.state.offered) == 1
        monkeypatch.setattr(devicecode, "TRIES", 1)
        assert (await refused(device.give_code(code()))).code == "rate_limited"  # (it counts: it may have been a wrong one)

    with_a_kvm(fake, work)


def a_wrong_code(state: FakeState) -> None:
    state.password = "another"


def its_lockout(state: FakeState) -> None:
    state.locks_out_after, state.refused, state.lockout_left = 1, 1, 300


def an_error_of_its_own(state: FakeState) -> None:
    state.login_status = 500


def sent_on_to_https(state: FakeState) -> None:
    state.https_at, state.https_for = "https://127.0.0.1", "/api/auth/login"


def a_yes_wanted_on_its_screen(state: FakeState) -> None:
    state.two_step = True


def no_answer_in_time(state: FakeState) -> None:
    state.slow_login = 1.5


@pytest.mark.parametrize(
    ("answered", "why", "status", "told"),
    [
        (a_wrong_code, "code_refused", 422, "The KVM did not take it."),
        (its_lockout, "no_sign_in", 503, "for 5 minutes: too many did not go through. The code was sent and not taken. No more are sent until then."),
        (an_error_of_its_own, "bad_response", 502, "The code may have been used: type the next one."),
        (sent_on_to_https, "https_only", 502, "The code may have been used: type the next one. This KVM answers on HTTPS: "),
        (a_yes_wanted_on_its_screen, "bad_response", 502, "The code may have been used: type the next one."),
        (no_answer_in_time, "timeout", 504, "The code may have been used: type the next one."),
    ],
)
def test_a_code_that_went_out_and_was_not_taken_is_said_to_have_gone(
    fake: FakeKvm, monkeypatch: pytest.MonkeyPatch, answered: Callable[[FakeState], None], why: str, status: int, told: str
) -> None:
    if answered is no_answer_in_time:  # (the others answer at once: they have the time the program gives them)
        monkeypatch.setattr(kvm, "sign_in_waits", lambda: kvm.httpx.Timeout(0.3))

    async def work(device: KvmDevice) -> None:
        answered(fake.state)
        said = await refused(device.give_code(code()))
        assert (said.code, said.status) == (why, status) and told in said.message
        assert said.code_sent is True
        if answered is sent_on_to_https:
            assert said.use == "https://127.0.0.1" and said.message.endswith("type https://127.0.0.1")
        if answered is its_lockout:  # (the ones after it are not sent, and say that)
            after = await refused(device.give_code(code()))
            assert after.code == why and after.message.endswith("No code is sent until then.") and after.code_sent is False

    with_a_kvm(fake, work)
    assert fake.state.asked.count("POST /api/auth/login") == 1


def test_a_code_that_did_not_go_out_is_not_said_to_have_gone(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        said = [await refused(device.give_code("12345")), await refused(device.give_code(code(), still=lambda: False))]
        fake.state.check_status = 502
        said.append(await refused(device.give_code(code())))
        fake.state.check_status, fake.state.https_at = 200, "https://127.0.0.1"
        said.append(await refused(device.give_code(code())))
        assert [(one.code, one.code_sent) for one in said] == [("invalid", False), ("stopped", False), ("bad_response", False), ("https_only", False)]
        assert not any("may have been used" in one.message for one in said)

    with_a_kvm(fake, work)
    assert fake.state.offered == []


def test_a_code_is_not_spent_on_a_kvm_that_cannot_take_it_now(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        fake.state.check_status = 502  # kvmd restarts, and its web server answers for it
        said = await refused(device.give_code(code()))
        assert said.code == "bad_response" and "not sent" in said.message
        fake.state.check_status = 200
        fake.state.https_at = "https://127.0.0.1"
        said = await refused(device.give_code(code()))
        assert (said.code, said.use) == ("https_only", "https://127.0.0.1")
        assert fake.state.offered == []
        fake.state.https_at = ""
        await device.give_code(code())

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


async def giving_to_one_that_drips(where: str) -> tuple[float, KvmError, list[str]]:
    """A code for a KVM that sends its answer at `where` a byte at a time: how long it took, what was said, and what was asked."""
    asked: list[str] = []

    async def drips(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ConnectionError):
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                path = head.split()[1]
                asked.append(path)
                length = next((int(line.split(":")[1]) for line in head.split("\r\n") if line.lower().startswith("content-length:")), 0)
                await reader.readexactly(length)
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n")
                for _ in range(100):
                    writer.write(b" ")
                    await writer.drain()
                    await asyncio.sleep(0.1 if path == where else 0)

    server = await asyncio.start_server(drips, "127.0.0.1", 0)
    device = KvmDevice(a_tile(f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"))
    began = time.monotonic()
    try:
        said = await refused(device.give_code(code()))
        return time.monotonic() - began, said, asked
    finally:
        await device.close()
        server.close()


def shorter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "WAITS", kvm.httpx.Timeout(0.8, connect=0.2))
    for name, seconds in (("CODE_WITHIN", 2.5), ("CODE_ASKED_WITHIN", 0.8), ("CODE_POOL", 0.1)):
        monkeypatch.setattr(kvm, name, seconds)


@pytest.mark.parametrize("where", ["/api/auth/check", "/api/auth/login"])
def test_a_code_has_its_answer_in_time_from_a_kvm_that_sends_its_own_in_drips(monkeypatch: pytest.MonkeyPatch, where: str) -> None:
    shorter(monkeypatch)
    took, said, asked = asyncio.run(giving_to_one_that_drips(where))
    assert took < 2.5 + 4.5, took  # (ten seconds of drips; what is over 2.5 is a slow computer's)
    assert (said.code, said.status) == ("timeout", 504)
    sent = where == "/api/auth/login"
    assert said.code_sent is sent and ("may have been used" in said.message) is sent
    assert asked == ["/api/auth/check", "/api/auth/login"][: 1 + sent]


def test_a_code_does_not_wait_longer_for_a_connection_that_is_not_made(monkeypatch: pytest.MonkeyPatch) -> None:
    shorter(monkeypatch)

    async def never(url: str) -> str:
        await asyncio.sleep(30)
        return ""

    monkeypatch.setattr(kvm, "fetch_certificate", never)

    async def work() -> None:
        device = KvmDevice(a_tile("https://127.0.0.1"))
        others = [asyncio.create_task(device._http()) for _ in range(2)]  # (looks that wait for it as well)
        await asyncio.sleep(0)
        began = time.monotonic()
        said = await refused(device.give_code(code()))
        assert time.monotonic() - began < 2.5
        assert (said.code, said.code_sent) == ("timeout", False)
        for other in others:
            other.cancel()
        await asyncio.wait(others)
        await asyncio.wait_for(device.close(), 5)

    asyncio.run(work())


def test_the_time_a_code_has_adds_up_to_what_the_guide_says() -> None:
    # The least a request is given (kvm.bounded), twice: one begun at the end of the asking, and the sign-in after it.
    least = kvm.CODE_POOL + (kvm.WAITS.connect or 0) + kvm.CONNECT_MARGIN
    assert kvm.CODE_ASKED_WITHIN + 2 * least <= kvm.CODE_WITHIN
    # (Beside these tests, and not beside the package: a release's jobs run them against the installed wheel, which has none.)
    guide = (Path(__file__).resolve().parents[1] / "GUIDE.md").read_text(encoding="utf-8")
    [row] = [line for line in guide.splitlines() if line.startswith("| `POST /api/v1/devices/{id}/code`")]
    assert f"up to {kvm.CODE_WITHIN:.0f} seconds" in row


def test_a_kvm_that_is_not_there_is_said_and_nothing_counts() -> None:
    server = FakeKvm(FakeState(totp_secret=SECRET)).start()
    server.stop()

    async def work(device: KvmDevice) -> None:
        for _ in range(devicecode.TRIES + 2):
            assert (await refused(device.give_code(code()))).code == "unreachable"
        assert (await refused(device.identify())).code == "unreachable"  # (and not "needs a code", of an address nobody is at)

    with_a_kvm(server, work)


def test_a_code_that_never_left_does_not_count(fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    async def work(device: KvmDevice) -> None:
        going, sends = True, device._send

        async def send(client: httpx.AsyncClient, request: httpx.Request, *more: Any) -> httpx.Response:
            if going and request.url.path == "/api/auth/login":  # (it answered the check, and is gone a moment later)
                raise httpx.ConnectError("refused", request=request)
            return await sends(client, request, *more)

        monkeypatch.setattr(device, "_send", send)
        for _ in range(devicecode.TRIES + 1):
            assert (await refused(device.give_code(code()))).code == "unreachable"
        going = False
        assert await device.give_code(code()) is True
        assert len(fake.state.offered) == 1

    with_a_kvm(fake, work)


def test_a_kvm_that_asks_for_a_yes_on_its_own_screen_too_is_said(fake: FakeKvm) -> None:
    fake.state.two_step = True

    async def work(device: KvmDevice) -> None:
        said = await refused(device.give_code(code()))
        assert said.code == "bad_response" and "gave no session" in said.message
        assert (await looked(device))["error"]["code"] == "code_needed"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


def test_the_session_outlives_an_edit_that_leaves_the_sign_in_alone(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        await looked(device)
        renamed = KvmDevice(spec_of(fake, name="Another name"))
        assert (await looked(renamed))["state"] == "online"
        await renamed.close()
        for change in ({"password": "another"}, {"username": "root"}, {"tls": "insecure"}, {"cert_pem": "another"}, {"base_url": fake.url.replace("127.0.0.1", "localhost")}):
            other = KvmDevice(spec_of(fake, **change))
            assert (await looked(other))["error"]["message"] == devicecode.FIRST, change
            await other.close()
        assert (await looked(device))["state"] == "online"

    with_a_kvm(fake, work)
    assert len(fake.state.offered) == 1


LET_GO = "qKVM let go of this KVM while it was signing in. The code may have been used: type the next one."


def test_a_locked_wall_lets_the_sessions_go_also_one_on_its_way(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        await device.give_code(code())
        devicecode.CODES.lock()
        anew = KvmDevice(spec_of(fake))
        assert (await looked(anew))["error"]["message"] == devicecode.FIRST
        fake.state.slow_login = 0.4
        giving = asyncio.create_task(anew.give_code(code()))
        while len(fake.state.offered) < 2:
            await asyncio.sleep(0.01)
        devicecode.CODES.lock()  # the last person signed out while the KVM made up its mind
        said = await refused(giving)
        assert said.code_sent is True  # (nobody is signed in, and the code is gone)
        assert (said.code, said.status, said.message) == ("dropped", 502, LET_GO)
        await anew.close()
        after = KvmDevice(spec_of(fake))
        assert (await looked(after))["error"]["code"] == "code_needed"
        await after.close()

    with_a_kvm(fake, work)


def test_who_may_no_longer_answer_sends_nothing(fake: FakeKvm) -> None:
    async def work(device: KvmDevice) -> None:
        said = await refused(device.give_code(code(), still=lambda: False))
        assert (said.code, said.status) == ("stopped", 403)

    with_a_kvm(fake, work)
    assert fake.state.offered == []


def test_a_kvm_without_the_switch_is_signed_in_to_as_before_and_its_no_has_a_hint() -> None:
    server = FakeKvm(FakeState(totp_secret=SECRET)).start()

    async def work(device: KvmDevice) -> None:
        said = await looked(device)
        assert said["error"]["code"] == "auth_failed" and "two-factor code" in said["error"]["message"]
        said_no = await refused(device.give_code(code()))
        assert (said_no.code, said_no.status) == ("not_offered", 409)

    try:
        with_a_kvm(server, work, two_factor=False)
    finally:
        server.stop()
    assert server.state.offered == ["secret"]


def test_no_log_has_a_code_a_password_or_a_session(fake: FakeKvm, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    for library in ("httpx", "httpcore", "websockets"):  # (held to their warnings by the program at every level: logs.py)
        caplog.set_level(logging.WARNING, library)
    typed, bad = code(), wrong()

    async def work(device: KvmDevice) -> None:
        errors = [await refused(device.give_code(bad))]
        await device.give_code(typed)
        await looked(device)
        sessions = set(fake.state.tokens)
        fake.state.tokens.clear()
        errors.append(await refused(device.media_line()))
        fake.state.login_status = 500
        errors.append(await refused(device.give_code(code())))
        said = caplog.text + "".join(f"{error!r} {error.message}" for error in errors) + repr(device.spec)
        for secret in (typed, bad, "secret1", "secret0", f"secret{typed}", *sessions):
            assert secret not in said

    with_a_kvm(fake, work)


def test_the_certificate_is_part_of_what_a_session_is_kept_for(tmp_path: Path) -> None:
    server = FakeKvm(FakeState(totp_secret=SECRET), tls_dir=tmp_path).start()

    async def work(device: KvmDevice) -> None:
        assert (await looked(device))["error"]["code"] == "code_needed"
        await device.give_code(code())
        assert device.spec.cert_pem
        anew = KvmDevice(spec_of(server, cert_pem=device.spec.cert_pem))
        assert (await looked(anew))["state"] == "online"
        await anew.close()

    try:
        with_a_kvm(server, work)
    finally:
        server.stop()
    assert len(server.state.offered) == 1
