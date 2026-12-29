"""A KVM that asks for a two-factor code, on a wall: adding and editing it, who may type the code, and where it never stands.

What the driver does with a code is test_a_kvm_that_asks_for_a_two_factor_code.py's. Here: one person answers for the whole
wall, a viewer, a wall screen and a token do not; the session is the wall's, in memory, and gone with a lock or a restart; and
no file, no log and no answer of the wall's has a code in it.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from qkvm import alerts, devicecode, exchange, kvm, server, totp, update, vault
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_alerts import Inbox, baseline
from tests.test_tokens import script
from tests.test_users import account, browser
from tests.test_wall import PASSWORD, add, wait_until, wall

SECRET = totp.new_secret()
PASSPHRASE = "a passphrase for the file"


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "STILL_THERE_EVERY", 0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    server = FakeKvm(FakeState(stock=True, totp_secret=SECRET)).start()
    yield server
    server.stop()


def code() -> str:
    return totp.code_at(SECRET, int(time.time() // totp.STEP))


def wrong() -> str:
    near = {totp.code_at(SECRET, int(time.time() // totp.STEP) + ahead) for ahead in range(-3, 12)}
    return next(digits for digits in (f"{number:06}" for number in range(100)) if digits not in near)


def answer(client: TestClient, device: str, typed: str, **more: Any) -> Any:
    return client.post(f"/api/v1/devices/{device}/code", json={"code": typed, **more})


def said(client: TestClient, device: str) -> dict[str, Any]:
    return dict(client.get("/api/v1/status").json()[device])


def needs_a_code(client: TestClient, device: str) -> bool:
    status = said(client, device)
    return status["state"] == "auth" and status["error"]["code"] == "code_needed"


def tile(client: TestClient, device: str) -> dict[str, Any]:
    return next(one for one in client.get("/api/v1/wall").json()["devices"] if one["id"] == device)


def edited(client: TestClient, device: str, **changed: Any) -> Any:
    now = tile(client, device)
    body = {"name": now["name"], "url": now["url"], "username": now["username"], "password": "", "group": now["group"], "tls": now["tls"]}
    return client.put(f"/api/v1/devices/{device}", json={**body, **changed})


def events(client: TestClient, *kinds: str) -> list[dict[str, Any]]:
    return [entry for entry in client.get("/api/v1/audit").json()["entries"] if entry["event"] in kinds]


def test_it_is_added_with_its_code_and_asked_for_where_none_was_typed(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        body = {"url": fake.url, "password": "secret", "name": "Rack KVM", "two_factor": True}
        asked = admin.post("/api/v1/devices", json=body)
        assert (asked.status_code, asked.json()["code"]) == (422, "code_needed")
        assert fake.state.offered == [] and admin.get("/api/v1/wall").json()["devices"] == []
        bad = admin.post("/api/v1/devices", json={**body, "code": wrong()})
        assert (bad.status_code, bad.json()["code"]) == (422, "code_refused")
        typed = code()
        added = admin.post("/api/v1/devices", json={**body, "code": typed})
        assert added.status_code == 201, added.text
        assert added.json()["device"]["two_factor"] is True and "code" not in added.json()["device"]
        device = added.json()["device"]["id"]
        wait_until(lambda: said(admin, device)["state"] == "online", "it is signed in with the session of the check")
        assert fake.state.offered[1:] == [f"secret{typed}"]
        assert [entry["event"] for entry in events(admin, "code_taken", "code_refused", "device_added")] == ["device_added", "code_taken", "code_refused"]


def test_without_the_switch_nothing_changes_and_the_no_has_a_hint(tmp_path: Path, fake: FakeKvm) -> None:
    fake.state.totp_secret = ""
    with wall(tmp_path) as admin:
        device = add(admin, fake.url)
        assert tile(admin, device)["two_factor"] is False
        reply = answer(admin, device, "123456")
        assert (reply.status_code, reply.json()["code"]) == (409, "not_offered")
        fake.state.totp_secret = SECRET
        other = admin.post("/api/v1/devices", json={"url": fake.url.replace("127.0.0.1", "localhost"), "password": "secret"})
        assert other.status_code == 422 and "two-factor code" in other.json()["message"]


def test_an_operator_answers_for_the_whole_wall_and_the_second_is_told_it_is_done(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, name="Rack KVM", two_factor=True, code=code())
        account(admin, "olga", "operator")
        olga = browser(admin, "olga")
        fake.state.tokens.clear()  # the KVM was restarted
        wait_until(lambda: needs_a_code(olga, device), "the tile says that it needs a code")
        assert said(olga, device)["error"]["message"] == devicecode.ENDED
        sent = len(fake.state.offered)
        reply = answer(olga, device, code(), target=tile(olga, device)["target"])
        assert reply.status_code == 200 and reply.json() == {"ok": True}
        assert answer(admin, device, wrong()).json() == {"ok": True}  # too late, and not sent
        assert len(fake.state.offered) == sent + 1
        wait_until(lambda: said(admin, device)["state"] == "online", "it is signed in for everybody")
        assert [(entry["user"], entry["device"]) for entry in events(admin, "code_taken")] == [("olga", "Rack KVM"), ("admin", "Rack KVM")]


def test_a_viewer_a_token_and_whoever_does_not_have_the_kvm_cannot_answer(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        account(admin, "victor", "viewer")
        account(admin, "olga", "operator", devices=[])
        victor, olga = browser(admin, "victor"), browser(admin, "olga", port=50002)
        made = admin.post("/api/v1/tokens", json={"name": "a script", "kind": "api", "role": "operator", "password": PASSWORD})
        assert made.status_code == 201, made.text
        assert needs_a_code(victor, device)  # (he sees what is the matter)
        for asker, status, why in ((victor, 403, "not_allowed"), (olga, 404, "not_found"), (script(admin, made.json()["token"]), 403, "not_allowed")):
            reply = answer(asker, device, code())
            assert (reply.status_code, reply.json()["code"]) == (status, why)
        assert fake.state.offered == []


LOST = [{"devices": []}, {"role": "viewer"}, {"suspended": True}]


def asked_meanwhile(admin: TestClient, asker: TestClient, fake: FakeKvm, device: str, held: str, user: str, lost: dict[str, Any]) -> Any:
    """What `asker` is answered to a code, where the right to give one was `lost` while the KVM had this request (`held`)."""
    before, got = fake.state.asked.count(held), []
    sending = threading.Thread(target=lambda: got.append(answer(asker, device, code())))
    sending.start()
    wait_until(lambda: fake.state.asked.count(held) > before, "the KVM was never asked")
    assert admin.put(f"/api/v1/users/{user}", json={"name": "olga", "role": "operator", **lost}).status_code == 200
    fake.state.slow.clear()
    fake.state.slow_login = 0.0
    sending.join(20)
    return got[0]


@pytest.mark.parametrize("lost", LOST)
def test_whoever_loses_the_right_while_the_kvm_is_asked_sends_nothing(tmp_path: Path, fake: FakeKvm, lost: dict[str, Any]) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        user = account(admin, "olga", "operator")
        olga = browser(admin, "olga")
        fake.state.slow["/api/auth/check"] = 10.0
        reply = asked_meanwhile(admin, olga, fake, device, "GET /api/auth/check", user, lost)
        assert reply.status_code in (401, 403, 404) and reply.json()["code"] == "stopped", reply.text
        assert fake.state.offered == [] and events(admin, "code_taken", "code_refused") == []
        assert needs_a_code(admin, device)


def test_whoever_loses_the_kvm_while_it_signs_qkvm_in_is_not_told_that_it_did(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, name="Rack KVM", two_factor=True, force=True)
        user = account(admin, "olga", "operator")
        olga = browser(admin, "olga")
        fake.state.slow_login = 3.0  # (the code is out)
        reply = asked_meanwhile(admin, olga, fake, device, "POST /api/auth/login", user, {"devices": []})
        assert reply.status_code == 404 and "ok" not in reply.json(), reply.text
        # The KVM took it all the same: the wall is signed in, and the log says by whom.
        [written] = events(admin, "code_taken", "code_refused")
        assert (written["event"], written["user"], written["device_id"]) == ("code_taken", "olga", device)
        wait_until(lambda: said(admin, device)["state"] == "online", "signed in")


def test_the_round_that_locks_the_wall_lets_the_sessions_go(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 0.05)
    with wall(tmp_path, locked_start=True) as admin:
        add(admin, fake.url, two_factor=True, code=code())
        assert len(devicecode.CODES._sessions) == 1
        [user] = admin.core.store.users  # type: ignore[attr-defined]
        admin.core.sessions.drop_user(user.id)  # type: ignore[attr-defined]  # (its time ran out: nobody signed out)
        wait_until(lambda: not admin.core.vault.unlocked, "the round never locked")  # type: ignore[attr-defined]
        wait_until(lambda: not devicecode.CODES._sessions, "a session outlived the lock")


def test_a_code_typed_for_another_machine_than_the_one_seen_is_not_sent(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        seen = tile(admin, device)["target"]
        assert edited(admin, device, tls="insecure", force=True).status_code == 200
        reply = answer(admin, device, code(), target=seen)
        assert (reply.status_code, reply.json()["code"]) == (409, "machine_changed")
        assert fake.state.offered == []


def test_what_is_refused_is_said_with_its_status(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        for typed in ("12345", "abcdef", "7" * 60):
            reply = answer(admin, device, typed)
            assert (reply.status_code, reply.json()["code"]) == (422, "invalid")
            assert typed not in reply.text
        assert fake.state.offered == []
        for _ in range(devicecode.TRIES):
            reply = answer(admin, device, wrong())
            assert (reply.status_code, reply.json()["code"]) == (422, "code_refused")
        reply = answer(admin, device, code())
        assert (reply.status_code, reply.json()["code"]) == (429, "rate_limited")
        assert 0 < int(reply.headers["Retry-After"]) <= devicecode.TRIES_WITHIN + 1
        assert len(fake.state.offered) == devicecode.TRIES
        assert len(events(admin, "code_refused")) == devicecode.TRIES


def meets_a_lockout(state: FakeState, monkeypatch: pytest.MonkeyPatch) -> None:
    state.stock, state.locks_out_after, state.refused, state.lockout_left = False, 1, 1, 300


def is_sent_on_to_https(state: FakeState, monkeypatch: pytest.MonkeyPatch) -> None:
    state.https_at, state.https_for = "https://127.0.0.1", "/api/auth/login"


def is_not_answered(state: FakeState, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "sign_in_waits", lambda: kvm.httpx.Timeout(0.3))
    state.slow_login = 1.5


@pytest.mark.parametrize(
    ("comes_to", "status", "why"), [(meets_a_lockout, 503, "no_sign_in"), (is_sent_on_to_https, 502, "https_only"), (is_not_answered, 504, "timeout")]
)
def test_whose_code_went_out_is_written_down_whatever_came_of_it(
    tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch, comes_to: Any, status: int, why: str
) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, name="Rack KVM", two_factor=True, force=True)
        account(admin, "olga", "operator")
        olga = browser(admin, "olga")
        comes_to(fake.state, monkeypatch)
        reply = answer(olga, device, code())
        assert (reply.status_code, reply.json()["code"]) == (status, why)
        assert fake.state.asked.count("POST /api/auth/login") == 1
        [written] = events(admin, "code_refused", "code_taken")
        assert (written["event"], written["user"], written["device"], written["device_id"]) == ("code_refused", "olga", "Rack KVM", device)
        assert written["error"] == reply.json()["message"]
        # One that is not sent is nobody's sign-in: told, and not written down.
        assert answer(olga, device, "12345").status_code == 422
        if why == "no_sign_in":
            assert answer(olga, device, code()).status_code == 503 and int(reply.headers["Retry-After"]) == 300
        assert fake.state.asked.count("POST /api/auth/login") == 1 and len(events(admin, "code_refused")) == 1


TOO_MANY = re.compile(r"Five codes typed for this KVM were not taken within ten minutes\. No more are sent for \d+ minutes, so that it does not lock qKVM out\.")


@pytest.mark.parametrize("https", [True, False])
def test_one_kvm_on_two_tiles_has_five_codes_for_each_address(tmp_path: Path, https: bool) -> None:
    (tmp_path / "kvm").mkdir()
    fake = FakeKvm(FakeState(stock=True, totp_secret=SECRET), tls_dir=tmp_path / "kvm" if https else None).start()
    try:
        with wall(tmp_path / "wall") as admin:
            first = add(admin, fake.url, two_factor=True, force=True)
            second = add(admin, fake.url.replace("127.0.0.1", "localhost"), two_factor=True, force=True, keep_both=True)
            for count, device in enumerate((first, second), start=1):
                got = [answer(admin, device, wrong()).json()["code"] for _ in range(devicecode.TRIES)]
                assert set(got) == {"code_refused"}
                held = answer(admin, device, code())
                assert (held.status_code, held.json()["code"]) == (429, "rate_limited") and TOO_MANY.fullmatch(held.json()["message"])
                assert len(fake.state.offered) == count * devicecode.TRIES
    finally:
        fake.stop()


@pytest.fixture
def two_with_one_certificate(tmp_path: Path) -> Iterator[tuple[FakeKvm, FakeKvm]]:
    """Two KVMs that show the same certificate: their maker's, or that of the one front door they are both behind."""
    (tmp_path / "one").mkdir()
    first = FakeKvm(FakeState(stock=False, totp_secret=SECRET), tls_dir=tmp_path / "one").start()
    shutil.copytree(tmp_path / "one", tmp_path / "two")
    second = FakeKvm(FakeState(stock=False, totp_secret=SECRET), tls_dir=tmp_path / "two").start()
    yield first, second
    first.stop()
    second.stop()


@pytest.mark.parametrize("locked_out", [False, True])
def test_a_kvm_is_not_held_up_by_another_that_shows_the_same_certificate(tmp_path: Path, two_with_one_certificate: tuple[FakeKvm, FakeKvm], locked_out: bool) -> None:
    first, second = two_with_one_certificate
    if locked_out:
        first.state.locks_out_after, first.state.refused, first.state.lockout_left = 1, 1, 10**6
    with wall(tmp_path / "wall") as admin:
        lab = add(admin, first.url, name="Lab", two_factor=True, force=True)
        rack = add(admin, second.url, name="Rack", two_factor=True, force=True, keep_both=True)
        wait_until(lambda: needs_a_code(admin, lab) and needs_a_code(admin, rack), "both need a code")
        assert tile(admin, lab)["fingerprint"] and tile(admin, lab)["fingerprint"] == tile(admin, rack)["fingerprint"]
        account(admin, "olga", "operator", devices=[lab])
        olga = browser(admin, "olga")
        for _ in range(devicecode.TRIES + 1):
            last = answer(olga, lab, wrong())
        assert last.json()["code"] == ("no_sign_in" if locked_out else "rate_limited")
        reply = answer(admin, rack, code())  # (she has no right to this one, and it never was sent a code)
        assert (reply.status_code, reply.json()) == (200, {"ok": True})
        assert len(second.state.offered) == 1


@pytest.fixture
def door(fake: FakeKvm) -> str:
    """The same KVM at another address."""
    return fake.url.replace("127.0.0.1", "localhost")


def test_an_edit_of_the_address_takes_the_count_along(tmp_path: Path, fake: FakeKvm, door: str) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        for _ in range(devicecode.TRIES - 1):
            assert answer(admin, device, wrong()).json()["code"] == "code_refused"
        # Typed with the edit: the fifth for this KVM goes out, to its new address; it is refused, and nothing is changed.
        assert edited(admin, device, url=door, password="secret", code=wrong()).json()["code"] == "code_refused"
        assert tile(admin, device)["url"] == fake.url
        # (That one counts where it went, and the four before it where they went: nothing has come along yet.)
        assert answer(admin, device, wrong()).json()["code"] == "code_refused"
        sent = len(fake.state.offered)
        held = edited(admin, device, url=door, password="secret", code=code())
        assert (held.status_code, held.json()["code"]) == (422, "rate_limited") and TOO_MANY.fullmatch(held.json()["message"])
        assert int(held.headers["Retry-After"]) > 500
        # Saved without checking, or without a code: the tile is at its new address, and the count with it.
        moved = edited(admin, device, url=door, password="secret", code=code(), force=True)
        assert moved.status_code == 200 and tile(admin, device)["url"] == door
        assert "Five codes typed for this KVM" in moved.json()["note"]
        assert answer(admin, device, code()).json()["code"] == "rate_limited"
        assert len(fake.state.offered) == sent


def test_an_edit_that_is_not_saved_takes_no_count_along(tmp_path: Path, fake: FakeKvm, door: str) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        for _ in range(devicecode.TRIES):
            answer(admin, device, wrong())
        assert edited(admin, device, url=door, password="secret", code=code()).json()["code"] == "rate_limited"
        # What is made at that address next is another tile, and nobody typed a code for it yet.
        other = add(admin, door, two_factor=True, force=True, keep_both=True)
        assert answer(admin, other, code()).status_code == 200


def test_an_edit_whose_code_is_taken_takes_the_count_along_as_well(tmp_path: Path, fake: FakeKvm, door: str) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        for _ in range(devicecode.TRIES - 1):
            answer(admin, device, wrong())
        assert edited(admin, device, url=door, password="secret", code=code()).status_code == 200
        fake.state.tokens.clear()
        wait_until(lambda: needs_a_code(admin, device), "it needs a code again")
        # (A KVM that counts wrong sign-ins has counted those four, by whichever address, and a right one clears none of them there.)
        assert answer(admin, device, wrong()).json()["code"] == "code_refused"
        sent = len(fake.state.offered)
        assert answer(admin, device, code()).json()["code"] == "rate_limited"
        assert len(fake.state.offered) == sent


LET_GO = "qKVM let go of this KVM while it was signing in. The code may have been used: type the next one."


@pytest.mark.parametrize("why", ["the wall is locked", "the tile is removed", "the tile is edited"])
def test_what_qkvm_ended_itself_is_not_said_to_be_the_kvms_doing(tmp_path: Path, fake: FakeKvm, why: str) -> None:
    fake.state.stock = False
    with wall(tmp_path, locked_start=True) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        # (Not answered before the wall lets go of it, however long that takes: answered after a second, the code was taken before an
        # edit was through on a busy computer.)
        fake.state.slow_login = 60.0
        got: list[Any] = []
        sending = threading.Thread(target=lambda: got.append(answer(admin, device, code())))
        sending.start()
        wait_until(lambda: bool(fake.state.offered), "the code never went out")
        if why == "the wall is locked":
            assert admin.post("/api/v1/logout", json={}).status_code == 200
        elif why == "the tile is removed":
            assert admin.delete(f"/api/v1/devices/{device}").status_code == 200
        else:
            assert edited(admin, device, username="qkvm", password="secret", force=True).status_code == 200
        sending.join(20)
        fake.state.slow_login = 0.0
        if why == "the wall is locked":
            assert admin.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        [entry] = events(admin, "code_refused", "code_taken")
        assert (entry["event"], entry["error"]) == ("code_refused", LET_GO)
        assert "broke off" not in got[0].text
        if why == "the tile is edited":
            assert (got[0].status_code, got[0].json()["message"]) == (502, LET_GO)


DID_NOT_SIGN_IN = "The code that was typed did not sign qKVM in. "


def test_what_is_saved_without_checking_says_that_its_code_was_not_taken(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        body = {"url": fake.url, "password": "secret", "name": "Rack KVM", "two_factor": True, "force": True}
        added = admin.post("/api/v1/devices", json={**body, "code": wrong()})
        assert (added.status_code, added.json()["note"]) == (201, DID_NOT_SIGN_IN + kvm.CODE_REFUSED)
        device = added.json()["device"]["id"]
        changed = edited(admin, device, name="Another name", force=True, code=wrong())
        assert (changed.status_code, changed.json()["note"]) == (200, DID_NOT_SIGN_IN + kvm.CODE_REFUSED)
        assert len(fake.state.offered) == 2 and needs_a_code(admin, device)
        # Nothing is said where there is nothing to say: no code typed, one that is taken, none that was needed.
        for more in ({}, {"code": code()}, {"code": code()}):
            assert "note" not in edited(admin, device, force=True, **more).json()
        assert len(fake.state.offered) == 3
        assert admin.delete(f"/api/v1/devices/{device}").status_code == 200
        assert "note" not in admin.post("/api/v1/devices", json=body).json()


def test_the_log_names_the_tile_that_an_add_with_a_code_made(tmp_path: Path, fake: FakeKvm) -> None:
    fake.state.server_host = "rack-7"  # (what it says it is called, once it is signed in to)
    with wall(tmp_path) as admin:
        body = {"url": fake.url, "password": "secret", "two_factor": True}
        # Refused, there is no tile: the address stands for it.
        assert admin.post("/api/v1/devices", json={**body, "code": wrong()}).status_code == 422
        added = admin.post("/api/v1/devices", json={**body, "code": code()}).json()["device"]
        assert admin.delete(f"/api/v1/devices/{added['id']}").status_code == 200
        unchecked = admin.post("/api/v1/devices", json={**body, "code": wrong(), "force": True}).json()["device"]
        written = [(one["event"], one["device"], one.get("device_id")) for one in reversed(events(admin, "code_taken", "code_refused", "device_added"))]
        assert written == [
            ("code_refused", fake.url.removeprefix("http://"), None),
            ("code_taken", added["name"], added["id"]),
            ("device_added", added["name"], added["id"]),
            ("code_refused", unchecked["name"], unchecked["id"]),
            ("device_added", unchecked["name"], unchecked["id"]),
        ]
        assert added["name"] == "rack-7"


def test_an_add_and_an_edit_whose_code_is_held_back_say_for_how_long(tmp_path: Path, fake: FakeKvm) -> None:
    listed = json.loads((Path(kvm.__file__).parent / "static" / "words.json").read_text(encoding="utf-8"))["refusals"]
    fake.state.stock = False
    with wall(tmp_path) as admin:
        body = {"url": fake.url, "password": "secret", "name": "Rack KVM", "two_factor": True}
        for _ in range(devicecode.TRIES):
            assert admin.post("/api/v1/devices", json={**body, "code": wrong()}).json()["code"] == "code_refused"
        held = [admin.post("/api/v1/devices", json={**body, "code": code()})]
        devicecode.CODES.clear()
        device = add(admin, fake.url, two_factor=True, force=True)
        fake.state.locks_out_after, fake.state.lockout_left = 1, 300
        held.append(edited(admin, device, password="secret", code=code()))
        for reply, why, most in zip(held, ("rate_limited", "no_sign_in"), (devicecode.TRIES_WITHIN, 300), strict=True):
            assert (reply.status_code, reply.json()["code"]) == (422, why)
            assert most - 60 < int(reply.headers["Retry-After"]) <= most
            assert reply.status_code in listed[why]


def test_a_lockout_of_an_absurd_length_is_one_like_any_other(tmp_path: Path, fake: FakeKvm) -> None:
    fake.state.stock, fake.state.locks_out_after, fake.state.lockout_left = False, 1, 10**400
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        assert answer(admin, device, wrong()).status_code == 422
        for _ in range(3):  # the first is answered by the KVM, the others by qKVM
            reply = answer(admin, device, code())
            assert (reply.status_code, reply.json()["code"], reply.headers["Retry-After"]) == (503, "no_sign_in", "3600")
        assert len(fake.state.offered) == 2 and len(events(admin, "code_refused")) == 2


def test_an_edit_keeps_the_session_and_the_switch_unless_the_sign_in_changed(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, code=code())
        sent = list(fake.state.offered)
        renamed = edited(admin, device, name="Another name")  # (an app that does not know the switch says nothing of it)
        assert renamed.status_code == 200 and renamed.json()["device"]["two_factor"] is True
        assert edited(admin, device, password="secret").status_code == 200  # the same password typed again
        assert fake.state.offered == sent
        fake.state.password = "changed-there"
        fake.state.tokens.clear()
        asked = edited(admin, device, password="changed-there")
        assert (asked.status_code, asked.json()["code"]) == (422, "code_needed")
        assert fake.state.offered == sent
        assert edited(admin, device, password="changed-there", code=code()).status_code == 200
        wait_until(lambda: said(admin, device)["state"] == "online", "signed in with the new password")
        off = edited(admin, device, two_factor=False)  # still asked for there: the password alone is refused, as for any KVM
        assert (off.status_code, off.json()["code"]) == (422, "auth_failed")
        assert fake.state.offered[-1] == "changed-there"
        assert tile(admin, device)["two_factor"] is True and said(admin, device)["state"] == "online"


def test_one_that_needs_a_code_can_be_renamed_without_it(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        asked = edited(admin, device, name="Another name")
        assert (asked.status_code, asked.json()["code"]) == (422, "code_needed")
        assert edited(admin, device, name="Another name", force=True).status_code == 200
        assert tile(admin, device)["name"] == "Another name" and needs_a_code(admin, device)
        assert fake.state.offered == []


def test_a_wall_that_locks_or_starts_again_needs_a_code_again(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path, locked_start=True) as admin:
        device = add(admin, fake.url, two_factor=True, code=code())
        assert admin.post("/api/v1/logout", json={"scope": "this"}).status_code == 200  # the last one signed out: the wall locks
        assert admin.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        wait_until(lambda: needs_a_code(admin, device), "the session went with the lock")
        assert said(admin, device)["error"]["message"] == devicecode.FIRST
        assert answer(admin, device, code()).status_code == 200
        sent = len(fake.state.offered)
    devicecode.CODES.clear()  # (another process, as far as what is in memory goes)
    with wall(tmp_path, locked_start=True) as admin:
        wait_until(lambda: needs_a_code(admin, device), "none is kept over a restart")
        assert len(fake.state.offered) == sent
        assert fake.state.signed_out == 0


def test_a_removed_kvm_leaves_no_session_behind(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, code=code())
        assert admin.delete(f"/api/v1/devices/{device}").status_code == 200
        assert fake.state.signed_out == 0  # (a PiKVM would end every session of that user with it: the guide says it stays open)
        again = admin.post("/api/v1/devices", json={"url": fake.url, "password": "secret", "two_factor": True})
        assert (again.status_code, again.json()["code"]) == (422, "code_needed")


def test_no_file_no_log_and_no_answer_has_a_code_or_a_session(tmp_path: Path, fake: FakeKvm, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, "qkvm")
    typed, bad = code(), wrong()
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, two_factor=True, force=True)
        answers = [answer(admin, device, bad).text, answer(admin, device, typed).text]
        wait_until(lambda: said(admin, device)["state"] == "online", "signed in")
        answers += [admin.get(path).text for path in ("/api/v1/wall", "/api/v1/status", "/api/v1/audit")]
        answers.append(admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "", "parts": ["devices"]}).text)
        sessions = set(fake.state.tokens)
    assert sessions
    held = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    for secret in (typed, bad, *sessions):
        # (A code is six digits, which a time or a digest may have in it by chance: there other digits stand beside them.)
        alone = re.compile(rf"(?<![0-9a-f.]){secret}(?![0-9a-f])".encode())
        for text in (caplog.text, *answers):
            assert not alone.search(text.encode()), text
        for path, content in held.items():
            assert not alone.search(content), path


def test_the_switch_goes_with_an_export_and_the_session_does_not(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path / "one") as admin:
        add(admin, fake.url, name="Rack KVM", two_factor=True, code=code())
        plain = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "", "parts": ["devices"]}).json()
        assert [device["two_factor"] for device in plain["devices"]] == [True]
        sealed = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": PASSPHRASE, "parts": ["devices"]}).text
    sent = len(fake.state.offered)
    devicecode.CODES.clear()
    with wall(tmp_path / "two") as admin:
        assert admin.post("/api/v1/import", json={"file": sealed, "passphrase": PASSPHRASE, "take": ["devices"]}).status_code == 200
        [device] = admin.get("/api/v1/wall").json()["devices"]
        assert device["two_factor"] is True
        wait_until(lambda: needs_a_code(admin, device["id"]), "it needs a code there")
        assert len(fake.state.offered) == sent


@pytest.mark.parametrize(
    ("entry", "taken"),
    [({}, False), ({"two_factor": None}, False), ({"two_factor": True}, True), ({"two_factor": False}, False), ({"kind": "jetkvm", "two_factor": True}, False)],
)
def test_a_file_says_it_or_not(entry: dict[str, Any], taken: bool) -> None:
    left_out: list[str] = []
    [device] = exchange._devices([{"url": "https://kvm.lan", "kind": "kvmd", **entry}], left_out)
    assert device.two_factor is taken and left_out == []


@pytest.mark.parametrize("odd", ["yes", 1, 0, "", [], {}])
def test_a_file_that_says_it_in_another_way_is_not_guessed_at(odd: Any) -> None:
    left_out: list[str] = []
    assert exchange._devices([{"url": "https://kvm.lan", "kind": "kvmd", "two_factor": odd}], left_out) == []
    assert left_out == ["Device 1: whether it asks for a two-factor code is not said in a way this version knows"]


def test_another_kind_of_device_has_no_such_switch(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/devices", json={"url": "http://127.0.0.1:9", "kind": "jetkvm", "password": "x", "two_factor": True, "force": True})
        assert reply.status_code == 201 and reply.json()["device"]["two_factor"] is False
        assert [record.two_factor for record in admin.core.store.devices] == [False]  # type: ignore[attr-defined]


def test_the_alert_says_what_is_needed_and_not_that_a_login_was_rejected() -> None:
    needed = alerts.describe("Rack KVM", "kvm.lan", "online", "auth", devicecode.ENDED, code="code_needed")
    assert (needed.event, needed.state, needed.kind) == ("auth", "auth", "problem")
    assert needed.title == "Rack KVM needs a two-factor code" and "rejected" not in needed.text
    assert alerts.describe("Rack KVM", "kvm.lan", "online", "auth", "", code="auth_failed").title == "Rack KVM: login rejected"


def test_a_session_that_ends_is_told_once_and_written_down_as_what_it_is(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alerts, "CHECK_EVERY", 0.05)
    inbox = Inbox()
    try:
        with wall(tmp_path) as admin:
            device = add(admin, fake.url, name="Rack KVM", two_factor=True, code=code())
            assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url}).status_code == 200
            wait_until(lambda: said(admin, device)["state"] == "online", "signed in")
            baseline(admin)
            fake.state.tokens.clear()
            wait_until(lambda: inbox.titles() == ["Rack KVM needs a two-factor code"], "nobody was told")
            assert answer(admin, device, code()).status_code == 200
            wait_until(lambda: len(inbox.titles()) == 2, "that it is over was not told")
            over, needed = events(admin, "alert")
            assert (needed["state"], needed["was"], needed["code"]) == ("auth", "online", "code_needed")  # (the page has a label for it)
            assert over["state"] == "online" and "code" not in over
    finally:
        inbox.close()


def test_the_words_file_has_a_label_for_it_that_is_no_failure() -> None:
    words = json.loads((Path(kvm.__file__).parent / "static" / "words.json").read_text(encoding="utf-8"))
    assert words["codes"]["code_needed"] == "auth" and words["code_states"] == {"code_needed": "Needs a code"}
