"""Signing a program in through the browser (0.5.0, handoff.py): the Desktop App begins it, a person signs in on the wall's page
as always and types the code the program shows, and the program is handed one sign-in of that account.

First that it works, for an account with a password and for one of an identity provider's (the stand-in of fake_oidc.py).
Then as an attacker looks at it: a code guessed, a link that somebody sent, a request polled by somebody who has its id, a
machine between the program and the wall, two who say yes at once, an account that is gone by the time the program comes, a
sign-in that would hand itself on for ever, and what somebody who is not signed in can make the wall keep or write.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from qkvm import handoff, kvm, promise, security, server, update, vault
from tests.fake_oidc import FakeIdp
from tests.test_signing_in_through_an_identity_provider import entries, refused_as, set_up, signed_in_by, stranger
from tests.test_users import OTHER, account, browser
from tests.test_wall import PASSWORD, wall

BEGIN, POLL, LOOK, ANSWER = (f"/api/v1/handoff/{each}" for each in ("begin", "poll", "look", "answer"))
DESK = "192.0.2.20"  # the computer the program and its person's browser are on
HERE = "http://testserver"  # the wall's address, as the program is connected to it and as a browser names the page's own
AT_HOME = {"Origin": HERE}  # (which every browser says with a request of the page's)
TOO_SOON = handoff.TOO_SOON  # (as the program has it: `fast` sets it aside)


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")
    monkeypatch.setattr(handoff, "TOO_SOON", 0.0)  # (the tests ask as fast as they like; that a program may not has a test of its own)


@pytest.fixture
def idp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeIdp]:
    fake = FakeIdp(tmp_path / "idp", monkeypatch)
    fake.person("olga", email="olga@example.org", name="Olga", groups=["wall-ops"])
    yield fake
    fake.close()


@pytest.fixture
def later(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Moves the clock the requests go by ahead, by so many seconds."""
    ahead = [0.0]
    monkeypatch.setattr(handoff, "_now", lambda: time.monotonic() + ahead[0])

    def move(seconds: float) -> None:
        ahead[0] += seconds

    return move


def shown_code(verifier: str, key: str, at: str) -> str:
    """The code a program shows, worked out here by itself, as the contract says it and not as handoff.py does."""
    said = hmac.digest(verifier.encode(), b"\n".join((b"qkvm-handoff-1", key.encode(), at.encode())), "sha256").hex()
    left, letters = int(said, 16), []
    for _ in range(8):
        letters.append("BCDFGHJKLMNPQRSTVWXZ"[left % 20])
        left //= 20
    return "".join(reversed(letters[4:])) + "-" + "".join(reversed(letters[:4]))


class Program:
    """A program that has itself signed in through the browser, as the Desktop App does it. `at`: the address it is connected to."""

    def __init__(self, admin: TestClient, address: str = DESK, port: int = 52000, headers: dict[str, str] | None = None, at: str = HERE) -> None:
        self.at = at
        self.client = stranger(admin, port, address)
        self.client.headers.update(headers or {})
        self.verifier = secrets.token_urlsafe(32)
        self.challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        self.begun: dict[str, Any] = {}

    def begin(self) -> Program:
        reply = self.client.post(BEGIN, json={"challenge": self.challenge, "wall": self.at})
        assert reply.status_code == 200, reply.text
        self.begun = reply.json()
        assert self.poll().json()["state"] == "waiting"  # (at once: the wall works the code out from what it learns here)
        return self

    @property
    def id(self) -> str:
        return str(self.begun["id"])

    @property
    def code(self) -> str:
        return shown_code(self.verifier, self.id, self.at)

    def poll(self, verifier: str | None = None) -> httpx.Response:
        return self.client.post(POLL, json={"id": self.id, "verifier": verifier or self.verifier})

    def signed_in(self) -> dict[str, Any]:
        """The sign-in it is handed, which its client holds from here on."""
        reply = self.poll()
        assert reply.status_code == 200 and reply.json()["state"] == "signed_in", reply.text
        return dict(reply.json())


def me(person: TestClient) -> str:
    return str(person.get("/api/v1/session").json()["user"]["id"])


def yes(person: TestClient, program: Program, code: str | None = None, **more: Any) -> httpx.Response:
    """The person's yes, as the page sends it: with the word that the program is theirs."""
    said = {"id": program.id, "yes": True, "code": program.code if code is None else code, "account": me(person), "mine": True, **more}
    return person.post(ANSWER, json=said, headers=AT_HOME)


def refused(reply: httpx.Response) -> tuple[int, str]:
    return reply.status_code, str(reply.json()["code"])


def another_code(than: str) -> str:
    """A code that is well made and not this one."""
    return than[:-1] + ("B" if than[-1] != "B" else "C")


# --- how it goes -------------------------------------------------------------------------------------------------------


def test_the_seconds_left_are_never_more_than_a_code_has(monkeypatch: pytest.MonkeyPatch) -> None:
    # A time put forward by 300 s and taken from itself is a hair above 300 at some, and was said as 301 where the clock had
    # not moved on between the two: on Windows, before Python 3.13, it moves in steps of 16 ms.
    clock = [0.0]
    monkeypatch.setattr(handoff, "_now", lambda: clock[0])
    said = set()
    for thousandths in range(2_035_000, 2_036_000):  # (a computer up for 34 minutes)
        clock[0] = thousandths / 1000
        said.add(handoff.Handoff(id="x", challenge="", wall="", address="", counted="192.0.2.1").left())
    assert said == {300}
    made = handoff.Handoff(id="x", challenge="", wall="", address="", counted="192.0.2.1")
    for later, left in ((0.4, 300), (1.0, 299), (299.5, 1), (300.0, 0), (301.0, 0)):
        clock[0] = made.at + later
        assert made.left() == left, later


def test_a_program_is_signed_in_by_a_person_who_types_its_code_in_the_browser(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        program = Program(admin).begin()
        assert set(program.begun) == {"id", "expires_in", "interval", "at"}  # (no code: a machine in between would pass that on)
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", program.id)
        assert (program.begun["expires_in"], program.begun["interval"], program.begun["at"]) == (300, 3, None)
        waiting = program.poll()
        assert waiting.status_code == 200 and "set-cookie" not in waiting.headers
        assert waiting.json()["state"] == "waiting" and 290 <= waiting.json()["left"] <= 300 and set(waiting.json()) == {"state", "left"}
        assert program.client.get("/api/v1/wall").status_code == 401  # (nothing is his yet)

        his = browser(admin, "victor", port=52001)
        looked = his.post(LOOK, json={"id": program.id}, headers=AT_HOME)
        assert looked.status_code == 200, looked.text
        shown = looked.json()
        assert shown["address"] == DESK and abs(shown["asked"] - time.time()) < 60 and shown["browser"] == "127.0.0.1"
        assert (shown["wall"], shown["other_address"]) == (HERE, False)
        assert (shown["account"]["name"], shown["account"]["role"]) == ("victor", "viewer")
        assert program.code not in looked.text and program.code.replace("-", "") not in looked.text  # the code is the person's to type
        # Typed as people type: small letters, a blank for the dash.
        assert yes(his, program, code=f" {program.code.lower().replace('-', ' ')} ").status_code == 200

        handed = program.poll()
        assert handed.status_code == 200 and set(handed.json()) == {"state", "user", "lasts"}, handed.text
        assert handed.json()["state"] == "signed_in" and handed.json()["user"]["name"] == "victor"
        cookie = handed.headers["set-cookie"].lower()
        assert "qkvm_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie and "max-age" not in cookie
        assert program.client.get("/api/v1/wall").status_code == 200 and program.client.get("/api/v1/users").status_code == 403
        # It is a sign-in of its own: the browser's ends and it goes on; ended by itself, the browser's goes on.
        assert his.post("/api/v1/logout", json={}).status_code == 200
        assert his.get("/api/v1/wall").status_code == 401 and program.client.get("/api/v1/wall").status_code == 200
        assert program.client.post("/api/v1/logout", json={}).status_code == 200 and program.client.get("/api/v1/wall").status_code == 401

        # Every step is in the activity log, and nothing anybody could use.
        assert entries(admin, "handoff_begun")[0]["ip"] == DESK
        [approved] = entries(admin, "handoff_approved")
        assert (approved["user"], approved["ip"], approved["asked_from"]) == ("victor", "127.0.0.1", DESK)
        [login] = [entry for entry in entries(admin, "login") if entry.get("handoff")]
        assert (login["user"], login["ip"], login["approved_from"]) == ("victor", DESK, "127.0.0.1") and "provider" not in login
        log = (tmp_path / "audit.log").read_text(encoding="utf-8")
        for secret in (program.id, program.code, program.verifier, program.challenge, program.client.cookies.get("qkvm_session") or "?"):
            assert secret not in log


def test_an_account_of_the_providers_is_handed_on_with_its_mark_and_what_is_left_of_its_time(tmp_path: Path, idp: FakeIdp) -> None:
    with wall(tmp_path) as admin:
        set_up(admin)
        hers = stranger(admin)
        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        program = Program(admin).begin()
        assert yes(hers, program).status_code == 200
        handed = program.signed_in()
        assert handed["user"]["name"] == "olga@example.org" and handed["user"]["role"] == "operator"
        assert 8 * 3600 - 60 < handed["lasts"] <= 8 * 3600
        [login] = [entry for entry in entries(admin, "login") if entry.get("handoff")]
        assert login["provider"] is True and login["user"] == "olga@example.org"
        # What decides who gets what is changed: over at once, as a browser's sign-in by the provider is.
        assert program.client.get("/api/v1/wall").status_code == 200
        set_up(admin, client_secret="", anyone="viewer")
        assert program.client.get("/api/v1/wall").status_code == 401

        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        second = Program(admin, port=52002).begin()
        assert yes(hers, second).status_code == 200
        second.signed_in()
        assert admin.post("/api/v1/oidc/logout").json()["ended"] == 2  # ("Sign them out": the browser's, and the program's)
        assert second.client.get("/api/v1/wall").status_code == 401


def test_a_program_is_told_where_the_provider_signs_people_in(tmp_path: Path, idp: FakeIdp) -> None:
    with wall(tmp_path) as admin:
        set_up(admin)
        assert Program(admin).begin().begun["at"] is None  # (here, at the very address it asked at)
        by_number = Program(admin, port=52003, headers={"Host": "192.0.2.1:8787"}).begin()
        assert by_number.begun["at"] == "http://testserver"  # the address the admin saved, and nothing the asker sent
        set_up(admin, client_secret="", enabled=False)
        assert Program(admin, port=52004, headers={"Host": "192.0.2.1:8787"}).begin().begun["at"] is None


def test_the_session_says_whether_a_program_can_be_signed_in_so(tmp_path: Path) -> None:
    with wall(tmp_path, sign_in=False) as nobody:
        assert nobody.get("/api/v1/session").json()["handoff"] is False
        assert refused(Program(nobody).client.post(BEGIN, json={"challenge": "x" * 43, "wall": HERE})) == (409, "not_initialized")
        assert nobody.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        assert nobody.get("/api/v1/session").json()["handoff"] is True and stranger(nobody).get("/api/v1/session").json()["handoff"] is True


def test_no_ends_it(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        assert admin.post(ANSWER, json={"id": program.id, "yes": False}).status_code == 200
        assert refused(program.poll()) == (403, "denied") and refused(program.poll()) == (403, "denied")
        assert refused(yes(admin, program)) == (404, "not_found")  # nobody says yes to it after that
        [denied] = entries(admin, "handoff_denied")
        assert (denied["user"], denied["asked_from"]) == ("admin", DESK)
        assert program.client.get("/api/v1/wall").status_code == 401


# --- as an attacker looks at it ----------------------------------------------------------------------------------------


def test_a_code_works_once_and_what_it_gave_is_handed_out_once(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52005)
        program = Program(admin).begin()
        assert yes(admin, program).status_code == 200
        assert refused(yes(his, program)) == (404, "not_found")  # typed again before the program came: it is answered
        assert refused(his.post(ANSWER, json={"id": program.id, "yes": False})) == (404, "not_found")
        assert program.signed_in()["user"]["name"] == "admin"
        again = program.poll()
        assert refused(again) == (404, "not_found") and "set-cookie" not in again.headers
        assert refused(yes(admin, program)) == (404, "not_found")
        assert len(admin.core.handoffs) == 0  # type: ignore[attr-defined]


def test_a_code_runs_out_and_so_does_a_yes_nobody_comes_for(tmp_path: Path, later: Callable[[float], None]) -> None:
    with wall(tmp_path) as admin:
        late, unfetched, last_second = (Program(admin, port=52010 + number).begin() for number in range(3))
        assert yes(admin, unfetched).status_code == 200
        later(59)
        assert late.poll().json()["left"] <= 241
        later(1)
        assert refused(unfetched.poll()) == (404, "not_found")  # a minute after the yes it is nobody's
        later(238)
        assert yes(admin, last_second).status_code == 200
        later(3)
        assert refused(yes(admin, late)) == (404, "not_found") and refused(late.poll()) == (404, "not_found")
        assert last_second.signed_in()["user"]["name"] == "admin"  # (typed in its last seconds, and fetched within the minute)
        assert len(admin.core.handoffs) == 0  # type: ignore[attr-defined]


def test_a_code_is_not_guessed(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "mallory", "viewer")
        program = Program(admin).begin()
        # Five wrong ones from five addresses: over, for the right one too, whoever has it.
        for number in range(5):
            hers = stranger(admin, 52020 + number, f"192.0.2.{100 + number}")
            assert hers.post("/api/v1/login", json={"name": "mallory", "password": OTHER}).status_code == 200
            assert refused(yes(hers, program, code=another_code(program.code))) == ((401, "bad_code") if number < 4 else (403, "denied"))
        assert refused(yes(admin, program)) == (404, "not_found")
        assert refused(program.poll()) == (403, "denied")
        failed = [entry for entry in entries(admin, "login_failed") if entry.get("step") == "handoff_code"]
        assert len(failed) == 5 and all(entry["user"] == "mallory" and entry["handoff"] is True for entry in failed) and failed[0]["ended"] is True


def test_wrong_codes_lock_the_address_out_as_wrong_passwords_do(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "mallory", "viewer")
        hers = stranger(admin, 52030, "192.0.2.66")
        assert hers.post("/api/v1/login", json={"name": "mallory", "password": OTHER}).status_code == 200
        programs = [Program(admin, port=52031 + number).begin() for number in range(2)]
        for number in range(5):
            yes(hers, programs[number % 2], code="BBBB-BBBB" if number else "")
        locked = yes(hers, programs[1])
        assert refused(locked) == (429, "rate_limited") and 1 <= int(locked.headers["retry-after"]) <= 30
        # The one count for all of them: no password is guessed at from there either, and no request begun.
        assert refused(stranger(admin, 52033, "192.0.2.66").post("/api/v1/login", json={"name": "admin", "password": "a guess"})) == (429, "rate_limited")
        assert refused(Program(admin, "192.0.2.66", 52034).client.post(BEGIN, json={"challenge": "x" * 43, "wall": HERE})) == (429, "rate_limited")
        assert yes(admin, programs[1]).status_code == 200  # (from another address it goes on)


def test_a_right_code_does_not_forgive_wrong_passwords(tmp_path: Path) -> None:
    # Whoever is signed in has a right code whenever they like: they begin a request of their own. Had it cleared the count as a
    # right password does, a browser left signed in was one to guess its account's password at for ever.
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52040)
        for number in range(4):
            assert his.post("/api/v1/login", json={"name": "victor", "password": f"a guess {number}"}).status_code == 401
        program = Program(admin, "127.0.0.1", 52041).begin()
        assert yes(his, program).status_code == 200
        program.signed_in()
        assert his.post("/api/v1/login", json={"name": "victor", "password": "a guess 4"}).status_code == 401
        assert refused(his.post("/api/v1/login", json={"name": "victor", "password": OTHER})) == (429, "rate_limited")


def test_a_link_that_somebody_sends_gives_nothing_by_itself(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        theirs = Program(admin, "203.0.113.9").begin()
        # Whoever is not signed in learns nothing from it and can say nothing to it.
        nobody = stranger(admin)
        for path, body in ((LOOK, {"id": theirs.id}), (ANSWER, {"id": theirs.id, "yes": True, "code": theirs.code}), (ANSWER, {"id": theirs.id, "yes": False})):
            assert refused(nobody.post(path, json=body)) == (401, "unauthorized")
        # Whoever is, is told when and from where it was asked, and where they are themselves.
        shown = admin.post(LOOK, json={"id": theirs.id}).json()
        assert (shown["address"], shown["browser"]) == ("203.0.113.9", "127.0.0.1")
        # No code, no sign-in: and with the code sent beside the link, not before the person has said the program is theirs.
        assert refused(yes(admin, theirs, mine=False)) == (422, "invalid")
        assert refused(yes(admin, theirs, code="")) == (401, "bad_code")
        assert theirs.poll().json()["state"] == "waiting"
        # Another site cannot send the yes either: no header of the page's, or an origin that is not the wall's.
        said = {"id": theirs.id, "yes": True, "code": theirs.code, "account": me(admin), "mine": True}
        assert refused(admin.post(ANSWER, json=said, headers={**AT_HOME, "X-QKVM": "0"})) == (403, "forbidden")
        assert refused(admin.post(ANSWER, json=said, headers={"Origin": "https://elsewhere.example"})) == (403, "forbidden")
        assert refused(admin.post(ANSWER, json=said, headers={**AT_HOME, "Sec-Fetch-Site": "cross-site"})) == (403, "forbidden")
        assert theirs.poll().json()["state"] == "waiting"


def test_no_other_site_has_a_browser_begin_or_fetch_one(tmp_path: Path) -> None:
    # The program's two requests are nobody's, signed in or not, and held to what every change is held to.
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        for path, body in ((BEGIN, {"challenge": "x" * 43, "wall": HERE}), (POLL, {"id": program.id, "verifier": program.verifier})):
            for headers in ({"X-QKVM": ""}, {"Origin": "https://elsewhere.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
                assert refused(program.client.post(path, json=body, headers=headers)) == (403, "forbidden"), (path, headers)


def test_the_cookie_is_for_https_alone_there_and_nothing_secret_is_in_any_log(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52045)
        aged(admin, me(his), 3600)
        program = Program(admin, "127.0.0.1", 52046, headers={"X-Forwarded-For": "192.0.2.9", "X-Forwarded-Proto": "https"}, at="https://kvm.example.org").begin()
        assert program.client.post(POLL, json={"id": program.id, "verifier": "bad verifier with blanks " * 2}).status_code == 422
        assert yes(his, program, other_address=True, password=OTHER).status_code == 200
        handed = program.poll()
        cookie = handed.headers["set-cookie"]
        assert "secure" in cookie.lower() and "samesite=strict" in cookie.lower() and handed.headers["cache-control"] == "no-store"
        admin.core.audit.flush()  # type: ignore[attr-defined]
        said = caplog.text + (tmp_path / "audit.log").read_text(encoding="utf-8")
        for secret in (program.id, program.code, program.verifier, program.challenge, OTHER, cookie.split("=", 1)[1].split(";", 1)[0]):
            assert secret not in said


SHARED = {
    "one gateway for everybody": ("172.17.0.1", {}, {}),  # (ports published by Docker Desktop: everybody arrives from it)
    "a proxy on the wall's computer that says nothing": ("127.0.0.1", {}, {}),
    "two proxies, the nearer believed": ("127.0.0.1", {"X-Forwarded-For": "192.0.2.44, 10.0.0.5"}, {"X-Forwarded-For": "203.0.113.9, 10.0.0.5"}),
    "a proxy nobody named": ("192.0.2.80", {}, {"X-Forwarded-For": "203.0.113.9"}),
}


@pytest.mark.parametrize("how", list(SHARED))
def test_one_address_for_everybody_makes_nobodys_program_ones_own(how: str, tmp_path: Path) -> None:
    # Where many people arrive from one address, a stranger's request comes from the browser's own. It was taken for one of this
    # computer's, and the word that the program is one's own was not asked for (review M2): it always is.
    shared, his_headers, their_headers = SHARED[how]
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = stranger(admin, 52050, shared)
        his.headers.update(his_headers)
        assert his.post("/api/v1/login", json={"name": "victor", "password": OTHER}).status_code == 200
        theirs = Program(admin, shared, 52051, headers=their_headers).begin()
        shown = his.post(LOOK, json={"id": theirs.id}).json()
        assert shown["address"] == shown["browser"] == ("10.0.0.5" if his_headers else shared)  # (the two addresses, and no word of whose they are)
        for unsaid in ({"mine": False}, {"mine": None}):
            assert refused(yes(his, theirs, **unsaid)) == (422, "invalid")
        assert theirs.poll().json()["state"] == "waiting"


def test_two_computers_of_one_ipv6_network_are_shown_as_two(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = stranger(admin, 52052, "2001:db8:0:1::a")
        assert his.post("/api/v1/login", json={"name": "victor", "password": OTHER}).status_code == 200
        shown = his.post(LOOK, json={"id": Program(admin, "2001:db8:0:1:dead:beef:0:1", 52053).begin().id}).json()
        assert (shown["address"], shown["browser"]) == ("2001:db8:0:1:dead:beef:0:1", "2001:db8:0:1::a")


def test_the_asker_does_not_choose_what_is_said_of_it(tmp_path: Path) -> None:
    # A header beside the beginning had the page say "reached through a proxy, so it cannot tell" of an asker that had come
    # directly, in place of the address it had come from (review L1).
    with wall(tmp_path) as admin:
        plain = admin.post(LOOK, json={"id": Program(admin, "203.0.113.9", 52054).begin().id}).json()
        for header in ("X-Forwarded-For", "X-Real-IP", "Forwarded"):
            shown = admin.post(LOOK, json={"id": Program(admin, "203.0.113.9", 52055, headers={header: "x"}).begin().id}).json()
            assert {**shown, "asked": 0, "left": 0} == {**plain, "asked": 0, "left": 0}, header
        assert set(plain) == {"asked", "address", "browser", "wall", "other_address", "password", "left", "account"} and (plain["address"], plain["browser"]) == ("203.0.113.9", "127.0.0.1")


def test_whoever_has_the_id_and_not_the_verifier_is_told_nothing_and_takes_nothing(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        assert yes(admin, program).status_code == 200
        thief = Program(admin, "203.0.113.9", 52060)
        unknown = thief.client.post(POLL, json={"id": secrets.token_urlsafe(32), "verifier": thief.verifier})
        for _ in range(8):
            stolen = thief.client.post(POLL, json={"id": program.id, "verifier": thief.verifier})
            assert refused(stolen) == (404, "not_found") and stolen.json() == unknown.json() and "set-cookie" not in stolen.headers
        # Nor by the challenge itself, which crossed the network at the beginning, as the verifier it is not.
        assert refused(thief.client.post(POLL, json={"id": program.id, "verifier": program.challenge})) == (404, "not_found")
        # Written down once, however often; nobody is locked out by it; and the one it was begun by is handed what is its own.
        [said] = [entry for entry in entries(admin, "login_failed") if entry.get("why") == "verifier"]
        assert (said["ip"], said["asked_from"], said["user"] if "user" in said else "") == ("203.0.113.9", DESK, "")
        assert refused(thief.client.post("/api/v1/login", json={"name": "admin", "password": "a guess"})) == (401, "bad_password")
        assert program.signed_in()["user"]["name"] == "admin"


def at_once(*asks: Callable[[], httpx.Response]) -> list[httpx.Response]:
    """Asked at the same time, each from a thread of its own; their answers, in that order."""
    ready, got = threading.Barrier(len(asks)), [None] * len(asks)

    def ask(place: int) -> None:
        ready.wait()
        got[place] = asks[place]()  # type: ignore[call-overload]

    threads = [threading.Thread(target=ask, args=(place,)) for place in range(len(asks))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert all(each is not None for each in got)
    return got  # type: ignore[return-value]


def test_of_two_who_say_yes_at_once_one_is_first(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52070)
        ids = {"admin": me(admin), "victor": me(his)}
        for number in range(12):
            program = Program(admin, port=52071 + number).begin()
            said = {"id": program.id, "yes": True, "code": program.code, "mine": True}
            both = at_once(
                lambda said=said: admin.post(ANSWER, json={**said, "account": ids["admin"]}, headers=AT_HOME),  # type: ignore[misc]
                lambda said=said: his.post(ANSWER, json={**said, "account": ids["victor"]}, headers=AT_HOME),  # type: ignore[misc]
            )
            assert sorted(reply.status_code for reply in both) == [200, 404], [reply.text for reply in both]
            first = "admin" if both[0].status_code == 200 else "victor"
            assert program.signed_in()["user"]["name"] == first  # the one who was told yes, and nobody else


def test_answered_and_asked_for_at_once_there_is_one_sign_in(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        who = me(admin)
        for number in range(15):
            program = Program(admin, port=52420 + number).begin()
            twin = stranger(admin, 52440 + number, DESK)
            said = {"id": program.id, "yes": True, "code": program.code, "account": who, "mine": True}
            asked = {"id": program.id, "verifier": program.verifier}
            answered, *polls = at_once(
                lambda said=said: admin.post(ANSWER, json=said, headers=AT_HOME),  # type: ignore[misc]
                program.poll,
                lambda twin=twin, asked=asked: twin.post(POLL, json=asked),  # type: ignore[misc]
            )
            assert answered.status_code == 200, answered.text
            assert sum("set-cookie" in reply.headers for reply in (*polls, program.poll())) == 1


def test_of_two_polls_at_once_one_is_handed_the_sign_in(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        for number in range(12):
            program = Program(admin, port=52090 + number).begin()
            twin = stranger(admin, 52110 + number, DESK)
            assert yes(admin, program).status_code == 200
            asked = {"id": program.id, "verifier": program.verifier}
            both = at_once(program.poll, lambda twin=twin, asked=asked: twin.post(POLL, json=asked))  # type: ignore[misc]
            assert sorted(reply.status_code for reply in both) == [200, 404], [reply.text for reply in both]
            assert sum("set-cookie" in reply.headers for reply in both) == 1


ENDED: dict[str, Callable[[TestClient, TestClient, str], httpx.Response]] = {
    "the account removed": lambda admin, his, who: admin.delete(f"/api/v1/users/{who}"),
    "the account suspended": lambda admin, his, who: admin.put(f"/api/v1/users/{who}", json={"name": "victor", "role": "operator", "suspended": True}),
    "given another password by an admin": lambda admin, his, who: admin.put(f"/api/v1/users/{who}", json={"name": "victor", "role": "operator", "password": PASSWORD}),
    "signed out everywhere by an admin": lambda admin, his, who: admin.post(f"/api/v1/users/{who}/logout"),
    "his password changed in that very browser": lambda admin, his, who: his.post("/api/v1/password", json={"current": OTHER, "new": PASSWORD}),
    "signed out in the browser": lambda admin, his, who: his.post("/api/v1/logout", json={}),
    "his other sign-ins ended from that very browser": lambda admin, his, who: his.post("/api/v1/logout", json={"scope": "others"}),
}


@pytest.mark.parametrize("ended", list(ENDED))
def test_nothing_is_handed_out_for_a_sign_in_that_has_ended_since_the_yes(ended: str, tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        who = account(admin, "victor", "operator")
        his = browser(admin, "victor", port=52130)
        program = Program(admin).begin()
        assert yes(his, program).status_code == 200
        done = ENDED[ended](admin, his, who)
        assert done.status_code == 200, done.text
        reply = program.poll()
        assert refused(reply) == (403, "stopped") and "set-cookie" not in reply.headers
        assert refused(program.poll()) == (403, "stopped")  # nor later, whatever becomes of the account
        assert program.client.get("/api/v1/wall").status_code == 401
        [said] = [entry for entry in entries(admin, "login_failed") if entry.get("handoff")]
        assert said["why"] == "stopped" and said["ip"] == DESK and not [entry for entry in entries(admin, "login") if entry.get("handoff")]


def test_a_yes_holds_where_another_accounts_sign_ins_ended_since_or_its_own_before(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        who, other = account(admin, "victor", "operator"), account(admin, "wanda", "operator")
        assert admin.post(f"/api/v1/users/{who}/logout").status_code == 200  # his own, before the yes
        his = browser(admin, "victor", port=52130)
        program = Program(admin).begin()
        assert yes(his, program).status_code == 200
        assert admin.post(f"/api/v1/users/{other}/logout").status_code == 200
        assert program.signed_in()["user"]["name"] == "victor"


def test_that_sign_ins_ended_is_forgotten_only_once_no_yes_can_wait_any_more(monkeypatch: pytest.MonkeyPatch) -> None:
    # (The review of 0.5.0: one entry for each account ever signed out everywhere was kept for as long as the wall ran.)
    clock = [1000.0]
    monkeypatch.setattr(security.time, "monotonic", lambda: clock[0])
    waits = handoff.CODE_FOR + handoff.HANDED_WITHIN  # how old a yes can be when what it gave is asked for
    sessions = security.Sessions()
    before = sessions.ends
    sessions.drop_user("victor")
    after = sessions.ends
    for number in range(500):
        clock[0] += waits / 500
        sessions.drop_user(f"another {number}")
    assert sessions.ended_since("victor", before) and not sessions.ended_since("victor", after)
    assert not sessions.ended_since("wanda", before)
    sessions.drop_user("victor")  # once more: this one counts, for what was granted between the two
    assert sessions.ended_since("victor", after) and len(sessions._ended) == 501
    clock[0] += security.ENDED_KEPT + 1
    granted = sessions.ends
    sessions.drop_user("wanda")
    assert list(sessions._ended) == ["wanda"] and sessions.ended_since("wanda", granted)
    assert not sessions.ended_since("victor", granted)  # (what was forgotten turns away nobody who is let in later)


@pytest.mark.parametrize("change", ["who gets what", "signed out by an admin", "switched off", "suspended"])
def test_nothing_is_handed_out_for_a_provider_sign_in_that_has_ended_since_the_yes(change: str, tmp_path: Path, idp: FakeIdp) -> None:
    with wall(tmp_path) as admin:
        set_up(admin)
        hers = stranger(admin)
        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        program = Program(admin).begin()
        assert yes(hers, program).status_code == 200
        if change == "who gets what":
            set_up(admin, client_secret="", roles=[{"group": "wall-ops", "role": "viewer"}])
        elif change == "signed out by an admin":
            assert admin.post("/api/v1/oidc/logout").status_code == 200
        elif change == "switched off":
            set_up(admin, client_secret="", enabled=False)
        else:
            who = me(hers)
            assert admin.put(f"/api/v1/users/{who}", json={"name": "olga@example.org", "role": "operator", "suspended": True}).status_code == 200
        assert refused(program.poll()) == (403, "stopped")


@pytest.mark.parametrize("over", ["thirty days old", "not used for half a day"])
def test_nothing_is_handed_out_for_a_sign_in_that_has_run_out_since_the_yes(over: str, tmp_path: Path) -> None:
    # It is still there, as nobody has asked with it since: what it has run out by is looked at when the program comes.
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52135)
        program = Program(admin).begin()
        assert yes(his, program).status_code == 200
        [session] = [each for each in admin.core.sessions._sessions.values() if each.user == saved(admin, "victor").id]  # type: ignore[attr-defined]
        if over == "thirty days old":
            session.since -= 30 * 86400
        else:
            session.seen -= 12 * 3600 + 1
        reply = program.poll()
        assert refused(reply) == (403, "stopped") and "set-cookie" not in reply.headers


def test_a_wall_that_locked_itself_takes_no_answer(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        admin.core.vault.lock()  # type: ignore[attr-defined]
        assert refused(admin.post(LOOK, json={"id": program.id}, headers=AT_HOME)) == (503, "locked")
        assert refused(yes(admin, program)) == (503, "locked")
        assert refused(admin.post(ANSWER, json={"id": program.id, "yes": False}, headers=AT_HOME)) == (503, "locked")


def saved(admin: TestClient, name: str) -> Any:
    return next(user for user in admin.core.store.users if user.name == name)  # type: ignore[attr-defined]


STANDS: dict[str, Callable[[TestClient], None]] = {
    "suspended": lambda admin: setattr(saved(admin, "olga@example.org"), "suspended", True),
    "gone": lambda admin: admin.core.store.users.remove(saved(admin, "olga@example.org")),  # type: ignore[attr-defined]
    "its second step switched on": lambda admin: setattr(saved(admin, "olga@example.org"), "totp_changes", 7),
    "what the provider's groups give": lambda admin: admin.core.store.oidc.roles.clear(),  # type: ignore[attr-defined]
    "the provider off": lambda admin: setattr(admin.core.store.oidc, "enabled", False),  # type: ignore[attr-defined]
}


@pytest.mark.parametrize("what", list(STANDS))
def test_what_is_handed_out_is_held_to_what_is_saved_and_not_only_to_what_was_ended(what: str, tmp_path: Path, idp: FakeIdp) -> None:
    # Each of these ends an account's sign-ins as it is done on the page, which alone would do (above). Changed here behind
    # the page's back, with every sign-in left: what is saved decides by itself as well.
    with wall(tmp_path) as admin:
        set_up(admin)
        hers = stranger(admin)
        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        program = Program(admin).begin()
        assert yes(hers, program).status_code == 200
        STANDS[what](admin)
        assert refused(program.poll()) == (403, "stopped")


def test_the_role_is_the_accounts_when_the_program_comes(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        who = account(admin, "victor", "admin")
        his = browser(admin, "victor", port=52140)
        program = Program(admin).begin()
        assert yes(his, program).status_code == 200
        assert admin.put(f"/api/v1/users/{who}", json={"name": "victor", "role": "viewer"}).status_code == 200
        reply = program.poll()
        assert reply.status_code == 403 or reply.json()["user"]["role"] == "viewer"
        assert program.client.get("/api/v1/users").status_code in (401, 403)


def aged(admin: TestClient, user: str, seconds: float) -> None:
    """Every sign-in of this account was made so many seconds earlier than it was."""
    for session in admin.core.sessions._sessions.values():  # type: ignore[attr-defined]
        if session.user == user:
            session.since -= seconds


def test_a_sign_in_never_outlasts_the_one_it_was_handed_on_from(tmp_path: Path, idp: FakeIdp) -> None:
    # The role was read from the groups when she signed in at the provider. Handed on with eight hours of its own, and on again from
    # there, a sign-in never ended, and somebody taken out of the group kept its role for good.
    with wall(tmp_path) as admin:
        set_up(admin)
        hers = stranger(admin)
        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        olga = me(hers)
        aged(admin, olga, 7 * 3600)
        first = Program(admin).begin()
        assert yes(hers, first).status_code == 200
        assert 3500 < first.signed_in()["lasts"] <= 3600
        aged(admin, olga, 1800)
        second = Program(admin, port=52151).begin()
        assert yes(first.client, second).status_code == 200  # (the program's own sign-in says yes to another: no longer for that)
        assert 1700 < second.signed_in()["lasts"] <= 1800
        assert second.client.get("/api/v1/wall").status_code == 200
        aged(admin, olga, 1801)
        assert [each.get("/api/v1/wall").status_code for each in (hers, first.client, second.client)] == [401, 401, 401]

        # A password's sign-in as well: 30 days from when it was typed, however often it is handed on.
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52152)
        aged(admin, me(his), 29 * 86400)
        third = Program(admin, port=52153).begin()
        assert yes(his, third, password=OTHER).status_code == 200
        assert 86000 < third.signed_in()["lasts"] <= 86400


def asks_for_the_password(person: TestClient, program: Program) -> bool:
    """Whether the page asks this person for their password beside the code."""
    return person.post(LOOK, json={"id": program.id}, headers=AT_HOME).json()["password"] is True


def test_a_browser_signed_in_a_while_ago_types_the_password_again(tmp_path: Path) -> None:
    # A minute at an open browser was a program signed in for thirty days, which the person's own signing out does not end (review M4).
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52154)
        first = Program(admin).begin()
        aged(admin, me(his), 590)
        assert not asks_for_the_password(his, first) and yes(his, first).status_code == 200  # (typed a moment ago)

        program = Program(admin, port=52155).begin()
        aged(admin, me(his), 11)
        assert asks_for_the_password(his, program)
        for unsaid in ({}, {"password": ""}):
            assert refused(yes(his, program, **unsaid)) == (422, "password_needed")
        # A wrong one is a wrong password, as everywhere it is asked for: counted, and the address locked out by the fifth. The
        # request is not over by it, and the ones that were not typed were not counted.
        for number in range(5):
            assert refused(yes(his, program, password=f"a guess {number}")) == (401, "bad_password")
        assert refused(yes(his, program, password=OTHER)) == (429, "rate_limited")
        admin.core.limiter.reset("127.0.0.1", "")  # type: ignore[attr-defined]
        assert program.poll().json()["state"] == "waiting"
        # Nor does the password stand for the code, or for the person's word.
        assert refused(yes(his, program, password=OTHER, code=another_code(program.code))) == (401, "bad_code")
        assert refused(yes(his, program, password=OTHER, mine=False)) == (422, "invalid")
        assert yes(his, program, password=OTHER).status_code == 200 and program.signed_in()["user"]["name"] == "victor"
        # A no needs none.
        assert his.post(ANSWER, json={"id": Program(admin, port=52156).begin().id, "yes": False}, headers=AT_HOME).status_code == 200
        log = (tmp_path / "audit.log").read_text(encoding="utf-8")
        assert OTHER not in log and "a guess" not in log


def test_a_sign_in_that_was_handed_on_never_counts_as_a_password_just_typed(tmp_path: Path) -> None:
    # It is new, and nobody typed a password for it: one program would have let in the next for as long as it liked.
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52157)
        first, second = Program(admin).begin(), Program(admin, port=52158).begin()
        assert yes(his, first).status_code == 200
        first.signed_in()
        assert asks_for_the_password(first.client, second) and refused(yes(first.client, second)) == (422, "password_needed")
        assert yes(first.client, second, password=OTHER).status_code == 200


def test_a_providers_account_has_no_password_to_type(tmp_path: Path, idp: FakeIdp) -> None:
    with wall(tmp_path) as admin:
        set_up(admin)
        hers = stranger(admin)
        assert refused_as(signed_in_by(hers, idp, "olga")) == ""
        aged(admin, me(hers), 7 * 3600)
        program = Program(admin).begin()
        assert not asks_for_the_password(hers, program) and yes(hers, program).status_code == 200


MEANWHILE: dict[str, tuple[Callable[[TestClient, TestClient, Program], Any], tuple[int, str]]] = {
    "signed out everywhere": (lambda admin, his, program: admin.post(f"/api/v1/users/{saved(admin, 'victor').id}/logout"), (401, "unauthorized")),
    "signed out in another tab": (lambda admin, his, program: his.post("/api/v1/logout", json={}), (401, "unauthorized")),
    "given another password": (lambda admin, his, program: setattr(saved(admin, "victor"), "auth", dict(saved(admin, "victor").auth)), (409, "changed")),
    "turned away in another tab": (lambda admin, his, program: his.post(ANSWER, json={"id": program.id, "yes": False}, headers=AT_HOME), (404, "not_found")),
    "let in by somebody else": (lambda admin, his, program: yes(admin, program), (404, "not_found")),
    "the wall locked": (lambda admin, his, program: admin.core.vault.lock(), (503, "locked")),  # type: ignore[attr-defined]
    "as many answered as one may": (lambda admin, his, program: [admin.core.handoffs.answered(saved(admin, "victor").id) for _ in range(20)], (429, "busy")),  # type: ignore[attr-defined]
}


@pytest.mark.parametrize("what", list(MEANWHILE))
def test_what_changes_while_the_password_is_checked_counts(what: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The check takes half a second, beside everything else: all that was asked before it is asked again after it.
    change, answer = MEANWHILE[what]
    checking, go_on, kept = threading.Event(), threading.Event(), vault.Vault.open

    def slow(record: dict[str, Any], password: str) -> Any:
        checking.set()
        assert go_on.wait(20)
        return kept(record, password)

    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52159)
        aged(admin, me(his), 3600)
        program = Program(admin).begin()
        said = {"id": program.id, "yes": True, "code": program.code, "account": me(his), "mine": True, "password": OTHER}
        monkeypatch.setattr(vault.Vault, "open", staticmethod(slow))
        got: list[httpx.Response] = []
        asks = threading.Thread(target=lambda: got.append(his.post(ANSWER, json=said, headers=AT_HOME)))
        asks.start()
        try:
            assert checking.wait(20)
            change(admin, his, program)
        finally:
            go_on.set()
            asks.join(30)
        assert refused(got[0]) == answer
        admin.core.audit.flush()  # type: ignore[attr-defined]
        written = [json.loads(line) for line in (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()]
        assert not [entry for entry in written if entry["event"] == "handoff_approved" and entry["user"] == "victor"]


def test_a_sign_in_handed_over_does_not_outlast_a_restart(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        kept = stranger(admin, 52160)
        assert kept.post("/api/v1/login", json={"password": PASSWORD, "remember": True}).status_code == 200
        program, waiting = Program(admin).begin(), Program(admin, port=52161).begin()
        assert yes(kept, program).status_code == 200
        assert 30 * 86400 - 60 < program.signed_in()["lasts"] <= 30 * 86400
        cookies = dict(kept.cookies), dict(program.client.cookies)
    with wall(tmp_path, sign_in=False) as again:
        for held, status in zip(cookies, (200, 401), strict=True):
            client = stranger(again, 52162)
            client.cookies.update(held)
            assert client.get("/api/v1/wall").status_code == status
        # What was waiting is not known to the wall that came up: its code, typed late, signs nobody in.
        waiting.client = stranger(again, 52163)
        assert refused(waiting.poll()) == (404, "not_found")


def test_a_locked_wall_signs_no_program_in(tmp_path: Path) -> None:
    with wall(tmp_path, locked_start=True) as admin:
        pass
    with wall(tmp_path, locked_start=True, sign_in=False) as admin:
        assert admin.get("/api/v1/session").json()["handoff"] is False
        assert refused(Program(admin).client.post(BEGIN, json={"challenge": "x" * 43, "wall": HERE})) == (503, "locked")
        assert admin.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        waiting, approved = Program(admin, port=52170).begin(), Program(admin, port=52171).begin()
        assert yes(admin, approved).status_code == 200
        assert admin.post("/api/v1/logout", json={}).status_code == 200  # the last one signed out: the wall locks itself
        assert not admin.core.vault.unlocked  # type: ignore[attr-defined]
        for program in (waiting, approved):
            assert refused(program.poll()) == (503, "locked") and refused(program.poll()) == (404, "not_found")
            assert program.client.get("/api/v1/wall").status_code == 401
        assert not admin.core.vault.unlocked  # type: ignore[attr-defined]


def test_who_cannot_say_yes(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        program = Program(admin).begin()
        said = {"id": program.id, "yes": True, "code": program.code, "mine": True}
        # A script's token: no person, whatever its role.
        made = admin.post("/api/v1/tokens", json={"name": "nightly", "role": "operator", "kind": "api"}).json()
        script = stranger(admin, 52180)
        script.headers["Authorization"] = f"Bearer {made['token']}"
        assert script.get("/api/v1/wall").status_code == 200
        # A wall screen's link: a browser signed in as nobody.
        shown = admin.post("/api/v1/tokens", json={"name": "lobby", "role": "viewer", "kind": "display"}).json()
        screen = stranger(admin, 52181)
        assert screen.post("/api/v1/display", json={"key": shown["token"]}).status_code == 200
        for path, body in ((LOOK, {"id": program.id}), (ANSWER, said), (ANSWER, {"id": program.id, "yes": False})):
            for client in (script, screen):
                assert refused(client.post(path, json=body)) == (403, "not_allowed")
        # An account that has to set its second step up first.
        his = browser(admin, "victor", port=52182)
        admin.core.store.server.require_totp = "viewer"  # type: ignore[attr-defined]
        for path, body in ((LOOK, {"id": program.id}), (ANSWER, {**said, "account": me(his)})):
            assert refused(his.post(path, json=body)) == (403, "totp_required")
        admin.core.store.server.require_totp = ""  # type: ignore[attr-defined]
        assert program.poll().json()["state"] == "waiting"
        assert yes(his, program).status_code == 200  # (a viewer says yes for themselves as anybody does)
        assert program.signed_in()["user"]["role"] == "viewer"


def test_a_sign_in_by_the_identity_proxy_is_not_handed_on(tmp_path: Path) -> None:
    # It holds while the proxy names that person on each request. The program's requests need not come by the proxy at all.
    with wall(tmp_path, trusted_proxies=["192.0.2.200"], sso_header="Remote-User") as admin:
        account(admin, "victor", "viewer")
        behind = stranger(admin, 52190, "192.0.2.200")
        behind.headers["Remote-User"] = "victor"
        assert behind.get("/api/v1/session").json()["authenticated"] is True
        program = Program(admin).begin()
        assert refused(behind.post(LOOK, json={"id": program.id})) == (409, "not_offered")
        assert refused(yes(behind, program)) == (409, "not_offered")
        assert program.poll().json()["state"] == "waiting"


def test_the_page_says_yes_for_the_account_it_showed(tmp_path: Path) -> None:
    # Signed in as somebody else in another tab since: the program would have been signed in as an admin where the page said viewer.
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52200)
        program = Program(admin).begin()
        shown = his.post(LOOK, json={"id": program.id}).json()["account"]["id"]
        assert his.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200
        assert refused(yes(his, program, account=shown)) == (409, "changed") and refused(yes(his, program, account="")) == (409, "changed")
        assert program.poll().json()["state"] == "waiting"


# --- a machine between the program and the wall, which plays the wall -------------------------------------------------------
#
# The program is connected to it, by a name mistyped or a certificate clicked away. It begins a request of its own at the
# person's real wall and gives the program that one's id; the person's browser ends up on the real wall's page, where they are
# signed in. Where the wall made the code, it had only to pass that on, and was handed the session (review M1).

BETWEEN = "https://wa11.example"  # where that machine is, and what the person's program takes for the wall


def between(admin: TestClient, program: Program, **changed: str) -> Program:
    """The program's beginning, passed on to the wall with this changed; and the first poll, with the verifier it learned by that."""
    itself = Program(admin, "203.0.113.9", 52300, at=BETWEEN)
    itself.verifier, itself.challenge = program.verifier, program.challenge
    itself.begun = itself.client.post(BEGIN, json={"challenge": program.challenge, "wall": program.at, **changed}).json()
    program.begun = dict(itself.begun)
    assert itself.poll().json()["state"] == "waiting"
    return itself


def test_a_machine_between_that_passes_the_address_on_is_named_on_the_page(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin, at=BETWEEN)
        itself = between(admin, program)
        shown = admin.post(LOOK, json={"id": program.id}, headers=AT_HOME).json()
        assert (shown["wall"], shown["other_address"]) == (BETWEEN, True)
        # The code is right, and is not enough: the person has to say that they know this other address.
        reply = yes(admin, program)
        assert refused(reply) == (409, "other_address") and BETWEEN in reply.json()["message"]
        for unsaid in ({"other_address": False}, {"other_address": None}):
            assert yes(admin, program, **unsaid).status_code in (409, 422)
        assert itself.poll().json()["state"] == "waiting" and not entries(admin, "login_failed")  # (nor a wrong code)
        # With that said it is taken: a wall can have two addresses, and both sides mean the same request.
        assert yes(admin, program, other_address=True).status_code == 200
        assert entries(admin, "handoff_approved")[0]["wall"] == BETWEEN


def test_a_machine_between_that_names_the_real_wall_gets_another_code_than_the_program_shows(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin, at=BETWEEN)
        itself = between(admin, program, wall=HERE)
        assert admin.post(LOOK, json={"id": program.id}, headers=AT_HOME).json()["other_address"] is False  # (nothing to see on the page)
        assert refused(yes(admin, program)) == (401, "bad_code")
        assert itself.poll().json()["state"] == "waiting" and itself.client.get("/api/v1/wall").status_code == 401


@pytest.mark.parametrize("named", [HERE, BETWEEN])
def test_a_machine_between_that_begins_for_itself_gets_another_code_than_the_program_shows(named: str, tmp_path: Path) -> None:
    # With a verifier of its own, and the real wall's address or its own: not even a person who says that they know it lets it in.
    with wall(tmp_path) as admin:
        itself = Program(admin, "203.0.113.9", 52301, at=named).begin()
        program = Program(admin, at=BETWEEN)
        program.begun = dict(itself.begun)
        assert refused(yes(admin, program, other_address=True)) == (401, "bad_code")
        # Nor does it help that it has learned the program's verifier since: the wall holds it to the one it began with.
        assert refused(itself.poll(program.verifier)) == (404, "not_found") and refused(yes(admin, program, other_address=True)) == (401, "bad_code")
        assert itself.poll().json()["state"] == "waiting"


def test_a_yes_before_the_program_has_reported_counts_as_nothing(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin)
        program.begun = program.client.post(BEGIN, json={"challenge": program.challenge, "wall": HERE}).json()
        assert admin.post(LOOK, json={"id": program.id}, headers=AT_HOME).status_code == 200  # (the page may be there first)
        for code in (program.code, "BBBB-BBBB", "") * 3:
            assert refused(yes(admin, program, code=code)) == (409, "not_yet")
        # Somebody who has the id and not the verifier does not bring it about that there is a code.
        assert refused(program.poll("w" * 43)) == (404, "not_found") and refused(yes(admin, program)) == (409, "not_yet")
        assert not [entry for entry in entries(admin, "login_failed") if entry.get("step")]
        assert program.poll().json()["state"] == "waiting"
        assert yes(admin, program).status_code == 200 and program.signed_in()["user"]["name"] == "admin"


@pytest.mark.parametrize("origin", [None, "http://testserver:80", "https://testserver", "null"])
def test_only_the_address_the_browser_itself_names_is_the_pages_own(origin: str | None, tmp_path: Path) -> None:
    # Not the Host header's, which has no scheme, and not one put into one shape first.
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        named = {} if origin is None else {"Origin": origin}
        looked = admin.post(LOOK, json={"id": program.id}, headers=named)
        assert looked.status_code == 403 or looked.json()["other_address"] is True
        said = {"id": program.id, "yes": True, "code": program.code, "account": me(admin), "mine": True}
        assert admin.post(ANSWER, json=said, headers=named).status_code in (403, 409)
        assert program.poll().json()["state"] == "waiting"


# --- what somebody who is not signed in can do to the wall -----------------------------------------------------------------


def test_nobody_fills_the_wall_with_requests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, later: Callable[[float], None]) -> None:
    assert (handoff.MOST, handoff.MOST_OF_ONE) == (1000, 20)
    monkeypatch.setattr(handoff, "MOST", 50)
    with wall(tmp_path) as admin:
        first = Program(admin, "203.0.113.1", 52210).begin()
        for _ in range(19):
            Program(admin, "203.0.113.1", 52210).begin()
        full = first.client.post(BEGIN, json={"challenge": first.challenge, "wall": HERE})
        assert refused(full) == (429, "busy") and full.headers["retry-after"] == "60"
        assert first.poll().status_code == 200  # the oldest is not pushed out by the newest
        # An IPv6 network is one address: whoever has one has all of it.
        for number in range(20):
            Program(admin, f"2001:db8:0:1::{number + 1:x}", 52211).begin()
        assert refused(Program(admin, "2001:db8:0:1:ffff::1", 52211).client.post(BEGIN, json={"challenge": first.challenge, "wall": HERE})) == (429, "busy")
        for number in range(10):
            Program(admin, f"198.51.100.{number + 1}", 52212).begin()
        assert refused(Program(admin, "198.51.100.200", 52212).client.post(BEGIN, json={"challenge": first.challenge, "wall": HERE})) == (429, "busy")
        assert len(admin.core.handoffs) == 50  # type: ignore[attr-defined]
        later(300)
        assert len(admin.core.handoffs) == 0  # type: ignore[attr-defined]
        first.begin()


def test_nobody_fills_the_activity_log_with_beginnings(tmp_path: Path, later: Callable[[float], None]) -> None:
    with wall(tmp_path) as admin:
        for number in range(30):
            Program(admin, f"203.0.113.{number + 1}", 52220).begin()
            Program(admin, f"203.0.113.{number + 1}", 52221).begin()
        said = entries(admin, "handoff_begun")
        assert len(said) == 10 and len({entry["ip"] for entry in said}) == 10  # ten in a minute, one of each address
        later(61)
        Program(admin, "198.51.100.1", 52222).begin()
        assert sum(entry.get("unsaid", 0) for entry in entries(admin, "handoff_begun")) == 50  # and how many more there were


def test_nobody_fills_the_activity_log_with_polls_that_fail(tmp_path: Path, later: Callable[[float], None]) -> None:
    # Begun, and asked for with another verifier: an entry for each request, by anybody, and no address locked out for it (review L2).
    with wall(tmp_path) as admin:
        for number in range(30):
            for twice in range(2):
                program = Program(admin, f"203.0.113.{number + 1}", 52240 + twice).begin()
                for _ in range(3):
                    assert refused(program.poll("w" * 43)) == (404, "not_found")
        said = [entry for entry in entries(admin, "login_failed") if entry.get("why") == "verifier"]
        assert len(said) == 10 and len({entry["ip"] for entry in said}) == 10  # ten in a minute, one of each address
        assert len(entries(admin, "handoff_begun")) == 10  # (each kind has an allowance of its own)
        later(61)
        assert refused(Program(admin, "198.51.100.1", 52242).begin().poll("w" * 43)) == (404, "not_found")
        failed = [entry for entry in entries(admin, "login_failed") if entry.get("why") == "verifier"]
        assert len(failed) == 11 and sum(entry.get("unsaid", 0) for entry in failed) == 50  # a request counts once, however often


def test_one_site_does_not_refuse_it_to_everybody(tmp_path: Path) -> None:
    # Fifty /64 of one IPv6 /56, as one home or one rented server has them, filled all the places there are (review L3).
    assert handoff.MOST_OF_A_SITE == 100
    with wall(tmp_path) as admin:
        taken = 0
        for network in range(8):
            caller = Program(admin, f"2001:db8:0:{network:x}::1", 52250)
            for _ in range(20):
                taken += caller.client.post(BEGIN, json={"challenge": caller.challenge, "wall": HERE}).status_code == 200
        assert taken == 100
        assert refused(caller.client.post(BEGIN, json={"challenge": caller.challenge, "wall": HERE})) == (429, "busy")
        Program(admin, "2001:db8:1::1", 52251).begin()  # (the next /48)
        Program(admin, "192.0.2.77", 52252).begin()


def test_that_the_places_are_full_is_in_the_activity_log_once_a_minute(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, later: Callable[[float], None]) -> None:
    # A program was told so, and nobody who looks after the wall could see why nobody was signed in this way (review L3).
    monkeypatch.setattr(handoff, "MOST", 30)
    with wall(tmp_path) as admin:
        for number in range(30):
            Program(admin, f"203.0.113.{number + 1}", 52260).begin()

        def turned_away() -> list[dict[str, Any]]:
            for number in range(15):
                caller = Program(admin, f"198.51.100.{number + 1}", 52261)
                assert refused(caller.client.post(BEGIN, json={"challenge": caller.challenge, "wall": HERE})) == (429, "busy")
            return [entry for entry in entries(admin, "handoff_begun") if entry.get("full")]

        assert [entry["ip"] for entry in turned_away()] == ["198.51.100.1"]
        later(61)
        assert [entry.get("unsaid", 0) for entry in turned_away()] == [14, 0]  # (the newest first, with how many were not said)


def test_one_account_does_not_push_what_others_did_out_of_the_activity_log(tmp_path: Path, later: Callable[[float], None]) -> None:
    # A viewer who began, said yes and fetched it in a loop wrote two entries a turn, with no password checked: the 50 MB a wall
    # keeps were gone in some seven minutes, and with them who had switched a server off (review M3).
    assert (handoff.MOST_ANSWERED, handoff.ANSWERED_WITHIN) == (20, 300)
    with wall(tmp_path) as admin:
        account(admin, "victor", "viewer")
        his = browser(admin, "victor", port=52230)
        turned, done = None, 0
        for number in range(300):
            program = Program(admin, "127.0.0.1", 52231).begin()
            said = yes(his, program) if number % 3 else his.post(ANSWER, json={"id": program.id, "yes": False}, headers=AT_HOME)
            if said.status_code == 429:
                turned = said
                break
            done += 1
            if number % 3:
                program.signed_in()
        assert turned is not None and done == 20
        assert refused(turned) == (429, "busy") and 290 <= int(turned.headers["retry-after"]) <= 300
        # The request is still there, a no is refused as a yes is, and nothing of it is written down or counted as a wrong code.
        lines = len(entries(admin, "handoff_approved")) + len(entries(admin, "handoff_denied"))
        for _ in range(8):
            assert refused(yes(his, program)) == (429, "busy") and refused(yes(his, program, code="BBBB-BBBB")) == (429, "busy")
            assert refused(his.post(ANSWER, json={"id": program.id, "yes": False}, headers=AT_HOME)) == (429, "busy")
        assert program.poll().json()["state"] == "waiting"
        assert len(entries(admin, "handoff_approved")) + len(entries(admin, "handoff_denied")) == lines == 20
        assert not entries(admin, "login_failed")
        # Counted by the account, and not by the sign-in; nobody else is held up by it; and it is over when the first is five minutes old.
        assert refused(yes(browser(admin, "victor", port=52233), program)) == (429, "busy")
        assert yes(admin, program).status_code == 200
        later(301)
        assert yes(his, Program(admin, "127.0.0.1", 52232).begin()).status_code == 200


def test_what_is_kept_of_a_request_hands_nobody_a_sign_in(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        assert yes(admin, program).status_code == 200
        kept = repr(vars(admin.core.handoffs))  # type: ignore[attr-defined]
        assert program.challenge in kept and program.verifier not in kept  # (it told the wall, which worked the code out and let go of it)
        assert (admin.cookies.get("qkvm_session") or "?") not in kept  # who said yes is kept by a hash, as sign-ins are


def test_a_program_that_asks_too_fast_is_told_to_wait_and_still_gets_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, later: Callable[[float], None]) -> None:
    assert TOO_SOON == 1.0
    monkeypatch.setattr(handoff, "TOO_SOON", 30.0)  # (by the clock moved here: a computer that stands still for a second is in time)
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        hasty = program.poll()
        assert refused(hasty) == (429, "rate_limited") and hasty.headers["retry-after"] == "3"
        assert yes(admin, program).status_code == 200
        later(18.0)
        assert refused(program.poll()) == (429, "rate_limited")
        later(18.0)  # (asked twice within the time: let through all the same once it is over)
        assert program.signed_in()["user"]["name"] == "admin"


def test_what_is_not_well_made_is_refused_and_said_without_repeating_it(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        program = Program(admin).begin()
        client = program.client
        for challenge in ("", "x" * 42, "x" * 44, "x" * 42 + "=", "x" * 42 + "+", "x" * 43 + "\n", None, 7, ["x" * 43]):
            assert refused(client.post(BEGIN, json={"challenge": challenge, "wall": HERE})) == (422, "invalid"), challenge
        for verifier in ("", "short", "v" * 129, "v" * 42 + " ", None):
            reply = client.post(POLL, json={"id": program.id, "verifier": verifier})
            assert refused(reply) == (422, "invalid") and (not verifier or verifier not in reply.text)
        for name in ("", "nobody", "\ud83d", "../../x", "x" * 43):
            sent = json.dumps({"id": name, "verifier": program.verifier}).encode()
            assert client.post(POLL, content=sent, headers={"Content-Type": "application/json"}).status_code in (404, 422)
            sent = json.dumps({"id": name, "yes": True, "code": "\ud83d", "account": me(admin)}).encode()
            assert admin.post(ANSWER, content=sent, headers={"Content-Type": "application/json"}).status_code in (404, 422)
        odd = json.dumps({"id": program.id, "yes": True, "code": "\ud83d", "account": me(admin), "mine": True}).encode()
        assert admin.post(ANSWER, content=odd, headers={**AT_HOME, "Content-Type": "application/json"}).status_code in (401, 422)
        assert program.poll().json()["state"] == "waiting"


def test_codes_are_all_different_and_of_every_letter() -> None:
    made = [handoff.code_of("v" * 43, secrets.token_urlsafe(32), HERE) for _ in range(2000)]
    assert len(set(made)) == len(made) and {letter for code in made for letter in code} == {*handoff.LETTERS, "-"}
    assert handoff.as_typed(" wdjb mjht ") == handoff.as_typed("WDJB-MJHT") == "WDJBMJHT"


@pytest.mark.parametrize(("at", "code"), [
    ("https://kvm.example.org", "RCKG-DCWS"),
    ("https://192.0.2.7:8787", "KSBM-PLPZ"),
    ("http://[2001:db8::7]:8787", "QQPL-QNRG"),
    ("https://[::ffff:c000:207]", "GLBW-MQVT"),  # (which Pythons print in two ways: worked out over what was sent, on each)
])  # fmt: skip
def test_the_code_is_what_every_program_works_out_too(at: str, code: str) -> None:
    # Written down with the contract: a program of another make holds itself to the same.
    key, verifier = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef-", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert handoff.code_of(verifier, key, at) == shown_code(verifier, key, at) == code


TAKEN = [
    "http://127.0.0.1:8787", "https://kvm.example.org", "https://kvm.example.org.", "https://xn--bcher-kva.example:8443", "http://my_nas-2:1", "https://192.0.2.7:65535",
    "http://[::1]:8787", "http://[::ffff:c000:207]:8787", "https://[2001:db8::7]", "https://kvm:80", "http://kvm:443", "https://" + "a" * 292,
]  # fmt: skip
NOT_TAKEN = [
    "", "kvm.example.org", "//kvm.example.org", "ftp://kvm.example.org", "HTTPS://kvm.example.org", "https://KVM.example.org", "https://", "https://kvm/",
    "https://kvm.example.org?x", "https://kvm.example.org#x", "https://olga@kvm.example.org", "https://kvm.example.org:", "https://kvm.example.org:443",
    "http://kvm.example.org:80", "https://kvm:0", "https://kvm:08787", "https://kvm:65536", "https://kvm:123456", "https://kvm.example.org\n", " https://kvm",
    "https://kvm example", "https://b\u00fccher.example", "https://kvm%2eexample", "https://[fe80::1%25eth0]", "https://[fe80::1%eth0]:8787", "https://[2001:DB8::7]",
    "https://[::ffff:192.0.2.7]", "https://[]", "https://[7]", "https://2001:db8::7", "https://[::1", "https://-kvm", "https://kvm:\u0668", "https://" + "a" * 293, None, 7, ["https://kvm"],
]  # fmt: skip


def test_the_address_the_program_is_connected_to_is_taken_byte_for_byte_or_not_at_all(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        for number, at in enumerate(TAKEN):
            program = Program(admin, f"192.0.2.{number + 1}", 52400, at=at).begin()
            shown = admin.post(LOOK, json={"id": program.id}, headers=AT_HOME).json()
            assert (shown["wall"], shown["other_address"]) == (at, True)
            assert yes(admin, program, other_address=True).status_code == 200, at  # (the same code on both sides)
        client = stranger(admin, 52401, "198.51.100.7")
        for at in NOT_TAKEN:
            reply = client.post(BEGIN, json={"challenge": "x" * 43, "wall": at})
            assert refused(reply) == (422, "invalid") and "kvm" not in reply.text, at
        assert refused(client.post(BEGIN, json={"challenge": "x" * 43})) == (422, "invalid")  # nor without one
        assert entries(admin, "handoff_begun")[0]["ip"] != "198.51.100.7"


def test_a_programs_two_requests_are_promised_and_the_pages_two_are_its_own() -> None:
    assert {promise.key("POST", BEGIN), promise.key("POST", POLL)} <= set(promise.requests())
    own = {promise.key(*entry.split(" ", 1)) for entry in promise.the_list()["own"]}
    assert {promise.key("POST", LOOK), promise.key("POST", ANSWER)} <= own
    assert BEGIN in server.PUBLIC and POLL in server.PUBLIC and LOOK not in server.PUBLIC and ANSWER not in server.PUBLIC
