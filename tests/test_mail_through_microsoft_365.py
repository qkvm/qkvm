"""Mail alerts through Microsoft 365 (m365.py), on a wall: an application's own sign-in, a mail sent from one mailbox, what is
kept and what is never shown, what is tried again, and the end of the client secret said in time. Against a stand-in on
loopback that behaves as Microsoft's pages say Entra and Graph do (fake_m365.py)."""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote

import pytest

from qkvm import alerts, destinations, egress, exchange, kvm, m365, server, store, update, vault
from tests.fake_kvm import FakeKvm
from tests.fake_m365 import (
    CHINA_GRAPH, CHINA_LOGIN, CLIENT, DOD_GRAPH, GCC_HIGH_GRAPH, GRAPH, LOGIN, MAILBOX, SECRET, TENANT, US_LOGIN, FakeM365, refused_mail, refused_token,
)  # fmt: skip
from tests.fake_alerts import Answer
from tests.settings_file import settings_text
from tests.stand_ins import STAND_INS
from tests.test_wall import PASSWORD, add, snap, wait_until, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "FRAME_MIN_AGE", 0)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(alerts, "CHECK_EVERY", 0.05)
    monkeypatch.setattr(alerts, "RETRY_AFTER", (0.05, 0.1, 0.2))
    monkeypatch.setattr(server, "TEST_EVERY", 0.0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def microsoft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeM365]:
    fake = FakeM365(tmp_path / "microsoft", monkeypatch)
    yield fake
    fake.close()


def day(ahead: int) -> str:
    return (datetime.date.today() + datetime.timedelta(days=ahead)).isoformat()


def form(**said: Any) -> dict[str, Any]:
    return {
        "kind": "m365", "tenant": TENANT, "client_id": CLIENT, "client_secret": SECRET, "secret_expires": day(200), "sender": MAILBOX,
        "to": ["ops@example.com", "oncall@example.com"], **said,
    }  # fmt: skip


def added(admin: Any, **said: Any) -> dict[str, Any]:
    reply = admin.post("/api/v1/alerts/destinations", json=form(**said))
    assert reply.status_code == 201, reply.text
    return dict(reply.json()["destination"])


def pressed(admin: Any, place: dict[str, Any]) -> Any:
    """"Send test", pressed."""
    return admin.post(f"/api/v1/alerts/destinations/{place['id']}/test")


def shown(admin: Any, place: dict[str, Any]) -> dict[str, Any]:
    return next(one for one in admin.get("/api/v1/alerts/destinations").json()["destinations"] if one["id"] == place["id"])


def told_in_the_log(admin: Any, event: str) -> list[dict[str, Any]]:
    return [each for each in admin.get("/api/v1/audit").json()["entries"] if each["event"] == event]


def loses_its_picture(admin: Any, fake: FakeKvm) -> None:
    """A machine of the wall goes from a picture the wall has seen to none: the wall's own alert."""
    device = add(admin, fake.url, name="Build server")
    assert admin.put("/api/v1/alerts", json={"enabled": True}).status_code == 200
    assert admin.get(snap(device)).status_code == 200
    wait_until(lambda: admin.core.watcher.state(device) == "online", "the wall never saw the machine's picture", timeout=30)
    fake.state.signal = False


def test_a_mail_goes_by_the_applications_own_sign_in_and_its_secret_and_token_stay_out_of_sight(
    tmp_path: Path, microsoft: FakeM365, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with wall(tmp_path) as admin:
        place = added(admin, name="Ops mail")
        assert (place["host"], place["secret_days"]) == (GRAPH, 200)
        assert place["config"] == {
            "cloud": "global", "tenant": TENANT, "client_id": CLIENT, "secret_expires": day(200), "sender": MAILBOX, "to": ["ops@example.com", "oncall@example.com"],
        }  # fmt: skip
        assert admin.get("/api/v1/alerts/destinations").json()["kinds"]["m365"] == "Email (Microsoft 365)"
        reply = pressed(admin, place)
        assert reply.status_code == 200 and reply.json()["said"] == "HTTP 202 Accepted", reply.text
        [signed], [sent] = microsoft.at(LOGIN), microsoft.at(GRAPH)
        assert (signed.sni, sent.sni) == (LOGIN, GRAPH)
        assert signed.path == f"/{TENANT}/oauth2/v2.0/token" and SECRET not in signed.path
        assert {name: value for name, [value] in parse_qs(signed.body.decode()).items()} == {
            "client_id": CLIENT, "client_secret": SECRET, "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials",
        }  # fmt: skip
        assert sent.path == "/v1.0/users/alerts@example.com/sendMail"
        assert microsoft.mails == [{
            "mailbox": MAILBOX,
            "message": {
                "subject": "Test alert from qKVM", "body": {"contentType": "Text", "content": "If you can read this, alerts will reach you."},
                "toRecipients": [{"emailAddress": {"address": "ops@example.com"}}, {"emailAddress": {"address": "oncall@example.com"}}],
            },
            "saveToSentItems": False,
        }]  # fmt: skip
        [token] = microsoft.tokens
        everywhere = [
            reply.text, json.dumps(admin.get("/api/v1/alerts/destinations").json()), json.dumps(admin.get("/api/v1/audit").json()),
            json.dumps(admin.get(f"/api/v1/alerts/destinations/{place['id']}/log").json()), *(record.getMessage() for record in caplog.records),
        ]  # fmt: skip
    kept = settings_text(tmp_path / "qkvm.json")  # (what the settings say in clear, whatever is sealed)
    assert CLIENT in kept  # (as the rest of what is no secret)
    files = b"".join(file.read_bytes() for file in tmp_path.rglob("*") if file.is_file() and "microsoft" not in file.parts)
    for secret in (SECRET, token):
        assert not any(secret in text for text in everywhere) and secret not in kept and secret.encode() not in files


def test_a_token_is_used_until_shortly_before_its_end_and_not_after(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path) as admin:
        place = added(admin)
        for _ in range(3):
            assert pressed(admin, place).status_code == 200
        assert len(microsoft.at(LOGIN)) == 1 and len(microsoft.mails) == 3
        # One that lasts no longer than the room left before its end is used for the mail it was fetched for alone.
        microsoft.lasts = 60
        other = added(admin, name="Short")
        for _ in range(2):
            assert pressed(admin, other).status_code == 200
        assert len(microsoft.at(LOGIN)) == 3 and len(microsoft.mails) == 5


def test_a_right_given_since_the_token_was_made_counts_at_once(tmp_path: Path, microsoft: FakeM365) -> None:
    # A token says what its application might do when it was made. Without the right, the administrator is told what is
    # missing, gives it, and presses Send test again: with the token from memory that failed for an hour more.
    microsoft.may_send = set()
    with wall(tmp_path) as admin:
        place = added(admin)
        refused = pressed(admin, place)
        assert refused.status_code == 502, refused.text
        message = refused.json()["message"]
        assert message.startswith("The application may not send from this mailbox: ") and "ErrorAccessDenied" in message and "HTTP 403" in message
        assert len(microsoft.at(LOGIN)) == 1  # (with a token just made, once is enough)
        microsoft.may_send = {MAILBOX}
        assert pressed(admin, place).status_code == 200
        # Taken away, and ended by Microsoft before its time: tried once more with a new one, and the mail goes once.
        microsoft.tokens.clear()
        assert pressed(admin, place).status_code == 200
        assert len(microsoft.mails) == 2 and [each.host for each in microsoft.arrived][-3:] == [GRAPH, LOGIN, GRAPH]


@pytest.fixture
def tokens(monkeypatch: pytest.MonkeyPatch) -> Callable[[], list[str]]:
    """The access tokens the walls of this test have in memory."""
    senders: list[m365.Sender] = []

    class Kept(m365.Sender):
        def __init__(self) -> None:
            super().__init__()
            senders.append(self)

    monkeypatch.setattr(m365, "Sender", Kept)
    return lambda: [token.value for sender in senders for token in sender._tokens.values()]


@pytest.mark.parametrize("how", ["the last one signs out", "the last sign-in ends by itself"])
def test_a_wall_that_locks_itself_forgets_the_token(
    tmp_path: Path, microsoft: FakeM365, tokens: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 0.05)
    with wall(tmp_path, locked_start=True) as admin:
        assert pressed(admin, added(admin)).status_code == 200
        time.sleep(0.2)  # (some rounds of the housekeeping: it is kept while somebody is signed in)
        assert tokens() == list(microsoft.tokens) != []
        if how == "the last one signs out":
            assert admin.post("/api/v1/logout", json={}).status_code == 200
        else:
            admin.core.sessions.drop_user(admin.core.store.users[0].id)
        wait_until(lambda: not admin.core.vault.unlocked, "the wall never locked itself")
        wait_until(lambda: tokens() == [], "the token is in memory still")


@pytest.mark.parametrize("what", ["switched off", "changed", "removed"])
def test_a_destination_switched_off_changed_or_removed_leaves_no_token(tmp_path: Path, microsoft: FakeM365, tokens: Callable[[], list[str]], what: str) -> None:
    with wall(tmp_path) as admin:
        place, other = added(admin), added(admin, name="Other")
        assert pressed(admin, place).status_code == pressed(admin, other).status_code == 200
        first, second = microsoft.tokens
        assert tokens() == [first, second]
        where = f"/api/v1/alerts/destinations/{place['id']}"
        said = {"switched off": {"enabled": False}, "changed": {"to": ["new@example.com"]}, "removed": {}}[what]
        reply = admin.delete(where) if what == "removed" else admin.put(where, json=form(client_secret="", **said))
        assert reply.status_code == 200, reply.text
        assert tokens() == [second]


@pytest.mark.parametrize("goes", [True, False])
def test_a_test_of_a_destination_that_is_switched_off_leaves_no_token(tmp_path: Path, microsoft: FakeM365, tokens: Callable[[], list[str]], goes: bool) -> None:
    with wall(tmp_path) as admin:
        off, on = added(admin, enabled=False), added(admin, name="Other")
        if not goes:
            microsoft.answers[GRAPH] = [refused_mail(500, "generalException", "An error.")]
        assert pressed(admin, off).status_code == (200 if goes else 502)
        assert len(microsoft.tokens) == 1 and tokens() == []
        microsoft.answers.clear()
        assert pressed(admin, on).status_code == 200
        assert tokens() == [list(microsoft.tokens)[-1]]  # (one that is on keeps its own)


def test_a_token_that_is_over_is_not_kept(tmp_path: Path, microsoft: FakeM365, tokens: Callable[[], list[str]], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 0.05)
    clock = [time.monotonic()]
    monkeypatch.setattr(m365, "now", lambda: clock[0])
    with wall(tmp_path) as admin:
        assert pressed(admin, added(admin)).status_code == 200
        clock[0] += 3599 - m365.RENEW - 5
        time.sleep(0.3)
        assert tokens() == list(microsoft.tokens) != []
        clock[0] += 10
        wait_until(lambda: tokens() == [], "a token nobody uses any more is in memory still")


def test_a_token_that_comes_after_the_wall_was_locked_is_used_for_its_mail_and_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    sender, asked = m365.Sender(), []
    sent = m365.letter({"tenant": TENANT, "client_id": CLIENT, "sender": MAILBOX, "to": ["ops@example.com"]}, {"client_secret": SECRET}, "Test", "Text")

    async def request(method: str, url: str, body: bytes, headers: dict[str, str], **rules: Any) -> egress.Reply:
        asked.append(url)
        if "/token" not in url:
            return egress.Reply(202, "Accepted")
        if len(asked) == 1:
            sender.forget()  # (locked while the sign-in is on the line)
        return egress.Reply(200, "OK", body=json.dumps({"token_type": "Bearer", "expires_in": 3599, "access_token": "T0ken-T0ken-T0ken"}).encode())

    monkeypatch.setattr(egress, "request", request)
    for kept in (0, 1):
        assert asyncio.run(sender.send("d1", sent, own=(), own_ports=())).ok
        assert len(sender._tokens) == kept
    assert len(asked) == 4


@pytest.mark.parametrize("wrong", ["expired", "another", "unknown application", "unknown tenant", "unknown mailbox"])
def test_what_microsoft_refuses_is_said_with_what_to_do_and_not_tried_again(tmp_path: Path, microsoft: FakeM365, wrong: str) -> None:
    said = {}
    if wrong == "expired":
        microsoft.expired.add(SECRET)
        begins, holds = "Microsoft did not take the client secret: it is wrong, or it has expired.", ["HTTP 401", "invalid_client", "AADSTS7000222"]
    elif wrong == "another":
        said = {"client_secret": "xYz8Q~q2W4e6R8t0Y1u3I5o7P9a1S3d5F7g9H1jK"}
        begins, holds = "Microsoft did not take the client secret: it is wrong, or it has expired.", ["invalid_client", "AADSTS7000215"]
    elif wrong == "unknown application":
        said = {"client_id": "99999999-aaaa-2222-bbbb-3333cccc4444"}
        begins, holds = "Microsoft does not know the application in that tenant", ["HTTP 400", "unauthorized_client", "AADSTS700016"]
    elif wrong == "unknown tenant":
        said = {"tenant": "nobody.example.org"}
        begins, holds = "Microsoft did not sign the application in", ["invalid_request", "AADSTS90002"]
    else:
        said = {"sender": "gone@example.com"}
        microsoft.may_send.add("gone@example.com")
        begins, holds = "Microsoft 365 does not know this mailbox", ["HTTP 404", "ErrorInvalidUser"]
    fake = FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            place = added(admin, **said)
            reply = pressed(admin, place)
            assert reply.status_code == 502, reply.text
            message = reply.json()["message"]
            assert message.startswith(begins) and all(each in message for each in holds) and "Trace ID" not in message, message
            assert SECRET not in message and "[hidden]" not in message
            # An alert of the wall's: one attempt, as with a service that says no.
            loses_its_picture(admin, fake)
            wait_until(lambda: told_in_the_log(admin, "alert_not_delivered"), "its failure is not in the activity log", timeout=30)
            [failed] = told_in_the_log(admin, "alert_not_delivered")
            assert failed["attempts"] == 1 and failed["said"] == message and microsoft.mails == []
            assert shown(admin, place)["failing"] is True
    finally:
        fake.stop()


BUSY = {
    "429": refused_mail(429, "TooManyRequests", "Please retry again later.", **{"Retry-After": "1"}), "503": refused_mail(503, "ServiceUnavailable", "Busy"),
    "504": refused_mail(504, "GatewayTimeout", "Late"), "408": Answer(408, b""),
}  # fmt: skip
BUSY_AT = {f"{name} from {host}": (host, answer) for name, answer in BUSY.items() for host in (LOGIN, GRAPH)}
BUSY_AT["a word for it"] = (LOGIN, refused_token(400, "temporarily_unavailable", 90033, "A transient error has occurred. Please try again."))


@pytest.mark.parametrize(("where", "busy"), list(BUSY_AT.values()), ids=list(BUSY_AT))
def test_what_is_busy_is_tried_again_and_the_mail_goes_once(tmp_path: Path, microsoft: FakeM365, where: str, busy: Answer) -> None:
    fake = FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            place = added(admin)
            microsoft.answers[where] = [busy]
            loses_its_picture(admin, fake)
            microsoft.wait_for(where, 1, timeout=30)
            first = time.monotonic()
            microsoft.answers.clear()
            wait_until(lambda: microsoft.mails, "the alert was not tried again", timeout=30)
            if "Retry-After" in busy.headers:
                assert time.monotonic() - first > 0.5  # (what the service asked for, and not the shorter wait of the first try)
            assert microsoft.mails[0]["message"]["subject"].startswith("Build server ")
            log = f"/api/v1/alerts/destinations/{place['id']}/log"
            wait_until(lambda: admin.get(log).json()["deliveries"], "no line in the delivery log")
            [line] = admin.get(log).json()["deliveries"]
            assert line["ok"] is True and line["attempts"] >= 2 and len(microsoft.mails) == 1
    finally:
        fake.stop()


ECHOED = {
    "the form, back from the sign-in": (LOGIN, Answer(400, echo=lambda got: json.dumps({"error": "invalid_request", "error_description": "AADSTS1: " + got.body.decode()}).encode())),
    "a part of the secret": (LOGIN, Answer(401, json.dumps({"error": "invalid_client", "error_description": f"AADSTS2: bad secret {SECRET[:14]}..."}).encode())),
    "the secret as the error word": (LOGIN, Answer(400, json.dumps({"error": SECRET}).encode())),
    "text that is no JSON": (LOGIN, Answer(400, echo=lambda got: got.body)),
    "the token, back from Graph": (GRAPH, Answer(400, echo=lambda got: json.dumps({"error": {"code": "BadRequest", "message": "Header " + got.headers["Authorization"]}}).encode())),
    "a part of the token": (GRAPH, Answer(401, echo=lambda got: json.dumps({"error": {"code": got.headers["Authorization"][40:60], "message": "no"}}).encode())),
}


@pytest.mark.parametrize("what", list(ECHOED))
def test_nothing_said_back_holds_the_secret_or_the_token_whole_or_in_part(tmp_path: Path, microsoft: FakeM365, caplog: pytest.LogCaptureFixture, what: str) -> None:
    caplog.set_level(logging.DEBUG)
    host, answer = ECHOED[what]
    microsoft.answers[host] = [answer]
    with wall(tmp_path) as admin:
        place = added(admin)
        reply = pressed(admin, place)
        assert reply.status_code == 502 and "[hidden]" in reply.json()["message"], reply.text
        said = " ".join([
            reply.text, json.dumps(admin.get("/api/v1/alerts/destinations").json()), json.dumps(admin.get("/api/v1/audit").json()),
            json.dumps(admin.get(f"/api/v1/alerts/destinations/{place['id']}/log").json()), *(record.getMessage() for record in caplog.records),
        ])  # fmt: skip
        for secret in (SECRET, quote(SECRET, safe=""), *(token.split(".")[1] for token in microsoft.tokens)):
            for at in range(len(secret) - 7):
                assert secret[at : at + 8].lower() not in said.lower(), (what, secret[at : at + 8])


NO_TOKENS: dict[str, Answer] = {
    "nothing": Answer(200, b""),
    "no JSON": Answer(200, b"<html>welcome</html>"),
    "a list": Answer(200, b"[]"),
    "nested deep": Answer(200, b"[" * 30_000),
    "no token": Answer(200, b'{"token_type":"Bearer","expires_in":3599}'),
    "a token that is no text": Answer(200, b'{"token_type":"Bearer","expires_in":3599,"access_token":["a"]}'),
    "a token with a line's end": Answer(200, b'{"token_type":"Bearer","expires_in":3599,"access_token":"abc\\r\\nX-Evil: 1"}'),
    "a token with a letter outside ASCII": Answer(200, '{"token_type":"Bearer","expires_in":3599,"access_token":"ab\u00e9\u4e2d"}'.encode()),
    "a token without an end": Answer(200, b'{"token_type":"Bearer","expires_in":3599,"access_token":"' + b"a" * 200_000 + b'"}'),
    "of another kind": Answer(200, b'{"token_type":"mac","expires_in":3599,"access_token":"abcdefgh"}'),
    "a redirect": Answer(302, b"", {"Location": "https://graph.microsoft.com/elsewhere"}),
}


@pytest.mark.parametrize("what", list(NO_TOKENS))
def test_an_answer_that_is_no_token_sends_no_mail(tmp_path: Path, microsoft: FakeM365, what: str) -> None:
    microsoft.answers[LOGIN] = [NO_TOKENS[what]]
    with wall(tmp_path) as admin:
        reply = pressed(admin, added(admin))
        assert reply.status_code == 502 and "error of qKVM's own" not in reply.text, reply.text
        assert microsoft.at(GRAPH) == [] and len(microsoft.at(LOGIN)) == 1


@pytest.mark.parametrize("lasts", ["3599", 3599.5, None, -1, 0, True, 10**30, float("nan"), float("inf")], ids=str)
def test_a_token_whose_end_is_said_oddly_is_used_for_its_mail_and_never_for_long(tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch, lasts: Any) -> None:
    microsoft.lasts = lasts
    with wall(tmp_path) as admin:
        place = added(admin)
        assert pressed(admin, place).status_code == 200
        monkeypatch.setattr(m365, "now", lambda: time.monotonic() + 25 * 3600)  # a day later: whatever it said, a new one is asked for
        assert pressed(admin, place).status_code == 200
    assert len(microsoft.at(LOGIN)) == 2 and len(microsoft.mails) == 2


WRONG: dict[str, dict[str, Any]] = {
    "no tenant": {"tenant": ""},
    "everybody's tenant": {"tenant": "common"},
    "a path for a tenant": {"tenant": "example.com/../other"},
    "a query for a tenant": {"tenant": "example.com?x=1"},
    "an address for a tenant": {"tenant": "https://example.com"},
    "no application": {"client_id": ""},
    "a name for an application": {"client_id": "qkvm"},
    "no secret": {"client_secret": ""},
    "the secret's ID, not its value": {"client_secret": "12345678-aaaa-2222-bbbb-3333cccc4444"},
    "a secret with a blank in it": {"client_secret": "A1b8Q~dE3fH4 iJ5kL6mN7"},
    "a short secret": {"client_secret": "abc"},
    "a cloud nobody runs": {"cloud": "germany"},
    "a host for a cloud": {"cloud": "evil.com"},
    "no end of the secret": {"secret_expires": ""},
    "an end that is no day": {"secret_expires": "2027-02-30"},
    "an end written otherwise": {"secret_expires": "20270301"},
    "an end with more after it": {"secret_expires": "2027-03-01T1"},
    "no mailbox": {"sender": ""},
    "a mailbox with a name": {"sender": "qKVM <alerts@example.com>"},
    "a mailbox in brackets": {"sender": "<alerts@example.com>"},
    "a path for a mailbox": {"sender": "me/../boss@example.com/x"},
    "nobody to send to": {"to": []},
}


@pytest.mark.parametrize("what", list(WRONG))
def test_what_cannot_be_is_refused_as_it_is_typed(tmp_path: Path, microsoft: FakeM365, what: str) -> None:
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/alerts/destinations", json=form(**WRONG[what]))
        assert reply.status_code == 422, reply.text
        assert SECRET not in reply.text and admin.get("/api/v1/alerts/destinations").json()["destinations"] == []
    assert microsoft.arrived == []


def test_the_mailbox_is_one_part_of_the_address_whatever_signs_it_has(tmp_path: Path, microsoft: FakeM365) -> None:
    odd = "a/b?c#d%2e'e@example.com"
    by_id = "0a0b0c0d-1111-2222-3333-444455556666"
    microsoft.may_send = microsoft.mailboxes = {odd, by_id}
    with wall(tmp_path) as admin:
        assert pressed(admin, added(admin, sender=odd)).status_code == 200
        assert microsoft.at(GRAPH)[-1].path == "/v1.0/users/a%2Fb%3Fc%23d%252e%27e@example.com/sendMail"
        assert pressed(admin, added(admin, sender=by_id.upper())).status_code == 200  # (its object ID, for one its address does not name)
    assert [each["mailbox"] for each in microsoft.mails] == [odd, by_id]


def test_the_secret_goes_only_where_it_was_saved_for_and_a_new_one_brings_a_new_sign_in(tmp_path: Path, microsoft: FakeM365) -> None:
    other = "77777777-aaaa-2222-bbbb-3333cccc4444"
    with wall(tmp_path) as admin:
        place = added(admin)
        where = f"/api/v1/alerts/destinations/{place['id']}"
        assert pressed(admin, place).status_code == 200
        for elsewhere in ({"tenant": "example.onmicrosoft.com"}, {"client_id": other}, {"cloud": "gcc_high"}):
            moved = admin.put(where, json=form(client_secret="", **elsewhere))
            assert moved.status_code == 422 and "type its client secret again" in moved.json()["message"], moved.text
        assert shown(admin, place)["config"]["tenant"] == TENANT  # (as it was)
        # Another mailbox, other recipients, another end, the same IDs in capitals: the saved one stays, and is used.
        same = form(client_secret="", tenant=TENANT.upper(), client_id=CLIENT.upper(), to=["new@example.com"], secret_expires=day(90))
        kept = admin.put(where, json=same)
        assert kept.status_code == 200 and kept.json()["destination"]["secret_days"] == 90, kept.text
        assert pressed(admin, place).status_code == 200
        assert microsoft.mails[-1]["message"]["toRecipients"] == [{"emailAddress": {"address": "new@example.com"}}]
        # A new secret, typed: the token the old one brought is not used for it.
        microsoft.secrets = {CLIENT: "N3wSecretN3wSecretN3wSecret"}
        before = len(microsoft.at(LOGIN))
        assert admin.put(where, json=form(client_secret="N3wSecretN3wSecretN3wSecret")).status_code == 200
        assert pressed(admin, place).status_code == 200
        assert parse_qs(microsoft.at(LOGIN)[-1].body.decode())["client_secret"] == ["N3wSecretN3wSecretN3wSecret"] and len(microsoft.at(LOGIN)) == before + 1
        assert admin.delete(where).status_code == 200
        assert admin.core is not None and microsoft.arrived[-1].host == GRAPH


@pytest.mark.parametrize(("cloud", "login", "graph"), [
    ("", LOGIN, GRAPH), ("global", LOGIN, GRAPH), ("gcc_high", US_LOGIN, GCC_HIGH_GRAPH), ("dod", US_LOGIN, DOD_GRAPH), ("china", CHINA_LOGIN, CHINA_GRAPH),
])  # fmt: skip
def test_each_cloud_has_its_own_two_hosts_and_the_token_is_for_its_graph(tmp_path: Path, microsoft: FakeM365, cloud: str, login: str, graph: str) -> None:
    with wall(tmp_path) as admin:
        place = added(admin, cloud=cloud)
        assert place["host"] == graph and place["config"]["cloud"] == (cloud or "global")
        assert pressed(admin, place).status_code == 200
        assert [each.host for each in microsoft.arrived] == [login, graph]
        assert parse_qs(microsoft.arrived[0].body.decode())["scope"] == [f"https://{graph}/.default"]


@pytest.mark.parametrize(("address", "words"), [
    ("10.1.2.3", "a private address on this network"), ("100.64.0.9", "a private address on this network"), ("fd00::25", "a private address on this network"),
    ("127.0.0.1", "this computer"),
])  # fmt: skip
@pytest.mark.parametrize("host", [LOGIN, GRAPH])
def test_a_name_of_microsofts_that_leads_into_this_network_is_not_sent_to_and_no_switch_is_named(
    tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch, host: str, address: str, words: str
) -> None:
    async def resolve(name: str, port: int) -> list[str]:
        assert name == host
        return [address]

    monkeypatch.setattr(egress, "resolve", resolve)
    with wall(tmp_path) as admin:
        place = added(admin, private=True)
        del STAND_INS[host]  # (a DNS server of the network's own, or a filter, answers for this name)
        reply = pressed(admin, place)
        said = reply.json()["message"]
        assert reply.status_code == 502 and said.startswith(f"Not sent: {host} leads to {address}, and it is {words}"), said
        assert "The name is Microsoft's" in said and "Nothing was sent there" in said and "switch" not in said and "May be" not in said, said
        assert microsoft.at(host) == [] and microsoft.mails == []


def test_the_switch_for_a_private_address_is_not_kept_for_it(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path / "one") as admin:
        place = added(admin, private=True)
        assert place["private"] is False
        reply = admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", private=True))
        assert reply.status_code == 200 and reply.json()["destination"]["private"] is False, reply.text
        # (The first destination, by the way of 0.3.2 as well.)
        assert admin.put("/api/v1/alerts", json={"enabled": False, "private": True}).status_code == 200
        assert shown(admin, place)["private"] is False and admin.core.store.destinations[0].private is False
        admin.core.store.destinations[0].private = True  # (a file some other program wrote)
        sealed = admin.post("/api/v1/export", json={"password": PASSWORD, "parts": ["alerts"], "passphrase": "a passphrase for the file"}).text
    content = exchange.unpack(sealed, "a passphrase for the file")
    assert content.alerts is not None and content.alerts["destinations"][0]["private"] is False


def test_it_is_taken_along_in_an_encrypted_file_and_sends_there(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path / "one") as admin:
        added(admin, name="Ops mail")
        what = {"password": PASSWORD, "parts": ["alerts"]}
        sealed = admin.post("/api/v1/export", json={**what, "passphrase": "a passphrase for the file"}).text
        plain = admin.post("/api/v1/export", json={**what, "passphrase": ""}).text
        assert SECRET not in sealed and SECRET not in plain and CLIENT not in plain
    content = exchange.unpack(sealed, "a passphrase for the file")
    assert content.left_out == [] and content.alerts is not None
    [one] = content.alerts["destinations"]
    assert (one["kind"], one["host"], one["secrets"]) == ("m365", GRAPH, {"client_secret": SECRET})
    assert one["config"]["secret_expires"] == day(200) and one["config"]["sender"] == MAILBOX


def test_what_was_said_of_its_secrets_end_stays_with_the_wall_that_said_it(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path / "one") as admin:
        added(admin, secret_expires=day(12))
        admin.core.store.destinations[0].end_said = {"expires": day(12), "logged": 30, "mailed": None}
        assert "end_said" not in shown(admin, admin.get("/api/v1/alerts/destinations").json()["destinations"][0])
        sealed = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "a passphrase for the file", "parts": ["alerts"]}).text
    with wall(tmp_path / "two") as admin:
        taken = admin.post("/api/v1/import", json={"file": sealed, "passphrase": "a passphrase for the file", "take": ["alerts"]})
        assert taken.status_code == 200 and taken.json()["left_out"] == [], taken.text
        assert admin.core.store.destinations[0].end_said == {"expires": day(12), "logged": 14, "mailed": 14}  # (begun as it was taken in)


# --- the end of the client secret ------------------------------------------------------------------------------------


@pytest.fixture
def looked_at_often(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "SECRETS_FIRST", 0.2)
    monkeypatch.setattr(server, "SECRETS_LOOK", 0.1)


def waiting(admin: Any) -> int:
    """Mails on their way: each waits a moment to be gathered with others, so that none has arrived says little by itself."""
    return sum(one["waiting"] for one in admin.get("/api/v1/alerts/destinations").json()["destinations"])


def alerts_on(admin: Any, on: bool = True) -> None:
    assert admin.put("/api/v1/alerts", json={"enabled": on}).status_code == 200


@pytest.mark.usefixtures("looked_at_often")
def test_the_end_of_the_secret_is_said_in_time_once_by_mail_and_in_the_activity_log(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path) as admin:
        alerts_on(admin)
        due = added(admin, name="Ops mail", secret_expires=day(7), events=[], least="critical")  # (told whatever else it asks to hear)
        added(admin, name="Later", secret_expires=day(31), to=["later@example.com"])
        added(admin, name="Between", secret_expires=day(12), to=["between@example.com"])  # (added within the last month: the page shows it)
        wait_until(lambda: microsoft.mails, "nothing was said by mail", timeout=20)
        wait_until(lambda: told_in_the_log(admin, "alert_secret_expires"), "nothing in the activity log", timeout=20)
        time.sleep(0.6)  # (some looks more: it is said once)
        assert waiting(admin) == 0
        [mail] = microsoft.mails
        assert mail["message"]["subject"] == f"Mail alerts stop on {day(7)}: the client secret of Microsoft 365 ends in 7 days"
        assert "Certificates & secrets" in mail["message"]["body"]["content"] and SECRET not in json.dumps(mail)
        assert [each["emailAddress"]["address"] for each in mail["message"]["toRecipients"]] == ["ops@example.com", "oncall@example.com"]
        [line] = told_in_the_log(admin, "alert_secret_expires")
        assert (line["destination"], line["kind"], line["days"], line["expires"]) == ("Ops mail", "m365", 7, day(7))
        assert shown(admin, due)["secret_days"] == 7
        # A new secret, with its own end: nothing more is said.
        reply = admin.put(f"/api/v1/alerts/destinations/{due['id']}", json=form(secret_expires=day(300)))
        assert reply.status_code == 200 and reply.json()["destination"]["secret_days"] == 300


def test_the_end_of_the_secret_is_in_the_mail_it_shares_with_many_changes(tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "SECRETS_FIRST", 1.0)
    monkeypatch.setattr(server, "SECRETS_LOOK", 0.1)
    monkeypatch.setattr(alerts, "CHECK_EVERY", 3.0)  # (what changes in a look is gathered for one mail)
    couriers: list[alerts.Courier] = []
    begin = alerts.Courier.__init__

    def kept(self: alerts.Courier, *said: Any, **more: Any) -> None:
        begin(self, *said, **more)
        couriers.append(self)

    monkeypatch.setattr(alerts.Courier, "__init__", kept)
    with wall(tmp_path) as admin:
        alerts_on(admin)
        place = added(admin, secret_expires=day(7))

        async def a_switch_dies() -> None:
            for n in range(40):
                couriers[0].put(place["id"], alerts.describe(f"Server {n:02d}", "192.168.1.20", "online", "offline", device_id=f"d{n}"))

        admin.portal.call(a_switch_dies)
        wait_until(lambda: microsoft.mails, "no mail came", timeout=20)
        [record] = admin.core.store.destinations
        wait_until(lambda: record.end_said["mailed"] == 7, "it was not written down as mailed")
        [mail] = microsoft.mails
        assert mail["message"]["subject"] == "41 changes on the wall"
        assert f"- Mail alerts stop on {day(7)}: the client secret of Microsoft 365 ends in 7 days" in mail["message"]["body"]["content"].split("\n")


@pytest.mark.usefixtures("looked_at_often")
def test_a_secret_that_ended_is_in_the_activity_log_and_no_mail_is_tried(tmp_path: Path, microsoft: FakeM365) -> None:
    microsoft.expired.add(SECRET)
    with wall(tmp_path) as admin:
        alerts_on(admin)
        place = added(admin, secret_expires=day(-1))
        wait_until(lambda: told_in_the_log(admin, "alert_secret_expires"), "nothing in the activity log", timeout=20)
        time.sleep(0.4)
        assert [each["days"] for each in told_in_the_log(admin, "alert_secret_expires")] == [-1]
        assert waiting(admin) == 0 and microsoft.arrived == [] and shown(admin, place)["secret_days"] == -1


@pytest.mark.usefixtures("looked_at_often")
@pytest.mark.parametrize("stopped", ["the destination is off", "alerts are off", "alerts are paused", "its quiet hours"])
def test_what_stops_the_mails_stops_this_one_until_it_may_go(tmp_path: Path, microsoft: FakeM365, stopped: str) -> None:
    now = time.localtime()
    minute = now.tm_hour * 60 + now.tm_min
    quiet = {"quiet_from": (minute - 60) % 1440, "quiet_to": (minute + 120) % 1440} if stopped == "its quiet hours" else {}
    with wall(tmp_path) as admin:
        alerts_on(admin, stopped != "alerts are off")
        if stopped == "alerts are paused":
            assert admin.post("/api/v1/alerts/pause", json={"minutes": 60}).status_code == 200
        place = added(admin, secret_expires=day(14), enabled=stopped != "the destination is off", **quiet)
        time.sleep(0.8)
        assert waiting(admin) == 0 and microsoft.arrived == []
        # The activity log is no alert: it has the line at once, but for a destination that is switched off (nothing is to
        # go there, and nobody misses it).
        assert len(told_in_the_log(admin, "alert_secret_expires")) == (0 if stopped == "the destination is off" else 1)
        if stopped == "alerts are off":
            alerts_on(admin)
        elif stopped == "alerts are paused":
            assert admin.post("/api/v1/alerts/pause", json={"minutes": 0}).status_code == 200
        else:
            assert admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", secret_expires=day(14), enabled=True, quiet_from=-1, quiet_to=-1)).status_code == 200
        wait_until(lambda: microsoft.mails, "it was never said", timeout=20)
        wait_until(lambda: told_in_the_log(admin, "alert_secret_expires"), "nothing in the activity log", timeout=20)
        time.sleep(0.4)
        assert waiting(admin) == 0 and len(microsoft.mails) == 1 and len(told_in_the_log(admin, "alert_secret_expires")) == 1


@pytest.mark.usefixtures("looked_at_often")
def test_a_wall_that_started_locked_mails_it_once_somebody_has_signed_in(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path, locked_start=True) as admin:
        added(admin, secret_expires=day(3))  # (alerts are off: nothing goes yet)
        alerts_on(admin, False)
    with wall(tmp_path, locked_start=True) as admin:
        alerts_on(admin)
    del microsoft.mails[:]
    with wall(tmp_path, locked_start=True, sign_in=False) as admin:
        assert not admin.core.vault.unlocked
        time.sleep(2.0)  # (longer than a mail waits to be gathered with others: one tried now would be given up on)
        assert microsoft.mails == []
        assert admin.post("/api/v1/login", json={"password": PASSWORD}).status_code == 200
        wait_until(lambda: microsoft.mails, "it was never said once the wall was unlocked", timeout=20)
        assert len(microsoft.mails) == 1 and microsoft.mails[0]["message"]["subject"].endswith("ends in 3 days")


@pytest.mark.usefixtures("looked_at_often")
def test_a_day_that_was_missed_is_made_up_for_while_the_wall_runs(tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch) -> None:
    today = [datetime.date.today()]
    monkeypatch.setattr(m365, "today", lambda: today[0])
    with wall(tmp_path) as admin:
        alerts_on(admin)
        place = added(admin, secret_expires=day(9))  # (between two of the days it is said on: nothing yet)
        time.sleep(0.6)
        assert waiting(admin) == 0 and microsoft.arrived == [] and shown(admin, place)["secret_days"] == 9
        # The computer slept, or its clock was set: six days on at one look, and the seventh day before the end never seen.
        for on, subject in [(3, "ends in 6 days"), (7, "ends in 2 days"), (9, "ends today")]:
            today[0] = datetime.date.today() + datetime.timedelta(days=on)
            wait_until(lambda told=on: len(microsoft.mails) == {3: 1, 7: 2, 9: 3}[told], "a step was not said", timeout=20)
            assert microsoft.mails[-1]["message"]["subject"].endswith(subject)
        today[0] = datetime.date.today() + datetime.timedelta(days=10)
        wait_until(lambda: len(told_in_the_log(admin, "alert_secret_expires")) == 4, "its end is not in the activity log", timeout=20)
        time.sleep(0.4)
        assert waiting(admin) == 0 and len(microsoft.mails) == 3
        assert [each["days"] for each in told_in_the_log(admin, "alert_secret_expires")] == [-1, 0, 2, 6]


@pytest.fixture
def today(monkeypatch: pytest.MonkeyPatch) -> list[datetime.date]:
    """The day it is by the wall's calendar, which a test turns on."""
    now = [datetime.date.today()]
    monkeypatch.setattr(m365, "today", lambda: now[0])
    return now


def days_said(admin: Any) -> list[int]:
    return [each["days"] for each in reversed(told_in_the_log(admin, "alert_secret_expires"))]


def subjects(microsoft: FakeM365) -> list[str]:
    return [mail["message"]["subject"].partition("Microsoft 365 ends ")[2] for mail in microsoft.mails]


OFF_OVER = {
    # Days left as it was set up, and at the next start; what is said then.
    "a day it is said on": (8, 6, "in 6 days"),
    "several of them": (31, 2, "in 2 days"),  # (once, not for each)
    "none of them": (12, 9, ""),
    "the day before the end": (3, 0, "today"),
    "the end": (2, -2, ""),  # (no mail goes there any more: a line in the activity log)
}


@pytest.mark.usefixtures("looked_at_often")
@pytest.mark.parametrize("over", list(OFF_OVER))
def test_what_became_due_while_the_wall_was_off_is_said_once_at_the_next_start(tmp_path: Path, microsoft: FakeM365, today: list[datetime.date], over: str) -> None:
    left, then, mailed = OFF_OVER[over]
    with wall(tmp_path) as admin:
        alerts_on(admin)
        added(admin, secret_expires=day(left))
        if left == 3:  # (a day it is said on itself)
            wait_until(lambda: microsoft.mails and days_said(admin), "it was not said on its day", timeout=20)
        time.sleep(0.6)
        assert waiting(admin) == 0
    before, logged = len(microsoft.mails), [3] if left == 3 else []
    assert before == len(logged)
    today[0] += datetime.timedelta(days=left - then)
    for _ in range(3):  # (and started again on that day, and again)
        with wall(tmp_path) as admin:
            if over != "none of them":
                wait_until(lambda: len(days_said(admin)) > len(logged), "nothing in the activity log", timeout=20)
            if mailed:
                wait_until(lambda: len(microsoft.mails) > before, "nothing was said by mail", timeout=20)
            time.sleep(0.6)
            assert waiting(admin) == 0
            assert days_said(admin) == [*logged, *([] if over == "none of them" else [then])]
    assert subjects(microsoft)[before:] == ([mailed] if mailed else [])


@pytest.mark.usefixtures("looked_at_often")
def test_a_mail_that_waits_for_the_end_of_quiet_hours_waits_over_a_restart(tmp_path: Path, microsoft: FakeM365, today: list[datetime.date]) -> None:
    now = time.localtime()
    minute = now.tm_hour * 60 + now.tm_min
    with wall(tmp_path) as admin:
        alerts_on(admin)
        place = added(admin, secret_expires=day(7), quiet_from=(minute - 60) % 1440, quiet_to=(minute + 120) % 1440)
        wait_until(lambda: days_said(admin) == [7], "nothing in the activity log", timeout=20)
    today[0] += datetime.timedelta(days=1)
    with wall(tmp_path) as admin:
        time.sleep(0.8)
        assert waiting(admin) == 0 and microsoft.arrived == [] and days_said(admin) == [7]
        assert admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", secret_expires=day(7), quiet_from=-1, quiet_to=-1)).status_code == 200  # (they are over)
        wait_until(lambda: microsoft.mails, "the mail that waited was never sent", timeout=20)
        time.sleep(0.4)
        assert waiting(admin) == 0 and subjects(microsoft) == ["in 6 days"] and days_said(admin) == [7]


@pytest.mark.usefixtures("looked_at_often")
def test_a_mail_on_its_way_as_the_wall_stops_goes_after_the_next_start(tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alerts, "RETRY_AFTER", (30.0, 30.0, 30.0))
    microsoft.answers[LOGIN] = [Answer(503, b"")]
    with wall(tmp_path) as admin:
        alerts_on(admin)
        added(admin, secret_expires=day(7))
        wait_until(lambda: microsoft.arrived, "it was never tried", timeout=20)
        time.sleep(0.4)
        assert len(microsoft.arrived) == 1  # (one mail on its way, not one for every look)
    del microsoft.answers[LOGIN]
    for _ in range(2):
        with wall(tmp_path) as admin:
            wait_until(lambda: microsoft.mails, "the mail that was on its way was lost", timeout=20)
            time.sleep(0.6)
            assert waiting(admin) == 0 and subjects(microsoft) == ["in 7 days"] and days_said(admin) == [7]


@pytest.mark.usefixtures("looked_at_often")
def test_what_was_said_is_on_the_disk_while_the_wall_runs(tmp_path: Path, microsoft: FakeM365) -> None:
    # A power cut comes without a stop, at which all settings are saved once more.
    def written() -> Any:
        return json.loads(settings_text(tmp_path / "qkvm.json"))["destinations"][0]["end_said"]

    with wall(tmp_path) as admin:
        added(admin, secret_expires=day(7))  # (alerts are off: nothing is mailed yet)
        wait_until(lambda: written() == {"expires": day(7), "logged": 7, "mailed": None}, "what the activity log says is not written down", timeout=20)
        alerts_on(admin)
        wait_until(lambda: written() == {"expires": day(7), "logged": 7, "mailed": 7}, "the mail is not written down", timeout=20)
        assert subjects(microsoft) == ["in 7 days"]


@pytest.mark.usefixtures("looked_at_often")
def test_a_mail_that_was_given_up_on_is_not_tried_at_every_look(tmp_path: Path, microsoft: FakeM365) -> None:
    microsoft.expired.add(SECRET)
    for _ in range(2):
        with wall(tmp_path) as admin:
            if not admin.core.store.destinations:
                alerts_on(admin)
                added(admin, secret_expires=day(7))
            wait_until(lambda: told_in_the_log(admin, "alert_not_delivered"), "it was never tried", timeout=20)
            time.sleep(0.6)
            assert waiting(admin) == 0 and len(microsoft.arrived) == 1 and days_said(admin) == [7]


@pytest.mark.parametrize("how", ["added", "given another secret"])
def test_a_wall_stopped_before_it_first_looked_says_it_too(tmp_path: Path, microsoft: FakeM365, today: list[datetime.date], monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    with wall(tmp_path) as admin:  # (its first look is a minute after its start)
        alerts_on(admin)
        place = added(admin, secret_expires=day(8 if how == "added" else 200))
        if how != "added":
            assert admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", secret_expires=day(8))).status_code == 200
    today[0] += datetime.timedelta(days=2)
    monkeypatch.setattr(server, "SECRETS_FIRST", 0.2)
    monkeypatch.setattr(server, "SECRETS_LOOK", 0.1)
    with wall(tmp_path) as admin:
        wait_until(lambda: microsoft.mails and days_said(admin), "it was not said", timeout=20)
        assert subjects(microsoft) == ["in 6 days"] and days_said(admin) == [6]


@pytest.mark.usefixtures("looked_at_often")
def test_switched_off_and_on_again_it_says_what_became_due_and_nothing_twice(tmp_path: Path, microsoft: FakeM365, today: list[datetime.date]) -> None:
    with wall(tmp_path) as admin:
        alerts_on(admin)
        place = added(admin, secret_expires=day(7))
        wait_until(lambda: microsoft.mails and days_said(admin), "it was not said", timeout=20)
        wait_until(lambda: waiting(admin) == 0, "its mail is waiting still", timeout=20)

        def switched(on: bool) -> None:
            assert admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", secret_expires=day(7), enabled=on)).status_code == 200
            time.sleep(0.4)

        switched(False)
        switched(True)
        assert waiting(admin) == 0 and len(microsoft.mails) == 1 and days_said(admin) == [7]
        switched(False)
        today[0] += datetime.timedelta(days=5)
        time.sleep(0.4)
        assert waiting(admin) == 0 and days_said(admin) == [7]
        switched(True)
        wait_until(lambda: len(microsoft.mails) == 2 and len(days_said(admin)) == 2, "what became due meanwhile was not said", timeout=20)
        assert subjects(microsoft) == ["in 7 days", "in 2 days"] and days_said(admin) == [7, 2]


@pytest.mark.usefixtures("looked_at_often")
def test_a_mail_a_switch_dropped_on_its_way_goes_once_it_may(tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alerts, "CHECK_EVERY", 5.0)  # (six seconds of gathering, in which it is dropped, on a slow computer too)
    with wall(tmp_path) as admin:
        alerts_on(admin)
        added(admin, secret_expires=day(7))
        wait_until(lambda: waiting(admin) == 1, "it was never handed over", timeout=20)
        alerts_on(admin, False)
        wait_until(lambda: waiting(admin) == 0, "it waits though alerts are off", timeout=20)
        assert microsoft.arrived == []
        alerts_on(admin)
        wait_until(lambda: microsoft.mails, "it was never said", timeout=20)
        assert subjects(microsoft) == ["in 7 days"] and days_said(admin) == [7]


@pytest.mark.usefixtures("looked_at_often")
@pytest.mark.parametrize("arrives", ["before the change", "while it is written down", "after it is in force"])
def test_new_recipients_are_mailed_that_the_secret_ends_and_the_old_ones_not_again(
    tmp_path: Path, microsoft: FakeM365, monkeypatch: pytest.MonkeyPatch, arrives: str
) -> None:
    # What was mailed of the end was kept with the destination when its recipients changed: the new ones heard of it on the next
    # of its days at the earliest, and never where the day before the end was the last that was mailed. `arrives`: when the old
    # ones' mail does (one on its way as the recipients changed counted for the new ones as well).
    asked, let_go = threading.Event(), threading.Event()
    take, write = microsoft._mail, store.Store.write

    def held(arrived: Any) -> Any:
        asked.set()
        let_go.wait(20)
        return take(arrived)

    def full(self: store.Store, data: dict[str, Any]) -> None:
        raise OSError(28, "No space left on device")

    def whom() -> list[str]:
        return [mail["message"]["toRecipients"][0]["emailAddress"]["address"] for mail in list(microsoft.mails)]

    def edited(**said: Any) -> int:
        return int(admin.put(f"/api/v1/alerts/destinations/{place['id']}", json=form(client_secret="", secret_expires=day(1), **said)).status_code)

    monkeypatch.setattr(microsoft, "_mail", held)
    try:
        with wall(tmp_path) as admin:
            alerts_on(admin)
            place = added(admin, secret_expires=day(1), to=["old@example.com"])
            [old] = admin.core.store.destinations
            assert asked.wait(20), "the old ones were never mailed"

            def told() -> bool:
                return bool(old.end_said["mailed"] == 1)

            def slowly(self: store.Store, data: dict[str, Any]) -> None:
                let_go.set()
                wait_until(told, "the old ones' mail was never written down", timeout=20)
                write(self, data)

            if arrives == "before the change":
                let_go.set()
                wait_until(told, "the old ones' mail was never written down", timeout=20)
                with monkeypatch.context() as disk:  # (a change that is not saved changes nothing: they are not mailed again)
                    disk.setattr(store.Store, "write", full)
                    assert edited(to=["new@example.com"]) == 507
                time.sleep(0.6)
                assert waiting(admin) == 0 and whom() == ["old@example.com"]
            with monkeypatch.context() as disk:
                if arrives == "while it is written down":
                    disk.setattr(store.Store, "write", slowly)
                assert edited(to=["new@example.com"]) == 200
            let_go.set()
            wait_until(lambda: "new@example.com" in whom(), "the new ones were never mailed", timeout=20)
            wait_until(lambda: waiting(admin) == 0, "a mail is waiting still", timeout=20)
            assert edited(to=["new@example.com"], name="Ops mail") == 200  # (the same recipients: nothing is said again)
            time.sleep(0.6)
            assert waiting(admin) == 0 and whom() == ["old@example.com", "new@example.com"] and subjects(microsoft) == ["tomorrow"] * 2
            assert days_said(admin) == [1]  # (the activity log had said it: once is enough there)
        with wall(tmp_path) as admin:
            time.sleep(0.8)
            assert waiting(admin) == 0 and len(whom()) == 2 and days_said(admin) == [1]
    finally:
        let_go.set()


@pytest.mark.usefixtures("looked_at_often")
def test_a_clock_set_back_says_nothing_and_loses_nothing(tmp_path: Path, microsoft: FakeM365, today: list[datetime.date]) -> None:
    with wall(tmp_path) as admin:
        alerts_on(admin)
        added(admin, secret_expires=day(35))
        today[0] += datetime.timedelta(days=1000)  # (a clock that was wrong: its end is long over)
        wait_until(lambda: days_said(admin) == [-965], "its end is not in the activity log", timeout=20)
        today[0] -= datetime.timedelta(days=990)  # (set right: 25 days are left)
        time.sleep(0.6)
        assert waiting(admin) == 0 and microsoft.arrived == [] and days_said(admin) == [-965]
        today[0] += datetime.timedelta(days=11)
        wait_until(lambda: microsoft.mails and len(days_said(admin)) == 2, "the next day it is said on was lost", timeout=20)
        assert subjects(microsoft) == ["in 14 days"] and days_said(admin) == [-965, 14]


def test_what_is_written_down_of_an_end_is_for_that_end_and_nothing_else_is_taken_for_it() -> None:
    ends = day(12)
    begun = {"expires": ends, "logged": 14, "mailed": 14}
    assert m365.said_of({}, ends) == begun and m365.said_of({}, day(14)) == {"expires": day(14), "logged": None, "mailed": None}
    assert m365.said_of({}, day(40)) == {"expires": day(40), "logged": None, "mailed": None}
    for kept in ({"expires": ends, "logged": 30, "mailed": None}, {"expires": ends, "logged": -1, "mailed": 0}):
        assert m365.said_of(kept, ends) is kept
        assert m365.said_of(kept, day(11)) == {**begun, "expires": day(11)}  # (another end: it begins anew)
    for odd in (None, [], {"expires": ends}, {**begun, "logged": 5}, {**begun, "mailed": "7"}, {**begun, "logged": True}, {**begun, "mailed": 7.0}, {**begun, "mailed": []}):
        assert m365.said_of(odd, ends) == begun


def test_the_days_it_is_said_on() -> None:
    # What is left, and the step it belongs to: the last one reached. None: too early to say anything.
    steps = {31: None, 30: 30, 29: 30, 15: 30, 14: 14, 8: 14, 7: 7, 4: 7, 3: 3, 2: 3, 1: 1, 0: 0, -1: -1, -400: -1}
    assert {days: m365.step(days) for days in steps} == steps
    assert m365.days_left("2027-02-30") is None and m365.days_left("") is None and m365.days_left(None) is None


def test_other_kinds_have_no_end_to_say(tmp_path: Path, microsoft: FakeM365) -> None:
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/alerts/destinations", json={"kind": "resend", "key": "re_123456789_abcdefghij", "sender": "a@example.com", "to": ["b@example.com"]})
        assert reply.status_code == 201 and reply.json()["destination"]["secret_days"] is None
    assert destinations.KIND_NAMES["m365"] == "Email (Microsoft 365)"


def test_the_words_of_an_answers_first_line_hold_no_token_either() -> None:
    token, secret = "eyJ0T0kEnzQ7xW9vB2nM4kJ6hG8f", {"client_secret": SECRET}
    for status in (200, 400, 503):
        said = destinations.letter_outcome(m365.taken(egress.Reply(status, f"No {token} {SECRET}"), token), secret)
        assert said.ok is (status == 200) and "[hidden]" in said.said and token[:8] not in said.said and SECRET[:8] not in said.said


def test_a_token_is_asked_for_once_for_a_mail_that_microsoft_never_takes(tmp_path: Path, microsoft: FakeM365) -> None:
    # Microsoft blocks an application that asks for tokens over and over (AADSTS50196): with one from memory refused, one
    # new one is asked for, and no more, whatever is answered to it.
    with wall(tmp_path) as admin:
        place = added(admin)
        assert pressed(admin, place).status_code == 200
        microsoft.answers[GRAPH] = [refused_mail(401, "InvalidAuthenticationToken", "Lifetime validation failed, the token is expired.")]
        reply = pressed(admin, place)
        assert reply.status_code == 502 and "InvalidAuthenticationToken" in reply.json()["message"]
        assert len(microsoft.at(LOGIN)) == 2 and len(microsoft.at(GRAPH)) == 3
        microsoft.answers = {LOGIN: [refused_token(400, "temporarily_unavailable", 90033, "A transient error has occurred. Please try again.")]}
        assert "temporarily_unavailable" in pressed(admin, place).json()["message"] and len(microsoft.at(LOGIN)) == 3
