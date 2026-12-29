"""Google Chat, Matrix, Pushover and Gotify as places an alert can go (0.6.0): what each takes when it is set up, what each is
sent and in what bounds, which answer is a delivery, which a refusal for good and which is worth another try, and that no
secret of theirs goes elsewhere or is said back. By each service's own documentation, against stand-ins on loopback."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from qkvm import alerts, conformance, destinations, egress, exchange, kvm, server, update, vault
from qkvm.destinations import Post
from tests.fake_alerts import GOOGLE_CHAT, GOTIFY, HOOKS, MATRIX, PUSHOVER, TOOK, Answer, FakeService
from tests.fake_kvm import FakeKvm
from tests.settings_file import settings_text
from tests.test_alerts import baseline
from tests.test_wall import PASSWORD, add, snap, wait_until, wall

# (Made up, each with a letter that makes it none of the service's own shapes a scanner knows.)
CHAT_KEY, CHAT_TOKEN = "K3Yqkvm-not-a-real-one", "T0K3Nqkvm_not-a-real-one%3D"
CHAT_URL = f"https://{GOOGLE_CHAT}/v1/spaces/AAQAqkvmTEST/messages?key={CHAT_KEY}&token={CHAT_TOKEN}"
ROOM = "!qkvmROOM:matrix.example.org"
MATRIX_TOKEN = "syt_cWt2bQ_n0tAr3alT0k3nQKVM_1aB2cD"
PUSH_APP, PUSH_USER = "aQKVMt3stAPPt0ken00000000000zz", "uQKVMt3stUSERk3y00000000000zzz"
GOTIFY_TOKEN = "AqKvM.t3st_T0k"

FORMS: dict[str, dict[str, Any]] = {
    "googlechat": {"url": CHAT_URL},
    "matrix": {"url": f"https://{MATRIX}", "token": MATRIX_TOKEN, "room": ROOM},
    "pushover": {"token": PUSH_APP, "key": PUSH_USER},
    "gotify": {"url": f"https://{GOTIFY}", "token": GOTIFY_TOKEN},
}
HOSTS = {"googlechat": GOOGLE_CHAT, "matrix": MATRIX, "pushover": PUSHOVER, "gotify": GOTIFY}
SECRETS = (CHAT_KEY, CHAT_TOKEN, unquote(CHAT_TOKEN), MATRIX_TOKEN, PUSH_APP, PUSH_USER, GOTIFY_TOKEN)
KINDS = list(FORMS)
SELF_HOSTED = ("matrix", "gotify")

LINK = "https://wall.example:8787/#tile=ab12cd34"
OFFLINE = alerts.describe("Build server", "10.0.0.5", "online", "offline", device_id="ab12cd34")


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "FRAME_MIN_AGE", 0)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 10)
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(alerts, "CHECK_EVERY", 0.05)
    monkeypatch.setattr(alerts, "RETRY_AFTER", (0.0, 0.0, 0.0))
    monkeypatch.setattr(server, "TEST_EVERY", 0.0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def services(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeService]:
    fake = FakeService(tmp_path / "services", monkeypatch)
    yield fake
    fake.close()


def checked(kind: str, said: dict[str, Any], kept: dict[str, str] | None = None, before: str | None = None) -> tuple[dict[str, Any], dict[str, str], str]:
    return destinations.check(kind, said, kept or {}, before)


def sent_to(kind: str, *many: alerts.Alert, link: str = LINK, minimal: bool = False) -> Post:
    """What goes to a destination of this kind for these alerts: one message."""
    config, secrets, _ = checked(kind, FORMS[kind])
    [post] = destinations.outgoing(kind, config, secrets, list(many) or [OFFLINE], link=link, minimal=minimal)
    assert isinstance(post, Post)
    return post


def words(kind: str, body: bytes) -> str:
    """The words of a message, as a person is shown them."""
    said = json.loads(body)
    return str(said["text"] if kind == "googlechat" else said["body"] if kind == "matrix" else f"{said.get('title', '')}\n{said['message']}")


def added(admin: Any, kind: str, **more: Any) -> str:
    reply = admin.post("/api/v1/alerts/destinations", json={"kind": kind, **FORMS[kind], **more})
    assert reply.status_code == 201, reply.text
    return str(reply.json()["destination"]["id"])


def listed(admin: Any) -> list[dict[str, Any]]:
    return list(admin.get("/api/v1/alerts/destinations").json()["destinations"])


async def own() -> egress.Own:
    return egress.Own(frozenset(), frozenset())


def delivered(kind: str, *batches: list[alerts.Alert], **more: Any) -> list[alerts.Delivery]:
    """Each batch delivered to a destination of this kind as the wall delivers it (alerts.Courier, with its tries): its log,
    the oldest first."""
    config, secrets, _ = checked(kind, {**FORMS[kind], **more})
    target = alerts.Target("d1", kind, config, secrets, False, False, "")
    courier = alerts.Courier(lambda _: target, own, lambda *_: None)

    async def run() -> None:
        for batch in batches or ([OFFLINE],):
            await courier._deliver("d1", batch)

    asyncio.run(run())
    return list(reversed(courier.log["d1"]))


# --- what each takes ---------------------------------------------------------------------------------------------------


def test_each_takes_what_it_needs_and_shows_only_its_host() -> None:
    assert checked("googlechat", FORMS["googlechat"]) == ({}, {"url": CHAT_URL}, GOOGLE_CHAT)
    assert checked("matrix", FORMS["matrix"]) == ({"room": ROOM}, {"url": f"https://{MATRIX}", "token": MATRIX_TOKEN}, MATRIX)
    assert checked("pushover", FORMS["pushover"]) == ({}, {"token": PUSH_APP, "key": PUSH_USER}, PUSHOVER)
    assert checked("gotify", FORMS["gotify"]) == ({}, {"url": f"https://{GOTIFY}", "token": GOTIFY_TOKEN}, GOTIFY)
    # A room of version 12 names no server; and what is saved is what a second look at it finds, too.
    assert checked("matrix", {**FORMS["matrix"], "room": "!0fvB9kQqkvmTEST-roomOFv12_x"})[0] == {"room": "!0fvB9kQqkvmTEST-roomOFv12_x"}
    for kind in KINDS:
        config, secrets, host = checked(kind, FORMS[kind])
        assert checked(kind, {**config, **secrets}) == (config, secrets, host) == checked(kind, config, secrets)


@pytest.mark.parametrize(
    "kind, typed, kept",
    [
        ("gotify", "https://push.example.org/", "https://push.example.org"),
        ("gotify", "https://push.example.org/message", "https://push.example.org"),
        ("gotify", "http://192.168.1.20:8080/gotify/message/", "http://192.168.1.20:8080/gotify"),
        ("gotify", "https://example.org/messages", "https://example.org/messages"),  # (a folder that only begins so)
        ("matrix", "https://matrix.example.org/_matrix/client/v3/", "https://matrix.example.org"),
        ("matrix", "http://synapse:8008", "http://synapse:8008"),
        ("matrix", "https://example.org/hs/_matrix", "https://example.org/hs"),
    ],
)
def test_the_address_of_a_server_of_ones_own_is_kept_without_what_the_service_puts_behind_it(kind: str, typed: str, kept: str) -> None:
    assert checked(kind, {**FORMS[kind], "url": typed})[1]["url"] == kept


@pytest.mark.parametrize(
    "kind, wrong",
    [
        ("googlechat", {"url": ""}),
        ("googlechat", {"url": CHAT_URL.replace("https://", "http://")}),
        ("googlechat", {"url": CHAT_URL.replace(GOOGLE_CHAT, f"{GOOGLE_CHAT}.evil.example")}),
        ("googlechat", {"url": CHAT_URL.replace(GOOGLE_CHAT, f"{GOOGLE_CHAT}@evil.example")}),
        ("googlechat", {"url": CHAT_URL.replace(GOOGLE_CHAT, f"user:pass@{GOOGLE_CHAT}")}),
        ("googlechat", {"url": CHAT_URL.replace(GOOGLE_CHAT, f"{GOOGLE_CHAT}:8443")}),
        ("googlechat", {"url": CHAT_URL.replace("/messages", "/members")}),
        ("googlechat", {"url": CHAT_URL.replace("/messages", "/messages/../../../v2")}),
        ("googlechat", {"url": CHAT_URL.partition("&token")[0]}),  # (cut as it was copied)
        ("googlechat", {"url": CHAT_URL.replace(f"key={CHAT_KEY}&", "")}),
        ("matrix", {"room": "#ops:example.org"}),
        ("matrix", {"room": "!"}),
        ("matrix", {"room": "!a b:example.org"}),
        ("matrix", {"room": "!" + "a" * 255}),
        ("matrix", {"room": ""}),
        ("matrix", {"token": ""}),
        ("matrix", {"token": "short"}),  # (too short to be told from the server's own words, and no token)
        ("matrix", {"token": "abcdefgh\r\nX-Other: 1"}),
        ("matrix", {"url": "https://bot:password@matrix.example.org"}),  # (it would take the token's place in the header)
        ("matrix", {"url": "https://matrix.example.org/?access_token=abc"}),
        ("matrix", {"url": "ftp://matrix.example.org"}),
        ("pushover", {"token": PUSH_APP[:-1]}),
        ("pushover", {"token": PUSH_APP + "x"}),
        ("pushover", {"key": f"{PUSH_USER},{PUSH_USER}"}),
        ("pushover", {"key": PUSH_USER[:-1] + "-"}),
        ("pushover", {"key": ""}),
        ("pushover", {"token": ""}),
        ("gotify", {"token": ""}),
        ("gotify", {"token": "abc"}),
        ("gotify", {"token": "Aabcdefgh X-Other"}),
        ("gotify", {"url": f"https://{GOTIFY}/message?token={GOTIFY_TOKEN}"}),
        ("gotify", {"url": "http://[fe80::1%25eth0]/"}),
    ],
)
def test_what_each_does_not_take(kind: str, wrong: dict[str, str]) -> None:
    with pytest.raises(ValueError) as refused:
        checked(kind, {**FORMS[kind], **wrong})
    assert not [secret for secret in SECRETS if secret in str(refused.value)]


def test_a_saved_token_goes_only_to_the_server_it_was_saved_for() -> None:
    for kind in SELF_HOSTED:
        config, kept, _ = checked(kind, FORMS[kind])
        before = destinations.reached(kind, config, kept)
        here = {**FORMS[kind], "token": ""}
        assert checked(kind, here, kept, before)[1] == kept
        assert checked(kind, {**here, "url": FORMS[kind]["url"] + "/folder"}, kept, before)[1]["token"] == FORMS[kind]["token"]  # (the same server)
        for elsewhere in ("https://evil.example", FORMS[kind]["url"] + ":8443", FORMS[kind]["url"].replace("https", "http")):
            with pytest.raises(ValueError, match="type its token again") as refused:
                checked(kind, {**here, "url": elsewhere}, kept, before)
            assert "forget" not in str(refused.value)  # (a token it cannot do without)
            assert checked(kind, {**here, "url": elsewhere, "token": "typed-for-it"}, kept, before)[1]["token"] == "typed-for-it"
    # Pushover is reached at one place alone: a field left empty is the one saved.
    config, kept, _ = checked("pushover", FORMS["pushover"])
    assert checked("pushover", {"token": "", "key": ""}, kept, destinations.reached("pushover", config, kept))[1] == kept


def test_another_receiver_is_another_room_key_or_application_and_nothing_else() -> None:
    def receiver(kind: str, **other: str) -> str:
        config, secrets, _ = checked(kind, {**FORMS[kind], **other})
        return destinations.receiver(kind, config, secrets)

    assert receiver("matrix") == receiver("matrix", token="another-account") != receiver("matrix", room="!other:matrix.example.org")
    assert receiver("matrix") != receiver("matrix", url="https://matrix.example.net")
    assert receiver("pushover") == receiver("pushover", token="b" * 30) != receiver("pushover", key="g" * 30)
    # (Gotify's token is what names the application, and whose it is: as PagerDuty's routing key.)
    assert receiver("gotify") == receiver("gotify", url=f"https://{GOTIFY}/message") != receiver("gotify", token="AnotherToken")
    assert receiver("gotify") != receiver("gotify", url="https://push.example.net")
    assert receiver("googlechat") != receiver("googlechat", url=CHAT_URL.replace("AAQAqkvmTEST", "AAQAqkvmOTHER"))


# --- what each is sent -------------------------------------------------------------------------------------------------


def test_google_chat_is_sent_text_that_calls_nobody() -> None:
    post = sent_to("googlechat")
    assert (post.method, post.url, post.headers["Content-Type"]) == ("POST", CHAT_URL, "application/json")
    assert json.loads(post.body) == {"text": f"*Build server is offline*\nThe KVM stopped answering.\n{LINK}"}
    # A name or a device's words that would call everybody in the space together, or show a link under other words.
    noisy = alerts.describe("<users/all> rack 3", "", "online", "error", "see <https://evil.example|the wall>", device_id="x")
    said = words("googlechat", sent_to("googlechat", noisy).body)
    assert "<" not in said and ">" not in said and "users/all" in said and said.endswith(LINK)


def test_matrix_is_sent_a_message_that_notifies_and_mentions_nobody() -> None:
    post = sent_to("matrix")
    before, _, transaction = post.url.rpartition("/")
    assert before == "https://matrix.example.org/_matrix/client/v3/rooms/%21qkvmROOM%3Amatrix.example.org/send/m.room.message"
    assert post.method == "PUT" and transaction.isalnum() and len(transaction) >= 32
    assert post.headers == {"Content-Type": "application/json", "Authorization": f"Bearer {MATRIX_TOKEN}"}
    # (m.text: a room's default rules notify nobody of an m.notice. And m.mentions, empty: without it, older servers and
    # clients look for "@room" and names in the text.)
    assert json.loads(post.body) == {"msgtype": "m.text", "body": f"Build server is offline\nThe KVM stopped answering.\n{LINK}", "m.mentions": {}}
    assert sent_to("matrix").url != post.url  # (another message, another transaction)
    # A room's id cannot lead to another request of the server's.
    config, secrets, _ = checked("matrix", {**FORMS["matrix"], "room": "!../../x?y#z%2F:example.org"})
    [sly] = destinations.outgoing("matrix", config, secrets, [OFFLINE], link="", minimal=False)
    assert isinstance(sly, Post) and "/rooms/%21..%2F..%2Fx%3Fy%23z%252F%3Aexample.org/send/m.room.message/" in sly.url


def test_pushover_is_sent_its_fields_and_never_an_emergency() -> None:
    post = sent_to("pushover")
    assert (post.method, post.url) == ("POST", "https://api.pushover.net/1/messages.json")
    assert json.loads(post.body) == {
        "token": PUSH_APP, "user": PUSH_USER, "title": "Build server is offline", "message": "The KVM stopped answering.", "priority": 1,
        "url": LINK, "url_title": "Open the wall",
    }  # fmt: skip
    # Without a text (minimal content), the title is the message, which Pushover has to have, and is not said twice.
    assert json.loads(sent_to("pushover", minimal=True, link="").body) == {"token": PUSH_APP, "user": PUSH_USER, "message": "Build server is offline", "priority": 1}


def test_gotify_is_sent_plain_text_with_the_token_in_a_header_and_a_tap_that_opens_the_wall() -> None:
    post = sent_to("gotify")
    assert (post.method, post.url) == ("POST", f"https://{GOTIFY}/message")
    assert post.headers == {"Content-Type": "application/json", "X-Gotify-Key": GOTIFY_TOKEN}  # (never in the address, which proxies log)
    assert json.loads(post.body) == {
        "title": "Build server is offline", "message": f"The KVM stopped answering.\n{LINK}", "priority": 8,
        "extras": {"client::notification": {"click": {"url": LINK}}},
    }  # fmt: skip
    assert json.loads(sent_to("gotify", minimal=True, link="").body) == {"title": "Build server is offline", "message": "Build server is offline", "priority": 8}


def test_what_is_serious_is_told_at_high_priority_and_the_rest_as_any_message() -> None:
    def priorities(alert: alerts.Alert) -> tuple[int, int]:
        return tuple(json.loads(sent_to(kind, alert).body)["priority"] for kind in ("pushover", "gotify"))  # type: ignore[return-value]

    high, usual = (1, 8), (0, 5)
    assert priorities(OFFLINE) == high
    assert priorities(alerts.describe("x", "", "online", "auth", device_id="x")) == high
    assert priorities(alerts.describe("x", "", "online", "no_signal", device_id="x")) == usual  # (a warning)
    assert priorities(alerts.describe("x", "", "offline", "online", device_id="x")) == usual
    assert priorities(alerts.Alert("test", "qKVM", "", "online", "online", "t", "x", event="test")) == usual
    many = [alerts.describe(f"M{n}", "", "online", state, device_id=f"m{n}") for n, state in enumerate(("no_signal", "offline"))]
    assert [json.loads(sent_to(kind, *many).body)["priority"] for kind in ("pushover", "gotify")] == [1, 8]  # (the worst of them)


@pytest.mark.parametrize("name", ["Machine", "\U0001f5a5" * 70])
def test_many_changes_are_one_message_within_what_each_service_takes(name: str) -> None:
    # (Pushover: 1024 characters and 250 of a title. Google Chat: 4 KB of text, by its limits page. Matrix: an event of 64 KiB.)
    many = [alerts.describe(f"{name} {n}", f"10.0.0.{n}", "online", "offline", device_id=f"m{n}") for n in range(40)]
    said = {kind: words(kind, sent_to(kind, *many, link="https://wall.example/").body) for kind in KINDS}
    for kind, text in said.items():
        assert "40 changes on the wall" in text and f"{name} 0 is offline" in text, (kind, text)
    pushover = json.loads(sent_to("pushover", *many).body)
    assert len(pushover["message"]) <= 1024 and len(pushover["title"]) <= 250
    assert len(said["googlechat"].encode()) <= 4096 and said["googlechat"].endswith("\nhttps://wall.example/")  # (the link is never what goes)
    assert len(sent_to("matrix", *many).body) < 60_000 and said["matrix"].endswith("\nhttps://wall.example/")
    if name != "Machine":
        # (Fewer than thirty go in: those named are whole, and the rest is counted. It was cut, and ended in "...": A5 of the review.
        # Pushover, by characters: eleven lines of 85 or 86 and the count are 958, a twelfth 1045. Google Chat, by bytes: thirteen.)
        for text, most in ((pushover["message"], 11), (said["googlechat"].removesuffix("\nhttps://wall.example/"), 13)):
            named = text.count(" is offline")
            assert named == most and text.endswith(f"is offline\nand {40 - named} more"), (named, text[-40:])
    else:
        assert "and 10 more" in said["googlechat"] and "and 10 more" in said["matrix"] and "and 10 more" in said["gotify"]
    # One change with a text of any length is held to the same.
    long = alerts.describe("DB", "", "online", "error", "\u00e9" * 100_000, device_id="x")
    assert len(json.loads(sent_to("pushover", long).body)["message"]) == 1024
    assert len(words("googlechat", sent_to("googlechat", long).body).encode()) <= 4096
    assert len(sent_to("matrix", long).body) < 60_000 and len(sent_to("gotify", long).body) < 60_000


# --- which answer is a delivery ----------------------------------------------------------------------------------------

PAGE = b"<html><title>INTRANET payroll</title>Sign in</html>"
# (kind, what it answers, whether that is a delivery, how many tries it gets where it answers so each time)
ANSWERS: list[tuple[str, Answer, bool, int]] = [
    ("googlechat", Answer(200, b'{"name":"spaces/A/messages/B","thread":{"name":"spaces/A/threads/C"}}'), True, 1),
    ("googlechat", Answer(400, b'{"error":{"code":400,"message":"Message cannot be empty","status":"INVALID_ARGUMENT"}}'), False, 1),
    ("googlechat", Answer(403, b'{"error":{"code":403,"message":"The caller does not have permission","status":"PERMISSION_DENIED"}}'), False, 1),
    ("googlechat", Answer(404, b'{"error":{"code":404,"message":"Requested entity was not found","status":"NOT_FOUND"}}'), False, 1),
    ("googlechat", Answer(429, b'{"error":{"code":429,"message":"Resource has been exhausted","status":"RESOURCE_EXHAUSTED"}}'), False, 4),
    ("googlechat", Answer(503, b'{"error":{"code":503,"message":"The service is currently unavailable","status":"UNAVAILABLE"}}'), False, 4),
    ("matrix", Answer(200, TOOK[MATRIX]), True, 1),
    ("matrix", Answer(200, PAGE), False, 4),
    ("matrix", Answer(200, b'{"event_id":["$x"]}'), False, 4),
    ("matrix", Answer(400, b'{"errcode":"M_BAD_JSON","error":"Not good"}'), False, 1),
    ("matrix", Answer(401, b'{"errcode":"M_UNKNOWN_TOKEN","error":"Invalid access token passed.","soft_logout":false}'), False, 1),
    ("matrix", Answer(403, b'{"errcode":"M_FORBIDDEN","error":"User @qkvm:example.org not in room"}'), False, 1),
    ("matrix", Answer(404, b'{"errcode":"M_UNRECOGNIZED","error":"Unrecognized request"}'), False, 1),
    ("matrix", Answer(413, b'{"errcode":"M_TOO_LARGE","error":"event too large"}'), False, 1),
    ("matrix", Answer(429, b'{"errcode":"M_LIMIT_EXCEEDED","error":"Too Many Requests","retry_after_ms":20}'), False, 4),
    ("matrix", Answer(502, b"Bad Gateway"), False, 4),
    ("pushover", Answer(200, TOOK[PUSHOVER]), True, 1),
    ("pushover", Answer(200, b'{"status":0,"errors":["message cannot be blank"],"request":"x"}'), False, 1),
    ("pushover", Answer(200, PAGE), False, 4),
    ("pushover", Answer(400, b'{"user":"invalid","errors":["user identifier is invalid"],"status":0,"request":"x"}'), False, 1),
    # (The month's messages are used up: "repeating your same request will not work, no matter how many times you retry it".)
    ("pushover", Answer(429, b'{"errors":["application is over its monthly quota"],"status":0}'), False, 1),
    ("pushover", Answer(500, b""), False, 4),
    ("gotify", Answer(200, TOOK[GOTIFY]), True, 1),
    # (Gotify says the message back: one longer than is read of an answer is a delivery all the same.)
    ("gotify", Answer(200, echo=lambda got: b'{"id":26,"appid":5,"message":"' + b"x" * 20_000 + b'"}'), True, 1),
    ("gotify", Answer(200, PAGE), False, 4),
    ("gotify", Answer(200, b'{"token":"none of its messages"}'), False, 4),
    ("gotify", Answer(400, b'{"error":"Bad Request","errorCode":400,"errorDescription":"appid is missing"}'), False, 1),
    ("gotify", Answer(401, b'{"error":"Unauthorized","errorCode":401,"errorDescription":"you need to provide a valid access token"}'), False, 1),
    ("gotify", Answer(500, b'{"error":"Internal Server Error","errorCode":500,"errorDescription":"database is locked"}'), False, 4),
]


@pytest.mark.parametrize("kind, answer, taken, tries", ANSWERS, ids=[f"{kind} {answer.status} {number}" for number, (kind, answer, _, _) in enumerate(ANSWERS)])
def test_what_counts_as_delivered_as_refused_for_good_and_as_worth_another_try(services: FakeService, kind: str, answer: Answer, taken: bool, tries: int) -> None:
    services.answers[HOSTS[kind]] = [answer]
    [delivery] = delivered(kind)
    assert (delivery.ok, delivery.attempts, len(services.at(HOSTS[kind]))) == (taken, tries, tries), delivery
    assert delivery.said.startswith(f"HTTP {answer.status}") and "INTRANET" not in delivery.said, delivery.said
    if answer.body == PAGE:
        assert destinations.KIND_NAMES[kind] in delivery.said, delivery.said  # (that it was not the service that answered)


def test_a_service_that_was_away_gets_the_alert_when_it_is_back(services: FakeService) -> None:
    for kind, host in HOSTS.items():
        services.answers[host] = [Answer(503, b"busy"), Answer(200, TOOK.get(host, b"{}"))]
        [delivery] = delivered(kind)
        assert (delivery.ok, delivery.attempts) == (True, 2), (kind, delivery)


def test_a_matrix_message_tried_again_is_the_same_transaction_and_the_next_one_another(services: FakeService) -> None:
    # An answer lost on the way (the server took the message, and was not heard) is asked for again: the server knows the
    # transaction, answers with the event it made, and nothing is in the room twice.
    services.answers[MATRIX] = [Answer(200, PAGE), Answer(504, b"Gateway Timeout"), Answer(200, TOOK[MATRIX])]
    first, second = delivered("matrix", [OFFLINE], [OFFLINE])
    assert (first.ok, first.attempts, second.ok, second.attempts) == (True, 3, True, 1)
    one, again, then, other = (each.path for each in services.at(MATRIX))
    assert one == again == then != other and {each.method for each in services.at(MATRIX)} == {"PUT"}


def test_what_a_service_says_of_its_wait_is_kept_to_whatever_it_says() -> None:
    def waited(kind: str, body: str, **headers: str) -> destinations.Outcome:
        named = {name.replace("_", "-"): value for name, value in headers.items()}
        return destinations.outcome(kind, egress.Reply(429, "", named, body.encode()), {})

    assert waited("matrix", '{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":2500}').wait == 2.5
    assert waited("matrix", '{"errcode":"M_LIMIT_EXCEEDED","retry_after_ms":2500}', retry_after="7").wait == 7.0  # (the header: what the spec has now)
    # Answers nobody means well with: a number no float holds ended the delivery as an error of qKVM's own, never tried again.
    for much in ("1" + "0" * 400, "1e999", "99999999999"):
        for kind, field in (("matrix", "retry_after_ms"), ("discord", "retry_after"), ("telegram", "retry_after")):
            said = waited(kind, f'{{"{field}":{much}}}')
            assert (said.again, said.wait) == (True, destinations.LONGEST_WAIT), (kind, much)
    for odd in ("-5", "NaN", "true", '"soon"', "[1]", "null", '{"x":1}'):
        said = waited("matrix", f'{{"retry_after_ms":{odd}}}')
        assert (said.again, said.wait) == (True, 0.0), odd


@pytest.mark.parametrize("kind", KINDS)
def test_an_answer_of_no_shape_a_service_has_is_read_without_harm(kind: str) -> None:
    secrets = checked(kind, FORMS[kind])[1]
    bodies = [b"", b"{", b"[" * 8192, b'{"a":' * 1500, b"null", b"[]", b"[1]", b"\xff\xfe\x00", b'{"status":{"x":1},"id":{},"event_id":{},"errors":{"a":1},"error":[1]}', b'{"id":' + b"9" * 5000 + b"}"]
    for status in (200, 204, 400, 429, 500):
        for body in bodies:
            said = destinations.outcome(kind, egress.Reply(status, "", {}, body), secrets)
            assert said.ok is (status < 300 and kind == "googlechat"), (status, body[:40])
            assert said.said.isprintable() and len(said.said) <= destinations.MOST_SAID


# --- on the way: where it goes, and where it never does ----------------------------------------------------------------


def test_a_redirect_is_not_followed_and_takes_no_token_along(services: FakeService) -> None:
    for kind, host in HOSTS.items():
        for status in (302, 307, 308):
            services.answers[host] = [Answer(status, b"", {"Location": f"https://{HOOKS}/collect"})]
            [delivery] = delivered(kind)
            assert (delivery.ok, delivery.attempts) == (False, 1) and "redirect" in delivery.said, (kind, delivery)
    assert services.at(HOOKS) == []


def test_pushover_is_never_spoken_to_on_more_than_two_connections(services: FakeService) -> None:
    # ("Do not create more than 2 concurrent HTTP requests (TCP connections) to our API.") Five destinations, five people:
    # a switch that dies is told to each at the same moment.
    lock, at_once, most = threading.Lock(), [0], [0]

    def slowly(_: Any) -> bytes:
        with lock:
            at_once[0] += 1
            most[0] = max(most[0], at_once[0])
        time.sleep(0.2)
        with lock:
            at_once[0] -= 1
        return TOOK[PUSHOVER]

    services.answers[PUSHOVER] = [Answer(200, echo=slowly)]
    config, secrets, _ = checked("pushover", FORMS["pushover"])
    courier = alerts.Courier(lambda each: alerts.Target(each, "pushover", config, secrets, False, False, ""), own, lambda *_: None)

    async def run() -> None:
        await asyncio.gather(*(courier._deliver(f"d{number}", [OFFLINE]) for number in range(5)))

    asyncio.run(run())
    assert most[0] == 2 and all(courier.log[f"d{number}"][0].ok for number in range(5)), most


def test_one_of_ones_own_is_reached_by_the_rules_of_every_alert(tmp_path: Path) -> None:
    # Refused until "May be a private address" is ticked: this computer and the network. Ticked or not: a cloud's metadata
    # service and the wall itself.
    with wall(tmp_path) as admin:
        own_port = admin.core.store.server.port  # type: ignore[attr-defined]

        def said(kind: str, url: str, private: bool) -> str:
            reply = admin.post(f"/api/v1/alerts/destinations/{added(admin, kind, url=url, private=private)}/test")
            assert reply.status_code == 502, reply.text
            return str(reply.json()["message"])

        for kind in SELF_HOSTED:
            assert "private address" in said(kind, "http://192.168.1.20:8080", False)
            assert "this computer (loopback)" in said(kind, "http://127.0.0.1:9", False)
            assert "link-local" in said(kind, "http://169.254.169.254", True)
            assert "metadata" in said(kind, "http://[fd00:ec2::254]", True)
            assert "this wall" in said(kind, f"http://127.0.0.1:{own_port}", True)
        # Google Chat's own address, and no other: 422 as it is typed.
        for elsewhere in ("http://192.168.1.20/v1/spaces/A/messages?key=a&token=b", "https://169.254.169.254/v1/spaces/A/messages?key=a&token=b"):
            assert admin.post("/api/v1/alerts/destinations", json={"kind": "googlechat", "url": elsewhere, "private": True}).status_code == 422


@pytest.mark.parametrize("kind", SELF_HOSTED)
def test_one_on_this_computer_is_sent_to_with_the_switch(tmp_path: Path, kind: str) -> None:
    got: list[tuple[str, str, dict[str, str]]] = []

    class Taking(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            got.append((self.command, self.path, dict(self.headers)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(TOOK[HOSTS[kind]])

        do_PUT = do_POST

        def log_message(self, *said: Any) -> None:
            pass

    taking = ThreadingHTTPServer(("127.0.0.1", 0), Taking)
    threading.Thread(target=taking.serve_forever, daemon=True).start()
    try:
        with wall(tmp_path) as admin:
            made = added(admin, kind, url=f"http://127.0.0.1:{taking.server_port}/behind-a-proxy/", private=True)
            reply = admin.post(f"/api/v1/alerts/destinations/{made}/test")
            assert reply.status_code == 200, reply.text
        [(method, path, headers)] = got
        assert path.startswith("/behind-a-proxy/_matrix/client/v3/rooms/" if kind == "matrix" else "/behind-a-proxy/message")
        assert (method, headers.get("Authorization"), headers.get("X-Gotify-Key")) == (("PUT", f"Bearer {MATRIX_TOKEN}", None) if kind == "matrix" else ("POST", None, GOTIFY_TOKEN))
    finally:
        taking.shutdown()
        taking.server_close()


# --- on a wall -----------------------------------------------------------------------------------------------------------


def test_each_is_set_up_edited_and_tested_and_its_secrets_are_never_shown(tmp_path: Path, services: FakeService) -> None:
    with wall(tmp_path) as admin:
        made = {kind: added(admin, kind) for kind in KINDS}
        shown = {one["kind"]: one for one in listed(admin)}
        assert {kind: (one["host"], one["config"]) for kind, one in shown.items()} == {kind: (HOSTS[kind], {"room": ROOM} if kind == "matrix" else {}) for kind in KINDS}
        assert all(one["known"] and not one["private"] for one in shown.values())
        for kind, place in made.items():
            path = f"/api/v1/alerts/destinations/{place}"
            assert admin.post(f"{path}/test").json()["said"] == "HTTP 200"
            assert "Test alert from qKVM" in words(kind, services.at(HOSTS[kind])[-1].body)
            # Its name changed, and nothing typed again: what is saved is sent as before.
            assert admin.put(path, json={"kind": kind, "name": f"Ops {kind}", "room": ROOM if kind == "matrix" else ""}).status_code == 200
            assert admin.post(f"{path}/test").status_code == 200
            first, second = services.at(HOSTS[kind])
            assert [(each.headers.get("Authorization"), each.headers.get("X-Gotify-Key")) for each in (first, second)].count((first.headers.get("Authorization"), first.headers.get("X-Gotify-Key"))) == 2
            if kind in SELF_HOSTED:
                moved = admin.put(path, json={"kind": kind, "url": f"https://{HOOKS}", "room": ROOM})
                assert moved.status_code == 422 and "again" in moved.json()["message"], moved.text
        assert services.at(HOOKS) == []
        said = settings_text(tmp_path / "qkvm.json") + json.dumps([listed(admin), admin.get("/api/v1/alerts").json(), admin.get("/api/v1/audit").json()])
    assert not [secret for secret in SECRETS if secret in said]


def test_what_the_wall_answers_to_a_client_is_as_promised_with_each_of_them_first(tmp_path: Path, services: FakeService) -> None:
    # Nothing of the promise changed for them (api_v1.json): the alerts' settings and what a file holds, with each of them.
    strictly = conformance.Reading(version=None, strict=True)
    for kind in KINDS:
        with wall(tmp_path / kind) as admin:
            added(admin, kind)
            answer = admin.get("/api/v1/alerts").json()
            assert conformance.judged(answer, "alerts", strictly) == [] and (answer["format"], answer["has_webhook"]) == (kind, True)
            assert conformance.judged(admin.post("/api/v1/alerts/test").json(), "alerts", strictly) == [] and services.at(HOSTS[kind])
            file = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "a passphrase of the file", "parts": ["alerts"]}).text
            read = admin.post("/api/v1/import/read", json={"file": file, "passphrase": "a passphrase of the file"}).json()
            assert conformance.judged(read, "file_read", strictly) == [], read
            assert read["alerts"]["destinations"] == [{"kind": kind, "name": "", "host": HOSTS[kind], "private": False}] and read["left_out"] == []


def test_an_encrypted_file_carries_each_as_it_is_and_a_plain_one_none(tmp_path: Path) -> None:
    def kept(admin: Any) -> list[tuple[str, dict[str, Any], dict[str, str]]]:
        found = admin.core.store.destinations
        return [(one.kind, one.config, json.loads(admin.core.vault.read(one.secret, f"destination:{one.id}"))) for one in found]

    with wall(tmp_path / "one") as admin:
        for kind in KINDS:
            added(admin, kind, name=f"Ops {kind}", private=kind in SELF_HOSTED)
        there = kept(admin)
        sealed = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "a passphrase of the file", "parts": list(exchange.PARTS)}).text
        plain = admin.post("/api/v1/export", json={"password": PASSWORD, "passphrase": "", "parts": list(exchange.PARTS)}).text
    assert not [secret for secret in (*SECRETS, *HOSTS.values()) if secret in sealed or secret in plain] and "destinations" not in plain
    with wall(tmp_path / "two") as admin:
        taken = admin.post("/api/v1/import", json={"file": sealed, "passphrase": "a passphrase of the file", "take": ["alerts"]})
        assert taken.status_code == 200 and taken.json()["left_out"] == [], taken.text
        assert kept(admin) == there and [one["private"] for one in listed(admin)] == [kind in SELF_HOSTED for kind in KINDS]


def test_quiet_hours_reminders_and_back_to_normal_as_for_any_other(tmp_path: Path, services: FakeService, monkeypatch: pytest.MonkeyPatch) -> None:
    quiet = {"now": True}
    monkeypatch.setattr(destinations, "quiet", lambda destination, now: quiet["now"] and destination.name == "Night")
    monkeypatch.setattr(server, "REMINDER_MINUTE", 0.01)  # (a reminder after 30 minutes: 0.3 s here)
    monkeypatch.setattr(destinations, "SPACING", dict.fromkeys(destinations.SPACING, 0.05))
    fake = FakeKvm().start()

    def told(kind: str) -> str:
        return "\n".join(words(kind, each.body) for each in services.at(HOSTS[kind]))

    try:
        with wall(tmp_path) as admin:
            device = add(admin, fake.url, name="Build server")
            for kind in KINDS:
                added(admin, kind, name="Night" if kind in ("matrix", "pushover") else "Always", remind=30 if kind in ("matrix", "gotify") else 0)
            assert admin.put("/api/v1/alerts", json={"enabled": True}).status_code == 200
            assert admin.get(snap(device)).status_code == 200
            baseline(admin)
            fake.state.signal = False
            wait_until(lambda: "no video signal" in told("googlechat") and "Still" in told("gotify"), "those without quiet hours were not told", timeout=20)
            assert services.at(MATRIX) == [] and services.at(PUSHOVER) == []
            quiet["now"] = False
            wait_until(lambda: "no video signal" in told("pushover") and "Still" in told("matrix"), "nothing was told when the quiet hours ended", timeout=20)
            fake.state.signal = True
            wait_until(lambda: all("picture again" in told(kind) for kind in KINDS), "its end was not told everywhere", timeout=20)
            assert "Still" not in told("googlechat") and "Still" not in told("pushover")  # (no reminders asked for there)
    finally:
        fake.stop()
