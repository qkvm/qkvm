from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from qkvm import alerts, destinations, egress, kvm, update, vault
from qkvm.alerts import Alert, Watcher
from tests.stand_ins import stand_in
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_users import OTHER, account, visitor
from tests.test_wall import add, snap, wait_until, wall
from tests.settings_file import settings_text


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
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


class Inbox:
    """A stand-in for the service alerts are posted to: keeps what arrives."""

    def __init__(self, status: int = 200, fail_first: int = 0) -> None:
        self.received: list[dict[str, Any]] = []
        self.fail_first = fail_first  # this many posts are answered "try later" before `status` is
        inbox = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length", "0")))
                inbox.received.append({"path": self.path, "headers": dict(self.headers), "body": body})
                self.send_response(503 if len(inbox.received) <= inbox.fail_first else status)
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                pass

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        # By a name of its own: the wall's rules send nothing to loopback, and the tests' stand-ins are reached by name.
        self.url = f"http://{stand_in(self._server.server_address[1])}/hook"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def titles(self) -> list[str]:
        return [json.loads(item["body"])["title"] for item in self.received]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def inbox() -> Iterator[Inbox]:
    box = Inbox()
    yield box
    box.close()


def request_for(url: str, form: str, alert: Alert) -> destinations.Post:
    """What an address of 0.3.2, with its format, is sent for `alert`: as the first destination it is carried over to."""
    kind = "webhook" if form in ("auto", "json") else form
    [sent] = destinations.outgoing(kind, {"format": form} if kind == "webhook" else {}, {"url": url}, [alert], link="", minimal=False)
    assert isinstance(sent, destinations.Post)
    return sent


def baseline(admin: Any) -> None:
    """Wait until the watcher knows each KVM of the wall as online, which takes it two looks: what it knows first is no news.

    (Six tenths of a second were given it. On a slow computer the signal went before the second look: "no signal" was the
    first thing known, and the alert the test waited for never came.)"""
    known = admin.core.watcher.state
    wait_until(lambda: all(known(each.id) == "online" for each in admin.core.store.devices), "the watcher never knew what is normal", timeout=30)


def test_a_change_counts_once_it_has_settled() -> None:
    watcher = Watcher()
    assert watcher.observe("a", "online") is None
    assert watcher.observe("a", "online") is None  # the first thing known about a KVM is not news
    assert watcher.observe("a", "offline") is None  # one bad look could be a hiccup
    assert watcher.observe("a", "online") is None
    assert watcher.observe("a", "offline") is None
    assert watcher.observe("a", "connecting") is None  # in-between states say nothing either way
    assert watcher.observe("a", "offline") == ("online", "offline")
    assert watcher.observe("a", "offline") is None  # told once
    assert watcher.observe("a", "no_signal") is None
    assert watcher.observe("a", "no_signal") == ("offline", "no_signal")
    watcher.forget("a")
    assert watcher.observe("a", "offline") is None and watcher.observe("a", "offline") is None


def a_large_wall(path: Path, machines: int) -> Watcher:
    """A watcher of `machines` machines, each offline, and of what every one of the destinations knows of each, written down."""
    watcher = Watcher(path)
    ids = [f"{number:08x}" for number in range(machines)]
    for _ in range(alerts.SETTLE):
        for machine in ids:
            watcher.observe(machine, "offline")
    for number in range(alerts.MOST_DESTINATIONS):
        watcher.heard[f"d{number:07x}"] = dict.fromkeys(ids, "offline")
    text = watcher.to_write()
    assert text is not None
    watcher.write(text)
    return watcher


def test_the_book_a_large_wall_writes_is_read_back_whole(tmp_path: Path) -> None:
    # (The outside review of 0.4.0, bugs round 2, M7.) The book of what each machine was last seen as, and what each
    # destination knows of it, was written whole and read back up to a megabyte: a wall of 1100 machines and fifty
    # destinations (within what is taken up of it: alerts.MOST_WATCHED, MOST_DESTINATIONS) wrote more, and started with
    # nothing known, so that a receiver told a machine was offline was never told it was back. What the writer may write
    # is what the reader reads: MOST_BOOK, made of those limits.
    path = tmp_path / "watcher.json"
    written = a_large_wall(path, 1100)
    assert path.stat().st_size > 1_000_000
    again = Watcher(path)
    assert again.state("00000000") == "offline" and again.heard == written.heard and len(again.heard) == alerts.MOST_DESTINATIONS
    # The longest book those limits make fits: every id at its longest, every state at its longest.
    longest = "x" * alerts.MOST_ID
    book = {"stable": {f"{longest[:-8]}{n:08x}": "no_signal" for n in range(alerts.MOST_WATCHED)}}
    book["held"] = dict(book["stable"])
    one = json.dumps({"heard": {f"{longest[:-8]}{n:08x}": book["stable"] for n in range(alerts.MOST_DESTINATIONS)}, **book}, sort_keys=True)
    assert len(one) <= alerts.MOST_BOOK


def test_a_book_too_large_to_be_read_back_is_not_written_and_one_that_does_not_read_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # (M7.) One the reader would not take is never written over the one before, which still reads; and one that cannot be
    # read (damaged, or larger than is read) is said in the log, not taken silently for nothing known.
    path = tmp_path / "watcher.json"
    a_large_wall(path, 10)
    before = path.read_bytes()
    monkeypatch.setattr(alerts, "MOST_BOOK", len(before) + 100)
    with caplog.at_level("WARNING", logger="qkvm"):
        grown = a_large_wall(path, 20)
    assert path.read_bytes() == before and Watcher(path).state("00000009") == "offline" and Watcher(path).state("00000013") is None
    assert any("larger than qKVM reads back" in record.getMessage() for record in caplog.records), caplog.text
    assert grown.to_write() is None  # (the same, not tried again at every look: after a while, or a change)
    caplog.clear()
    path.write_bytes(before[: len(before) // 2])  # (cut short: a disk that failed under it)
    with caplog.at_level("WARNING", logger="qkvm"):
        assert Watcher(path).state("00000000") is None
    assert any("could not be read back" in record.getMessage() for record in caplog.records), caplog.text
    caplog.clear()
    monkeypatch.setattr(alerts, "MOST_BOOK", len(before) - 1)
    path.write_bytes(before)
    with caplog.at_level("WARNING", logger="qkvm"):
        assert Watcher(path).state("00000000") is None
    assert any("larger than qKVM reads back" in record.getMessage() for record in caplog.records), caplog.text


def test_each_service_is_spoken_to_in_its_own_way() -> None:
    alert = alerts.describe("Büro PC", "10.0.0.5", "online", "offline")
    assert (alert.kind, alert.title) == ("offline", "Büro PC is offline")
    assert alerts.describe("x", "", "no_signal", "online").title == "x has a picture again"
    assert alerts.describe("x", "", "offline", "online").kind == "recovered"
    assert alerts.describe("x", "", "online", "auth").kind == "problem"

    assert json.loads(request_for("https://discord.com/api/webhooks/1/abc", "auto", alert).body)["content"].startswith("**Büro PC")
    assert "text" in json.loads(request_for("https://hooks.slack.com/services/T/B/x", "auto", alert).body)
    ntfy = request_for("https://ntfy.sh/my-topic", "auto", alert)
    assert ntfy.headers == {"Title": "Bro PC is offline", "Tags": "warning", "Priority": "high"}
    assert ntfy.body == "The KVM stopped answering.".encode()
    generic = json.loads(request_for("https://example.org/hook", "auto", alert).body)
    assert (generic["event"], generic["device"], generic["state"], generic["previous"]) == ("offline", "Büro PC", "offline", "online")
    assert "app" in json.loads(request_for("https://ntfy.sh/topic", "json", alert).body)  # the admin's choice wins over the guess
    with pytest.raises(ValueError):
        egress.check_url("ftp://example.org/x")
    with pytest.raises(ValueError):
        egress.check_url("not an address")
    for odd in ("https://example.org/a" + chr(9) + "b", "https://example.org/a b", "https://exa" + chr(0) + "mple.org/x"):
        with pytest.raises(ValueError):  # the sender would choke on these later, with nobody watching
            egress.check_url(odd)


def test_alerts_are_posted_when_a_kvm_changes(tmp_path: Path, inbox: Inbox) -> None:
    fake = FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            device = add(admin, fake.url, name="Build server")
            assert admin.post("/api/v1/alerts/test").status_code == 409  # nowhere to send it yet
            assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": "nonsense"}).status_code == 422
            saved = admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url})
            assert saved.status_code == 200 and saved.json()["has_webhook"] is True
            assert inbox.url not in settings_text(tmp_path / "qkvm.json")  # stored encrypted: it may hold a token
            assert inbox.url not in json.dumps(admin.get("/api/v1/alerts").json())  # and never sent back to a browser

            assert admin.post("/api/v1/alerts/test").status_code == 200
            assert inbox.titles() == ["Test alert from qKVM"]
            assert admin.get(snap(device)).status_code == 200
            baseline(admin)

            fake.state.signal = False
            wait_until(lambda: "Build server has no video signal" in inbox.titles(), "no alert for the lost signal")
            fake.state.signal = True
            wait_until(lambda: "Build server has a picture again" in inbox.titles(), "no alert for the signal coming back")
            fake.stop()
            wait_until(lambda: "Build server is offline" in inbox.titles(), "no alert for the KVM going offline", timeout=20)
            assert len(inbox.titles()) == 4  # each change told once, not on every look

            events = [e for e in admin.get("/api/v1/audit").json()["entries"] if e["event"] == "alert"]
            assert [(e["was"], e["state"]) for e in events][::-1] == [
                ("online", "no_signal"), ("no_signal", "online"), ("online", "offline"),
            ]  # fmt: skip
    finally:
        fake.stop()


def test_a_stock_pikvm_whose_streamer_stops_while_nobody_watches_keeps_what_it_last_said_of_the_signal(tmp_path: Path, inbox: Inbox) -> None:
    # (The fake farm of 2026-11-22, finding 1.) Stock kvmd runs its streamer only while somebody watches, and says nothing of the
    # signal while it is stopped (null). A machine without a signal was taken for one with a picture each time nobody watched:
    # "has no video signal" and "has a picture again" in pairs, each time somebody looked. What it said last stands until it says
    # otherwise: one alert for the signal lost, none for its streamer stopping or starting. A machine with a picture stays online.
    dark, lit = FakeKvm(FakeState(stock=True)).start(), FakeKvm(FakeState(stock=True)).start()
    fakes = (dark, lit)

    def watched(on: bool) -> None:
        for fake in fakes:
            fake.state.streamer_until = time.monotonic() + 3600 if on else 0.0

    def looked(times: int) -> None:
        asked = [list(fake.state.asked).count("GET /api/streamer") for fake in fakes]
        wait_until(lambda: all(list(fake.state.asked).count("GET /api/streamer") >= was + times for fake, was in zip(fakes, asked, strict=True)), "no looks")

    try:
        watched(True)
        with wall(tmp_path) as admin:
            device, shown = add(admin, dark.url, name="Dark"), add(admin, lit.url, name="Lit")
            assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url}).status_code == 200

            def states() -> tuple[str, str]:
                now = admin.get("/api/v1/status").json()
                return now[device]["state"], now[shown]["state"]

            wait_until(lambda: states() == ("online", "online"), "they never answered a look")
            baseline(admin)
            dark.state.signal = False
            wait_until(lambda: inbox.titles() == ["Dark has no video signal"], f"no alert for the lost signal: {inbox.titles()}")
            for _ in range(3):  # (nobody watches, and somebody looks again: three times)
                watched(False)
                looked(4)
                assert states() == ("no_signal", "online")
                time.sleep(0.6)  # (time for an alert that is not to come)
                watched(True)
                looked(4)
                assert states() == ("no_signal", "online")
            time.sleep(0.6)
            assert inbox.titles() == ["Dark has no video signal"]
            assert admin.get("/api/v1/status").json()[device]["video"]["signal"] is False  # (said again while it is watched)
    finally:
        for fake in fakes:
            fake.stop()


def test_only_the_wanted_kinds_and_only_admins(tmp_path: Path, inbox: Inbox) -> None:
    fake = FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            add(admin, fake.url, name="NAS")
            account(admin, "olga", "operator")
            operator = visitor(admin, 50011)
            assert operator.post("/api/v1/login", json={"name": "olga", "password": OTHER}).status_code == 200
            assert operator.get("/api/v1/alerts").status_code == 403
            assert operator.put("/api/v1/alerts", json={"enabled": False}).status_code == 403

            settings = {"enabled": True, "webhook": inbox.url, "no_signal": False}
            assert admin.put("/api/v1/alerts", json=settings).json()["no_signal"] is False
            baseline(admin)
            fake.state.signal = False
            fake.state.password = "changed on the device"
            fake.state.tokens.clear()
            wait_until(lambda: "NAS: login rejected" in inbox.titles(), "no alert for the rejected login", timeout=20)
            assert "NAS has no video signal" not in inbox.titles()  # that kind was switched off
            # Keeping the address while changing something else, then forgetting it.
            assert admin.put("/api/v1/alerts", json={"enabled": True}).json()["has_webhook"] is True
            assert admin.put("/api/v1/alerts", json={"enabled": True, "forget_webhook": True}).json()["has_webhook"] is False
    finally:
        fake.stop()


def test_a_failing_address_is_reported_not_hidden(tmp_path: Path) -> None:
    broken = Inbox(status=500)
    try:
        with wall(tmp_path) as admin:
            admin.put("/api/v1/alerts", json={"enabled": True, "webhook": broken.url})
            reply = admin.post("/api/v1/alerts/test")
            assert (reply.status_code, reply.json()["code"]) == (502, "not_delivered")
            assert "HTTP 500" in admin.get("/api/v1/alerts").json()["last_error"]
    finally:
        broken.close()


def test_with_alerts_on_the_kvms_stay_watched_after_signing_out(tmp_path: Path, inbox: Inbox) -> None:
    fake = FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            add(admin, fake.url, name="NAS")
            admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url})
            assert admin.post("/api/v1/logout", json={"scope": "this"}).status_code == 200
            assert admin.get("/api/v1/wall").status_code == 401
            assert admin.core.vault.unlocked is True  # type: ignore[attr-defined]
            wait_until(lambda: len(admin.core.sessions) == 0, "still signed in")  # type: ignore[attr-defined]
            baseline(admin)
            fake.state.signal = False
            wait_until(lambda: "NAS has no video signal" in inbox.titles(), "nobody was watching", timeout=20)
        with wall(tmp_path / "other", locked_start=True) as admin:  # without alerts, and started locked: signing out locks everything
            assert admin.post("/api/v1/logout", json={"scope": "this"}).status_code == 200
            assert admin.core.vault.unlocked is False  # type: ignore[attr-defined]
    finally:
        fake.stop()


def test_alert_objects_are_plain_data() -> None:
    assert Alert("test", "a", "b", "online", "online", "t", "x").kind == "test"


def test_an_alert_says_where_to_look_in_each_services_own_way() -> None:
    alert = alerts.describe("Build server", "10.0.0.5", "online", "offline")
    alert.link = "https://wall.example:8787/#tile=ab12cd34"
    assert json.loads(request_for("https://example.org/hook", "auto", alert).body)["link"] == alert.link
    assert request_for("https://ntfy.sh/topic", "auto", alert).headers["Click"] == alert.link  # a tap on the notification opens it
    assert json.loads(request_for("https://hooks.slack.com/services/T/B/x", "auto", alert).body)["text"].endswith(alert.link)
    assert json.loads(request_for("https://discord.com/api/webhooks/1/abc", "auto", alert).body)["content"].endswith(alert.link)
    plain = alerts.describe("Build server", "10.0.0.5", "online", "offline")
    assert json.loads(request_for("https://example.org/hook", "auto", plain).body)["link"] is None  # none was given: none is made up


def test_a_muted_kvm_and_a_pause_keep_quiet_and_what_is_still_wrong_is_told_afterwards(tmp_path: Path, inbox: Inbox) -> None:
    quiet, loud = FakeKvm().start(), FakeKvm().start()
    try:
        with wall(tmp_path) as admin:
            bench = add(admin, quiet.url, name="Test bench")
            build = add(admin, loud.url, name="Build server")
            assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url, "link": "ftp://wall.example"}).status_code == 422
            saved = admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url, "link": "https://wall.example:8787/#display"})
            assert saved.status_code == 200 and saved.json()["link"] == "https://wall.example:8787/"
            # A machine on the test bench is switched on and off all day: nobody wants to hear about that one.
            edit = {"name": "Test bench", "url": quiet.url, "password": "", "alerts": False}
            assert admin.put(f"/api/v1/devices/{bench}", json=edit).status_code == 200
            assert [d["alerts"] for d in admin.get("/api/v1/wall").json()["devices"]] == [False, True]
            # Changing something else about it leaves that as it is.
            assert admin.put(f"/api/v1/devices/{bench}", json={"name": "Bench", "url": quiet.url, "password": ""}).status_code == 200
            assert admin.get("/api/v1/wall").json()["devices"][0]["alerts"] is False
            for device in (bench, build):
                assert admin.get(snap(device)).status_code == 200
            baseline(admin)

            quiet.state.signal = loud.state.signal = False
            wait_until(lambda: "Build server has no video signal" in inbox.titles(), "no alert for the lost signal")
            time.sleep(0.5)
            assert inbox.titles() == ["Build server has no video signal"]  # and none about the bench
            assert json.loads(inbox.received[-1]["body"])["link"] == f"https://wall.example:8787/#tile={build}"
            loud.state.signal = True
            wait_until(lambda: inbox.titles()[1:] == ["Build server has a picture again"], "no alert for the signal coming back")

            # Maintenance: for an hour nothing is sent...
            paused = admin.post("/api/v1/alerts/pause", json={"minutes": 60})
            assert paused.status_code == 200 and paused.json()["paused_until"] > time.time() + 3500
            assert admin.get("/api/v1/alerts").json()["paused_until"] == paused.json()["paused_until"]
            assert '"paused_until"' in settings_text(tmp_path / "qkvm.json")  # a restart in the middle of it does not end it
            def held() -> tuple[str, str, bool]:
                """The newest change of a machine in the activity log: from what, to what, and whether its alert was held back."""
                newest = next(e for e in admin.get("/api/v1/audit").json()["entries"] if e["event"] == "alert")
                return newest["was"], newest["state"], newest.get("held") is True

            loud.state.signal = False
            wait_until(lambda: held() == ("online", "no_signal", True), "it was not written down that the signal was lost")  # (all the same)
            time.sleep(0.5)
            assert len(inbox.titles()) == 2
            # ...and when it is over, what is not as it was before is told: nothing went wrong unseen.
            assert admin.post("/api/v1/alerts/pause", json={"minutes": 0}).json()["paused_until"] is None
            wait_until(lambda: inbox.titles()[2:] == ["Build server has no video signal"], "what went wrong during the pause was never told")

            # What went wrong and was put right within the pause is nobody's news afterwards.
            loud.state.signal = True
            wait_until(lambda: len(inbox.titles()) == 4, "no alert for the signal coming back")
            assert admin.post("/api/v1/alerts/pause", json={"minutes": 5}).status_code == 200
            loud.state.signal = False
            wait_until(lambda: held() == ("online", "no_signal", True), "it was not seen that the signal was lost")
            loud.state.signal = True
            wait_until(lambda: held() == ("no_signal", "online", True), "it was not seen that the signal came back")
            assert admin.post("/api/v1/alerts/pause", json={"minutes": 0}).status_code == 200
            time.sleep(0.6)
            assert len(inbox.titles()) == 4

            account(admin, "olga", "operator")
            operator = visitor(admin, 50012)
            assert operator.post("/api/v1/login", json={"name": "olga", "password": OTHER}).status_code == 200
            assert operator.post("/api/v1/alerts/pause", json={"minutes": 60}).status_code == 403
            assert "alerts" not in operator.get("/api/v1/wall").json()["devices"][0]  # how a tile is set up is for those who set it up
    finally:
        quiet.stop()
        loud.stop()


def test_a_link_that_a_service_could_not_be_sent_is_refused_when_it_is_typed(tmp_path: Path, inbox: Inbox) -> None:
    # An address with a letter outside ASCII in it was taken, and then every alert to ntfy failed where nobody
    # looks: the link travels in a header, which cannot carry it.
    with pytest.raises(ValueError):
        alerts.wall_link("https://wall.example/caf\u00e9/")
    with wall(tmp_path) as admin:
        refused = admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url, "link": "https://wall.example/caf\u00e9/"})
        assert refused.status_code == 422
        assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": inbox.url, "link": "https://wall.example/caf%C3%A9/"}).status_code == 200
