"""The activity log is written by a thread of its own, started at the first entry. Where the computer had no thread left for it,
once, that went to whoever had made the entry (a press that was done was answered as failed, and what comes after the entry was
not done), and the wall took the thread for started: no entry was written any more until a restart.

Now whoever makes an entry never hears of it. The entries wait, in their order, every reading of the log says how many are not
in it yet, and they are written as soon as there is a thread.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import kvm, server, update, vault
from qkvm.chain import Walk
from qkvm.store import NOT_YET, AuditLog
from tests.fake_kvm import FakeKvm, FakeState
from tests.no_threads import HOW, NoThreads, one_left
from tests.test_unlock import fits
from tests.test_users import OTHER, account, visitor
from tests.test_wall import add, wait_until, wall

WRITER = "activity-log"
KEY = b"k" * 32


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    device = FakeKvm(FakeState(atx=True, ports=[(150, 80, 40), (40, 110, 130)])).start()
    yield device
    device.stop()


def written(path: Path) -> list[str]:
    """What the file holds, the first first: each entry's event, and of a seal its reason."""
    entries = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    return [str(entry.get("why") or entry["event"]) for entry in entries]


def test_entries_made_while_there_is_no_thread_are_written_in_their_order_once_there_is(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = AuditLog(tmp_path / "audit.log", key=KEY)
    none = NoThreads(monkeypatch, WRITER)
    log.seal("start")
    for each in range(5):
        log.write(f"entry {each}", "")
    began = time.monotonic()
    behind = log.flush(300)
    assert log.sealed("daily", 300) is None
    assert time.monotonic() - began < 100  # (said at once: there is nobody to wait for)
    assert behind is not None and behind.count == 5
    short = log.short_of(behind)
    assert short is not None and short["count"] == 5 and short["why"] == NOT_YET
    assert not (tmp_path / "audit.log").exists()
    none.over()
    log.write("entry 5", "")
    assert log.flush(300) is None and log.short_of(None) is None
    assert written(tmp_path / "audit.log") == ["genesis", "start", *(f"entry {each}" for each in range(5)), "daily", "entry 5"]
    log.close(300)


@pytest.mark.parametrize("how", HOW)
def test_a_reading_of_the_log_has_what_waited_for_a_thread_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    log = AuditLog(tmp_path / "audit.log")
    NoThreads(monkeypatch, WRITER, times=1, how=how)
    log.write("the only one", "")
    assert log.behind() is not None  # (nothing was there to write it, and no entry comes after it)
    assert log.flush(300) is None and [entry["event"] for entry in log.entries()] == ["the only one"]
    log.close(300)


def test_a_start_that_says_it_failed_though_the_thread_runs_leaves_one_writer_and_the_chain_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    before = sum(thread.name == WRITER for thread in threading.enumerate())
    log = AuditLog(tmp_path / "audit.log", key=KEY)
    NoThreads(monkeypatch, WRITER, times=1, how="said")
    for each in range(300):
        log.write(f"entry {each}", "")
    one_left(WRITER, before)
    assert log.flush(300) is None
    assert written(tmp_path / "audit.log") == ["genesis", *(f"entry {each}" for each in range(300))]
    verdict = log.check(Walk(KEY))
    assert verdict.intact, verdict.problems
    log.close(300)
    assert sum(thread.name == WRITER for thread in threading.enumerate()) == before  # (none stays behind)


def test_a_writer_that_could_not_wait_for_the_next_entry_is_there_for_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = AuditLog(tmp_path / "audit.log", key=KEY)
    get, asked = log._waiting.get, []

    def get_or_not(timeout: float | None = None) -> Any:
        asked.append(timeout)
        if len(asked) == 2:
            raise MemoryError
        return get(timeout=timeout)

    monkeypatch.setattr(log._waiting, "get", get_or_not)
    log.write("first", "")
    assert log.flush(300) is None
    wait_until(lambda: len(asked) >= 2, "the writer never went back to waiting", 60)
    log.write("second", "")
    assert log.flush(60) is None
    assert written(tmp_path / "audit.log") == ["genesis", "first", "second"]
    assert log.check(Walk(KEY)).intact
    log.close(300)


def test_a_log_that_is_closed_tries_once_more_and_what_is_lost_with_the_program_is_said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    log = AuditLog(tmp_path / "audit.log")
    none = NoThreads(monkeypatch, WRITER)
    with caplog.at_level(logging.ERROR, "qkvm"):
        log.write("first", "")
        log.write("second", "")
        log.close(300)  # (and not in an error of its own: what follows it at the wall's end is still done)
        assert log.left_behind()
    said = [record.getMessage() for record in caplog.records if record.name == "qkvm"]
    assert [line for line in said if "no thread could be started for it" in line] == [said[0]], said  # (once a minute, not at every entry)
    assert said[-1].startswith("2 entries of the activity log, made from ") and said[-1].endswith(" were not written before qKVM ended, and are lost")
    none.over()
    log.close(300)
    assert not log.left_behind() and written(tmp_path / "audit.log") == ["first", "second"]


def test_what_is_done_is_done_and_answered_so_though_its_entry_finds_no_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: FakeKvm) -> None:
    monkeypatch.setattr(kvm, "STATUS_TTL", 3600)  # (the wall's last look stays as it was)
    with wall(tmp_path) as admin:
        device = add(admin, fake.url, name="rack 1")
        account(admin, "olga", "operator")
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)  # (an entry of its own, once it does)
        wait_until(lambda: "unlock_at_start_on" in [entry["event"] for entry in admin.get("/api/v1/audit").json()["entries"]], "that was never written", 60)
        act = f"/api/v1/devices/{device}/actions"
        wait_until(lambda: (admin.get("/api/v1/status").json()[device].get("ports") or {}).get("active") == 0, "the wall never saw the inputs", 60)
        log: Any = admin.core.audit  # type: ignore[attr-defined]
        done: list[str] = []

        def none_again() -> None:
            """The writer has ended (as where the listeners are opened anew), and the next entry finds no thread."""
            log.close(300)
            assert log._writer is None and none.refused == len(done)
            none.left = 1
            done.append("")

        none = NoThreads(monkeypatch, WRITER, times=0)
        # A power button that was pressed was pressed, once, and is answered so.
        none_again()
        assert admin.post(act, json={"action": "atx_power"}).status_code == 200
        assert fake.state.actions == ["atx power"]
        # Keys that were refused were refused, and the machine is not held for busy after them.
        none_again()
        refused = admin.post(act, json={"action": "keys", "keys": "Enter", "one_input": True})
        assert (refused.status_code, refused.json()["code"]) == (409, "input_changed"), refused.text
        assert admin.post(act, json={"action": "atx_power"}).status_code == 200
        # Somebody who signed in is signed in, and who signed out is out, the browser's cookie taken away with it.
        olga = visitor(admin, 50001)
        none_again()
        assert olga.post("/api/v1/login", json={"name": "olga", "password": OTHER}).status_code == 200
        assert olga.get("/api/v1/wall").status_code == 200
        none_again()
        out = olga.post("/api/v1/logout", json={"scope": "all"})
        assert out.status_code == 200 and "set-cookie" in out.headers and olga.get("/api/v1/wall").status_code == 401
        assert none.refused == len(done)
        # Each of them is in the log, in its order, and nothing is missing from it.
        found = admin.get("/api/v1/audit").json()
        events = [entry["event"] for entry in reversed(found["entries"])]
        assert events[-6:] == ["user_added", "action", "action_failed", "action", "login", "logout"], events
        assert found["missing"] is None


def test_the_log_says_what_it_is_short_of_while_there_is_no_thread_and_housekeeping_has_it_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 0.05)
    with wall(tmp_path) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        wait_until(lambda: "unlock_at_start_on" in [entry["event"] for entry in admin.get("/api/v1/audit").json()["entries"]], "that was never written", 60)
        log: Any = admin.core.audit  # type: ignore[attr-defined]
        none = NoThreads(monkeypatch, WRITER)
        log.close(300)
        assert admin.post("/api/v1/login", json={"password": "not the password"}).status_code == 401
        found = admin.get("/api/v1/audit").json()
        assert "login_failed" not in [entry["event"] for entry in found["entries"]]
        assert found["missing"]["count"] == 1 and found["missing"]["why"] == NOT_YET
        none.over()
        wait_until(lambda: log.behind() is None, "nothing came by to have it written", 60)  # (nobody made an entry or read the log)
        assert "login_failed" in written(tmp_path / "audit.log")


def test_the_wall_starts_though_its_log_finds_no_thread_at_that_moment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    none = NoThreads(monkeypatch, WRITER, times=1)
    with wall(tmp_path) as admin:
        assert none.refused == 1
        assert [entry["event"] for entry in admin.get("/api/v1/audit").json()["entries"]].count("setup") == 1
    assert written(tmp_path / "audit.log")[:2] == ["genesis", "start"] and written(tmp_path / "audit.log")[-1] == "stop"
