"""An activity log whose disk is slow: entries are given to a thread that writes them, and wait there behind a seal, which is
written through to the disk. Whoever reads the log meanwhile is told how many are not in it yet, wherever it is read; and
where the program ends before the disk took them, its own log says how many are lost, and from when to when.

(Both were silent: the log was answered without them as if it were whole, and a wall stopped with a disk that did not answer
left them out for good. The disk is held here where the log's writer waits for it, at its sync.)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import cli, kvm, store, update, vault
from qkvm.store import NOT_YET, AuditLog
from tests.test_wall import port_to_listen_on, wait_until, wall

KEY = b"k" * 32


class Disk:
    """The disk as the activity log's writer meets it: held, no sync of it ends until it is let go on."""

    def __init__(self) -> None:
        self.goes_on = threading.Event()
        self.goes_on.set()
        self.held = 0  # syncs that came while it was held

    def sync(self) -> None:
        goes_on = self.goes_on  # (taken once: a test puts another in its place for the sync after this one)
        if not goes_on.is_set():
            self.held += 1
            assert goes_on.wait(120)

    def holds(self, log: AuditLog) -> None:
        """From here on nothing given to the log is written: its writer is at a seal the disk does not take."""
        held = self.held
        self.goes_on.clear()
        log.seal("hourly")
        wait_until(lambda: self.held > held, "the writer waits for the disk", 60)


@pytest.fixture
def disk(monkeypatch: pytest.MonkeyPatch) -> Iterator[Disk]:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")
    disk, sync = Disk(), os.fsync

    def fsync(descriptor: int) -> None:
        if threading.current_thread().name == "activity-log":
            disk.sync()
        sync(descriptor)

    monkeypatch.setattr(os, "fsync", fsync)
    yield disk
    disk.goes_on.set()


SET_UP = "unlock_at_start_on"  # the last entry a new wall makes of itself, a moment after the first account's


def set_up(client: Any) -> AuditLog:
    """The log of a wall that has just been set up, with nothing on its way to it any more."""
    log: AuditLog = client.core.audit
    wait_until(lambda: any(entry["event"] == SET_UP for entry in log.tail(10)), "the new wall's own entries are written", 60)
    return log


def wrong_passwords(client: Any, count: int) -> None:
    for number in range(count):
        assert client.post("/api/v1/login", json={"password": f"a wrong password {number}"}).status_code == 401


def failed(entries: list[dict[str, Any]]) -> int:
    return sum(entry["event"] == "login_failed" for entry in entries)


def test_every_way_out_of_the_log_says_what_is_not_written_yet(tmp_path: Path, disk: Disk, monkeypatch: pytest.MonkeyPatch) -> None:
    with wall(tmp_path) as admin:
        log = set_up(admin)
        disk.holds(log)
        monkeypatch.setattr(store, "FLUSH_WITHIN", 0.3)
        began = time.time()
        wrong_passwords(admin, 3)
        ended = time.time()
        # The log, and what it says of one machine: answered, without them, and saying so.
        for narrowed in ({}, {"device": "a machine"}):
            found = admin.get("/api/v1/audit", params=narrowed).json()
            assert failed(found["entries"]) == 0
            missing = found["missing"]
            assert set(missing) == {"count", "since", "why"} and missing["count"] == 3 and missing["why"] == NOT_YET, missing
            assert began - 0.1 <= missing["since"] <= ended + 0.1
            assert missing["why"].startswith("not written yet: ")  # (promised: the page and the Desktop App know by these words that nothing is lost)
        # A download, which has no place to say it: refused, in words. One of a time before them is short of nothing.
        refused = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert (refused.status_code, refused.json()["code"]) == (503, "activity_unavailable"), refused.text
        said = refused.json()["message"]
        assert said.startswith("3 entries of the activity log, made from ") and f"are {NOT_YET}. " in said and said.endswith("try again in a moment."), said
        before = admin.get("/api/v1/audit/export", params={"format": "jsonl", "until": began - 1})
        assert before.status_code == 200 and "-incomplete" not in before.headers["content-disposition"]
        # The check of its seals: nothing wrong with them, and not of all there is. (The fourth: that download's own line.)
        checked = admin.post("/api/v1/audit/check").json()
        assert checked["result"]["intact"] is True
        assert checked["result"]["notes"][0] == f"4 entries are not in the log, and so not in this check ({NOT_YET})"
        # The disk goes on: all of it is there, and nothing is said any more.
        disk.goes_on.set()
        monkeypatch.setattr(store, "FLUSH_WITHIN", 60.0)
        found = admin.get("/api/v1/audit").json()
        assert failed(found["entries"]) == 3 and found["missing"] is None
        whole = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert whole.status_code == 200 and failed([json.loads(line) for line in whole.text.splitlines()]) == 3
        assert admin.post("/api/v1/audit/check").json()["result"]["notes"] == []


def test_a_reading_waits_for_what_was_given_before_it_and_for_nothing_since(tmp_path: Path, disk: Disk) -> None:
    log = AuditLog(tmp_path / "audit.log", key=KEY)
    log.write("before", "")
    assert log.flush(60) is None  # (a log's start writes through as well: a sync of that one is not to be taken for the seal's)
    disk.holds(log)
    log.write("asked for", "")
    first, disk.goes_on = disk.goes_on, threading.Event()  # (the next sync is held on its own)
    looked = threading.Event()

    class Waiting(deque[Any]):
        """What waits, and a word when somebody who waits for it looks at its first."""

        def __getitem__(self, at: Any) -> Any:
            looked.set()
            return super().__getitem__(at)

    log._behind = Waiting(log._behind)
    answered: list[Any] = []
    began = time.monotonic()
    reading = threading.Thread(target=lambda: answered.append((log.flush(60), time.monotonic() - began)))
    reading.start()
    assert looked.wait(60)  # (it knows what it waits for: a thread begins when a busy computer lets it)
    log.seal("daily")
    log.write("since", "")
    assert not answered
    first.set()
    reading.join(60)
    assert answered and answered[0][0] is None and answered[0][1] < 50, answered
    waiting = log.behind()
    assert waiting is not None and waiting.count == 1  # ("since": nobody asked for it)
    disk.goes_on.set()
    assert log.flush(60) is None and log.behind() is None
    log.close(60)
    events = [json.loads(line)["event"] for line in (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()]
    assert [event for event in events if event != "log_sealed"] == ["before", "asked for", "since"]


def test_entries_a_full_disk_refused_are_told_with_those_not_written_yet_and_name_a_download_that_cannot_say_so(
    tmp_path: Path, disk: Disk, monkeypatch: pytest.MonkeyPatch
) -> None:
    room, opened = [True], store.private

    def private(path: Any, mode: str = "w", **how: Any) -> Any:
        if not room[0] and Path(path).name == "audit.log" and "a" in mode:
            raise OSError(28, "No space left on device")
        return opened(path, mode, **how)

    monkeypatch.setattr(store, "private", private)
    with wall(tmp_path) as admin:
        log = set_up(admin)
        room[0] = False
        wrong_passwords(admin, 2)
        # Two that will never be in it, and the log cannot say so itself: a download is made all the same, and named so.
        assert admin.get("/api/v1/audit").json()["missing"]["why"] == "No space left on device"
        short = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert short.status_code == 200 and failed([json.loads(line) for line in short.text.splitlines()]) == 0
        assert short.headers["content-disposition"].endswith('-incomplete.jsonl"')
        assert admin.post("/api/v1/audit/check").json()["result"]["notes"][0].endswith("not in this check (No space left on device)")
        # Room again: the log says of its hole itself, before the next entry, and so does a download.
        log.flush(60)
        lost = log.missing["count"]  # type: ignore[index]  (the two, and what the download and the check wrote of themselves)
        room[0] = True
        wrong_passwords(admin, 1)
        whole = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
        [gap] = [entry for entry in map(json.loads, whole.text.splitlines()) if entry["event"] == "log_gap"]
        assert gap["count"] == lost >= 2 and "-incomplete" not in whole.headers["content-disposition"]
        # ...and the page's note counts both kinds, and says which are only late.
        disk.holds(log)
        monkeypatch.setattr(store, "FLUSH_WITHIN", 0.3)
        wrong_passwords(admin, 1)
        missing = admin.get("/api/v1/audit").json()["missing"]
        assert missing["count"] == lost + 1 and missing["why"] == f"No space left on device; 1 of them {NOT_YET}"
        disk.goes_on.set()


# The program itself, with a disk that is held while a file is there; it says in another that a sync waits for it. A seal is
# due half a second after an entry, not an hour: what comes after it waits.
HELD = """
import os, sys, threading, time
from qkvm import cli, store, vault
hold, waits, sync = sys.argv[1], sys.argv[2], os.fsync
def fsync(descriptor):
    if threading.current_thread().name == "activity-log":
        while os.path.exists(hold):
            open(waits, "w").close()
            time.sleep(0.05)
    sync(descriptor)
os.fsync, store.SEAL_EVERY, vault.SCRYPT_N = fsync, 0.5, 2**12
sys.exit(cli.main(sys.argv[3:]))
"""


@pytest.mark.parametrize("the_disk", ["stays away", "comes back", "stays away, and the starter is gone"])
def test_a_stop_that_leaves_entries_behind_says_how_many(tmp_path: Path, the_disk: str) -> None:
    port, data, hold, waits = port_to_listen_on(), tmp_path / "data", tmp_path / "hold", tmp_path / "waits"
    starter = "starter" in the_disk
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).resolve().parent.parent), "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    env.pop("QKVM_CHILD", None)
    if starter:
        env["QKVM_CHILD"] = "1"
    running = subprocess.Popen(
        [sys.executable, "-P", "-c", HELD, str(hold), str(waits), "--data-dir", str(data), "--port", str(port), "--bind", "local"],
        cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.PIPE,
    )  # fmt: skip

    def ask(path: str, body: dict[str, str] | None = None) -> int:
        sent = urllib.request.Request(f"http://127.0.0.1:{port}{path}", None if body is None else json.dumps(body).encode())
        sent.add_header("X-QKVM", "1")
        sent.add_header("Content-Type", "application/json")
        try:
            return int(urllib.request.urlopen(sent, timeout=30).status)
        except urllib.error.HTTPError as ex:
            return ex.code

    def answers() -> bool:
        assert running.poll() is None, "the program ended before it answered"
        try:
            return ask("/healthz") == 200
        except OSError:
            return False

    def written() -> list[dict[str, Any]]:
        return [json.loads(line) for line in (data / "audit.log").read_text(encoding="utf-8").splitlines()]

    def sealed_since_the_setup() -> bool:
        entries = written()
        return entries[-1].get("why") == "hourly" and any(entry["event"] == SET_UP for entry in entries)

    def said() -> str:
        return (data / "qkvm.log").read_text(encoding="utf-8", errors="replace")

    try:
        wait_until(answers, "the wall answers", 60)
        assert ask("/api/v1/setup", {"password": "a password for the admin, long enough"}) == 200
        wait_until(sealed_since_the_setup, "nothing waits for a seal", 60)
        hold.touch()
        assert ask("/api/v1/login", {"password": "wrong, and written"}) == 401  # (and the seal due after it is held)
        wait_until(waits.exists, "a seal waits for the disk", 60)
        for number in range(3):
            assert ask("/api/v1/login", {"password": f"wrong, and not written {number}"}) == 401
        began = time.monotonic()
        if starter:
            assert running.stdin is not None
            running.stdin.close()
        else:
            (data / cli.ASK_FILE).write_text("stop", encoding="ascii")
        if the_disk == "comes back":
            wait_until(lambda: "not written yet" in said(), "the program says that it waits", 60)
            hold.unlink()
        ended = running.wait(90)
        took = time.monotonic() - began
    finally:
        if running.poll() is None:
            running.kill()
        assert running.stdin is not None
        running.stdin.close()
    lines = said().splitlines()
    print(f">>> the disk {the_disk}: exit status {ended} after {took:.1f} s", *lines[-6:], sep="\n")
    assert ended == 0
    made = r"3 entries of the activity log, made from \d{4}-\d\d-\d\d \d\d:\d\d:\d\d to \d{4}-\d\d-\d\d \d\d:\d\d:\d\d, "
    waited = [line for line in lines if re.search(made + re.escape(f"are {NOT_YET}. qKVM waits up to 15 s for this"), line)]
    lost = [line for line in lines if re.search("ERROR .*" + made + "were not written before qKVM ended, and are lost$", line)]
    assert len(waited) == 1, lines[-6:]
    if the_disk == "comes back":
        assert failed(written()) == 4 and not lost
        assert not any("lost" in line for line in lines), lines[-6:]
    else:
        assert len(lost) == 1 and failed(written()) == 1, lines[-6:]
        assert took < 40  # (15 s for the log, and what else a stop does; the disk itself never came back)
    assert "wrong, and" not in said()  # (how many and when, never what is in them)
