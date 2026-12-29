"""The activity log sent on to a collector, the history of the machines and the index the log is searched by: each has a thread
of its own. Where the computer had no thread left for one of them, once, it was taken for started: nothing was sent on, or kept,
any more until a restart, and the wall itself did not start for it. Now the next entry, or the next row, tries again.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import activity, forward, history, kvm, update, vault
from qkvm.history import History
from qkvm.store import AuditLog
from tests.no_threads import HOW, NoThreads, one_left
from tests.test_history import ONLINE, rows_of
from tests.test_wall import wait_until, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def collector() -> Iterator[socket.socket]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listening:
        listening.bind(("127.0.0.1", 0))
        listening.settimeout(60)
        yield listening


def heard(collector: socket.socket) -> str:
    """The next entry the collector gets: its event."""
    return collector.recvfrom(65535)[0].decode("utf-8").split(" qkvm - ")[1].split(" - ")[0]


@pytest.mark.parametrize("how", HOW)
def test_an_entry_that_found_no_thread_to_send_it_is_sent_with_the_next(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: socket.socket, how: str) -> None:
    none = NoThreads(monkeypatch, "activity-forward", times=1, how=how)
    log = AuditLog(tmp_path / "audit.log", forward=forward.Syslog(f"127.0.0.1:{collector.getsockname()[1]}").send)
    log.write("first", "")
    assert log.flush(300) is None and none.refused == 1
    log.write("second", "")
    assert [heard(collector), heard(collector)] == ["first", "second"]  # (in their order)
    log.close(300)


def test_an_entry_there_was_no_memory_to_send_does_not_end_the_sending(monkeypatch: pytest.MonkeyPatch, collector: socket.socket) -> None:
    real, asked = forward.Syslog.message, []

    def message(self: forward.Syslog, line: str) -> bytes:
        asked.append(line)
        if len(asked) == 1:
            raise MemoryError
        return real(self, line)

    monkeypatch.setattr(forward.Syslog, "message", message)
    sender = forward.Syslog(f"127.0.0.1:{collector.getsockname()[1]}")
    sender.send('{"time": 1700000000, "event": "first", "ip": ""}\n')  # (lost to the collector, as where it is away: the file has it)
    sender.send('{"time": 1700000001, "event": "second", "ip": ""}\n')
    assert heard(collector) == "second"


@pytest.mark.parametrize("name", ["activity-forward", "history", "activity-index"])
def test_a_start_that_says_it_failed_though_the_thread_runs_leaves_one_of_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, collector: socket.socket, name: str) -> None:
    before = sum(thread.name == name for thread in threading.enumerate())
    none = NoThreads(monkeypatch, name, times=1, how="said")
    log = AuditLog(tmp_path / "audit.log")
    kept = History(tmp_path / history.FILE)
    index = activity.Index(tmp_path / activity.FILE, log)
    if name == "activity-forward":
        log.forward = forward.Syslog(f"127.0.0.1:{collector.getsockname()[1]}").send
    elif name == "history":
        kept.start()
    else:
        log.on_written = index.wake
        index.start()
    for each in range(10):
        log.write(f"entry {each}", "")
        if name == "history":
            kept.pressed("dev", f"press {each}", True)
    assert log.flush(300) is None and none.refused == 1
    one_left(name, before)
    if name == "activity-forward":
        assert [heard(collector) for _ in range(10)] == [f"entry_{each}" for each in range(10)]
    elif name == "history":
        kept.flush(300)
        assert [row["what"] for row in rows_of(kept, "events")] == [f"press {each}" for each in range(10)]
        kept.stop(300)
    else:
        wait_until(lambda: index.caught_up(300) is not None, "the index was never started", 60)
        assert len(index.read(activity.Asked(), 100).entries) == 10
        index.stop(300)
    log.close(300)


@pytest.mark.parametrize("how", HOW)
def test_the_history_goes_on_from_the_next_row_and_a_press_never_hears_of_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    none = NoThreads(monkeypatch, "history", times=3, how=how)
    kept = History(tmp_path / history.FILE)
    kept.start()  # (as the wall does at its start)
    kept.pressed("dev", "atx_power", True)
    assert none.refused == 2
    kept.observe("dev", ONLINE)  # (several rows: the first of them finds no thread, and the next one does)
    assert none.refused == 3
    kept.flush(300)
    assert [row["what"] for row in rows_of(kept, "events")] == ["atx_power"]
    assert [row["state"] for row in rows_of(kept, "states")] == ["online"]
    kept.stop(300)


@pytest.mark.parametrize("how", HOW)
def test_the_index_starts_with_the_next_entry_where_it_found_no_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    none = NoThreads(monkeypatch, "activity-index", times=2, how=how)
    log = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, log)
    log.on_written = index.wake
    index.start()
    assert none.refused == 1 and index.caught_up(300) is None  # (at once: the log is read from its files meanwhile)
    index.stop(300)  # (told to stop before it ever ran: it stays away, whatever is written)
    log.write("while it is stopped", "")
    assert log.flush(300) is None and none.refused == 1
    index.start()
    assert none.refused == 2
    log.write("the next", "")
    wait_until(lambda: index.caught_up(300) is not None, "the index was never started", 60)
    assert index.read(activity.Asked(), 10).by == "index"
    index.stop(300)
    log.close(300)


def test_an_index_started_again_as_its_thread_was_just_ending_is_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, log)
    log.on_written = index.wake
    run, through, held = index._run, threading.Event(), threading.Event()

    def run_and_stay() -> None:
        run()
        through.set()  # (it has looked for the last time whether it was started again, and is not quite gone)
        held.wait(300)

    monkeypatch.setattr(index, "_run", run_and_stay)
    index.start()
    try:
        index.stop(0)  # (a stop that ran out of its time)
        assert through.wait(300)
        monkeypatch.setattr(index, "_run", run)
        index.start()
        log.write("the next", "")
        assert index.caught_up(60) is not None, "the index stays off"
    finally:
        held.set()
    index.stop(300)
    log.close(300)


@pytest.mark.parametrize("name", ["history", "activity-index"])
def test_the_wall_starts_though_one_of_its_threads_was_not_to_be_had(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    none = NoThreads(monkeypatch, name, times=1)
    with wall(tmp_path) as admin:
        assert none.refused == 1
        core: Any = admin.core  # type: ignore[attr-defined]
        core.history.pressed("dev", "atx_power", True)
        core.audit.write("one more", "")
        wait_until(lambda: core.activity.caught_up(60) is not None, "the index was never started", 60)
        core.history.flush(300)
        assert [row["what"] for row in rows_of(core.history, "events")] == ["atx_power"]
