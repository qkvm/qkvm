"""The activity log's index (activity.py): the same entries as its text files, in SQLite, for the page's filters and search.

The text files stay the record: written first, never rewritten, read where the index is behind or broken. The index is
made from them and from nothing else: made again where it is damaged or missing, made at the first start from the files
0.1.x wrote, never holding more than they hold, and never in the way of the text log or of the wall. Then the wall: the
filters by machine, account, kind and time, the download, one read at a time of each account, what is written down now
that was not, the size the settings give the log, and a search of a long log answered without reading it all.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import random
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from qkvm import activity, cli, kvm, store, update, vault
from qkvm.store import AuditLog
from tests.fake_kvm import FakeKvm, FakeState
from tests.standstills import Standstills
from tests.test_users import account, browser
from tests.test_wall import CSRF, PASSWORD, add, wait_until, wall
from tests.settings_file import settings_text, write_settings_text


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    device = FakeKvm(FakeState(atx=True)).start()
    yield device
    device.stop()


@pytest.fixture
def followed(tmp_path: Path) -> Iterator[tuple[AuditLog, activity.Index]]:
    """A text log of small files (rotated every few kB), and its index, started; stopped at the end."""
    text = AuditLog(tmp_path / "audit.log", max_bytes=4000)
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    index.start()
    yield text, index
    index.stop()


def in_index(folder: Path) -> int:
    """How many entries the index file in `folder` holds, read by SQLite itself."""
    with sqlite3.connect(folder / activity.FILE) as conn:
        count = int(conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0])
    conn.close()
    return count


def caught_up(index: activity.Index, within: float = 30.0) -> None:
    assert index.caught_up(within) is not None, "the index did not take in what the text files hold"


def everything(text: AuditLog) -> list[dict[str, Any]]:
    return text.tail(10**9)


# --- what 0.1.x wrote, and what a busy wall writes -------------------------------------------------------------------


def old_entries(start: float, machines: list[str], count: int, seed: int = 1) -> list[dict[str, Any]]:
    """Entries as 0.1.x wrote them: a machine by its name only, no id."""
    rng = random.Random(seed)
    made: list[dict[str, Any]] = []
    for number in range(count):
        at = start + number * 60.0
        pick = number % 5
        if pick == 0:
            made.append({"time": at, "event": "alert", "ip": "", "device": rng.choice(machines), "state": "offline", "was": "online"})
        elif pick == 1:
            made.append({"time": at, "event": "action", "ip": "192.168.1.20", "user": rng.choice(("olga", "ivan")), "device": rng.choice(machines), "action": "atx_power"})
        elif pick == 2:
            made.append({"time": at, "event": "login", "ip": "192.168.1.20", "user": rng.choice(("olga", "ivan", "admin"))})
        elif pick == 3:
            made.append({"time": at, "event": "device_changed", "ip": "192.168.1.21", "user": "admin", "device": rng.choice(machines), "url": "https://192.168.1.40"})
        else:
            made.append({"time": at, "event": "login_failed", "ip": "192.168.1.99", "user": "olga"})
    return made


def written(folder: Path, entries: list[dict[str, Any]], files: int) -> None:
    """The entries into `files` text files as the writer rotates them: the oldest in audit.log.<files - 1>, the newest in audit.log."""
    names = [f"audit.log.{number}" for number in range(files - 1, 0, -1)] + ["audit.log"]
    each = -(-len(entries) // files)
    for number, name in enumerate(names):
        (folder / name).write_bytes(b"".join((json.dumps(entry) + "\n").encode() for entry in entries[number * each : (number + 1) * each]))


BUSY_MACHINES = [(f"rack{number // 16 + 1}-node{number % 16 + 1:02d}", f"{number * 2654435761 % 2**32:08x}") for number in range(64)]


def busy_lines(megabytes: float, end: float, seed: int = 4) -> list[bytes]:
    """The last `megabytes` of a busy wall's activity log ending at `end`, in the shapes the program writes (the hand-back of
    W4c has the model: 64 machines with alerts, three operators and an admin, about 1,200 entries a day)."""
    rng = random.Random(seed)
    users, addresses = ("operator1", "operator2", "operator3"), ("192.0.2.21", "192.0.2.22", "192.0.2.23")
    lines: list[bytes] = []
    size, day = 0, 0
    while size < megabytes * 1_000_000:
        start = end - (day + 1) * 86400
        entries: list[dict[str, Any]] = []
        for number, (name, ident) in enumerate(BUSY_MACHINES):
            for change in range(48 if number < 4 else 4):
                entries.append({"time": start + rng.random() * 86400, "event": "alert", "ip": "", "device": name, "device_id": ident, "state": ("offline", "online")[change % 2], "was": ("online", "offline")[change % 2]})
        for person, address in zip(users, addresses, strict=True):
            for _ in range(40):
                name, ident = rng.choice(BUSY_MACHINES)
                opened = start + rng.random() * 86000
                entries.append({"time": opened, "event": "live_opened", "ip": address, "user": person, "device": name, "device_id": ident})
                entries.append({"time": opened + 300, "event": "live_closed", "ip": address, "user": person, "device": name, "device_id": ident, "seconds": 300, "why": "closed"})
            for _ in range(60):
                name, ident = rng.choice(BUSY_MACHINES)
                entries.append({"time": start + rng.random() * 86400, "event": "action", "ip": address, "user": person, "device": name, "device_id": ident, "action": rng.choice(("keys", "atx_power", "reboot", "jiggler_on"))})
            for _ in range(7):
                entries.append({"time": start + rng.random() * 86400, "event": "login", "ip": address, "user": person})
        for _ in range(2):
            entries.append({"time": start + rng.random() * 86400, "event": "login", "ip": "192.0.2.5", "user": "admin"})
        entries.sort(key=lambda entry: float(entry["time"]))
        day_lines = [(json.dumps(entry) + "\n").encode() for entry in entries]
        lines[:0] = day_lines
        size += sum(len(line) for line in day_lines)
        day += 1
    while size > megabytes * 1_000_000:
        size -= len(lines.pop(0))
    return lines


def written_lines(folder: Path, lines: list[bytes], files: int = 10) -> None:
    names = [f"audit.log.{number}" for number in range(files - 1, 0, -1)] + ["audit.log"]
    each = -(-len(lines) // files)
    for number, name in enumerate(names):
        (folder / name).write_bytes(b"".join(lines[number * each : (number + 1) * each]))


# --- the index by itself ---------------------------------------------------------------------------------------------


ODD = [
    b'{"time": 1700000000.5, "event": "login", "ip": "", "user": "O\\u0301lga", "note": "caf\\u00e9 STRASSE stra\\u00dfe"}',
    b'{"time": 1700000001, "event": "action", "ip": "", "user": "half \\ud800 a character", "device": "x\\u0000y", "action": "keys"}',
    b'{"time": 1700000002, "event": "action", "ip": "", "user": "ivan", "device": "rack-1", "device_id": 7, "action": "reboot"}',
    b'{"time": 1700000003, "event": "login", "ip": "", "x": NaN}',
    b'{"time": 1700000004, "event": "login", "ip": "", "x": 1e999}',
    b'{"time": 1700000005, "event": "login", "ip": "", "more": {"a": {"b": {"c": [1]}}}}',
    b'{"time": 1700000006, "event": "login", "ip": "", "more": {"a": [1, 2]}, "flag": true}',
    b"not json at all",
    b"",
    b'{"time": 1700000007, "event": "logout", "ip": "", "user": "\xff\xfeolga"}',
    b'{"time": 1700000008, "event": "login", "ip": "", "user": "' + b"a" * 70_000 + b'"}',
    b'{"time": 1700000009, "event": "login", "ip": "", "user": "olga"}\r',
    b'{"time": 1700000010, "event": "login", "ip": ""}\r{"time": 1700000011, "event": "login", "ip": ""}',
]
WORDS = ["olga", "OLGA", "rack", "STRASSE", "strasse", chr(0xE9), "caf", "x y", "true", "keys", "reboot", "none", "1700000005", "'b'", "a" * 5, " "]


def test_the_index_answers_every_question_as_the_text_files_do(tmp_path: Path) -> None:
    # The index must never say what the text files do not: an entry they do not hold, one left out, another order, another
    # entry for the same question. Every kind of line the reading of the text files meets (other cases, characters SQLite
    # cannot keep as they are, numbers that are none, lines too long, cut, joined, nested), rotated over several files,
    # asked every way the page and the API ask, by the index and by the text files: the same answers, in the same order.
    text = AuditLog(tmp_path / "audit.log", max_bytes=3000)
    rng = random.Random(7)
    machines = [("rack-1", "0000aaaa"), ("rack-2", "0000bbbb"), ("Rack-1", None)]
    for number in range(400):
        name, ident = rng.choice(machines)
        detail: dict[str, Any] = {"user": rng.choice(["olga", "Olga", "ivan", "admin (token)"]), "device": name}
        if ident is not None and number % 3:
            detail["device_id"] = ident
        text.write(rng.choice(["action", "alert", "login", "live_opened", "device_changed", "export_made", "unheard_of"]), "192.168.1.5", **detail, n=number)
        if number % 37 == 0:
            text.flush(60)
            with (tmp_path / "audit.log").open("ab") as file:
                file.write(rng.choice(ODD) + b"\n")
    text.flush(60)
    with (tmp_path / "audit.log").open("ab") as file:
        file.write(b'{"time": 1800000000, "event": "login", "ip": "", "user": "the last one, as it stands"}')  # (no line feed yet)
    index = activity.Index(tmp_path / activity.FILE, text)
    index.start()
    try:
        caught_up(index)
        assert len(list(tmp_path.glob("audit.log*"))) >= 5
        questions: list[activity.Asked] = [activity.Asked()]
        for _ in range(250):
            chosen = rng.choice([None, *machines])
            questions.append(
                activity.Asked.of(
                    rng.sample(WORDS, rng.randint(0, 2)),
                    rng.choice(["", *activity.KIND_NAMES]),
                    before=rng.choice([None, None, rng.uniform(1.7e9, 1.9e9), float("nan"), float("inf")]),
                    since=rng.choice([None, rng.uniform(1.7e9, 1.8e9)]),
                    until=rng.choice([None, rng.uniform(1.8e9, 1.9e9)]),
                    user=rng.choice([None, "olga", "OLGA", "ivan", "admin (token)", "nobody"]),
                    device_id=chosen[1] if chosen else None,
                    device_name=chosen[0] if chosen and rng.random() < 0.7 else None,
                )
            )
        for asked in questions:
            limit = rng.choice([1, 5, 50, 10_000])
            found = index.read(asked, limit)
            by_text = text.tail(limit + 1, lambda entry, asked=asked: asked.wants(activity.Facts.of(entry)))  # type: ignore[misc]
            assert found.by == "index"
            assert (found.entries, found.more) == (by_text[:limit], len(by_text) > limit), asked
            pages = [entry for page in iter(index.pager(asked).next, None) for entry in page]
            assert pages == text.tail(10**9, lambda entry, asked=asked: asked.wants(activity.Facts.of(entry))), asked  # type: ignore[misc]
        # (The newest file's last line, not ended: an entry for neither until it has ended, which the writer sees to.)
        assert "the last one, as it stands" not in str(index.read(activity.Asked(), 10**6).entries)
    finally:
        index.stop()


def test_the_index_never_holds_more_than_the_text_files_and_keeps_to_their_size(followed: tuple[AuditLog, activity.Index], tmp_path: Path) -> None:
    # The text files are ten of a few kB here: written on for long enough, the oldest goes again and again. What it held goes
    # from the index too (the index is never more than the text files: made again from them, it would say less), and the
    # index's file stops growing once the text files have.
    text, index = followed
    sizes = []
    for round_ in range(12):
        for number in range(150):
            text.write("action", "192.168.1.5", user="olga", device="rack-1", device_id="0000aaaa", n=round_ * 150 + number)
        text.flush(60)
        caught_up(index)
        assert in_index(tmp_path) == len(everything(text))
        with sqlite3.connect(tmp_path / activity.FILE) as conn:  # (what it takes, the -wal file's pages counted: as SQLite sees it)
            sizes.append(conn.execute("PRAGMA page_count").fetchone()[0])
        conn.close()
    numbers = [entry["n"] for entry in index.read(activity.Asked(), 10**6).entries]
    assert numbers == [entry["n"] for entry in everything(text)] and numbers[0] == 1799 and numbers[-1] > 1000  # (the oldest went, from both)
    assert len(list(tmp_path.glob("audit.log*"))) == 10
    assert max(sizes[6:]) <= 1.5 * sizes[5], sizes


def test_a_damaged_index_is_made_again_from_the_text_files(tmp_path: Path, fake: FakeKvm) -> None:
    # An index whose file is garbage, cut short, or whose pages were written over: made again from the text files, which
    # hold every entry, at the start; the page then finds all of it by the machine and the account it asks for.
    with wall(tmp_path) as admin:
        one = add(admin, fake.url, name="rack-1")
        account(admin, "olga", "operator")
        olga = browser(admin, "olga")
        for _ in range(3):
            assert olga.post(f"/api/v1/devices/{one}/actions", json={"action": "reboot"}).status_code == 200
    held = len(AuditLog(tmp_path / "audit.log").tail(10**6))
    damages = {
        "garbage": lambda data: b"this is no database at all" * 200,
        "cut short": lambda data: data[: len(data) // 3],
        "written over": lambda data: data[:4096] + random.Random(3).randbytes(len(data) - 4096),  # (all but its first page)
    }
    for name, damage in damages.items():
        path = tmp_path / activity.FILE
        path.write_bytes(damage(path.read_bytes()))
        for tail in ("-wal", "-shm"):
            (tmp_path / (activity.FILE + tail)).unlink(missing_ok=True)
        with wall(tmp_path, sign_in=False) as admin:
            assert admin.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200  # (two accounts now: by name)
            index: activity.Index = admin.core.activity  # type: ignore[attr-defined]
            caught_up(index)
            mine = admin.get("/api/v1/audit", params={"device": one, "user": "olga", "limit": 50}).json()["entries"]
            assert [(entry["event"], entry["action"]) for entry in mine] == [("action", "reboot")] * 3, name
            assert in_index(tmp_path) >= held, name  # (and the file is an index again, holding the whole log)


def test_a_missing_index_is_made_again_from_the_text_files(tmp_path: Path, fake: FakeKvm) -> None:
    with wall(tmp_path) as admin:
        one = add(admin, fake.url, name="rack-1")
        assert admin.post(f"/api/v1/devices/{one}/actions", json={"action": "reboot"}).status_code == 200
    for tail in ("", "-wal", "-shm"):
        (tmp_path / (activity.FILE + tail)).unlink(missing_ok=True)
    with wall(tmp_path) as admin:
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        assert [entry["event"] for entry in admin.get("/api/v1/audit", params={"device": one}).json()["entries"]] == ["action", "device_added"]
        assert in_index(tmp_path) == len(AuditLog(tmp_path / "audit.log").tail(10**6))


def test_an_index_removed_while_it_is_open_is_made_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Somebody cleaning the data folder while qKVM runs: where the system lets an open file go (not Windows), the index wrote
    # on into a file nobody could read any more, and every read went to the text files for as long as it ran.
    monkeypatch.setattr(activity, "LOOK_AGAIN", 0.0)
    text = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    index.start()
    try:
        text.write("login", "", user="olga")
        text.flush(60)
        caught_up(index)
        try:
            (tmp_path / activity.FILE).unlink()
        except PermissionError:
            pytest.skip("this system does not let an open file be removed")
        text.write("login", "", user="ivan")
        text.flush(60)
        wait_until(lambda: (tmp_path / activity.FILE).exists() and index.caught_up(1) is not None and in_index(tmp_path) == 2, "the index was not made again")
        assert [entry["user"] for entry in index.read(activity.Asked(), 10).entries] == ["ivan", "olga"]
    finally:
        index.stop()


def test_an_index_of_another_version_or_of_other_files_is_made_again(tmp_path: Path) -> None:
    text = AuditLog(tmp_path / "audit.log", max_bytes=2000)
    for number in range(100):
        text.write("alert", "", device=f"rack-{number % 3}", n=number)
    text.flush(60)

    def made() -> activity.Index:
        index = activity.Index(tmp_path / activity.FILE, text)
        index.start()
        caught_up(index)
        return index

    first = made()
    first.stop()
    held = in_index(tmp_path)
    assert held == 100
    # Made with other kinds of entries (a later version files an event elsewhere): its kinds would be wrong.
    with sqlite3.connect(tmp_path / activity.FILE) as conn:
        conn.execute("UPDATE meta SET value = 'another' WHERE key = 'made'")
        conn.execute("UPDATE entries SET kind = 'signin'")
    conn.close()
    second = made()
    assert [entry["n"] for entry in second.read(activity.Asked(kind="alert"), 1000).entries] == list(range(99, -1, -1))
    second.stop()
    # An old file put back by hand, older than any it holds: the index cannot put its entries before the others, and is made again.
    oldest = sorted(tmp_path.glob("audit.log.*"), key=lambda path: int(path.suffix[1:]))[-1]
    number = int(oldest.suffix[1:])
    (tmp_path / f"audit.log.{number + 1}").write_text(json.dumps({"time": 1.0, "event": "login", "ip": "", "user": "put back"}) + "\n", encoding="utf-8")
    third = made()
    assert third.read(activity.Asked(), 1000).entries[-1]["user"] == "put back"
    assert in_index(tmp_path) == held + 1
    third.stop()


@pytest.mark.parametrize("files", [10, 3], ids=["ten files", "a young log of three"])
def test_files_moved_on_while_they_are_listed_lose_nothing_and_throw_nothing_away(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: int) -> None:
    # The first reviewer of W4c: the writer moves the files on while a round lists them, oldest first; a file that moved from a
    # place not yet looked at to one already looked at was missing from the list though it was there, its entries were let go
    # of, the next round found it again among the known ones and made the whole index again, and a read in that moment was
    # answered without it, by the index. The second: in a log of fewer than ten files (a young one, or after a step that
    # failed) the files below the gap move without the listed ones changing, and the same happened.
    text = AuditLog(tmp_path / "audit.log", max_bytes=10_000)
    for number in range(files):
        lines = [json.dumps({"time": 1700000000.0 + (9 - number) * 100 + k, "event": "login", "ip": "", "n": (9 - number) * 100 + k}) + "\n" for k in range(50)]
        (tmp_path / ("audit.log" if number == 0 else f"audit.log.{number}")).write_text("".join(lines), encoding="utf-8")
    where = "audit.log.5" if files == 10 else "audit.log.2"  # (a file the listing comes to after the one the rotation fills)
    index = activity.Index(tmp_path / activity.FILE, text)
    index.start()
    try:
        caught_up(index)
        thrown: list[str] = []
        let_go: list[int] = []
        real_remove, real_let_go, real_open = activity.Index._remove, activity.Index._let_go, activity.open_shared
        monkeypatch.setattr(activity.Index, "_remove", lambda self, why: thrown.append(why) or real_remove(self, why))
        monkeypatch.setattr(activity.Index, "_let_go", lambda self, conn, seq: let_go.append(seq) or real_let_go(self, conn, seq))
        moved = {"not yet": True}

        def opened(path: Path) -> Any:
            if moved["not yet"] and path.name == where:
                moved["not yet"] = False
                text._rotate()  # (as the writer does when the newest is full, right after the round looked at this one)
                (tmp_path / "audit.log").write_text(json.dumps({"time": 1800000000.0, "event": "login", "ip": "", "n": 9999}) + "\n", encoding="utf-8")
            return real_open(path)

        monkeypatch.setattr(activity, "open_shared", opened)
        monkeypatch.setattr(activity, "LOOK_AGAIN", 0.0)
        index.wake()
        wait_until(lambda: not moved["not yet"], "the round never looked at the files")
        caught_up(index)
        found = index.read(activity.Asked(), 10**6)
        assert thrown == [] and len(let_go) == (1 if files == 10 else 0), (thrown, let_go)  # (only the oldest of ten, which went)
        assert (found.by, found.entries) == ("index", text.tail(10**6))
        assert [entry["n"] for entry in found.entries][:2] == [9999, 949]
        assert found.entries[-1]["n"] == (100 if files == 10 else 700)
    finally:
        index.stop()


def test_two_files_that_begin_with_the_same_line_make_the_index_step_aside(tmp_path: Path) -> None:
    # A copy of a file made by hand: the first reviewer of W4c showed the index answering, by itself, an entry of a file that
    # was gone and not one of a file that was there, once the older of the two went. Now the text files are read while there
    # are two, and the index is made again once there is one.
    text = AuditLog(tmp_path / "audit.log", max_bytes=10_000)
    first = json.dumps({"time": 1700000000.0, "event": "login", "ip": "", "user": "first"}) + "\n"
    (tmp_path / "audit.log.3").write_text(first + json.dumps({"time": 1700000001.0, "event": "login", "ip": "", "user": "only-in-3"}) + "\n", encoding="utf-8")
    (tmp_path / "audit.log.2").write_text(json.dumps({"time": 1700000002.0, "event": "login", "ip": "", "user": "in-2"}) + "\n", encoding="utf-8")
    (tmp_path / "audit.log").write_text(json.dumps({"time": 1700000009.0, "event": "login", "ip": "", "user": "newest"}) + "\n", encoding="utf-8")
    index = activity.Index(tmp_path / activity.FILE, text)
    index.start()
    try:
        caught_up(index)
        assert index.read(activity.Asked(), 100).by == "index"
        index.stop()
        # The copy, put in place of audit.log.2 by hand: two files begin with the same line.
        (tmp_path / "audit.log.2").write_text(first + json.dumps({"time": 1700000003.0, "event": "login", "ip": "", "user": "only-in-2"}) + "\n", encoding="utf-8")
        index.start()
        doubled = index.read(activity.Asked(), 100)
        assert (doubled.by, doubled.entries) == ("text", text.tail(100))
        (tmp_path / "audit.log.3").unlink()  # (and the older of the two goes)
        wait_until(lambda: index.caught_up(1) is not None, "the index was not made again once one of the two was left")
        found = index.read(activity.Asked(), 100)
        assert (found.by, [entry["user"] for entry in found.entries]) == ("index", ["newest", "only-in-2", "first"])
    finally:
        index.stop()


def test_a_read_sees_what_was_written_before_it_was_asked_on_a_clock_that_ticks_coarsely(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # On Windows before Python 3.13 time.monotonic ticks every 15.6 ms: a round that began before an entry was written, in the
    # tick in which the read was asked, counted as one that began after it, and the read missed the entry (the first reviewer
    # of W4c, with a clock held still). Held still here: the read waits for a round that began later.
    import types

    text = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    text.write("login", "", user="olga", n=0)
    text.flush(60)
    index.start()
    try:
        caught_up(index)
        # From here, the index's clocks (both of them) stand still but where the test moves them, above any time it saw so far.
        base = max(time.monotonic(), time.perf_counter()) + 1000.0
        clock = [base]
        monkeypatch.setattr(activity, "time", types.SimpleNamespace(monotonic=lambda: clock[0], perf_counter=lambda: clock[0]))
        real_follow = activity.Index._follow
        held, go_on, next_on = threading.Event(), threading.Event(), threading.Event()
        rounds = {"count": 0}

        def follow(self: activity.Index) -> bool:
            rounds["count"] += 1
            if rounds["count"] == 2:
                next_on.wait(10)  # (the round after it, which would take the entry in, holds until the read has had its answer)
            done = real_follow(self)
            if rounds["count"] == 1:
                held.set()  # (it has looked at the files: the entry below is not there yet)
                go_on.wait(10)
            return done

        monkeypatch.setattr(activity.Index, "_follow", follow)
        index.wake()  # (one tick, in which the round begins, the entry is written and the read is asked)
        assert held.wait(10)
        text.write("action", "", user="olga", device="rack-1", n=1)
        text.flush(60)
        answer: dict[str, activity.Found] = {}
        reader = threading.Thread(target=lambda: answer.setdefault("found", index.read(activity.Asked(), 10)), daemon=True)
        reader.start()
        time.sleep(0.3)  # (the read waits, asked in that tick)
        go_on.set()
        time.sleep(0.5)  # (where the read took the held round for one after it was asked, it has its answer by now)
        clock[0] = base + 1.0  # (the next tick: the next rounds begin in it)
        next_on.set()
        index.wake()
        reader.join(10)
        assert [entry["n"] for entry in answer["found"].entries] == [1, 0]
    finally:
        index.stop()


def test_a_read_of_the_text_files_takes_no_longer_than_a_read_of_the_index(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Where the index is behind (being made, its disk refusing), a read went to the text files with no limit of time: a word
    # that is nowhere in 100 MB took 4 to 6 s here, longer on a smaller computer, in a thread of the wall's (the first
    # reviewer of W4c). Now it is given up at the same time as a read of the index, and said so (503 activity_unavailable).
    monkeypatch.setattr(activity, "READ_PATIENCE", -1.0)  # (no time at all: a stand-in for a log too long to read in time)
    monkeypatch.setattr(activity.Index, "start", lambda self: None)  # (an index that is never there: every read goes to the text files)
    with wall(tmp_path) as admin:
        refused = admin.get("/api/v1/audit", params={"q": "no-such-word"})
        assert (refused.status_code, refused.json()["code"]) == (503, "activity_unavailable") and "narrow it down" in refused.json()["message"]
    monkeypatch.setattr(activity, "PAGE_PATIENCE", -1.0)
    with wall(tmp_path) as admin:
        assert admin.get("/api/v1/audit/export", params={"q": "no-such-word"}).status_code == 503


def held_open(monkeypatch: pytest.MonkeyPatch, hold: Callable[[str], object]) -> dict[str, list[float]]:
    """The index's own reads (Index.read, through Index._query) made to take their time by a hook, in place of a log long
    enough for that: before its query each takes hold of the file (a read under way, as SQLite counts one) and keeps it
    until `hold(the reading thread's name)` returns. The moments they took that hold are kept by that name."""
    took_hold: dict[str, list[float]] = {}
    opening = activity.sqlite_open

    class Holding(sqlite3.Connection):
        def execute(self, sql: str, *given: Any) -> sqlite3.Cursor:  # type: ignore[override]
            if sql.startswith("SELECT id, line FROM entries"):
                super().execute("BEGIN")
                super().execute("SELECT COUNT(*) FROM entries").fetchall()  # (from here on it holds what it began with)
                name = threading.current_thread().name
                took_hold.setdefault(name, []).append(time.monotonic())
                hold(name)
            return super().execute(sql, *given)

    def holding(path: Path, *, read: bool = False, **how: Any) -> sqlite3.Connection:
        if not read:
            return opening(path, **how)  # (the writer's)
        return sqlite3.connect(store.read_only_uri(path), uri=True, factory=Holding, **how)

    monkeypatch.setattr(activity, "sqlite_open", holding)
    return took_hold


def entry_into(conn: sqlite3.Connection, number: int) -> None:
    with conn:
        line = json.dumps({"time": 1_700_000_000.0 + number, "event": "login", "ip": "", "user": "olga"})
        conn.execute("INSERT INTO entries (id, t, kind, who, device, device_id, said, line) VALUES (?, ?, 'signin', 'olga', NULL, NULL, 'olga', ?)", (number, 1_700_000_000.0 + number, line))


def index_with_a_checkpoint(
    index: activity.Index, between: Callable[[], object]
) -> tuple[threading.Thread, threading.Event, threading.Event, list[bool], threading.Event]:
    """The index's writer, on a thread of its own as it has one (its connection is used on that thread alone): the file
    opened, an entry, `between()` (a read that takes hold of the file), an entry after it, and the -wal file brought into
    the file (WAL_MOST 0: whatever it holds), whether that got through going into the list. Returns (the thread, set as the
    checkpoint begins: a hook on its statement and not a guess, set once it has ended, the outcome, to be set by the test
    once it is done with the file: it is then closed)."""
    begun, ended, done = threading.Event(), threading.Event(), threading.Event()
    outcome: list[bool] = []

    def write() -> None:
        assert index._open()
        conn = index._conn
        assert conn is not None
        try:
            entry_into(conn, 1)
            between()
            entry_into(conn, 2)  # (after what it holds)
            conn.set_trace_callback(lambda sql: begun.set() if "wal_checkpoint" in sql else None)
            index._hold_wal(conn)
            conn.set_trace_callback(None)
            outcome.append(index._wal_again == 0.0)  # (set where it did not get through: not tried again for a minute)
            ended.set()
            done.wait(60)
        finally:
            index._close()

    return threading.Thread(target=write, daemon=True), begun, ended, outcome, done


def an_index_whose_reads_go_to_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> activity.Index:
    """An index, its writer not started, whose reads go to it (it holds all there is: the wait for its rounds is none here)."""
    monkeypatch.setattr(activity, "WAL_MOST", 0)  # (whatever is in the -wal file is brought into the file at the writer's next look)
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    monkeypatch.setattr(index, "caught_up", lambda within=activity.CATCH_UP: index._generation)
    return index


def test_a_read_asked_for_while_the_index_is_brought_up_to_date_waits_for_it_and_that_gets_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As the history's (tests/test_history.py): the index's -wal file is brought into the file (a checkpoint, TRUNCATE) once
    # the reads under way have ended, and that waits for every read that begins before it is through as well: one that
    # began while it waited held it up as long again, and reads that kept coming, one beginning before the other ended,
    # could keep it from getting through at all, its -wal file growing past WAL_MOST until they paused. The index's own
    # reads wait while it runs. Here a read under way holds it up; another is asked for meanwhile, and would hold the
    # file longer than the checkpoint waits.
    monkeypatch.setattr(activity, "CHECKPOINT_PATIENCE", 3.0)
    index = an_index_whose_reads_go_to_it(tmp_path, monkeypatch)
    release = {"first": threading.Event(), "second": threading.Event()}
    took_hold = held_open(monkeypatch, lambda name: release[name].wait(30))
    answers: dict[str, Any] = {}

    def read() -> None:
        try:
            answers[threading.current_thread().name] = index.read(activity.Asked(), 10)
        except Exception as ex:  # (said below)
            answers[threading.current_thread().name] = ex

    first = threading.Thread(target=read, name="first", daemon=True)
    second = threading.Thread(target=read, name="second", daemon=True)

    def first_holds() -> None:
        first.start()
        wait_until(lambda: "first" in took_hold, "the first read never took hold of the file")

    writer, begun, ended, outcome, done = index_with_a_checkpoint(index, first_holds)
    try:
        writer.start()
        assert begun.wait(10), "the checkpoint never began"
        second.start()
        time.sleep(0.5)  # (time enough for a read that does not wait to take hold of the file)
        held_at_once = "second" in took_hold
        release["first"].set()
        assert ended.wait(activity.CHECKPOINT_PATIENCE + 10), "the checkpoint never ended"
        wal = (tmp_path / (activity.FILE + "-wal")).stat().st_size
    finally:
        release["first"].set()
        release["second"].set()
        first.join(10)
        second.join(10)
        done.set()
        writer.join(10)
    assert not held_at_once, "a read asked for while the checkpoint ran took hold of the file at once"
    assert outcome == [True], "the checkpoint did not get through"
    assert wal == 0, f"the -wal file holds {wal} bytes after the checkpoint"
    assert all(isinstance(answers.get(name), activity.Found) and answers[name].by == "index" for name in ("first", "second")), answers


def test_a_read_of_the_index_waits_for_its_checkpoint_only_so_long_and_a_read_outside_qkvm_still_holds_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The index's own reads wait while its checkpoint runs, though not for ever: CATCH_UP at the most (their wait for the
    # index to catch up is part of it), and then they are told to come back in a moment. A read outside qKVM waits at no
    # such gate: it holds the -wal file all the same, and the checkpoint is refused, as before.
    monkeypatch.setattr(activity, "CHECKPOINT_PATIENCE", 5.0)
    monkeypatch.setattr(activity, "CATCH_UP", 0.5)
    index = an_index_whose_reads_go_to_it(tmp_path, monkeypatch)
    outside = sqlite3.connect(tmp_path / activity.FILE, check_same_thread=False)
    took_hold = held_open(monkeypatch, lambda name: None)

    def outside_holds() -> None:
        outside.execute("BEGIN")
        outside.execute("SELECT COUNT(*) FROM entries").fetchall()  # (a read that holds what it began with, and stays so)

    writer, begun, ended, outcome, done = index_with_a_checkpoint(index, outside_holds)
    try:
        writer.start()
        assert begun.wait(10), "the checkpoint never began"
        began = time.monotonic()
        with pytest.raises(activity.NotReadable, match="Try again in a moment"):
            index.read(activity.Asked(), 10)
        waited = time.monotonic() - began
        assert ended.wait(activity.CHECKPOINT_PATIENCE + 10), "the checkpoint never ended"
        outside.rollback()
        answered = index.read(activity.Asked(), 10)  # (and once it is over, a read is answered at once)
    finally:
        outside.close()
        done.set()
        writer.join(10)
    assert 0.45 <= waited < activity.CHECKPOINT_PATIENCE, f"the read waited {waited:.2f} s"
    assert sum(len(moments) for moments in took_hold.values()) == 1  # (the one answered: the one refused never took hold of the file)
    assert outcome == [False], "the read outside qKVM did not hold the checkpoint off"
    assert answered.by == "index" and len(answered.entries) == 2


def test_a_read_outside_qkvm_costs_the_indexs_own_reads_a_second_or_so_at_a_checkpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As the history's (tests/test_history.py): a program outside qKVM that keeps a read of the index open keeps its checkpoint
    # from getting through, and the gate stayed shut for the whole of the checkpoint's wait all the same (10 s, once a minute
    # while the -wal file is past its share): the activity log's reads, and the Desktop App's view of a machine's activity,
    # were answered 503 meanwhile (the independent review of 0.3.2, M1). The gate is shut now only until the index's own reads
    # under way have ended, and the checkpoint waits for the file a second at the most. With the times as they are.
    index = an_index_whose_reads_go_to_it(tmp_path, monkeypatch)
    outside = sqlite3.connect(tmp_path / activity.FILE, check_same_thread=False)

    def outside_holds() -> None:
        outside.execute("BEGIN")
        outside.execute("SELECT COUNT(*) FROM entries").fetchall()  # (a read that holds what it began with, and stays so)

    writer, begun, ended, outcome, done = index_with_a_checkpoint(index, outside_holds)
    stop = threading.Event()
    reads: list[tuple[float, float, str]] = []  # (from, until, "index" or what it was told)

    def reading() -> None:
        while not stop.is_set():
            began = time.monotonic()
            try:
                how = index.read(activity.Asked(), 10).by
            except activity.NotReadable as ex:
                how = str(ex)
            reads.append((began, time.monotonic(), how))
            stop.wait(0.05)

    reader = threading.Thread(target=reading, daemon=True)
    stood = Standstills()
    try:
        with stood:
            writer.start()
            assert begun.wait(10), "the checkpoint never began"
            began = time.monotonic()
            reader.start()
            assert ended.wait(activity.CHECKPOINT_PATIENCE + 10), "the checkpoint never ended"
            over = time.monotonic()
            stop.wait(0.5)  # (and some reads after it)
            stop.set()
            reader.join(10)
    finally:
        stop.set()
        reader.join(10)
        outside.rollback()
        outside.close()
        done.set()
        writer.join(10)
    assert outcome == [False], "the read outside qKVM did not hold the checkpoint off"
    # (Each without what the computer stood still in it: a read turned away for that was not turned away by the gate.)
    took = over - began - stood.between(began, over)
    seconds = [(until - since - stood.between(since, until), how) for since, until, how in reads]
    other = sorted({how for lasted, how in seconds if how != "index" and lasted > activity.CATCH_UP - 0.5})
    longest = max(lasted for lasted, _ in seconds)
    assert reads and not other, f"{len(reads)} reads, not from the index: {other} (the checkpoint took {took:.1f} s)"
    # (A second, with room for a busy computer, as for the history's: tests/test_history.py, A_TRY_COSTS.)
    assert took <= 2.5 and longest <= 2.5, f"the checkpoint took {took:.1f} s, and a read {longest:.1f} s"


def test_a_read_of_the_indexs_own_longer_than_its_checkpoints_own_wait_is_waited_for_and_it_gets_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # As the history's: the checkpoint's own wait for the file is a second (CHECKPOINT_TRY), and a read of the index's own
    # under way that takes longer than that is waited for before it; the checkpoint gets through then.
    index = an_index_whose_reads_go_to_it(tmp_path, monkeypatch)
    took_hold = held_open(monkeypatch, lambda name: time.sleep(activity.CHECKPOINT_TRY + 1.5))
    answers: dict[str, Any] = {}
    first = threading.Thread(target=lambda: answers.update(first=index.read(activity.Asked(), 10)), name="first", daemon=True)

    def first_holds() -> None:
        first.start()
        wait_until(lambda: "first" in took_hold, "the read never took hold of the file")

    writer, _, ended, outcome, done = index_with_a_checkpoint(index, first_holds)
    try:
        writer.start()
        assert ended.wait(activity.CHECKPOINT_PATIENCE + 10), "the checkpoint never ended"
        wal = (tmp_path / (activity.FILE + "-wal")).stat().st_size
    finally:
        first.join(10)
        done.set()
        writer.join(10)
    assert outcome == [True], "the checkpoint did not get through"
    assert wal == 0, f"the -wal file holds {wal} bytes after the checkpoint"
    assert isinstance(answers.get("first"), activity.Found) and answers["first"].by == "index", answers


def reads_of_the_text_files(index: activity.Index, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """How many times the text files are read from here on (AuditLog.entries), one item a reading."""
    readings: list[int] = []
    reading = index.text.entries

    def counted() -> Iterator[dict[str, Any]]:
        readings.append(1)
        return reading()

    monkeypatch.setattr(index.text, "entries", counted)
    return readings


def test_a_page_of_a_download_waits_at_the_gate_longer_than_a_checkpoint_of_the_index_keeps_it_shut(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A page after the first waited at the index's gate as a single read does, CATCH_UP (2 s), and went on from the text
    # files where the gate stayed shut longer: an ordinary checkpoint of the index (CHECKPOINT_PATIENCE, 10 s, where another
    # read is under way) sent a download to the text files, whose way from the last time handed over lost and doubled lines
    # (the review of 0.3.2, M1). It waits PAGE_PATIENCE now, longer than a checkpoint keeps the gate shut, and a page with
    # its read of the index (READ_PATIENCE) is still over before `qkvm stop` stops waiting. The first page keeps its CATCH_UP,
    # and a single read its 2 s and 503 (the tests above).
    assert activity.PAGE_PATIENCE > activity.CHECKPOINT_PATIENCE
    assert activity.PAGE_PATIENCE + activity.READ_PATIENCE < cli.ASK_PATIENCE
    monkeypatch.setattr(activity, "PAGE", 40)
    monkeypatch.setattr(activity, "CATCH_UP", 0.2)
    entries = [{"time": 1_700_000_000.0 + number, "event": "login", "ip": "", "user": f"user{number}"} for number in range(200)]
    written(tmp_path, entries, files=3)
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    index.start()
    shut, opening = threading.Event(), threading.Event()

    def checkpoint() -> None:  # (the writer's checkpoint, as long as the test says: the gate shut meanwhile)
        with index._gate.shut():
            shut.set()
            opening.wait(30)

    try:
        caught_up(index)
        readings = reads_of_the_text_files(index, monkeypatch)
        pages = index.pages(activity.Asked())
        handed = list(next(pages))
        holder = threading.Thread(target=checkpoint, daemon=True)
        holder.start()
        assert shut.wait(10)
        threading.Timer(1.0, opening.set).start()  # (five times as long as CATCH_UP, as made here)
        began = time.monotonic()
        handed += next(pages)
        waited = time.monotonic() - began
        handed += [entry for page in pages for entry in page]
    finally:
        opening.set()
        index.stop()
    assert not readings, "a page that waited at the gate went on from the text files"
    assert waited >= 0.9, f"the page waited {waited:.2f} s"
    assert handed == list(reversed(entries))


BASE = 1_700_000_000.0
# The times of 200 entries, as written one after the other (the newest last), for a download of 40 entries a page: its first
# page from the index is the entries 199 down to 160, and the rest comes from the text files.
TIMES: dict[str, list[float]] = {
    "every one its own moment": [BASE + number for number in range(200)],
    # A burst within one tick of the clock (15.6 ms on Windows before Python 3.13: 200,000 calls gave 12 moments there).
    "150 to 170 one moment": [BASE + (150 if 150 <= number <= 170 else number) for number in range(200)],
    "every one the same moment": [BASE] * 200,
    # Two threads: the one that took its time first wrote its line second.
    "159 and 160 out of order": [BASE + {159: 160, 160: 159}.get(number, number) for number in range(200)],
    # Handed over on the first page, and older than the last one handed there.
    "161 before 160": [BASE + (150.5 if number == 161 else number) for number in range(200)],
    # The clock set back after entry 164: the newest 35 older than all the rest.
    "the clock set back": [BASE + number - (1000 if number >= 165 else 0) for number in range(200)],
}


@pytest.mark.parametrize("way", ["the gate shut", "the index thrown away"])
@pytest.mark.parametrize("times", list(TIMES))
def test_a_download_finished_from_the_text_files_hands_every_entry_over_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, times: str, way: str) -> None:
    # Where a page of a download cannot come from the index (it was thrown away meanwhile, or its gate stayed shut longer than
    # a page waits), the rest comes from the text files. It went on from the time of the last entry handed over, older than
    # that: entries of that moment not handed over yet were left out, and an entry whose time was out of order was left out
    # or handed over twice (the review of 0.3.2, M1; a file that looked whole, its length what was made). It goes on from
    # where the last page handed over is in the text files now, by the entries themselves, whatever their times say: the
    # order of the download is the order of the files, as the index's is. Entries written meanwhile (one timed before most:
    # a clock set back) are newer than the download, and not in it.
    monkeypatch.setattr(activity, "PAGE", 40)
    monkeypatch.setattr(activity, "CATCH_UP", 0.2)
    monkeypatch.setattr(activity, "PAGE_PATIENCE", 0.3)  # (the gate's wait, made short: it is shut for as long as the test runs)
    entries = [{"time": at, "event": "login", "ip": "", "user": f"user{number}"} for number, at in enumerate(TIMES[times])]
    written(tmp_path, entries, files=3)
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    index.start()
    try:
        caught_up(index)
        readings = reads_of_the_text_files(index, monkeypatch)
        pages = index.pages(activity.Asked())
        handed = list(next(pages))  # (the first page from the index, as it comes)
        with open(tmp_path / "audit.log", "ab") as newest:  # (written meanwhile)
            newest.write(b"".join((json.dumps({"time": BASE + 10.5, "event": "login", "ip": "", "user": f"late{number}"}) + "\n").encode() for number in range(3)))
        if way == "the gate shut":
            with index._gate.shut():  # (the index brought up to date for longer than the next page waits)
                handed += next(pages)
        else:
            index._forget_all()  # (as where it is removed, to be made again: what it holds is no longer believed)
            handed += next(pages)
        handed += [entry for page in pages for entry in page]
    finally:
        index.stop()
    assert readings, "the download never went to the text files"
    users = [entry["user"] for entry in handed]
    expected = [entry["user"] for entry in reversed(entries)]
    left_out = [user for user in expected if user not in users]
    twice = sorted({user for user in users if users.count(user) > 1})
    assert handed == list(reversed(entries)), f"{len(handed)} handed over of {len(entries)}: left out {left_out}, twice {twice}"


def test_a_download_finished_from_the_text_files_hands_over_what_is_asked_for_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The same, of a download that asks for some entries (the sign-ins): the entries passed over in the text files on the way
    # to where the download was are those asked for, as the pages of the index were.
    monkeypatch.setattr(activity, "PAGE", 40)
    monkeypatch.setattr(activity, "CATCH_UP", 0.2)
    entries = [
        {"time": BASE + (110 if 105 <= number <= 135 else number), "event": ("login", "action")[number % 2], "ip": "", "user": f"user{number}"}
        for number in range(200)
    ]  # (the first page is the sign-ins 198 down to 120: the boundary within the moment of 105 to 135)
    written(tmp_path, entries, files=3)
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    index.start()
    try:
        caught_up(index)
        asked = activity.Asked.of(kind="signin")
        pages = index.pages(asked)
        handed = list(next(pages))
        index._forget_all()
        handed += [entry for page in pages for entry in page]
    finally:
        index.stop()
    assert handed == [entry for entry in reversed(entries) if entry["event"] == "login"]


def test_a_download_whose_last_page_is_no_longer_in_the_text_files_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Where the text files no longer hold the last page handed over (put back by hand, which is also why the index was
    # thrown away), where the download was cannot be found in them, and what follows it cannot be told: the download is
    # refused (503, made whole or not at all), not finished with a part that cannot be placed.
    monkeypatch.setattr(activity, "PAGE", 40)
    monkeypatch.setattr(activity, "CATCH_UP", 0.2)
    written(tmp_path, [{"time": BASE + number, "event": "login", "ip": "", "user": f"user{number}"} for number in range(200)], files=3)
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    index.start()
    try:
        caught_up(index)
        pages = index.pages(activity.Asked())
        assert len(next(pages)) == 40
        index.stop()  # (its writer stopped, so that it does not take in what is written next)
        written(tmp_path, [{"time": BASE + number, "event": "login", "ip": "", "user": f"other{number}"} for number in range(200)], files=3)
        index._forget_all()
        with pytest.raises(activity.NotReadable, match="changed while"):
            next(pages)
    finally:
        index.stop()


def test_reads_of_the_index_that_overlap_do_not_keep_its_wal_file_growing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The index's own reads, two readers that read again at once, each read held open 0.2 s by a hook, the second beginning
    # halfway through the first's, while the index takes in 12 MB of a busy wall's log, a megabyte at a time, and brings its
    # -wal file into the file whenever it is past WAL_MOST (made 1 MB here). Every checkpoint is to get through. (Before
    # the gate, one was refused after its whole wait in one run of two on Windows, and the -wal file reached 15.8 MB.)
    monkeypatch.setattr(activity, "WAL_MOST", 1_000_000)
    written_lines(tmp_path, busy_lines(12, 1_790_000_000.0))
    index = activity.Index(tmp_path / activity.FILE, AuditLog(tmp_path / "audit.log"))
    monkeypatch.setattr(index, "caught_up", lambda within=activity.CATCH_UP: index._generation)  # (its reads go to it while it is made)
    stop = threading.Event()
    took_hold = held_open(monkeypatch, lambda name: stop.wait(0.2))
    hold_wal = activity.Index._hold_wal
    checkpoints: list[tuple[bool, float]] = []  # (got through, seconds) of each that was tried
    wal = tmp_path / (activity.FILE + "-wal")
    largest, left = [0], [0]  # (bytes of the -wal file as a transaction ends, and as the look after it ends)

    def counted(self: activity.Index, conn: sqlite3.Connection) -> None:
        size = wal.stat().st_size if wal.exists() else 0
        largest[0] = max(largest[0], size)
        tried = size > activity.WAL_MOST and time.monotonic() >= self._wal_again
        began, before = time.monotonic(), self._wal_again
        hold_wal(self, conn)
        if tried:
            checkpoints.append((self._wal_again == before, time.monotonic() - began))
        left[0] = max(left[0], wal.stat().st_size if wal.exists() else 0)

    monkeypatch.setattr(activity.Index, "_hold_wal", counted)
    refused: list[str] = []

    def reader(offset: float) -> None:
        stop.wait(offset)
        while not stop.is_set():
            try:
                index.read(activity.Asked(), 10)
            except activity.NotReadable as ex:
                refused.append(str(ex))

    index.start()
    readers = [threading.Thread(target=reader, args=(n * 0.1,), name=f"reader {n}", daemon=True) for n in range(2)]
    try:
        wait_until(lambda: wal.exists(), "the index was never made", timeout=30)
        for each in readers:
            each.start()
        wait_until(lambda: index._through > float("-inf"), "the index never took in all there was", timeout=300)
    finally:
        stop.set()
        for each in readers:
            each.join(5)
        index.stop()
    reads = sum(len(moments) for moments in took_hold.values())
    turned_away = [f"{took:.1f} s" for through, took in checkpoints if not through]
    said = (
        f"{len(checkpoints)} checkpoints, refused after {turned_away}; {reads} reads, {len(refused)} told to come back; "
        f"the -wal file at most {largest[0] / 1e6:.1f} MB, {left[0] / 1e6:.1f} MB after a look"
    )
    print(chr(10) + said)
    assert reads >= 20, f"the reads and the writer did not meet: {said}"
    assert not turned_away, f"a checkpoint was refused under the index's own reads: {said}"
    assert len(checkpoints) >= 5, f"the reads and the writer did not meet: {said}"
    # Held to WAL_MOST: past it only by what one transaction writes (a megabyte of the text files, which with the entries'
    # indexes put up to 3 MB into the -wal file here), and brought back under it by the look after that transaction.
    assert left[0] <= activity.WAL_MOST, f"the -wal file was left past its limit: {said}"


def test_the_index_leaves_the_room_the_record_needs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The index is two and a half times the text files' size: growing into the last of a disk, it took the room the record
    # needed, and the activity log's next entries were not written (the first reviewer of W4c). Below twice a text file and
    # twice its -wal file's share free, it waits, and the text files are read meanwhile.
    from collections import namedtuple

    # (Heard on the program's logger itself: a test before this one in the whole suite (the command line's) leaves "qkvm" not
    # passing its lines on, as the program's own logging has it, and pytest's caplog then heard nothing of them.)
    said: list[str] = []
    heard = logging.Handler(logging.ERROR)
    heard.emit = lambda record: said.append(record.getMessage())  # type: ignore[method-assign]
    ours = logging.getLogger("qkvm")
    monkeypatch.setattr(ours, "handlers", [*ours.handlers, heard])  # (and as they were, afterwards)
    usage = namedtuple("usage", "total used free")
    room = {"free": 10**12}
    monkeypatch.setattr(activity.shutil, "disk_usage", lambda folder: usage(10**12, 10**12 - room["free"], room["free"]))
    monkeypatch.setattr(activity, "REFUSED", (0.2, 0.2, 0.2))
    text = AuditLog(tmp_path / "audit.log", max_bytes=1_000_000)
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    text.write("login", "", user="olga")
    text.flush(60)
    index.start()
    try:
        caught_up(index)
        room["free"] = 2 * 1_000_000 + 2 * activity.WAL_MOST - 1
        text.write("login", "", user="ivan")
        text.flush(60)
        found = index.read(activity.Asked(), 10)
        assert (found.by, [entry["user"] for entry in found.entries]) == ("text", ["ivan", "olga"])
        assert in_index(tmp_path) == 1
        wait_until(lambda: any("waits" in line for line in said), "the log did not say why the index waits")
        room["free"] = 10**12
        caught_up(index)
        assert index.read(activity.Asked(), 10).by == "index" and in_index(tmp_path) == 2
    finally:
        index.stop()


def test_a_line_naming_half_a_character_is_no_entry_and_breaks_nothing(tmp_path: Path) -> None:
    # A line written by hand with an escaped lone surrogate: no answer can carry it, and every read of the log that held it was
    # an error (500), a download stopped there (the first reviewer of W4c). A pair of halves is one character, and is shown.
    with wall(tmp_path) as admin:
        admin.core.audit.flush(60)  # type: ignore[attr-defined]
        with (tmp_path / "audit.log").open("ab") as file:
            file.write(b'{"time": 1700000000, "event": "login", "ip": "", "user": "half \\ud800 of one"}\n')
            file.write(b'{"time": 1700000001, "event": "login", "ip": "", "user": "a whole \\ud83d\\ude00 one"}\n')
        answer = admin.get("/api/v1/audit")
        assert answer.status_code == 200 and "half" not in answer.text
        assert any(entry.get("user", "").startswith("a whole ") for entry in answer.json()["entries"])
        lines = admin.get("/api/v1/audit/export", params={"format": "jsonl"}).text.splitlines()
        assert json.loads(lines[-1]).get("why") == "genesis"  # (all of it, to its oldest: since 0.4.0 the seal that begins its chain)


def test_a_line_written_by_hand_without_its_end_is_the_same_for_the_index_and_the_files(tmp_path: Path) -> None:
    # Taken in as it stood, the index held it and the writer's next entry; in the file, the writer wrote that entry onto the
    # same line, and neither was an entry there (the first reviewer of W4c). Now the newest file's last line is no entry
    # until it has ended, for both. (The writer looks for an unended line at its first entry: one a person writes in later is
    # run into by the next entry, as in 0.1.x, and both say so alike.)
    text = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    text.write("login", "", user="olga")
    text.flush(60)
    index.start()
    try:
        caught_up(index)
        with (tmp_path / "audit.log").open("ab") as file:
            file.write(b'{"time": 1900000000, "event": "login", "ip": "", "user": "by hand"}')
        for asked in (index.read(activity.Asked(), 10).entries, text.tail(10)):
            assert [entry["user"] for entry in asked] == ["olga"]
        text.write("login", "", user="ivan")
        text.flush(60)
        found = index.read(activity.Asked(), 10)
        assert found.by == "index" and found.entries == text.tail(10)
        # ...and a new start ends what was left unended before its first entry.
        with (tmp_path / "audit.log").open("ab") as file:
            file.write(b'{"time": 1900000001, "event": "login", "ip": "", "user": "cut off"}')
        again = AuditLog(tmp_path / "audit.log")
        index.text = again
        again.write("login", "", user="petra")
        again.flush(60)
        found = index.read(activity.Asked(), 10)
        assert found.by == "index" and [entry["user"] for entry in found.entries][:2] == ["petra", "cut off"] and found.entries == again.tail(10)
    finally:
        index.stop()


def test_a_reading_of_the_text_files_is_of_the_files_as_they_were_when_it_began(tmp_path: Path) -> None:
    # A download read from the text files opened each when it came to it: the writer moving them on meanwhile had it read one
    # file twice and leave the oldest out (the first reviewer of W4c). Now all of them are opened at its start.
    text = AuditLog(tmp_path / "audit.log", max_bytes=2000)
    number = 0
    while not (tmp_path / "audit.log.9").exists():
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    before = [entry["n"] for entry in text.tail(10**6)]
    reading = text.entries()
    first = [next(reading)["n"] for _ in range(5)]
    oldest = (tmp_path / "audit.log.9").read_bytes()
    for _ in range(150):  # (the writer moves the files on, three times or more: the oldest goes)
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    assert (tmp_path / "audit.log.9").read_bytes() != oldest
    rest = [entry["n"] for entry in reading]
    assert first + rest == before


def test_a_reading_of_the_text_files_opens_none_of_them_twice_where_they_are_moved_on_while_it_opens_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Opened one after the other, the newest first, a file the writer moved on in between was opened under its old name and
    # its new one: its entries read twice (the second reviewer of W4c). Opened again where the files moved meanwhile.
    text = AuditLog(tmp_path / "audit.log", max_bytes=2000)
    number = 0
    while not (tmp_path / "audit.log.4").exists():
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    before = [entry["n"] for entry in text.tail(10**6)]
    real = store.open_shared
    moved = {"not yet": True}

    def opened(path: Path) -> Any:
        file = real(path)
        if moved["not yet"] and path.name == "audit.log":
            moved["not yet"] = False
            text._rotate()  # (right after the newest was opened: it is audit.log.1 by the time that name is opened)
        return file

    monkeypatch.setattr(store, "open_shared", opened)
    read = [entry["n"] for entry in text.entries()]
    assert not moved["not yet"] and read == before


def test_a_download_that_cannot_be_made_whole_is_refused_and_not_sent_in_part(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Sent as it was read, a download whose second page could not be read in time (or whose asker was signed out meanwhile)
    # ended as a whole one does: a file that looked complete, with part of the log missing (the second reviewer of W4c). It is
    # made whole before anything is sent now, and sent with its length; one that cannot be made whole is refused.
    entries = old_entries(1_760_000_000.0, ["rack-1"], 2 * activity.PAGE + 50)
    written(tmp_path, entries, 2)
    # Startup can append its unlock event while a snapshot is being prepared. Check every
    # historical record, rather than comparing the snapshot with a log that keeps growing.
    params = {"format": "jsonl", "until": entries[-1]["time"]}
    real = activity.Pager.next
    pages = {"read": 0}

    def next_page(self: activity.Pager) -> Any:
        pages["read"] += 1
        if pages["read"] == 2:
            raise activity.NotReadable("a stand-in for a page that took too long")
        return real(self)

    with wall(tmp_path) as admin:
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        monkeypatch.setattr(activity.Pager, "next", next_page)
        refused = admin.get("/api/v1/audit/export", params=params)
        assert (refused.status_code, refused.json()["code"]) == (503, "activity_unavailable")
        monkeypatch.undo()
        assert not [entry for entry in admin.core.audit.tail(10) if entry["event"] == "activity_exported"]  # type: ignore[attr-defined]  # (nothing was taken)
        whole = admin.get("/api/v1/audit/export", params=params)
        assert whole.status_code == 200 and int(whole.headers["content-length"]) == len(whole.content)
        assert [json.loads(line) for line in whole.text.splitlines()] == list(reversed(entries))


def test_an_index_whose_stop_took_longer_than_was_waited_for_is_started_again_all_the_same(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The listeners opened anew while the index's thread was in a step that took longer than the five seconds a stop waits:
    # start() refused, the old thread ended, and nothing started a new one; every read went to the text files until the next
    # time the listeners were opened, which may never come (the second reviewer of W4c).
    text = AuditLog(tmp_path / "audit.log")
    text.write("login", "", user="olga")
    text.flush(60)
    index = activity.Index(tmp_path / activity.FILE, text)
    real = activity.Index._prepare
    slow, go_on = threading.Event(), threading.Event()

    def prepare(self: activity.Index, conn: sqlite3.Connection) -> None:
        if not slow.is_set():
            slow.set()
            go_on.wait(10)  # (a step on a slow disk)
        real(self, conn)

    monkeypatch.setattr(activity.Index, "_prepare", prepare)
    index.start()
    try:
        assert slow.wait(10)
        index.stop(within=0.2)  # (the wall stopping: it does not wait long)
        index.start()  # (and its listeners opened anew)
        go_on.set()
        wait_until(lambda: index.caught_up(1) is not None, "the index was not started again", timeout=15)
        assert index.read(activity.Asked(), 10).by == "index"
    finally:
        index.stop()


def test_nothing_newer_is_taken_in_past_a_file_that_could_not_be_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The index behind on the newest file when it was moved on, and that file (audit.log.1 now) not to be opened in the next
    # round (a sharing violation, its permissions): the round took in the new audit.log past it, counted as complete, and the
    # older file's rest came after it, in another order; its going later took the newer one's entries with it (the third
    # reviewer of W4c). Now nothing is taken in past it, and the text files are read meanwhile.
    text = AuditLog(tmp_path / "audit.log")
    for number in range(20):
        text.write("login", "", n=number)
    text.flush(60)
    index = activity.Index(tmp_path / activity.FILE, text)
    index.start()
    try:
        caught_up(index)
        index.stop()
        for number in range(20, 30):
            text.write("login", "", n=number)  # (the rest of the newest, not taken in: the index is stopped)
        text.flush(60)
        text._rotate()
        for number in range(30, 40):
            text.write("login", "", n=number)  # (the new newest)
        text.flush(60)
        real = activity.open_shared
        held = {"on": True}

        def opened(path: Path) -> Any:
            if held["on"] and path.name == "audit.log.1":
                raise PermissionError(32, "The process cannot access the file because it is being used by another process")
            return real(path)

        monkeypatch.setattr(activity, "open_shared", opened)
        index.start()
        time.sleep(2.5)  # (rounds come and go)
        found = index.read(activity.Asked(), 100)
        assert (found.by, found.entries) == ("text", text.tail(100))
        assert in_index(tmp_path) == 20  # (nothing of the new newest taken in past the file it could not open)
        held["on"] = False
        caught_up(index)
        found = index.read(activity.Asked(), 100)
        assert (found.by, [entry["n"] for entry in found.entries]) == ("index", list(range(39, -1, -1)))
    finally:
        index.stop()


def test_a_rotation_whose_last_step_failed_is_seen_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The oldest removed, the others moved on, and the last step (the newest to audit.log.1) refused by a program holding it:
    # the newest file is the one it was, and reading on in it alone, the index answered the removed file's entries for a
    # minute (the third reviewer of W4c). Now it reads on alone only while the files were not moved on since its last look.
    text = AuditLog(tmp_path / "audit.log", max_bytes=600)
    number = 0
    while not (tmp_path / "audit.log.9").exists():
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    index.start()
    try:
        caught_up(index)
        real = os.replace
        refused = {"once": True}

        def moved(source: Any, target: Any) -> None:
            if refused["once"] and Path(source).name == "audit.log":
                refused["once"] = False
                raise PermissionError(32, "The process cannot access the file because it is being used by another process")
            real(source, target)

        monkeypatch.setattr(os, "replace", moved)
        while refused["once"]:
            text.write("login", "", n=number)
            number += 1
            text.flush(60)
        caught_up(index)
        found = index.read(activity.Asked(), 10**6)
        assert (found.by, found.entries) == ("index", text.tail(10**6))
    finally:
        index.stop()


def test_downloads_are_held_to_a_few_at_once_and_one_of_each_account() -> None:
    from qkvm import server

    downloads = server.Downloads(3)
    olga = downloads.take("olga")
    assert olga is not None and downloads.take("olga") is None  # (one of each account)
    others = [downloads.take(name) for name in ("ivan", "petra")]
    assert all(others) and downloads.take("rosa") is None  # (three from everybody together)
    olga()
    olga()  # (given back once, however often it is called)
    assert downloads.take("rosa") is not None and downloads.take("victor") is None


def test_a_place_given_back_by_the_collector_while_one_is_taken_holds_nothing_up() -> None:
    # (The runner, 2026-11-17, Python 3.12, once in many runs: the event loop waited for itself, and every request of the wall
    # with it. The collector ran as a download took its place, between two steps of Downloads.take with its lock held, and
    # found there an earlier download's answer that a cycle had kept: the answer's finalizer gave its place back, and the
    # give-back waited for the lock its own thread held.) Here the collector runs at that step every time.
    import gc

    from qkvm import server

    class Collected(set[str]):
        """The places taken, where the collector runs as each is added (in Downloads.take, as on the runner)."""

        def add(self, asker: str) -> None:
            gc.collect()
            super().add(asker)

    async def pieces() -> Any:
        yield b"x"

    downloads = server.Downloads(3)
    taken: list[Any] = []
    collecting = gc.isenabled()
    gc.disable()  # (the collector runs where this test runs it, and nowhere else)
    try:
        give_back = downloads.take("olga")
        assert give_back is not None
        cycle: list[Any] = [server.Handed(pieces(), give_back, media_type="text/plain")]
        cycle.append(cycle)  # (an answer kept by a cycle: only the collector finds it)
        del cycle
        downloads._of = Collected(downloads._of)
        taking = threading.Thread(target=lambda: taken.append(downloads.take("ivan")), daemon=True)
        taking.start()
        taking.join(10)
        assert not taking.is_alive(), "the collector gave a place back within Downloads.take, and that waited for the lock its own thread held"
    finally:
        if collecting:
            gc.enable()
    assert taken[0] is not None
    # The place of the answer that was collected comes back all the same.
    wait_until(lambda: downloads.take("olga") is not None, "the place of the answer that was collected was never given back", 10)


def test_an_answer_collected_while_a_thread_pool_takes_work_holds_nothing_up() -> None:
    # (The same where what an answer is made from goes to a thread pool to be let go of, as a download's file goes to be closed
    # and a served image's to the readers: a pool takes work under a lock of its own and one that all pools share, and the
    # collector runs there as well. The answer's finalizer handed its work to a pool there, and waited for those locks.)
    import gc
    import queue
    from concurrent.futures import ThreadPoolExecutor

    from qkvm import server

    class Collected(queue.SimpleQueue):  # type: ignore[type-arg]
        """A pool's queue of work, where the collector runs as work is put on it (in submit, the pool's locks held)."""

        def put(self, item: Any, block: bool = True, timeout: float | None = None) -> None:
            gc.collect()
            super().put(item, block, timeout)

    async def pieces() -> Any:
        yield b"x"

    pool = ThreadPoolExecutor(1)
    pool._work_queue = Collected()  # (before the pool has a thread: each is handed the queue as it starts)
    let_go = threading.Event()
    collecting = gc.isenabled()
    gc.disable()  # (the collector runs where this test runs it, and nowhere else)
    try:
        cycle: list[Any] = [server.Handed(pieces(), lambda: pool.submit(let_go.set), media_type="text/plain")]
        cycle.append(cycle)  # (an answer kept by a cycle: only the collector finds it)
        del cycle
        submitting = threading.Thread(target=lambda: pool.submit(int), daemon=True)
        submitting.start()
        submitting.join(10)
        assert not submitting.is_alive(), "the collector handed work to a thread pool within its submit, and that waited for the pool's locks its own thread held"
    finally:
        if collecting:
            gc.enable()
    assert let_go.wait(10), "what the answer that was collected was made from was never let go of"
    pool.shutdown()


def test_a_download_whose_answer_is_never_sent_gives_its_place_back_and_lets_go_of_its_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (An answer dropped unsent by whatever stood between the route and the connection is let go of once it is collected: by
    # the thread that lets go of such answers, where no lock of anybody's is held, and not by the collector where it ran.)
    import gc

    from fastapi.responses import PlainTextResponse

    from qkvm import server

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3000), 2)
    monkeypatch.setattr(server, "SPOOL_IN_MEMORY", 10_000)  # (on the disk at once)
    spooled = activity.Spool
    closed: list[str] = []

    def spool(in_memory: int, folder: Path) -> Any:
        file = spooled(in_memory, folder)
        close = file.close

        def closing() -> None:
            closed.append(threading.current_thread().name)
            close()

        file.close = closing  # type: ignore[method-assign]
        return file

    async def dropped(self: Any, scope: Any, receive: Any, send: Any) -> None:
        await PlainTextResponse("dropped", status_code=500)(scope, receive, send)  # (and the answer itself never sent)

    def let_go() -> bool:
        gc.collect()
        return bool(closed)

    with wall(tmp_path) as admin:
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        monkeypatch.setattr(server.activity, "Spool", spool)
        with monkeypatch.context() as unsent:
            unsent.setattr(server.Handed, "__call__", dropped)
            assert admin.get("/api/v1/audit/export", params={"format": "csv"}).status_code == 500
        wait_until(let_go, "the file of a download never sent was never let go of", 10)
        assert closed == ["qkvm-let-go"], closed
        assert admin.get("/api/v1/audit/export", params={"format": "csv"}).status_code == 200  # (its place was given back)


def test_a_download_takes_none_of_the_room_the_record_needs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Made in a temporary file beyond a few megabytes, a download of a long log as large as the log: on the data folder's disk
    # (as a rule) it took the room the record needed (the third reviewer of W4c). Refused where it would.
    from collections import namedtuple

    from qkvm import server

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3000), 2)
    monkeypatch.setattr(server, "SPOOL_IN_MEMORY", 10_000)  # (on the disk at once: a stand-in for a log of gigabytes)
    usage = namedtuple("usage", "total used free")
    with wall(tmp_path) as admin:
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        monkeypatch.setattr(server.shutil, "disk_usage", lambda folder: usage(10**12, 10**12 - 30_000_000, 30_000_000))
        refused = admin.get("/api/v1/audit/export", params={"format": "csv"})
        assert (refused.status_code, refused.json()["code"]) == (507, "not_saved")
        monkeypatch.setattr(server.shutil, "disk_usage", lambda folder: usage(10**12, 0, 10**12))
        assert admin.get("/api/v1/audit/export", params={"format": "csv"}).status_code == 200


def test_a_download_is_made_in_the_data_folder_and_waits_for_no_disk_on_the_event_loop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Its room was asked of the system's temporary folder (another disk where the data folder is a container's volume; memory
    # where it is a tmpfs), what the log holds was left there, and the room was asked and the file let go of on the event
    # loop (the reviewer of 0.2.0). In the data folder now, where the record is, and asked and let go of in threads; named so
    # that a start finds what a power cut left of one (the reviewer of FX-C).
    import asyncio
    import shutil

    from qkvm import server

    def on_the_loop() -> bool:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return False
        return True

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3000), 2)
    monkeypatch.setattr(server, "SPOOL_IN_MEMORY", 10_000)  # (on the disk at once)
    usage, spooled = shutil.disk_usage, activity.Spool
    asked: list[tuple[Path, bool]] = []
    made: list[Any] = []
    closed: list[bool] = []

    def disk_usage(folder: Any) -> Any:
        asked.append((Path(folder), on_the_loop()))
        return usage(folder)

    def spool(in_memory: int, folder: Path) -> Any:
        # (activity.Spool, which makes its file in `folder` named activity.DOWNLOAD_NAMED: its own, since the round 4 review)
        file = spooled(in_memory, folder)
        made.append((Path(folder), *activity.DOWNLOAD_NAMED))
        close = file.close

        def closing() -> None:
            closed.append(on_the_loop())
            close()

        file.close = closing  # type: ignore[method-assign]
        return file

    # What a power cut left of one in the making (on Windows a file made to go when it is closed stays then) goes at a start;
    # nothing else of the folder does.
    (tmp_path / "qkvm-download-abc123.tmp").write_bytes(b'{"time": 1, "event": "login"}\n')
    (tmp_path / "qkvm-download-notes.txt").write_text("not one of them", encoding="utf-8")
    with wall(tmp_path) as admin:
        assert not (tmp_path / "qkvm-download-abc123.tmp").exists() and (tmp_path / "qkvm-download-notes.txt").exists()
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        monkeypatch.setattr(server.shutil, "disk_usage", disk_usage)
        monkeypatch.setattr(server.activity, "Spool", spool)
        reply = admin.get("/api/v1/audit/export", params={"format": "csv"})
        assert reply.status_code == 200 and len(reply.content) > 10_000
        wait_until(lambda: bool(closed), "the download's file was never let go of")
    assert made == [(tmp_path, "qkvm-download-", ".tmp")], made
    assert asked and all(folder == tmp_path and not loop for folder, loop in asked), asked
    assert closed == [False], closed


def test_a_read_that_waited_asks_again_whether_its_asker_may_still_have_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The hardening rule: a read that waits asks again before it hands over. A read of the activity log waits its turn and for
    # the index; an admin made an operator meanwhile was handed the log all the same (the first reviewer of W4c).
    hold = threading.Event()
    real = AuditLog.flush

    def held(self: AuditLog, within: float = 5.0) -> None:
        if threading.current_thread() is not threading.main_thread() and getattr(hold, "on", False):
            hold.wait(20)
        real(self, within)

    monkeypatch.setattr(AuditLog, "flush", held)
    with wall(tmp_path) as admin:
        olga_id = account(admin, "olga", "admin")
        olga = browser(admin, "olga")
        answers: dict[str, Any] = {}
        hold.on = True  # type: ignore[attr-defined]
        asking = threading.Thread(target=lambda: answers.__setitem__("olga", olga.get("/api/v1/audit")), daemon=True)
        asking.start()
        time.sleep(0.5)
        hold.on = False  # type: ignore[attr-defined]
        assert admin.put(f"/api/v1/users/{olga_id}", json={"name": "olga", "role": "operator"}).status_code == 200
        hold.set()
        asking.join(20)
        assert answers["olga"].status_code == 403 and "entries" not in answers["olga"].text


# --- the text log: never weaker -------------------------------------------------------------------------------------


def test_a_rotation_step_that_fails_loses_no_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A file held open by something else just now (on Windows) makes one step of moving the files on fail. The next try moved
    # the files above that step on all the same, and the oldest of them went: a file of the log lost for every step that
    # failed, though the log keeps ten.
    text = AuditLog(tmp_path / "audit.log", max_bytes=500)
    number = 0
    while not (tmp_path / "audit.log.9").exists():
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    before = {entry["n"] for entry in text.tail(10**6)}
    real = os.replace
    failed: list[str] = []

    def held_once(source: Any, target: Any) -> None:
        if str(source).endswith("audit.log.4") and not failed:
            failed.append(str(source))
            raise PermissionError(32, "The process cannot access the file because it is being used by another process")
        real(source, target)

    monkeypatch.setattr(os, "replace", held_once)
    while not failed:
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    for _ in range(3):  # (the next entries: the files are moved on again)
        text.write("login", "", n=number)
        number += 1
        text.flush(60)
    monkeypatch.undo()
    after = {entry["n"] for entry in text.tail(10**6)}
    oldest = sorted(before)[: len(before) // 10 + 3]  # (about a file of the oldest: what the log is to let go of, and no more)
    assert before - after <= set(oldest), sorted(before - after)
    assert sorted(path.name for path in tmp_path.glob("audit.log*"))[:1] == ["audit.log"] and len(list(tmp_path.glob("audit.log*"))) == 10


def test_a_line_cut_off_by_a_crash_does_not_swallow_the_first_entry_after_the_restart(tmp_path: Path) -> None:
    (tmp_path / "audit.log").write_bytes(json.dumps({"time": 1700000000, "event": "login", "ip": "", "user": "before"}).encode() + b"\n" + b'{"time": 17000000')
    text = AuditLog(tmp_path / "audit.log")
    text.write("unlocked_at_start", "")
    text.write("login", "", user="after")
    text.flush(60)
    assert [entry["event"] for entry in text.tail(10)] == ["login", "unlocked_at_start", "login"]
    on_disk = (tmp_path / "audit.log").read_bytes().replace(b"\r\n", b"\n")  # (Windows ends a line of a text file so)
    assert on_disk.startswith(b'{"time": 1700000000, "event": "login", "ip": "", "user": "before"}\n{"time": 17000000\n{"time": ')


@pytest.mark.parametrize(("cut", "many", "lost", "after"), [("lost", 30, 10, 15), ("zeros", 30, 10, 15), ("lost", 400, 200, 300), ("lost", 30, 1, 15)])
def test_after_a_power_cut_that_took_what_the_index_had_read_the_index_holds_what_the_record_holds(tmp_path: Path, cut: str, many: int, lost: int, after: int) -> None:
    # The text files are never synced; the index is, at SQLite's checkpoints. A power cut can take the last lines of the text
    # file (or leave zeros where they were) and keep them in the index. The next start writes its first entries before the
    # index looks: once the file is as long as the index had read it, its length says nothing, and the index (on 6d0bed7)
    # kept entries the record no longer has and never took in the first ones written after the restart (the reviewer of
    # 0.2.0: 10 not in the record, 11 of it missing). (200 lines lost: more than the bytes of which a hash is kept; one: fewer.)
    text = AuditLog(tmp_path / "audit.log")
    index = activity.Index(tmp_path / activity.FILE, text)
    text.on_written = index.wake
    index.start()
    try:
        for number in range(many):
            text.write("login", "", user=f"before{number}")
        text.flush(60)
        caught_up(index)
    finally:
        index.stop()
    log = tmp_path / "audit.log"
    lines = log.read_bytes().splitlines(keepends=True)
    if cut == "lost":
        log.write_bytes(b"".join(lines[:-lost]))
    else:
        log.write_bytes(b"".join(lines[:-lost]) + bytes(sum(len(line) for line in lines[-lost:])))  # (its length as it was)
    again = AuditLog(tmp_path / "audit.log")
    for number in range(after):
        again.write("login", "", user=f"after{number}")
    again.flush(60)
    index = activity.Index(tmp_path / activity.FILE, again)
    again.on_written = index.wake
    index.start()
    try:
        caught_up(index)
        said = index.read(activity.Asked(), many + 100)
        held = [entry["user"] for entry in again.tail(many + 100)]
        assert said.by == "index"
        assert [entry["user"] for entry in said.entries] == held, (
            f"the index answers {len(said.entries)} entries, the record holds {len(held)}; only in the index: "
            f"{sorted({entry['user'] for entry in said.entries} - set(held))[:12]}; only in the record: {sorted(set(held) - {entry['user'] for entry in said.entries})[:12]}"
        )
        assert held[:after] == [f"after{number}" for number in range(after - 1, -1, -1)] and len(held) == many - lost + after
    finally:
        index.stop()


def test_the_index_never_stands_in_the_way_of_the_text_log_and_a_refusing_disk_leaves_the_log_as_it_was(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    # The index's disk refuses (full), and then hangs: every entry is written to the text files at once, every request of the
    # wall is answered as fast as before, the page reads the text files meanwhile (the whole log, in a moment); once the
    # disk takes writes again, the index takes in all it missed, and the page reads it.
    real = activity.Index._insert
    hold = threading.Event()
    mode = {"now": "full"}

    def refusing(self: activity.Index, conn: sqlite3.Connection, seq: int, lines: list[bytes], since: int, done: int, tail: str) -> None:
        if mode["now"] == "full":
            raise sqlite3.OperationalError("database or disk is full")
        if mode["now"] == "hung":
            hold.wait(30)
        real(self, conn, seq, lines, since, done, tail)

    monkeypatch.setattr(activity.Index, "_insert", refusing)
    monkeypatch.setattr(activity, "REFUSED", (0.2, 0.2, 0.2))
    with wall(tmp_path) as admin:
        one = add(admin, fake.url, name="rack-1")
        index: activity.Index = admin.core.activity  # type: ignore[attr-defined]
        for now in ("full", "hung"):
            mode["now"] = now
            began = time.monotonic()
            for _ in range(5):
                assert admin.post(f"/api/v1/devices/{one}/actions", json={"action": "reboot"}).status_code == 200
            acting = time.monotonic() - began
            admin.core.audit.flush(60)  # type: ignore[attr-defined]
            on_disk = (tmp_path / "audit.log").read_text(encoding="utf-8")
            assert on_disk.count('"action": "reboot"') == (5 if now == "full" else 10), now
            began = time.monotonic()
            answer = admin.get("/api/v1/audit", params={"device": one, "limit": 100})
            reading = time.monotonic() - began
            assert answer.status_code == 200 and [entry["event"] for entry in answer.json()["entries"]].count("action") == (5 if now == "full" else 10)
            assert acting < 10.0 and reading < activity.CATCH_UP + 10.0, (now, acting, reading)  # (the disk hangs for thirty)
        mode["now"] = "well"
        hold.set()
        caught_up(index)
        assert in_index(tmp_path) == len(admin.core.audit.tail(10**6))  # type: ignore[attr-defined]


def test_reads_of_the_activity_log_are_one_at_a_time_of_each_account_and_three_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # W4b's rule for the history, for the activity log as well: an admin's script that asked again and again had the wall's
    # threads to itself (a search of a long log takes seconds where the index is behind). Each read is held here in its
    # first step, the waiting for what is still being written, which the reading of 4c849f5 took as well.
    hold = threading.Event()
    under_way: list[str] = []
    real = AuditLog.flush

    def held(self: AuditLog, within: float = 5.0) -> None:
        if threading.current_thread() is not threading.main_thread() and getattr(hold, "on", False):
            under_way.append(threading.current_thread().name)
            hold.wait(20)
        real(self, within)

    monkeypatch.setattr(AuditLog, "flush", held)
    with wall(tmp_path) as admin:
        for name in ("ivan", "olga", "petra", "rosa"):
            account(admin, name, "admin")
        second = browser(admin, "admin", password=PASSWORD, port=50071)
        others = [browser(admin, name, port=50080 + number) for number, name in enumerate(("ivan", "olga", "petra", "rosa"))]
        answers: dict[str, Any] = {}

        def ask(name: str, client: TestClient) -> threading.Thread:
            asking = threading.Thread(target=lambda: answers.__setitem__(name, client.get("/api/v1/audit")), daemon=True)
            asking.start()
            return asking

        hold.on = True  # type: ignore[attr-defined]
        first = ask("first", admin)
        wait_until(lambda: len(under_way) == 1, "the first read never began")
        # The same account again, from its second browser, twice: one waits its turn, the other is told to come back.
        same = [ask("same 1", second), ask("same 2", second)]
        wait_until(lambda: "same 1" in answers or "same 2" in answers, "neither of the account's next two reads was answered", timeout=10)
        refused = answers.get("same 1") or answers["same 2"]
        assert (refused.status_code, refused.json()["code"], refused.headers.get("Retry-After")) == (503, "busy", "2")
        assert len(under_way) == 1  # (not the account's next, while its first is under way)
        # Other admins meanwhile: two more are let in (three at once from everybody), and the next is told to come back.
        theirs = [ask("ivan", others[0]), ask("olga", others[1])]
        wait_until(lambda: len(under_way) == 3, "the others' reads did not begin")
        late = ask("petra", others[2])
        late.join(10)
        assert (answers["petra"].status_code, answers["petra"].json()["code"]) == (503, "busy")
        hold.set()
        for asking in (first, *same, *theirs):
            asking.join(30)
        assert sorted(answer.status_code for answer in answers.values()) == [200, 200, 200, 200, 503, 503]
        hold.on = False  # type: ignore[attr-defined]


def test_a_search_of_a_long_log_is_answered_from_the_index_without_reading_the_log(tmp_path: Path) -> None:
    # 30 MB of a busy wall's log, some 190,000 entries over five months (the default size is 100 MB: the hand-back of W4c
    # has those numbers, of this PC). The questions the page asks that reading the text files answers slowest: a word that is
    # nowhere, the oldest page, one machine's alerts on a day long ago. Answered through the wall, they are to take a
    # fraction of what reading the text files takes on the same computer (4c849f5 read them for every one of them).
    end = 1_790_000_000.0
    written_lines(tmp_path, busy_lines(30, end))
    text = AuditLog(tmp_path / "audit.log")
    readings = []
    for _ in range(2):  # (the quicker of two: this PC runs other work beside the tests, and the comparison is of the readers)
        began = time.monotonic()
        by_text = text.tail(201, lambda entry: "no-such-word-anywhere" in " ".join(str(value) for value in entry.values()).casefold())
        readings.append(time.monotonic() - began)
        assert by_text == []
    reading = min(readings)
    with wall(tmp_path) as admin:
        index: activity.Index = admin.core.activity  # type: ignore[attr-defined]
        caught_up(index, within=300)
        machine, ident = BUSY_MACHINES[37]
        oldest = min(float(entry["time"]) for entry in AuditLog(tmp_path / "audit.log.9").tail(10**6) if entry["event"] != "setup")
        questions = {
            "a word that is nowhere": {"q": "no-such-word-anywhere"},
            "the oldest page": {"before": oldest + 3600},
            "a machine's alerts on one day": {"device": ident, "kind": "alert", "since": end - 100 * 86400, "until": end - 99 * 86400},
            "one account, a week long ago": {"user": "operator2", "since": end - 120 * 86400, "until": end - 113 * 86400},
        }
        took: dict[str, float] = {}
        for name, asked in questions.items():
            for _ in range(3):  # (the quickest of three, as above)
                began = time.monotonic()
                answer = admin.get("/api/v1/audit", params={**asked, "limit": 200})
                this = time.monotonic() - began
                took[name] = min(took.get(name, float("inf")), this)
                time.sleep(this)  # (an account's next read waits as long as its last took: not counted here)
            assert answer.status_code == 200, (name, answer.text)
            if name == "a machine's alerts on one day":
                assert answer.json()["entries"] and {entry["device"] for entry in answer.json()["entries"]} == {machine}
        print(f"reading the text files {reading:.2f} s; through the wall {', '.join(f'{name} {seconds * 1000:.0f} ms' for name, seconds in took.items())}")
        assert max(took.values()) < reading / 4, (reading, took)


# --- the wall --------------------------------------------------------------------------------------------------------


def test_the_files_of_0_1_are_read_in_at_the_first_start_and_found_by_machine_account_kind_and_time(tmp_path: Path, fake: FakeKvm) -> None:
    # A wall that ran 0.1.x has ten files of the old shape (a machine by its name only). At the first start of this version
    # they are read in once, and from then on the page finds what was done to a machine (by its name, for what was written
    # before entries gave its id), by an account, of a kind, in a window of time: the whole log, from the first day.
    with wall(tmp_path) as admin:
        one = add(admin, fake.url, name="rack3-node07")
    for tail in ("", "-wal", "-shm"):
        (tmp_path / (activity.FILE + tail)).unlink(missing_ok=True)
    start = 1_760_000_000.0
    old = old_entries(start, ["rack3-node07", "rack1-node02", "rack2-node11"], 3000)
    now = [json.loads(line) for line in (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()]
    written(tmp_path, old, 10)
    with (tmp_path / "audit.log").open("a", encoding="utf-8") as file:
        file.writelines(json.dumps(entry) + "\n" for entry in now)  # (what this version wrote at the start above, after them)
    with wall(tmp_path) as admin:
        index: activity.Index = admin.core.activity  # type: ignore[attr-defined]
        caught_up(index)

        def asked(**params: Any) -> list[dict[str, Any]]:
            reply = admin.get("/api/v1/audit", params={"limit": 500, **params})
            assert reply.status_code == 200, reply.text
            return list(reply.json()["entries"])

        mine = asked(device=one)
        expected_old = [entry for entry in reversed(old) if entry.get("device") == "rack3-node07"]
        assert len(expected_old) > 500 and len(mine) == 500
        assert (mine[0]["event"], mine[0]["device_id"]) == ("device_added", one)  # (written with its id by this version)
        assert mine[1:] == expected_old[:499]  # (and before it, what 0.1.x wrote of it, by its name)
        assert {entry["user"] for entry in asked(user="OLGA")} == {"olga"} and len(asked(user="olga", kind="signin")) == 500
        window = asked(since=start + 600 * 60, until=start + 700 * 60)
        assert [entry["time"] for entry in window] == [start + minute * 60 for minute in range(700, 599, -1)]
        assert asked(device=one, kind="alert", since=start, until=start + 50 * 60) == [
            entry for entry in reversed(old[:51]) if entry["event"] == "alert" and entry["device"] == "rack3-node07"
        ]
        assert in_index(tmp_path) == len(AuditLog(tmp_path / "audit.log").tail(10**6)) > len(old)
        assert admin.get("/api/v1/audit", params={"since": 5, "until": 4}).status_code == 422
        assert admin.get("/api/v1/audit", params={"since": -1}).status_code == 422 and admin.get("/api/v1/audit", params={"until": "nan"}).status_code == 422


def test_what_is_done_to_a_machine_is_found_by_its_id_through_a_rename_and_downloaded_the_same(tmp_path: Path, fake: FakeKvm) -> None:
    other = FakeKvm(FakeState()).start()
    try:
        with wall(tmp_path) as admin:
            one, two = add(admin, fake.url, name="rack-1"), add(admin, other.url, name="rack-2")
            account(admin, "olga", "operator")
            olga = browser(admin, "olga")
            assert olga.post(f"/api/v1/devices/{one}/actions", json={"action": "reboot"}).status_code == 200
            renamed = admin.put(f"/api/v1/devices/{one}", json={"name": "rack-1-renamed", "url": fake.url, "username": "admin", "password": ""})
            assert renamed.status_code == 200, renamed.text
            assert olga.post(f"/api/v1/devices/{one}/actions", json={"action": "jiggler_on"}).status_code == 200
            assert admin.post(f"/api/v1/devices/{two}/actions", json={"action": "reboot"}).status_code == 200
            entries = admin.get("/api/v1/audit", params={"device": one}).json()["entries"]
            assert [(entry["event"], entry.get("action"), entry["device"]) for entry in entries] == [
                ("action", "jiggler_on", "rack-1-renamed"), ("device_changed", None, "rack-1-renamed"), ("action", "reboot", "rack-1"), ("device_added", None, "rack-1"),
            ]  # fmt: skip
            assert all(entry["device_id"] == one for entry in entries)
            table = admin.get("/api/v1/audit/export", params={"format": "csv", "device": one, "user": "olga"})
            rows = list(csv.reader(io.StringIO(table.text)))
            assert rows[0][:6] == ["time", "event", "user", "ip", "device", "action"] and [row[5] for row in rows[1:]] == ["jiggler_on", "reboot"]
            lines = admin.get("/api/v1/audit/export", params={"format": "jsonl", "device": two}).text.splitlines()
            assert [json.loads(line)["event"] for line in lines] == ["action", "device_added"]
            assert admin.get("/api/v1/audit/export", params={"since": 5, "until": 4}).status_code == 422
            assert browser(admin, "olga", port=50002).get("/api/v1/audit", params={"device": one}).status_code == 403
    finally:
        other.stop()


def test_a_download_of_a_long_log_is_made_a_page_at_a_time_and_sent_whole(tmp_path: Path) -> None:
    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3 * activity.PAGE + 17), 3)
    with wall(tmp_path) as admin:
        # (The sign-in's note that opens the saved passwords at the next start is made after it, in the background: a line of
        # the log written while the download is made is not in it, as the guide says. On a loaded runner it came then.)
        wait_until(lambda: any(entry["event"] == "unlock_at_start_on" for entry in admin.core.audit.tail(10)), "the note of the sign-in was not written", timeout=30)  # type: ignore[attr-defined]
        caught_up(admin.core.activity)  # type: ignore[attr-defined]
        download = admin.get("/api/v1/audit/export", params={"format": "csv"})
        assert int(download.headers["content-length"]) == len(download.content)  # (made whole, then sent with its length)
        rows = list(csv.reader(io.StringIO(download.text)))
        assert rows[0][0] == "time" and sum(1 for row in rows if row[0] == "time") == 1
        # All of it but the download's own entry (written after it was read), each once and in the log's own order, the order of
        # its files, newest first: no page split, left out, given twice or turned round. (Not in the order of the times the
        # entries say, which the log does not promise: two threads, a clock set back. Asked so, a seal of 0.4.0 written while
        # the writer read the log at its first start broke it on a slow runner: see test_activity_chain_written.)
        newest, *log = admin.core.audit.tail(10**6)  # type: ignore[attr-defined]
        assert newest["event"] == "activity_exported"
        said = [(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(entry["time"])), entry["event"]) for entry in log]
        assert [(row[0], row[1]) for row in rows[1:]] == said and len(said) > 3 * activity.PAGE + 17


class Download:
    """A wall on a real connection, whose log is read for a download a page of fifty at a time, `takes` seconds a page: a page
    can only leave a connection there is (the test client has none, and what asked for a page that left never saw one leave)."""

    PAGES = 60

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.read = 0  # pages of the log, over all downloads
        self.closed = 0  # files of downloads let go of
        self.takes = 0.05
        self.at_the_end: Callable[[], None] = lambda: None  # done when there is no further page, before that is said
        written(folder, old_entries(1_760_000_000.0, ["rack-1"], 50 * self.PAGES), 3)
        monkeypatch.setattr(activity, "PAGE", 50)
        page, close = activity.Pager.next, activity.Spool.close

        def next_page(pager: activity.Pager) -> list[dict[str, Any]] | None:
            time.sleep(self.takes)
            entries = page(pager)
            if entries is None:
                self.at_the_end()
            else:
                self.read += 1
            return entries

        def closing(spool: activity.Spool) -> None:
            close(spool)
            self.closed += 1

        monkeypatch.setattr(activity.Pager, "next", next_page)
        monkeypatch.setattr(activity.Spool, "close", closing)

    @staticmethod
    def asked(live: Any, admin: httpx.Client) -> socket.socket:
        """The download asked for on a connection of its own, which the caller may close."""
        page = socket.create_connection(("127.0.0.1", live.port), timeout=30)
        cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in admin.cookies.jar)
        lines = ("GET /api/v1/audit/export HTTP/1.1", f"Host: 127.0.0.1:{live.port}", "X-QKVM: 1", f"Cookie: {cookies}", "", "")
        page.sendall("\r\n".join(lines).encode())
        return page

    @staticmethod
    def taken_away(admin: httpx.Client) -> int:
        """How often the log says that somebody took it away."""
        return sum(entry["event"] == "activity_exported" for entry in admin.get("/api/v1/audit").json()["entries"])


def test_a_download_nobody_waits_for_is_made_no_further(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # It was made to its end, a file as large as the log for nobody, with the account's place taken all that time; and the log
    # then said that it had been taken away. (The question whether the page is still there was asked in a way that never says
    # no behind the guard: see server.page_gone.)
    from tests.test_hardening import KEPT_AS_THE_PROGRAM, LiveWall

    made = Download(tmp_path, monkeypatch)
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=60) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        page = made.asked(live, admin)
        wait_until(lambda: made.read >= 5, "the download never began")
        page.close()
        left_at = made.read
        wait_until(lambda: made.closed == 1, "its file was never let go of", 30)
        assert made.read <= left_at + 5 < made.PAGES, f"{made.read} pages read, and it was left at {left_at}"
        assert made.taken_away(admin) == 0
        made.takes = 0
        assert admin.get("/api/v1/audit/export").status_code == 200  # (its place was given back)
        assert made.taken_away(admin) == 1


def test_a_download_left_as_its_last_page_is_read_is_not_written_down_as_taken_away(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.test_hardening import KEPT_AS_THE_PROGRAM, LiveWall

    made = Download(tmp_path, monkeypatch)
    made.takes = 0
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=60) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        asked: list[socket.socket] = []

        def leave() -> None:
            wait_until(lambda: bool(asked), "nobody asked")
            asked[0].close()
            time.sleep(1.0)  # (the wall has time to see it, as it has for a page of a long log)

        made.at_the_end = leave
        asked.append(made.asked(live, admin))
        wait_until(lambda: made.closed == 1, "its file was never let go of", 30)
        assert made.read >= made.PAGES and made.taken_away(admin) == 0


def test_a_download_that_is_waited_for_comes_whole_and_so_does_what_is_asked_after_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Whoever watches for the page to leave reads from its connection: nothing of what the page sends there later may go to it.
    from tests.test_hardening import KEPT_AS_THE_PROGRAM, LiveWall

    made = Download(tmp_path, monkeypatch)
    made.takes = 0.02
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=60, limits=httpx.Limits(max_connections=1)) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        came_by = set()
        for again in range(3):
            download = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
            assert download.status_code == 200 and int(download.headers["content-length"]) == len(download.content)
            assert len(download.text.splitlines()) >= 50 * made.PAGES
            came_by.add(download.extensions["network_stream"].get_extra_info("client_addr"))
            assert admin.put("/api/v1/alerts", json={"enabled": bool(again % 2)}).status_code == 200  # (a request with a body)
        assert len(came_by) == 1  # (all of it on one connection)
        assert made.taken_away(admin) == 3


def test_what_an_admin_wants_after_an_incident_is_written_down(tmp_path: Path, fake: FakeKvm) -> None:
    # Who looked at a machine's screen and for how long, who took the activity log away and what of it, and a server's console
    # that could not be opened: none of it was in the log. Each entry about a machine gives its id beside its name.
    from tests.test_live import Viewer, Wall

    with Wall(tmp_path) as running:
        admin = running.browser()
        one = running.add(admin, fake.url, name="rack-1")
        viewer = Viewer(running, one, running.ticket(admin, one))
        viewer.word("state")
        time.sleep(1.1)
        viewer.close()
        assert admin.post(f"/api/v1/devices/{one}/console", json={}).status_code == 404  # (a KVM has none: nothing tried, nothing written)
        assert admin.get("/api/v1/audit/export", params={"format": "jsonl", "kind": "action"}).status_code == 200
        wait_until(lambda: any(entry["event"] == "live_closed" for entry in running.core.audit.tail(20)), "the end of the live view was not written down")
        entries = {entry["event"]: entry for entry in running.core.audit.tail(50)}
        opened = {name: value for name, value in entries["live_opened"].items() if name != "chain"}  # (its place in the chain: 0.4.0)
        assert opened | {"time": 0} == {"time": 0, "event": "live_opened", "ip": "127.0.0.1", "user": "admin", "device": "rack-1", "device_id": one}
        closed = entries["live_closed"]
        assert (closed["user"], closed["device_id"], closed["why"]) == ("admin", one, "closed") and 1 <= closed["seconds"] <= 5
        assert (entries["activity_exported"]["format"], entries["activity_exported"]["asked"]) == ("jsonl", {"kind": "action"})
        assert entries["device_added"]["device_id"] == one and "console_failed" not in entries
        kinds = {entry["event"] for entry in admin.get("/api/v1/audit", params={"kind": "action"}).json()["entries"]}
        assert {"live_opened", "live_closed"} <= kinds


def test_what_is_done_from_the_command_line_is_in_the_activity_log(tmp_path: Path) -> None:
    # An account's second step switched off, every account and saved password erased: from the command line where qKVM runs,
    # said in qkvm.log only, and not where whoever looks into what happened looks.
    with wall(tmp_path) as admin:
        account(admin, "olga", "operator")
    assert cli.main(["--data-dir", str(tmp_path), "--disable-2fa", "olga"]) == 0
    assert cli.main(["--data-dir", str(tmp_path), "--reset-password"]) == 0
    newest = AuditLog(tmp_path / "audit.log").tail(2)
    assert [(entry["event"], entry.get("account")) for entry in newest] == [("accounts_reset", None), ("totp_disabled", "olga")]
    assert all("command line" in entry["note"] for entry in newest)


def test_a_script_opening_live_views_in_a_loop_cannot_push_the_log_out(tmp_path: Path, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    # Two entries a live view: a script that opened and closed lines in a loop wrote them as fast as it could, and the log is
    # of a size. An account's live views write so many an hour; the rest is counted, and the next entry says how many.
    from qkvm import live
    from tests.test_live import Viewer, Wall

    monkeypatch.setattr(live, "LIVE_SAID_AN_HOUR", 6)
    with Wall(tmp_path) as running:
        admin = running.browser()
        one = running.add(admin, fake.url, name="rack-1")
        for _ in range(10):
            viewer = Viewer(running, one, running.ticket(admin, one))
            viewer.word("state")
            viewer.close()
            time.sleep(0.1)
        time.sleep(0.5)
        running.core.audit.flush(60)
        said = [entry for entry in running.core.audit.tail(100) if entry["event"].startswith("live_")]
        assert len(said) == 6, said
        monkeypatch.setattr(live, "LIVE_SAID_AN_HOUR", 3600)  # (an allowance that comes back within a second)
        time.sleep(1.1)
        viewer = Viewer(running, one, running.ticket(admin, one))
        viewer.word("state")
        viewer.close()
        wait_until(lambda: any(entry.get("unsaid") for entry in running.core.audit.tail(5)), "the entries left out were not said")
        assert next(entry for entry in running.core.audit.tail(5) if entry.get("unsaid"))["unsaid"] == 14


def test_a_script_asking_for_a_servers_console_in_a_loop_cannot_push_the_log_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # An operator's script asking for a server's console in a loop wrote an entry a request, 251 a second against a stand-in
    # that answers at once (the reviewer of 0.2.0), and the log is of a size. A console opened, and one not had, each write so
    # many an hour of one account, as its live views do; the rest is counted, and the next entry of that account says how
    # many. And the opening of a server's console that no entry of the hour named is written all the same: spent on one
    # server, the allowance hid the opening of another (the reviewer of FX-C).
    from qkvm import redfish
    from tests import fake_redfish
    from tests.fake_redfish import FakeBmc

    monkeypatch.setattr(redfish, "HICCUP", 0)
    monkeypatch.setattr(activity, "CONSOLE_SAID_AN_HOUR", 3)
    spare, payroll = FakeBmc().start(), FakeBmc().start()
    try:
        with wall(tmp_path) as admin:
            one, other = add(admin, spare.url, name="spare server"), add(admin, payroll.url, name="payroll server")
            account(admin, "olga", "operator")
            olga = browser(admin, "olga", port=50002)
            monkeypatch.setattr(fake_redfish, "WAY_IN", "javascript:alert(1)?abc")  # (a way in the wall refuses: 502, not had)
            assert {olga.post(f"/api/v1/devices/{one}/console").status_code for _ in range(6)} == {502}
            assert olga.post(f"/api/v1/devices/{other}/console").status_code == 502  # (not had: nobody got in, nothing named)
            monkeypatch.setattr(fake_redfish, "WAY_IN", fake_redfish.UNSET)
            assert {olga.post(f"/api/v1/devices/{one}/console").status_code for _ in range(5)} == {200}
            assert olga.post(f"/api/v1/devices/{other}/console").status_code == 200
            assert admin.post(f"/api/v1/devices/{one}/console").status_code == 200  # (another account's allowance is its own)

            def written() -> list[tuple[str, str, str, int]]:
                admin.core.audit.flush(60)  # type: ignore[attr-defined]
                return [
                    (entry["user"], entry["event"], entry["device"], entry.get("unsaid", 0))
                    for entry in admin.core.audit.tail(1000)  # type: ignore[attr-defined]
                    if entry["event"].startswith("console_")
                ]

            assert written() == [
                ("admin", "console_opened", "spare server", 0),
                ("olga", "console_opened", "payroll server", 2),  # (written though the allowance was spent; two left out before it)
                *[("olga", "console_opened", "spare server", 0)] * 3,  # (the failures before took none of these)
                *[("olga", "console_failed", "spare server", 0)] * 3,
            ], written()
            monkeypatch.setattr(activity, "CONSOLE_SAID_AN_HOUR", 3600)  # (an allowance that comes back within a second)
            time.sleep(1.1)
            monkeypatch.setattr(fake_redfish, "WAY_IN", "javascript:alert(1)?abc")
            assert olga.post(f"/api/v1/devices/{one}/console").status_code == 502
            assert written()[0] == ("olga", "console_failed", "spare server", 4)  # (four not had were left out)
    finally:
        spare.stop()
        payroll.stop()


def test_what_an_allowance_left_out_is_said_when_the_listeners_end_and_their_reopening_starts_nothing_afresh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Register row 22 of 0.2.1 (fx-c Open): the count of entries left out lived in memory only, in what the listeners make
    # (the routes, the live lines), and waited there for the account's next entry: lost at a restart, and at a reopening of
    # the listeners (a change of the network settings), which also gave every account its whole allowance again. Now the
    # allowances are the program's, and what no later entry has said yet is said in an entry of its own when the listeners
    # end, whatever ends them (after a power cut it is lost all the same).
    from qkvm import redfish
    from qkvm.core import Core
    from qkvm.server import create_app
    from tests.fake_redfish import FakeBmc
    from tests.test_wall import CSRF

    monkeypatch.setattr(redfish, "HICCUP", 0)
    monkeypatch.setattr(activity, "CONSOLE_SAID_AN_HOUR", 3)
    spare = FakeBmc().start()
    core = Core(tmp_path)
    core.unlock_at_start()

    def written() -> list[tuple[str, str, int]]:
        core.audit.flush(60)
        return [(entry.get("user", ""), entry["event"], entry.get("unsaid", 0)) for entry in core.audit.tail(1000) if entry["event"].startswith(("console_", "activity_left_out"))]

    try:
        with TestClient(create_app(core), headers=CSRF, client=("127.0.0.1", 50000)) as admin:
            assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
            one = add(admin, spare.url, name="spare server")
            olga_id = account(admin, "olga", "operator")
            olga = browser(admin, "olga", port=50002)
            assert {olga.post(f"/api/v1/devices/{one}/console").status_code for _ in range(5)} == {200}
            assert written() == [("olga", "console_opened", 0)] * 3  # (two left out)
            core.live_said[olga_id] = (0.0, time.monotonic(), 4)  # (and four of her live views, as the lines count them)
        # The listeners ended (the network settings changed, or qKVM stops): what was left out is said.
        core.audit.flush(60)
        said = [entry for entry in core.audit.tail(1000) if entry["event"] == "activity_left_out"]
        assert sorted((entry["user"], entry["of"], entry["unsaid"]) for entry in said) == [("olga", "console_opened", 2), ("olga", "live", 4)], said
        with TestClient(create_app(core), headers=CSRF, client=("127.0.0.1", 50000)) as admin:  # opened again, the program the same
            assert admin.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200
            olga = browser(admin, "olga", port=50002)
            assert olga.post(f"/api/v1/devices/{one}/console").status_code == 200
            # (Her allowance was spent before, and still is: left out and counted, not written as if nothing had been.)
            assert written().count(("olga", "console_opened", 0)) == 3, written()
    finally:
        spare.stop()


def test_an_allowance_writes_each_machine_once_an_hour_whatever_is_left_of_it(monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = activity.Allowance(lambda: 2)
    assert [allowed.take("olga", "a") for _ in range(4)] == [0, 0, None, None]
    assert allowed.take("olga", "b") == 2  # (a machine not named this hour: written, with the count of what was left out)
    assert allowed.take("olga", "b") is None and allowed.take("ivan", "a") == 0  # (each account its own)
    monkeypatch.setattr(activity, "NAMED_AGAIN_AFTER", 0.0)  # (an hour on: named again)
    assert allowed.take("olga", "a") == 1 and allowed.take("olga", "a") == 0
    # Entries that name nothing (a console not had: nobody got in) have the allowance alone, however many machines there are.
    failures = activity.Allowance(lambda: 1)
    assert [failures.take("olga") for _ in range(3)] == [0, None, None]


def test_the_settings_file_says_how_large_the_activity_log_grows(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        assert admin.core.audit.max_bytes == 5_000_000  # type: ignore[attr-defined]  # (50 MB in ten files, as it comes: the owner's decision for 0.2.0)
    assert store.ServerSettings().activity_mb == store.DEFAULT_ACTIVITY_MB == 50
    for said, each in ((20, 2_000_000), (0, 5_000_000), (-5, 5_000_000), (3, 1_000_000), (10**9, 10_000_000_000), ("50", 5_000_000), (True, 5_000_000), (12.5, 5_000_000), (None, 5_000_000), (100, 10_000_000)):
        saved = json.loads(settings_text(tmp_path / "qkvm.json", encoding="utf-8"))
        saved["server"]["activity_mb"] = said
        write_settings_text(tmp_path / "qkvm.json", json.dumps(saved), encoding="utf-8")
        # (A value the settings do not take, a text, a yes or a fraction, makes the wall start from their second copy, which
        # said the default here as it was made at the setup. Since 0.4.0 it is renewed at each start and stop, where the place
        # of the activity log's chain is kept: it is made to say the default again, as it did.)
        write_settings_text(tmp_path / "qkvm.bak", json.dumps({**saved, "server": {**saved["server"], "activity_mb": 50}}), encoding="utf-8")
        with wall(tmp_path) as admin:
            assert admin.core.audit.max_bytes == each, said  # type: ignore[attr-defined]
    # A wall that says 100 already (a candidate of 0.2.0 wrote what was then its default) keeps it, and writes it back.
    assert json.loads(settings_text(tmp_path / "qkvm.json", encoding="utf-8"))["server"]["activity_mb"] == 100
    # A file of 0.1.x has no such field: it is the default from now on.
    saved = json.loads(settings_text(tmp_path / "qkvm.json", encoding="utf-8"))
    del saved["server"]["activity_mb"]
    write_settings_text(tmp_path / "qkvm.json", json.dumps(saved), encoding="utf-8")
    with wall(tmp_path) as admin:
        assert admin.core.audit.max_bytes == 5_000_000  # type: ignore[attr-defined]
    assert store.activity_file_bytes(100) == 10_000_000 and store.activity_file_bytes(50) == 5_000_000


def test_qkvm_status_says_how_large_the_activity_log_and_its_index_are(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "audit.log").write_bytes(b"x" * 1_500_000)
    (tmp_path / "audit.log.1").write_bytes(b"x" * 2_000_000)
    assert cli.main(["status", "--data-dir", str(tmp_path)]) == 3
    assert "the activity log takes 3.5 MB in 2 files (audit.log)" in capsys.readouterr().out
    (tmp_path / activity.FILE).write_bytes(b"x" * 8_000_000)
    assert cli.main(["status", "--data-dir", str(tmp_path)]) == 3
    assert "the activity log takes 3.5 MB in 2 files (audit.log), and its index 8.0 MB (audit.sqlite)" in capsys.readouterr().out
    assert sorted(path.name for path in tmp_path.iterdir()) == ["audit.log", "audit.log.1", "audit.sqlite"]  # (it only looks)


if sys.platform == "win32":

    def test_a_reader_of_the_text_files_does_not_keep_them_from_being_moved_on(tmp_path: Path) -> None:
        # On Windows a file that is open cannot be renamed or removed, unless it was opened saying it may be. The index reads
        # the text files all the time; opened the usual way, the writer could not move the full file on in that moment.
        text = AuditLog(tmp_path / "audit.log", max_bytes=200)
        for number in range(10):
            (tmp_path / ("audit.log" if number == 0 else f"audit.log.{number}")).write_text(json.dumps({"time": 1.0 + number, "event": "x", "ip": ""}) + "\n" * 300, encoding="utf-8")
        with store.open_shared(tmp_path / "audit.log") as newest, store.open_shared(tmp_path / "audit.log.9") as oldest:
            text.write("login", "", user="olga")
            text.flush(60)
            assert newest.read(1) == b"{" and oldest.read(1) == b"{"
        assert json.loads(settings_text(tmp_path / "audit.log", encoding="utf-8"))["user"] == "olga"
        assert json.loads((tmp_path / "audit.log.1").read_text(encoding="utf-8").splitlines()[0])["time"] == 1.0

    def test_a_data_folder_on_a_share_is_read_through_its_index_and_its_history(tmp_path: Path) -> None:
        # A path on a share is file://server/share/... to Python, which SQLite refuses ("invalid uri authority"): every read
        # of the index went to the text files, and every read of the history failed, for as long as qKVM ran (the first
        # reviewer of W4c). This computer's own administrative share stands in for a file server.
        from qkvm import history

        share = Path("\\\\localhost\\" + tmp_path.drive[0] + "$" + str(tmp_path)[2:])
        if not share.exists():
            pytest.skip("no administrative share on this computer")
        text = AuditLog(share / "audit.log")
        index = activity.Index(share / activity.FILE, text)
        text.write("login", "", user="olga")
        text.flush(60)
        index.start()
        try:
            caught_up(index)
            assert index.read(activity.Asked(), 10).by == "index"
        finally:
            index.stop()
        kept = history.History(share / history.FILE)
        kept.observe("dev", {"state": "online", "error": None, "last_seen_ago": 0})
        kept.flush(60)
        try:
            assert kept.read("dev", "states", 0, 1e11)["rows"][0]["state"] == "online"
        finally:
            kept.stop()


@pytest.mark.parametrize("revocation", ["signed_out", "role"])
def test_export_stops_streaming_when_authority_is_revoked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, revocation: str) -> None:
    from qkvm.server import Handed

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 2000), 2)
    real_init = Handed.__init__
    delivered: list[bytes] = []
    with wall(tmp_path) as admin:
        core = admin.core  # type: ignore[attr-defined]
        caught_up(core.activity)

        def intercepted(self: Handed, content: Any, done: Any, **how: Any) -> None:
            async def stream() -> Any:
                async for chunk in content:
                    delivered.append(chunk)
                    yield chunk
                    if len(delivered) == 1:
                        user = core.store.users[0]
                        if revocation == "signed_out":
                            core.sessions.drop_user(user.id)
                        else:
                            user.role = "viewer"
            real_init(self, stream(), done, **how)

        monkeypatch.setattr(Handed, "__init__", intercepted)
        reply = admin.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert int(reply.headers["content-length"]) > 1 << 16
        assert len(delivered) == 1, "export delivered more sensitive data after revocation"
        assert len(reply.content) < int(reply.headers["content-length"])


@pytest.mark.parametrize("revocation", ["signed_out", "role"])
def test_no_piece_of_a_download_goes_out_once_the_right_to_it_is_lost(tmp_path: Path, revocation: str) -> None:
    # (L-W1 of the review of 850745e: each piece was asked for before it was made, but the guard's middleware takes the
    # next piece while the one before is still going out, so a piece made and asked for before the right was lost went
    # out after it all the same. The test above counts the pieces made; this one, what reaches the connection.)
    import asyncio

    from fastapi.testclient import TestClient

    from tests.test_wall import CSRF

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3000), 2)
    with wall(tmp_path) as admin:
        core = admin.core  # type: ignore[attr-defined]
        caught_up(core.activity)
        out: list[bytes] = []
        after: list[bytes] = []

        async def slow_connection(scope: Any, receive: Any, send: Any) -> None:
            async def taking_its_time(message: Any) -> None:
                if message["type"] == "http.response.body" and message.get("body"):
                    if out:
                        after.append(message["body"])
                    else:
                        out.append(message["body"])
                        await send(message)
                        await asyncio.sleep(0.5)  # (the first piece takes its time to go; the next is made meanwhile)
                        user = core.store.users[0]
                        if revocation == "signed_out":
                            core.sessions.drop_user(user.id)
                        else:
                            user.role = "viewer"
                        return
                await send(message)

            await admin.app(scope, receive, taking_its_time)

        browser = TestClient(slow_connection, headers=CSRF, client=("127.0.0.1", 50000))
        browser.portal = admin.portal  # type: ignore[attr-defined]
        browser.cookies = admin.cookies
        reply = browser.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert int(reply.headers["content-length"]) > 3 << 16
        assert out, "nothing went out at all"
        assert not after, f"{sum(map(len, after))} bytes of the activity log went out after the right to them was lost"


def test_no_piece_of_a_download_is_written_once_the_right_is_lost_while_the_connection_waits(tmp_path: Path) -> None:
    # (The delta review of cccf01a: the web server waits for a slow receiver before it writes a piece, and the piece was
    # asked for before that wait. The right lost during it, the piece was written all the same. This connection waits as
    # uvicorn's does, before it writes; the test above waits after.)
    import asyncio

    from fastapi.testclient import TestClient

    from tests.test_wall import CSRF

    written(tmp_path, old_entries(1_760_000_000.0, ["rack-1"], 3000), 2)
    with wall(tmp_path) as admin:
        core = admin.core  # type: ignore[attr-defined]
        caught_up(core.activity)
        out: list[bytes] = []
        after: list[bytes] = []
        lost = False

        async def slow_receiver(scope: Any, receive: Any, send: Any) -> None:
            async def waits_then_writes(message: Any) -> None:
                nonlocal lost
                if message["type"] == "http.response.body" and out and not lost:
                    await asyncio.sleep(0.5)  # (the receiver takes its time: the server waits before it writes)
                    core.sessions.drop_user(core.store.users[0].id)
                    lost = True
                if message["type"] == "http.response.body" and message.get("body"):
                    (after if lost else out).append(message["body"])
                await send(message)

            await admin.app(scope, receive, waits_then_writes)

        browser = TestClient(slow_receiver, headers=CSRF, client=("127.0.0.1", 50000))
        browser.portal = admin.portal  # type: ignore[attr-defined]
        browser.cookies = admin.cookies
        reply = browser.get("/api/v1/audit/export", params={"format": "jsonl"})
        assert int(reply.headers["content-length"]) > 3 << 16
        assert out, "nothing went out at all"
        assert not after, f"{sum(map(len, after))} bytes of the activity log were written after the right to them was lost"


def test_an_answer_that_may_be_cut_off_says_its_length() -> None:
    # (The delta review of 1f7c5f3: cut off, an answer with no length ends as a whole one does, and its reader takes
    # the part for the whole. Only one with a length is made so: cut off, it is shorter than it says.)
    from qkvm.server import Handed

    async def pieces() -> Any:
        yield b"x"

    let_go: list[bool] = []
    with pytest.raises(ValueError):
        Handed(pieces(), lambda: let_go.append(True), sent_while=lambda: True, media_type="text/plain")
    assert let_go == [True]  # (refused, it lets go of what it was made from, as an answer never sent does)
    Handed(pieces(), lambda: None, sent_while=lambda: True, media_type="text/plain", headers={"Content-Length": "1"})


@pytest.mark.parametrize("ended", ["by SentOnlyWhile, a piece refused", "where it was made, its end asked", "by a fault, the right held"])
def test_the_servers_error_at_an_answer_cut_off_on_purpose_carries_the_note_the_log_goes_by(ended: str) -> None:
    # (The last review, of f1660f2: only a made-up error carried the note in the tests, and leaving out the note, or the
    # question at the answer's end, passed them all. Here a stand-in for the web server refuses an end shorter than the
    # length said, as h11 does, and the note is looked for on what it raised.)
    import asyncio

    import h11

    from qkvm.server import SentOnlyWhile

    async def run() -> BaseException:
        held = [True]

        async def answer(scope: Any, receive: Any, send: Any) -> None:
            scope[SentOnlyWhile.KEY] = lambda: held[0]
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"12")]})
            await send({"type": "http.response.body", "body": b"abcd", "more_body": True})
            if ended != "by a fault, the right held":
                held[0] = False
            if ended == "by SentOnlyWhile, a piece refused":
                await send({"type": "http.response.body", "body": b"efgh", "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})  # (ended: short of its length)

        written = [0]

        async def server(message: Any) -> None:
            if message["type"] == "http.response.body":
                written[0] += len(message.get("body", b""))
                if not message.get("more_body") and written[0] < 12:
                    raise h11.LocalProtocolError("Too little data for declared Content-Length")

        async def nothing() -> Any:
            return {"type": "http.disconnect"}

        try:
            await SentOnlyWhile(answer)({"type": "http", "method": "GET", "path": "/"}, nothing, server)
        except h11.LocalProtocolError as raised:
            assert written[0] == 4, written
            return raised
        raise AssertionError("the stand-in server took a short answer")

    raised = asyncio.run(run())
    noted = SentOnlyWhile.CUT_OFF in getattr(raised, "__notes__", ())
    assert noted == (ended != "by a fault, the right held"), (ended, getattr(raised, "__notes__", ()))
