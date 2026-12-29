"""Who is kept signed in over a restart is written down by a thread of its own, started at the first change. Where the computer
had no thread left for it, once, the wall took it for started: nothing was written any more until a restart, a second "sign
out everywhere" was answered as done, and the restart then let that browser in.

Now a writer is one once it runs: a sign-out it was not there for is said not to be done, and is written as soon as there is one.
"""

from __future__ import annotations

import errno
import json
import logging
import queue
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from qkvm import kvm, oidc, security, server, update, vault
from qkvm.core import auth_mark
from qkvm.security import COOKIE, NO_THREAD, Sessions
from qkvm.store import OidcSettings, UserRecord
from tests.no_threads import HOW, NoThreads, one_left
from tests.test_totp import switch_on
from tests.test_unlock import fits, kept_sign_in, let_in
from tests.test_users import OTHER, account, visitor
from tests.test_wall import CSRF, PASSWORD, wait_until, wall

WRITER = "kept-sign-ins"


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


def named_in(path: Path) -> set[str]:
    """The accounts the file would let in after a restart."""
    return {str(said[1]) for said in json.loads(path.read_text(encoding="ascii")).values()}


def refuse(*_: Any) -> int:
    raise OSError(errno.ENOSPC, "No space left on device")


def after_a_restart(path: Path, *names: str) -> Sessions:
    """A browser of each of these kept signed in by a run before, and taken up by this one, which has had nothing to write yet."""
    before = Sessions(path)
    for name in names:
        before.create("", True, name, mark="m")
    assert before.close() is None and named_in(path) == set(names)
    kept = Sessions(path)
    kept.load(lambda user, mark: True)
    assert len(kept) == len(names) and kept._writer is None
    return kept


@pytest.mark.parametrize("how", HOW)
def test_a_sign_out_that_found_no_thread_is_not_done_and_the_next_press_does_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str) -> None:
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    NoThreads(monkeypatch, WRITER, times=1, how=how)
    assert kept.drop_user("olga") == 1 and not kept.any_kept("olga")  # out here at once, whatever comes of the file
    assert kept.stale and kept.settled(300) == NO_THREAD  # (at once: there is nobody to wait for)
    assert named_in(path) == {"olga", "victor"}
    assert kept.drop_user("olga") == 0  # pressed again, with nobody left to sign out: it is written all the same
    assert kept.settled(300) is None and not kept.stale
    assert named_in(path) == {"victor"}
    assert kept.close() is None


def test_while_there_is_no_thread_nothing_heaps_up_and_the_last_word_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    written: list[str] = []
    write = kept._write
    monkeypatch.setattr(kept, "_write", lambda text: (written.append(text), write(text)))
    none = NoThreads(monkeypatch, WRITER)
    for each in range(40):
        cookie = kept.create("", True, f"guest {each}", mark="m")
        if each < 39:
            kept.drop(cookie)
    kept.drop_user("olga")
    assert none.refused >= 40 and kept._waiting.unfinished_tasks == 0  # tried at each change, and nothing laid by for later
    assert kept.settled(300) == NO_THREAD and named_in(path) == {"olga", "victor"}
    none.over()
    kept.prune()  # (housekeeping comes by)
    assert kept.settled(300) is None and named_in(path) == {"victor", "guest 39"}
    assert len(written) == 1
    assert kept.close() is None


def test_a_wall_that_ends_tries_once_more_and_says_so_where_it_did_not_get_there(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    none = NoThreads(monkeypatch, WRITER)
    kept.drop_user("olga")
    assert kept.close() == NO_THREAD  # (and does not end in an error of its own: what follows it at the wall's end is still done)
    none.over()
    assert kept.close() is None and named_in(path) == {"victor"}


def test_a_sign_in_that_found_no_thread_makes_nobodys_sign_out_untrue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "victor")
    none = NoThreads(monkeypatch, WRITER)
    cookie = kept.create("", True, "olga", mark="m")  # signed in; to be written down as soon as it can be
    assert kept.get(cookie) is not None and not kept.stale
    assert kept.settled(300) is None  # (the file names nobody who is out)
    none.over()
    assert kept.close() is None and named_in(path) == {"olga", "victor"}


def test_a_writer_that_found_no_memory_writes_on_and_what_it_did_not_write_is_not_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # (The thread was there. It ended in the write itself, and was taken for one that writes: "done", and nothing written after.)
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    open_private, memory = security.open_private, {"left": False}

    def open_or_not(*args: Any) -> int:
        if not memory["left"]:
            raise MemoryError
        return open_private(*args)

    monkeypatch.setattr(security, "open_private", open_or_not)
    with caplog.at_level(logging.INFO, "qkvm"):
        for _ in range(3):  # (however often it is pressed)
            kept.drop_user("olga")
            assert kept.settled(300) == NO_THREAD and kept.stale
        assert named_in(path) == {"olga", "victor"}
        memory["left"] = True
        kept.prune()  # (housekeeping comes by)
        assert kept.settled(300) is None and not kept.stale and named_in(path) == {"victor"}
    said = [record.getMessage() for record in caplog.records if record.name == "qkvm"]
    assert len(said) == 2 and said[0].startswith("Who is kept signed in over a restart could not be written down just now."), said  # (once, and that it is again)
    assert kept.close() is None


def test_a_writer_that_could_not_wait_for_the_next_change_is_there_for_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Waiting takes a lock of its own. Refused, it ended the thread, right after a write that had just gone well.)
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    get, asked = kept._waiting.get, []

    def get_or_not() -> Any:
        asked.append(1)
        if len(asked) == 2:
            raise MemoryError
        return get()

    monkeypatch.setattr(kept._waiting, "get", get_or_not)
    kept.create("", True, "guest", mark="m")
    assert kept.settled(300) is None
    wait_until(lambda: len(asked) >= 2, "the writer never went back to waiting", 60)
    kept.drop_user("olga")
    assert kept.settled(60) is None and named_in(path) == {"victor", "guest"}
    assert kept.close() is None


def test_the_last_try_at_the_end_is_made_on_a_computer_that_has_just_started_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    monkeypatch.setattr(security, "TRY_AGAIN", time.monotonic() + 1000)  # (its clock counts from its start: it has not run for that long)
    with monkeypatch.context() as full:
        full.setattr(security, "open_private", refuse)
        kept.drop_user("olga")
        assert kept.settled(300) is None and not path.exists()  # (taken away, as it could not be replaced)
    assert kept.flush(300) is None and named_in(path) == {"victor"}
    assert kept.close() is None


def test_a_start_that_says_it_failed_though_the_thread_runs_leaves_one_writer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "sessions.json"
    before = sum(thread.name == WRITER for thread in threading.enumerate())
    kept = after_a_restart(path, "olga", "victor")
    NoThreads(monkeypatch, WRITER, times=1, how="said")
    kept.drop_user("olga")
    assert kept.stale and kept.settled(300) == NO_THREAD
    for each in range(20):  # (one list after the other: two writers had it that the older came last)
        cookie = kept.create("", True, f"guest {each}", mark="m")
        if each < 19:
            kept.drop(cookie)
    one_left(WRITER, before)
    assert kept.settled(300) is None and named_in(path) == {"victor", "guest 19"}
    assert kept.close() is None
    assert sum(thread.name == WRITER for thread in threading.enumerate()) == before  # (none stays behind)


class FailsAsItIsLookedAt(queue.Queue[Any]):
    """What waits to be written, on a computer that gives the writer its turn just as somebody asks whether anything is still
    under way (once): the write fails there and then, and by the answer nothing is under way any more."""

    def __init__(self, kept: Sessions, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__()
        self.kept, self.go, self.asked = kept, threading.Event(), threading.Event()
        monkeypatch.setattr(kept, "_waiting", self)
        monkeypatch.setattr(kept, "_write", self.fails)

    def fails(self, _: str) -> None:
        assert self.go.wait(300)
        raise MemoryError

    @property
    def unfinished_tasks(self) -> int:
        if threading.current_thread().name != WRITER and self.count and not self.asked.is_set():
            self.asked.set()
            self.go.set()
            wait_until(lambda: self.count == 0, "the writer never came to its end", 60)
        return self.count

    @unfinished_tasks.setter
    def unfinished_tasks(self, count: int) -> None:
        self.count = count


def test_a_look_that_meets_the_failing_of_the_write_still_says_that_it_is_not_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Asked first whether anything had gone wrong, and then whether anything was under way, it had missed both: "done".)
    path = tmp_path / "sessions.json"
    kept = after_a_restart(path, "olga", "victor")
    waiting = FailsAsItIsLookedAt(kept, monkeypatch)
    kept.drop_user("olga")
    assert kept.stale and waiting.asked.is_set() and named_in(path) == {"olga", "victor"}


# --- the wall: every way of signing somebody out, answered truly ------------------------------------------------------


def the_provider(admin: TestClient) -> str:
    """An account of an identity provider's, signed in by it. The browser's cookie."""
    core: Any = admin.core  # type: ignore[attr-defined]
    settings = core.store.oidc = OidcSettings(enabled=True, issuer="https://id.invalid", client_id="qkvm", anyone="viewer", domain="example.com")
    person = UserRecord("0000000p", "pia@example.com", "viewer", issuer=settings.issuer, subject="pia")
    core.store.users.append(person)
    core.store.save()
    return str(core.sessions.create("", False, person.id, mark=auth_mark(person), lasts=3600.0, granted=oidc.granted_by(settings)))


def own(admin: TestClient) -> str:
    return kept_sign_in(visitor(admin, 50002))


def olgas(admin: TestClient) -> str:
    account(admin, "olga", "operator")
    return kept_sign_in(visitor(admin, 50002), name="olga", password=OTHER)


def pressed(admin: TestClient, cookie: str, path: str, **body: Any) -> int:
    """Asked by the browser that holds this cookie. The status of the answer."""
    holder = TestClient(admin.app, headers=CSRF, client=("127.0.0.1", 50002), raise_server_exceptions=False)
    holder.portal = admin.portal
    holder.cookies.set(COOKIE, cookie)
    return answered(holder.post(path, json=body))


def answered(reply: Any) -> int:
    if reply.status_code == 507:
        said = reply.json()
        assert said["code"] == "not_saved" and said["message"].startswith(f"Signed out, but that could not be written down ({NO_THREAD}). ")
        # (True as long as housekeeping comes by that often. And no advice about the disk, which has nothing to do with it.)
        assert said["message"].endswith(" qKVM tries again every half a minute.") and server.HOUSEKEEPING_EVERY == 30
    return int(reply.status_code)


def an_admin_signs_her_out(admin: TestClient, _: str) -> int:
    olga = next(user["id"] for user in admin.get("/api/v1/users").json()["users"] if user["name"] == "olga")
    return answered(admin.post(f"/api/v1/users/{olga}/logout"))


def the_second_step(admin: TestClient, _: str) -> int:
    switch_on(admin, PASSWORD)  # (held to 200 there)
    return 200


WAYS: dict[str, tuple[Callable[[TestClient], str], Callable[[TestClient, str], int], int]] = {
    "this browser": (own, lambda admin, cookie: pressed(admin, cookie, "/api/v1/logout", scope="this"), 507),
    "everywhere": (own, lambda admin, cookie: pressed(admin, cookie, "/api/v1/logout", scope="all"), 507),
    "every other browser": (own, lambda admin, _: answered(admin.post("/api/v1/logout", json={"scope": "others"})), 507),
    "by an admin": (olgas, an_admin_signs_her_out, 507),
    # These are done whatever the file names: a browser is let in after a restart by the mark of what it signed in with, which
    # is another one now; and who the provider signed in is never written down.
    "a new password": (own, lambda admin, _: answered(admin.post("/api/v1/password", json={"current": PASSWORD, "new": "another good password"})), 200),
    "the second step": (own, the_second_step, 200),
    "the provider's": (the_provider, lambda admin, _: answered(admin.post("/api/v1/oidc/logout")), 200),
}


@pytest.mark.parametrize("way", WAYS)
def test_what_a_sign_out_is_answered_with_is_true_after_a_restart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, way: str) -> None:
    signed_in, sign_out, told = WAYS[way]
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        if way != "the provider's":
            cookie = signed_in(admin)
    with wall(data, sign_in=False) as admin:
        assert admin.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200
        core: Any = admin.core  # type: ignore[attr-defined]  # (nothing to write yet in this run, and so no writer)
        if way == "the provider's":
            cookie = signed_in(admin)
        assert core.sessions._writer is None and let_in(visitor(admin, 50003), cookie)
        none = NoThreads(monkeypatch, WRITER)
        assert sign_out(admin, cookie) == told
        assert not let_in(visitor(admin, 50004), cookie)  # out at once, whatever comes of the file
        if way in ("every other browser", "by an admin"):  # pressed again, with nobody left to sign out: not done either
            assert sign_out(admin, cookie) == told
    none.over()
    with wall(data, sign_in=False) as later:
        assert let_in(visitor(later, 50005), cookie) == (told != 200)


def test_a_sign_out_that_found_no_thread_is_written_down_without_anybody_asking_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        cookie = own(admin)
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 0.05)
    with wall(data) as admin:
        none = NoThreads(monkeypatch, WRITER)
        assert admin.post("/api/v1/logout", json={"scope": "others"}).status_code == 507
        refused = none.refused
        wait_until(lambda: none.refused > refused + 2, "housekeeping did not try again", 60)
        assert len(json.loads((data / "sessions.json").read_text(encoding="ascii"))) == 1
        none.over()
        # (Not by reading the file over and over: on Windows it cannot be replaced while it is read.)
        wait_until(lambda: not admin.core.sessions.stale, "the sign-out was never written down", 60)  # type: ignore[attr-defined]
        assert json.loads((data / "sessions.json").read_text(encoding="ascii")) == {}
        assert not let_in(visitor(admin, 50006), cookie)


@pytest.mark.parametrize("way", ["everywhere", "by an admin"])
def test_pressed_again_while_the_disk_has_not_answered_it_is_still_not_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, way: str) -> None:
    # (No shortage of anything: a disk that hangs is enough. The second press found nobody left to sign out, and said that it was done.)
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        core: Any = admin.core  # type: ignore[attr-defined]
        account(admin, "olga", "operator")
        olga = next(user["id"] for user in admin.get("/api/v1/users").json()["users"] if user["name"] == "olga")
        cookie = kept_sign_in(visitor(admin, 50002), name="olga", password=OTHER)
        kept_sign_in(visitor(admin, 50003), name="olga", password=OTHER)
        assert core.sessions.settled(300) is None
        write, let_go = core.sessions._write, threading.Event()

        def slowly(text: str) -> None:
            let_go.wait(300)
            write(text)

        def press() -> Any:
            if way == "by an admin":
                return admin.post(f"/api/v1/users/{olga}/logout")
            again = visitor(admin, 50004)  # (signed out by the press before it, she signs in again, and presses again)
            assert again.post("/api/v1/login", json={"name": "olga", "password": OTHER}).status_code == 200
            return again.post("/api/v1/logout", json={"scope": "all"})

        monkeypatch.setattr(core.sessions, "_write", slowly)
        monkeypatch.setattr(server, "SAVE_WITHIN", 0.3)
        try:
            for _ in range(3):
                said = press()
                assert said.status_code == 507 and "(the disk does not answer)" in said.json()["message"], said.text
            assert not let_in(visitor(admin, 50005), cookie)  # out at once all the same
        finally:
            let_go.set()
        monkeypatch.setattr(server, "SAVE_WITHIN", 300.0)
        assert press().status_code == 200 and olga not in named_in(data / "sessions.json")
        assert core.sessions._waiting.unfinished_tasks == 0 and press().status_code == 200  # (and with nothing under way there is nothing to wait for)


def test_a_press_that_meets_the_failing_of_the_press_before_it_is_not_done_either(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        olga = account(admin, "olga", "operator")
        cookie = kept_sign_in(visitor(admin, 50002), name="olga", password=OTHER)
    with wall(data, sign_in=False) as admin:
        assert admin.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200
        core: Any = admin.core  # type: ignore[attr-defined]  # (nothing to write yet in this run, and so no writer: the next one takes from the queue put in here)
        assert core.sessions._writer is None
        waiting = FailsAsItIsLookedAt(core.sessions, monkeypatch)
        core.sessions.drop_user(olga)  # (the first press, its write under way)
        said = admin.post(f"/api/v1/users/{olga}/logout")  # (and the second)
        assert waiting.asked.is_set() and olga in named_in(data / "sessions.json")
        assert said.status_code == 507 and NO_THREAD in said.json()["message"], said.text
        assert not let_in(visitor(admin, 50003), cookie)
