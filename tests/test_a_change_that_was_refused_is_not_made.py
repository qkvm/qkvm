"""A computer without a thread to spare, and a change of accounts or settings.

The settings are written in a thread of the loop's pool. Asked for one more where none can be started, the pool raises, and
keeps the work: it was answered that nothing was changed, the change was taken back, and the first thread to come free wrote it
to the settings file all the same. After a crash or a power cut it was in force.

And a change of an account together with its password: the password is wrapped in such a thread too. Where there was none, the
answer was an error, and the rest of the change was in force already, neither saved nor in the activity log. The network
settings and the first run of qKVM had the same: an error was answered, and qKVM listened by the new settings from its next start
on, or was set up with a recovery key nobody had seen.
"""

from __future__ import annotations

import asyncio
import contextvars
import errno
import json
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from qkvm import kvm, server, update, vault
from qkvm.pool import done_or_not
from qkvm.security import COOKIE
from tests.no_threads import FewThreads, few_threads
from tests.settings_file import settings_text
from tests.test_unlock import fits, kept_sign_in, let_in
from tests.test_users import OTHER, account, visitor
from tests.test_wall import CSRF, PASSWORD, wait_until, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")
    monkeypatch.setattr(server, "HOUSEKEEPING_EVERY", 3600)  # (it takes a thread of the pool now and then, too)


def in_the_file(data: Path) -> tuple[str, bool]:
    """Olga as the settings file has her: her role, and whether she is suspended."""
    olga = next(user for user in json.loads(settings_text(data / "qkvm.json"))["users"] if user["name"] == "olga")
    return olga["role"], olga["suspended"]


def in_force(admin: TestClient) -> tuple[str, bool]:
    olga = next(user for user in admin.get("/api/v1/users").json()["users"] if user["name"] == "olga")
    return olga["role"], olga["suspended"]


def change(admin: TestClient, olga: str, **what: Any) -> Any:
    return admin.put(f"/api/v1/users/{olga}", json={"name": "olga", "role": "operator", **what})


def quiet(admin: TestClient) -> TestClient:
    """The same browser, which is answered an error of qKVM's own as a browser is: 500."""
    client = TestClient(admin.app, headers=CSRF, client=("127.0.0.1", 50000), raise_server_exceptions=False)
    client.portal = admin.portal
    if COOKIE in admin.cookies:
        client.cookies.set(COOKIE, str(admin.cookies.get(COOKIE)))
    return client


CHANGES: dict[str, tuple[bool, dict[str, Any]]] = {  # (whether she is suspended before it, and the change)
    "resumed": (True, {"suspended": False}), "suspended": (False, {"suspended": True}), "made an admin": (False, {"role": "admin"}),
}


@pytest.mark.parametrize("what", CHANGES)
def test_a_change_that_was_refused_is_not_written_by_the_next_thread_that_comes_free(tmp_path: Path, what: str) -> None:
    data = tmp_path / "data"
    suspended, asked = CHANGES[what]
    before = ("operator", suspended)
    with wall(data) as admin:
        olga = account(admin, "olga", "operator")
        assert change(admin, olga, suspended=suspended).status_code == 200 and in_the_file(data) == before
        with few_threads(admin, 1) as pool:
            reply = change(admin, olga, **asked)
            assert reply.status_code == 507 and reply.json()["message"].endswith("so nothing was changed."), reply.text
            assert pool.refused >= 1 and in_force(admin) == before
            pool.came_free()
            assert in_the_file(data) == before, "refused, taken back, and written after all"
        as_it_lies = (data / "qkvm.json").read_bytes()
    (data / "qkvm.json").write_bytes(as_it_lies)  # (the power went, with no orderly stop to put it right)
    with wall(data, sign_in=False) as later:
        assert later.post("/api/v1/login", json={"name": "admin", "password": PASSWORD}).status_code == 200
        assert in_force(later) == before


def test_a_change_that_was_refused_is_not_written_over_the_next_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Two threads come free together: the one had the change that was refused, the other the one made after it, and was quicker.)
    data = tmp_path / "data"
    with wall(data) as admin:
        olga = account(admin, "olga", "operator")
        store: Any = admin.core.store  # type: ignore[attr-defined]
        write = store.write
        with few_threads(admin, 2) as pool:
            the_next = threading.Event()

            def slower(content: dict[str, Any]) -> None:
                if any(user["role"] == "admin" and user["name"] == "olga" for user in content["users"]):
                    assert the_next.wait(300)
                write(content)

            monkeypatch.setattr(store, "write", slower)
            assert change(admin, olga, role="admin").status_code == 507
            pool.let_go.set()
            assert change(admin, olga, suspended=True).status_code == 200
            the_next.set()
            pool.came_free()
            assert in_the_file(data) == in_force(admin) == ("operator", True)


@pytest.mark.parametrize("disk", ["takes it", "refuses it"])
def test_a_change_a_thread_has_taken_after_all_is_answered_by_what_became_of_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, disk: str) -> None:
    # (A thread comes free between the handing over and the refusal: it has the change, and nobody can take that back.)
    data = tmp_path / "data"
    with wall(data) as admin:
        olga = account(admin, "olga", "operator")
        store: Any = admin.core.store  # type: ignore[attr-defined]
        write, taken = store.write, threading.Event()

        def writes(content: dict[str, Any]) -> None:
            taken.set()
            if disk == "refuses it":
                raise OSError(errno.ENOSPC, "No space left on device")
            write(content)

        def taken_first() -> None:
            pool.let_go.set()
            assert taken.wait(300)

        monkeypatch.setattr(store, "write", writes)
        with few_threads(admin, 1, refusing=taken_first) as pool:
            reply = change(admin, olga, suspended=True)
            pool.came_free()
        after = ("operator", disk == "takes it")
        assert in_force(admin) == in_the_file(data) == after
        if disk == "takes it":
            assert reply.status_code == 200, reply.text
        else:
            assert reply.status_code == 507 and "(No space left on device)" in reply.json()["message"], reply.text


@pytest.mark.parametrize("asked", [{"suspended": True}, {"role": "admin"}], ids=["suspended", "made an admin"])
def test_a_change_that_goes_wrong_at_its_password_changes_nothing(tmp_path: Path, asked: dict[str, Any]) -> None:
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        olga = account(admin, "olga", "operator")
        cookie = kept_sign_in(visitor(admin, 50002), name="olga", password=OTHER)
        with few_threads(admin, 1):
            assert change(quiet(admin), olga, password="another long password 9", **asked).status_code == 500
        assert in_force(admin) == in_the_file(data) == ("operator", False), "answered as gone wrong, and in force"
        # Pressed again without the password: it is done now, and with all that belongs to it.
        assert change(admin, olga, **asked).status_code == 200
        if "suspended" in asked:
            assert change(admin, olga, suspended=False).status_code == 200
            assert not let_in(visitor(admin, 50003), cookie), "what the suspension put out is back once she is resumed"
            events = [entry["event"] for entry in admin.get("/api/v1/audit", params={"limit": 50}).json()["entries"]]
            assert events.count("user_suspended") == 1


@pytest.mark.parametrize("no_thread_for", ["what to listen on", "the certificate", "the addresses to say"])
def test_network_settings_that_went_wrong_are_not_in_force(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, no_thread_for: str) -> None:
    data = tmp_path / "data"
    with wall(data) as admin:
        wait_until(lambda: fits(admin), "qKVM's own key was never made to fit this data folder", 60)
        olga = account(admin, "olga", "operator")
        core: Any = admin.core  # type: ignore[attr-defined]

        def listening() -> tuple[Any, ...]:
            now = core.store.server
            return now.bind, now.port, now.https, now.interval, core.cert_fingerprint

        def saved() -> Any:
            return json.loads(settings_text(data / "qkvm.json"))["server"]

        before, in_file = listening(), saved()
        https = no_thread_for == "the certificate"
        with few_threads(admin, 1, held=no_thread_for == "what to listen on") as pool:
            monkeypatch.setattr(server, "resolve", pool.held_after(server.resolve))
            reply = quiet(admin).put("/api/v1/settings", json={"bind": ["all"], "port": 9443, "https": https, "interval": 7})
            assert pool.refused and reply.status_code in (500, 507), reply.text
            assert listening() == before, "answered as gone wrong, and in force"
            pool.came_free()
            assert listening() == before and not (data / "tls").exists(), "a certificate was made after all"
        assert change(admin, olga, role="viewer").status_code == 200
        assert saved() == in_file, "saved with somebody's next change"
        assert "settings_changed" not in [entry["event"] for entry in admin.get("/api/v1/audit", params={"limit": 50}).json()["entries"]]


@pytest.mark.parametrize("what", ["the network settings", "NetBird's"])
def test_settings_that_were_saved_are_said_to_be(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str) -> None:
    # (The last thread there was has written them. What the answer says beside it is known by then.)
    data = tmp_path / "data"
    with wall(data) as admin:
        store: Any = admin.core.store  # type: ignore[attr-defined]
        write = store.write
        with few_threads(admin, 2, held=False) as pool:

            def writes(content: dict[str, Any]) -> None:
                write(content)
                if content["netbird"]["private"] or content["server"]["interval"] == 7:  # (qKVM writes them for reasons of its own, too)
                    pool.hold()

            monkeypatch.setattr(store, "write", writes)
            if what == "NetBird's":
                reply = quiet(admin).put("/api/v1/netbird", json={"url": "", "token": "", "private": True})
            else:
                reply = quiet(admin).put("/api/v1/settings", json={"bind": store.server.bind, "port": store.server.port, "https": False, "interval": 7})
        written = json.loads(settings_text(data / "qkvm.json"))
        assert written["netbird"]["private"] if what == "NetBird's" else written["server"]["interval"] == 7
        assert reply.status_code == 200, "saved, and answered as gone wrong"


@pytest.mark.parametrize("none", ["no thread", "no memory"])
@pytest.mark.parametrize("wanted_for", ["the password", "the recovery key"])
def test_a_first_run_that_went_wrong_sets_nothing_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wanted_for: str, none: str) -> None:
    data, first = tmp_path / "data", {"name": "admin", "password": PASSWORD}
    at_once = wanted_for == "the password"
    with wall(data, sign_in=False) as admin:
        core: Any = admin.core  # type: ignore[attr-defined]
        with monkeypatch.context() as now:
            if none == "no thread":
                with few_threads(admin, 1, held=at_once) as pool:
                    now.setattr(core.vault, "create", pool.held_after(core.vault.create))
                    reply = quiet(admin).post("/api/v1/setup", json=first)
                    assert pool.refused
                    pool.came_free()
            else:
                wrap, asked = vault.Vault.rewrap, []

                def rewrap(self: vault.Vault, password: str) -> dict[str, Any]:
                    asked.append(1)
                    if len(asked) == (1 if at_once else 2):
                        raise MemoryError
                    return wrap(self, password)

                now.setattr(vault.Vault, "rewrap", rewrap)
                reply = quiet(admin).post("/api/v1/setup", json=first)
        assert reply.status_code >= 500, reply.text
        assert not core.initialized and core.store.recovery is None, "answered as gone wrong, and set up"
        assert not core.vault.unlocked, "a key for the saved passwords that belongs to no account"
        assert json.loads(settings_text(data / "qkvm.json"))["users"] == []
        again = admin.post("/api/v1/setup", json=first)
        assert again.status_code == 200, again.text
        shown = again.json()["recovery_key"]
    with wall(data, sign_in=False) as later:
        assert later.post("/api/v1/recover", json={"recovery_key": shown, "new_password": OTHER}).status_code == 200


def test_what_is_done_or_not_knows_who_asked_for_it() -> None:
    # (As asyncio.to_thread hands it on: the activity log's entries are written by it.)
    who = contextvars.ContextVar("who", default="nobody")

    async def asked() -> tuple[str, list[str]]:
        who.set("olga")
        there = await done_or_not(who.get)
        pool, done = FewThreads(1), list[str]()
        pool.hold()
        asyncio.get_running_loop().set_default_executor(pool)
        try:
            with pytest.raises(RuntimeError, match="can't start new thread"):
                await done_or_not(done.append, "later")
        finally:
            pool.came_free()
        return there, done

    assert asyncio.run(asked()) == ("olga", [])
