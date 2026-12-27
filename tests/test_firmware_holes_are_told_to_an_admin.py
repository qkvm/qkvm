"""Who is told that a device's firmware has publicly known holes: an admin, in the status, and nobody else.

What is told, and of which versions, is asked in tests/test_firmware_with_known_holes.py.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from qkvm import kvm, update, vault
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_tokens import script
from tests.test_users import account, browser
from tests.test_wall import add, wait_until, wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(kvm, "ABOUT_TTL", 0)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


def test_an_admin_is_told_and_nobody_else(tmp_path: Path) -> None:
    old, new = FakeKvm(FakeState(firmware="V1.10.1 release1")).start(), FakeKvm(FakeState(firmware="V1.10.3 release1")).start()
    try:
        with wall(tmp_path) as admin:
            first, second = add(admin, old.url, name="Old"), add(admin, new.url, name="New")

            def status(client: Any = admin) -> dict[str, Any]:
                answer: dict[str, Any] = client.get("/api/v1/status").json()
                return answer

            wait_until(lambda: {one["state"] for one in status().values()} == {"online"}, "never online")
            now = status()
            assert now[first]["about"] == {"model": "RM10", "version": "V1.10.1 release1"}
            assert now[first]["firmware"]["update_to"] == "1.10.3" and [hole["id"] for hole in now[first]["firmware"]["holes"]] == ["glinet-2026-11"]
            assert "firmware" in now[second] and now[second]["firmware"] is None
            # Told, and nothing else is changed by it: the state, what can be asked of it, and what is done.
            assert (now[first]["state"], now[first]["error"], now[first]["can"]) == (now[second]["state"], now[second]["error"], now[second]["can"])
            assert admin.post(f"/api/v1/devices/{first}/actions", json={"action": "keys", "keys": "Enter"}).status_code == 200
            assert "firmware" not in json.dumps(admin.get("/api/v1/wall").json())
            account(admin, "victor", "viewer")
            account(admin, "olga", "operator")
            token = admin.post("/api/v1/tokens", json={"name": "nightly", "role": "operator"}).json()["token"]
            others = {"viewer": browser(admin, "victor", port=50011), "operator": browser(admin, "olga", port=50012), "token": script(admin, token)}
            for who, client in others.items():
                theirs = status(client)
                assert set(theirs) == {first, second} and all("firmware" not in one for one in theirs.values()), who
                assert theirs[first]["about"] == now[first]["about"], who
            account(admin, "anna", "admin")
            assert status(browser(admin, "anna", port=50013))[first]["firmware"] == now[first]["firmware"]
            # Updated: nothing is told any more.
            old.state.firmware = "V1.10.3 release1"
            wait_until(lambda: status()[first]["about"]["version"] == "V1.10.3 release1", "the new version was never read")
            assert status()[first]["firmware"] is None
            # Not there: nothing is known of it, and the field is there all the same.
            old.stop()
            wait_until(lambda: status()[first]["state"] == "offline", "never offline", timeout=20)
            assert status()[first]["firmware"] is None
    finally:
        old.stop()
        new.stop()


def test_a_comet_that_answers_404_for_a_moment_is_not_judged_as_a_pikvm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Its kvmd says a version of its own and a platform in /api/info, as every kvmd does. One 404 at GL.iNet's route (its program
    # behind it restarting, say) made it a stock PiKVM for ten minutes, told to run pikvm-update (the review, A6). What it said last
    # stands meanwhile.
    monkeypatch.setattr(kvm, "ABOUT_RETRY", 0)
    comet = FakeKvm(FakeState(firmware="V1.8.0 release3", kvmd_too=True, platform={"type": "rpi", "model": "v4plus"})).start()
    try:
        with wall(tmp_path) as admin:
            device = add(admin, comet.url)

            def row() -> dict[str, Any]:
                answer: dict[str, Any] = admin.get("/api/v1/status").json()[device]
                return answer

            wait_until(lambda: row()["state"] == "online", "never online")
            first = row()
            assert first["about"] == {"model": "RM10", "version": "V1.8.0 release3"} and first["firmware"]["update_to"] == "1.10.3"
            seen: list[dict[str, Any]] = []

            def answered() -> bool:
                seen.append(row())
                return comet.state.version_gone == comet.state.version_fails == 0

            for a_moment in ("version_gone", "version_fails"):  # (404, and 500)
                setattr(comet.state, a_moment, 3)
                wait_until(answered, "it was not asked again", timeout=10)
                seen += [row(), row()]
            assert all((one["about"], one["firmware"]) == (first["about"], first["firmware"]) for one in seen), seen
    finally:
        comet.stop()


def test_a_pikvm_put_in_a_comets_place_is_taken_for_one_in_the_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "ABOUT_RETRY", 0)
    monkeypatch.setattr(kvm, "GLINET_HELD", 0.3)
    there = FakeKvm(FakeState(firmware="V1.8.0 release3", kvmd_too=True, platform={"type": "rpi", "model": "v4plus"})).start()
    try:
        with wall(tmp_path) as admin:
            device = add(admin, there.url)
            wait_until(lambda: admin.get("/api/v1/status").json()[device]["about"]["model"] == "RM10" if "about" in admin.get("/api/v1/status").json()[device] else False, "never read")
            there.state.version_gone = 10**6
            wait_until(lambda: admin.get("/api/v1/status").json()[device]["about"] == {"model": "v4plus", "version": "kvmd 4.82"}, "taken for a Comet for good", timeout=10)
            assert [hole["id"] for hole in admin.get("/api/v1/status").json()[device]["firmware"]["holes"]] == ["pikvm-2026-12-ipmi"]
    finally:
        there.stop()


def test_a_kvmd_that_names_another_makers_model_is_not_judged_as_a_pikvm(tmp_path: Path) -> None:
    other, own = (FakeKvm(FakeState(stock=True, kvmd_version="4.100", platform={"type": "rpi", "model": model})).start() for model in ("BliKVM", "v3"))
    try:
        with wall(tmp_path) as admin:
            first, second = add(admin, other.url), add(admin, own.url)
            wait_until(lambda: {one["state"] for one in admin.get("/api/v1/status").json().values()} == {"online"}, "never online")
            now = admin.get("/api/v1/status").json()
            assert now[first]["about"] == {"model": "BliKVM", "version": "kvmd 4.100"} and now[first]["firmware"] is None
            assert now[second]["firmware"]["update_to"] == "4.243" and "PiKVM's own system" in now[second]["firmware"]["how"]
    finally:
        other.stop()
        own.stop()


def test_somebody_who_is_no_admin_any_more_when_the_answer_is_made_is_not_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The answer may wait for a device's first look: what is told goes by who asks when it is made.
    fake = FakeKvm(FakeState(firmware="V1.10.1 release1")).start()
    try:
        with wall(tmp_path) as admin:
            device = add(admin, fake.url)
            wait_until(lambda: admin.get("/api/v1/status").json()[device]["state"] == "online", "never online")
            anna = account(admin, "anna", "admin")
            other = browser(admin, "anna")
            assert other.get("/api/v1/status").json()[device]["firmware"] is not None
            store, asked = admin.core.store, kvm.KvmDevice.status  # type: ignore[attr-defined]

            async def lessened(self: Any) -> dict[str, Any]:
                store.users[:] = [dataclasses.replace(user, role="viewer") if user.id == anna else user for user in store.users]
                return await asked(self)

            monkeypatch.setattr(kvm.KvmDevice, "status", lessened)
            answer = other.get("/api/v1/status")
            assert answer.status_code == 200 and "firmware" not in answer.json()[device]
    finally:
        fake.stop()
