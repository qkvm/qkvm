"""An image was mounted, and the restart after it got no answer: whether the machine was restarted is not known, and is said so.

"The image is mounted, and Rack 4 was not restarted: ... it may have been done" said two things at once, and whoever believed the
first pressed again (found by the desktop's builder in 0.6.1; since 0.3.0). Told by the code that the page and the history go by
for an action without an answer. A refusal that is certain stays "was not restarted", and so does a start that a server's driver
knows did not go out (kvm.PRESS_SENT). The activity log keeps what it kept.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import kvm, proxmox, redfish
from tests import test_virtual_media_on_a_jetkvm as on_a_jetkvm
from tests import test_virtual_media_on_a_kvm as on_a_kvm
from tests import test_virtual_media_on_a_proxmox_guest as on_a_guest
from tests import test_virtual_media_on_a_server as on_a_server
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.fake_kvm import FakeKvm, FakeState
from tests.fake_proxmox import FakeProxmox, Guest, PveState
from tests.fake_redfish import BmcState, FakeBmc
from tests.test_proxmox import state_of
from tests.test_wall import wait_until, wall

DEBIAN = on_a_kvm.DEBIAN
NOT_KNOWN, NOT_DONE = "The image is mounted, and whether {} was {} is not known: ", "The image is mounted, and {} was not {}: "


@pytest.fixture(autouse=True)
def looked_at_often(monkeypatch: pytest.MonkeyPatch) -> None:
    kvm.MEDIA_NOTES.mounted.clear()
    kvm.MEDIA_NOTES.hashes.clear()
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(kvm, "MSD_EVERY", 0)
    monkeypatch.setattr(redfish, "MEDIA_LOOK_EVERY", 0)


@pytest.fixture
def comet() -> Iterator[FakeKvm]:
    fake = FakeKvm(FakeState(msd=True, msd_images=on_a_kvm.images({DEBIAN: 700_000}), atx=True)).start()
    yield fake
    fake.state.slow_action = 0.0
    fake.stop()


def with_its_board(admin: Any, fake: FakeKvm) -> str:
    device = on_a_kvm.a_kvm(admin, fake)
    wait_until(lambda: (state_of(admin, device).get("atx") or {}).get("power") is True, "its power board was never seen")
    return device


def judged(admin: Any, reply: Any, status: int, code: str, beginning: str, event: str, why: str) -> None:
    """The answer says that the image is mounted, and what of the start is known; the log has the reason alone, as before."""
    assert (reply.status_code, reply.json()["code"], reply.json()["mounted"]) == (status, code, True), reply.text
    logged = on_a_kvm.entries(admin, "media_mounted", event)
    assert [entry["event"] for entry in logged] == ["media_mounted", event]
    assert why in logged[-1]["error"], logged[-1]
    assert reply.json()["message"] == beginning + logged[-1]["error"]


@pytest.mark.parametrize(("answer", "code", "status", "why"), [
    ((0, ""), "dropped", 502, "It may have pressed"),
    ((502, "<html><body>502 Bad Gateway</body></html>"), "timeout", 504, "It may have"),
], ids=["it went away", "its web server alone answered"])  # fmt: skip
def test_a_kvm_that_goes_away_at_the_press_is_not_said_not_to_have_restarted_the_machine(tmp_path: Path, comet: FakeKvm, answer: tuple[int, str], code: str, status: int, why: str) -> None:
    with wall(tmp_path) as admin:
        device = with_its_board(admin, comet)
        comet.state.atx_reply = answer
        reply = on_a_kvm.mount(admin, device, restart=True)
        assert comet.state.actions == ["atx reset"]  # (it pressed)
        judged(admin, reply, status, code, NOT_KNOWN.format("glkvm", "restarted"), "media_restart_failed", why)


def test_a_jetkvm_that_goes_away_at_the_press_is_not_said_not_to_have_restarted_the_machine(tmp_path: Path) -> None:
    fake = FakeJetKvm(JetState(extension="atx-power", files=on_a_jetkvm.files({DEBIAN: 7_000_000}), gone_at_a_press=True)).start()
    try:
        with wall(tmp_path) as admin:
            device = on_a_jetkvm.a_jetkvm(admin, fake)
            reply = on_a_jetkvm.mount(admin, device, restart=True)
            assert [one for one in fake.state.actions if one.startswith("atx")] == ["atx reset"], fake.state.actions
            judged(admin, reply, 504, "timeout", NOT_KNOWN.format("jet", "restarted"), "media_restart_failed", "")
    finally:
        fake.stop()


@pytest.mark.parametrize("lost", ["the restart", "the boot order"])
def test_a_server_is_said_not_to_have_been_started_only_where_no_restart_went_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost: str) -> None:
    # Its boot order is set first, and only then is it restarted. No answer to the first: nothing was restarted, and its driver
    # knows and says it ("whether it was started is not known: Nothing was restarted" would say two things at once again).
    monkeypatch.setattr(redfish, "BOOT_WAITS", httpx.Timeout(3.0, connect=10.0))
    folder = tmp_path / "images"
    folder.mkdir()
    (folder / DEBIAN).write_bytes(on_a_server.iso(DEBIAN))
    fake = FakeBmc(BmcState(virtual_media="standard", media_fetch=False)).start()
    if lost == "the restart":
        fake.state.reset_answer_takes = 6.0
    else:
        fake.state.slow_boot_changes, fake.state.slow_boot_by = 2, 6.0  # (the change, and the clearing after it)
    try:
        with wall(tmp_path) as admin:
            device = on_a_server.a_server(admin, fake)
            on_a_server.media_settings(admin, folder, "http://127.0.0.1:9")
            reply = on_a_server.mount(admin, device, boot="once")
            beginning, why = (NOT_KNOWN, "may or may not have gone through") if lost == "the restart" else (NOT_DONE, "Nothing was restarted: ")
            judged(admin, reply, 504, "timeout", beginning.format(admin.machine, "started from it"), "media_boot_failed", why)
            assert fake.state.actions == (["system ForceRestart"] if lost == "the restart" else [])
    finally:
        fake.stop()


@pytest.mark.parametrize(("restart", "beginning"), [(True, NOT_KNOWN), (False, NOT_DONE)], ids=["a restart was asked for", "none was"])
def test_a_guest_nobody_asked_to_restart_was_not_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, restart: bool, beginning: str) -> None:
    change = proxmox.ProxmoxGuest._change

    async def its_order_unanswered(self: Any, config: Any, changes: dict[str, str], what: str, still: Any) -> None:
        if "boot" in changes:
            raise kvm.KvmError("timeout", "Proxmox's answer did not come back: it may have been done.", 504)
        await change(self, config, changes, what, still)

    monkeypatch.setattr(proxmox.ProxmoxGuest, "_change", its_order_unanswered)
    fake = FakeProxmox(PveState(guests={100: Guest(100, "web")}), tls_dir=tmp_path / "pve").start()
    try:
        with wall(tmp_path) as admin:
            device = on_a_guest.a_guest(admin, fake)
            reply = on_a_guest.mount(admin, device, boot="until_unmounted", restart=restart)
            judged(admin, reply, 504, "timeout", beginning.format("web", "started from it"), "media_boot_failed", "did not come back")
            assert on_a_guest.power_tasks(fake) == []
    finally:
        fake.stop()


def test_a_tile_changed_as_the_press_is_out_is_not_said_not_to_have_restarted_the_machine(tmp_path: Path, comet: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "BOARD_ANSWER", 60.0)
    comet.state.slow_action = 60.0  # (not answered before the tile is saved)
    with wall(tmp_path) as admin:
        device = with_its_board(admin, comet)
        replies: list[Any] = []
        mounting = threading.Thread(target=lambda: replies.append(on_a_kvm.mount(admin, device, restart=True)))
        mounting.start()
        wait_until(lambda: comet.state.actions == ["atx reset"], "the press was never sent", 30)
        saved = admin.put(f"/api/v1/devices/{device}", json={"url": comet.url, "username": "admin", "name": "Renamed"})
        assert saved.status_code == 200, saved.text
        mounting.join(60)
        judged(admin, replies[0], 504, "timeout", NOT_KNOWN.format("glkvm", "restarted"), "media_restart_failed", "was being changed while this was under way")


def test_a_refusal_that_is_certain_is_said_as_one(tmp_path: Path, comet: FakeKvm) -> None:
    comet.state.atx_reply = (409, '{"ok": false, "result": {"error": "AtxOperationError", "error_msg": "The board is busy"}}')
    with wall(tmp_path) as admin:
        device = with_its_board(admin, comet)
        reply = on_a_kvm.mount(admin, device, restart=True)
        judged(admin, reply, 502, "action_failed", NOT_DONE.format("glkvm", "restarted"), "media_restart_failed", "The board is busy")
