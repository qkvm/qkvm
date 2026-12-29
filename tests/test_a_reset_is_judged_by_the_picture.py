"""A KVM's reset button, judged by the machine's picture, against a stand-in that answers as a real Comet's board did.

The power stays on through a reset, so the board says nothing of it; and a real Comet's computer (on GL.iNet's newer
firmware, 2026-11-16) kept its HDMI signal up through its restart and its firmware's screens, so neither does the signal. A
look at that signal made a reset that worked look like one that did nothing. The picture is the witness: a restart clears
the screen and shows the maker's logo or the firmware's in much of it. A reset is done once the screen is seen to change
(its signal goes or comes, its size changes, or the picture changes in much of it); where it is not, within the time a
press is looked for, the answer says it was pressed and the restart not seen, never that it was not carried out. Where the
screen cannot be compared (no picture before the press that the wall can read, or no video worker to compare it), nothing is
looked for, and the answer says that qKVM did not see what became of it (0.6.1).
"""

from __future__ import annotations

import asyncio
import itertools
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from qkvm import kvm, video
from tests.fake_kvm import FakeKvm, FakeState
from tests.no_threads import few_threads
from tests.standstills import Standstills
from tests.test_live import a_jpeg
from tests.test_wall import add, wait_until, wall

BLUE, BLACK = (32, 74, 135), (0, 0, 0)


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(kvm, "SEEN_WITHIN", 3.0)
    monkeypatch.setattr(kvm, "RESET_LOOK_EVERY", 0.1)
    # (The program gives the picture before the press two seconds, and judges nothing without it. A busy computer took longer to
    # make and read it, and the reset was said done: not what these are about, but for the one that sets a time of its own.)
    monkeypatch.setattr(kvm, "RESET_BEFORE_WITHIN", 10.0)


@pytest.fixture
def seen_in_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """For a change that is to be seen: the program's own twenty seconds for it (they cost nothing: it is over at the change).
    The three above are for what is to be said once they are over."""
    monkeypatch.setattr(kvm, "SEEN_WITHIN", 20.0)


@pytest.fixture(autouse=True)
def compared_by_a_worker_that_runs(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The first video session a reset asks for has its worker running already. (The program starts one with the first picture,
    within the time a reset is looked for, and where there is none by then nothing is looked for. Of the three seconds here a
    busy computer had none left, and the reset was said done: a loaded Windows took 2.6 to 5.6 s for it.) The
    pictures of these tests are made by the program too, in a worker that is not that one: made without a session of their own,
    the first of them took the one meant for the reset, and closed it."""
    drawing, make = video.VideoSession(), video.encode_jpeg

    def drawn(frame: Any, width: int | None, quantizer: int, session: video.VideoSession | None = None) -> bytes:
        return make(frame, width, quantizer, drawing if session is None else session)

    monkeypatch.setattr(video, "encode_jpeg", drawn)
    session = video.VideoSession()
    wait_until(lambda: kvm.squares_of(a_jpeg(BLUE), session) is not None, "a picture could not be read", timeout=300)
    ready, another = [session], video.VideoSession
    monkeypatch.setattr(video, "VideoSession", lambda: ready.pop() if ready else another())
    yield
    session.close()
    drawing.close()


@pytest.fixture(scope="module", autouse=True)
def a_video_worker_first() -> None:
    # The pictures are compared in the isolated video worker. The first of a process may take seconds to start on Windows
    # (see test_a_comets_keys_and_mouse_as_the_real_one_took_them.py): made before the first press, for as long as that takes.
    def started() -> bool:
        try:
            video.Worker().close()
        except video.VideoError:
            return False
        return True

    wait_until(started, "no isolated video worker could be started", timeout=300)


def press(client: Any, device: str) -> tuple[float, Any]:
    began = time.monotonic()
    reply = client.post(f"/api/v1/devices/{device}/actions", json={"action": "atx_reset"})
    return time.monotonic() - began, reply


def after_the_press(fake: FakeKvm, then: Any) -> threading.Thread:
    """`then()` once the stand-in's board has been told to press reset."""

    def run() -> None:
        wait_until(lambda: "atx reset" in fake.state.actions, "reset was never pressed", timeout=30)
        time.sleep(0.3)
        then()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def a_comet(**more: Any) -> FakeKvm:
    return FakeKvm(FakeState(atx=True, computer_follows=True, picture=a_jpeg(BLUE), picture_type="image/jpeg", **more)).start()


def test_a_reset_is_done_once_the_picture_changes_while_the_signal_stays(tmp_path: Path, seen_in_time: None) -> None:
    fake = a_comet(restarts_to=a_jpeg(BLACK), restart_after=0.5)
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            took, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": None}), reply.text
            # (Waited for: the picture changed half a second after the button was let go.)
            assert 0.5 <= took < kvm.SEEN_WITHIN, f"a reset whose picture changed half a second after was answered after {took:.2f} s"
            assert fake.state.signal is True  # (the witness was the picture alone)
            entry = next(one for one in client.get("/api/v1/audit?kind=action").json()["entries"] if one.get("action") == "atx_reset")
            assert entry["event"] == "action" and "note" not in entry, entry
    finally:
        fake.stop()


def test_a_reset_whose_picture_stays_as_it_was_is_said_pressed_and_not_seen(tmp_path: Path) -> None:
    fake = a_comet()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            took, reply = press(client, device)
            assert reply.status_code == 200, reply.text
            note = reply.json()["note"]
            assert note == (
                "pressed; its screen was not seen to change within 3 seconds, and some machines keep their picture a while "
                "through a restart: look at it before pressing again"
            ), note
            assert took >= kvm.SEEN_WITHIN, f"said not seen after {took:.2f} s"
            assert fake.state.actions == ["atx reset"]  # (pressed once, and only once)
            # Done, with the word: never "not carried out", never a failure whose retry would reset it a second time.
            entry = next(one for one in client.get("/api/v1/audit?kind=action").json()["entries"] if one.get("action") == "atx_reset")
            assert (entry["event"], entry["note"]) == ("action", note), entry
    finally:
        fake.stop()


@pytest.mark.parametrize("witness", ["signal", "size"])
def test_a_reset_is_seen_where_the_signal_goes_or_the_pictures_size_changes(tmp_path: Path, witness: str, seen_in_time: None) -> None:
    fake = a_comet()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)

            def restart() -> None:
                if witness == "signal":
                    fake.state.signal = False
                else:
                    fake.state.width, fake.state.height = 1024, 768  # (the firmware's screen, in a mode of its own)

            after_the_press(fake, restart)
            took, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": None}), reply.text
            assert 0.3 <= took < kvm.SEEN_WITHIN, took  # (waited for the change, a third of a second after the press)
    finally:
        fake.stop()


def test_a_reset_of_a_dark_screen_is_seen_when_a_picture_comes_and_said_where_none_does(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = a_comet(signal=False)
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            took, reply = press(client, device)
            assert (reply.status_code, reply.json()["note"]) == (200, "pressed; its screen stayed dark, so a restart was not seen: look at it before pressing again"), reply.text
            assert took >= kvm.SEEN_WITHIN
            # The machine's firmware puts a picture on a screen that was asleep: that is the restart. (Seen as it comes: with the
            # program's own time for it.)
            monkeypatch.setattr(kvm, "SEEN_WITHIN", 20.0)
            fake.state.actions.clear()
            after_the_press(fake, lambda: setattr(fake.state, "signal", True))
            took, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": None}), reply.text
            assert 0.3 <= took < kvm.SEEN_WITHIN, took
    finally:
        fake.stop()


DID_NOT_SEE = "pressed; qKVM did not see what became of it: look at the machine before pressing again"


def test_a_screen_the_wall_cannot_compare_is_not_looked_at_and_that_is_said(tmp_path: Path, seen_in_time: None) -> None:
    # A picture that is no JPEG (no KVM sends one of a screen with a signal: the stand-in's own): nothing to compare it by,
    # so nothing is looked for, and the press is done once the board has let go of the button. Until 0.6.1 it was a plain
    # "done", as where the restart was seen.
    fake = FakeKvm(FakeState(atx=True)).start()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            took, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": DID_NOT_SEE}), reply.text
            assert took < kvm.SEEN_WITHIN
            assert fake.state.actions == ["atx reset"]
    finally:
        fake.stop()


@pytest.mark.parametrize("why", ["none can be started", "none is up in time"])
def test_a_reset_no_video_worker_compared_says_that_nobody_saw_what_became_of_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: str) -> None:
    # The pictures are compared in a video worker, which the first comparison starts: seconds on a busy Windows. Where none was
    # up in the time a reset is looked for, the answer was a plain "done", though nobody had looked. The computer behind this
    # stand-in shows no change either: "done" was no word of a restart.
    in_time = threading.Event()

    def no_worker(*_: Any) -> bytes:
        if why == "none is up in time":
            in_time.wait(300)
        raise video.VideoError("no video worker")

    monkeypatch.setattr(video, "decode_jpeg", no_worker)
    fake = a_comet()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            try:
                _, reply = press(client, device)
            finally:
                in_time.set()
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": DID_NOT_SEE}), reply.text
            assert fake.state.actions == ["atx reset"]  # (pressed once, and only once)
            # The activity log says the same: done, with the word.
            entry = next(one for one in client.get("/api/v1/audit?kind=action").json()["entries"] if one.get("action") == "atx_reset")
            assert (entry["event"], entry.get("note")) == ("action", DID_NOT_SEE), entry
    finally:
        fake.stop()


def test_a_reset_that_was_pressed_is_said_to_be_where_no_thread_can_be_started(tmp_path: Path) -> None:
    # (Neither to compare the picture nor to end the video worker: the press was answered as gone wrong, and stood in no log.)
    fake = a_comet()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            with few_threads(client, 1) as pool:
                _, reply = press(client, device)
                assert pool.refused
                pool.came_free()
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": DID_NOT_SEE}), reply.text
            assert fake.state.actions == ["atx reset"]
            entry = next(one for one in client.get("/api/v1/audit?kind=action").json()["entries"] if one.get("action") == "atx_reset")
            assert (entry["event"], entry.get("note")) == ("action", DID_NOT_SEE), entry
    finally:
        fake.stop()


@pytest.mark.parametrize("whether_on", ["said", "not said"])
def test_a_restart_for_virtual_media_whose_picture_stays_says_pressed_not_restarted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, whether_on: str) -> None:
    # The media box's "Restart it now" presses reset where the machine is on: said "restarted" only once that is seen. And where
    # its board does not say whether it is on, reset is pressed too, which does nothing to a machine that is off: said (0.6.1).
    from tests.test_virtual_media_on_a_kvm import DEBIAN, a_kvm, images, mount

    unknown = ""
    if whether_on == "not said":
        monkeypatch.setattr(kvm, "power_said", lambda atx: None)
        unknown = " (whether it was on was not known: if it was off, it is off still)"
    fake = a_comet(msd=True, msd_images=images({DEBIAN: 700_000}))
    try:
        with wall(tmp_path) as admin:
            device = a_kvm(admin, fake)
            reply = mount(admin, device, restart=True)
            assert reply.status_code == 200, reply.text
            assert reply.json()["note"] == (
                "Its reset button was pressed; its screen was not seen to change within 3 seconds, and some machines keep their "
                f"picture a while through a restart: look at it before pressing again{unknown}; then pick the KVM's drive in its "
                "boot menu where it does not start from it by itself."
            ), reply.json()["note"]
            assert fake.state.actions.count("atx reset") == 1
    finally:
        fake.stop()


def test_a_machine_that_stays_off_is_not_said_switched_on_for_virtual_media(tmp_path: Path) -> None:
    # (It was said "switched on with its power button (pressed, but the computer is still off)".)
    from tests.test_virtual_media_on_a_kvm import DEBIAN, a_kvm, images, mount

    fake = FakeKvm(FakeState(atx=True, computer_on=False, signal=False, msd=True, msd_images=images({DEBIAN: 700_000}))).start()
    try:
        with wall(tmp_path) as admin:
            device = a_kvm(admin, fake)
            reply = mount(admin, device, restart=True)
            assert reply.status_code == 200, reply.text
            assert reply.json()["note"] == (
                "Its power light was out, and its power button was pressed, but its power light stays out; then pick the KVM's drive in its "
                "boot menu where it does not start from it by itself."
            ), reply.json()["note"]
            assert fake.state.actions.count("atx power") == 1 and "atx reset" not in fake.state.actions, fake.state.actions
    finally:
        fake.stop()


# --- 0.4.2: situations the outside review of the Desktop App found in its port of this watch (F6 to F9) -------------------


ANOTHER_COMPUTER = "pressed; another computer came onto its screen, so its restart could not be seen: look at it before pressing again"
SWITCH_UNSAID = (
    "pressed; its screen changed, but its switch did not say which computer is on it, so the change was not taken for its "
    "restart: look at it before pressing again"
)
NOT_SEEN = (
    "pressed; its screen was not seen to change within 3 seconds, and some machines keep their picture a while through a "
    "restart: look at it before pressing again"
)
ITS_OWN = "pressed; the screen of the computer on input 1 changed, as at a restart (the KVM's power board may be wired to another computer)"
AFTER_THE_PRESS = {  # (what is done after the press, on a KVM of two inputs: what the reset is then said to be)
    "another input, its picture": ANOTHER_COMPUTER, "another input, its picture and size": ANOTHER_COMPUTER,
    "its own restart": ITS_OWN, "its own restart, and its switch does not answer": SWITCH_UNSAID,
}  # fmt: skip


def status(client: Any, device: str) -> dict[str, Any]:
    return dict(client.get("/api/v1/status").json()[device])


@pytest.mark.parametrize("after", list(AFTER_THE_PRESS))
def test_a_reset_is_not_judged_by_another_computers_screen(tmp_path: Path, after: str, seen_in_time: None) -> None:
    # F6: after the press, the KVM's switch puts another input on screen (at its own buttons, say), whose picture differs,
    # and maybe its size; the computer that was reset shows no change. What the other computer shows is no word of the
    # restart: never said "restarted" on it. Its own restart, on the input that was on screen, is, with whose screen it was
    # that changed (0.5.0: the board may be wired to another computer than the one on screen); and a change that its switch,
    # read after it, does not say is of that input is said as such.
    fake = a_comet(ports=[BLUE, BLACK])
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            wait_until(lambda: (status(client, device).get("ports") or {}).get("active") == 0, "the wall never saw its first input on screen")

            def changed() -> None:
                if after.startswith("another input"):
                    fake.state.active_port = 1  # (its switch first: whatever shows the other's screen comes after it)
                if after.endswith("and size"):
                    fake.state.width, fake.state.height = 1280, 1024
                if after.endswith("does not answer"):
                    fake.state.switch_reply = "bad_gateway"
                fake.state.picture = a_jpeg(BLACK)

            after_the_press(fake, changed)
            _, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": AFTER_THE_PRESS[after]}), reply.text
            assert fake.state.actions == ["atx reset"]
    finally:
        fake.stop()


AT_THE_PRESS = {  # (how its switch is at the press, on a KVM of two inputs, and what is done after: the note)
    "its switch does not answer, then its own restart": ("bad_gateway", 0.0, None, True, SWITCH_UNSAID),
    "its switch says it has none, then its own restart": ("empty", 0.0, None, True, SWITCH_UNSAID),
    "its switch is slow beside a slow picture, then its own restart": ("", 3.5, 1.6, True, SWITCH_UNSAID),
    "its switch does not answer, and nothing changes": ("bad_gateway", 0.0, None, False, NOT_SEEN),
}  # fmt: skip


@pytest.mark.parametrize("case", list(AT_THE_PRESS))
def test_a_reset_whose_switch_does_not_say_at_the_press_is_still_judged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    # The review of 0.4.2: on a KVM of several inputs, a switch that did not say which input was on screen at the press
    # (no answer, its word that it has none, or late beside a slow picture) left the reset looked at by nothing, and said
    # done. The screen is judged all the same; a change of it is not taken for the restart, not knowing whose it is.
    reply_said, holds, picture_holds, changes, note = AT_THE_PRESS[case]
    if changes:  # (see `seen_in_time`)
        monkeypatch.setattr(kvm, "SEEN_WITHIN", 20.0)
    if holds:  # (the time for the screen before the press is what this one is about: enough for one answer of the switch, not two)
        monkeypatch.setattr(kvm, "RESET_BEFORE_WITHIN", 6.0)
    fake = a_comet(ports=[BLUE, BLACK])
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            wait_until(lambda: (status(client, device).get("ports") or {}).get("active") == 0, "the wall never saw its first input on screen")
            fake.state.switch_reply, fake.state.switch_holds = reply_said, holds
            if picture_holds is not None:
                fake.state.snapshot_holds = [picture_holds]  # (the picture before the press)
            if changes:
                after_the_press(fake, lambda: setattr(fake.state, "picture", a_jpeg(BLACK)))
            _, reply = press(client, device)
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": note}), reply.text
            assert fake.state.actions == ["atx reset"]
    finally:
        fake.stop()


@pytest.mark.parametrize(("said", "known"), [((0, 0), 0), ((0, 1), None), ((1, 0), None)])
def test_the_input_at_a_resets_press_is_known_only_where_both_reads_of_its_switch_agree(said: tuple[int, int], known: int | None) -> None:
    # The recheck of 0.4.2 (C): on a KVM of several inputs its switch is read beside the picture before the press, and again
    # after it; where the two say different inputs (somebody switched at the KVM's buttons between), which computer the
    # picture is of is not known, and a change after the press is not taken for its restart (SWITCH_UNSAID).
    picture = a_jpeg(BLUE)

    async def run() -> kvm.Screen | None:
        device = kvm.KvmDevice(kvm.DeviceSpec("dev", "A Comet", "http://127.0.0.1:9", "admin", "secret"))
        reads = iter(said)

        async def input_on_screen() -> int | None:
            return next(reads)

        async def screen_now() -> kvm.Screen:
            return kvm.Screen(True, (640, 480), picture)

        device.several_inputs = lambda: True  # type: ignore[method-assign]
        device._input_on_screen = input_on_screen  # type: ignore[method-assign]
        device._screen_now = screen_now  # type: ignore[method-assign]
        try:
            return await device._screen_before()
        finally:
            await device.close()

    assert asyncio.run(run()) == kvm.Screen(True, (640, 480), picture, known, several=True)


def test_another_viewers_picture_from_before_the_press_is_no_look_after_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # F7: a viewer asked for a picture of the same size as a reset reads, before the press; the screen changed after that
    # (still before the press); the viewer's picture, of the screen as it was, comes back after the press. It is no look at
    # the screen after the press: the screen stays as it was at the press, and the restart is said not seen.
    # (The viewer waits for its picture however long the press takes. Told to ask again after the wall's second and a half, or
    # given its picture just before that: which of the two it was decided what a second question at the end got.)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 60.0)
    fake = a_comet()
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            wait_until(lambda: status(client, device)["state"] == "online", "it was never seen")
            before, comes = fake.state.picture, threading.Event()
            fake.state.snapshot_holds = [comes]
            asked = len(fake.state.snapshots_at)
            shown: list[bytes] = []

            def looks() -> None:
                shown.append(client.get(f"/api/v1/devices/{device}/snapshot", params={"w": int(kvm.RESET_TIER)}).content)

            viewer = threading.Thread(target=looks, daemon=True)
            viewer.start()
            wait_until(lambda: len(fake.state.snapshots_at) > asked, "the viewer's picture was never asked for")
            fake.state.picture = a_jpeg(BLACK)  # (the screen as it is from now on, through the press and after it)
            pressed: list[float] = []
            came: list[float] = []

            def seen_pressed() -> None:
                wait_until(lambda: "atx reset" in fake.state.actions, "reset was never pressed", timeout=30)
                pressed.append(time.monotonic())
                time.sleep(0.3)
                came.append(time.monotonic())
                comes.set()

            watching = threading.Thread(target=seen_pressed, daemon=True)
            watching.start()
            _, reply = press(client, device)
            answered = time.monotonic()
            viewer.join(30)
            watching.join(30)
            assert reply.status_code == 200, reply.text
            assert reply.json()["note"] == (
                "pressed; its screen was not seen to change within 3 seconds, and some machines keep their picture a while "
                "through a restart: look at it before pressing again"
            ), reply.json()
            # (It was so: the viewer's picture came back after the press and before its answer, and it was of the screen before.)
            assert pressed and came and pressed[0] < came[0] < answered, (pressed, came, answered)
            assert shown == [before]  # (what that viewer was shown)
    finally:
        fake.stop()


def test_a_resets_looks_go_at_their_pace_however_long_each_takes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # F8: every picture takes 1.6 s to come, and the screen is to be looked at every second. Each look begins that long after
    # the one before it began (or as soon as a slower one is over), not a second after it ended: 2.6 s between two let a
    # restart whose screen went and came back in between go unseen.
    slow, every = 1.6, 1.0
    monkeypatch.setattr(kvm, "RESET_LOOK_EVERY", every)
    monkeypatch.setattr(kvm, "SEEN_WITHIN", 8.0)  # (room for three looks or more, after a video worker that is slow to start)
    fake = a_comet(slow_snapshot=slow)
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            wait_until(lambda: status(client, device)["state"] == "online", "it was never seen")
            asked = len(fake.state.snapshots_at)  # (the next is the picture before the press; the looks after it follow)
            with Standstills() as stood:
                _, reply = press(client, device)
            assert reply.status_code == 200, reply.text
            assert reply.json()["note"] == (
                "pressed; its screen was not seen to change within 8 seconds, and some machines keep their picture a while "
                "through a restart: look at it before pressing again"
            ), reply.json()
            looks = fake.state.snapshots_at[asked + 1 :]
            gaps = [round(later - earlier - stood.between(earlier, later), 2) for earlier, later in itertools.pairwise(looks)]  # (less what the computer stood still)
            # Paced from the end of each look, two are at least slow + every apart (less a tick of a coarse clock); a quarter of
            # a second below that leaves the rest of a look (its streamer's word, the picture read in the video worker) three
            # quarters of a second on a slow machine.
            assert gaps and all(gap < slow + every - 0.25 for gap in gaps), f"seconds between the starts of two looks: {gaps}"
            assert len(gaps) >= 2, f"seconds between the starts of two looks: {gaps}"
    finally:
        fake.stop()


@pytest.mark.parametrize("case", ["its signal went", "its signal came", "its signal went, and a look begun before answers after"])
def test_what_a_resets_look_heard_of_the_signal_is_the_kvms_last_word(tmp_path: Path, case: str, seen_in_time: None) -> None:
    # F9: a reset's look reads the KVM's streamer, which says the signal went (or came) with the restart, while the tile
    # still says what the look before the press heard. That is the KVM's last word on it: where its streamer says nothing
    # after (stock kvmd's, once nobody holds it), the tile goes by it, and does not go back to what was said before the press;
    # nor to what a look said that read the streamer before the press and answered after the reset's look.
    # (Its streamer runs until then, as for a viewer of its own page, whatever the wall's own line does: `streamer_grace`.)
    went = "went" in case
    running = {"streamer_until": time.monotonic() + 600, "streamer_grace": 600.0}
    fake = a_comet(stock=True, atx_words=False, signal=went, restart_signal=not went, rests_after_restart=1, **running)
    try:
        with wall(tmp_path) as client:
            device = add(client, fake.url)
            was, then = ("online", "no_signal") if went else ("no_signal", "online")
            wait_until(lambda: status(client, device)["state"] == was, f"it was never seen as {was}")
            if "a look begun before" in case:
                # A look under way through the press: its streamer read before it, the rest held until after it.
                fake.state.slow["/api/info"] = 60.0
                asked = list(fake.state.asked).count("GET /api/info")
                # (Each status asked for starts a look, STATUS_TTL being 0, once the one before is over: until one is held.)
                wait_until(lambda: bool(status(client, device)) and list(fake.state.asked).count("GET /api/info") > asked, "no look was under way")
            _, reply = press(client, device)
            fake.state.slow.clear()
            assert (reply.status_code, reply.json()) == (200, {"ok": True, "note": None}), reply.text  # (seen by its signal)
            # (Its streamer says nothing from then on: what the tile says is the reset's look's word, or the one before it.)
            deadline = time.monotonic() + 5.0
            while (now := status(client, device)["state"]) != then:
                assert time.monotonic() < deadline, f"the tile said {now!r} after its streamer said the signal {'went' if went else 'came'}"
                time.sleep(0.05)
            assert fake.state.streamer_answers_left == 0  # (it did say nothing after)
    finally:
        fake.state.slow.clear()
        fake.stop()
