"""A JetKVM whose video loses packets on the way, or is no video at all, over the real WebRTC library on both sides.

Since aiortc 1.18 (0.5.0) the library's receiver lets go of a stream after a packet that never came, up to the next key
frame, which it asks the JetKVM for: a picture made of what is left would show a screen that never was. A real JetKVM sends
a key frame twice a second by itself. To the wall that is what its own queue does where decoding falls behind: the
connection stays, its keys and its viewer with it, and a JetKVM that sends no key frame is not one that stopped sending.
"""

from __future__ import annotations

import asyncio
import os
import random
import time
from collections.abc import Callable
from typing import Any

import pytest

from qkvm import jetkvm, kvm, update, vault, video
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.standstills import once_more_where_it_stood_still


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


@pytest.fixture
def lose(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Set its number to N: the next N packets of the stand-in's video never arrive, and none is sent again when asked for."""
    from aiortc import rtcdtlstransport, rtcrtpsender

    left = [0]
    real = rtcdtlstransport.RTCDtlsTransport._send_rtp

    async def send(self: Any, data: bytes) -> None:
        if left[0] > 0 and not rtcdtlstransport.is_rtcp(data):  # (the wall sends no video of its own: these are the stand-in's)
            left[0] -= 1
            return
        await real(self, data)

    async def never(self: Any, sequence_number: int) -> None:
        return None

    monkeypatch.setattr(rtcdtlstransport.RTCDtlsTransport, "_send_rtp", send)
    monkeypatch.setattr(rtcrtpsender.RTCRtpSender, "_retransmit", never)
    return left


def with_a_wall(jet: FakeJetKvm, test: Callable[[jetkvm.JetKvmDevice, jetkvm._Session], Any]) -> None:
    """`test(wall, session)` once the wall has the first picture of a JetKVM."""

    async def run() -> None:
        wall = jetkvm.JetKvmDevice(kvm.DeviceSpec("w", "the wall", jet.url, "", "secret", kind="jetkvm"))
        try:
            began = time.monotonic()
            while True:
                try:
                    held = await wall.input_ready()
                    break
                except kvm.KvmError as not_yet:  # (its video worker can take longer than the wall waits, on a busy computer)
                    if not_yet.code not in ("timeout", "no_stream") or time.monotonic() - began > 120:
                        raise
            assert isinstance(held, jetkvm._Session)
            await until(lambda: held.frame is not None or held.done.is_set(), "no first picture", 20)
            assert not held.done.is_set(), held.error
            await test(wall, held)
        finally:
            await wall.close()

    jet.start()
    try:
        asyncio.run(run())
    finally:
        jet.stop()


async def until(happened: Callable[[], bool], what: str, within: float) -> None:
    give_up = time.monotonic() + within
    while not happened():
        assert time.monotonic() < give_up, what
        await asyncio.sleep(0.05)


def test_a_packet_lost_for_good_holds_the_picture_up_to_a_key_frame_and_the_connection_stays(lose: list[int]) -> None:
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        wall.say("absMouseReport", {"x": 10, "y": 20, "buttons": 1}, on=held)
        await until(lambda: jet.state.buttons == 1, "the button never went down", 10)
        lose[0] = 1
        await until(lambda: lose[0] == 0, "nothing was lost", 10)
        lost = time.monotonic()
        # (Waited for a second, then given up on; the key frame asked for then is the next picture.)
        await until(lambda: held.frame_at > lost + 1.0 or held.done.is_set(), "no picture came after the key frame", 15)
        assert wall._session is held and held.live and held.lost is None, held.lost
        assert jet.state.buttons == 1 and jet.state.sessions == 1
        assert not video.held_back(held.pc.getTransceivers()[0].receiver)

    with_a_wall(jet, test)


@once_more_where_it_stood_still("a video that comes is told from one that stopped by how long ago its last packet came")
def test_a_jetkvm_deaf_to_the_librarys_requests_for_a_key_frame_is_not_taken_for_one_that_stopped(lose: list[int], monkeypatch: pytest.MonkeyPatch) -> None:
    # Its video comes, and all of it is let go of up to a key frame it does not send (the stand-in by itself: one in
    # twenty-five seconds). Said "The JetKVM stopped sending video", it was counted as down: a new connection begins with a
    # key frame, and is made without that.
    from aiortc import rtcrtpsender
    from aiortc.codecs import h264

    monkeypatch.setattr(rtcrtpsender.RTCRtpSender, "_send_keyframe", lambda self: None)
    monkeypatch.setattr(h264, "clamp_bitrate", lambda bitrate: h264.DEFAULT_BITRATE)  # (a rate that moves starts the encoder afresh, with a key frame)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        failures = wall._failures
        lose[0] = 1
        await until(held.done.is_set, "the connection went on without a picture", 20)
        said = " ".join(str(error) for error in (held.error, held.lost) if error is not None)
        assert "stopped sending video" not in said and wall._failures == failures, (said, wall._failures - failures)
        assert held.anew is not None and "no key frame" in held.anew, (held.anew, said)

    with_a_wall(jet, test)


def test_a_jetkvm_that_stops_after_a_lost_packet_is_said_to_have_stopped(lose: list[int]) -> None:
    # (The same wait, and nothing comes any more: its power went, say. That is no JetKVM deaf to requests.)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        lose[0] = 1
        await until(lambda: lose[0] == 0, "nothing was lost", 10)
        await asyncio.sleep(0.25)  # (a picture or two behind the lost one, held for it)
        jet.state.frozen = True
        await until(held.done.is_set, "the connection went on without a picture", 20)
        assert held.anew is None and held.error is not None and "stopped sending video" in held.error.message, (held.anew, held.error)

    with_a_wall(jet, test)


def fell_behind(held: jetkvm._Session) -> None:
    """Decoding fell behind the JetKVM's video, as on a busy computer: what comes is let go of up to a key frame."""
    assert held.decoding is not None
    held.decoding.awaiting_key_frame = True


def test_a_jetkvm_whose_power_goes_while_a_key_frame_is_waited_for_is_said_to_have_stopped() -> None:
    # (It was taken for a JetKVM deaf to requests for a key frame, and connected to anew: its tile said "offline" after fifteen
    # seconds in place of seven, and kept its last picture for twelve of them.)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        jet.state.frozen = True
        fell_behind(held)
        await until(held.done.is_set, "the connection went on without a picture", 20)
        assert held.anew is None and held.error is not None and "stopped sending video" in held.error.message, (held.anew, held.error)

    with_a_wall(jet, test)


def test_a_screen_that_goes_to_sleep_while_a_key_frame_is_waited_for_keeps_its_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    # (Nothing comes of a screen asleep, no key frame either: the connection was made anew for it, the keys held let go of.)
    monkeypatch.setattr(jetkvm, "FRAME_STALE", 2.0)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        jet.state.pictures_left = 0  # (no picture more, nor the key frame one could be)
        fell_behind(held)
        jet.say_signal(False)
        await until(lambda: held.ready_said is False, "the screen asleep was not said", 10)
        await asyncio.sleep(6.0)
        assert held.decoding is not None and held.decoding.awaiting_key_frame, "a key frame came"
        assert not held.done.is_set() and held.anew is None and jet.state.sessions == 1, (held.anew, held.error)

    with_a_wall(jet, test)


def test_a_slow_stream_that_waits_for_a_key_frame_is_not_taken_for_one_that_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    # A picture every three seconds, longer apart than a stream that comes is taken to be silent for (video.STILL_COMES), and
    # no key frame when asked: a JetKVM that is deaf to that, not one that stopped.
    from aiortc import rtcrtpsender
    from aiortc.codecs import h264

    monkeypatch.setattr(rtcrtpsender.RTCRtpSender, "_send_keyframe", lambda self: None)
    monkeypatch.setattr(h264, "clamp_bitrate", lambda bitrate: h264.DEFAULT_BITRATE)  # (a rate that moves starts the encoder afresh, with a key frame)
    jet = FakeJetKvm(JetState(width=640, height=360, still=True))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        jet.state.pictures_left = 0
        fell_behind(held)
        began = time.monotonic()
        while not held.done.is_set() and time.monotonic() - began < 30:
            jet.state.pictures_left = 1
            next_one = time.monotonic() + 3.0
            while time.monotonic() < next_one and not held.done.is_set():
                await asyncio.sleep(0.05)
        assert held.anew is not None and "no key frame" in held.anew and held.lost is None, (held.anew, held.error, held.lost)

    with_a_wall(jet, test)


def test_a_stream_of_nonsense_meets_the_isolated_decoder_alone_and_the_picture_comes_back(monkeypatch: pytest.MonkeyPatch) -> None:
    # A taken-over JetKVM: for some seconds its video is nonsense that begins as key frames do, so that all of it goes on to
    # be decoded, each picture up to some 100 KB. No decoder is made in the wall's own process, the worker that decodes is
    # another process, the wall's loop goes on, and once the stream is video again its picture is shown.
    from aiortc.codecs import h264, opus, vpx

    made: list[str] = []
    for kind in (h264.H264Decoder, vpx.Vp8Decoder, opus.OpusDecoder):
        monkeypatch.setattr(kind, "__init__", lambda self, kind=kind: made.append(kind.__name__))
    pick, nonsense, sent = random.Random(50), [False], [0]
    real = h264.H264Encoder.encode

    def encode(self: Any, frame: Any, **how: Any) -> Any:
        payloads, timestamp = real(self, frame, **how)
        if not nonsense[0]:
            return payloads, timestamp
        sent[0] += 1
        self.reset()  # (the first picture after the nonsense is a key frame)
        parameters = bytes([24, 0, 4, 0x67, 0x42, 0xC0, 0x1F, 0, 4, 0x68, 0xCE, 0x3C, 0x80])
        slices = [bytes([0x7C, start | 5]) + os.urandom(pick.randrange(1, 1100)) for start in [0x80] + [0] * pick.randrange(1, 180) + [0x40]]
        kinds = [[parameters, *slices], [parameters + os.urandom(3)], [b"\x67" + os.urandom(900), *slices], [bytes([24]) + b"\x00\x00" * 500, parameters]]
        return pick.choice(kinds), timestamp

    monkeypatch.setattr(h264.H264Encoder, "encode", encode)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        worker = held.video_worker
        assert worker._process.pid != os.getpid()
        asked = worker.request
        units = [0]

        def request(op: int, *args: Any, **kwargs: Any) -> Any:
            units[0] += op == 2
            return asked(op, *args, **kwargs)

        worker.request = request
        nonsense[0] = True
        slowest, began = 0.0, time.monotonic()
        while time.monotonic() - began < 4 and not held.done.is_set():
            at = time.monotonic()
            await asyncio.sleep(0.01)
            slowest = max(slowest, time.monotonic() - at)
        assert sent[0] > 5 and units[0] > 5, (sent, units)  # (it did go on to be decoded)
        assert slowest < 2.0, f"the loop was held for {slowest:.2f} s"
        nonsense[0] = False
        fresh = time.monotonic()

        def back() -> bool:
            session = wall._session
            return session is not None and session.frame is not None and session.frame_at > fresh

        give_up = time.monotonic() + 40
        while not back():
            assert time.monotonic() < give_up, (held.lost, held.error)
            try:
                await wall.input_ready()  # (watched: connected again where the nonsense ended the connection)
            except kvm.KvmError:
                pass
            await asyncio.sleep(0.1)

    with_a_wall(jet, test)
    assert made == []
