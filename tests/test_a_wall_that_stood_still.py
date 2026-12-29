"""A wall whose own computer stood still for some seconds (a virtual machine that is paused or moved, a PC with no time for it),
beside a JetKVM that sent its video all along.

A JetKVM that sends no picture for five seconds is taken for one that is gone: its tile says "offline", and what is held on it
is let go of. That is five seconds in which the wall could have seen one. What the wall itself stood still does not count, nor
does a picture that has come and waits to be decoded; a JetKVM that falls silent is gone as soon as ever.
"""

from __future__ import annotations

import asyncio
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import jetkvm, kvm, update, vault, video
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.test_a_jetkvm_whose_packets_are_lost import until, with_a_wall


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")


def said_of(held: jetkvm._Session) -> str:
    return " ".join(str(error) for error in (held.error, held.lost) if error is not None)


def test_a_jetkvm_that_sent_all_along_while_the_wall_stood_still_is_not_said_to_have_stopped() -> None:
    # Its tile said "offline, The JetKVM stopped sending video" for four seconds, and the keys held were let go of.
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        failures = wall._failures
        wall.say("absMouseReport", {"x": 10, "y": 20, "buttons": 1}, on=held)
        await until(lambda: jet.state.buttons == 1, "the button never went down", 10)
        time.sleep(6.5)  # noqa: ASYNC251 (the wall's loop; the stand-in has a thread of its own, as a JetKVM has a computer of its own)
        woke = time.monotonic()
        await until(lambda: held.frame_at > woke + 1.5 or held.done.is_set(), "no picture came any more", 15)
        assert not held.done.is_set() and held.lost is None and held.anew is None, (said_of(held), held.anew)
        assert wall._session is held and wall._failures == failures and jet.state.buttons == 1 and jet.state.sessions == 1

    with_a_wall(jet, test)


def test_a_jetkvm_that_falls_silent_is_gone_after_five_seconds() -> None:
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        jet.state.frozen = True
        await until(held.done.is_set, "a silent JetKVM was never taken for gone", 20)
        silent, seen = time.monotonic() - held.frame_at, held.own.seen_since(held.frame_at)
        assert "stopped sending video" in said_of(held) and held.anew is None, (said_of(held), held.anew)
        assert silent >= 5.0 and seen < 8.0, (silent, seen)  # (looked at once a second; a busy computer may stand still here too)

    with_a_wall(jet, test)


def test_a_jetkvm_silent_while_the_wall_stood_still_is_gone_after_five_seconds_the_wall_could_see() -> None:
    # (Not five seconds from its waking on either: what it saw before counts.)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        jet.state.frozen = True
        await until(lambda: time.monotonic() - held.frame_at > 3.0, "pictures went on", 20)
        time.sleep(4.0)  # noqa: ASYNC251 (as above)
        woke = time.monotonic()
        await until(held.done.is_set, "a silent JetKVM was never taken for gone", 20)
        silent, seen = time.monotonic() - held.frame_at, held.own.seen_since(woke)
        assert "stopped sending video" in said_of(held), (said_of(held), held.anew)
        assert silent > 8.4 and seen < 4.9, (silent, seen)  # (five, and the four but for the half second between two looks)

    with_a_wall(jet, test)


def test_a_jetkvm_whose_key_frame_is_waited_for_as_the_wall_stands_still_is_not_said_to_have_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    # Its video comes all along, and is let go of up to a key frame it does not send: known by the newest packet, which is old as
    # the wall wakes. (Waited for longer than the standstill: a few before it were made anew for that a moment ago.)
    from aiortc import rtcrtpsender
    from aiortc.codecs import h264

    monkeypatch.setattr(rtcrtpsender.RTCRtpSender, "_send_keyframe", lambda self: None)
    monkeypatch.setattr(h264, "clamp_bitrate", lambda bitrate: h264.DEFAULT_BITRATE)  # (a rate that moves starts the encoder afresh, with a key frame)
    jet = FakeJetKvm(JetState(width=640, height=360, still=True))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        monkeypatch.setitem(jetkvm._DEAF, wall.spec.base_url, (3, time.monotonic()))  # (forty seconds)
        assert held.decoding is not None
        held.decoding.awaiting_key_frame = True
        await until(lambda: held.own.seen_since(held.frame_at) > 5.5, "pictures went on", 20)
        assert not held.done.is_set(), (said_of(held), held.anew)
        jet.state.pictures_left = 0  # (a virtual machine paused: what is sent meanwhile is lost, and none of it waits to be read)
        await asyncio.sleep(0.3)
        time.sleep(6.5)  # noqa: ASYNC251 (as above)
        jet.state.pictures_left = None
        await asyncio.sleep(3.0)
        assert held.decoding.awaiting_key_frame, "a key frame came"
        assert not held.done.is_set() and held.lost is None and held.anew is None, (said_of(held), held.anew)

    with_a_wall(jet, test)


def test_a_jetkvm_whose_key_frame_has_come_and_is_being_decoded_is_not_said_to_have_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    # Decoding fell behind, and the JetKVM was asked for a key frame. After a connection or two made anew for that the wall waits longer
    # for one than five seconds (DEAF_MOST). One that came then, and took a busy computer a moment to decode, was no picture
    # yet and none waited for any more: the JetKVM had "stopped sending video".
    from aiortc import rtcrtpsender
    from aiortc.codecs import h264

    asked: list[Any] = []
    slow = threading.Event()  # (set until decoding has fallen behind, however many units may wait)
    key_at, decoded_at = [0.0], [0.0]
    real = video.H264Decoder.decode

    def decode(self: Any, encoded: Any) -> Any:
        if slow.is_set():
            time.sleep(0.3)
        elif key_at[0] and not decoded_at[0] and video.key_frame(encoded.data):
            time.sleep(1.0)
            decoded_at[0] = time.monotonic()
        return real(self, encoded)

    monkeypatch.setattr(rtcrtpsender.RTCRtpSender, "_send_keyframe", lambda self: asked.append(self))
    monkeypatch.setattr(h264, "clamp_bitrate", lambda bitrate: h264.DEFAULT_BITRATE)  # (a rate that moves starts the encoder afresh, with a key frame)
    monkeypatch.setattr(video.H264Decoder, "decode", decode)
    waits = jetkvm._heard_or_woken

    async def often(heard: Any, wake: asyncio.Event) -> Any:
        # (The wall looks once a second, and seldom in just that moment. Here it looks all the while, once decoding fell behind.)
        if not asked:
            return await waits(heard, wake)
        await asyncio.sleep(0.01)
        raise TimeoutError

    monkeypatch.setattr(jetkvm, "_heard_or_woken", often)
    monkeypatch.setattr(jetkvm.JetKvmDevice, "_deaf_wait", lambda self: 40.0)
    jet = FakeJetKvm(JetState(width=640, height=360, still=True))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        failures = wall._failures
        asked.clear()
        slow.set()
        await until(lambda: bool(asked), "decoding never fell behind", 60)
        slow.clear()
        await until(lambda: time.monotonic() - held.frame_at > 6.0 or held.done.is_set(), "pictures went on", 15)
        assert not held.done.is_set(), (said_of(held), held.anew)
        last, key_at[0] = held.frame_at, time.monotonic()
        asked[0]._RTCRtpSender__force_keyframe = True
        while held.frame_at == last and not held.done.is_set() and time.monotonic() - key_at[0] < 10:
            await asyncio.sleep(0.01)
        assert "stopped sending video" not in said_of(held) and wall._failures == failures, (said_of(held), wall._failures - failures)
        assert held.frame_at > last and not held.done.is_set(), (said_of(held), held.anew)

    with_a_wall(jet, test)


def test_a_jetkvm_whose_video_gives_no_picture_is_gone_after_five_seconds_too(monkeypatch: pytest.MonkeyPatch) -> None:
    # (What waits to be decoded counts while it waits, and no longer: else a tile kept such a connection for ever.)
    nothing = [False]
    real = video.H264Decoder.decode
    monkeypatch.setattr(video.H264Decoder, "decode", lambda self, encoded: [] if nothing[0] else real(self, encoded))
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        nothing[0] = True
        await until(held.done.is_set, "a connection without a picture was kept", 20)
        assert "stopped sending video" in said_of(held), (said_of(held), held.anew)
        assert held.own.seen_since(held.frame_at) < 8.5, held.own.seen_since(held.frame_at)

    with_a_wall(jet, test)


@pytest.mark.parametrize("each", [0.03, 0.2])
def test_a_jetkvm_whose_video_keeps_the_decoder_at_work_for_no_picture_is_gone_after_five_seconds_too(monkeypatch: pytest.MonkeyPatch, each: float) -> None:
    # (As above, each unit a moment's work: one of them waits all the while, and the newest has always just come.)
    nothing = [False]
    real = video.H264Decoder.decode

    def decode(self: Any, encoded: Any) -> Any:
        if not nothing[0]:
            return real(self, encoded)
        time.sleep(each)
        return []

    monkeypatch.setattr(video.H264Decoder, "decode", decode)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        nothing[0] = True
        await until(held.done.is_set, "a connection without a picture was kept", 20)
        assert held.own.seen_since(held.frame_at) < 8.5, held.own.seen_since(held.frame_at)

    with_a_wall(jet, test)


def test_a_connection_whose_decoder_never_answers_is_ended_after_five_seconds_too(monkeypatch: pytest.MonkeyPatch) -> None:
    # What comes meanwhile, a key frame among it each time the JetKVM is asked for one, is no sign that the decoder is at work.
    # (The isolated worker's own time for an answer, WORK_WITHIN, would end it as well: here nothing does until it is stopped.)
    hangs: list[jetkvm._Session] = []
    real = video.H264Decoder.decode

    def decode(self: Any, encoded: Any) -> Any:
        while hangs:
            if hangs[0].decoding.stopped:
                raise video.VideoError("the isolated video worker was ended")
            time.sleep(0.02)
        return real(self, encoded)

    monkeypatch.setattr(video.H264Decoder, "decode", decode)
    monkeypatch.setattr(video, "KEY_FRAME_ASK_EVERY", 0.5)
    jet = FakeJetKvm(JetState(width=640, height=360))

    async def test(wall: jetkvm.JetKvmDevice, held: jetkvm._Session) -> None:
        hangs.append(held)
        try:
            await until(held.done.is_set, "a connection whose decoder hung was kept", 20)
            assert held.own.seen_since(held.frame_at) < 8.5, held.own.seen_since(held.frame_at)
            assert held.decoding.let_go > 4, "nothing came while the decoder hung"
        finally:
            hangs.clear()

    with_a_wall(jet, test)


def test_what_has_come_counts_by_the_decoder_at_work_not_by_the_newest_that_came(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(video, "time", SimpleNamespace(monotonic=lambda: now[0]))
    units = video.BoundedDecoderQueue()
    zero = chr(0) * 3
    other, key = ((zero + chr(1) + chr(kind) + "x").encode("latin-1") for kind in (0x41, 0x65))
    assert video.key_frame(key) and not video.key_frame(other)

    def comes(data: bytes, at: float) -> None:
        now[0] = at
        units.put((SimpleNamespace(mimeType="video/h264"), SimpleNamespace(data=data)))

    def taken(at: float) -> float:
        now[0] = at
        return float(units.get_nowait()[2])

    nothing = float("-inf")
    assert units.waiting_since() == nothing
    comes(other, 100.0)
    comes(other, 101.0)
    assert units.waiting_since() == 100.0  # (the one to be taken next, not the newest)
    came = taken(102.0)
    comes(other, 103.0)
    assert came == 100.0 and units.waiting_since() == 102.0  # (at work since: a decoder that hangs grows old there)
    units.decoded(came, True)
    assert units.waiting_since() == 101.0  # (the next one waits)
    units.decoded(taken(104.0), False)
    assert units.waiting_since() == 100.0  # (one like the last, which gave none, is not waited for: the last picture's moment stays)
    units.decoded(taken(105.0), False)
    comes(key, 106.0)
    assert units.waiting_since() == 106.0  # (a key frame may bring one)
    for at in (107.0, 108.0, 109.0):
        units.decoded(taken(at), False)
        comes(key, at)
    assert units.waiting_since() == 100.0  # (after three that gave none: no more)
    units.decoded(taken(110.0), True)
    comes(other, 111.0)
    assert units.waiting_since() == 111.0  # (a picture: all as at first)
