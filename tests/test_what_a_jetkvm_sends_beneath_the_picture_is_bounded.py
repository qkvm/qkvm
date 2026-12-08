"""What a JetKVM sends beneath its picture costs the wall a bounded share of its one event loop, and of its memory.

The review of the move to aiortc 1.17.2 (0.4.1) found, in the WebRTC library, what the move carried over from before:
- H1: its tracker of the packets missing from a stream went through every sequence number a packet jumped over, up to
  32,766 of them, then through each again to forget all but the last 128 (about 10 ms of the event loop a packet);
- M1: each new source (SSRC) a JetKVM sent from cost a libsrtp stream, looked up one by one for every packet after, and
  an entry in each of the receiver's tables, for as long as the connection lasted;
- L1: a stream that stopped while its decoder waited on the isolated worker held the event loop until it was done;
- L2: a copy of the library that said it was the version reviewed, but was changed, was taken as it.
Its recheck found two more:
- M1: its counter of the bitrate that comes went through every millisecond of a silence on the first packet after it,
  about 3 s of the event loop after a night of a dark screen;
- L2: a packet longer than pylibsrtp's buffer ended the connection, from anybody who could send from the device's address.
The boundary (video.install_aiortc_boundary) puts the wall's own in their places.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import queue
import random
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import video


@pytest.fixture(scope="module")
def aiortc() -> SimpleNamespace:
    video.install_aiortc_boundary()  # (as the wall does before it connects to a JetKVM)
    return SimpleNamespace(
        receiver=importlib.import_module("aiortc.rtcrtpreceiver"),
        dtls=importlib.import_module("aiortc.rtcdtlstransport"),
        rtp=importlib.import_module("aiortc.rtp"),
        srtp=importlib.import_module("pylibsrtp"),
        rate=importlib.import_module("aiortc.rate"),
    )


class CountedSet(set[int]):
    """A set that counts what is put in it."""

    def __init__(self) -> None:
        super().__init__()
        self.puts = 0

    def add(self, number: int) -> None:
        self.puts += 1
        super().add(number)


def test_a_jump_of_the_sequence_numbers_costs_the_tracker_no_more_than_what_it_keeps(aiortc: SimpleNamespace) -> None:
    tracker = aiortc.receiver.NackGenerator()  # (the one the receiver makes: looked up by name, the wall's)
    assert type(tracker).__name__ == "BoundedNackGenerator"
    tracker.missing = CountedSet()
    history = aiortc.receiver.RTP_HISTORY_SIZE
    tracker.add(SimpleNamespace(sequence_number=0))
    began, sequence = time.monotonic(), 0
    for _ in range(500):  # (each a jump of half the numbers there are: aiortc's own went through 32,766 a packet, twice)
        sequence = (sequence + 32767) % 65536
        before = tracker.missing.puts
        assert tracker.add(SimpleNamespace(sequence_number=sequence))
        assert tracker.missing.puts - before <= history
        assert len(tracker.missing) <= history
    assert time.monotonic() - began < 2.0, "500 packets took the tracker as long as aiortc's own"


def test_the_tracker_keeps_track_of_and_asks_for_what_aiortcs_own_does(aiortc: SimpleNamespace) -> None:
    ours = aiortc.receiver.NackGenerator()
    theirs = type(ours).__mro__[1]()  # (aiortc's own, which the wall's is made from)
    assert type(theirs).__module__ == "aiortc.rtcrtpreceiver" and type(theirs).__name__ == "NackGenerator"
    pick, sequence = random.Random(41), 65000  # (from near the end of the numbers: they wrap)
    steps = [1] * 30 + [2, 3, 5, -1, -2, -3, -7, 0, 127, 128, 129, 130, 200, 1000, -1000, 32767, 40000]
    for _ in range(4000):
        sequence = (sequence + pick.choice(steps)) % 65536
        packet = SimpleNamespace(sequence_number=sequence)
        assert ours.add(packet) == theirs.add(packet)
        assert (ours.max_seq, ours.missing) == (theirs.max_seq, theirs.missing)


def test_the_first_packet_after_a_night_of_a_dark_screen_costs_the_wall_no_more_than_any(aiortc: SimpleNamespace) -> None:
    estimator = aiortc.rate.RemoteBitrateEstimator()  # (as the receiver makes it, for a sender that says when it sent)
    assert type(estimator.incoming_bitrate).__name__ == "BoundedRateCounter"
    estimator.add(arrival_time_ms=1_000, abs_send_time=0, payload_size=1200, ssrc=1)
    began = time.monotonic()
    estimator.add(arrival_time_ms=1_000 + 8 * 3600 * 1000, abs_send_time=1 << 18, payload_size=1200, ssrc=1)
    assert time.monotonic() - began < 0.25, "the first packet after 8 hours went through every millisecond of them"


def test_the_rate_counter_counts_what_aiortcs_own_does(aiortc: SimpleNamespace) -> None:
    ours = aiortc.rate.RateCounter(1000, 8000)
    theirs = type(ours).__mro__[1](1000, 8000)  # (aiortc's own, which the wall's is made from)
    assert type(theirs).__module__ == "aiortc.rate" and type(theirs).__name__ == "RateCounter"
    pick, now = random.Random(41), 5_000
    for _ in range(3000):
        now += pick.choice([0, 1, 2, 5, 30, 400, 999, 1000, 1001, 1500, 7000, 40_000])
        if pick.random() < 0.8:
            size = pick.randrange(1, 1500)
            ours.add(size, now)
            theirs.add(size, now)
        assert ours.rate(now) == theirs.rate(now)
        assert (ours._origin_ms, ours._origin_index, ours._total.count, ours._total.value) == (
            theirs._origin_ms, theirs._origin_index, theirs._total.count, theirs._total.value)
        assert [(b.count, b.value) for b in ours._buckets] == [(b.count, b.value) for b in theirs._buckets]


def protecting(aiortc: SimpleNamespace, key: bytes) -> tuple[Any, Any]:
    """Both ends of a connection's SRTP, as aiortc's DTLS transport makes them (its module's `Session`: the wall's)."""
    policy = aiortc.srtp.Policy
    sender = aiortc.srtp.Session(policy(key=key, ssrc_type=policy.SSRC_ANY_OUTBOUND, srtp_profile=policy.SRTP_PROFILE_AES128_CM_SHA1_80))
    opener = aiortc.dtls.Session(policy(key=key, ssrc_type=policy.SSRC_ANY_INBOUND, srtp_profile=policy.SRTP_PROFILE_AES128_CM_SHA1_80))
    return sender, opener


def rtp(aiortc: SimpleNamespace, source: int, sequence: int) -> bytes:
    return bytes(aiortc.rtp.RtpPacket(payload_type=96, sequence_number=sequence, timestamp=sequence * 3000, ssrc=source, payload=b"\x65" * 40).serialize())


def test_packets_from_more_sources_than_a_jetkvm_sends_from_are_not_opened(aiortc: SimpleNamespace) -> None:
    sender, opener = protecting(aiortc, os.urandom(30))
    assert type(opener).__name__ == "FewSourcesSession"
    sources = [0x1000 + n for n in range(video.SOURCES_PER_CONNECTION)]
    for at, source in enumerate(sources):
        assert opener.unprotect(sender.protect(rtp(aiortc, source, 1))) == rtp(aiortc, source, 1), at
    # One more: refused as libsrtp refuses a packet (aiortc lets go of it and goes on), before libsrtp sees it.
    with pytest.raises(aiortc.srtp.Error):
        opener.unprotect(sender.protect(rtp(aiortc, 0x9999, 1)))
    with pytest.raises(aiortc.srtp.Error):
        opener.unprotect_rtcp(sender.protect_rtcp(bytes(aiortc.rtp.RtcpRrPacket(ssrc=0x9998))))
    # Those it has had go on, their pictures and their reports alike.
    assert opener.unprotect(sender.protect(rtp(aiortc, sources[0], 2))) == rtp(aiortc, sources[0], 2)
    report = bytes(aiortc.rtp.RtcpRrPacket(ssrc=sources[1]))
    assert opener.unprotect_rtcp(sender.protect_rtcp(report)) == report


def test_a_packet_longer_than_any_is_let_go_of_and_the_connection_goes_on(aiortc: SimpleNamespace) -> None:
    sender, opener = protecting(aiortc, os.urandom(30))
    with pytest.raises(aiortc.srtp.Error):  # (what aiortc lets go of: pylibsrtp's own ValueError ended the connection)
        opener.unprotect(rtp(aiortc, 0x2000, 1) + os.urandom(1500))
    with pytest.raises(aiortc.srtp.Error):
        opener.unprotect_rtcp(bytes(aiortc.rtp.RtcpRrPacket(ssrc=0x2000)) + os.urandom(1500))
    full = rtp(aiortc, 0x2000, 2)[:12] + bytes([0x65]) * 1188  # (a packet as full as a JetKVM's: 1200 bytes)
    assert opener.unprotect(sender.protect(full)) == full


def test_packets_made_up_on_the_way_take_up_no_place_of_a_source(aiortc: SimpleNamespace) -> None:
    sender, opener = protecting(aiortc, os.urandom(30))
    for source in range(0x5000, 0x5000 + 200):  # (from sources of their own, not made with the connection's key)
        with pytest.raises(aiortc.srtp.Error):
            opener.unprotect(rtp(aiortc, source, 1) + os.urandom(10))
    for source in range(0x7000, 0x7000 + video.SOURCES_PER_CONNECTION):
        assert opener.unprotect(sender.protect(rtp(aiortc, source, 1))) == rtp(aiortc, source, 1)


class StuckWorker:
    """An isolated worker that, asked to decode, answers only once it is ended (as a real one in a long exchange)."""

    def __init__(self) -> None:
        self.asked = threading.Event()
        self.ended = threading.Event()

    def request(self, *args: Any, **kwargs: Any) -> tuple[int, int, int, bytes]:
        self.asked.set()
        if self.ended.wait(30):
            raise video.VideoError("video worker failed, timed out, or returned invalid data")
        return 0, 0, 0, b""

    def interrupt(self) -> None:
        self.ended.set()

    def close(self) -> None:
        # (A real one's close waits for its process, and on Windows may wait for another qKVM's hold of the station.)
        self.ended.set()
        time.sleep(3)


def test_a_stream_stopped_while_its_decoder_waits_on_the_worker_lets_go_at_once() -> None:
    worker = StuckWorker()
    units = video.BoundedDecoderQueue(worker)  # type: ignore[arg-type]
    loop = asyncio.new_event_loop()
    try:
        decoding = threading.Thread(target=video.decoder_worker, args=(loop, units, queue.Queue()), daemon=True)
        decoding.start()
        units.put((SimpleNamespace(mimeType="video/H264"), SimpleNamespace(data=b"\x00\x00\x01\x65" + b"\x00" * 100, timestamp=1)))
        assert worker.asked.wait(10)
        # What the receiver does as the stream stops (the sender said it ended it, or the connection ended), on the event
        # loop: the stop, then a join of the decoder thread.
        began = time.monotonic()
        units.put(None)
        decoding.join(10)
        assert not decoding.is_alive() and time.monotonic() - began < 2.0, "the decoder thread held the stop until the worker was done"
        assert units.ended == "ended"
    finally:
        worker.ended.set()
        loop.close()


@pytest.mark.parametrize("changed", ["receive", "__init__", "_setup_srtp"])
def test_a_webrtc_library_said_to_be_the_reviewed_one_but_changed_is_refused(
    aiortc: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, changed: str
) -> None:
    def elsewhere(*args: Any, **kwargs: Any) -> None:  # (looks up nothing the boundary puts in place)
        return None

    owner = aiortc.dtls.RTCDtlsTransport if changed == "_setup_srtp" else aiortc.receiver.RTCRtpReceiver
    monkeypatch.setattr(owner, changed, elsewhere)
    with pytest.raises(video.VideoError, match="not been verified"):
        video.install_aiortc_boundary()
