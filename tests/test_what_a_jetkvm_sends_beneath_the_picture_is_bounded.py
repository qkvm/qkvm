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

The move to aiortc 1.18.0 (0.5.0) added to what the receiver does by itself, all of it held to the same here: its tracker
keeps 512 packets and forgets them by time too; it lets go of every unit up to a key frame, looked for in each on the event
loop (its own look held the loop some 15 ms for a unit of nothing but start codes, and let go of parameter sets sent
apart); and a timer of its own gives up on packets that never came.

And before the picture: of the certificates a JetKVM shows as the connection begins, its own alone is looked at.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import queue
import random
import threading
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import video
from tests.fake_jetkvm import chain_of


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


class Counted(dict[int, float]):
    """The packets missing, and since when, that counts what is put in it."""

    def __init__(self) -> None:
        super().__init__()
        self.puts = 0

    def __setitem__(self, number: int, since: float) -> None:
        self.puts += 1
        super().__setitem__(number, since)


def test_a_jump_of_the_sequence_numbers_costs_the_tracker_no_more_than_what_it_keeps(aiortc: SimpleNamespace) -> None:
    tracker = aiortc.receiver.NackGenerator()  # (the one the receiver makes: looked up by name, the wall's)
    assert type(tracker).__name__ == "BoundedNackGenerator"
    tracker.missing = Counted()
    history = aiortc.receiver.RTP_HISTORY_SIZE
    tracker.add(SimpleNamespace(sequence_number=0))
    began, sequence = time.monotonic(), 0
    for _ in range(500):  # (each a jump of half the numbers there are: aiortc's own went through 32,766 a packet, twice)
        sequence = (sequence + 32767) % 65536
        before = tracker.missing.puts
        assert tracker.add(SimpleNamespace(sequence_number=sequence))
        assert 0 < tracker.missing.puts - before <= history
        assert len(tracker.missing) <= history
    assert time.monotonic() - began < 2.0, "500 packets took the tracker as long as aiortc's own"


def test_the_tracker_keeps_track_of_and_asks_for_what_aiortcs_own_does(aiortc: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    ours = aiortc.receiver.NackGenerator()
    theirs = type(ours).__mro__[1]()  # (aiortc's own, which the wall's is made from)
    assert type(theirs).__module__ == "aiortc.rtcrtpreceiver" and type(theirs).__name__ == "NackGenerator"
    pick, sequence = random.Random(41), 65000  # (from near the end of the numbers: they wrap)
    steps = [1] * 30 + [2, 3, 5, -1, -2, -3, -7, 0, 127, 128, 200, 510, 511, 512, 513, 514, 1000, -1000, 32767, 40000]
    now = [100.0]  # (one clock for both: since 1.18 a packet is forgotten, and asked for again, by time too)
    monkeypatch.setattr(aiortc.receiver, "time", SimpleNamespace(monotonic=lambda: now[0]))
    again = 0
    for _ in range(4000):
        sequence = (sequence + pick.choice(steps)) % 65536
        now[0] += pick.choice([0.0, 0.0, 0.001, 0.016, 0.1, 0.4])
        packet = SimpleNamespace(sequence_number=sequence)
        assert ours.add(packet) == theirs.add(packet)
        assert (ours.max_seq, ours.missing, ours.last_request) == (theirs.max_seq, theirs.missing, theirs.last_request)
        now[0] += pick.choice([0.0, 0.05, 0.2])
        asked = ours.retry()  # (what the receiver's timer asks it, ten times a second)
        again += asked
        assert asked == theirs.retry() and ours.missing == theirs.missing
    assert again > 100  # (it was asked for again: the clock did move)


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


@pytest.mark.parametrize("changed", [
    "receive", "__init__", "_setup_srtp", "_handle_encoded_frames", "_handle_rtp_packet", "_retry_feedback", "start", "_create_ssl_context",
])  # fmt: skip
def test_a_webrtc_library_said_to_be_the_reviewed_one_but_changed_is_refused(
    aiortc: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, changed: str
) -> None:
    def elsewhere(*args: Any, **kwargs: Any) -> None:  # (looks up nothing the boundary puts in place)
        return None

    owners = {name: aiortc.dtls.RTCDtlsTransport for name in ("_setup_srtp", "start")} | {"_create_ssl_context": aiortc.dtls.RTCCertificate}
    owner = owners.get(changed, aiortc.receiver.RTCRtpReceiver)
    monkeypatch.setattr(owner, changed, elsewhere)
    with pytest.raises(video.VideoError, match="not been verified"):
        video.install_aiortc_boundary()


# --- the certificates shown as the connection begins ------------------------------------------------------------------


def shaken(ours: Any, theirs: Any, asks: bool) -> tuple[str, bytes]:
    """A whole handshake between two contexts, in memory (`asks`: the other side begins it): "done", or why ours ended it; and
    the version they spoke."""
    from OpenSSL import SSL

    mine, other = SSL.Connection(ours), SSL.Connection(theirs)
    (other if asks else mine).set_connect_state()
    (mine if asks else other).set_accept_state()
    for each in (mine, other):
        each.set_ciphertext_mtu(1200)
    done: set[Any] = set()
    for _ in range(20):
        for one, two in ((mine, other), (other, mine)):
            try:
                one.do_handshake()
                done.add(one)
            except SSL.WantReadError:
                pass
            except SSL.Error as ex:
                return str(ex) if one is mine else f"the other side: {ex}", mine.get_protocol_version_name().encode()
            while True:
                try:
                    sent = one.bio_read(65536)
                except SSL.WantReadError:
                    break
                at = 0
                while at < len(sent):  # (each record by itself, as datagrams bring them: the older kind's head, and the newer's)
                    whole = 13 + int.from_bytes(sent[at + 11 : at + 13], "big") if sent[at] & 0xE0 != 0x20 else 5 + int.from_bytes(sent[at + 3 : at + 5], "big")
                    two.bio_write(sent[at : at + whole])
                    at += whole
        if len(done) == 2:
            break
    return "done" if len(done) == 2 else "it never ended", mine.get_protocol_version_name().encode()


@pytest.mark.parametrize("version", [b"DTLSv1.2", b"DTLSv1.3"], ids=["1.2", "1.3"])
@pytest.mark.parametrize("asks", [True, False], ids=["the JetKVM begins it", "the wall begins it"])
@pytest.mark.parametrize("shown", [1, 2, 3])
def test_of_the_certificates_a_jetkvm_shows_its_own_alone_is_looked_at(aiortc: SimpleNamespace, shown: int, asks: bool, version: bytes) -> None:
    # The library takes any certificate, for the fingerprint decides, once the handshake is over; but it had OpenSSL look at every
    # issuer shown with it first, on the event loop (CVE-2026-120664). A JetKVM shows its own alone, signed by itself, and
    # speaks DTLS 1.2.
    from OpenSSL import SSL

    ours = aiortc.dtls.RTCCertificate.generateCertificate()._create_ssl_context(srtp_profiles=aiortc.dtls.SRTP_PROFILES)
    assert ours.get_verify_mode() == SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT  # (one is asked for still, and has to come)
    key, chain = chain_of(shown)
    theirs = SSL.Context(SSL.DTLS_METHOD)
    theirs.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda *seen: True)
    if version == b"DTLSv1.2":
        theirs.set_max_proto_version(0xFEFD)
    theirs.use_privatekey(key)
    theirs.use_certificate(chain[0])
    for issuer in chain[1:]:
        theirs.add_extra_chain_cert(issuer)
    said, spoken = shaken(ours, theirs, asks)
    assert spoken == version
    if shown == 1:
        assert said == "done"
    else:
        assert "certificate verify failed" in said, f"its issuers were looked at too: {said}"


class Line:
    """The ICE transport under a DTLS transport, joined to another's in memory."""

    state = "completed"

    def __init__(self, role: str) -> None:
        self.role, self.came, self.other = role, asyncio.Queue[bytes](), self

    async def _send(self, data: bytes) -> None:
        self.other.came.put_nowait(data)

    async def _recv(self) -> bytes:
        return await self.came.get()

    async def stop(self) -> None: ...


@pytest.mark.parametrize("told", ["its own", "another's"])
def test_the_fingerprint_decides_who_the_other_side_is_as_before(aiortc: SimpleNamespace, told: str) -> None:
    async def run() -> tuple[str, str]:
        dtls = aiortc.dtls
        lines = Line("controlling"), Line("controlled")
        lines[0].other, lines[1].other = lines[1], lines[0]
        wall, jetkvm = (dtls.RTCDtlsTransport(line, [dtls.RTCCertificate.generateCertificate()]) for line in lines)
        shown = jetkvm.getLocalParameters()
        if told != "its own":
            shown = dtls.RTCDtlsParameters(fingerprints=dtls.RTCCertificate.generateCertificate().getFingerprints())
        try:
            await asyncio.wait_for(asyncio.gather(wall.start(shown), jetkvm.start(wall.getLocalParameters())), 20)
            return wall.state, jetkvm.state
        finally:
            await wall.stop()
            await jetkvm.stop()

    assert asyncio.run(run()) == (("connected", "connected") if told == "its own" else ("failed", "connected"))


def test_the_boundary_put_up_again_is_the_same(aiortc: SimpleNamespace) -> None:
    before = aiortc.dtls.RTCCertificate._create_ssl_context
    video.install_aiortc_boundary()  # (at every connection to a JetKVM)
    assert aiortc.dtls.RTCCertificate._create_ssl_context is before


# --- since aiortc 1.18.0 ---------------------------------------------------------------------------------------------


KEY = b"\x65" + b"\x88" * 200  # an IDR slice, as one packet carries it
OTHER = b"\x41" + b"\x9a" * 200  # a slice of a picture that needs those before it
PARAMETERS = bytes([24, 0, 4, 0x67, 0x42, 0xC0, 0x1F, 0, 4, 0x68, 0xCE, 0x3C, 0x80])  # a sequence and a picture parameter set, in one packet


class Units(queue.Queue[Any]):
    """The decoder's queue of a receiver under test: what the receiver hands on to be decoded, kept."""

    ended: str | None = None
    stopped = False

    def __init__(self) -> None:
        super().__init__()
        self.units: list[bytes] = []

    def put(self, item: Any, block: bool = True, timeout: float | None = None) -> None:
        if item is None:
            super().put(None)
        else:
            self.units.append(item[1].data)


class Transport:
    """The DTLS transport of a receiver under test, that keeps what the receiver sends over it."""

    state, _stats_id = "connected", "transport"

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def _register_rtp_receiver(self, *args: Any) -> None: ...
    def _unregister_rtp_receiver(self, *args: Any) -> None: ...

    async def _send_rtp(self, data: bytes) -> None:
        self.sent.append(data)


def received(aiortc: SimpleNamespace, use: Callable[[Any, Callable[..., Any], Units, Transport], Any]) -> None:
    """`use(receiver, send, units, transport)` with a video receiver of the boundary's, as the wall's connection makes one:
    `send(sequence, timestamp, payload, marker)` is a packet of the JetKVM's coming in."""
    from aiortc.rtcrtpparameters import RTCRtpCodecParameters, RTCRtpReceiveParameters

    async def run() -> None:
        transport, units = Transport(), Units()
        receiver = aiortc.receiver.RTCRtpReceiver("video", transport)
        receiver._RTCRtpReceiver__decoder_queue = units
        receiver._track = SimpleNamespace(_queue=asyncio.Queue(), id="track")
        receiver._set_rtcp_ssrc(7)
        await receiver.receive(RTCRtpReceiveParameters(codecs=[RTCRtpCodecParameters(mimeType="video/H264", clockRate=90000, payloadType=96)]))

        async def send(sequence: int, timestamp: int, payload: bytes, marker: int = 1) -> None:
            packet = aiortc.rtp.RtpPacket(payload_type=96, marker=marker, sequence_number=sequence % 65536, timestamp=timestamp, ssrc=1, payload=payload)
            await receiver._handle_rtp_packet(packet, arrival_time_ms=0)

        try:
            await use(receiver, send, units, transport)
        finally:
            await receiver.stop()

    asyncio.run(run())


def test_a_unit_of_nothing_but_start_codes_is_looked_through_as_one_pattern(aiortc: SimpleNamespace) -> None:
    # Since 1.18 every unit is looked through for a key frame, on the event loop, for as long as none has come. The jitter
    # buffer's 512 packets can be made to hold some 300,000 NAL units, none of them a slice: looked through one by one they
    # held the loop some 15 ms by the library's own look, each time. Told by the work, not by the clock: a look at half as many takes
    # no step of Python's fewer.
    import sys

    def steps(data: bytes) -> int:
        taken = [0]

        def trace(frame: Any, event: str, arg: Any) -> Any:
            taken[0] += 1
            return trace

        before = sys.gettrace()
        sys.settrace(trace)
        try:
            assert not aiortc.receiver.is_keyframe(SimpleNamespace(mimeType="video/H264", name="H264"), data)
        finally:
            sys.settrace(before)
        return taken[0]

    for nothing in (b"\x00\x00\x00\x01", b"\x00\x00\x00\x01\x06", b"\x00\x00\x01\x09\xf0"):
        assert steps(nothing * 2000) == steps(nothing * 1000) < 30, nothing


@pytest.mark.parametrize("unit, begins", [
    (b"\x00\x00\x00\x01\x65\x88", True), (b"\x00\x00\x00\x01\x67\x42", True), (b"\x00\x00\x01\x25\x88", True),
    (b"\x00\x00\x00\x01\x09\xf0\x00\x00\x00\x01\x06\x05\x00\x00\x00\x01\x67\x42", True),
    (b"\x00\x00\x00\x01\x41\x9a\x00\x00\x00\x01\x65\x88", False),  # (a picture's slices are all of one kind: its first tells)
    (b"\x00\x00\x00\x01\x61\x9a", False), (b"\x00\x00\x00\x01\x68\xce", False), (b"\x00\x00\x01\x00\x00\x01\x65", True),
    (b"\x65\x88", False), (b"\x00\x00\x01", False), (b"\x00\x00\x00\x01", False), (b"", False), (b"\x00\x00\x01\x0a\x65", False),
])
def test_what_is_taken_for_a_key_frame(unit: bytes, begins: bool) -> None:
    assert video.key_frame(unit) is begins


def test_units_wait_for_a_key_frame_and_parameter_sets_sent_apart_are_kept(aiortc: SimpleNamespace) -> None:
    # The library lets go of every unit before a stream's first key frame, and asks for one. It took an IDR slice alone for
    # one: a stream that sends its parameter sets as a unit of their own had them let go of, and never showed a picture.
    async def use(receiver: Any, send: Any, units: Units, transport: Transport) -> None:
        await send(1, 0, OTHER)
        assert units.units == [] and len(transport.sent) == 1  # (let go of, and a key frame asked for)
        await send(2, 3000, PARAMETERS)
        await send(3, 6000, KEY)
        await send(4, 9000, OTHER)
        assert [unit[4] & 0x1F for unit in units.units] == [7, 5, 1], units.units

    received(aiortc, use)


def test_a_stream_held_back_up_to_a_key_frame_is_told_from_one_that_stopped(aiortc: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    clock = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(aiortc.receiver, "time", clock)

    async def use(receiver: Any, send: Any, units: Units, transport: Transport) -> None:
        monkeypatch.setattr(video, "time", clock)  # (the wall's too)
        await send(1, 0, KEY)
        assert len(units.units) == 1 and not video.held_back(receiver)
        now[0] += 0.1
        await send(3, 9000, OTHER)  # (the packet before it was lost: held for it)
        now[0] += 1.1
        await send(4, 108_000, OTHER)  # (a second later it is given up on, and what comes is let go of up to a key frame)
        assert len(units.units) == 1 and video.held_back(receiver) and video.newest_packet(receiver) == now[0]
        now[0] += video.STILL_COMES + 0.1
        assert video.held_back(receiver) and now[0] - video.newest_packet(receiver) > video.STILL_COMES  # (nothing comes any more: it stopped)
        await send(5, 400_000, OTHER)
        assert video.held_back(receiver) and video.newest_packet(receiver) == now[0]
        await send(6, 403_000, KEY)
        assert len(units.units) == 2 and not video.held_back(receiver)
        monkeypatch.undo()

    received(aiortc, use)


def test_a_picture_the_receivers_timer_lets_go_of_bears_when_its_packets_came(aiortc: SimpleNamespace) -> None:
    # A key frame came whole just before the screen went dark, behind a packet that was lost for good. Nothing more comes, and
    # the receiver's timer gives up on the lost one a second later: the key frame goes to the decoder then. Stamped as it
    # was let go of, it passed for the screen that had come back meanwhile.
    buffer = aiortc.receiver.JitterBuffer(capacity=512, is_video=True)
    pieces = [aiortc.rtp.RtpPacket(payload_type=96, marker=marker, sequence_number=number, timestamp=at) for number, at, marker in ((1, 0, 0), (3, 3000, 0), (4, 3000, 1))]
    for piece in pieces:
        piece._data = b"\x00\x00\x00\x01" + KEY
        assert buffer.add(piece)[1] == []
    whole = time.monotonic()
    assert buffer.give_up(3000 + 80_000) == (False, [])  # (not a second yet)
    time.sleep(0.05)
    asked, let_go = buffer.give_up(3000 + 90_001)
    assert asked and [frame.timestamp for frame in let_go] == [3000]
    assert let_go[0].came_at <= whole, let_go[0].came_at - whole


def test_a_picture_let_go_of_as_a_later_packet_comes_bears_when_its_own_came(aiortc: SimpleNamespace) -> None:
    # The same, where a packet comes after the second: it is given up on from within `add`.
    buffer = aiortc.receiver.JitterBuffer(capacity=512, is_video=True)
    pieces = [aiortc.rtp.RtpPacket(payload_type=96, marker=marker, sequence_number=number, timestamp=at) for number, at, marker in ((1, 0, 0), (3, 3000, 0), (4, 3000, 1), (5, 200_000, 0))]
    for piece in pieces[:3]:
        piece._data = b"\x00\x00\x00\x01" + KEY
        assert buffer.add(piece)[1] == []
    whole = time.monotonic()
    time.sleep(0.05)
    pieces[3]._data = b""
    asked, let_go = buffer.add(pieces[3])
    assert asked and [frame.timestamp for frame in let_go] == [3000] and let_go[0].came_at <= whole
    assert list(buffer.came) == [200_000]  # (nothing kept of the pictures that went)


def hostile(pick: random.Random) -> bytes:
    """A payload of H.264, or of nothing like it, as no JetKVM sends one."""
    kind = pick.randrange(8)
    if kind == 0:
        return os.urandom(pick.randrange(0, 1400))
    if kind == 1:
        return bytes([24]) + b"\x00\x00" * pick.randrange(1, 600)  # (an aggregate of empty units)
    if kind == 2:
        return bytes([24, 0xFF, 0xFF]) + os.urandom(20)  # (a unit longer than what is there)
    if kind == 3:
        return bytes([28, pick.randrange(256)]) + os.urandom(pick.randrange(0, 1200))  # (a piece of a unit, first or not)
    if kind == 4:
        return bytes([pick.randrange(256)])
    if kind == 5:
        return PARAMETERS
    return pick.choice([KEY, OTHER])


def test_no_packet_of_a_hostile_stream_ends_the_receiver_or_meets_a_decoder_of_the_walls(aiortc: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The receiver's handling of a packet runs in the task that reads the connection: an error there ends it.) Lost,
    # doubled, reordered and jumping packets of nonsense, the timer's looks among them, and RTCP of every kind, 1.18's
    # extended reports too: nothing raises, what is kept stays bounded, and no decoder but the isolated one is ever made.
    import av

    codecs = importlib.import_module("aiortc.codecs")
    made: list[str] = []
    for name in ("H264Decoder", "Vp8Decoder", "OpusDecoder"):
        monkeypatch.setattr(getattr(codecs, name), "__init__", lambda self, *args, name=name: made.append(name))
    monkeypatch.setattr(av, "CodecContext", SimpleNamespace(create=lambda *args: made.append(str(args))))
    pick = random.Random(118)

    async def use(receiver: Any, send: Any, units: Units, transport: Transport) -> None:
        history = aiortc.rtp.RTP_HISTORY_SIZE
        sequence = timestamp = 0
        for at in range(6000):
            sequence += pick.choice([1] * 12 + [0, 2, 3, -1, -2, 40, 512, 700, -90, -120, 32767])
            timestamp = (timestamp + pick.choice([0] * 6 + [1500, 3000, 90_001, 2**31, -3000])) % 2**32
            await send(sequence, timestamp, hostile(pick), pick.randrange(2))
            if at % 7 == 0:
                await receiver._retry_feedback()
            if at % 5 == 0:
                body = os.urandom(4 * pick.randrange(1, 40))
                raw = bytes([0x80 | pick.randrange(32), pick.choice([200, 201, 203, 205, 206, 207])]) + (len(body) // 4).to_bytes(2, "big") + body
                try:
                    packets = aiortc.rtp.RtcpPacket.parse(raw)
                except ValueError:  # (what the transport lets go of)
                    packets = []
                for packet in packets:
                    if type(packet).__name__ != "RtcpByePacket":  # (a goodbye ends the stream, as it should)
                        await receiver._handle_rtcp_packet(packet)
            buffer, tracker = receiver._RTCRtpReceiver__jitter_buffer, receiver._RTCRtpReceiver__nack_generator
            assert len(tracker.missing) <= history and len(buffer._packets) == 512 and len(buffer.came) <= 513
        assert len(units.units) > 100, "no unit went on to be decoded"
        assert max(map(len, transport.sent)) <= 1500

    received(aiortc, use)
    assert made == []


def test_an_extended_report_no_jetkvm_sends_is_let_go_of(aiortc: SimpleNamespace) -> None:
    # (RTCP that 1.18 reads and 1.17 did not: a block cut short, one longer than what is there, one of a wrong length.)
    for body in (b"", b"\x00" * 4 + b"\x04\x00\x00\x02" + b"\x00" * 4, b"\x00" * 4 + b"\x05\x00\xff\xff", b"\x00" * 4 + b"\x05\x00\x00\x01" + b"\x00" * 4):
        with pytest.raises(ValueError):
            aiortc.rtp.RtcpPacket.parse(b"\x80\xcf" + (len(body) // 4).to_bytes(2, "big") + body)
