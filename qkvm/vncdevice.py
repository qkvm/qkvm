"""Kind "vnc": any machine that runs a VNC server, by address, port and password, read with the RFB reader.

A VNC server is a viewer's window onto a machine: the wall is that viewer, connected for as long as the
machine is on the wall, asking for what changed at the pace the wall wants it (every quarter second while
somebody looks, every few seconds while nobody does, faster for a live viewer), and reading all the same
what a server sends unasked. Its picture is the screen the reader keeps, made into a JPEG when a tile asks,
and for a live line over the same connection (`live_screen`). Keys go as X11 keysyms, the pointer as a
position and buttons: from a live line through `ScreenInput` (which a server whose console another driver
opens, OpenBMC's, is given too), and through the wall's actions (key combinations, typed text) like any KVM's.

A VNC server has no number of its own to be known by: it is known by its address, and by the name it gives
itself (which the tile is named after). The password goes through the vault like every other, and what the
server says to it is counted beside the connections as for every device (kvm.REJECTED): a no is not offered
again and again. The transport is a TCP connection, or TLS over one where the address says `vncs://` (the
certificate remembered on first contact, as for every family). A connection that was opened another way
(OpenBMC's console behind its session, a hypervisor's ticket) can be given to the reader as it is: see
`rfb.Stream`; this file only knows the two plain ways.
"""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any
from urllib.parse import urlsplit

from . import rfb
from .jetkvm import _CHARS as US_CHARS  # a character -> (with Shift, its key) on the US keyboard layout
from .jetkvm import _USAGE as KEY_USAGES  # key names as browsers spell them -> HID usages, typed once for the JetKVM
from .kvm import (
    DOWN_CODES,
    ERROR_HOLD,
    FULL,
    KEEPALIVE_IDLE,
    KEEPALIVE_LASTS,
    KEYS,
    MAX_TEXT,
    NO_SAID,
    REJECTED,
    STILL_THERE_EVERY,
    TIERS,
    Device,
    DeviceSpec,
    KvmError,
    Sent,
    Snapshot,
    fetch_certificate,
    no_video,
    pinned_context,
    plain,
    saved_mark,
    share_window,
    stopped,
    system_context,
    tier_for,
    unverified_context,
)
from .redfish import QUANTIZER
from .redfish import screen_jpeg as rgb_jpeg  # a screen of three bytes a pixel as a JPEG, as the server's console is made into one
from .store import device_url
from .video import WORKER_REST, VideoSession, VideoUnavailable, in_a_thread

log = logging.getLogger("qkvm")

VNC_PORT = 5900
CONNECT_WAIT = 5.0  # seconds to get a connection, TLS included
HANDSHAKE_WAIT = 20.0  # seconds the whole handshake may take: a server that holds a no back on purpose is still heard
STATUS_WAIT = 2.0  # seconds a look at the status waits for a handshake that is under way
LOOK_PACE = 0.25  # seconds between two requests for what changed while the wall only looks
LIVE_PACE = 0.04  # ...while a viewer has the machine live (W2's line asks for that)
IDLE_PACE = 10.0  # ...while nobody has asked for a picture for a while (KEEPALIVE_IDLE)
NO_PASSWORD_HOLD = STILL_THERE_EVERY  # seconds before a server that wants a password nobody saved is connected to again
BAD_HOLD = 15.0  # seconds before a server that sent what this program does not take is connected to again,
BAD_HOLD_MAX = 240.0  # ...twice as long each time it does so again, up to this long
# A server whose screen does not change answers nothing for as long as that lasts, and one that hangs looks the same
# from here. After this long without an update, one pixel is asked for outright, which any server must answer.
HEARTBEAT = 60.0
SETTLED = 30.0  # a connection that lasted this long, or drew a frame and lasted KEEPALIVE_LASTS, is the server being there again; a handshake alone is not
# A server that ends every connection after a while of its own (TigerVNC's MaxConnectionTime, a proxy's limit): the first
# end of a connection that served is connected to again at once, as any ordinary end; each one after it, before a
# connection has served SERVED_LONG, waits a rung longer, and the server is not "there again" before that either. It was
# connected to again at every end for good, its password answered (some 14,000 times a day at ten seconds). Somebody
# who watches it enlarged still has it connected at once (`_picture`). CUTS_FORGOTTEN_AFTER without an end, and the ends
# before it say nothing any more.
CUT_LADDER = (15.0, 60.0, 300.0)
SERVED_LONG = 240.0
CUTS_FORGOTTEN_AFTER = 3600.0
# During a wait between ends its greeting is asked this often at the most (where a look at the status asks): it was
# there at the last end, and asked every half minute it was some hundred connections an hour of its own.
STILL_THERE_IN_A_WAIT = 120.0
ACT_WAIT = 10.0  # seconds an action waits for its connection, where none is open (a wait between ends, say)
LIVE_WAIT = 10.0  # seconds a live line's picture, keys and pointer wait for the connection to be open
KEYS_AT_ONCE = 32  # key events written in one piece, each piece waited for (the server takes them at its pace)
LAST_WORDS_WITHIN = 1.0  # seconds a server is given to have read the letting go, before qKVM ends a connection itself (see `_last_words`)
MOST_HANG_UPS = 3  # connections in a row that a server ended as it was told to let go of the same, before it is told no more (see `_note_left_down`)

# The modifier keys as browsers spell them -> HID usages (the JetKVM's table has their report bits, not these).
MODIFIER_USAGES = {"ControlLeft": 0xE0, "ShiftLeft": 0xE1, "AltLeft": 0xE2, "MetaLeft": 0xE3, "ControlRight": 0xE4, "ShiftRight": 0xE5, "AltRight": 0xE6, "MetaRight": 0xE7}
CTRL_ALT_DEL = (0xFFE3, 0xFFE9, 0xFFFF)  # Control_L, Alt_L, Delete
SHIFT = 0xFFE1  # Shift_L


def vnc_url(text: str) -> str:
    """'192.168.1.20', '192.168.1.20:5901', 'vnc://name:5901' or 'vncs://name' as it is kept: vnc://host[:port], the port left out where it is 5900.

    ValueError for what is no such address. `vncs://` is TLS from the first byte (as some controllers' VNC servers do it).
    """
    text = text.strip()
    scheme = "vnc"
    for prefix in ("vncs://", "vnc://"):
        if text.lower().startswith(prefix):
            scheme, text = prefix[:-3], text[len(prefix) :]
            break
    if "://" in text or "@" in text or not text:
        raise ValueError(f"not a VNC server address: {text!r}")
    text = text.split("/", 1)[0]  # (a path means nothing to a VNC server)
    parts = urlsplit(f"//{text}")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"not a VNC server address: {text!r}") from None
    if not parts.hostname:
        raise ValueError(f"not a VNC server address: {text!r}")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    host = device_url(f"https://{host}")[len("https://") :]  # (written the one way, as every device's address is)
    if port is None:
        port = VNC_PORT
    if not 1 <= port <= 65535:
        raise ValueError(f"not a VNC server address: {text!r}")
    return f"{scheme}://{host}" + ("" if port == VNC_PORT else f":{port}")


def address_of(url: str) -> tuple[str, int, bool]:
    """(host, port, over TLS) of an address as `vnc_url` writes it."""
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or VNC_PORT, parts.scheme == "vncs"


def certificate_address(url: str) -> str:
    """Where the certificate of a `vncs://` server is asked for (kvm.fetch_certificate): its host and its port, written as
    an https address (an IPv6 address in brackets), since that is what the certificate is fetched by."""
    host, port, _ = address_of(url)
    return f"https://[{host}]:{port}" if ":" in host else f"https://{host}:{port}"


def is_vnc(text: str) -> bool:
    """Whether an address as somebody typed it names a VNC server by its scheme."""
    return text.strip().lower().startswith(("vnc://", "vncs://"))


class LetGo(Exception):
    """Nobody looks, and the connection is closed for it: no failure (see VncDevice.LET_GO_AFTER)."""


class _Session:
    """One connection to the server, from its making to its end."""

    def __init__(self) -> None:
        self.video_encoder = VideoSession()
        self.client: rfb.Client | None = None  # set once the handshake is done
        self.ready = asyncio.Event()  # the handshake ended, one way or the other
        self.done = asyncio.Event()  # the connection is over
        self.error: KvmError | None = None  # what ended it, or stood in its way
        self.mark: Sent | None = None  # noted when the password went out (see kvm.Rejected.sent)
        # A password the door was handed for this one connection (a hypervisor's console hands one out with its
        # ticket): what RFB's VNC authentication is answered with in place of the saved one, and counted nowhere,
        # since it says nothing of the saved one. Let go of once the handshake is over.
        self.one_time: str | None = None
        self.since = time.monotonic()
        self.let_in_at: float | None = None  # when the handshake was over
        # The server takes keys and the pointer on it, and what a connection before it left down has been let go of
        # (`_take_over`): nothing else goes to the server before this. Set too once the connection is over.
        self.input_begun = asyncio.Event()
        self.encoded: dict[str, tuple[int, Snapshot]] = {}  # the JPEG last made of each size, and of which frame


def _chord(keysyms: list[int]) -> list[tuple[int, bool]]:
    """Press these in order and let go of them in the other."""
    return [(keysym, True) for keysym in keysyms] + [(keysym, False) for keysym in reversed(keysyms)]


def key_events(keys: str) -> list[tuple[int, bool]]:
    """'ControlLeft,AltLeft,Delete' as key events: the keys pressed in order and let go of in the other. KvmError for a key there is none of."""
    if not KEYS.fullmatch(keys):
        raise KvmError("invalid", "Not a valid key combination", 422)
    keysyms = []
    for name in keys.split(","):
        usage = MODIFIER_USAGES.get(name, KEY_USAGES.get(name))
        keysym = rfb.keysym_for(usage) if usage is not None else None
        if keysym is None:
            raise KvmError("invalid", f"There is no {name} key to send to a VNC server", 422)
        keysyms.append(keysym)
    return _chord(keysyms)


def text_events(text: str, enter: bool = False, us_shift: bool = False) -> list[tuple[int, bool]]:
    """What to press, character by character, to type `text`: each as its keysym, which the server's own keyboard layout turns into a key.

    `us_shift`: for a server that makes each keysym into the key of a US keyboard it is on, and holds Shift down only
    between a Shift key's own events (obmc-ikvm: a capital or a sign sent alone arrives as its key unshifted). Shift goes
    down around each character the US layout types with it, as for an AMI console and a JetKVM, and a character that
    layout has no key for is refused before anything is typed (obmc-ikvm would drop it unsaid)."""
    if not text or len(text) > MAX_TEXT:
        raise KvmError("invalid", f"Text must be 1 to {MAX_TEXT} characters", 422)
    events = []
    for place, char in enumerate(text.replace("\r\n", "\n") + ("\n" if enter else ""), 1):
        keysym = rfb.keysym_of(char)
        on_us = US_CHARS.get(char) if us_shift else (False, "")
        # Where, and never what: the text may be a saved secret, and what is said goes into the activity log.
        if keysym is None or on_us is None:
            raise KvmError("invalid", f"Character {place} of the text cannot be typed {'on a US keyboard layout' if us_shift else 'on a VNC server'}", 422)
        shifted = on_us[0]
        events += [*([(SHIFT, True)] if shifted else []), (keysym, True), (keysym, False), *([(SHIFT, False)] if shifted else [])]
    return events


def _pieces(events: list[tuple[int, bool]], most: int) -> list[list[tuple[int, bool]]]:
    """Key events in pieces of about `most` each, every piece ending where nothing is held down: a piece is whole key
    presses and releases, a Shift with the character it was down for, a combination together."""
    pieces: list[list[tuple[int, bool]]] = [[]]
    down: set[int] = set()
    for keysym, pressed in events:
        if not down and len(pieces[-1]) >= most:
            pieces.append([])
        pieces[-1].append((keysym, pressed))
        if pressed:
            down.add(keysym)
        else:
            down.discard(keysym)
    return [piece for piece in pieces if piece]


# What may still be down on a machine whose connection ended, by kind and address. A key or a button let go of between two
# connections was told to nobody, one let go of as the connection died may never have arrived, and servers differ in what
# they let go of by themselves as a viewer leaves (x11vnc of nothing, TigerVNC and QEMU of the keys alone): it stayed down
# until somebody pressed it again. The next connection, whatever it is opened for, takes it over as its own, and lets go
# first of what nobody holds any more (`VncDevice._take_over`). Kept here and not in the device, which is made anew whenever
# its tile is edited; in memory only. With what the machine was known by then (`VncDevice._known_by`): where somebody has said
# yes to another certificate at that address since, the next connection is to another server for all that can be told, and
# the characters are not said to it, but forgotten with the rest (LeftDown.for_another).
# Forgotten as well once no tile is at the address any more: what is added there later may be another machine.
KnownBy = tuple[str | None, str]
_LEFT_DOWN: dict[str, tuple[KnownBy, rfb.LeftDown]] = {}


def _left_at(spec: DeviceSpec) -> str:
    return f"{spec.kind}\0{spec.base_url}"


def forget_left_down(spec: DeviceSpec) -> None:
    """No tile is at this machine's address any more: what was left down there is forgotten, and what a session of its that is
    still to end would leave (its screen has the tile's own spec, this one)."""
    spec.off_the_wall = True
    _LEFT_DOWN.pop(_left_at(spec), None)


class VncDevice(Device):
    """A VNC server on the wall."""

    kind = "vnc"
    # What a tile of this kind can be asked: see `act`, and the live line with its keyboard and mouse (`live_screen`,
    # `rfb_input`); nothing of power, nothing of the KVM.
    can = ("screen", "keys", "text", "live", "control")
    # What a family whose door opens another way (see `_open`) may say and do otherwise: what it is called in what
    # a tile says, the encodings its server is told of, its paces, and how long nobody may look before the
    # connection is let go of (None: it is held for as long as the machine is on the wall).
    THING = "the VNC server"
    ENCODINGS: tuple[int, ...] = rfb.ENCODINGS
    GREETED_AS_38: tuple[bytes, ...] = ()  # (see rfb.Client)
    PIXELS = rfb.RGB888
    SIGNS_IN: tuple[int, ...] = (rfb.SECURITY_NONE, rfb.SECURITY_VNC)  # the RFB sign-ins taken (see rfb.Client)
    SETTLED_BY_A_FRAME = True  # a frame drawn on a connection that lasted KEEPALIVE_LASTS is the server there again (False: only one that lasted SETTLED is)
    US_SHIFT = False  # typed text with the US layout's Shift around what needs it (see text_events): a server's keysyms are its own
    # Whether the saved password answers RFB's VNC authentication where the door handed out none of its own (`one_time`).
    # Not behind a door whose saved secret is another thing (a Proxmox API token, a controller's password).
    SAVED_PASSWORD_TO_RFB = True
    LOOK_PACE, LIVE_PACE, IDLE_PACE = LOOK_PACE, LIVE_PACE, IDLE_PACE
    LIVE_FOR = 2.0  # seconds after a live line last asked for the screen during which the pace is still a viewer's
    # Seconds after the handshake before the server takes keys and the pointer: a server that drops what comes sooner
    # (OpenBMC's obmc-ikvm, by its source) has them wait that long (`taking_input`).
    INPUT_AFTER = 0.0
    LET_GO_AFTER: float | None = None
    HEARTBEAT_AFTER: float | None = None  # seconds without an update before one pixel is asked for outright; None: HEARTBEAT
    # Whether refusals in a row are counted on until a session has served a while (settled), and not only until the next
    # handshake: behind a door each session is a task or a seat, and one that lets qKVM in and then sends what it does not
    # take must climb its ladder, not begin it again at every handshake.
    REFUSALS_COUNT_TILL_SETTLED = False
    # Whether to log a line each time a connection is made: a plain VNC server connects once and stays, so it is worth a
    # line; a family that opens a short session again and again (a PC with Intel AMT, a still every five minutes, a session
    # per live view) would flood the log with them, so it says nothing (the first failure is still logged).
    LOG_CONNECT = True

    def __init__(self, spec: DeviceSpec, on_pin: Callable[[str], Any] | None = None) -> None:
        super().__init__(spec, on_pin)
        self._session: _Session | None = None
        self._task: asyncio.Task[None] | None = None
        self._wanted_at = float("-inf")  # when a picture was last asked for
        self._wanted = asyncio.Event()  # set when somebody begins to look: the pacer wakes from its idle wait
        self._live = 0  # viewers that have the machine live: the pace is theirs while there is one
        self._live_at = float("-inf")  # when a live line last asked for the screen (see `live_seen`)
        self._refusal: KvmError | None = None  # what the server sent that this program does not take, while that holds
        self._refusal_until = 0.0
        self._bad = 0  # such connections in a row
        self._inputs = 0  # keys or the pointer on their way to the server now (see `inputting`)
        # Whoever has this machine's keyboard and mouse through a live line (live.RfbHid.held): the keys each of them holds down
        # on it now, by HID usage, and whether a button of the mouse. A connection opened anew leaves those alone.
        self.hands: list[Callable[[], tuple[set[int], bool]]] = []
        self._making = 0  # pictures being made of the screen now, for whoever asked (see `snapshot`)
        self._made_at = float("-inf")  # ...and when the last of them was handed over (or came to nothing)
        self._held_off = 0  # while above 0, no session is opened (see `no_session`)
        self._ended_at = float("-inf")  # when the last session ended, whichever way (see `session_ended_within`)
        self._why_held_off = ""
        self._cuts = 0  # connections that served and were then ended, since one last served SERVED_LONG (see CUT_LADDER)
        self._cut_at = float("-inf")  # when the last of them ended
        self._cut_error: KvmError | None = None  # the end that is waited out, while it is (see `_read_status`)
        self._cut_said = ""  # what the tile says meanwhile
        self._encode_locks = {size: asyncio.Lock() for size in (*TIERS, FULL)}

    async def close(self) -> None:
        self._closed = True
        await super().close()  # (the status refresh first: one under way must not start a connection nobody would stop)
        await self._last_words()
        await stopped([self._task])

    def takes_over(self, retired: Device) -> None:
        # (The ends in a row of the same server at the same address: an edit of its tile does not make them the first again.)
        if isinstance(retired, VncDevice):
            self._cuts, self._cut_at, self._cut_said = retired._cuts, retired._cut_at, retired._cut_said

    def tidy(self) -> None:
        session = self._session
        if session is not None and time.monotonic() - self._wanted_at > KEEPALIVE_IDLE:
            session.encoded.clear()  # nobody is watching: the last pictures need not be kept
        if session is not None and not self._making and time.monotonic() - max(self._wanted_at, self._made_at) > WORKER_REST:
            # Nor the video worker its pictures are made in (some 35 MB): the connection may be kept open for as long as the
            # server is on the wall, and its worker was kept with it, one for every server anyone had looked at (the soak
            # farm). The next picture starts another. And the one its Tight JPEGs are decoded in, nothing being drawn now (the
            # next JPEG drawn starts another).
            session.video_encoder.rest_soon()
            if session.client is not None and not self._is_live():
                session.client.rest_decoder()

    # --- the seam for a live line ------------------------------------------------------------------------

    def _the(self) -> str:
        return self.THING[:1].upper() + self.THING[1:]

    def _is_live(self) -> bool:
        """Whether a viewer has the machine live now: the pace is the viewer's then."""
        return self._live > 0 or time.monotonic() - self._live_at < self.LIVE_FOR

    def live(self, on: bool) -> None:
        """A viewer has the machine live (on), or has left it: the screen is then asked for at a viewer's pace."""
        self._live = max(0, self._live + (1 if on else -1))
        if on:
            self._looking()

    def live_seen(self) -> None:
        """A live line asks for the screen now: the pace is a viewer's for the next moments (LIVE_FOR)."""
        self._live_at = time.monotonic()
        self._looking()

    def _looking(self) -> None:
        """Somebody wants pictures now: the pacer is told, in case it was waiting out its idle pace."""
        self._wanted_at = time.monotonic()
        self._wanted.set()

    @contextmanager
    def inputting(self) -> Iterator[None]:
        """Keys or the pointer on their way, from the moment they are asked for to the moment they went out: the session is
        wanted all that while (opening it, waiting until the server takes input, typing a long text at its pace), and for
        LET_GO_AFTER after the last of them, not after the moment they were asked for."""
        self._inputs += 1
        self._looking()
        try:
            yield
        finally:
            self._inputs -= 1
            self._looking()

    @asynccontextmanager
    async def no_session(self, why: str) -> AsyncIterator[bool]:
        """No session while this lasts, for what a server will not do while one is open (Intel AMT's engine cuts no power
        then): the one that is open, or being opened, is closed and waited for, and none is opened meanwhile (what would
        open one is told `why`, as a moment of the screen's). Yields whether one was open."""
        self._held_off += 1
        self._why_held_off = why
        try:
            task = self._task
            had = task is not None and not task.done()
            await self._last_words()
            await stopped([task])
            yield had
        finally:
            self._held_off -= 1

    def session_ended_within(self, seconds: float) -> bool:
        """Whether a session of this program's is open, or ended less than `seconds` ago."""
        task = self._task
        return (task is not None and not task.done()) or time.monotonic() - self._ended_at < seconds

    def screen(self) -> tuple[int, int, int, bytearray] | None:
        """The screen as it stands: (frames so far, width, height, three bytes a pixel), or None before the first frame."""
        client = self._connected_or_none()
        if client is None or client.frames == 0:
            return None
        width, height, rgb = client.shown
        return client.frames, width, height, rgb

    async def next_frame(self, after: int, within: float) -> int | None:
        """Wait up to `within` seconds for a frame newer than `after`: its number, or None where none came."""
        client = self._connected_or_none()
        if client is None:
            return None
        deadline = time.monotonic() + within
        while client.frames <= after:
            wait = deadline - time.monotonic()
            if wait <= 0 or client is not self._connected_or_none():
                return None
            client.updated.clear()
            if client.frames > after:
                break
            try:
                async with asyncio.timeout(wait):  # (not wait_for, which loses a stop up to Python 3.11: see rfb._in_time)
                    await client.updated.wait()
            except TimeoutError:
                return None
        return client.frames

    async def press(self, usage: int, down: bool) -> None:
        """A key by its HID usage, pressed or let go of, on the connection that is up now (a live line's go through
        `ScreenInput`, which waits for one). KvmError for a key there is no keysym for, or where no connection is up."""
        keysym = rfb.keysym_for(usage)
        if keysym is None:
            raise KvmError("invalid", f"There is no key for usage {usage:#x} to send to a VNC server", 422)
        await self._to_server(lambda client: client.key(keysym, down))

    async def pointer(self, x: int, y: int, buttons: int = 0) -> None:
        """The pointer at (x, y) of the screen with these buttons held: bit 0 the left, 1 the middle, 2 the right, 3 and 4 the wheel."""
        await self._to_server(lambda client: client.pointer(x, y, buttons))

    def size(self) -> tuple[int, int] | None:
        """The screen's width and height, where a session has said them."""
        client = self._connected_or_none()
        return (client.width, client.height) if client is not None and client.width else None

    async def let_go_key(self, usage: int) -> None:
        """A key let go of, on the session that is open; with none open, nothing (and none is opened for it): what was down as
        a session ended is let go of on the next one, first of all (`_take_over`). Never held back by what the tile has
        found out since: what went down on the machine comes up again."""
        keysym = rfb.keysym_for(usage)
        if keysym is not None:
            await self._let_go_of(lambda client: client.key(keysym, False))

    async def let_go_pointer(self, x: int, y: int, buttons: int) -> None:
        """Buttons let go of, on the session that is open; as `let_go_key`."""
        await self._let_go_of(lambda client: client.pointer(x, y, buttons))

    async def _let_go_of(self, what: Callable[[rfb.Client], Awaitable[None]]) -> None:
        session, client = self._session, self._connected_or_none()
        if session is None or client is None:
            return
        await session.input_begun.wait()  # (sent sooner, a server that takes no input yet drops it)
        if client is self._connected_or_none():
            try:
                await what(client)
            except rfb.RfbError:
                pass  # (the session is ending: the next one says it, as what was still down)

    async def taking_input(self, within: float) -> rfb.Client:
        """The session's client, connecting where there is none, once the server takes keys on it (INPUT_AFTER from its
        handshake) and what a session before left down was let go of (`_take_over`); KvmError where none came within
        `within` seconds. A session that ended meanwhile: the next one."""
        deadline = time.monotonic() + within
        while True:
            client = await self.ready(max(0.1, deadline - time.monotonic()))
            session = self._session
            if session is not None and session.client is client and not session.input_begun.is_set():
                try:
                    async with asyncio.timeout(max(0.1, deadline - time.monotonic())):
                        await session.input_begun.wait()
                except TimeoutError:
                    pass
            if session is not None and session.input_begun.is_set() and client is self._connected_or_none():
                try:
                    await self._take_over(client)  # (noted since, by the connection of this tile as it was before an edit: not left to the pacer, whose next turn may be a minute away)
                    return client
                except rfb.RfbError:
                    await client.stream.close()  # (over, like any other: the next one, once this one has ended)
                try:
                    async with asyncio.timeout(max(0.1, deadline - time.monotonic())):
                        await session.done.wait()
                except TimeoutError:
                    pass
            if time.monotonic() >= deadline:
                raise KvmError("no_stream", f"Waiting for {self.THING}", 503)

    def _known_by(self) -> KnownBy:
        """What the machine at the address is known by: the one certificate it is trusted by, and its own number, each where
        there is one."""
        return saved_mark(self.spec.cert_pem) if self.spec.tls == "pinned" else None, self.spec.machine

    async def _begin_input(self, session: _Session, client: rfb.Client) -> None:
        """The session's first words, once its server takes any (INPUT_AFTER): see `_take_over`. Then everything else may go."""
        assert session.let_in_at is not None
        await asyncio.sleep(max(0.0, session.let_in_at + self.INPUT_AFTER - time.monotonic()))
        try:
            await self._take_over(client)
        except rfb.RfbError:
            await client.stream.close()  # (it takes nothing any more: over, for whoever waits on it, and the next one begins with this)
            return
        session.input_begun.set()

    async def _take_over(self, client: rfb.Client) -> None:
        """What a connection before this one left down on the machine (_LEFT_DOWN) is this one's own from now on: what nobody
        holds any more is let go of, and what somebody holds still is left alone. Nothing is pressed anew: whether a key is
        held is known only as far as the line has been read, and one let go of since, unread, would be typed twice."""
        kept = _LEFT_DOWN.pop(_left_at(self.spec), None)
        if kept is None:
            return
        known_by, left = kept
        if known_by != self._known_by():
            left = left.for_another()
        keysyms: set[int] = set()
        button_held = False
        for holds in list(self.hands):
            try:
                usages, button = holds()
                keysyms |= {keysym for usage in usages if (keysym := rfb.keysym_for(usage)) is not None}
                button_held = button_held or button
            except Exception as ex:  # (said, and counted as holding nothing: a key let go of too early is pressed again, one left down is not seen)
                self._unexpected("asking who holds a key or a button failed", ex)
        try:
            await client.take_over(left, keysyms, button_held)
        except rfb.RfbError:
            raise
        except Exception as ex:  # (said, and no reason to keep back every key of this session, or to end it)
            self._unexpected("letting go of what a connection before left down failed", ex)

    async def _last_words(self, everything: bool = True) -> None:
        """Before qKVM itself ends the session that is open: what is down on the machine is let go of on it (`everything`: also
        what somebody holds still, as no next one may come), and its server is given LAST_WORDS_WITHIN to have read that.
        Nothing is waited for where nothing was down."""
        session, client = self._session, self._connected_or_none()
        if session is None or client is None or (client.left_down() is None and _left_at(self.spec) not in _LEFT_DOWN):
            return
        try:
            async with asyncio.timeout(self.INPUT_AFTER + LAST_WORDS_WITHIN):
                await session.input_begun.wait()
                if everything:
                    await client.let_go_of_everything()
                await client.read_by_now(LAST_WORDS_WITHIN)
        except (rfb.RfbError, TimeoutError):
            pass  # (what it is not known to have read is the next one's: `_note_left_down`)

    def _note_left_down(self, left: rfb.LeftDown | None) -> None:
        """The session is over: what may still be down of what went through it is kept for the next one (see _LEFT_DOWN)."""
        if left is None or self.spec.off_the_wall:
            return
        if left.hang_ups >= MOST_HANG_UPS:
            # (Told so at the start of every connection, a server that hangs up at it was never shown again.)
            log.warning("%s: %s ended %d connections in a row as it was told to let go of a key or a button: it is not told again", self.label, self.THING, left.hang_ups)
            return
        known_by = self._known_by()
        if kept := _LEFT_DOWN.pop(_left_at(self.spec), None):  # (noted while this one was open: the one of its tile as it was before an edit)
            before = kept[1] if kept[0] == known_by else kept[1].for_another()
            left = rfb.LeftDown(tuple(dict.fromkeys((*before.keys, *left.keys))), left.place or before.place)
        _LEFT_DOWN[_left_at(self.spec)] = known_by, left
        while len(_LEFT_DOWN) > MOST_PACED:
            del _LEFT_DOWN[next(iter(_LEFT_DOWN))]

    # --- the live line (live.py), where this server is the tile: its screen at a viewer's pace, keys and the pointer ---

    @property
    def console_readable(self) -> bool:
        """Whether its screen can be had live, as far as is known: what the live line asks before it begins, and when a
        picture failed (live.Source). Not while the password stands rejected or none is saved, the server is left alone
        for what it sent, or it shows a certificate that is not the one remembered: the tile says which, and so does the
        line as it ends. A server that is down is waited for, with a pause that grows, as the tile waits."""
        now = time.monotonic()
        if self._login_error is not None and now < self._login_retry_at:
            return False
        if self._refusal is not None and now < self._refusal_until:
            return False
        down = self._down_error
        return not (down is not None and now < self._down_until and down.code in ("cert_mismatch", "cert_invalid"))

    async def live_screen(self) -> tuple[int, int, int, bytearray]:
        """The screen as it stands, for the live line (live.ConsoleSource): frames so far, width, height, three bytes a
        pixel. On the tile's own connection: one to the server, shared by the tile and every live viewer, asked for what
        changed at a viewer's pace while one asks (LIVE_PACE). KvmError where there is none to be had."""
        self.live_seen()
        client = await self.ready(LIVE_WAIT)
        if client.frames == 0:
            await self.next_frame(0, LIVE_WAIT)
        shown = self.screen()
        if shown is None:
            raise KvmError("no_stream", "Waiting for the screen", 503)
        return shown

    def rfb_input(self) -> ScreenInput:
        """What a live line's keys and pointer go through (live.RfbHid): this server's own connection."""
        return ScreenInput(self)

    # --- what the wall asks ----------------------------------------------------------------------------------

    async def identify(self) -> dict[str, Any]:
        """Connect and read what the server says of itself. Raises KvmError where that cannot be had."""
        self._looking()  # (whoever adds a machine looks at its tile next)
        session = self._start(urgent=True)
        await asyncio.wait({asyncio.ensure_future(session.ready.wait())}, timeout=CONNECT_WAIT + HANDSHAKE_WAIT + 1)
        if session.error is not None:
            raise session.error.with_traceback(None)
        client = session.client
        if client is None:
            raise KvmError("timeout", "The VNC server did not finish the handshake in time", 504)
        name = plain(client.name, 80)
        version = f"RFB {client.version[0]}.{client.version[1]}" if client.version else None
        return {"model": name, "version": version, "hostname": name}

    async def snapshot(self, width: int, fresh: float | None = None, big: bool = False) -> Snapshot:
        # Where this family lets go of a connection nobody looks at (LET_GO_AFTER), it is not let go of while a picture is
        # being made of it, and is held LET_GO_AFTER from the moment the picture is handed over, as after keys (see
        # `inputting`). Counted from the moment it was asked for, a picture that took longer to make than that (a busy
        # computer makes the first of a connection in seconds: its video worker is started for it) had its connection let
        # go of under it, its encoder closed, and the next look opened another (of a Proxmox guest: one more task in its
        # log). What is drawn, and at what pace, is counted from the moment it was asked for, as before (`_watched`).
        self._looking()
        self._making += 1
        try:
            return await self._picture(width, fresh, big=big)
        finally:
            self._making -= 1
            self._made_at = time.monotonic()

    async def _picture(self, width: int, fresh: float | None, big: bool = False) -> Snapshot:
        """The screen of the session that is up, as a JPEG at least `width` wide (a session started where there is none),
        without its being counted as somebody looking (see `snapshot`). `big`: somebody watches it enlarged, for whom the
        wait between ends in a row (`_cut`) is not waited: they had its picture dark for minutes at a time. Not any other
        wait: a server that is down is not asked again at every picture the enlarged view asks for."""
        arrived = time.monotonic()
        client = self._connected(urgent=big and self._cut_error is not None and self._down_error is self._cut_error)
        if client.frames == 0:
            raise KvmError("no_stream", "Waiting for the screen", 503)
        session = self._session
        assert session is not None
        shown_width, shown_height, shown = client.shown
        size = tier_for(width)
        if size != FULL and TIERS[size][0] >= shown_width:
            size = FULL
        async with self._encode_locks[size]:
            cached = session.encoded.get(size)
            if cached and (cached[0] == client.frames or arrived - cached[1].taken_at < share_window(fresh)):
                return cached[1]
            asked, made_of = time.monotonic(), client.frames
            target = None if size == FULL else TIERS[size][0]
            try:
                data = await in_a_thread(session.video_encoder, rgb_jpeg, shown_width, shown_height, shown, target, QUANTIZER[size], session.video_encoder)
            except VideoUnavailable as unable:  # no video worker can start on this computer: said as that, and why
                raise no_video(unable) from None
            except Exception:  # whatever the library says of a screen caught in the middle of a change of size
                raise KvmError("no_stream", "The screen changed while its picture was being made", 503) from None
            snap = Snapshot(data, "image/jpeg", True, asked)
            session.encoded[size] = (made_of, snap)
            return snap

    async def act(self, action: str, *, mac: str = "", keys: str = "", text: str = "", port: int = 0, still: Callable[[], bool] | None = None) -> None:
        """'keys' presses a combination, 'text' types, 'ctrl_alt_del' is the one it says. A VNC server can do nothing else from here."""
        if action == "ctrl_alt_del":
            events = _chord(list(CTRL_ALT_DEL))
        elif action == "keys":
            events = key_events(keys)
        elif action == "text":
            events = text_events(text, us_shift=self.US_SHIFT)
        else:
            raise KvmError("invalid", "A VNC server cannot do that", 422)
        if still is not None and not still():
            raise KvmError("stopped", "It was not done: whoever asked for it may no longer do that", 403)
        # Its connection waited for where none is open (it answered "Connecting" at once, and the first click typed
        # nothing), and whoever asked asked again after that wait.
        client = await self.taking_input(ACT_WAIT)
        if still is not None and not still():
            raise KvmError("stopped", "It was not done: whoever asked for it may no longer do that", 403)
        try:
            presses = sum(pressed for _, pressed in events)
            pressed_so_far = 0
            for piece in _pieces(events, KEYS_AT_ONCE):
                # Asked again before every piece: up to 2000 characters take a while, and whoever asked may be signed out
                # or no longer allowed meanwhile. (A piece is whole key presses and releases: nothing is left held.)
                if pressed_so_far and still is not None and not still():
                    raise KvmError("stopped", f"It was stopped after {pressed_so_far} of {presses} keys: whoever asked for it may no longer do that", 403)
                await client.keys(piece)
                pressed_so_far += sum(pressed for _, pressed in piece)
        except rfb.RfbError as ex:
            raise self._not_taken(ex) from None

    async def _to_server(self, what: Callable[[rfb.Client], Any]) -> None:
        """A key or the pointer, at once, on the connection that takes input now; KvmError where there is none. Nothing is
        waited for here: whoever waits for a connection (`taking_input`) asks after that wait whether the word may still go."""
        client, session = self._connected(urgent=True), self._session
        if session is None or not session.input_begun.is_set():
            raise KvmError("no_stream", f"Waiting for {self.THING}", 503)
        try:
            await what(client)
        except rfb.RfbError as ex:
            raise self._not_taken(ex) from None

    def _not_taken(self, ex: rfb.RfbError) -> KvmError:
        return self._failed(KvmError("dropped", f"{self._the()} did not take it: {ex.message}"), in_passing=True)

    async def _read_status(self) -> dict[str, Any]:
        if self._closed:
            return {"state": "connecting", "error": None}  # retired: the client that took its place says how the device is
        session = self._session
        if session is None or session.done.is_set():
            standing = self._standing(time.monotonic())
            if standing is not None:
                if standing.code in ("auth_failed", "no_password", "no_sign_in"):
                    standing = await self._gone_meanwhile_vnc() or standing
                elif standing is self._cut_error:
                    # Waited for after ends in a row: it is there (its greeting says so, or it was heard a moment ago) and
                    # ends what it lets in. Not "offline", which an alert would report as gone. (Its greeting does not end
                    # the wait: it did, and with the wall on a screen the wait was over at the next look.)
                    standing = await self._gone_meanwhile_vnc(waiting=True) or KvmError("bad_response", self._cut_said)
                return self._state_of(standing)
            session = self._start()
        if not session.ready.is_set():
            await asyncio.wait({asyncio.ensure_future(session.ready.wait())}, timeout=STATUS_WAIT)
        if session.error is not None:
            return self._state_of(session.error)
        client = session.client
        if client is None:
            return {"state": "connecting", "error": None}
        # In a run of ends (see `_cut`) the connection between two waits says what the waits say: said "online" there
        # and "error" during the waits, each long enough to count, an alert said "problem" and "back" every few
        # minutes. The run says it once, and "back" once a connection has served SERVED_LONG (`_pace`).
        # (From its third end: two ends close together are an update's two reboots as often as not, and the server
        # serves again after the second; the wait after the second says it still.)
        in_a_run = self._cuts > 2 and bool(self._cut_said)
        return {
            "state": "error" if in_a_run else "online",
            "error": KvmError("bad_response", self._cut_said).as_dict() if in_a_run else None,
            "video": {"signal": True, "width": client.width, "height": client.height, "fps": None},
            "usb": {"keyboard": None, "mouse": None},
            "atx": {"enabled": False, "power": None, "hdd": None},
            "health": {"temp": None, "cpu": None, "mem": None},
            "about": {"model": plain(client.name, 40), "version": f"RFB {client.version[0]}.{client.version[1]}" if client.version else None},
            "ports": None,
        }

    @staticmethod
    def _state_of(error: KvmError) -> dict[str, Any]:
        if error.code in ("auth_failed", "no_password"):
            state = "auth"
        elif error.code in ("no_sign_in", "bad_response", "cert_mismatch", "cert_invalid"):
            state = "error"  # it is there, and something is wrong: not "offline", which an alert would report as gone
        else:
            state = "offline"
        return {"state": state, "error": error.as_dict()}

    async def _gone_meanwhile_vnc(self, waiting: bool = False) -> KvmError | None:
        """While a password waits to be offered again: whether the server is there at all, asked by its greeting, with nothing sent.
        `waiting`: a wait between ends in a row is on (see `_cut`), which its answer leaves as it is."""
        if self._heard_at is not None and time.monotonic() - self._heard_at < (STILL_THERE_IN_A_WAIT if waiting else STILL_THERE_EVERY):
            return None
        host, port, tls = address_of(self.spec.base_url)
        try:
            # (A server at a `vncs://` address greets inside TLS, and never in the open: asked there, its certificate checked
            # as for every connection to it. Asked in the open, it said nothing, and its tile said it was gone.)
            said = await rfb.greeting(host, port, CONNECT_WAIT, await self._tls_for_vnc() if tls else None)
        except KvmError as ex:  # (the certificate saved for it cannot be read, or none could be had to remember)
            return self._failed(ex)
        except ssl.SSLCertVerificationError as ex:
            return self._failed(self._connect_error(ex, self.spec.tls))
        if said is None:
            return self._failed(KvmError("unreachable", "Device is unreachable"))
        if waiting:
            self._heard_at = time.monotonic()
        else:
            self._answered()
        return None

    # --- the connection ------------------------------------------------------------------------------------

    def _standing(self, now: float) -> KvmError | None:
        """What keeps a connection from being made just now: a rejected password, a refusal, a server that is down."""
        if self._login_error is not None and now < self._login_retry_at:
            return self._login_error
        if self._refusal is not None and now < self._refusal_until:
            return self._refusal
        if self._down_error is not None and now < self._down_until:
            return self._down_error
        return None

    def _connected_or_none(self) -> rfb.Client | None:
        session = self._session
        return None if session is None or session.done.is_set() else session.client

    def _connected(self, urgent: bool = False) -> rfb.Client:
        """The client of the connection that is up, or the KvmError that says why there is none (which may start one)."""
        if self._closed:
            raise KvmError("no_stream", "Reconnecting to the KVM", 503)
        session = self._session
        if session is None or session.done.is_set():
            standing = self._standing(time.monotonic())
            if standing is not None and not (urgent and standing.code in DOWN_CODES):
                raise standing.with_traceback(None)
            self._start(urgent)
            raise KvmError("no_stream", f"Connecting to {self.THING}", 503)
        if session.client is None:
            raise KvmError("no_stream", f"Connecting to {self.THING}", 503)
        return session.client

    async def ready(self, within: float) -> rfb.Client:
        """The session's client, connecting where there is none, waited for up to `within` seconds. KvmError where none came."""
        try:
            return self._connected(urgent=True)
        except KvmError as ex:
            if ex.code != "no_stream" or self._session is None:
                raise
        session = self._session
        try:
            async with asyncio.timeout(within):  # (no waiting task is left behind when the time runs out, or the caller is stopped)
                await session.ready.wait()
        except TimeoutError:
            pass
        if session.error is not None:
            raise session.error.with_traceback(None)
        return self._connected(urgent=True)


    def _start(self, urgent: bool = False) -> _Session:
        """The session that is under way, or a new one where none is."""
        session = self._session
        if session is not None and not session.done.is_set():
            return session
        if self._closed:
            raise KvmError("no_stream", "Reconnecting to the KVM", 503)  # retired: it starts nothing
        if self._held_off:
            raise KvmError("no_stream", self._why_held_off, 503)  # (see `no_session`)
        session = self._session = _Session()
        self._task = asyncio.create_task(self._run(session, urgent))
        return session

    async def _open(self) -> rfb.Stream:
        """The bytes to and from the server: a TCP connection, with TLS over it where the address says so.

        The seam for a family whose door opens another way (OpenBMC's console behind its session, a hypervisor's
        ticket, AMT's redirection handshake): override this and hand back any `rfb.Stream` that is open already.
        """
        host, port, tls = address_of(self.spec.base_url)
        context = await self._tls_for_vnc() if tls else None
        try:
            return await rfb.open_tcp(host, port, context, CONNECT_WAIT)
        except OSError as ex:
            raise self._failed(self._connect_error(ex, self.spec.tls)) from None

    async def _tls_for_vnc(self) -> ssl.SSLContext:
        """How the server's certificate is checked, as for every device: remembered on first contact, or the system's list, or not at all."""
        spec = self.spec
        if spec.tls == "system":
            return await system_context()
        if spec.tls == "insecure":
            return unverified_context()
        if not spec.cert_pem:
            # Trust on first use, as for every device that shows a certificate: what it shows now is remembered,
            # and anything else at that address is refused from then on.
            spec.cert_pem = await fetch_certificate(certificate_address(spec.base_url))
            if self.on_pin and not self._closed:
                await self.on_pin(spec.cert_pem)
        try:
            return pinned_context(spec.cert_pem)
        except (ssl.SSLError, TypeError, ValueError):
            raise KvmError("cert_invalid", "The certificate saved for this device cannot be read. Look at its certificate and trust it again.") from None

    @staticmethod
    def _connect_error(ex: BaseException, tls_mode: str) -> KvmError:
        cause: BaseException | None = ex
        while cause is not None:
            if isinstance(cause, ssl.SSLCertVerificationError):
                if tls_mode == "pinned":
                    return KvmError("cert_mismatch", "Certificate does not match the one saved for this device")
                return KvmError("cert_invalid", "The device's certificate is not trusted")
            cause = cause.__cause__ or cause.__context__
        if isinstance(ex, TimeoutError):
            return KvmError("timeout", "Device did not respond in time", 504)
        if isinstance(ex, ssl.SSLError):
            return KvmError("dropped", "The device's TLS handshake failed")
        return KvmError("unreachable", "Device is unreachable")

    async def _run(self, session: _Session, urgent: bool) -> None:
        offered = REJECTED.what("login", self.spec)
        client: rfb.Client | None = None
        error: KvmError | None = None
        hung_up = False  # the server ended it, and not this program
        try:
            if not urgent:
                self._check_backoff()
            if self.spec.password:
                self._not_yet(offered, NO_SAID)
            stream = await self._open()
            one_time = session.one_time
            password = one_time if one_time is not None else (self.spec.password or None) if self.SAVED_PASSWORD_TO_RFB else None

            def sent() -> None:
                session.mark = REJECTED.sent(offered)

            client = rfb.Client(
                stream,
                password if rfb.SECURITY_VNC in self.SIGNS_IN else None,  # (never given where it is not to be sent)
                before_password=sent if one_time is None else None,  # (a password handed out for this connection alone is not the saved one)
                encodings=self.ENCODINGS,
                greeted_as_38=self.GREETED_AS_38,
                pixels=self.PIXELS,
                signs_in=self.SIGNS_IN,
            )
            try:
                async with asyncio.timeout(HANDSHAKE_WAIT):
                    await client.handshake()
            except TimeoutError:
                raise rfb.RfbError(rfb.TIMEOUT, "the server did not finish the handshake in time") from None
            session.one_time = client.password = one_time = password = None  # (used: kept nowhere for longer than it was needed)
            if session.mark is not None:
                REJECTED.accepted(offered)
            self._login_error, self._refusal = None, None
            if not self.REFUSALS_COUNT_TILL_SETTLED:
                self._bad = 0
            # Heard from, and not yet "well again": a server that lets this program in and hangs up at once would
            # otherwise count as a fresh start each time, and be connected to (password and all) once a second.
            self._down_error, self._last_ok, self._heard_at = None, time.time(), time.monotonic()
            session.let_in_at = time.monotonic()
            self._let_in()
            session.client = client
            if self.INPUT_AFTER <= 0 and _left_at(self.spec) not in _LEFT_DOWN:
                session.input_begun.set()
            session.ready.set()
            if not self._failures and self.LOG_CONNECT:
                log.info("%s: connected to %s %r (RFB %d.%d, %d by %d)", self.label, self.THING, plain(client.name, 60), *(client.version or (0, 0)), client.width, client.height)
            # The reading and the asking end together: a pacer that cannot ask any more, or that a silent server
            # never answers, ends the connection, where the reading alone would sit in a dead one for good.
            serving, pacing = asyncio.create_task(client.serve()), asyncio.create_task(self._pace(client))
            beginning = None if session.input_begun.is_set() else asyncio.create_task(self._begin_input(session, client))
            try:
                done, _ = await asyncio.wait({serving, pacing}, return_when=asyncio.FIRST_COMPLETED)
                first = serving if serving in done else pacing
                if first is pacing and isinstance(pacing.exception(), LetGo):
                    await self._last_words()
                first.result()  # raises what ended it
                raise rfb.RfbError(rfb.CLOSED, "the connection ended")  # (neither returns without an error)
            finally:
                ending = [task for task in (serving, pacing, beginning) if task is not None]
                for task in ending:
                    task.cancel()
                await asyncio.gather(*ending, return_exceptions=True)
        except rfb.RfbError as ex:
            hung_up = ex.code == rfb.CLOSED
            error = self._ended(session, offered, ex)
        except LetGo:
            # Nobody looked for a while, and this family is not held for nobody (LET_GO_AFTER): no failure, nothing
            # to wait out; the next picture asked for connects again.
            log.debug("%s: nobody looks: the connection to %s is closed", self.label, self.THING)
            if (self._failures or self._bad) and self._served(session):
                # It served for a while: well again, also where a still screen answered no request after its first in that
                # time (which is where it is found so otherwise), and nobody looked long enough for its heartbeat.
                self._settled()
        except KvmError as ex:
            error = ex  # (noted where it was raised)
        except VideoUnavailable as unable:
            # A JPEG the server sent could not be decoded, for no video worker can start on this computer: no fault of the
            # server's. Said as that, and why; and not connected to again for a while, as nothing it sends can be shown.
            # (A start that only took too long: "not yet", and the next look connects again.)
            error = self._left_alone(no_video(unable)) if unable.lasting else no_video(unable)
        except asyncio.CancelledError:
            raise
        except Exception as ex:
            self._unexpected(f"the connection to {self.THING} failed", ex)
            error = KvmError("bad_response", f"The connection to {self.THING} failed inside qKVM")
        finally:
            self._ended_at = time.monotonic()
            session.error = error
            session.one_time = None
            session.encoded.clear()
            self._note_left_down(session.client.left_down(hung_up) if session.client is not None else None)
            session.done.set()
            session.ready.set()
            session.input_begun.set()
            try:
                if client is not None:
                    await client.close()
            finally:
                await asyncio.to_thread(session.video_encoder.close)

    def _ended(self, session: _Session, offered: str, ex: rfb.RfbError) -> KvmError:
        """What a connection that ended this way says from now on, noted where it is kept."""
        now = time.monotonic()
        if ex.code == rfb.AUTH:
            self._login_error = KvmError("auth_failed", NO_SAID)
            self._login_retry_at = now + REJECTED.said_no(offered)
            log.warning("%s: login rejected (%s)", self.label, ex.message)
            return self._login_error
        if ex.code == rfb.NO_PASSWORD:
            self._login_error = KvmError("no_password", "No password saved for this device")
            self._login_retry_at = now + NO_PASSWORD_HOLD
            return self._login_error
        if ex.code in (rfb.CLOSED, rfb.TIMEOUT):
            if ex.code == rfb.TIMEOUT:
                error = KvmError("timeout", f"{self._the()}: {ex.message}", 504)
            else:
                error = KvmError("dropped", f"{self._the()}: {ex.message}", 502)
            if session.client is not None:
                # It served: an ordinary end of a connection, told as a device that is down until it answers again.
                log.info("%s: the connection ended after %d s: %s", self.label, round(now - session.since), ex.message)
                return self._cut(session, error)
            if session.mark is not None:
                return self._came_to_nothing(offered, error, NO_SAID, session.mark)
            return self._failed(error)
        if ex.code in (rfb.REFUSED, rfb.UNSUPPORTED):
            error = KvmError("bad_response", f"{self._the()} does not let qKVM in: {ex.message}")
            if session.mark is not None:
                return self._came_to_nothing(offered, error, NO_SAID, session.mark)
            return self._neither_yes_nor_no(offered, error, NO_SAID)
        # What arrived is not RFB as this program reads it, or more than it takes: said as that, and left alone for a while.
        return self._left_alone(KvmError("bad_response", f"{self._the()} sent what qKVM does not take: {ex.message}"))

    @staticmethod
    def _served(session: _Session) -> bool:
        """Whether a session served for a while: let in at least SETTLED ago, and answered at least one request since.
        (From the handshake, not from the first try: opening may take its half minute too, and that is not serving.)"""
        client = session.client
        return client is not None and client.updates > 0 and session.let_in_at is not None and time.monotonic() - session.let_in_at >= SETTLED

    def _cut(self, session: _Session, error: KvmError) -> KvmError:
        """A connection that served ended: connected to again at once the first time, and a rung later on CUT_LADDER for each
        end after that until a connection has served SERVED_LONG. One that ended before it served (at once after the
        handshake, or after a frame) is a failure as any other, and climbs the ladder of one that is down."""
        if error.code == "timeout" or not self._stood(session):
            # (Not one that stopped answering: that is a server that hangs, not one that ends what it lets in.)
            return self._failed(error)
        now = time.monotonic()
        # (One that served SERVED_LONG is an ordinary end, the first of a new run, also where nothing it was asked was
        # answered in the end, as on a still screen, and `_pace` never found it had served that long.)
        if now - self._cut_at >= CUTS_FORGOTTEN_AFTER or (session.let_in_at is not None and now - session.let_in_at >= SERVED_LONG):
            self._cuts = 0
        self._cut_at = now
        self._cuts += 1
        noted = self._failed(error)
        if self._cuts > 1 and noted is self._down_error:
            self._down_until = max(self._down_until, now + CUT_LADDER[min(self._cuts - 1, len(CUT_LADDER)) - 1])
            self._cut_error = noted
            served = round(now - session.let_in_at) if session.let_in_at is not None else 0
            self._cut_said = f"{self._the()} ends every connection after about {served} s: qKVM connects to it less often meanwhile, and at once while somebody watches it enlarged"
        return noted

    def _stood(self, session: _Session) -> bool:
        """Whether a connection served before it ended: it answered what it was asked (a frame drawn, or one that came while
        nobody looked and so was not drawn) and lasted KEEPALIVE_LASTS (where an answer says so for this family), or it
        lasted SETTLED. (Frames alone: with nobody looking none is drawn, and a server that ended every connection was
        never in a run, and its tile went on flipping between online and offline.)"""
        client, since = session.client, session.let_in_at
        if client is None or since is None:
            return False
        lasted = time.monotonic() - since
        return bool(self.SETTLED_BY_A_FRAME and (client.frames or client.updates) and lasted >= KEEPALIVE_LASTS) or lasted >= SETTLED

    def _let_in(self) -> None:
        """The server let this program in (the handshake is over): for a family to note, where it keeps more than this."""

    def _left_alone(self, refusal: KvmError, most: float = BAD_HOLD_MAX) -> KvmError:
        """Not connected to again for a while (BAD_HOLD, doubling, held to `most`); `refusal` is what is said meanwhile."""
        self._bad += 1
        self._refusal = refusal
        self._refusal_until = time.monotonic() + min(most, BAD_HOLD * 2 ** min(self._bad - 1, 5))
        if self._bad == 1:
            log.warning("%s: %s", self.label, refusal.message)
        return refusal

    def _settled(self) -> None:
        """The server is there again, as far as this connection can tell: it drew a frame and lasted a few seconds, or lasted."""
        if self._failures:
            log.info("%s: reachable again", self.label)
            self._failures = 0

    async def _pace(self, client: rfb.Client) -> None:
        """Ask for what changed, one request at a time, at the pace the wall wants it; and now and then whether the server is there at all."""
        full = True
        since = time.monotonic()
        while True:
            looking = self._watched()
            live = self._is_live()
            self._let_go_if_unwanted()
            if self._session is not None and self._session.input_begun.is_set():
                await self._take_over(client)  # (what the connection of this tile as it was before an edit left, where it ended only now)
            client.drawing = looking or live
            if client.stale and client.drawing:
                full, client.stale = True, False
            seen = client.updates
            await client.request(incremental=not full)
            full = False
            heartbeat = self.HEARTBEAT_AFTER if self.HEARTBEAT_AFTER is not None else HEARTBEAT
            await self._answered_within(client, seen, heartbeat if client.updates == seen else 0.0, heartbeat=True)
            # Well again: a frame drawn on a connection that has lasted a few seconds too, or a connection that lasted. (A
            # frame alone settled one that drew a frame and hung up: each hang-up was the first failure again, and such a
            # server was connected to, its password answered, every second for good.)
            lasted = time.monotonic() - since
            if self._cuts and lasted >= SERVED_LONG:
                self._cuts = 0  # (it served long: the ends before it say nothing any more; see CUT_LADDER)
            # (Once ends come in a row, a connection is the server there again only once it has served SERVED_LONG; after
            # one ordinary end, as before.)
            if (self._failures or self._bad) and self._cuts <= 1 and ((self.SETTLED_BY_A_FRAME and client.frames and lasted >= KEEPALIVE_LASTS) or lasted >= SETTLED):
                self._settled()
            if live or looking:
                await asyncio.sleep(self.LIVE_PACE if live else self.LOOK_PACE)
            else:
                # Nobody looks: the next request waits its idle pace, unless somebody begins to look meanwhile.
                self._wanted.clear()
                try:
                    async with asyncio.timeout(self.IDLE_PACE):
                        await self._wanted.wait()
                except TimeoutError:
                    pass

    def _watched(self) -> bool:
        """Whether pictures are wanted now: drawn, and asked for at a looking pace (else the idle one, and not drawn)."""
        return time.monotonic() - self._wanted_at < KEEPALIVE_IDLE

    async def _answered_within(self, client: rfb.Client, seen: int, wait: float, heartbeat: bool) -> None:
        """Wait for an update newer than `seen`. After `wait` seconds of none, one pixel is asked for outright (`heartbeat`),
        which any server answers within a message's time, or the connection is over: a server that hangs, or stopped
        answering, must not stay "online" with its last frame for ever."""
        deadline = time.monotonic() + wait
        while client.updates == seen:
            client.updated.clear()
            if client.updates != seen:
                break
            # (A still screen leaves a request unanswered for as long as it stays still: whether anybody still looks
            # is asked meanwhile too, where a family lets go of its connection for nobody.)
            unwanted_in = self._let_go_if_unwanted()
            left = deadline - time.monotonic()
            if left <= 0:
                if not heartbeat:
                    raise rfb.RfbError(rfb.TIMEOUT, "the server does not answer requests")
                await client.request(incremental=False, area=(0, 0, 1, 1))
                return await self._answered_within(client, seen, rfb.MESSAGE_WITHIN, heartbeat=False)
            try:
                async with asyncio.timeout(min(left, unwanted_in)):
                    await client.updated.wait()
            except TimeoutError:
                pass

    def _let_go_if_unwanted(self) -> float:
        """LetGo where nobody has looked for LET_GO_AFTER; else the seconds until that would be so (inf: never, for this family or now)."""
        if self.LET_GO_AFTER is None or self._is_live():
            return float("inf")
        if self._inputs or self._making:
            return self.LET_GO_AFTER  # (input is going, or a picture is being made: asked again at the latest when it could be LET_GO_AFTER after its end)
        unwanted_in = max(self._wanted_at, self._made_at) + self.LET_GO_AFTER - time.monotonic()
        if unwanted_in <= 0:
            raise LetGo
        return max(0.05, unwanted_in)

    def _failed(self, error: KvmError, in_passing: bool = False) -> KvmError:
        noted = super()._failed(error, in_passing)
        if error.code in DOWN_CODES and not self._closed:
            self._down_until = max(self._down_until, time.monotonic() + ERROR_HOLD)  # (never asked again within the same look)
        return noted


# How the screens behind doors were last paced, by kind and address: (failures in a row, held until, what that was, and the
# same for a refusal; whether the run of failures has sessions in it that served and were cut, and began with one that was
# not said in the log; whether everyone waits out the hold; when it last failed). Kept here and not in the screen: a screen is made anew
# whenever its tile is edited, its certificate trusted, or the saved passwords locked and opened again, and the next one
# began at nothing, each a new console asked for at once (a task in Proxmox's log; a seat of an OpenBMC controller's four).
Paced = tuple[int, float, str, str, int, int, float, str, bool, bool, bool, float]
_PACED: dict[str, Paced] = {}
MOST_PACED = 2048  # of them; the oldest go first
# And the stills of a PC with Intel AMT whose tile is only shown (amt.AmtScreen), for the same reason: stills in a row that
# came to nothing, and when the last was tried. Its screen made anew asked for a still at once, whatever its ladder said.
_STILL_PACED: dict[str, tuple[int, float]] = {}


def forget_pace(url: str) -> None:
    """A person has just done what may cure it (typed the password or token again, trusted a certificate again): the
    screens behind doors at this address, and the stills of a PC's, are asked for as if for the first time."""
    for kept in (_PACED, _STILL_PACED):
        for key in [key for key in kept if key.split("\0", 1)[1:] == [url]]:
            del kept[key]


class DoorScreen(VncDevice):
    """The screen of a machine whose tile is another driver's: a Proxmox guest's, a server's whose controller runs
    OpenBMC. That driver opens the door (`_open`, overridden) and decides whether a session may be opened at all;
    what it asks of the screen is here: whether a session is up and how large its screen is, a session waited for,
    keys and buttons let go of on the session that is open (and none opened only for that), and a live line's pace.

    A session is held while somebody looks, and let go of a minute after the last look: each one costs the machine
    something (a task in Proxmox's log; one of four seats on an OpenBMC controller), and none is held for nobody. One that
    fails, or is refused, is asked for again on a ladder of the family's own (`_retry`), and for whoever is in a hurry (a
    live line, a key) too, once it has failed more than once: a door that keeps failing is not knocked on at every key.
    """

    LET_GO_AFTER = 60.0
    SAVED_PASSWORD_TO_RFB = False  # (behind a door, RFB is given the password the door was handed, or none: never the saved one)
    REFUSALS_COUNT_TILL_SETTLED = True
    # A still screen sends nothing, and asks nothing back: a proxy in front of the door (a reverse proxy before Proxmox, as
    # often as not) may take a quiet WebSocket for a dead one after a minute. One pixel is asked for well before that.
    HEARTBEAT_AFTER = 25.0
    # Seconds a session must serve, from its handshake, before a run of failures that has a cut one in it is over: one that
    # served for a while and was cut (Proxmox ending it, a proxy with a limit of its own) is opened again at once, and the
    # next one cut before this long is one more failure, on the ladder, until one serves this long. Under the round five
    # minutes a proxy may hold a connection for, which then cuts it a moment before five minutes from the handshake.
    AGAIN_SOON = 240.0
    # Seconds after the last failure after which what failed before says nothing any more, a run included (a wall looked at
    # in short visits has no session that serves AGAIN_SOON, and cuts a day apart climbed to the top rung). Longer than the
    # top rung of any door's ladder and AGAIN_SOON together, so that failures coming at the top rung's pace are never this
    # far apart.
    QUIET_AFTER = 3600.0

    def __init__(self, spec: DeviceSpec) -> None:
        super().__init__(spec, None)  # (a certificate is the owning tile's to remember, on its own first look)
        self._cut_in_run = False  # a session that served for a while ended since the last time all was forgiven
        self._quiet_first = False  # the first failure in this run was such an end, and was not said in the log
        self._everyone_waits = False  # the last failure was a moment of the machine's own: a live viewer waits it out too
        self._cut_run_before = False  # (whether a run stood before the failure being counted: see _in_run)
        self._failed_at = float("-inf")  # when a session last failed or was refused
        self._let_in_ended_at = float("-inf")  # when a session that let qKVM in last ended, failed or refused
        paced = _PACED.get(self._paced_as())
        if paced is not None:
            failures, down_until, code, message, status, bad, refusal_until, refused, cut, quiet, everyone, self._failed_at = paced
            self._failures, self._down_until, self._down_error = failures, down_until, KvmError(code, message, status) if code else None
            self._bad, self._refusal_until, self._refusal = bad, refusal_until, KvmError("bad_response", refused) if refused else None
            self._cut_in_run, self._quiet_first, self._everyone_waits = cut, quiet, everyone

    # --- the ladder ----------------------------------------------------------------------------------------

    def _retry(self) -> tuple[float, ...]:
        """Seconds after which a session that failed is asked for again, after the first failure, the second, and on."""
        return (15.0, 60.0, 300.0)

    def _hold(self, count: int) -> float:
        ladder = self._retry()
        return ladder[min(max(count, 1), len(ladder)) - 1]

    def _paced_as(self) -> str:
        return f"{self.kind}\0{self.spec.base_url}"

    def _keep_pace(self) -> None:
        if self._closed:
            return  # (retired: the screen that took its place says how it is paced)
        down, refusal = self._down_error, self._refusal
        _PACED.pop(self._paced_as(), None)  # (the newest last)
        _PACED[self._paced_as()] = (
            self._failures, self._down_until, down.code if down else "", down.message if down else "", down.status if down else 502,
            self._bad, self._refusal_until, refusal.message if refusal else "",
            self._cut_in_run, self._quiet_first, self._everyone_waits, self._failed_at,
        )  # fmt: skip
        while len(_PACED) > MOST_PACED:
            del _PACED[next(iter(_PACED))]

    def forgive(self) -> None:
        """What failed before says nothing any more (the machine was off since, or the session lasted): the next session
        is asked for at once."""
        if not self._closed:
            _PACED.pop(self._paced_as(), None)
        self._cut_in_run = self._quiet_first = self._everyone_waits = False
        if self._failures or self._bad:
            self._failures, self._down_error, self._down_until = 0, None, 0.0
            self._bad, self._refusal, self._refusal_until = 0, None, 0.0

    def _let_in(self) -> None:
        super()._let_in()
        # (A refusal that stood is over: the ladders go on as they were until the session has served a while, and are
        # written down so; with nothing on them, there is nothing to keep.)
        if self._failures or self._bad:
            self._keep_pace()
        elif not self._closed:
            _PACED.pop(self._paced_as(), None)

    def _cut(self, session: _Session, error: KvmError) -> KvmError:
        return self._failed(error)  # (a door's console keeps a run of its own: see `_failed` and `_settled`)

    def _connected(self, urgent: bool = False) -> rfb.Client:
        # Urgent (a live line, a key, the pointer) opens a session at once after a failure; not after two in a row, and
        # not within a moment of the machine's own (asked again at once, it fell into the same moment, and a second
        # failure held the viewer a whole minute where the tile waited fifteen seconds).
        return super()._connected(urgent and self._failures <= 1 and not self._everyone_waits)

    def _failed(self, error: KvmError, in_passing: bool = False, *, moment: bool = False) -> KvmError:
        """Every session that failed counts, one at a time as they are made: the device's own counting counts those that
        failed together once (requests in flight together), and a session asked for in a hurry within the pause after
        another failure was then never counted, and the next one was asked for in a hurry again. `moment`: the machine
        said it is not well just now (Proxmox's HTTP 5xx): everyone waits out the hold, a live viewer too."""
        if error.code not in DOWN_CODES or self._closed:
            return super()._failed(error, in_passing)
        if in_passing:
            # A key or a move that did not get through: the session it was sent on is ending, and its end is what
            # counts. (Counted as well, a viewer typing as a console ended found it held back a whole rung for nothing.)
            return error
        # The ordinary end of a session that served for a while (Proxmox or the controller ending it, a node handing the
        # guest over): what failed before it counts no more, and the next one is asked for at once; only one that fails
        # again after that is waited for. Not a session that stopped answering (the heartbeat's own end), and not one
        # more end of any kind in the same run (a proxy that cuts every console after a minute, and now and then fails
        # the next one too): those count, and climb the ladder (see `_in_run` and `_settled`).
        now = time.monotonic()
        self._forget_if_quiet(now)
        served = self._in_run()
        lasted = served and error.code != "timeout" and not self._cut_run_before
        if lasted:
            self.forgive()
            self._quiet_first = True
            self._in_run()  # (begun anew)
        self._failed_at = now
        self._everyone_waits = moment
        self._in_passing = in_passing
        self._failures += 1
        if (self._failures == 1 and not lasted) or (self._failures == 2 and self._quiet_first):
            log.warning("%s: %s", self.label, error.message)
        self._down_error = error
        self._down_until = time.monotonic() + (0.0 if lasted else self._hold(self._failures))
        self._keep_pace()
        return error

    def _left_alone(self, refusal: KvmError, most: float = BAD_HOLD_MAX) -> KvmError:
        # (`most` is a plain VNC server's ceiling: a door's console climbs a ladder of its own, `_hold`.)
        now = time.monotonic()
        self._forget_if_quiet(now)
        self._in_run()  # (a session that served and then sent what qKVM does not take, or was refused, is in a run too)
        self._failed_at = now
        self._bad += 1
        self._refusal = refusal
        self._refusal_until = time.monotonic() + self._hold(self._bad)
        if self._bad == 1:
            log.warning("%s: %s", self.label, refusal.message)
        self._keep_pace()
        return refusal

    def _in_run(self) -> bool:
        """Whether the session that ended served for a while (`_served`), whatever ended it; and the run kept up to date.

        A run begins with a session that served for a while and then ended, cut, hung or refused: what fails in it, of
        any kind, is counted on, and a session that serves after it is not well again at SETTLED but at AGAIN_SOON (see
        `_settled`), unless the last failure is QUIET_AFTER ago (see `_forget_if_quiet`). (Settled at SETTLED, a console
        cut every minute was opened every minute and a quarter for good; and where a failure of another kind ended the run,
        a proxy that cut consoles and failed the next one now and then escaped the ladder all the same.)"""
        session = self._session
        if session is not None and session.let_in_at is not None:
            self._let_in_ended_at = time.monotonic()
        self._cut_run_before = self._cut_in_run
        served = session is not None and self._served(session)
        self._cut_in_run = self._cut_in_run or served
        return served

    def _forget_if_quiet(self, now: float) -> None:
        """QUIET_AFTER and more since the last failure: what failed before says nothing any more, and the ladders and the run
        begin again. (Only a clean end was forgiven after a quiet night; a moment of Proxmox's at the morning's first
        console counted on from the evening's top rung.)"""
        if now - self._failed_at >= self.QUIET_AFTER and (self._failures or self._bad or self._cut_in_run):
            self.forgive()

    def _settled(self) -> None:
        # A run with a session in it that served and was cut is over once one serves AGAIN_SOON, not SETTLED: settled at
        # SETTLED, every cut was the first failure again, and a console cut a minute after it opened was opened again every
        # minute and a quarter, for good.
        session, now = self._session, time.monotonic()
        served_long = session is not None and session.let_in_at is not None and now - session.let_in_at >= self.AGAIN_SOON
        if self._cut_in_run and now - self._failed_at < self.QUIET_AFTER and not served_long:
            return
        super()._settled()
        self.forgive()

    # --- what the owning tile asks (and `live_seen`, `size`, `let_go_key`, `let_go_pointer`, `taking_input`) -------------

    def turned_away(self) -> str | None:
        """What keeps the screen away whatever is asked meanwhile: a refusal, a certificate that is not the one remembered,
        or sessions that failed three times in a row. Not a session that failed once or twice, whose pause a live line
        waits out (asking costs nothing then: see `_connected`); None where nothing like that stands."""
        now = time.monotonic()
        if self._refusal is not None and now < self._refusal_until:
            return self._refusal.message
        down = self._down_error
        if down is not None and now < self._down_until and (down.code in ("cert_mismatch", "cert_invalid") or self._failures >= 3):
            return down.message
        return None

    def refused_now(self) -> str | None:
        """Why the screen is not shown just now, while that stands: a session that was refused, or failed twice in a row
        (which is when it is held back from whoever is in a hurry too: see `_connected`), said where the owning tile says
        how the machine is; None where nothing stands."""
        now = time.monotonic()
        if self._refusal is not None and now < self._refusal_until:
            return self._refusal.message
        down = self._down_error
        if down is not None and now < self._down_until and (down.code in ("cert_mismatch", "cert_invalid") or self._failures > 1):
            return down.message
        return None


class ScreenInput:
    """Keys and the pointer from a live line (live.RfbHid) to a screen read over RFB: a VNC server's own tile, or the
    console behind another driver's door (OpenBMC's; `allowed` is that driver's say, raised as its KvmError).

    A key or a button pressed, or the pointer put somewhere, waits for the connection (LIVE_WAIT at the most, opening one
    where none is up; the screen is held all that while, as for any input), and for the server to take input on it
    (INPUT_AFTER); then `still` is asked, right before it goes, and where that says no it goes nowhere. A key or a button
    let go of goes to the connection that is up, whatever was found since, and opens none: what was down as a connection
    ended is let go of first on the next one (VncDevice._take_over). RFB has events for keys by keysym and for the
    pointer at a place, in the screen's pixels, with the buttons held; it has no back and forward buttons (live.RfbHid
    sends none)."""

    def __init__(self, screen: VncDevice, allowed: Callable[[], Awaitable[None]] | None = None) -> None:
        self._screen = screen
        self._allowed = allowed
        self.hands = screen.hands

    async def input_ready(self) -> None:
        """The connection keys and the pointer go through, open and taking them: KvmError where there is none to be had."""
        if self._allowed is not None:
            await self._allowed()
        with self._screen.inputting():
            await self._screen.taking_input(LIVE_WAIT)

    def screen_size(self) -> tuple[int, int] | None:
        return self._screen.size()

    async def press(self, usage: int, down: bool, still: Callable[[], bool] | None = None) -> None:
        """A key by its HID usage. KvmError `invalid` for one that has no keysym (nothing is waited for, nothing goes)."""
        if rfb.keysym_for(usage) is None:
            raise KvmError("invalid", f"There is no key for usage {usage:#x} to send over RFB", 422)
        if not down:
            await self._screen.let_go_key(usage)
            return
        with self._screen.inputting():
            await self.input_ready()
            if still is not None and not still():
                return  # (the line lost keyboard and mouse while the key waited: it goes to nobody's machine)
            await self._screen.press(usage, True)

    async def pointer(self, x: int, y: int, buttons: int = 0, letting_go: bool = False, still: Callable[[], bool] | None = None) -> None:
        """The pointer at (x, y) of the screen with these buttons held (see VncDevice.pointer). `letting_go`: buttons let go
        of, which go as a key let go of does; `still`: as for `press`."""
        if letting_go:
            await self._screen.let_go_pointer(x, y, buttons)
            return
        with self._screen.inputting():
            await self.input_ready()
            if still is not None and not still():
                return
            await self._screen.pointer(x, y, buttons)
