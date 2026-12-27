"""Client for a business PC with Intel AMT (vPro Enterprise), over WS-Management.

Intel's management engine sits beside the processor of a vPro PC and answers while the computer is
off, asleep or hung. It speaks WS-Management: SOAP over HTTP, on port 16992 plain and 16993 with TLS,
signed in to with HTTP Digest. What it gives the wall in this version is whether the PC is on, off,
asleep or hibernating, what the PC is (make, model, serial number, processor, memory, firmware), whether
its KVM could be used, in which control mode it was set up, and the power buttons.

No picture yet. Intel's KVM is RFB behind a handshake of its own, on the redirection ports (16994 and
16995), and a PC set up in client control mode shows a six-digit consent code on its own screen for
every session, which a wall that only looks can never type. The picture is the next phase, for PCs in
admin control mode, and needs a real machine to be tried on; this phase was built from Intel's published
class reference and has not met one.

Everything the machine says is taken by kind, with a size limit and a time limit on every read: what
answers at that address may be no management engine at all.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
import ssl
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, NamedTuple
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import httpx

from . import rfb, vncdevice
from .kvm import (
    ABOUT_TTL,
    DOWN_CODES,
    KEEPALIVE_IDLE,
    MAX_PROBE,
    NO_SAID,
    REJECTED,
    RETIRED,
    STANDARD_HOLD,
    AlreadySo,
    Device,
    DeviceSpec,
    KvmError,
    Snapshot,
    _transport_error,
    bounded,
    can_do,
    listens,
    pinned_context,
    plain,
    sign_in_waits,
    stopped,
    system_context,
    unverified_context,
    went_out,
)
from .redfish import named
from .vncdevice import BAD_HOLD, CONNECT_WAIT, VncDevice

log = logging.getLogger("qkvm")

WSMAN = "/wsman"  # where the management engine listens for WS-Management, on either port
PORTS = (("https", 16993), ("http", 16992))  # where Intel AMT answers, the way that is preferred first
CONTENT_TYPE = "application/soap+xml; charset=utf-8"
# Bytes a SOAP answer may be: the largest a real question here brings back is a few kilobytes (the memory
# modules, the software versions), and what is read is parsed on the one thread there is.
MAX_SOAP = 128 * 1024
MAX_ITEMS = 64  # instances asked for in one Pull, and the most of one class that are gone through
MOST_PULLS = 8  # an enumeration that never says it is at its end is not followed for ever
LOOK_EVERY = 10.0  # seconds between looks: the engine is a small computer, and a PC's state changes slowly
LOOK_APART = 2.0  # ...and from the beginning of one to that of an early one (see AmtDevice._screen_is_there)
# Seconds a look at how the KVM is set up (control mode, consent, switched on) is taken to hold: the owner's standard
# (2026-10-18), where it was 60. Consent is read at most that often; the engine enforces it itself, so where consent was
# switched on since the last look, at most a few short sessions are begun (the engine refuses or shows its code for them)
# until the next look re-reads it.
KVM_TTL = STANDARD_HOLD
LIVE_WAIT = 10.0  # seconds a live line, or keys from one, wait for the session to the screen to be open
# A tile that is only shown on the wall (not enlarged, not live) gets a still every so often, each a short session (so
# Intel's border is on the PC's monitor only for the seconds that takes): the owner's standard (2026-10-18). A live session
# is held only while the machine is enlarged or its live view is open (see AmtScreen).
STILL_EVERY = STANDARD_HOLD
# A PC's tile is set to one of three views (DeviceSpec.amt_view, the owner's decision of 2026-11-03): "stills" (the
# above, and the default), "health" (no KVM session at all: Intel's border never comes up on the PC's monitor), "live" (a
# session held while its tile is shown as well, at the wall's pace: the border stays). Health only says this wherever a
# session would be opened for it: its stills, its live view, keys and text.
# What the tile says where a session would need the consent code (client control mode always; admin control mode where
# user consent is on): the engine shows it on the PC's own screen, and qKVM opens no session, as it has no way to type it.
# Said with what to do: set the PC up in admin control mode with consent off, or use a tool that asks for the code while
# somebody at the PC reads it out. And where the engine has no KVM at all (vPro Essentials): no remote screen, and no
# black tile for it.
CODE_NOW = "to see it now, use a tool that asks for the code while somebody at the PC reads it out. Power and status work as they are."
CONSENT_CLIENT = (
    "Client control mode: Intel AMT shows a six-digit code on the PC's own screen for every remote screen session, which qKVM "
    "cannot type, so it opens none. To see its screen here, set the PC up again in admin control mode with user consent off "
    f"(in its MEBx, or with Intel's or MeshCentral's tools); {CODE_NOW}"
)
CONSENT_ON = (
    "User consent is on: Intel AMT shows a six-digit code on the PC's own screen for every remote screen session, which qKVM "
    f"cannot type, so it opens none. To see its screen here, set User Consent to None in the PC's MEBx; {CODE_NOW}"
)
NO_KVM = "No remote screen on this PC: its Intel AMT has no KVM (vPro Essentials). Power and status work as they are."
HEALTH_ONLY = "This PC is set to health only: qKVM opens no KVM session to it. An admin or an operator can change its view under Actions."
# What a session to the screen brings to the tile's `can`.
SESSION_CAN = ("screen", "keys", "text", "live", "control")
TIMEOUT_SLACK = 5.0  # seconds before the engine's SessionTimeout at which a session that ends is taken to have ended at its time
BRIDGE = 20.0  # seconds after such an end during which the last picture stands in, while the next session opens
# Seconds after the RFB handshake before the engine is sent keys or the pointer. A real one dropped keys sent 0.05 and 0.15 s
# after it and took those sent 0.3 s after it and later, with or without a request between (measured with a letter at each
# moment, typed into the PC).
INPUT_AFTER = 0.5
FOLLOW_UP = (2.0, 4.0, 6.0, 8.0, 11.0, 15.0)  # moments after a power command at which the PC is looked at again
HICCUP = 45.0  # a look that fails does not change what the tile says until the last good one is this old
RETRY_LOOK = 4.0
# A power command is answered "done" before the PC has moved. Intel says the change takes up to ten seconds:
# where it can be seen whether it was carried out (on, off), it is looked for, this long and this often.
CONFIRM_WITHIN = 25.0
CONFIRM_EVERY = 2.0
# A shutdown (12) asks the operating system, which takes its time: on five real engines (2026-11-17) the engine took it at
# once and Windows was off about 80 s later, and meanwhile the engine said nothing of it and offered no power cut (a hard
# off was refused "from the state it is in"). The tile says "Shutting down" from the moment the engine takes one of the
# wall's until the PC is seen off; where it is not off SHUTDOWN_LATE after, it says so as well (Windows may be installing
# updates, or the operating system did not take it: Intel's management service is needed there), and Hold power is the
# way then. Said until SHUTDOWN_SAID after the press at the most: somebody at the PC may have cancelled it.
SHUTDOWN_LATE = 180.0
SHUTDOWN_SAID = 900.0
SHUTTING_DOWN = "Shutting down"
UNDER_WAY, LATE = "under_way", "late"  # (how a shutdown of the wall's stands: see AmtDevice._shutting_down)
SHUTDOWN_LATE_WORDS = (
    f"It was asked to shut down more than {round(SHUTDOWN_LATE / 60)} minutes ago and is still on: Windows may be installing updates, or the "
    "operating system did not take the request (Intel's management service is needed there). Hold power cuts the power."
)
SHUTDOWN_UNDER_WAY = (
    "a shutdown is under way, and the engine offers no power cut until it is done (a real one did not while Windows shut "
    "down). If the PC is still on in a few minutes, press Hold power again."
)
# A real engine neither offered nor carried out these while a KVM session, or a serial console, was open (it answered 2):
# the power cut off and the power cycled. With the wall's own session closed for them, it listed them again about a second later.
OFFER_WAIT = 5.0
OFFER_EVERY = 0.5
# Seconds after a PC was seen to start (switched on, reset, cycled) during which a redirection port that does not answer is the
# engine being busy, and said so: a real one answered no new KVM session in time until 27 to 37 s after power on,
# and its WS-Management questions timed out now and then meanwhile. (A session open before the start went on through it.)
STARTING = 90.0
# Times a command, or a read it is decided by, asks which PC answers before it goes (see AmtDevice._request and
# _bound_read): once where the nonce changed since the last question, once more after a no, once for a nonce that ran out.
MOST_ASKED = 3
# Intel AMT refuses sign-ins from one address for a while after failed ones, on both of its ports, whatever the password
# then: five real engines (2026-11-17) answered every try of one wall with a plain 401 while a wall at another
# address was let in with the same password, and only a quarter of an hour without a try from that address lifted it; the
# wall's tries meanwhile (its rungs after a rejected password, a minute, then five) kept it refusing. How long an engine
# holds it by itself, and after how many failures it begins, is not in what was read here. So: a plain no to a password
# that engine took before is answered once more with the fresh challenge (one engine answered a right password so, once,
# while another client was using it: see AmtDevice._login); refused again, it is said as the engine refusing this wall for
# a while, not as a wrong password, and nothing is sent for REFUSING_WAIT, the quiet seen to lift it and a minute more.
# Only a refusal after that wait is a verdict on the password (as is a refusal of one the engine never took): the engine
# was left quiet past its own refusal, so its no is to the password, and that waits as every device's rejected password
# does (kvm.LOGIN_BACKOFFS: a minute, five, a quarter of an hour, then hourly). The two are kept apart in kvm.REJECTED: a
# verdict is one more no in a row (`said_no`), the engine refusing is a wait it asks for and no verdict (`later`).
REFUSING_WAIT = 16 * 60.0
# A refusal after that wait is tried once more, LAST_TRY later, before it is a verdict: a real engine left quiet for
# REFUSING_WAIT refused the next sign-in still, and let the wall in 75 s later, by when the wall had said "Login rejected"
# and alerted (the soak of 0.4.0, 2026-11-17). Refused then too, the password is taken for wrong.
LAST_TRY = 90.0
MOST_SIGN_INS = 2048  # passwords remembered as taken (see `_SIGN_INS`); the oldest go first
TAKEN = 0.0
# By what was offered where (kvm.Rejected.what: a digest, never the password): TAKEN where the engine took it and has not
# refused it since; else the moment until which a refusal of it is still the engine refusing this wall (REFUSING_WAIT from
# its last refusal). Kept beside the connections, as the noes are, for as long as the program runs: a connection made anew
# (an edit, the saved passwords opened again) knows it too.
_SIGN_INS: dict[str, float] = {}
_LAST_TRIED: set[str] = set()  # of _SIGN_INS: refused once after REFUSING_WAIT, its next refusal (LAST_TRY later) the verdict


def refusing_words(last: bool = False) -> str:
    """What a tile says while its engine refuses this wall (`last`: refused once more after the wait, tried a last time)."""
    if last:
        return (
            f"Its management engine still refused sign-ins from qKVM after {max(1, round(REFUSING_WAIT / 60))} minutes of quiet, with "
            f"the password it took before: qKVM tries once more in {max(1, round(LAST_TRY / 60))} minutes, and takes the password for "
            "wrong if it is refused then. If the password was changed on the PC, edit the tile and type it."
        )
    minutes = max(1, round(REFUSING_WAIT / 60))
    return (
        "Its management engine refuses sign-ins from qKVM for now, with the password it took before. Intel AMT does so for "
        "a while after failed sign-ins from one address (another tool's on this computer count too), and every try meanwhile "
        f"keeps it refusing: qKVM tries again in {minutes} minutes. If the password was changed on the PC, edit the tile and type it."
    )


class Refusing(KvmError):
    """The engine refuses sign-ins from this wall for a while, with a password it took before (see REFUSING_WAIT; `last`: the
    try after LAST_TRY is the last before a verdict)."""

    def __init__(self, last: bool = False) -> None:
        super().__init__("no_sign_in", refusing_words(last), 503)


def refusal(offered: str) -> Refusing:
    """The engine refusing this wall, as said of this password now."""
    return Refusing(last=offered in _LAST_TRIED)


def _taken(offered: str) -> None:
    """The engine took the password offered: a refusal of it from now on is first taken for the engine refusing this wall."""
    _SIGN_INS.pop(offered, None)  # (the newest last)
    _SIGN_INS[offered] = TAKEN
    _LAST_TRIED.discard(offered)
    while len(_SIGN_INS) > MOST_SIGN_INS:
        _LAST_TRIED.discard(oldest := next(iter(_SIGN_INS)))
        del _SIGN_INS[oldest]


def taken_before(offered: str) -> bool:
    """Whether the engine took this password and has not refused it since."""
    return _SIGN_INS.get(offered) == TAKEN


def refusing(offered: str) -> bool:
    """Whether a refusal of this password is said as the engine refusing this wall (until it is refused after the wait)."""
    return _SIGN_INS.get(offered, TAKEN) != TAKEN


def _refused(offered: str) -> bool:
    """The engine said no to the password, after every try it gets: True where that is said as the engine refusing this
    wall for a while (no verdict on the password: taken before and not refused since, or refused and tried again before
    the wait was over, by a person who typed it, say: each try keeps the engine refusing; not offered again for
    REFUSING_WAIT; or refused the first time after that wait, which is tried once more LAST_TRY later), False where it is
    a verdict (one more no in a row, waited out as every device's: kvm.LOGIN_BACKOFFS). Both are kept in kvm.REJECTED,
    beside the connections."""
    now = time.monotonic()
    until = _SIGN_INS.get(offered)
    if until is not None and (until == TAKEN or now < until):
        _SIGN_INS[offered] = now + REFUSING_WAIT
        _LAST_TRIED.discard(offered)
        REJECTED.later(offered, REFUSING_WAIT)
        return True
    if until is not None and offered not in _LAST_TRIED:
        _SIGN_INS[offered] = now + LAST_TRY  # (a refusal of it before then is the engine refusing still: the wait anew)
        _LAST_TRIED.add(offered)
        REJECTED.later(offered, LAST_TRY)
        return True
    _SIGN_INS.pop(offered, None)
    _LAST_TRIED.discard(offered)
    REJECTED.said_no(offered)
    return False
TIMEOUT = "PT30S"  # how long the engine may take over a question, as the question says it
# What a tile says, and a power button or its screen is answered with, where the engine at its address is not that of the
# PC it was added for (see AmtDevice._same_machine).
ANOTHER_PC = (
    "Another PC answers at this address: its management engine gives another number for its PC (PlatformGUID) than the PC "
    "this tile was added for. Nothing is done to it: no power command, no key, no session to its screen. If it is this tile's PC now, edit the tile and type its password."
)
NO_NUMBER = (
    "The management engine at this address does not say which PC it is (PlatformGUID), and the PC this tile was added for did. "
    "Nothing is done to it: no power command, no key, no session to its screen. If it is this tile's PC now, edit the tile and type its password."
)

# --- the names things have on the wire ---------------------------------------------------------------
SOAP = "http://www.w3.org/2003/05/soap-envelope"
ADDRESSING = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
WSMAN_NS = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
ENUMERATION = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
TRANSFER = "http://schemas.xmlsoap.org/ws/2004/09/transfer"
ANONYMOUS = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
CIM = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/"
AMT = "http://intel.com/wbem/wscim/1/amt-schema/1/"
IPS = "http://intel.com/wbem/wscim/1/ips-schema/1/"

POWER_SERVICE = CIM + "CIM_PowerManagementService"
POWER_STATE = CIM + "CIM_AssociatedPowerManagementService"
COMPUTER = CIM + "CIM_ComputerSystem"
CHASSIS = CIM + "CIM_Chassis"
BOARD = CIM + "CIM_Card"
PROCESSOR = CIM + "CIM_Processor"
MEMORY = CIM + "CIM_PhysicalMemory"
BIOS = CIM + "CIM_BIOSElement"
SOFTWARE = CIM + "CIM_SoftwareIdentity"
PACKAGE = CIM + "CIM_ComputerSystemPackage"
KVM_SAP = CIM + "CIM_KVMRedirectionSAP"
GENERAL = AMT + "AMT_GeneralSettings"
REDIRECTION = AMT + "AMT_RedirectionService"
KVM_SETTINGS = IPS + "IPS_KVMRedirectionSettingData"
OPT_IN = IPS + "IPS_OptInService"
SETUP = IPS + "IPS_HostBasedSetupService"

# What the engine says the PC's power is (CIM_AssociatedPowerManagementService.PowerState), and the power
# that may be asked for (CIM_PowerManagementService.RequestPowerStateChange), from Intel's class reference.
ON, SLEEP_LIGHT, SLEEP_DEEP, CYCLE, OFF_HARD, HIBERNATE, OFF, CYCLE_HARD, RESET, NMI = 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
OFF_GRACEFUL, OFF_HARD_GRACEFUL, RESET_GRACEFUL, CYCLE_GRACEFUL, CYCLE_HARD_GRACEFUL = 12, 13, 14, 15, 16
POWER_WORDS = {
    1: "Other", ON: "On", SLEEP_LIGHT: "Sleeping", SLEEP_DEEP: "Sleeping", CYCLE: "Power cycling", OFF_HARD: "Off",
    HIBERNATE: "Hibernating", OFF: "Off", CYCLE_HARD: "Power cycling", RESET: "Resetting", NMI: "Interrupted",
    OFF_GRACEFUL: "Shutting down", OFF_HARD_GRACEFUL: "Shutting down", RESET_GRACEFUL: "Restarting",
    CYCLE_GRACEFUL: "Restarting", CYCLE_HARD_GRACEFUL: "Restarting", 17: "Interrupted",
}  # fmt: skip
RUNNING = {ON, SLEEP_LIGHT, SLEEP_DEEP}  # the power is there (a PC asleep wakes by itself; one hibernating is off)
NOT_RUNNING = {OFF_HARD, HIBERNATE, OFF}
KVM_BARS = (CYCLE, OFF)  # not offered, nor done, while a KVM session is open (see OFFER_WAIT)
# What a power command answers (ReturnValue), from the class reference.
RETURNS = {
    0: "done", 1: "not supported", 2: "unknown error", 3: "it could not be completed in time", 4: "failed",
    5: "invalid parameter", 6: "in use", 9: "not a change the PC can make from the state it is in", 10: "the timeout parameter is not supported",
    11: "busy", 4096: "started", 4097: "not a change the PC can make from the state it is in", 4099: "busy",
}  # fmt: skip
# How the PC was set up (IPS_HostBasedSetupService.CurrentControlMode).
CONTROL = {0: "none", 1: "client", 2: "admin"}
CONTROL_WORDS = {"none": "not provisioned", "client": "client control mode", "admin": "admin control mode"}
# What CIM_KVMRedirectionSAP.EnabledState says on Intel AMT: 2 enabled with a session, 3 disabled, 6 enabled and idle.
KVM_ON = {2, 6}
CONSENT_ALL = 4294967295  # IPS_OptInService.OptInRequired: "All"; 1 is "KVM", 0 is "None"
# The properties of AMT_RedirectionService a Put gives back, in the order of the class reference.
REDIRECTION_PROPERTIES = ("CreationClassName", "ElementName", "EnabledState", "ListenerEnabled", "Name", "SystemCreationClassName", "SystemName")
# Processor families, by the number SMBIOS gives them (DMTF DSP0134, the Processor Family field): the ones
# a PC with Intel AMT, or a stand-in, is likely to say, written plainly. Others are said by their number.
FAMILIES = {
    11: "Intel Pentium", 12: "Pentium Pro", 13: "Pentium II", 14: "Pentium with MMX", 15: "Intel Celeron", 16: "Pentium II Xeon",
    17: "Pentium III", 20: "Intel Celeron M", 21: "Intel Pentium 4 HT", 22: "Intel processor", 40: "Intel Core Duo",
    41: "Intel Core Duo mobile", 42: "Intel Core Solo mobile", 43: "Intel Atom", 44: "Intel Core M", 45: "Intel Core m3",
    46: "Intel Core m5", 47: "Intel Core m7", 107: "AMD Zen", 131: "AMD Athlon 64", 132: "AMD Opteron", 133: "AMD Sempron",
    176: "Pentium III Xeon", 178: "Pentium III with SpeedStep", 180: "Pentium 4", 181: "Intel Xeon", 183: "Intel Xeon MP",
    187: "Intel Pentium M", 188: "Intel Celeron D", 189: "Intel Pentium D", 190: "Intel Pentium Extreme Edition",
    191: "Intel Core Solo", 193: "Intel Core 2 Duo", 194: "Intel Core 2 Solo", 195: "Intel Core 2 Extreme",
    196: "Intel Core 2 Quad", 197: "Intel Core 2 Extreme mobile", 198: "Intel Core 2 Duo mobile", 199: "Intel Core 2 Solo mobile",
    200: "Intel Core i7", 201: "Dual-Core Intel Celeron", 205: "Intel Core i5", 206: "Intel Core i3", 207: "Intel Core i9",
    214: "Multi-Core Intel Xeon", 215: "Dual-Core Intel Xeon 3xxx", 216: "Quad-Core Intel Xeon 3xxx", 218: "Dual-Core Intel Xeon 5xxx",
    219: "Quad-Core Intel Xeon 5xxx", 221: "Dual-Core Intel Xeon 7xxx", 222: "Quad-Core Intel Xeon 7xxx", 223: "Multi-Core Intel Xeon 7xxx",
    224: "Multi-Core Intel Xeon 3400",
}  # fmt: skip

# What the engine hands out to be sent back to it in a header (its realm, a nonce, an opaque): what may stand
# in a quoted string of a header, which is nothing that could end the header line or the quotes.
HANDED = re.compile(r"[\x20\x21\x23-\x5b\x5d-\x7e]{1,1024}")
# What the engine hands out to be sent back to it inside a message (an enumeration context).
CONTEXT = re.compile(r"[A-Za-z0-9+/=:._-]{1,256}")
# A user name as it may stand in the sign-in header; what cannot is not a user name any engine knows.
USERNAME = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,64}")
PLATFORM = re.compile(r"[0-9A-Fa-f]{32}")  # the number a PC gives for itself (CIM_ComputerSystemPackage.PlatformGUID)
SIGN = "active management technology"  # what the engine calls itself in the Server header of every answer
REALM = re.compile(r"Digest:[0-9A-Fa-f]{8,64}")  # ...and the shape of its sign-in realm
DIGESTS: dict[str, Callable[[bytes], Any]] = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}


# --- HTTP Digest, by hand ----------------------------------------------------------------------------
# The HTTP library has a Digest of its own. It is not used: it reads the whole of the 401 that carries the
# challenge, however large, before anything here could bound it; it answers a malformed challenge with an
# error of the library's own kind, which nobody who asked a PC whether it is on would think to catch; and
# nothing in it bounds what the challenge hands out to be sent back. This is the standard's few lines,
# bounded, with every outcome one of the kinds a sign-in has here: yes, no, or neither.


@dataclass(frozen=True)
class Challenge:
    """How the engine wants to be signed in to: what its 401 said (RFC 7616)."""

    realm: str
    nonce: str
    opaque: str | None
    algorithm: str  # "MD5", "MD5-sess", "SHA-256", "SHA-256-sess"
    stale: bool  # the nonce ran out, the password was not judged: answer the new nonce and nothing is counted
    # (qop "auth" always: every engine offers it, and a challenge without it is not answered; see `challenge_from`.)


_PAIR = re.compile(r'\s*([A-Za-z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.){0,1024})"|([^\s,"]{0,1024}))\s*(?:,|$)')


def challenge_from(headers: list[str]) -> Challenge | None:
    """The Digest challenge among what a 401 said; None where it offered none this program can answer.

    Bounded as the whole answer is: one that hands out a realm or a nonce that could not stand in a header,
    or wants a hash this program has not got, is "neither yes nor no", and is said to be that.

    And only one that offers qop "auth", as every engine does (its redirection port is answered only so): the older form
    without it (RFC 2069) has no nonce of this program's in the answer, so whoever answers at the address (plain HTTP, or
    TLS not checked) chooses the realm and the nonce once and works the password out offline from a table made for them,
    for every PC of a fleet with one password. (The owner's decision for 0.2.1; until then it was answered.)
    """
    for header in headers:
        scheme, _, rest = header.strip().partition(" ")
        if scheme.lower() != "digest":
            continue
        fields: dict[str, str] = {}
        at = 0
        while at < len(rest):
            pair = _PAIR.match(rest, at)
            if pair is None:
                break  # (another challenge follows, or something that is none: what was read so far is the challenge)
            name, quoted, bare = pair.groups()
            fields.setdefault(name.lower(), re.sub(r"\\(.)", r"\1", quoted) if quoted is not None else bare)
            at = pair.end()
        realm, nonce, opaque = fields.get("realm"), fields.get("nonce"), fields.get("opaque")
        algorithm = fields.get("algorithm", "MD5").upper()
        offered = {part.strip().lower() for part in fields.get("qop", "").split(",")}
        if not (realm and nonce) or not HANDED.fullmatch(realm) or not HANDED.fullmatch(nonce):
            return None
        if opaque is not None and not HANDED.fullmatch(opaque):
            return None
        if algorithm.removesuffix("-SESS") not in DIGESTS or "auth" not in offered:
            return None
        return Challenge(realm, nonce, opaque, algorithm, fields.get("stale", "").lower() == "true")
    return None


def answer_to(challenge: Challenge, count: int, username: str, password: str, method: str, uri: str, cnonce: str | None = None) -> str:
    """The Authorization header that answers `challenge` (RFC 7616, qop "auth"), `count` being the nonce's use.

    `cnonce`: this program's own nonce, made here unless a test brings the standard's own.
    """
    make = DIGESTS[challenge.algorithm.removesuffix("-SESS")]

    def digest(*parts: str) -> str:
        return str(make(":".join(parts).encode("utf-8", "surrogatepass")).hexdigest())

    nc, cnonce = f"{count:08x}", cnonce or secrets.token_hex(8)
    first = digest(username, challenge.realm, password)
    if challenge.algorithm.endswith("-SESS"):
        first = digest(first, challenge.nonce, cnonce)
    second = digest(method, uri)
    response = digest(first, challenge.nonce, nc, cnonce, "auth", second)
    fields = [f'username="{username}"', f'realm="{challenge.realm}"', f'nonce="{challenge.nonce}"', f'uri="{uri}"', f'response="{response}"', f"algorithm={challenge.algorithm}"]
    fields += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
    if challenge.opaque is not None:
        fields.append(f'opaque="{challenge.opaque}"')
    return "Digest " + ", ".join(fields)


# --- the redirection port: Intel's handshake, then the screen as RFB ---------------------------------
# The KVM is reached on the redirection port, which is 16995 with TLS beside 16993 and 16994 plain beside 16992 (and
# only there: see REDIRECTION_BESIDE), with a handshake of Intel's own: a session is asked for, the engine says
# which sign-ins it takes, Digest is answered for the same account and password as on WS-Management, and once
# the engine says yes the KVM is told to begin. From there on the bytes are RFB, which the shared reader takes
# (rfb.py). The message codes are those MeshCommander's published source sends (read to learn them, not
# copied). Every answer is read by kind, with a size limit and a time limit: what answers on that port may be
# no engine at all.
REDIRECTION_URI = "/RedirectionService"  # what the Digest of the redirection port is made over
START_KVM = bytes((0x10, 0x01, 0x00, 0x00)) + b"KVMR"  # "a redirection session, for the KVM"
STARTED, AUTHENTICATE, AUTHENTICATED, KVM_GOING, RECORDED = 0x11, 0x13, 0x14, 0x41, 0xF0
KVM_GO = bytes((0x40, 0, 0, 0, 0, 0, 0, 0))  # "the KVM may begin", said once the sign-in is taken
QUERY, DIGEST = 0, 4  # kinds of sign-in message: "which do you take", and Digest with qop and a cnonce
ACCEPTED, ASKING = 0, 1  # what the engine says to one: yes; or "not so" (with the challenge to answer, or a no)
IN_USE = 2  # what a real engine answered the start of a KVM session with while another viewer had one open
# The engine gives its KVM to one viewer at a time. Five real engines (2026-11-17) did not answer IN_USE to a second: they
# reset the connection once its start was read (the other wall's tile said "the connection to the server ended
# (ConnectionResetError)", this one's waited for a picture). Such a reset, before anything of the password went out, is said
# as another viewer having it where the engine says a KVM session is open (CIM_KVMRedirectionSAP.EnabledState 2; 6 is
# enabled and idle) and the wall has none. The port is then asked again no sooner than BAD_HOLD, doubling to IN_USE_MOST:
# each try is a connection, a TLS handshake and a start on the small computer that is serving the other viewer's screen.
# A look that finds the engine's KVM idle again lets the next try go BAD_HOLD after the refusal (not before: an engine
# that said idle and reset again is not asked at every look).
KVM_SESSION_OPEN, KVM_IDLE = 2, 6
IN_USE_MOST = 60.0
IN_USE_WORDS = (
    "In use by another viewer: Intel AMT gives its KVM to one viewer at a time, and another has it open (another qKVM, or "
    "Intel's or MeshCentral's tools). qKVM asks again now and then, not so often as to disturb that viewer."
)
REDIRECTION_STEP = 8.0  # seconds each answer of the handshake has to come in
REDIRECTION_WITHIN = 30.0  # ...and the whole handshake (the sign-in's answer included, which an engine may hold back)
MOST_SIGN_IN_DATA = 1024  # bytes an answer to a sign-in message may carry: three short texts at the most
MOST_RECORDED = 4  # "this session is being recorded" bytes taken before the KVM begins, at the most
NC = "00000002"  # the nonce count of the redirection port's Digest, as MeshCommander sends it


# The redirection port beside each of the engine's own WS-Management ports. Beside any other port it is not known: a
# gateway that forwards a port of its own to 16993 says nothing of where it forwards 16995, and what listens at that port
# and two may be anything (the Digest sign-in, and then the keys, would go to it). (A stand-in of the tests adds its own.)
REDIRECTION_BESIDE = {16993: 16995, 16992: 16994}


def redirection_address(base_url: str) -> tuple[str, int, bool]:
    """(host, port, over TLS) of the redirection port of the engine at `base_url`: 16995 beside 16993, 16994 beside 16992.
    ValueError where the engine is reached at another port (a forwarded one; 443 or 80 for an address without a port)."""
    parts = urlsplit(base_url)
    tls = parts.scheme == "https"
    at = parts.port or (443 if tls else 80)
    port = REDIRECTION_BESIDE.get(at)
    if port is None:
        raise ValueError(f"no redirection port is known beside port {at}")
    return parts.hostname or "", port, tls


def redirection_unknown(base_url: str) -> str | None:
    """What the tile says where the engine's redirection port is not known (see REDIRECTION_BESIDE); None where it is."""
    try:
        redirection_address(base_url)
    except ValueError:
        try:
            at = urlsplit(base_url).port or (443 if base_url.startswith("https") else 80)
        except ValueError:
            at = 0
        return (
            f"Its screen comes through the engine's redirection port, which qKVM knows only beside the engine's own ports (16995 beside 16993, "
            f"16994 beside 16992), and this tile reaches the engine at port {at}. Forward the engine's ports as they are to see its screen here."
        )
    return None


def at_its_port(url: str) -> str:
    """An engine's address typed without a port, at the engine's own port: 16993 over TLS, 16992 plain (not 443 or 80)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}:{dict(PORTS)['https' if parts.scheme == 'https' else 'http']}"


async def redirection_tls(spec: DeviceSpec) -> ssl.SSLContext:
    """The engine's certificate as the tile remembered it on WS-Management's port (the engine shows the one on both)."""
    if spec.tls == "system":
        return await system_context()
    if spec.tls == "insecure":
        return unverified_context()
    if not spec.cert_pem:
        # Never remembered here: the tile does that on its own port, where the password is first offered.
        raise KvmError("no_stream", "The engine's certificate is not known yet", 503)
    try:
        return pinned_context(spec.cert_pem)
    except (ssl.SSLError, TypeError, ValueError):
        raise KvmError("cert_invalid", "The certificate saved for this device cannot be read. Look at its certificate and trust it again.") from None


def sign_in_message(kind: int, texts: list[bytes]) -> bytes:
    """A sign-in message of the redirection port: its kind, then texts, each with its length in the byte before it."""
    data = b"".join(bytes((len(text),)) + text for text in texts)
    return bytes((AUTHENTICATE, 0, 0, 0, kind)) + len(data).to_bytes(4, "little") + data


def texts_of(data: bytes, count: int) -> list[bytes]:
    """`count` texts out of what an answer carries, each with its length in the byte before it. RfbError where they are not all there."""
    found: list[bytes] = []
    at = 0
    for _ in range(count):
        if at >= len(data) or at + 1 + data[at] > len(data):
            raise rfb.RfbError(rfb.PROTOCOL, "the engine's answer to the sign-in is cut short")
        found.append(data[at + 1 : at + 1 + data[at]])
        at += 1 + data[at]
    return found


def redirection_digest(username: str, realm: str, password: str, nonce: str, cnonce: str) -> str:
    """The Digest response the redirection port wants: MD5, qop "auth", over POST and /RedirectionService (RFC 7616's own sums)."""

    def md5(text: str) -> str:
        return hashlib.md5(text.encode("utf-8", "surrogatepass")).hexdigest()

    return md5(f"{md5(f'{username}:{realm}:{password}')}:{nonce}:{NC}:{cnonce}:auth:{md5(f'POST:{REDIRECTION_URI}')}")


async def _sign_in_answer(stream: rfb.Stream, within: float) -> tuple[int, int, bytes]:
    """The engine's answer to a sign-in message: (what it says, of which kind, what it carries)."""
    head = await stream.read(9, within)
    if head[0] != AUTHENTICATED:
        raise rfb.RfbError(rfb.PROTOCOL, f"the engine's handshake went wrong: it said {head[0]:#04x} where its answer to the sign-in belongs")
    length = int.from_bytes(head[5:9], "little")
    if length > MOST_SIGN_IN_DATA:
        raise rfb.RfbError(rfb.LIMIT, f"the engine's answer to the sign-in says it is {length} bytes long, which no such answer is")
    return head[1], head[4], (await stream.read(length, within) if length else b"")


class Answered(NamedTuple):
    """Where the engine that said which PC it is answered from (an address; None: not known), and the realm it signs in in
    (None: not known): what a session to the screen goes to, and compares on its own connection."""

    address: str | None
    realm: str | None


PEER = "qkvm.answered_from"  # (the request extension an answer's address is noted in: see `_peer_of`)
OTHER_ENGINE = (
    "Another engine answers on this PC's redirection port: it signs in in another realm than the engine that said it is this "
    "tile's PC. Nothing was sent to it: no password, no key, and its screen is not shown."
)


async def _peer_of(response: httpx.Response) -> None:
    """Note on the request the address its answer came from (an event hook of the tile's connection; nothing where the
    connection does not say it)."""
    try:
        stream = response.extensions.get("network_stream")
        peer = stream.get_extra_info("server_addr") if stream is not None else None
    except Exception:  # (what the library hands out is its own: an address not to be had is no answer's failure)
        return
    if isinstance(peer, tuple) and peer and isinstance(peer[0], str) and peer[0]:
        response.request.extensions[PEER] = peer[0]


class OtherEngine(rfb.RfbError):
    """What answers on the redirection port is not the engine that said which PC it is (see `signed_in`): nothing of the
    password went to it."""


class InUse(rfb.RfbError):
    """The engine answered the start of a session that another viewer has one (IN_USE): nothing of the password went out."""


async def redirect(
    stream: rfb.Stream,
    username: str,
    password: str,
    before_password: Callable[[], Any],
    within: float = REDIRECTION_STEP,
    taken: Callable[[], Any] | None = None,
    realm: str | None = None,
) -> None:
    """Intel's handshake on the redirection port, for the KVM, up to where RFB begins.

    rfb.RfbError says why it did not get there: PROTOCOL (what answers is not an engine's redirection port, or
    the handshake went another way than the engine's does), REFUSED (the engine does not start a KVM session
    just now, or answered the sign-in with neither yes nor no), AUTH (it said no to the password: only that),
    UNSUPPORTED (no Digest sign-in), LIMIT, TIMEOUT, CLOSED. `before_password` is told the moment before the
    answer made with the password goes out, and nothing of the password goes out before the engine asked; `taken`,
    the moment the engine says yes to it (whatever follows: the password was taken). `realm`: the realm of the engine that
    said which PC it is; OtherEngine, before the password goes, where the engine on this connection signs in in another.
    """
    await signed_in(stream, START_KVM, ("its KVM", "a KVM session"), username, password, before_password, within, taken, realm)
    await stream.write(KVM_GO)
    for _ in range(MOST_RECORDED + 1):
        first = (await stream.read(1, within))[0]
        if first != RECORDED:
            break
    if first != KVM_GOING:
        raise rfb.RfbError(rfb.PROTOCOL, f"the engine's handshake went wrong: it said {first:#04x} where the KVM begins")
    await stream.read(7, within)


async def signed_in(
    stream: rfb.Stream,
    start: bytes,
    words: tuple[str, str],
    username: str,
    password: str,
    before_password: Callable[[], Any],
    within: float = REDIRECTION_STEP,
    taken: Callable[[], Any] | None = None,
    realm: str | None = None,
) -> None:
    """Intel's handshake on the redirection port up to the sign-in taken, for a session of the kind `start` asks for (the
    KVM, the serial console); `words`: what that is ("its KVM", "a KVM session"), for what is said when it is refused. The
    errors, `before_password`, `taken` and `realm` are those of `redirect`."""
    user, uri = username.encode("utf-8"), REDIRECTION_URI.encode()
    if not user or len(user) > 255:
        raise rfb.RfbError(rfb.UNSUPPORTED, "the user name is not one the redirection port's sign-in can carry")  # (sent nothing)
    await stream.write(start)
    head = await stream.read(4, within)
    if head[0] != STARTED:
        raise rfb.RfbError(rfb.PROTOCOL, "what answers on the redirection port is not Intel AMT's redirection service")
    if head[1] == IN_USE:
        raise InUse(rfb.REFUSED, f"another viewer has {words[0]}: the engine gives one session at a time")
    if head[1] != 0:
        raise rfb.RfbError(rfb.REFUSED, f"the engine does not start {words[1]} (it answers {head[1]})")
    rest = await stream.read(9, within)
    if rest[8]:
        await stream.read(rest[8], within)  # (what the maker of the PC adds to the answer: nothing this program reads)
    await stream.write(sign_in_message(QUERY, []))
    _, kind, offered = await _sign_in_answer(stream, within)
    if kind != QUERY:
        raise rfb.RfbError(rfb.PROTOCOL, "the engine answered which sign-ins it takes with another kind of answer")
    if DIGEST not in offered:
        kinds = ", ".join(str(one) for one in sorted(set(offered))) or "none"
        raise rfb.RfbError(rfb.UNSUPPORTED, f"the engine does not take a Digest sign-in on its redirection port (it offers {kinds})")
    # The name and where, and nothing else: the engine answers with its realm and a nonce, as a 401 does.
    await stream.write(sign_in_message(DIGEST, [user, b"", b"", uri, b"", b"", b"", b""]))
    said, kind, carried = await _sign_in_answer(stream, within)
    if kind != DIGEST or said != ASKING:
        raise rfb.RfbError(rfb.PROTOCOL, f"the engine did not ask for the password the way Digest does (it answered {said} of kind {kind})")
    challenged, nonce, qop = (text.decode("latin-1") for text in texts_of(carried, 3))
    if not (HANDED.fullmatch(challenged) and HANDED.fullmatch(nonce)):
        raise rfb.RfbError(rfb.PROTOCOL, "the engine's challenge holds what no challenge does")
    if "auth" not in {part.strip().lower() for part in qop.split(",")}:
        raise rfb.RfbError(rfb.UNSUPPORTED, "the engine wants a kind of Digest this program does not answer")
    if realm is not None and challenged != realm:
        # (On this very connection, which the password and then the keys take: an engine that signs in in another realm than
        # the one that said which PC it is, is another engine. Every engine has one realm, its WS-Management's and this port's.)
        raise OtherEngine(rfb.REFUSED, "the engine on its redirection port signs in in another realm than the engine that said which PC it is")
    cnonce = secrets.token_hex(16)
    response = redirection_digest(username, challenged, password, nonce, cnonce)
    before_password()
    answer = [user, challenged.encode("latin-1"), nonce.encode("latin-1"), uri, cnonce.encode(), NC.encode(), response.encode(), b"auth"]
    await stream.write(sign_in_message(DIGEST, answer))
    said, kind, _ = await _sign_in_answer(stream, within)
    if said == ASKING and kind == DIGEST:
        raise rfb.RfbError(rfb.AUTH, "the engine rejected the password")
    if said != ACCEPTED:
        raise rfb.RfbError(rfb.REFUSED, f"the engine answered the sign-in with {said}, which is neither yes nor no")
    if taken is not None:
        taken()


# --- SOAP, the few shapes WS-Management needs ------------------------------------------------------


def _envelope(action: str, resource: str, body: str, selectors: dict[str, str] | None = None) -> bytes:
    chosen = "".join(f'<w:Selector Name="{escape(name)}">{escape(value)}</w:Selector>' for name, value in (selectors or {}).items())
    return (
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<s:Envelope xmlns:s="{SOAP}" xmlns:a="{ADDRESSING}" xmlns:w="{WSMAN_NS}">'
        f"<s:Header><a:Action s:mustUnderstand=\"true\">{action}</a:Action><a:To>{WSMAN}</a:To>"
        f"<w:ResourceURI>{resource}</w:ResourceURI><a:MessageID>uuid:{uuid.uuid4()}</a:MessageID>"
        f"<a:ReplyTo><a:Address>{ANONYMOUS}</a:Address></a:ReplyTo><w:OperationTimeout>{TIMEOUT}</w:OperationTimeout>"
        f"{f'<w:SelectorSet>{chosen}</w:SelectorSet>' if chosen else ''}</s:Header>"
        f"<s:Body>{body}</s:Body></s:Envelope>"
    ).encode()


def get_of(resource: str, selectors: dict[str, str] | None = None) -> bytes:
    """The question "what is the one instance of this class" (a class with a single instance needs no selector on Intel AMT)."""
    return _envelope(TRANSFER + "/Get", resource, "", selectors)


def enumerate_of(resource: str) -> bytes:
    return _envelope(ENUMERATION + "/Enumerate", resource, f'<n:Enumerate xmlns:n="{ENUMERATION}"/>')


def pull_of(resource: str, context: str) -> bytes:
    body = f'<n:Pull xmlns:n="{ENUMERATION}"><n:EnumerationContext>{escape(context)}</n:EnumerationContext><n:MaxElements>{MAX_ITEMS}</n:MaxElements></n:Pull>'
    return _envelope(ENUMERATION + "/Pull", resource, body)


def power_change(state: int) -> bytes:
    """Ask the power management service for `state`, of the PC itself (the "ManagedSystem" computer system)."""
    body = (
        f'<r:RequestPowerStateChange_INPUT xmlns:r="{POWER_SERVICE}"><r:PowerState>{int(state)}</r:PowerState>'
        f"<r:ManagedElement><a:Address>{ANONYMOUS}</a:Address><a:ReferenceParameters><w:ResourceURI>{COMPUTER}</w:ResourceURI>"
        f'<w:SelectorSet><w:Selector Name="CreationClassName">CIM_ComputerSystem</w:Selector><w:Selector Name="Name">ManagedSystem</w:Selector>'
        f"</w:SelectorSet></a:ReferenceParameters></r:ManagedElement></r:RequestPowerStateChange_INPUT>"
    )
    return _envelope(POWER_SERVICE + "/RequestPowerStateChange", POWER_SERVICE, body)


def state_change(resource: str, state: int) -> bytes:
    """Ask a service that is the only one of its class (the KVM's access point) to be in `state`: 2 enabled, 3 disabled."""
    body = f'<r:RequestStateChange_INPUT xmlns:r="{resource}"><r:RequestedState>{int(state)}</r:RequestedState></r:RequestStateChange_INPUT>'
    return _envelope(resource + "/RequestStateChange", resource, body)


def put_of(resource: str, properties: list[tuple[str, str]]) -> bytes:
    """Have the one instance of a class hold these properties (a Put: what it is not given, it may lose; give it what it said)."""
    name = resource.rsplit("/", 1)[-1]
    held = "".join(f"<r:{key}>{escape(value)}</r:{key}>" for key, value in properties)
    return _envelope(TRANSFER + "/Put", resource, f'<r:{name} xmlns:r="{resource}">{held}</r:{name}>')


# --- starting into the BIOS setup (AMT_BootSettingData, CIM_BootService) --------------------------------
# Intel AMT SDK, the WS-Management class reference: AMT_BootCapabilities.BIOSSetup says the engine can do it;
# AMT_BootSettingData.BIOSSetup "Enters the CMOS Setup screen on the next boot cycle" (a boolean, Put-required,
# "can be true only when no boot source is set"); CIM_BootService.SetBootConfigRole with Role 1 (IsNextSingleUse)
# makes the settings take effect on the next power change, once; then the power is changed. DMTF's Boot Control
# profile (DSP1012) is the model SetBootConfigRole follows.
BOOT_CAPABILITIES = AMT + "AMT_BootCapabilities"
BOOT_SETTINGS = AMT + "AMT_BootSettingData"
BOOT_SERVICE = CIM + "CIM_BootService"
BOOT_CONFIG = CIM + "CIM_BootConfigSetting"
BOOT_CONFIG_INSTANCE = "Intel(r) AMT: Boot Configuration 0"  # the one boot configuration, by its InstanceID (SDK)
# The properties a Put of AMT_BootSettingData carries. A real engine refused a Put that left any of these out ("the
# supplied SOAP violates the corresponding XML schema definition"), so every one of these the engine reported goes along.
# Every one but BIOSSetup is sent at its OWN safe value, not echoed as the engine gave it: so that starting into the setup
# carries out nothing another tool left armed without a role (an erase, a BIOS reset, a boot source, a password bypass).
# `BOOT_PUT_KEEP` are the identifiers, echoed as they are; `BOOT_PUT_NUMBERS` are the numbers, set to 0; the rest are
# booleans, set to false. (Assigning SecureErase is said to be an error from Release 20; such a board has not been met.)
BOOT_PUT_PROPERTIES = (
    "BIOSPause", "BIOSSetup", "BootMediaIndex", "ConfigurationDataReset", "ElementName", "EnforceSecureBoot",
    "FirmwareVerbosity", "ForcedProgressEvents", "IDERBootDevice", "InstanceID", "LockKeyboard", "LockPowerButton",
    "LockResetButton", "LockSleepButton", "OwningEntity", "PlatformErase", "ReflashBIOS", "SecureErase",
    "UefiBootNumberOfParams", "UseIDER", "UseSOL", "UseSafeMode", "UserPasswordBypass",
)  # fmt: skip
BOOT_PUT_KEEP = ("InstanceID", "ElementName", "OwningEntity")  # identifiers, echoed as the engine gave them
BOOT_PUT_NUMBERS = ("BootMediaIndex", "FirmwareVerbosity", "IDERBootDevice", "UefiBootNumberOfParams")  # set to 0
# A boot option that destroys data or resets the machine, which qKVM never arms: a Put is refused where one of these is
# already set (another tool is in the middle of arming it), rather than silently clearing or carrying it out.
# What Start into BIOS setup says where it would have cleared a BIOS setup boot that was armed before it was pressed (an
# earlier press, not booted since, or another tool): a press that did not go through leaves the PC as it found it.
ARMED_BEFORE = "the BIOS setup boot was armed already before this press, and is left armed as it was, so the next boot may land in the BIOS setup"
# What the clearing says where the read before it shows the boot not armed (the Put not taken, or another tool cleared it):
# nothing was cleared, and "cleared again" would not be so.
SHOWS_NOT_ARMED = "the BIOS setup boot shows not armed"
ARMED_BEFORE_MADE_NEXT = "the BIOS setup boot was armed already before this press, which made it the next boot; it is left so, and the next boot will land in the BIOS setup"
ARMED_BEFORE_MAYBE_NEXT = "the BIOS setup boot was armed already before this press, which may have made it the next boot; it is left so, and the next boot may land in the BIOS setup"
BOOT_DESTRUCTIVE = ("PlatformErase", "SecureErase", "ConfigurationDataReset", "ReflashBIOS", "UseIDER", "UserPasswordBypass")
# A Start into BIOS setup that has not come to its power command within this many seconds goes no further: nothing more is
# armed or sent, and what was armed is cleared again (whoever pressed may have stopped waiting; the page waits four minutes
# for this press). As over Redfish (redfish.SETUP_WITHIN). Looked at before each request that changes something, so nothing
# under way is cut off for it; a real engine armed it in a quarter of a second.
SETUP_WITHIN = 120.0


def boot_setting_put(settings: Fields, bios_setup: bool) -> bytes:
    """A Put of AMT_BootSettingData that arms (true) or clears (false) "start into the BIOS setup" on the next boot, with
    every other boot option at its own safe value (no boot source, no erase, no reset): see BOOT_PUT_PROPERTIES."""
    held: list[tuple[str, str]] = []
    for key in BOOT_PUT_PROPERTIES:
        if key == "BIOSSetup":
            held.append((key, "true" if bios_setup else "false"))
        elif key not in settings:
            continue  # (one the engine did not report is not sent: older firmware whose schema lacks it would refuse the Put)
        elif key in BOOT_PUT_KEEP:
            if isinstance(value := settings.get(key), str) and value:
                held.append((key, value))
        elif key in BOOT_PUT_NUMBERS:
            held.append((key, "0"))
        else:
            held.append((key, "false"))
    return put_of(BOOT_SETTINGS, held)


def set_boot_config_role(role: int) -> bytes:
    """CIM_BootService.SetBootConfigRole on the one boot configuration; Role 1 is IsNextSingleUse (the armed settings are
    used the next time the PC is powered, once, and then cleared). From Intel's AMT SDK and DMTF DSP1012."""
    body = (
        f'<r:SetBootConfigRole_INPUT xmlns:r="{BOOT_SERVICE}"><r:BootConfigSetting><a:Address>{ANONYMOUS}</a:Address>'
        f'<a:ReferenceParameters><w:ResourceURI>{BOOT_CONFIG}</w:ResourceURI>'
        f'<w:SelectorSet><w:Selector Name="InstanceID">{escape(BOOT_CONFIG_INSTANCE)}</w:Selector></w:SelectorSet>'
        f"</a:ReferenceParameters></r:BootConfigSetting><r:Role>{int(role)}</r:Role></r:SetBootConfigRole_INPUT>"
    )
    return _envelope(BOOT_SERVICE + "/SetBootConfigRole", BOOT_SERVICE, body)


Fields = dict[str, str | list[str]]


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def fields_of(element: ET.Element) -> Fields:
    """An instance as the engine wrote it, by the names of its properties: a text each, a list where a name repeats.

    Only the first few hundred children, and only what stands in each as text, cut short: a property that is
    itself a record (a reference to another instance) is "not said", and nothing here is walked without end.
    """
    found: Fields = {}
    for child in list(element)[:256]:
        name, text = local(child.tag), " ".join((child.text or "").split())[:512]
        if len(child):  # a record inside the record: its text is not what it says
            continue
        had = found.get(name)
        if had is None:
            found[name] = text
        elif isinstance(had, list):
            had.append(text)
        else:
            found[name] = [had, text]
    return found


def text_of(fields: Fields, name: str, limit: int = 80) -> str | None:
    """A property that is one text, as one short line; None where it is not said, or said more than once."""
    value = fields.get(name)
    return plain(value, limit) if isinstance(value, str) and value else None


def int_of(fields: Fields, name: str, low: int = 0, high: int = 2**32) -> int | None:
    """A property that is one whole number within `low` and `high`; None for anything else."""
    value = fields.get(name)
    if not isinstance(value, str) or not re.fullmatch(r"-?[0-9]{1,20}", value):
        return None
    number = int(value)
    return number if low <= number <= high else None


def ints_of(fields: Fields, name: str, low: int = 0, high: int = 2**32) -> list[int]:
    """A property that is a list of whole numbers (one is a list of one); what is not a number in range is left out."""
    value = fields.get(name)
    values = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    return [int(one) for one in values[:MAX_ITEMS] if re.fullmatch(r"-?[0-9]{1,20}", one) and low <= int(one) <= high]


def bool_of(fields: Fields, name: str) -> bool | None:
    value = fields.get(name)
    said = value.strip().lower() if isinstance(value, str) else ""
    return True if said in ("true", "1") else False if said in ("false", "0") else None


PERHAPS_DONE = "The machine's answer to the command did not come back: it may have been done. Look at the PC before trying again."
UNREADABLE_ANSWER = "The machine's answer to the command could not be read: it may have been done. Look at the PC before trying again."


def between_states(power: int) -> KvmError:
    """What a power button that goes by the PC's power says where that is neither running nor off (RUNNING, NOT_RUNNING):
    nothing was done, and the state named (a state between two, or one that says nothing)."""
    if power in POWER_WORDS and power != 1:
        said = f"changing its state just now ({POWER_WORDS[power]})"
    else:
        said = f"in a power state qKVM does not know ({POWER_WORDS.get(power, power)})"
    return KvmError("action_failed", f"Nothing was done: the PC is {said}. Try again in a moment.")


class PerhapsDone(KvmError):
    """A command whose answer did not come back: it went out, and may have been done (code "timeout")."""


class Fault(KvmError):
    """The engine answered a question with a SOAP fault: its words are in `message`, its kind in `subcode`."""

    def __init__(self, subcode: str, reason: str, status: int) -> None:
        super().__init__("bad_response", f"The machine answered: {reason or subcode or f'HTTP {status}'}")
        self.subcode = subcode  # "DestinationUnreachable": no such class on this machine; "AccessDenied": not for this account

    @property
    def no_such_thing(self) -> bool:
        return self.subcode in ("DestinationUnreachable", "InvalidResourceURI")

    @property
    def not_allowed(self) -> bool:
        """The account was let in and may not ask this (WS-Management's own word for it)."""
        return self.subcode == "AccessDenied"


def body_of(reply: httpx.Response) -> ET.Element:
    """The Body of a SOAP answer, or the error that it is none: a fault, something that is not XML, or not SOAP."""
    kind = reply.headers.get("content-type", "").split(";")[0].strip().lower()
    if kind not in ("application/soap+xml", "application/xml", "text/xml"):
        raise KvmError("bad_response", f"The machine answered with {plain(kind, 40) or 'no kind of content'} where SOAP was expected (HTTP {reply.status_code})")
    data = reply.content
    # No answer of an engine has a document type: one that brings its own is after the parser, not the wall
    # (a handful of entity declarations unfold to gigabytes in a parser that lets them). Looked for as the
    # bytes they are, which means the answer has to be in an encoding where they are those bytes: the parser
    # reads UTF-16 as well, by its first bytes, and there the same declarations would pass unseen.
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" in data[:4]:
        raise KvmError("bad_response", "The machine's answer is not written the way SOAP is")
    shouted = data.upper()
    if b"<!DOCTYPE" in shouted or b"<!ENTITY" in shouted:
        raise KvmError("bad_response", "The machine's answer declares a document type, which SOAP has no use for")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError, LookupError):
        # (Not only a parse error: the parser refuses an answer that declares a multi-byte encoding with ValueError, and one
        # that declares an encoding it does not know with LookupError. Left to go past, a reset that went out and was
        # answered so ended without an answer to the page and without an entry in the activity log.)
        raise KvmError("bad_response", f"The machine's answer is not SOAP (HTTP {reply.status_code})") from None
    body = root.find(f"{{{SOAP}}}Body") if root.tag == f"{{{SOAP}}}Envelope" else None
    if body is None:
        raise KvmError("bad_response", f"The machine's answer is not a SOAP envelope (HTTP {reply.status_code})")
    fault = body.find(f"{{{SOAP}}}Fault")
    if fault is not None or reply.status_code != 200:
        subcode = reason = ""
        if fault is not None:
            value = fault.find(f"{{{SOAP}}}Code/{{{SOAP}}}Subcode/{{{SOAP}}}Value")
            subcode = plain(local((value.text or "").strip().split(":")[-1]), 64) or "" if value is not None else ""
            text = fault.find(f"{{{SOAP}}}Reason/{{{SOAP}}}Text")
            reason = plain(text.text, 200) or "" if text is not None else ""
        raise Fault(subcode, reason, reply.status_code)
    return body


def _first_instance(body: ET.Element) -> ET.Element | None:
    children = list(body)
    return children[0] if children else None


def family_of(fields: Fields) -> str | None:
    """What a CIM_Processor instance says the processor is, in a few plain words."""
    family = int_of(fields, "Family", 1, 65535)
    if family == 1:
        name = text_of(fields, "OtherFamilyDescription", 60)
    elif family is not None:
        name = FAMILIES.get(family) or f"processor family {family}"
    else:
        name = None
    speed = int_of(fields, "MaxClockSpeed", 1, 100_000)
    if name and speed:
        return f"{name}, {speed / 1000:.1f} GHz" if speed >= 1000 else f"{name}, {speed} MHz"
    return name


def own_number(guid: str | None) -> str | None:
    """The number a PC gives for itself, as a mark to know it by; None where it gives none worth the name (all zeros, "0")."""
    if not guid or not PLATFORM.fullmatch(guid) or len(set(guid.lower())) < 4:
        return None
    return "amt:" + hashlib.sha256(guid.lower().encode()).hexdigest()[:32]


def looks_like_amt(reply: httpx.Response) -> bool:
    """Whether what answered is an Intel management engine, by what every answer of one carries: its name in the
    Server header, or its sign-in realm, which no other device writes that way."""
    if SIGN in reply.headers.get("server", "").lower():
        return True
    challenge = challenge_from(reply.headers.get_list("www-authenticate"))
    return challenge is not None and REALM.fullmatch(challenge.realm) is not None


async def what_answers(get: Callable[[str], Awaitable[httpx.Response]], base_url: str) -> str:
    """Ask, without a password, what is at `base_url`: "amt" (an Intel management engine), "other" (something
    that answers and is none), "unconnected" (no connection was made: refused, or a TLS handshake that failed,
    which the library says alike) or "silent" (no answer in time). `get` asks for a URL, bounded (kvm.bounded)."""
    answered = "silent"  # a connection that takes too long to make, or an answer that never comes
    try:
        reply = await get(f"{base_url}{WSMAN}")
        answered = "amt" if looks_like_amt(reply) else "other"
    except httpx.ConnectError:
        # (The library says "all connection attempts failed" for a refusal, whatever the system said, and raises the same
        # for a TLS handshake that failed: which of the two it was is for whoever needs to know to ask; see `detect`.)
        answered = "unconnected"
    except (httpx.HTTPError, KvmError):
        pass
    return answered


async def detect(url: str, scheme_given: bool, port: int | None, within: float = 5.0) -> tuple[str, str] | None:
    """Whether an Intel AMT machine answers for the address somebody typed: ("amt", the address to use) or None.

    Typed with a port, it is asked at that port and nowhere else. Typed without one, it is asked on the two
    ports every engine listens on, TLS first. What answers only the plain way is taken that way where nothing
    was said about how it is to be talked to and the TLS port plainly refuses (nothing listens there: asked
    with a bare connection, as `kvm.listens` asks); where `https://` was typed, or something on the TLS port
    is merely slow (a device slow to wake is not "no device") or takes the connection and fails the TLS
    handshake (an engine with an old TLS stack, or busy while its PC starts), that is said, and the plain
    address is the person's to type. Taken the plain way, the password goes as an MD5 Digest on the wire,
    and the screen, the keys and the typed texts over the plain redirection port.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    host = f"[{host}]" if ":" in host else host
    if port is not None or parts.port is not None:
        candidates = [url]
    else:
        candidates = [f"{scheme}://{host}:{number}" for scheme, number in PORTS]
    # (A refusal takes two seconds to be heard on Windows: the connection is given four, as `listens` gives it.)
    async with httpx.AsyncClient(verify=False, timeout=httpx.Timeout(3.0, connect=4.0), trust_env=False) as client:

        async def get(asked: str) -> httpx.Response:
            return await bounded(client, client.build_request("GET", asked), MAX_PROBE, within)

        answers = dict(zip(candidates, await asyncio.gather(*(what_answers(get, candidate) for candidate in candidates)), strict=True))
    found = [candidate for candidate, answered in answers.items() if answered == "amt"]
    if not found:
        return None
    chosen = found[0]
    if chosen.startswith("http://"):
        secure = next((candidate for candidate in candidates if candidate.startswith("https://")), None)
        if scheme_given and url.startswith("https://"):
            raise KvmError("plain_only", f"Nothing answers over TLS at this address, but an Intel AMT machine answers over plain HTTP. To add it that way, type {chosen}")
        # "Unconnected" is a refusal or a failed TLS handshake: only a refusal of the bare connection is nothing there.
        if secure is not None and (answers[secure] != "unconnected" or await listens(secure)):
            raise KvmError(
                "plain_only",
                f"An Intel AMT machine answers over plain HTTP at this address, and something on its TLS port did not answer in time or did not finish a TLS handshake. To add it the plain way, type {chosen}; for TLS, try again.",
            )
    return "amt", chosen


class AmtScreen(VncDevice):
    """The PC's screen through Intel AMT's own KVM: the redirection port, Intel's handshake on it, then RFB, read by the
    shared reader as a VNC server's screen is read (vncdevice.py does the rest: the session, its pace, its pictures).

    It belongs to the PC's tile (AmtDevice), which decides whether a session may be opened at all (the KVM switched
    on, admin control mode, no consent asked), and it shares the tile's address, account and password, its
    remembered certificate and the count of what the engine said to that password (kvm.REJECTED): a no on either
    port is counted for the password, and while it stands no new sign-in offers it on either (the WS-Management
    port's signed looks go on while the sign-in it has holds, as they do for its own no). What goes wrong with the
    screen alone (a session refused, a stream that is not RFB, another certificate on its port) stays the screen's,
    said on the tile, and the tile goes on saying how the PC is.

    A tile that is only shown on the wall gets a still every STILL_EVERY (each a short session: Intel's border is on the
    PC's own monitor only for the seconds that takes), plus one at once when the tile first appears and one after a power
    change is seen; between stills the cached one is handed out, with its age. A session is held open, and drawn at a
    viewer's pace, only while the machine is enlarged or its live view is open (`_is_live`): the border is there then, and
    not for a tile nobody is watching close up.
    """

    kind = "amt"
    THING = "the PC's screen"
    # Raw only, with the screen's size changes. Offered ZRLE (16) as well, a real engine packed one rectangle in thirteen
    # and the whole screen came no sooner (4.7 s against 4.8 s at 2560 by 1440): its own pace is what a picture takes.
    ENCODINGS = (rfb.RAW, rfb.DESKTOP_SIZE)
    PIXELS = rfb.RGB565  # (the engine resets the connection at any format of 32 bits)
    # Signed in to with Digest before RFB begins: RFB's None alone. What asks for VNC authentication after Intel's
    # handshake is answered nothing (its DES answer, keyed on the password, would hand out far more than the Digest does).
    SIGNS_IN = (rfb.SECURITY_NONE,)
    # Every session begins with a Digest sign-in: an engine that gives a picture and hangs up, every time, is asked less and
    # less often (a picture is no proof that it is well again; a session that lasted half a minute is).
    SETTLED_BY_A_FRAME = False
    GREETED_AS_38 = (b"RFB 004.000\n",)  # what the engine's KVM greets with (seen on a real one), speaking 3.8 after it
    LOOK_PACE = 1.0
    LIVE_PACE = 0.1
    INPUT_AFTER = INPUT_AFTER
    LET_GO_AFTER = 60.0  # (the session is held only while live or input goes: see `_let_go_if_unwanted`)
    LOG_CONNECT = False  # (a short session again and again: a still every five minutes, a session per live view)
    STILL_EVERY = STILL_EVERY
    # A still waits this long for its session and its first frame: longer than the handshake's own budget
    # (REDIRECTION_WITHIN) and the connect, so a session that fails resolves itself (and resolves its sign-in count) rather
    # than being cut off part way through, which would leave the password held back and the failure uncounted.
    STILL_WAIT = REDIRECTION_WITHIN + CONNECT_WAIT + 3.0
    STILL_RETRY = BAD_HOLD  # seconds before a still that came to nothing is tried again, doubling up to STILL_EVERY

    def __init__(
        self,
        spec: DeviceSpec,
        checked: Callable[[], Awaitable[Answered]] | None = None,
        session_open: Callable[[], Awaitable[bool | None]] | None = None,
        is_there: Callable[[], None] | None = None,
    ) -> None:
        """`checked`: asked before each session is opened whether the engine at the address is that of the tile's PC (the
        tile's AmtDevice._before_a_session): KvmError where it is not, or could not be told; else where that engine answered
        from and the realm it signs in in (see Answered), which the session goes to and compares. `session_open`: whether
        the engine says its KVM has a session open (the tile's AmtDevice._kvm_session_open; see IN_USE_WORDS). `is_there`:
        told of each session that is let in (the tile's AmtDevice._screen_is_there)."""
        super().__init__(spec, None)  # (the certificate is the engine's, remembered by the tile on its first look)
        self._checked = checked
        self._session_open = session_open
        self._is_there = is_there
        self._in_use = False  # another viewer has the engine's KVM, as the last session found (until one is let in)
        self._in_use_at = float("-inf")  # ...when that was found
        self._live_at = float("-inf")
        # The engine's SessionTimeout (minutes), as the tile's last look found it. A real engine ended a session at
        # that time to the second although it was asked for a picture every second: such an end is no failure.
        self.timeout_minutes: int | None = None
        self._ran_out_at = float("-inf")  # when a session last ended at its time (the live view's bridge)
        self._live_last: Snapshot | None = None  # the last live picture, for the moments the next session takes (BRIDGE)
        self._still: Snapshot | None = None  # the last still handed out between stills (a tile that is only shown)
        self._still_at = float("-inf")  # when that still's session drew it
        self._tried_still_at = float("-inf")  # when a still was last attempted (paces retries of one that drew no frame)
        self._still_fails = 0  # stills that opened a session but drew no frame, in a row (reset by one that draws)
        # (Both as the screen this one took the place of left them: kept beside the screens behind doors' pace, see
        # vncdevice._STILL_PACED, and not begun at nothing whenever the tile is edited, its certificate trusted, or the saved
        # passwords locked and opened again.)
        self._still_fails, self._tried_still_at = vncdevice._STILL_PACED.get(self._still_paced_as(), (0, float("-inf")))
        self._refresh_still = False  # a power change was seen: take one at once (see `want_still`)
        self._taking: asyncio.Task[None] | None = None  # a still session in flight
        self._asking = False  # a session being opened is asking the tile which PC answers (see `_open`)
        self._came_to: KvmError | None = None  # what the last session tried came to, until one is let in (see `came_to`)
        self._came_to_at = float("-inf")  # ...and when

    async def close(self) -> None:
        await super().close()  # (closed first: nothing new is opened; the session the still used is stopped with it)
        await stopped([self._taking])  # (and the still itself, waited for: nothing of it runs on unowned)

    def tidy(self) -> None:
        super().tidy()
        if time.monotonic() - self._wanted_at > KEEPALIVE_IDLE:
            self._live_last = None

    def _cut(self, session: Any, error: KvmError) -> KvmError:
        # (Not the run of a VNC server that ends what it lets in: the engine ends its session at its own time, every few
        # minutes, and in a run its tile said its redirection port failed and offered no screen for the waits.)
        return self._failed(error)

    def want_still(self) -> None:
        """Take a still at the next look (the PC's power was seen to change): one picture of what the screen shows now."""
        self._refresh_still = True

    def _still_paced_as(self) -> str:
        return f"{self.kind}\0{self.spec.base_url}"

    def _keep_still_pace(self) -> None:
        """Write down how the stills are paced (see __init__): where the last came to nothing; where it drew, nothing to keep."""
        if self._closed:
            return  # (retired: the screen that took its place says how its stills are paced)
        kept = vncdevice._STILL_PACED
        kept.pop(self._still_paced_as(), None)  # (the newest last)
        if self._still_fails:
            kept[self._still_paced_as()] = (self._still_fails, self._tried_still_at)
            while len(kept) > vncdevice.MOST_PACED:
                del kept[next(iter(kept))]

    async def snapshot(self, width: int, fresh: float | None = None, big: bool = False, held: bool = False) -> Snapshot:
        """The PC's screen. Live (the machine enlarged, or its live view open): the session that is held, drawn at a
        viewer's pace, and the last picture for the seconds the next session takes after the engine ends one at its time.
        `held` (a tile set to live KVM, only shown): the same session, held while it is asked for (LET_GO_AFTER after the
        last), at a looking pace and not a viewer's. Only shown on the wall otherwise: a still every STILL_EVERY, each a
        short session; the cached one between them, with its age."""
        if held or self._is_live():
            try:
                # (Through VncDevice.snapshot: the session is held while the picture is made, and LET_GO_AFTER from when it is
                # handed over. Asked for here without it, a tile set to live KVM had its session let go of under a picture
                # that took longer than that, as the first of a session does on a busy computer, and the next look opened
                # another.)
                snap = await super().snapshot(width, fresh)
            except KvmError as ex:
                if ex.code == "no_stream" and self._live_last is not None and time.monotonic() - self._ran_out_at < BRIDGE:
                    return self._live_last
                raise
            self._live_last = self._still = snap
            self._still_at = time.monotonic()
            return snap
        return await self._a_still(width)

    async def _a_still(self, width: int) -> Snapshot:
        """The cached still (with its age); a fresh one, in the background, where one is due and may be taken now. The first
        look returns "no_stream" (the tile shows it is waking) and the still comes on a later look: so a request never waits
        out a whole still, which the page would give up on."""
        now = time.monotonic()
        due = self._still is None or self._refresh_still or now - self._still_at >= self.STILL_EVERY
        busy = self._taking is not None and not self._taking.done()
        # Not while a refusal or a port that is down stands (`_standing`); and, after stills that came to nothing in any way,
        # no sooner than a pause that grows to STILL_EVERY (counted from the end of the last one), so a tile that is only shown
        # costs a PC whose port is blocked, refused or slow a question and a connection now and then, not every few seconds.
        # A still due by the clock, by a power change or on first appearance is not held back by it where the last did not fail.
        hold = min(self.STILL_EVERY, self.STILL_RETRY * 2 ** min(self._still_fails - 1, 5)) if self._still_fails else 0.0
        if due and not busy and self._standing(now) is None and now - self._tried_still_at >= hold:
            self._tried_still_at = now  # (`_refresh_still` stays until a still is stored: a power change's still that fails is tried again)
            self._taking = asyncio.create_task(self._one_still(width))
        if self._still is None:
            if self._in_use and self._refusal is not None:
                raise self._refusal.with_traceback(None)  # (said as that, not as a picture to wait for: see IN_USE_WORDS)
            raise KvmError("no_stream", f"Waiting for {self.THING}", 503)
        return replace(self._still, still=True)

    async def _one_still(self, width: int) -> None:
        """One short session: open, wait for a frame (STILL_WAIT, past the handshake's own budget so a failing session ends
        itself), make the still, and close so Intel's border on the PC goes. Run in the background by `_a_still`. A session
        that was open already (held for keys, say) gives its picture and is left as it was."""
        task, stored, begun = None, False, None
        # (A session of someone else's, open or being opened (keys, the large view), gives its picture and is left as it was.)
        opened_here = self._session is None or self._session.done.is_set()
        try:
            with self.inputting():  # keeps the short session from being let go before a frame (see base `_let_go_if_unwanted`)
                try:
                    client = await self.ready(self.STILL_WAIT)
                finally:
                    begun = self._task if opened_here else None  # (the session this still began, also where it gave up waiting for it)
                task = self._task  # (the handshake is done, its sign-in counted: cutting this off leaves nothing pending)
                if client.frames == 0 and await self.next_frame(0, self.STILL_WAIT) is None:
                    return  # (no frame in time: counted below)
                if client is not self._connected_or_none():
                    return  # (the session ended meanwhile: no new one is opened only for the picture)
                snap = await self._picture(width, None)
            self._still, self._still_at, self._still_fails, self._refresh_still = snap, time.monotonic(), 0, False
            stored = True
            # A picture from a session that is still up, closed by qKVM and not by the engine: the port is well again (no
            # session of a still lasts SETTLED, so this is where a run of failures ends, and the next outage is logged).
            self._settled()
            if opened_here and client is self._connected_or_none():
                # (What a session before left down on the PC is let go of on this one: closed with the picture, it was gone before
                # the engine takes keys. Not what somebody holds who came meanwhile: it is then not closed, below.)
                await self._last_words(everything=False)
        except (KvmError, rfb.RfbError):
            pass  # (a refusal, a rejected password or a port that is down: recorded by the session itself, and counted below)
        finally:
            self._tried_still_at = time.monotonic()  # (the pause after a still that came to nothing counts from its end)
            if not stored:
                # A still that came to nothing, in any way: paced by `_a_still`'s ladder as well as by what the session
                # recorded, lest a shown tile ask a blocked, refusing or slow port every few seconds.
                self._still_fails += 1
            self._keep_still_pace()
            # Close the short session it opened; not one that was open before it, nor one a live view or keys took over
            # while it ran, nor a different one.
            if opened_here and task is not None and task is self._task and not self._is_live() and not self._inputs:
                await stopped([task])
            elif begun is not None and begun is self._task and not begun.done() and not self._is_live() and not self._inputs:
                # It gave up waiting for the session it began, which is still being opened: Intel's border would come up on the
                # PC for a picture nobody takes, and stay for LET_GO_AFTER. Stopped now where nothing is under way that must
                # not be cut off; else (the question which PC answers on the tile's own connection, or a sign-in on its way,
                # which cut off would leave the password held back and the try uncounted) let go of the moment it is open.
                session = self._session
                if self._asking or (session is not None and session.mark is not None):
                    self._wanted_at = time.monotonic() - self.LET_GO_AFTER
                else:
                    await stopped([begun])

    def live_seen(self) -> None:
        """A live line asks for the screen now: the pace is a viewer's, and the session is held, for the next moments."""
        self._live_at = time.monotonic()
        self._looking()

    def _is_live(self) -> bool:
        return super()._is_live() or time.monotonic() - self._live_at < 2.0

    def _start(self, urgent: bool = False) -> vncdevice._Session:
        # Set to health only: no session is opened, whatever asks for one (the tile's own paths refuse before this, in words
        # of their own: this is the one place every one of them passes).
        session = self._session
        if self.spec.amt_view == "health" and (session is None or session.done.is_set()):
            raise KvmError("no_picture", HEALTH_ONLY, 404)
        return super()._start(urgent)

    def _let_go_if_unwanted(self) -> float:
        # Set to health only: a session that was open when the view was changed is let go of at the pacer's next turn,
        # whoever was looking; not while keys or a still are still going through it (they finish, and then it goes).
        if self.spec.amt_view == "health" and not self._inputs and not self._making:
            raise vncdevice.LetGo
        return super()._let_go_if_unwanted()

    def let_go_now(self, everybody: bool = False) -> None:
        """The tile's view was changed to one that holds no session for a tile that is only shown: the session held for it
        (live KVM), or for keys a while ago, is let go of at its pacer's next turn instead of LET_GO_AFTER later. One that a
        live or enlarged view holds stays while that is open (`_is_live`), as one that keys or a still are using does; unless
        `everybody` (health only), where what a live or enlarged view asked a moment ago holds nothing either."""
        if everybody:
            self._live_at = float("-inf")
        self._wanted_at = self._made_at = float("-inf")
        self._wanted.set()  # (a pacer waiting out its idle pace asks again at once)
        client = self._connected_or_none()
        if client is not None:
            client.updated.set()  # (and one waiting for an update of a screen that stands still asks again whether anybody looks)

    async def _open(self) -> rfb.Stream:
        """The redirection port, over TLS where the tile's address is, with Intel's handshake done: what follows is RFB."""
        session = self._session
        assert session is not None  # (_run is only ever started for the session that is self._session)
        if not self.spec.password:
            raise KvmError("no_password", "No password saved for this device")
        try:
            host, port, tls = redirection_address(self.spec.base_url)
        except ValueError:
            raise self._left_alone(KvmError("bad_response", redirection_unknown(self.spec.base_url) or "Its redirection port is not known")) from None
        answered = Answered(None, None)
        if self._checked is not None:
            # Which PC the engine at this address is, asked afresh before anything goes to its redirection port: over plain
            # HTTP, or with its certificate not checked, another PC that took the address (a new lease) would be shown here,
            # and sent the keys typed into this tile. See AmtDevice._same_machine.
            self._asking = True  # (on the tile's own connection: not to be cut off, see `_one_still`)
            try:
                answered = await self._checked()
            except KvmError as ex:
                if ex is RETIRED or ex.code == "another_machine" or ex.code in DOWN_CODES:
                    # (The tile says it, and opens no session meanwhile; or WS-Management's port failed, which the tile's own
                    # looks find out about, and which is no failure of the redirection port.)
                    raise ex.with_traceback(None) from None
                raise self._left_alone(KvmError("bad_response", f"Which PC answers at this address could not be read: {ex.message}"), most=BAD_HOLD) from None
            finally:
                self._asking = False
        context = await self._redirection_tls() if tls else None
        try:
            # To the address the engine that said which PC it is answered from, not to the name resolved anew: a name with two
            # addresses (a stale record beside the current one, say) took the session, the password and the keys to another PC.
            stream = await rfb.open_tcp(answered.address or host, port, context, CONNECT_WAIT, name=host)
        except OSError as ex:
            raise self._failed(self._connect_error(ex, self.spec.tls)) from None
        offered = REJECTED.what("login", self.spec)
        password_out = False

        def sending() -> None:
            # Asked again the moment before the answer goes out: the handshake takes seconds, and a no heard on the
            # WS-Management port meanwhile (or a sign-in of its under way) stands for this password here too.
            nonlocal password_out
            self._not_yet(offered, NO_SAID)
            session.mark = REJECTED.sent(offered)
            password_out = True

        def taken() -> None:
            # The password was taken: that is the sign-in, whatever the handshake or RFB says after it.
            REJECTED.accepted(offered)
            _taken(offered)
            session.mark = None

        try:
            async with asyncio.timeout(REDIRECTION_WITHIN):
                # (And on this very connection the engine's realm is compared with that of the engine that said which PC it is,
                # before anything made of the password goes: see `signed_in`.)
                await redirect(stream, self.spec.username, self.spec.password, sending, taken=taken, realm=answered.realm)
        except TimeoutError:
            await stream.close()
            raise rfb.RfbError(rfb.TIMEOUT, "the engine did not finish its handshake in time") from None
        except OtherEngine:
            await stream.close()
            raise self._left_alone(KvmError("another_machine", OTHER_ENGINE), most=BAD_HOLD) from None
        except InUse:
            await stream.close()
            raise self._in_use_now() from None
        except rfb.RfbError as ex:
            await stream.close()
            if ex.code == rfb.CLOSED and not password_out and self._session_open is not None and await self._session_open() is True:
                # Reset before anything of the password went out, while the engine says a KVM session is open and none is the
                # wall's: another viewer's (see IN_USE_WORDS).
                raise self._in_use_now() from None
            raise
        except BaseException:
            await stream.close()
            raise
        return stream

    def _in_use_now(self) -> KvmError:
        """Another viewer has the engine's KVM: said so, and the port left alone for a while (see IN_USE_WORDS)."""
        self._in_use, self._in_use_at = True, time.monotonic()
        return self._left_alone(KvmError("in_use", IN_USE_WORDS, 409), most=IN_USE_MOST)

    @property
    def in_use(self) -> bool:
        """Whether another viewer is said to have the engine's KVM (until a session of the wall's is let in)."""
        return self._in_use

    def free_again(self) -> None:
        """A look found the engine's KVM idle again: no longer said to be in another viewer's use, and the next session is
        tried BAD_HOLD after the refusal (sooner than the doubled wait; not at once, see IN_USE_WORDS)."""
        if not self._in_use:
            return
        self._in_use, self._came_to = False, None
        self._refusal_until = min(self._refusal_until, self._in_use_at + BAD_HOLD)
        self._still_fails = 0  # (a still is due then, not at the end of its own ladder)
        self._keep_still_pace()

    def _let_in(self) -> None:
        super()._let_in()
        self._in_use, self._came_to = False, None
        if self._is_there is not None:
            self._is_there()

    async def _run(self, session: Any, urgent: bool) -> None:
        try:
            await super()._run(session, urgent)
        finally:
            # (Only what is noted as standing against the port. A try that never got to it, for which PC answers could not be
            # asked just then, say, tells nothing new of it.)
            error = session.error
            if error is not None and any(error is noted for noted in (self._login_error, self._refusal, self._down_error)):
                self._came_to, self._came_to_at = error, time.monotonic()

    async def _redirection_tls(self) -> ssl.SSLContext:
        return await redirection_tls(self.spec)

    def _not_yet(self, offered: str, said: str) -> None:
        if REJECTED.wait_left(offered) > 0 and refusing(offered):
            raise refusal(offered)  # (the engine refusing this wall, as its WS-Management port found: see REFUSING_WAIT)
        super()._not_yet(offered, said)

    def _ended(self, session: Any, offered: str, ex: rfb.RfbError) -> KvmError:
        if ex.code == rfb.AUTH:
            # A no on this port, judged as one on WS-Management's (the engine's refusal of an address is the engine's,
            # on both ports): the engine refusing this wall where it took the password before (REFUSING_WAIT), else a
            # verdict, waited out as every device's.
            engine_refusing = _refused(offered)
            self._login_retry_at = time.monotonic() + REJECTED.wait_left(offered)
            self._login_error = refusal(offered) if engine_refusing else KvmError("auth_failed", NO_SAID)
            log.warning("%s: its redirection port %s (%s)", self.label, "refused the password it took before" if engine_refusing else "rejected the login", ex.message)
            return self._login_error
        lasted = time.monotonic() - session.since
        if ex.code == rfb.CLOSED and session.client is not None and self.timeout_minutes and lasted >= 60 * self.timeout_minutes - TIMEOUT_SLACK:
            # The engine's own time for a session (SessionTimeout): nothing went wrong, and the next look opens another at once.
            self._ran_out_at = time.monotonic()
            log.info("%s: the engine ended the session to the PC's screen at its time (%d minutes); the next look opens another", self.label, self.timeout_minutes)
            return KvmError("no_stream", "Opening the PC's screen again", 503)
        if ex.code in (rfb.REFUSED, rfb.UNSUPPORTED) and session.mark is None:
            # Before the password went out (the engine would not start a session), or after it was taken (RFB said
            # no): the screen's matter, not the password's. Left alone for a while, and said on the tile: 15 s each time,
            # not doubling, since asking costs the engine nothing (another viewer gives the KVM back, and the screen is
            # wanted again then, on the tile, a live line and the keys alike).
            return self._left_alone(KvmError("bad_response", f"{self._the()} is not shown: {ex.message}"), most=BAD_HOLD)
        return super()._ended(session, offered, ex)

    def refused_now(self, starting: bool = False) -> str | None:
        """What a session was refused with a moment ago, while it stands (see VncDevice._left_alone), or the password the
        redirection port said no to; None where nothing stands, and a picture may be asked for. `starting`: the PC is
        starting (see STARTING)."""
        now = time.monotonic()
        if self._login_error is not None and now < self._login_retry_at:
            return self._said(self._login_error, starting)
        if self._refusal is not None and (now < self._refusal_until or self._in_use):
            return self._said(self._refusal, starting)  # (another viewer's KVM: said until a session is let in, or a look finds it idle)
        if self._down_error is not None and now < self._down_until:
            return self._said(self._down_error, starting)
        return None

    def came_to(self, running: bool, started: float) -> str | None:
        """What the last session tried came to, for as long as none was tried since: why there is still no screen, also once
        the port may be asked again (`refused_now` says nothing then). None where the last was let in, or nothing is known.

        Those pauses are seconds, and a tile that is only shown asks again after up to five minutes (see `_a_still`): said
        only within them, a port with another certificate was nearly always "Waiting for the PC's screen".
        `running`, `started`: whether the PC is, and since when its last start is over. An engine whose PC is off or
        starting may refuse a session or not answer in time, which says nothing of the next; its certificate does."""
        error = self._came_to
        if error is None or (error.code not in ("cert_mismatch", "cert_invalid") and (not running or self._came_to_at < started)):
            return None
        return self._said(error)

    def _said(self, error: KvmError, starting: bool = False) -> str | None:
        """`error` (the password's, the refusal, or the port's own failure) as the tile says it; None where it is a moment's."""
        if error is self._login_error and not isinstance(error, Refusing):
            return f"Its redirection port does not take the saved password: {error.message}"
        if error is self._login_error or error is self._refusal:
            return error.message
        # Its redirection port alone failing while the engine answers on its own: said where it is no moment of its (another
        # certificate there; or no answer, time after time). Unsaid, the tile went on promising a screen that never came.
        if error.code not in ("cert_mismatch", "cert_invalid"):
            if self._failures < 3:
                return None
            if starting:
                # (A real engine answered no new session in time for the first half-minute of every start: no fault of the port's.)
                return "The PC is starting, and its engine is too busy for a KVM session meanwhile"
        return f"Its redirection port: {error.message}"

    def size(self) -> tuple[int, int] | None:
        """The screen's width and height, where a session has said them."""
        client = self._connected_or_none()
        return (client.width, client.height) if client is not None and client.width else None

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


class AmtDevice(Device):
    """A business PC with Intel AMT, over WS-Management."""

    kind = "amt"
    picture = False  # (a tile that says how the PC is; its screen, where it can be had, is said by the status: `screen`)
    # The power buttons, and on/off by what is wanted. A look adds the screen, keys and text, and the live line with
    # keyboard and mouse, where a session may be opened (see `_no_screen`).
    can = ("power", "reset", "power_state")

    def __init__(self, spec: DeviceSpec, on_pin: Any = None) -> None:
        super().__init__(spec, on_pin)
        self._screen = AmtScreen(spec, self._before_a_session, self._kvm_session_open, self._screen_is_there)
        self.hands = self._screen.hands  # (see VncDevice.hands)
        self._look_began = float("-inf")  # when the last look at the PC began
        self._look_due: asyncio.TimerHandle | None = None  # an early look, where one is due (see `_screen_is_there`)
        # Where the engine at the address is not that of the PC this tile was added for: what is said, until a look finds
        # the right one there again (see `_same_machine`). Nothing is sent to the PC meanwhile.
        self._other: KvmError | None = None
        self._realm_seen: str | None = None  # the realm of the last challenge the engine gave (see `_challenged`)
        # A challenge came in another realm since which PC answers was last asked: the next look asks it, strictly.
        self._unsure = False
        # The nonce under which the engine last said which PC it is, where that was this tile's PC: a command is signed with
        # no other (see `_request`).
        self._checked_nonce: str | None = None
        self._login_lock = asyncio.Lock()
        self._login_error: KvmError | None = None
        self._login_retry_at = 0.0
        self._challenge: Challenge | None = None  # how the engine wants to be signed in to, as it last said
        # How often each nonce was answered with (the last few): a nonce count is never used twice for one nonce, whichever
        # request signed it first (a command waits for its turn with the nonce it was bound to while a look's no brings another).
        self._counts: dict[str, int] = {}
        self._answered_under: str | None = None  # the nonce under which the engine gave the last answer that was no no
        # ...and the realm of that nonce's challenge, and the address the answer came from (None: not known); and both as they
        # were for the answer that said which PC it is (see `_same_machine`): the session to the screen goes there.
        self._answered_realm: str | None = None
        self._answered_from: str | None = None
        self._checked_realm: str | None = None
        self._checked_from: str | None = None
        self._peer_noted: httpx.AsyncClient | None = None  # the connection whose answers are noted where they came from
        # Held by a look while it reads, and by a command from the question which PC answers to its sending: no look spends
        # the nonce, or brings another, in between (an engine whose nonces last few uses would otherwise refuse every command).
        self._quiet = asyncio.Lock()
        self._commanded = 0  # counts the commands that went out: a look that one went out during is looked at again
        self._good_commanded = 0  # ...as it stood when the look began that `_good` is of (see HICCUP in `_read_status`)
        # Signed requests go out one at a time: each answers the nonce with a count one higher than the last,
        # and an engine that checks the counts (the standard lets it) would take two that crossed for a replay.
        self._turn = asyncio.Lock()
        # The realm the password was taken for, while it is; None where it is not known to be taken (never
        # yet, or refused since). Digest signs every request: this is what stands in for a session.
        self._token: str | None = None
        self._about: dict[str, Any] = {}  # what rarely changes: what the PC is, its firmware, its number
        self._about_at = 0.0
        self._kvm: dict[str, Any] = {}  # whether its KVM could be used, and how it was set up
        self._kvm_at = 0.0
        self._following: asyncio.Task[None] | None = None
        self._good: dict[str, Any] | None = None
        self._good_at = 0.0
        self._hiccup = False
        self._power_on: bool | None = None  # what the last look found: on, off, or between the two
        self._starting_at = float("-inf")  # when the PC was last seen to start (switched on, reset, cycled: see STARTING)
        self._shutdown_at: float | None = None  # when the engine took a shutdown of the wall's that is not seen done (SHUTDOWN_LATE)
        # What the last good look found of its screen before the tile's view is applied (see `_viewed`): whether a session
        # could be had, why not where not, and whether it can start into its BIOS setup.
        self._could_screen = False
        self._own_no_screen: str | None = None
        self._boot_setup = False

    async def close(self) -> None:
        if self._following is not None:
            self._following.cancel()
        if self._look_due is not None:
            self._look_due.cancel()
        await super().close()
        await self._screen.close()

    def tidy(self) -> None:
        self._screen.tidy()

    # --- signing in and asking ----------------------------------------------------

    async def _http(self) -> httpx.AsyncClient:
        client = await super()._http()
        if self._peer_noted is not client:
            # Every answer notes, on its request, the address it came from (see `_peer_of`): which PC answers is bound to it.
            client.event_hooks["response"].append(_peer_of)
            self._peer_noted = client
        return client

    def _signed(self, client: httpx.AsyncClient, envelope: bytes, challenge: Challenge, timeout: httpx.Timeout | None = None) -> httpx.Request:
        """A request that answers `challenge` with the saved password. (Sent while `_turn` is held: see there.)"""
        count = self._counts.pop(challenge.nonce, 0) + 1
        self._counts[challenge.nonce] = count
        while len(self._counts) > 8:
            del self._counts[next(iter(self._counts))]
        headers = {"Content-Type": CONTENT_TYPE, "Authorization": answer_to(challenge, count, self.spec.username, self.spec.password, "POST", WSMAN)}
        if timeout is not None:
            return client.build_request("POST", WSMAN, content=envelope, headers=headers, timeout=timeout)
        return client.build_request("POST", WSMAN, content=envelope, headers=headers)

    def _challenged(self, reply: httpx.Response) -> Challenge | None:
        """Note how the engine wants to be signed in to, from its 401; None where it did not say in a way this program answers."""
        challenge = challenge_from(reply.headers.get_list("www-authenticate"))
        if challenge is not None and (self._challenge is None or challenge.nonce != self._challenge.nonce):
            self._challenge = challenge
        if challenge is not None:
            if self._realm_seen is not None and challenge.realm != self._realm_seen:
                # Another realm than the engine had: perhaps another engine has the address now (a new lease), whether its
                # no was a plain one or said that a nonce ran out (as an engine says of one it never handed out). What the PC
                # is is read again at this look, not ten minutes later, and which PC answers asked strictly (`_unsure`).
                # (Not "0": the clock that never goes back counts from the computer's start, and for its first ten minutes 0
                # was "a moment ago".) A command needs none of this: see `_request`.
                self._about_at = float("-inf")
                self._unsure = True
            self._realm_seen = challenge.realm
        return challenge

    def _not_yet(self, offered: str, said: str) -> None:
        if REJECTED.wait_left(offered) > 0 and refusing(offered):
            raise refusal(offered)  # (the engine refusing this wall: said as that, also by a connection made anew)
        super()._not_yet(offered, said)

    async def _login(self, after_a_no: bool = False) -> str:
        """Have the password taken once: the first request that carries it is the sign-in.

        What comes back is the realm it was taken for. Every request after it carries the password again (that
        is what Digest is), and a no to any of them is a no to the password, paced as every driver paces one;
        where the engine took that password before, a plain no is answered once more with the fresh challenge, and a
        second is said as the engine refusing this wall for a while (see REFUSING_WAIT). `after_a_no`: this sign-in
        is that once more, after a request signed with the password was refused (see `_request`).
        """
        async with self._login_lock:
            if self._token:
                return self._token
            if self._login_error and time.monotonic() < self._login_retry_at:
                raise self._login_error.with_traceback(None)
            if not self.spec.password:
                raise KvmError("no_password", "No password saved for this device")
            if not USERNAME.fullmatch(self.spec.username):
                raise KvmError("invalid", "The user name holds characters a sign-in header cannot carry", 422)
            offered = REJECTED.what("login", self.spec)
            self._not_yet(offered, NO_SAID)
            client = await self._http()
            question = get_of(GENERAL)  # the smallest question there is, and one every account may ask
            if self._challenge is None:
                # Asked without the password first: the engine says how it wants to be signed in to (its realm,
                # a nonce). Nothing of the password is made before that is known.
                try:
                    asked = await self._send(client, client.build_request("POST", WSMAN, content=question, headers={"Content-Type": CONTENT_TYPE}), MAX_SOAP)
                except httpx.HTTPError as ex:
                    raise self._failed(_transport_error(ex, self.spec.tls)) from ex
                except KvmError as ex:
                    raise self._failed(ex) from None
                self._answered()
                if asked.status_code >= 500 or asked.status_code == 429:
                    # One of its moments, or too many asking: it has said neither what it is nor how it is to be
                    # signed in to. Asked again after a while, not at every look, and said as what it is: there,
                    # and not signing this program in just now.
                    raise self._neither_yes_nor_no(offered, KvmError("bad_response", f"The machine did not say whether it asks for a sign-in (HTTP {asked.status_code})"), NO_SAID)
                if asked.status_code != 401 or self._challenged(asked) is None:
                    # It answers a question that needs a sign-in without asking for one, or asks for one of
                    # another kind (Kerberos only, say): not something this program signs in to, and the
                    # password is not sent anywhere on the strength of it.
                    raise KvmError("bad_response", f"The machine does not ask for a Digest sign-in as Intel AMT does (HTTP {asked.status_code})")
            before = REJECTED.sent(offered)
            answered_stale, retried = False, after_a_no
            while True:
                challenge = self._challenge
                assert challenge is not None
                try:
                    async with self._turn:
                        reply = await self._send(client, self._signed(client, question, challenge, sign_in_waits()), MAX_SOAP)
                except httpx.HTTPError as ex:
                    raise self._came_to_nothing(offered, _transport_error(ex, self.spec.tls), NO_SAID, before, went_out(ex)) from ex
                except KvmError as ex:
                    raise self._came_to_nothing(offered, ex, NO_SAID, before) from None
                self._answered()
                if reply.status_code != 401:
                    # Not a no. A yes is an answer in SOAP: the answer to the question, or the fault an engine
                    # gives an account that was let in and may not ask this (the sign-in is checked before the
                    # question is). Anything else is an answer this program makes nothing of, and no verdict
                    # on the password, which is then not offered again at every look (see Rejected.unanswered):
                    # taken for a yes, what answers every signed request with a fault of its own had a digest
                    # of the password at every look, where HTML got the wait.
                    try:
                        body_of(reply)
                    except Fault as ex:
                        if not ex.not_allowed:
                            raise self._neither_yes_nor_no(offered, ex, NO_SAID) from None
                    except KvmError as ex:
                        raise self._neither_yes_nor_no(offered, ex, NO_SAID) from None
                    break
                fresh = self._challenged(reply)
                if fresh is None:
                    # A no is said with a new challenge. Said without one it is an answer this program makes
                    # nothing of, and not a verdict on the password.
                    raise self._neither_yes_nor_no(offered, KvmError("bad_response", "The machine refused the sign-in without saying how it is to be signed in to (HTTP 401)"), NO_SAID)
                if fresh.stale and not answered_stale:
                    # The nonce had run out, and the engine says so (the standard's word for it): the password
                    # was not judged. Answered once more with the new nonce, and counted once. (An engine that
                    # restarted while a look was under way says no to the nonce it has forgotten: that no is
                    # met in _request, which keeps the new nonce and signs in again with it, at no cost.)
                    answered_stale = True
                    continue
                if not retried and taken_before(offered):
                    # A plain no to a password this engine took before. A real one answered so, once, while another client
                    # used it, and took the same password again later: the fresh challenge is answered once more before
                    # anything is made of it (once: a password that is wrong now costs one more try, never more).
                    retried = True
                    continue
                engine_refusing = _refused(offered)
                self._login_retry_at = time.monotonic() + REJECTED.wait_left(offered)
                if engine_refusing:
                    self._login_error = refusal(offered)
                    log.warning("%s: its engine refused the sign-in with the password it took before: left alone for %d s", self.label, round(REJECTED.wait_left(offered)))
                else:
                    self._login_error = KvmError("auth_failed", NO_SAID)
                    log.warning("%s: login rejected", self.label)
                raise self._login_error
            self._login_error = None
            REJECTED.accepted(offered)
            _taken(offered)
            self._token = challenge.realm
            return self._token

    async def _request(
        self, envelope: bytes, *, urgent: bool = False, vital: bool = True, again: bool = True, still: Callable[[], bool] | None = None, command: bool = False
    ) -> ET.Element:
        """Ask the engine `envelope`, signed in, and hand back the Body of its answer.

        `urgent`, `vital` and `still` mean what they mean for a KVM (see KvmDevice._request). `again`: the
        question may be asked a second time on a connection the engine closed while it sat idle (a power
        command may not: it is not pressed twice). `command`: it changes something on the PC, and a connection
        that broke after it went out leaves it perhaps done, which is what is said (code "timeout"), never "failed".
        """
        if not urgent:
            self._check_backoff()

        def failed(error: KvmError) -> KvmError:
            return self._failed(error, in_passing=urgent) if vital else error

        retried = relogged = answered_stale = sent = False
        asked = 0
        while True:
            await self._login(after_a_no=relogged)  # (after a no: that sign-in is the one more try, see `_login`)
            challenge, client = self._challenge, await self._http()
            if challenge is None:
                raise RETIRED.with_traceback(None)  # (let in by one connection, asked over another: the tile asks again)
            if command and self.spec.machine and challenge.nonce != self._checked_nonce:
                # A command is signed only with the nonce under which the engine last said that it is this tile's PC. An
                # engine takes only nonces it handed out, so what takes the command is what was asked, however the address
                # changed hands meanwhile and whatever another engine says (a no, or that a nonce it never handed out ran
                # out, in its realm or in the PC's: with one realm and one password across a fleet nothing else in its
                # answers tells). Another nonce than that one (a question or a no meanwhile): asked again first.
                asked += 1
                if asked > MOST_ASKED:
                    raise KvmError("action_failed", f"{'It was not done' if sent else 'Nothing was sent'}: the engine at this address handed out new nonces while it was asked which PC it is, or refused the command. Try again.")
                await self._which_pc_before_a_command("It was not done" if sent else "Nothing was sent")
                continue
            going = False
            try:
                async with self._turn:
                    request = self._signed(client, envelope, challenge)
                    if still is not None and not still():
                        raise KvmError("stopped", "It was not done: whoever asked for it may no longer do that", 403)
                    if self._closed:
                        raise RETIRED.with_traceback(None)  # (retired before it went: nothing went out)
                    sent = sent or command
                    going = True
                    reply = await self._send(client, request, MAX_SOAP)
            except KvmError as ex:
                if command and going and (ex is RETIRED or ex.code in ("timeout", "dropped")):
                    # (The wall's own time for the whole answer ran out, the answer broke off, or the connection was taken away,
                    # after the command went on its way.)
                    raise failed(PerhapsDone("timeout", PERHAPS_DONE, 504)) from None
                raise failed(ex) from None
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError) as ex:
                if again and not retried:  # a connection the engine closed while it sat idle
                    retried = True
                    continue
                raise failed(self._perhaps_done(ex) if command and went_out(ex) else _transport_error(ex, self.spec.tls)) from ex
            except httpx.HTTPError as ex:
                raise failed(self._perhaps_done(ex) if command and went_out(ex) else _transport_error(ex, self.spec.tls)) from ex
            self._answered()
            if reply.status_code != 401:
                try:
                    body = body_of(reply)
                except KvmError as ex:
                    if command and not isinstance(ex, Fault) and not 400 <= reply.status_code < 500:
                        # The command went out and what came back cannot be read: it may have been done. (A SOAP fault, or a
                        # 4xx, is a no. Not counted as the engine being down: it answered.)
                        raise PerhapsDone("timeout", UNREADABLE_ANSWER, 504) from None
                    raise failed(ex) from None
                self._answered_under = challenge.nonce  # (read by whoever awaited this, before anything else runs)
                self._answered_realm, self._answered_from = challenge.realm, request.extensions.get(PEER)
                return body
            fresh = self._challenged(reply)
            if command and self.spec.machine:
                # A no to a command bound to a nonce: it was not done. However it is worded (a stale nonce, another engine's
                # no, a sign-in that ran out), it is answered by asking which PC answers again (above, counted), and never by
                # a sign-in of the command's own.
                if fresh is None:
                    raise failed(KvmError("action_failed", "It was not done: the machine refused the command without saying how it is to be signed in to"))
                self._checked_nonce = None
                continue
            if fresh is not None and fresh.stale and not answered_stale:
                answered_stale = True  # a nonce that ran out: the same question, with the new one
                continue
            if relogged:
                # It takes the password and refuses the request after. Every look ends up here: the password is
                # not sent again with each of them. No verdict on the password (it was just taken): held back as
                # a sign-in that came to nothing, beside the connections, so that one made anew knows it too.
                async with self._login_lock:
                    self._token = None
                    held = self._held_back(REJECTED.what("login", self.spec), KvmError("bad_response", "The machine takes the sign-in and refuses the request after it"), NO_SAID)
                raise held
            relogged = True
            self._token = None  # the password was changed on the machine, or the engine restarted: sign in once more, counted

    def _perhaps_done(self, ex: BaseException) -> KvmError:
        """What a command whose answer did not come back is: perhaps done (the page and the history say so, and a run over many
        machines does not press it again as one that failed)."""
        error = _transport_error(ex, self.spec.tls)
        if error.code in ("cert_mismatch", "cert_invalid"):
            return error
        return PerhapsDone("timeout", PERHAPS_DONE, 504)

    async def _get(self, resource: str, urgent: bool = False, vital: bool = True) -> Fields:
        """The one instance of a class, by its properties."""
        instance = _first_instance(await self._request(get_of(resource), urgent=urgent, vital=vital))
        if instance is None:
            raise KvmError("bad_response", f"The machine answered {local(resource)} with nothing")
        return fields_of(instance)

    async def _all(self, resource: str, urgent: bool = False, vital: bool = True) -> list[Fields]:
        """Every instance of a class, by their properties: enumerated and pulled, within limits."""
        opened = await self._request(enumerate_of(resource), urgent=urgent, vital=vital)
        context = opened.find(f"{{{ENUMERATION}}}EnumerateResponse/{{{ENUMERATION}}}EnumerationContext")
        handle = (context.text or "").strip() if context is not None else ""
        if not CONTEXT.fullmatch(handle):
            raise KvmError("bad_response", f"The machine began listing {local(resource)} without a handle this program can send back")
        found: list[Fields] = []
        for _ in range(MOST_PULLS):
            pulled = await self._request(pull_of(resource, handle), urgent=urgent, vital=vital)
            answer = pulled.find(f"{{{ENUMERATION}}}PullResponse")
            if answer is None:
                raise KvmError("bad_response", f"The machine did not answer the listing of {local(resource)} as one")
            items = answer.find(f"{{{ENUMERATION}}}Items")
            for item in list(items)[: MAX_ITEMS - len(found)] if items is not None else []:
                found.append(fields_of(item))
            if answer.find(f"{{{ENUMERATION}}}EndOfSequence") is not None or len(found) >= MAX_ITEMS:
                return found
            handed = answer.find(f"{{{ENUMERATION}}}EnumerationContext")
            handle = (handed.text or "").strip() if handed is not None else handle
            if not CONTEXT.fullmatch(handle):
                raise KvmError("bad_response", f"The machine went on listing {local(resource)} with a handle this program cannot send back")
        return found  # (the engine never said it was at the end: what was read is what there is)

    # --- what the wall asks ---------------------------------------------------------

    async def _read_power(self, urgent: bool = False) -> tuple[int, list[int]]:
        """What the engine says the PC's power is, and which powers it may be asked for ([]: it does not say)."""
        states = await self._all(POWER_STATE, urgent=urgent)
        power = int_of(states[0], "PowerState", 1, 65535) if states else None
        if power is None:
            raise KvmError("bad_response", "The machine does not say how its power is")
        return power, ints_of(states[0], "AvailableRequestedPowerStates", 1, 65535)

    @staticmethod
    def _passing(ex: KvmError) -> bool:
        """Whether an error at a detail is one of the PC's moments (True), or one that ends the look (down, not let in)."""
        return not (ex.code in DOWN_CODES or ex.code in ("auth_failed", "no_password", "no_sign_in") or ex is RETIRED)

    async def _detail(self, resource: str, urgent: bool) -> Fields:
        """A class with one instance that is a detail (the PC is there, it has just answered): what it says, or nothing.
        (A detail is read by a look, or by `identify`, with `_quiet` held for it alone: see `_read_status`.)"""
        try:
            async with self._quiet:
                return await self._get(resource, urgent, False)
        except KvmError as ex:
            if not self._passing(ex):
                raise
            return {}

    async def _details(self, resource: str, urgent: bool) -> list[Fields]:
        """A class with several instances that is a detail: what it says, or nothing. (With `_quiet` held: see `_detail`.)"""
        try:
            async with self._quiet:
                return await self._all(resource, urgent, False)
        except KvmError as ex:
            if not self._passing(ex):
                raise
            return []

    async def _first_of(self, resource: str, urgent: bool) -> Fields:
        found = await self._details(resource, urgent)
        return found[0] if found else {}

    async def _package_taken(self, urgent: bool) -> Fields:
        """Where the PC's number is (CIM_ComputerSystemPackage), read as an addition or an edit with its password typed takes it
        (no number remembered): KvmError where it could not be read, "Which PC answers at this address could not be told"
        under the read's own code, but for a fault that says this account may not read it, or that there is no such thing
        there (that is a PC that gives no number). Taken as "none", the tile kept no number, and took whichever PC answered at
        the address next on first use. (With `_quiet` held, as a detail: see `_detail`.)"""
        try:
            async with self._quiet:
                found = await self._all(PACKAGE, urgent, False)
        except KvmError as ex:
            if not self._passing(ex):
                raise
            if not (isinstance(ex, Fault) and (ex.not_allowed or ex.no_such_thing)):
                raise KvmError(ex.code, f"Which PC answers at this address could not be told: {ex.message}", ex.status) from None
            found = []
        return found[0] if found else {}

    async def _read_about(self, urgent: bool = False, taking: bool = False) -> dict[str, Any]:
        """What rarely changes: what the PC is, its firmware, its name and its number. Asked once in a while, not at every look.
        `taking`: for an addition, or an edit with the password typed, which take the PC's number (see `_package_taken`): read
        afresh."""
        if self._about and time.monotonic() - self._about_at < ABOUT_TTL and not taking:
            return self._about
        chassis = await self._first_of(CHASSIS, urgent)
        make, model = named(text_of(chassis, "Manufacturer", 60)), named(text_of(chassis, "Model", 60))
        serial = named(text_of(chassis, "SerialNumber", 60))
        if not (make and model):
            board = await self._first_of(BOARD, urgent)
            make, model = make or named(text_of(board, "Manufacturer", 60)), model or named(text_of(board, "Model", 60))
        processors = await self._details(PROCESSOR, urgent)
        processor = next((family_of(one) for one in processors if family_of(one)), None)
        memory = await self._details(MEMORY, urgent)
        bytes_fitted = sum(int_of(one, "Capacity", 0, 2**50) or 0 for one in memory)
        gib = round(bytes_fitted / 2**30, 1)
        bios = await self._first_of(BIOS, urgent)
        versions = await self._details(SOFTWARE, urgent)
        firmware = next((text_of(one, "VersionString", 40) for one in versions if text_of(one, "InstanceID", 40) == "AMT"), None)
        general = await self._detail(GENERAL, urgent)
        package = await (self._package_taken(urgent) if taking else self._first_of(PACKAGE, urgent))
        self._about = {
            "make": make,
            "model": model,
            "serial": serial,
            "processor": processor,
            "processors": len(processors) or None,
            "memory_gib": (int(gib) if gib == int(gib) else gib) if bytes_fitted else None,
            "bios": named(text_of(bios, "Version", 40)),
            "version": firmware,
            "hostname": named(text_of(general, "HostName", 60)),
            "ident": own_number(text_of(package, "PlatformGUID", 40)),
            # Whether the engine can start the PC into its BIOS setup (AMT_BootCapabilities.BIOSSetup): rarely changes.
            "boot_setup": bool_of(await self._detail(BOOT_CAPABILITIES, urgent), "BIOSSetup") is True,
        }
        self._about_at = time.monotonic()
        return self._about

    # --- which PC answers: the number it gives for itself, against the one remembered -------------------------------
    # Over plain HTTP (the usual setup of a PC without TLS), or with its certificate not checked, nothing else tells one
    # engine from another: with one MEBx password across a fleet, a PC that took the address after a new lease would be
    # switched off, reset and typed into from this tile. Pinned TLS tells them apart by the certificate; this does it for
    # every way, by the PlatformGUID the PC gave when it was added (DeviceSpec.machine, kept in the settings).

    async def _same_machine(self, urgent: bool, vital: bool = True) -> None:
        """Ask the engine afresh which PC it is, and judge that (`_judge`, strictly): asked before every power command,
        before the KVM is switched, before each session to the screen, and at every look while another PC answers.
        KvmError "another_machine" where it is another PC, or says none where one is remembered; the error of the asking
        where it could not be asked and one is remembered.

        An account not let read the hardware asset information is answered with a fault, and says no number. Where none is
        remembered, an answer that is none (a fault of the engine's own, what this program makes nothing of, no answer) is
        "no number" too: there is nothing to tell the engine apart from, and a PC whose engine cannot say it keeps its
        buttons and its screen, as before the number was asked for at all.

        Asked strictly at a look too after a challenge in another realm (`_unsure`). Notes the nonce its answer came under
        (`_checked_nonce`): a command, and the reads it is decided by, go only under that one (see `_request`)."""
        self._checked_nonce = self._checked_realm = self._checked_from = None
        try:
            found = await self._all(PACKAGE, urgent, vital)
            nonce = self._answered_under  # (the nonce the answer with the number came under: nothing else ran since)
            answered = (self._answered_realm, self._answered_from)  # (and its realm, and the address it came from)
        except KvmError as ex:
            restricted = isinstance(ex, Fault) and (ex.not_allowed or ex.no_such_thing)
            if ex is RETIRED or (self.spec.machine and not restricted):
                raise
            found, nonce, answered = [], None, (None, None)
        # (And the realm: `_judge` may wait for the number to be kept, and a challenge that comes meanwhile is no part of this.)
        realm = self._realm_seen
        await self._judge(own_number(text_of(found[0], "PlatformGUID", 40)) if found else None, strict=True)
        self._checked_nonce = nonce
        self._checked_realm, self._checked_from = answered
        if self._realm_seen == realm:
            self._unsure = False

    async def _before_a_session(self) -> Answered:
        """Which PC answers, asked before a session to the screen is opened (see AmtScreen._open). Not counted as the tile's
        failure, nor as the redirection port's: a moment of WS-Management's port while the PC starts would hold the tile's
        looks back, and blame the other port; one session is opened at a time, so one such question is under way at a time.
        Not beside a look or a command either (`_quiet`).

        Hands back where the engine that said which PC it is answered from, and the realm it signs in in (where it said none:
        the realm the password was taken in): the session goes to that address, and is refused where the engine on its
        connection signs in in another realm (the question and the session were two connections, each resolving the tile's
        name by itself)."""
        async with self._quiet:
            await self._same_machine(urgent=False, vital=False)
            return Answered(self._checked_from, self._checked_realm or self._token)

    async def _kvm_session_open(self) -> bool | None:
        """Whether the engine says its KVM has a session open (CIM_KVMRedirectionSAP.EnabledState 2: True), is idle (6:
        False), or neither, or could not be asked (None). Asked where a session of the wall's was reset before its sign-in,
        and at each look while another viewer is said to have it (see IN_USE_WORDS): one small question, not to the port
        that serves that viewer's screen."""
        try:
            async with self._quiet:
                sap = await self._get(KVM_SAP, urgent=False, vital=False)
        except KvmError:
            return None
        state = int_of(sap, "EnabledState", 0, 65535)
        return True if state == KVM_SESSION_OPEN else False if state == KVM_IDLE else None

    async def _judge(self, seen: str | None, strict: bool) -> None:
        """Whether the engine that answers is that of the PC this tile was added for, by the number it gives for itself
        (`seen`, as own_number makes it; None: none said). Nothing where it is; KvmError "another_machine" where it is not.

        Where none is remembered (a tile saved before this was: added while the PC could not be reached, or taken from a
        file with no number), the first one seen is remembered from then on, and said in the log: trust on first use, as for
        a certificate. Where the engine says none, nothing is known: `strict` (before something is sent) refuses where one
        is remembered; a look that read none in passing (what the PC is, read now and then) judges nothing."""
        remembered = self.spec.machine
        if seen is None:
            if remembered and strict:
                raise self._another(NO_NUMBER)
            return
        if not remembered:
            self.spec.machine = seen
            log.info("%s: the PC at this address is known by the number it gives for itself from now on", self.label)
            if self.on_known is not None and not self._closed:
                await self.on_known("", seen)
            return
        if seen != remembered:
            raise self._another(ANOTHER_PC)
        if self._other is not None:
            log.info("%s: the PC this tile was added for answers at its address again", self.label)
            self._other = None

    def _another(self, words: str) -> KvmError:
        """Note that the engine at the address is not that of this tile's PC: what is said from now on, until it is again."""
        if self._other is None or self._other.message != words:
            log.warning("%s: %s", self.label, words)
            self._status_at = 0.0  # (the tile says it at the next look, not up to LOOK_EVERY later)
        self._other = KvmError("another_machine", words)
        # What was read of it is another PC's: none of it is kept, nor its power taken for this one's; and what this one's
        # tile last said is not said again for a look that fails meanwhile (HICCUP).
        self._about, self._about_at, self._kvm, self._kvm_at, self._power_on, self._good = {}, 0.0, {}, 0.0, None, None
        self._checked_nonce = self._checked_realm = self._checked_from = None
        return self._other

    async def _read_kvm(self, urgent: bool = False) -> dict[str, Any]:
        """Whether the PC's KVM could be used, and in which control mode the PC was set up. Read again every KVM_TTL:
        what decides whether a session may be opened is not taken from an old look."""
        if self._kvm and time.monotonic() - self._kvm_at < KVM_TTL:
            return self._kvm
        mode = int_of(await self._detail(SETUP, urgent), "CurrentControlMode", 0, 255)
        control = CONTROL.get(mode) if mode is not None else None
        kvm: str | None = None
        consent: bool | None = None
        timeout: int | None = None
        listener: bool | None = None
        try:
            async with self._quiet:  # (see `_detail`)
                sap = await self._get(KVM_SAP, urgent, False)
            settings = await self._detail(KVM_SETTINGS, urgent)
            state = int_of(sap, "EnabledState", 0, 65535)
            if bool_of(settings, "EnabledByMEBx") is False:
                kvm = "mebx"  # switched off in the BIOS menu: nothing from the network switches it on
            elif state in KVM_ON:
                kvm = "enabled"
            elif state == 3:
                kvm = "disabled"
            consent = bool_of(settings, "OptInPolicy")
            timeout = int_of(settings, "SessionTimeout", 0, 255)  # minutes (0: none), after which the engine ends a session
        except Fault as ex:
            if ex.no_such_thing:
                kvm = "absent"  # vPro Essentials: the engine has no KVM at all
        except KvmError as ex:
            if not self._passing(ex):
                raise
        if kvm != "absent":
            required = int_of(await self._detail(OPT_IN, urgent), "OptInRequired", 0, CONSENT_ALL)
            if required is not None:
                consent = required != 0
            # The redirection ports are open only while this is on (Intel: "The listener must be enabled before a KVM session can be established").
            listener = bool_of(await self._detail(REDIRECTION, urgent), "ListenerEnabled")
        if control == "client":
            consent = True  # mandatory there, whatever the setting says: Intel's rule, not a choice
        self._kvm = {"control": control, "kvm": kvm, "consent": consent, "listener": listener, "session_timeout": timeout}
        self._kvm_at = time.monotonic()
        return self._kvm

    @staticmethod
    def why_no_screen(kvm: dict[str, Any]) -> str | None:
        """Why no session to the PC's screen is opened, as the tile says it; None where one may be.

        Only where everything is known to allow it: the KVM switched on, its listener too, admin control mode (or a mode
        that is not client control), and no consent asked for. A session that would show a consent code on the PC's own
        screen is not opened: the wall cannot type it, and the person at the PC would see a code appear for nothing.
        """
        state, consent, control = kvm.get("kvm"), kvm.get("consent"), kvm.get("control")
        if state == "absent":
            return NO_KVM
        if state == "mebx":
            return "Its KVM is switched off in the PC's MEBx, which only somebody at the PC can change (Ctrl+P as it starts)."
        if state == "disabled" or (state == "enabled" and kvm.get("listener") is False):
            return "Its KVM is switched off on its management engine. An admin can switch it on from this tile."
        if state is None:
            return "Whether its KVM can be used is not known."
        if control == "client":
            return CONSENT_CLIENT
        if consent is not False:
            if consent is None:
                return "Whether a session needs the code shown on the PC is not known, so none is opened."
            return CONSENT_ON
        return None

    def _screen_now(self) -> str | None:
        """What stands against the PC's screen at this moment, from the last look: the reason, or None."""
        if self._other is not None:
            return self._other.message  # (also where a look under way read how another PC's KVM is set up)
        if not self._kvm:
            return "Looking at how its KVM is set up."
        return self.why_no_screen(self._kvm) or redirection_unknown(self.spec.base_url)

    @staticmethod
    def kvm_words(found: dict[str, Any]) -> str:
        kvm, consent = found.get("kvm"), found.get("consent")
        if kvm == "absent":
            return "KVM: not on this machine (Essentials)"
        if kvm == "mebx":
            return "KVM: disabled in the MEBx"
        if kvm == "disabled":
            return "KVM: disabled"
        if kvm == "enabled":
            return "KVM: enabled, " + ("consent required" if consent else "no consent needed" if consent is False else "consent not known")
        return "KVM: not known"

    async def identify(self) -> dict[str, Any]:
        await self._read_power(urgent=True)  # the one question every account can ask, and the proof that this is an engine with a PC behind it
        # Added: the PC is remembered by its number from here on (the server keeps spec.machine with the tile). Edited: it is
        # the PC remembered, asked afresh, or the edit is refused (unless its password was typed, which takes the PC that
        # answers now: see the server's update_device). Where none is remembered (added, or edited with the password typed),
        # a number that could not be read refuses the addition or the edit (see `_package_taken`).
        about = await self._read_about(urgent=True, taking=not self.spec.machine)
        if self.spec.machine:
            await self._same_machine(urgent=True)
        else:
            await self._judge(about["ident"], strict=True)
        return {"model": " ".join(part for part in (about["make"], about["model"]) if part) or None, "version": about["version"], "hostname": about["hostname"], "ident": about["ident"]}

    def watched(self) -> None:
        """The action comes from this PC's large view or live view: a session is held for it (and opened before a power-on),
        whatever the page's own feed of pictures has asked lately (it asks nothing of a PC that is off). Not where it is set
        to health only."""
        if self.spec.amt_view != "health":
            self._screen.live_seen()

    async def snapshot(self, width: int, fresh: float | None = None, big: bool = False) -> Snapshot:
        """The PC's screen, through its KVM: the first one asked for opens a session (see AmtScreen).

        `big` (the enlarged view): the large view is open, so a session is held for it (the live branch, not stills), and is
        noted even where the picture is not had. (The page asks no pictures of a PC that is off; an action from its large view
        says so itself: `watched`.) A tile that is only shown (no `big`) opens a session only for its stills, unless the tile
        is set to live KVM, where its being shown holds one as the large view does. Set to health only: none at all."""
        if self.spec.amt_view == "health":
            raise KvmError("no_picture", HEALTH_ONLY, 404)
        if big:
            self._screen.live_seen()
        await self._screen_allowed()
        return await self._screen.snapshot(width, fresh, held=self.spec.amt_view == "live")

    # --- the tile's view: health only, stills or live KVM ----------------------------------------------------

    def set_view(self, view: str) -> None:
        """The tile's view was changed (the server's route, which keeps it with the tile): what the tile says follows at once,
        and a session it holds no more is let go of now (AmtScreen.let_go_now), not a minute later. Set to health only, every
        session goes, a live or enlarged view's too: its live line ends with HEALTH_ONLY at its next picture."""
        was = self.spec.amt_view
        self.spec.amt_view = view  # (the screen's spec is this one: AmtScreen sees it at once)
        self._status = self._viewed(self._status)
        self._good = self._viewed(self._good)
        if view != was and view != "live":
            self._screen.let_go_now(everybody=view == "health")

    def _viewed(self, found: dict[str, Any] | None) -> dict[str, Any] | None:
        """A look's result as the tile's view has it: set to health only, no screen and none of what a session brings (keys,
        text, the live line), and its `no_screen` says why; every view said in `server.amt.view`. A result without the PC's
        record (it could not be reached, or another PC answers) is left as it is."""
        server = found.get("server") if found is not None else None
        if found is None or not isinstance(server, dict) or not isinstance(server.get("amt"), dict):
            return found
        view = self.spec.amt_view
        shown = self._could_screen and view != "health"
        return {
            **found,
            "screen": shown,
            "can": can_do(*self.can, *(SESSION_CAN if shown else ()), *(("bios_setup",) if self._boot_setup else ())),
            "server": {**server, "no_screen": HEALTH_ONLY if view == "health" else self._own_no_screen, "amt": {**server["amt"], "view": view}},
        }

    @property
    def no_live_why(self) -> str | None:
        """Why it has no live picture, in words of its own, where that is its view (the live line says it: live.py)."""
        return HEALTH_ONLY if self.spec.amt_view == "health" else None

    async def _screen_allowed(self) -> None:
        """Nothing, where the PC's screen may be had now; else the KvmError that says why not (the last look decides)."""
        if self.spec.amt_view == "health":
            raise KvmError("no_picture", HEALTH_ONLY, 404)  # (its tile's view: no session for anybody, whatever the PC is like)
        if self._other is not None:
            raise self._other.with_traceback(None)  # (another PC answers at the address: see `_same_machine`)
        if self._status is None or not self._kvm:
            self._refresh_soon()
            raise KvmError("no_stream", "Looking at how its KVM is set up", 503)
        if self._status.get("state") not in ("online", "no_signal"):
            # Its engine is not there, or not itself (its certificate changed), or does not let qKVM in: nor is its KVM asked.
            said = self._status.get("error") or {}
            raise KvmError(str(said.get("code") or "unreachable"), str(said.get("message") or "Device is unreachable"))
        if self._power_on is False:
            raise KvmError("no_picture", "The PC is off", 404)
        why = self._screen_now()
        if why is not None:
            raise KvmError("no_picture", why, 404)

    # --- the live line (live.py): the screen at a viewer's pace, keys and the pointer through RFB ---------

    @property
    def console_readable(self) -> bool:
        """Whether its screen can be had, as far as the last look knows: what the live line asks before it begins."""
        return self.spec.amt_view != "health" and bool(self._kvm) and self._screen_now() is None and self._power_on is not False

    async def live_screen(self) -> tuple[int, int, int, bytearray]:
        """The PC's screen as it stands, for the live line: frames so far, width, height, three bytes a pixel."""
        await self._screen_allowed()
        self._screen.live_seen()
        client = await self._screen.ready(LIVE_WAIT)
        if client.frames == 0:
            await self._screen.next_frame(0, LIVE_WAIT)
        shown = self._screen.screen()
        if shown is None:
            raise KvmError("no_stream", "Waiting for the PC's screen", 503)
        return shown

    async def input_ready(self) -> None:
        """The session that keys and the pointer go through, open: KvmError where there is none to be had."""
        await self._screen_allowed()
        with self._screen.inputting():  # (somebody is at the PC's keyboard: the session is not let go of for nobody)
            await self._screen.taking_input(LIVE_WAIT)

    def screen_size(self) -> tuple[int, int] | None:
        return self._screen.size()

    async def press(self, usage: int, down: bool, still: Callable[[], bool] | None = None) -> None:
        """A key by its HID usage, through the KVM (see VncDevice.press). Where the engine ended its session a moment ago (at
        its own time, every few minutes), it waits for the next one: refused, the live line took the keyboard away. A key
        let go of goes to the session that is open, whatever the tile found since, and opens none (`let_go_key`).
        `still`: asked after that wait, right before the key goes; where it says no, the key goes nowhere."""
        if not down:
            await self._screen.let_go_key(usage)
            return
        await self._screen_allowed()
        with self._screen.inputting():
            await self._screen.taking_input(LIVE_WAIT)
            if still is not None and not still():
                return  # (the line lost keyboard and mouse while the key waited: it goes to nobody's machine)
            await self._screen.press(usage, down)

    async def pointer(self, x: int, y: int, buttons: int = 0, letting_go: bool = False, still: Callable[[], bool] | None = None) -> None:
        """The pointer at (x, y) of the PC's screen, with these buttons held (see VncDevice.pointer; and `press` for the wait
        and `still`). `letting_go`: a button let go of, which goes as a key let go of does (see `press`)."""
        if letting_go:
            await self._screen.let_go_pointer(x, y, buttons)
            return
        await self._screen_allowed()
        with self._screen.inputting():
            await self._screen.taking_input(LIVE_WAIT)
            if still is not None and not still():
                return
            await self._screen.pointer(x, y, buttons)

    def _saw_power(self, power: int) -> bool | None:
        """Note what a look at the PC's power found: on, off, or between the two (restarting, being cycled), which is not
        "off" to the wall (a PC that is off is there, and dark, as a server that is off is)."""
        on = True if power in RUNNING else False if power in NOT_RUNNING else None
        if on is False:
            self._shutdown_at = None  # (seen off: a shutdown under way is done)
        if on and self._power_on is False:
            self._starting_at = time.monotonic()  # (switched on at the PC, or by another: seen off, and now on)
        if on is not None and self._power_on is not None and on != self._power_on:
            self._screen.want_still()  # a power change: a still at the next look, to catch the PC starting or going dark
        self._power_on = on
        return on

    def _shutting_down(self) -> str | None:
        """Whether a shutdown the engine took from this wall is under way: "under_way", "late" (not off SHUTDOWN_LATE after
        it), or None (none, seen off, another power command since, or SHUTDOWN_SAID ago)."""
        at = self._shutdown_at
        if at is None:
            return None
        since = time.monotonic() - at
        if since >= SHUTDOWN_SAID:
            self._shutdown_at = None
            return None
        return LATE if since >= SHUTDOWN_LATE else UNDER_WAY

    def _stale(self) -> bool:
        return self._status is None or time.monotonic() - self._status_at > (RETRY_LOOK if self._hiccup else LOOK_EVERY)

    async def _refresh_status(self) -> None:
        """The look, as every device's; looked at again at once where a command went out while it read (a few times at the
        most): what it read before the command (the power before a power cut, the KVM as it was before it was switched on) is
        not what the tile goes on saying, nor kept as how its KVM is set up for a minute."""
        for _ in range(3):
            commanded = self._commanded
            self._look_began = time.monotonic()
            await super()._refresh_status()
            if self._commanded == commanded or self._closed:
                return
            self._kvm, self._kvm_at = {}, float("-inf")  # (meanwhile its screen is "looking at how its KVM is set up")
        self._status_at = 0.0  # (given up on: what it says is asked again at the next look, not ten seconds later)

    def _screen_is_there(self) -> None:
        """A session with the PC's screen was let in. Where the tile still says why there was none, the PC is looked at now
        and not up to LOOK_EVERY later: until it is, the page shows that in place of the new still. Not sooner than LOOK_APART
        after the last look began (its engine is slow, and may be somebody's only way in). A PC that lets in and refuses in
        turn is looked at early once for each time it refused, and not every LOOK_APART: what sees to that is not here, it is
        the pause after a refusal (BAD_HOLD at least), before which no session is asked for again."""
        if self._look_due is None and self._says_no_screen():
            wait = max(0.0, self._look_began + LOOK_APART - time.monotonic())
            self._look_due = asyncio.get_running_loop().call_later(wait, self._look_early)

    def _look_early(self) -> None:
        self._look_due = None
        if not self._closed and self._says_no_screen():  # (else a look since then has seen to it)
            self._refresh_soon()

    def _says_no_screen(self) -> bool:
        """Whether the tile gives a reason of the PC's own, from the last look, why its screen is not shown."""
        return self._own_no_screen is not None and self.spec.amt_view != "health"

    async def _read_status(self) -> dict[str, Any]:
        # Each read of a look holds `_quiet` by itself (its power with which PC answers, each detail of what the PC is and of
        # its KVM): never between a command and the question which PC answers before it, and a command waits for one read, not
        # for all of a look (up to some twenty questions, every ten minutes). A look that a command went out during is looked
        # at again at once (`_refresh_status`); another PC found meanwhile is said at the end of this one.
        commanded = self._commanded
        try:
            async with self._quiet:
                power, _ = await self._read_power()
                if self._other is not None or self._unsure:
                    # (Another PC answered: whether this one is back is asked afresh at every look. Or a challenge came in
                    # another realm: whether this is the PC is asked strictly, also of an engine that names no number.)
                    await self._same_machine(urgent=False)
                # Noted at once, and in the same hold, not once the rest of the look is in: a look that went on to ask more
                # ended after a power cut had been seen, and said the PC was on again (the next picture opened a session to a
                # PC that was off).
                on = self._saw_power(power)
            about = await self._read_about()
            await self._judge(about["ident"], strict=False)  # (read anew every ABOUT_TTL, and at once after a challenge in another realm)
            kvm = await self._read_kvm()
            if self._screen.in_use and await self._kvm_session_open() is False:
                self._screen.free_again()  # (another viewer's session is over, as the engine says: see IN_USE_WORDS)
            if self._other is not None:
                # (Found meanwhile, by a button or the screen: what this look read may be the other PC's, and is forgotten.)
                raise self._another(self._other.message)
        except KvmError as ex:
            if ex.code == "another_machine":
                self._hiccup = False
                return {"state": "error", "error": ex.as_dict(), "kind": self.kind, "picture": False}
            if ex.code in ("auth_failed", "no_password", "no_sign_in", "bad_response"):
                async with self._quiet:  # (its unsigned question brings a new nonce, as any no does)
                    ex = await self._gone_meanwhile(WSMAN) or ex
            if ex.code in ("auth_failed", "no_password"):
                state = "auth"
            elif ex.code in ("cert_mismatch", "cert_invalid", "bad_response", "no_sign_in", "invalid"):
                state = "error"
            else:
                state = "offline"
            passing = state != "auth" and ex.code not in ("cert_mismatch", "cert_invalid")
            # (Not where a command went out since the good look began: it said the PC as it was before it.)
            if passing and self._good is not None and time.monotonic() - self._good_at < HICCUP and self._good_commanded == self._commanded:
                self._hiccup = True
                return self._good
            self._hiccup = False
            return {"state": state, "error": ex.as_dict(), "kind": self.kind, "picture": False}
        plain_http = self.spec.base_url.startswith("http://")
        # Its screen: where the KVM may be used (why_no_screen), unless the screen itself was refused a moment ago (an
        # engine that would not start a session, a stream that was no RFB), which is said until it is asked again.
        self._screen.timeout_minutes = kvm["session_timeout"]
        why = self.why_no_screen(kvm) or redirection_unknown(self.spec.base_url)
        refused = self._screen.refused_now(starting=time.monotonic() - self._starting_at < STARTING)
        if why is not None:
            how = ", ".join(part for part in (self.kvm_words(kvm), CONTROL_WORDS.get(kvm["control"] or ""), "over plain HTTP" if plain_http else "") if part)
            no_screen: str | None = f"{why} ({how})"
        else:
            # (And past its pause what the last session came to, until the next: the port may be asked for one then, and `screen`
            # says so, or nothing would find out that it is well again.)
            no_screen = refused or self._screen.came_to(on is not False, self._starting_at + STARTING)
        has_screen = on is not False and why is None and refused is None
        size = self._screen.size()
        shutting = self._shutting_down() if on is not False else None
        found = {
            "state": "no_signal" if on is False else "online",
            "error": None,
            "kind": self.kind,
            "picture": False,
            "screen": has_screen,  # a picture of the PC's screen can be asked for (see `snapshot`); asked for, it may still not come (`no_screen`)
            # (With the screen: keys and text through the KVM, and the live line with keyboard and mouse.)
            "can": can_do(
                *self.can,
                *(("screen", "keys", "text", "live", "control") if has_screen else ()),
                *(("bios_setup",) if about.get("boot_setup") else ()),
            ),
            "video": {"signal": on, "width": size[0] if size else None, "height": size[1] if size else None, "fps": None},
            "usb": {"keyboard": None, "mouse": None},
            "atx": {"enabled": True, "power": on, "hdd": None},
            "health": {"temp": None, "cpu": None, "mem": None},
            "about": {"model": " ".join(part for part in (about["make"], about["model"]) if part) or None, "version": about["version"]},
            "ports": None,
            "console": False,
            "server": {
                # (A shutdown of the wall's under way, which the engine says nothing of: see SHUTDOWN_LATE.)
                "power": SHUTTING_DOWN if shutting else POWER_WORDS.get(power, f"Unknown ({power})"),
                "health": None,
                "processor": about["processor"],
                "processors": about["processors"],
                "memory_gib": about["memory_gib"],
                "temperatures": [],
                "fans": [],
                "unwell": [],
                "locator": None,
                "no_screen": no_screen,  # why its screen is not shown, where it is not (and the PC is not simply off); also beside `screen`
                "rfb_console": None,  # (a server's OpenBMC console; the same record for every machine said as a server)
                "amt": {
                    "power": power,
                    "control": kvm["control"],
                    "kvm": kvm["kvm"],
                    "consent": kvm["consent"],
                    "listener": kvm["listener"],
                    "session_timeout": kvm["session_timeout"],
                    "make": about["make"],
                    "model": about["model"],
                    "serial": about["serial"],
                    "bios": about["bios"],
                    "plain": plain_http,
                    "view": self.spec.amt_view,  # the tile's view (store.DeviceRecord.amt_view), applied below
                    "shutdown": SHUTDOWN_LATE_WORDS if shutting == LATE else None,  # a shutdown of the wall's not done in time
                },
            },
        }
        # As the PC is, and then as its tile's view has it (`_viewed`), which a change of the view applies again at once.
        self._could_screen, self._own_no_screen, self._boot_setup = has_screen, no_screen, bool(about.get("boot_setup"))
        viewed = self._viewed(found)
        assert viewed is not None
        self._good, self._good_at, self._hiccup, self._good_commanded = viewed, time.monotonic(), False, commanded
        return viewed

    # --- the power buttons -----------------------------------------------------------

    async def act(self, action: str, *, mac: str = "", keys: str = "", text: str = "", port: int = 0, still: Callable[[], bool] | None = None) -> None:
        """What the wall's power buttons mean to a PC with Intel AMT:

        'power_on'        switch on; a PC that is on is left as it is (AlreadySo)
        'power_off'       ask the operating system to shut down (graceful, where the machine offers it); one that is off is left as it is
        'atx_power'       the power button: whichever of those two applies
        'atx_power_long'  hold the power button: off, now
        'atx_reset'       the reset button (or a power cycle, where no reset is offered)
        'bios_setup'      arm "start into the BIOS setup" once, then switch on (if off) or reset (if on)

        And through its KVM, where its screen can be had: 'keys', 'text', 'ctrl_alt_del', as for a VNC server.
        """
        if action == "reboot":
            raise KvmError("invalid", "The management engine of a PC with Intel AMT is not restarted from here", 422)
        if action in ("keys", "text", "ctrl_alt_del"):
            await self._screen_allowed()
            # Somebody is at the PC: a session opened for this is held while the keys go, and let go of a minute after the last.
            with self._screen.inputting():
                await self._screen.taking_input(LIVE_WAIT)
                await self._screen.act(action, keys=keys, text=text, still=still)
            self._screen.want_still()  # the keys likely changed the screen: a fresh still for a tile that is only shown
            return
        if action == "bios_setup":
            await self._boot_into_setup(still)
            return
        if action not in ("power_on", "power_off", "atx_power", "atx_power_long", "atx_reset"):
            raise KvmError("invalid", "A PC with Intel AMT cannot do that", 422)
        if action == "power_on" or (action == "atx_power" and self._power_on is False):
            await self._open_before_a_boot()
        async with self._quiet:  # (no look between the question which PC answers and the command: see _quiet)
            state, wanted = await self._decide_and_command(action, still)
        if state is None:
            # A real engine neither offers nor carries out cutting the power, or cycling it, while a KVM session is open
            # (it answered 2, and did nothing). The wall's own session is closed for it, and none is opened until it is answered
            # and, for a power cut, the PC is seen off (one opened at once showed a black screen for the seconds that took).
            async with self._screen.no_session("Its power is being switched"):
                # Waited for where a session of the wall's was open a moment ago (the engine lists them again about a second
                # after); asked once where none was (another viewer's session is not the wall's to close).
                async with self._quiet:
                    state = await self._offered_after_the_session(wanted, OFFER_WAIT if self._screen.session_ended_within(OFFER_WAIT) else 0.0)
                    await self._power_command(state, still)
                await self._after_the_command(state)
            return
        await self._after_the_command(state)

    async def _open_before_a_boot(self) -> None:
        """Open a session to the screen before switching the PC on (or restarting it into the BIOS setup), so the start
        shows from the first moment: only where the large view or the live view is open (`_screen._is_live`). On a real PC a
        session opened after the press mostly did not get through until Windows had loaded, while one open before it showed
        the whole start; one opened for a tile that is only shown would draw Intel's border on the PC for a start nobody is
        watching. So where the large or live view is open, the press waits (up to LIVE_WAIT) for the session to open first,
        and where it is not, the press does not wait at all. Opened only where a session may be opened but for the PC's own
        power (not where consent or the KVM's setup would stop it, nor where another PC answers; W11b's open question 1)."""
        if self._other is not None or self.spec.amt_view == "health" or not self._screen._is_live():
            return
        if self._kvm and self.why_no_screen(self._kvm) is None:  # (everything but the PC's own power allows a session)
            self._screen.live_seen()
            try:
                await self._screen.ready(LIVE_WAIT)  # (held through the power change by the live view that is open)
            except KvmError:
                pass  # (none could be opened just now: the press does not wait on it)

    async def _boot_into_setup(self, still: Callable[[], bool] | None) -> None:
        """Start the PC into its BIOS setup, once: arm AMT_BootSettingData.BIOSSetup, make it the next boot
        (SetBootConfigRole IsNextSingleUse), then switch the PC on where it is off, or reset it where it is on. All bound to
        the nonce under which the engine last said it is this tile's PC (see `_request`), with no look in between (`_quiet`);
        the large view, where it is open, shows the setup screen from the start. A press that has not come to its power
        command within SETUP_WITHIN sends nothing more, and what it armed is cleared again (nothing under way is cut off)."""
        until = time.monotonic() + SETUP_WITHIN

        def in_time() -> bool:
            # Asked before each request that changes something: not after the press's time, nor once whoever pressed may no
            # longer do it.
            return time.monotonic() < until and (still is None or still())

        await self._open_before_a_boot()
        async with self._quiet:
            power, offered = await self._power_before(checked=True)
            caps = await self._bound_read(lambda: self._get(BOOT_CAPABILITIES, urgent=True))
            if bool_of(caps, "BIOSSetup") is not True:
                raise KvmError("invalid", "This PC's Intel AMT does not offer starting into its BIOS setup", 422)
            if power not in RUNNING and power not in NOT_RUNNING:
                # Between states (restarting, being cycled, shutting down), or a state that says nothing: neither "switch on"
                # nor "reset" is sure to be right.
                raise between_states(power)
            running = power in RUNNING
            wanted = [RESET, CYCLE] if running else [ON]
            state = next((one for one in wanted if not offered or one in offered), None)
            if state is None:
                # Nothing is armed where it could not be carried out: the PC is left as it is.
                raise KvmError("action_failed", f"This machine does not offer {'a reset' if running else 'switching on'} from the state it is in")
            settings = await self._bound_read(lambda: self._get(BOOT_SETTINGS, urgent=True))
            armed = [key for key in BOOT_DESTRUCTIVE if bool_of(settings, key)]
            if armed:
                # Another tool is in the middle of arming an erase, a BIOS reset or the like: qKVM does not clear it nor
                # carry it out. Nothing has been sent.
                raise KvmError("action_failed", f"Nothing was done: a boot option that qKVM does not arm is already set on this PC ({', '.join(armed)}). Clear it first.", 409)
            armed_before = bool_of(settings, "BIOSSetup") is True  # (pressed before, and not booted since)
            step = "arm"
            sent = False
            try:
                try:
                    self._commanded += 1
                    sent = True  # (from here on, the boot may be armed)
                    # A Put answers with the instance it wrote, not a method's ReturnValue: a fault is raised by `_request`.
                    await self._request(boot_setting_put(settings, True), urgent=True, again=False, command=True, still=in_time)
                    step = "role"
                    self._commanded += 1
                    self._returned(await self._request(set_boot_config_role(1), urgent=True, again=False, command=True, still=in_time), "make the BIOS setup boot the next one")
                    step = "power"
                    await self._power_command(state, in_time)
                except KvmError as ex:
                    if ex.code == "stopped" and time.monotonic() >= until:
                        # Not sent: the press's time ran out before it. Said as that, not as a right that was lost; and what
                        # was armed is cleared below, as for a power change that did not go through.
                        if step == "arm":
                            late = KvmError("action_failed", f"Nothing was done: the engine took more than {SETUP_WITHIN:.0f} seconds.")
                            raise self._armed_before_said(late, armed_before) from None
                        ex = KvmError("action_failed", f"the engine took more than {SETUP_WITHIN:.0f} seconds")
                    if step == "power" and (isinstance(ex, PerhapsDone) or (ex.code == "bad_response" and not isinstance(ex, Fault))):
                        # The power command went out and its answer did not come back, or could not be read: it may have been
                        # done, and the boot is armed. Not cleared (it may be what the PC is starting into now). (A SOAP fault is
                        # a no.)
                        raise KvmError("timeout", f"The BIOS setup boot is armed and the power change may or may not have gone through ({ex.message}). Look at the PC: if it did not restart, the next boot of any kind will land in the BIOS setup.", 504) from None
                    if step == "arm" and not (isinstance(ex, PerhapsDone) or (ex.code == "bad_response" and not isinstance(ex, Fault))):
                        # The Put was refused (a SOAP fault), or never went out (stopped, not reached, another PC, a nonce the
                        # engine handed out meanwhile): nothing was armed, and nothing of the PC's is changed. (One whose answer
                        # was lost or could not be read may have been taken: cleared below.) A boot armed before is said.
                        raise self._armed_before_said(ex, armed_before) from None
                    # Armed, or perhaps armed, and no power change went out, or it was refused for certain: cleared again, so no
                    # ordinary boot (an update at night, a crash) lands in the setup; and said.
                    what = "the power change did not go through" if step == "power" else "the boot could not be armed in full"
                    left = await self._clear_bios_setup(armed_before)
                    if left is None:
                        raise KvmError("action_failed", f"Nothing was done: {what} ({ex.message}); the BIOS setup boot was cleared again.") from None
                    if left == SHOWS_NOT_ARMED:
                        raise KvmError("action_failed", f"Nothing was done: {what} ({ex.message}); {left}.") from None
                    if left == ARMED_BEFORE and step == "power":
                        # (The role, which makes it the next boot, went through: the PC is not quite as the press found it.)
                        raise KvmError("action_failed", f"The power change did not go through ({ex.message}); {ARMED_BEFORE_MADE_NEXT}.") from None
                    if left == ARMED_BEFORE and step == "role" and (isinstance(ex, PerhapsDone) or (ex.code == "bad_response" and not isinstance(ex, Fault))):
                        # (The role's answer was lost or could not be read: it may have gone through.)
                        raise KvmError("timeout", f"The BIOS setup boot could not be armed in full ({ex.message}); {ARMED_BEFORE_MAYBE_NEXT}.", 504) from None
                    if left == ARMED_BEFORE:
                        raise KvmError("action_failed", f"Nothing was done: {what} ({ex.message}); {left}.") from None
                    # (It may be armed: a "maybe", as every other, and so in the history; never the code of what failed before
                    # the clearing, which said "nothing was sent" of a tile changed meanwhile, or "failed".)
                    raise KvmError("timeout", f"The BIOS setup boot may be armed and {what} ({ex.message}); {left}.", 504) from None
            except asyncio.CancelledError:
                if sent:
                    # qKVM is being stopped (also while the boot was being cleared again): nothing is awaited here (it must not
                    # hold the stop up), and whoever reads the log learns what may be left on the PC.
                    log.warning("%s: stopped while starting into the BIOS setup: the BIOS setup boot may be armed for the next boot", self.label)
                raise
        try:
            await self._after_the_command(state)  # (switching on is waited for until seen)
        except KvmError as ex:
            # Taken, and not seen done (or the wait cut short): the PC may still start into its setup later, so the boot is
            # left armed (clearing it could race a slow start) and that is said.
            if ex is RETIRED:
                raise KvmError("timeout", "The PC was switched on and it was not seen to start, the tile being changed meanwhile: it may have been done. The BIOS setup boot stays armed for the PC's next start.", 504) from None
            raise KvmError(ex.code, f"{ex.message} The BIOS setup boot stays armed for the PC's next start.", ex.status) from None

    @staticmethod
    def _armed_before_said(ex: KvmError, armed_before: bool) -> KvmError:
        """What a press that armed nothing says (the arming refused, never sent, or too late), where the BIOS setup boot was
        armed already before it: that it is armed still, and the next boot may land in the setup, as well."""
        if not armed_before or ex is RETIRED or ex.code == "another_machine":
            return ex
        return KvmError(ex.code, f"{ex.message.rstrip('.')}; {ARMED_BEFORE}.", ex.status)

    async def _clear_bios_setup(self, armed_before: bool) -> str | None:
        """Best-effort: clear the BIOS setup boot just armed (after the power change was refused), under the same binding.
        None where it is known cleared; SHOWS_NOT_ARMED where the read before shows it not armed (nothing was cleared); else
        what is to be said of it. Not where it was armed already
        before this press (ARMED_BEFORE: it is left as it was), and not over a boot option that destroys data which another
        tool armed by the time of the read (the Put writes every option, and would clear that one too)."""
        if armed_before:
            return ARMED_BEFORE
        try:
            settings = await self._bound_read(lambda: self._get(BOOT_SETTINGS, urgent=True))
            if bool_of(settings, "BIOSSetup") is False:
                return SHOWS_NOT_ARMED  # (not armed: the Put was not taken, or another tool cleared it)
            armed = [key for key in BOOT_DESTRUCTIVE if bool_of(settings, key)]
            if armed:
                return f"another tool armed a boot option meanwhile that qKVM does not write over ({', '.join(armed)}), so it was not cleared"
            self._commanded += 1
            # BIOSSetup back to false is enough: whatever role the configuration has, the next boot then starts as usual (every
            # other option is at its safe value). The role is not asked for again: it may be what was refused.
            await self._request(boot_setting_put(settings, False), urgent=True, again=False, command=True)
            return None
        except KvmError:
            return "it could not be cleared, so the next boot may land in the BIOS setup"

    async def _decide_and_command(self, action: str, still: Callable[[], bool] | None) -> tuple[int | None, list[int]]:
        """Which PC answers asked, its power read (under the same nonce), what to send decided, and sent: (the power state sent,
        what was wanted). (None, wanted) where the engine offers none of it while a KVM session is open: see `act`."""
        power, offered = await self._power_before(checked=True)
        running = power in RUNNING
        shutting = self._shutting_down()  # (None where the PC was seen off just now: `_power_before` looked)
        if action in ("power_off", "atx_power") and shutting == UNDER_WAY:
            # Asked to shut down a moment ago, and the operating system is at it (the engine may say the PC is on meanwhile, or
            # in a state of its own). Not asked again until it is late: then it may not have been taken, and is sent again.
            raise AlreadySo("already shutting down")
        if action in ("power_on", "power_off", "atx_power") and power not in RUNNING and power not in NOT_RUNNING:
            # Neither running nor off (resetting, shutting down, a power cycle under way, or a state that says nothing): what
            # these go by is not there to go by. Taken for "off", Power off said "already off" and Power on sent "on" into it.
            raise between_states(power)
        if action in ("power_on", "power_off") and running == (action == "power_on"):
            # Asked for by what is wanted, not by which button: after a power cut, the PCs ticked that came
            # back by themselves are not to be sorted out by hand first.
            raise AlreadySo("already on" if running else "already off")
        if action == "atx_reset" and power in NOT_RUNNING:
            # As for a guest of Proxmox: what is off is not reset. (Sent all the same where the engine lists nothing it offers;
            # and an engine that offered a power cycle there would switch the PC on for the reset button.)
            raise KvmError("action_failed", "The PC is off: there is nothing to reset")
        wanted = {
            "power_on": [ON],
            "power_off": [OFF_GRACEFUL],
            "atx_power": [OFF_GRACEFUL] if running else [ON],
            "atx_power_long": [OFF],
            "atx_reset": [RESET, CYCLE],
        }[action]
        state = next((one for one in wanted if not offered or one in offered), None)
        if state is None and action == "atx_power_long" and shutting is not None:
            # A real engine offered no power cut while the operating system shut down, and said it was not one it could make
            # "from the state it is in". Said as what it is; where the engine offers the cut then, it is sent (above).
            raise KvmError("action_failed", f"Nothing was sent: {SHUTDOWN_UNDER_WAY}")
        if state is None and running and any(one in KVM_BARS for one in wanted):
            return None, wanted  # (a KVM session stands in the way: see `act`)
        if state is None:
            # "Shut down nicely" is not on offer (no agent in the operating system to ask): pulling the plug is no substitute.
            raise KvmError("action_failed", f"This machine does not offer {POWER_WORDS[wanted[0]].lower()} ({wanted[0]}) from the state it is in")
        await self._power_command(state, still)
        return state, wanted

    async def _after_the_command(self, state: int) -> None:
        """The power command was taken: the tile looks again, and switching on or cutting the power is waited for until seen."""
        # A shutdown is said from now until the PC is seen off (SHUTDOWN_LATE); any other command goes before one under way.
        self._shutdown_at = time.monotonic() if state == OFF_GRACEFUL else None
        if state in (ON, RESET, CYCLE):
            self._starting_at = time.monotonic()
            self._screen.want_still()  # a start or restart: a fresh still, to catch the boot, even where on/off did not change
        self._status_at = 0.0  # what the tile says is out of date now,
        self._refresh_soon()  # and is read again without waiting to be asked,
        if self._following is not None:
            self._following.cancel()
        self._following = asyncio.create_task(self._follow_up())  # and again while the PC gets round to it
        if state in (ON, OFF):
            await self._carried_out(state == ON)

    async def _power_before(self, checked: bool = False) -> tuple[int, list[int]]:
        """The PC's power, and the powers offered, read before a power command goes out: KvmError, saying that nothing was sent,
        where they could not be read (a device being changed meanwhile would otherwise say "it may have been done").
        `checked`: and which PC the engine is, asked first (`_same_machine`): another one is sent nothing."""
        if checked:
            await self._which_pc_before_a_command()
        try:
            power, offered = await self._bound_read(lambda: self._read_power(urgent=True))
        except KvmError as ex:
            if ex.code == "another_machine":
                raise ex.with_traceback(None) from None
            raise self._nothing_sent(ex) from None
        self._saw_power(power)
        return power, offered

    async def _bound_read(self, read: Callable[[], Awaitable[Any]]) -> Any:
        """`read`, as one that decides what a command sends: taken where its answer came under the nonce under which the
        engine last said that it is this tile's PC, or where which PC answers, asked right after it, was answered under the
        read's own nonce (the engine that handed it out answered both); else read again (at most MOST_ASKED times). Else what
        it would tell might be another PC's (that it is on already, say), and decide for this one."""
        for _ in range(MOST_ASKED):
            found = await read()
            under = self._answered_under  # (the nonce of this answer: nothing else ran since)
            if not self.spec.machine or under == self._checked_nonce:
                return found
            await self._same_machine(urgent=True)
            if self._checked_nonce == under:
                # Asked under the nonce the read came under: the engine that handed it out answered both, and is this PC's.
                # (Read again instead, an engine whose nonces last a few uses was met each time with a nonce run out.)
                return found
        raise KvmError("bad_response", "The engine at this address handed out new nonces while it was asked which PC it is. Try again.")

    async def _which_pc_before_a_command(self, said: str = "Nothing was sent") -> None:
        """`_same_machine`, before a command goes out: KvmError "another_machine" as it is; any other beginning with `said`
        ("It was not done", where the command went out once and was answered with a no)."""
        try:
            await self._same_machine(urgent=True)
        except KvmError as ex:
            if ex.code == "another_machine":
                raise ex.with_traceback(None) from None
            raise self._nothing_sent(ex, said) from None

    def _nothing_sent(self, ex: KvmError, said: str = "Nothing was sent") -> KvmError:
        why = "it was being changed meanwhile" if ex is RETIRED or self._closed else ex.message[:1].lower() + ex.message[1:]
        return KvmError("action_failed", f"{said}: {why}")

    async def _offered_after_the_session(self, wanted: list[int], within: float) -> int:
        """The first of `wanted` the engine offers, asked again for up to `within` seconds once no KVM session of the wall's is
        open (a real one listed them again about a second after the session ended). KvmError where it does not (another
        viewer's session is not the wall's to close), and where the PC went off meanwhile (AlreadySo for a power cut)."""
        deadline = time.monotonic() + within
        while True:
            power, offered = await self._power_before()
            if power not in RUNNING and power not in NOT_RUNNING:
                raise between_states(power)  # (began to change its state meanwhile: it is not "already off")
            if power not in RUNNING:
                # Switched off meanwhile (at the PC, say): what was asked for is not what the PC needs now. (An engine that
                # offers a power cycle to a PC that is off would switch it on for the reset button.)
                if OFF in wanted:
                    raise AlreadySo("already off")
                raise KvmError("action_failed", "Nothing was sent: the PC went off meanwhile")
            state = next((one for one in wanted if not offered or one in offered), None)
            if state is not None:
                return state
            if time.monotonic() >= deadline:
                if OFF in wanted and self._shutting_down() is not None:
                    raise KvmError("action_failed", f"Nothing was sent: {SHUTDOWN_UNDER_WAY}")
                what = POWER_WORDS[wanted[0]].lower()
                raise KvmError("action_failed", f"This machine does not offer {what} ({wanted[0]}) just now. Intel AMT offers neither a power cut nor a power cycle while somebody has its KVM or its serial console open (Intel's own tools, say).")
            await asyncio.sleep(OFFER_EVERY)

    async def _power_command(self, state: int, still: Callable[[], bool] | None) -> None:
        """Ask the engine for power `state`, and take its answer: KvmError where it was not taken. (Signed only under the nonce
        of the last question which PC answers: see `_request`.)"""
        self._commanded += 1  # (a look under way meanwhile is looked at again: see `_refresh_status`)
        answer = await self._request(power_change(state), urgent=True, again=False, still=still, command=True)
        output = _first_instance(answer)
        returned = int_of(fields_of(output), "ReturnValue", 0, 2**32) if output is not None else None
        if returned is None:
            # Taken in, and answered with what says neither yes nor no: it may have been done (as an answer that did not come
            # back), never "failed", which a bulk run's "Retry failed" would press again.
            raise PerhapsDone("timeout", UNREADABLE_ANSWER, 504)
        if returned not in (0, 4096):
            raise KvmError("action_failed", f"The machine refused the power command: {RETURNS.get(returned, f'it answered {returned}')}")

    async def _carried_out(self, on: bool) -> None:
        """Wait until the PC is seen to be on (or off): only then was the command carried out (see CONFIRM_WITHIN)."""
        deadline = time.monotonic() + CONFIRM_WITHIN
        while True:
            try:
                power, _ = await self._read_power(urgent=True)
            except KvmError as ex:
                if ex is RETIRED or self._closed:
                    # The connection was taken away while this waited: whether it was carried out was not seen,
                    # and that is what is said, not "was not carried out".
                    raise RETIRED.with_traceback(None) from None
                power = None  # one of its moments: it is asked again
            if power is not None:
                self._saw_power(power)  # (a look at its power: no screen is asked of a PC seen off, until a look says otherwise)
            if (power in RUNNING) if on else (power in NOT_RUNNING):
                return
            if time.monotonic() >= deadline:
                still = "off" if on else "on"
                raise KvmError("action_failed", f"The machine took the command, but the PC is still {still}. It was not carried out.")
            await asyncio.sleep(CONFIRM_EVERY)

    # --- switching the KVM on from the network: only when an admin asks ---------------------------------

    async def switch_kvm(self, on: bool, still: Callable[[], bool] | None = None) -> None:
        """Switch the PC's KVM on (or off) on the engine, as Intel's reference does it: the KVM's access point to 2
        (or 3), then, switching on, the redirection listener on, which opens the redirection ports. A setting of the
        PC's, kept by its engine: changed here only because an admin asked for it (see the route), never by a look.

        `still`: whether whoever asked may still have it done, asked before each write as for a power command (it may
        have waited here for a look to finish, and on the engine's answers): KvmError "stopped" where not, and that
        write and those after it are not sent.

        KvmError where it cannot be: switched off in the MEBx (nothing from the network switches it on), not on this
        machine, or the engine refusing; or another PC at the address (`_same_machine`), which is changed nothing.
        """
        async with self._quiet:  # (no look between the question which PC answers and the writes: see _quiet)
            await self._switch_kvm(on, still)
        self._refresh_soon()

    async def _switch_kvm(self, on: bool, still: Callable[[], bool] | None) -> None:
        """`switch_kvm`, with no look in between (its writes are bound to the nonce of the question: see `_request`)."""
        try:
            await self._same_machine(urgent=True)
            settings = await self._bound_read(lambda: self._get(KVM_SETTINGS, urgent=True))
        except KvmError as ex:
            if ex.code == "another_machine":
                raise ex.with_traceback(None) from None
            raise self._nothing_sent(ex) from None
        if bool_of(settings, "EnabledByMEBx") is False:
            raise KvmError("invalid", "Its KVM is switched off in the PC's MEBx, which only somebody at the PC can change (Ctrl+P as it starts)", 422)
        self._commanded += 1  # (a look under way meanwhile is looked at again: see `_refresh_status`)
        self._returned(await self._request(state_change(KVM_SAP, 2 if on else 3), urgent=True, again=False, still=still, command=True), f"switch its KVM {'on' if on else 'off'}")
        self._kvm_at = float("-inf")  # (read again at the next look, whatever happens next; not "0": see `_login`)
        self._status_at = 0.0
        if on:
            try:
                service = await self._bound_read(lambda: self._get(REDIRECTION, urgent=True))
                if bool_of(service, "ListenerEnabled") is not True:
                    # Given back as it was read, with the listener on: a Put sets what it is given, and only these are the service's own.
                    kept = [(key, value) for key in REDIRECTION_PROPERTIES if isinstance(value := service.get(key), str)]
                    held = [(key, "true" if key == "ListenerEnabled" else value) for key, value in kept]
                    if not any(key == "ListenerEnabled" for key, _ in held):
                        held.append(("ListenerEnabled", "true"))
                    held.sort(key=lambda pair: REDIRECTION_PROPERTIES.index(pair[0]))
                    self._commanded += 1
                    answered = _first_instance(await self._request(put_of(REDIRECTION, held), urgent=True, again=False, still=still, command=True))
                    if answered is not None and bool_of(fields_of(answered), "ListenerEnabled") is False:
                        raise KvmError("action_failed", "the engine kept it switched off")
            except KvmError as ex:
                # Half done: whoever asked is told what was changed on the PC, and what was not (or is not known).
                retired = ex is RETIRED or self._closed
                said = "this tile was being changed meanwhile" if retired else ex.message[:1].lower() + ex.message[1:]
                if ex.code == "stopped" and not retired:  # (the Put was not sent: whoever asked lost the right after the first write)
                    said = "whoever asked for it may no longer do that"
                if isinstance(ex, PerhapsDone):  # (the Put went on its way, and its answer did not come back)
                    raise KvmError("timeout", f"Its KVM was switched on on the engine, and whether its redirection listener was is not known: {said}", 504) from None
                if retired:
                    raise KvmError("action_failed", f"Its KVM was switched on on the engine, and its redirection listener was not: {said}") from None
                raise KvmError(ex.code, f"Its KVM was switched on on the engine, and its redirection listener was not: {said}", ex.status) from None

    @staticmethod
    def _returned(answer: ET.Element, what: str) -> None:
        """What a method of the engine answered, as a yes, or the error that says what it said instead."""
        output = _first_instance(answer)
        returned = int_of(fields_of(output), "ReturnValue", 0, 2**32) if output is not None else None
        if returned is None:
            raise KvmError("bad_response", f"The engine did not say whether it would {what}")
        if returned not in (0, 4096):
            raise KvmError("action_failed", f"The engine would not {what}: {RETURNS.get(returned, f'it answered {returned}')}")

    async def _follow_up(self) -> None:
        """Look at the PC again, several times, after something was done to it (see FOLLOW_UP)."""
        waited = 0.0
        for moment in FOLLOW_UP:
            await asyncio.sleep(moment - waited)
            waited = moment
            if self._closed:
                return
            self._status_at = 0.0
            self._refresh_soon()
