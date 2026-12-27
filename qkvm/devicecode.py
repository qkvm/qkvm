"""KVMs that ask for a two-factor code (a PiKVM's or a Comet's own login): the sessions they gave, and how often codes are tried.

kvmd takes the code from the authenticator app right behind the password, in one sign-in, and answers a missing code as it
answers a wrong password: it never says that two-factor is on. So a person says it, by the switch of the KVM's tile, and from
then on the password alone is never sent (a KVM that counts wrong sign-ins would lock this address out for it). A code is typed
by a person, sent once, and forgotten: it is written nowhere, and never sent a second time, whatever became of the first.

What a code bought is the KVM's session. It is kept here, beside the connections (a client is made anew at every edit of its
tile), in memory only and for the very sign-in it was given to: a restart of qKVM, or a locked wall, needs a code again.

Everything here is on the event loop's thread, and nothing waits. (Built from kvmd's public source and PiKVM's documentation,
2026-12-22.)
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from .kvm import DeviceSpec

# So many codes that a KVM did not take (or that nothing answered) within so many seconds, and none is sent until the oldest of
# them is that old. Half of what has a Comet lock an address out (ten within ten minutes), so that people at its own page are not.
# They leave the count by their age alone: one that is taken clears nothing of it, as it clears nothing of the Comet's own. (With
# four wrong, one right, four wrong, one right and two wrong, ten were wrong there and never five here.)
# (By the address asked, see `place`: one KVM on two tiles is sent five by each, and the guide says what comes of that.)
TRIES, TRIES_WITHIN = 5, 600.0
# A KVM that locks this address out without saying for how long; and the least and the most it is believed.
LOCKED_OUT, LOCKED_OUT_LEAST, LOCKED_OUT_MOST = 600.0, 1.0, 3600.0
UNUSED_KEPT = 600.0  # a session of no tile (an edit under way, a tile just removed) is let go of after this long
SIX_DIGITS = re.compile(r"[0-9]{6}")

FIRST = "This KVM asks for a two-factor code to sign in, and qKVM has no session on it yet: it keeps none over a restart of its own."
ENDED = (
    "The KVM ended qKVM's session, and asks for a two-factor code to sign in again. It was restarted, its time limit ran out, "
    "or somebody signed out on its own page as the same user."
)


def digits_of(typed: str) -> str | None:
    """The code as it is sent: six digits, 0 to 9, the blanks between and around them left out. None: it is no code."""
    said = "".join(typed.split())
    return said if SIX_DIGITS.fullmatch(said) else None


def minutes(seconds: float) -> str:
    """A wait as it is said to a person, never shorter than it is."""
    count = max(1, -int(-seconds // 60))
    return "1 minute" if count == 1 else f"{count} minutes"


def _mark(*said: str) -> str:
    return hashlib.sha256("\0".join(said).encode("utf-8", "surrogatepass")).hexdigest()


def place(url: str) -> str:
    """What a KVM's codes are counted by, and its own lockout is kept by: the address asked, host and port, however it is written.

    (Neither the user nor the password: a KVM counts sign-ins, whoever's. Nor its certificate, which says nothing of which KVM it
    is where two show the same one, as behind one front door or with one made for all of them: somebody with rights to one of the
    two held up the other. One KVM at two addresses so has two counts, and the guide says that.)"""
    asked = urlsplit(url)
    return f"{(asked.hostname or '').rstrip('.')}:{asked.port or (443 if asked.scheme == 'https' else 80)}"


@dataclass(eq=False)
class _Try:
    """A code that went out and was not taken, or not yet."""

    at: float  # time.monotonic()
    counts: set[str]  # where it counts (`place`): where it went, and where the tile it was typed for has moved to since


@dataclass
class _Session:
    token: str | None  # None: the KVM ended it, which its tile says until a code is taken
    used: float  # when a tile had it last (time.monotonic())


class Codes:
    """Which sign-ins hold a session, and which KVMs were sent codes lately that they did not take."""

    def __init__(self) -> None:
        self._sessions: dict[str, _Session] = {}
        self._tries: list[_Try] = []  # the codes that went out lately and were not taken, the oldest first
        self._locked_out: dict[str, float] = {}  # until when the KVM at a place said it takes no sign-in from here
        self._under_way: set[str] = set()  # the places a code is being tried at
        self.era = 0  # goes up as the wall locks: a session that a code buys after that, asked for before it, is not kept

    # --- sessions -------------------------------------------------------------

    @staticmethod
    def sign_in(spec: DeviceSpec) -> str:
        """What a session is kept for: the address, the user, the password, and how the device is known to be the one."""
        return _mark(spec.base_url, spec.username, spec.password or "", spec.tls, spec.cert_pem or "")

    def session(self, spec: DeviceSpec) -> str | None:
        kept = self._sessions.get(self.sign_in(spec))
        return None if kept is None else kept.token

    def why(self, spec: DeviceSpec) -> str:
        """Why a code is needed, as the tile says it."""
        return ENDED if self.sign_in(spec) in self._sessions else FIRST

    def keep(self, spec: DeviceSpec, token: str, era: int) -> bool:
        if era != self.era:
            return False
        self._sessions[self.sign_in(spec)] = _Session(token, time.monotonic())
        return True

    def ended(self, spec: DeviceSpec, token: str) -> None:
        """The KVM does not take this session any more. (Another one, bought meanwhile, stays.)"""
        kept = self._sessions.get(self.sign_in(spec))
        if kept is not None and kept.token == token:
            kept.token = None

    def drop(self, spec: DeviceSpec) -> None:
        """Its tile was removed."""
        self._sessions.pop(self.sign_in(spec), None)

    def tidy(self, tiles: Iterable[DeviceSpec]) -> None:
        now, live = time.monotonic(), {self.sign_in(spec) for spec in tiles if spec.two_factor}
        for what, kept in list(self._sessions.items()):
            if what in live:
                kept.used = now
            elif now - kept.used >= UNUSED_KEPT:
                del self._sessions[what]
        self._forget_old(now)

    def lock(self) -> None:
        """The wall locks: every session goes. How often codes were tried stays, or signing in and out would begin it anew."""
        self._sessions.clear()
        self.era += 1

    def clear(self) -> None:
        self.lock()
        self._tries.clear()
        self._locked_out.clear()
        self._under_way.clear()

    # --- codes ----------------------------------------------------------------

    def begin(self, spec: DeviceSpec) -> bool:
        """A code is about to be tried; False: another one is at this moment."""
        if place(spec.base_url) in self._under_way:
            return False
        self._under_way.add(place(spec.base_url))
        return True

    def over(self, spec: DeviceSpec) -> None:
        self._under_way.discard(place(spec.base_url))

    def locked_out(self, spec: DeviceSpec) -> float:
        """Seconds for which the KVM itself said it takes no sign-in from here."""
        # (Rounded: an hour added to a clock's reading and taken off again may come out a hair longer, and would be told as 61 minutes.)
        return max(0.0, round(self._locked_out.get(place(spec.base_url), 0.0) - time.monotonic(), 3))

    def wait_left(self, spec: DeviceSpec, before: str | None = None) -> float:
        """Seconds until another code may go out, for the ones that were not taken. `before`: the address of the tile that is
        being changed to this one, by an edit under way: what counts there would come along (`moved`)."""
        now = time.monotonic()
        places = {place(url) for url in (spec.base_url, before) if url is not None}
        lately = [one.at for one in self._tries if now - one.at < TRIES_WITHIN and places & one.counts]
        return max(0.0, round(lately[-TRIES] + TRIES_WITHIN - now, 3)) if len(lately) >= TRIES else 0.0

    def moved(self, before: str, now: str) -> None:
        """The address of a tile was changed: its count comes along, or an edit would begin it anew. (It stays at the old one too,
        for a tile that is made there next. A lockout does not come along: that is the word of what answers at the old address.
        The new one says it itself, to the first code, if it is the same KVM; and if it is not, it is no lockout.)"""
        for one in self._tries:
            if place(before) in one.counts:
                one.counts.add(place(now))

    def sent(self, spec: DeviceSpec) -> _Try:
        """One goes out now. It counts as not taken until `taken` says otherwise. Hands back what that and `not_sent` need."""
        now = time.monotonic()
        self._forget_old(now)
        self._tries.append(_Try(now, {place(spec.base_url)}))
        return self._tries[-1]

    def not_sent(self, sent: _Try) -> None:
        """It did not go out after all: no connection was to be had."""
        self._tries = [one for one in self._tries if one is not sent]

    def taken(self, spec: DeviceSpec, sent: _Try) -> None:
        """The KVM took this one: it is none of those that count, and the KVM's own lockout is over. The others count on."""
        self.not_sent(sent)
        self._locked_out.pop(place(spec.base_url), None)

    def lock_out(self, spec: DeviceSpec, seconds: object) -> float:
        """The KVM says it takes no sign-in from this address for so long (`seconds`: whatever it said). Hands back for how long
        that is taken to be."""
        said = LOCKED_OUT
        if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) and seconds > 0:  # (NaN is above nothing)
            # (Held against the most before it is made a float: a whole number may be larger than one can be.)
            said = float(max(LOCKED_OUT_LEAST, min(seconds, LOCKED_OUT_MOST)))
        self._locked_out[place(spec.base_url)] = time.monotonic() + said
        return said

    def _forget_old(self, now: float) -> None:
        self._tries = [one for one in self._tries if now - one.at < TRIES_WITHIN]
        self._locked_out = {where: until for where, until in self._locked_out.items() if until > now}


CODES = Codes()
