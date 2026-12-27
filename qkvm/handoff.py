"""Signing a program in through the browser (0.5.0): the Desktop App, or any other client, gets a sign-in of its own from a
person who signs in on the wall's page as always, by an identity provider or by a password with its second step.

The shape is the device authorization grant (RFC 8628) with a PKCE challenge (RFC 7636, S256) added to it, and with a code that
nobody sends: the program and the wall each work it out.

- The program begins (`Handoffs.begin`) with the challenge of a verifier it keeps to itself, and with the address it is
  connected to. It gets an `id`, which names the request, and works out from the verifier, the id and that address a code of
  eight letters (`code_of`), which it shows. It opens the wall's page with the id in the address's fragment, which no browser
  sends to any server.
- It asks at once, with its verifier, whether somebody said yes, and again and again from then on (`Handoffs.polled_by`). The
  first of these tells the wall the verifier; it holds it against the challenge, and works out the same code from it, the id it
  gave and the address it was told. Until then there is no code, and nobody says yes.
- The person signs in there, is shown when and from which address it was asked, and which address the program is connected
  to, and types the code. The code is never in the address: a link that somebody sends does nothing by itself, however far it
  is followed.
- The program is handed one sign-in, once.

What a machine gets that stands between the two and plays the wall (a name mistyped, a certificate clicked away), and that has
the person's browser open the real wall's page: it may pass on the address the program named, which is its own, and that one is
on the page, which asks the person for a word more. It may name the real wall's: the wall's code is then not the one the
program shows. Or it may begin with a verifier of its own, and has to meet the program's code by chance, one in 25,600,000,000 for
a request: it has to give the program an id before it learns the program's verifier, and has to hand in its own challenge and
address before it learns the wall's id. (Had the wall made the code, such a machine had only to pass it on.) What this does not
hold, as a password does not either: a machine that answers at the wall's very address, with a certificate the person accepted.

What nobody who is not signed in can do with it: keep more on the wall than MOST requests of a few hundred bytes for CODE_FOR
seconds (MOST_OF_ONE from one address, MOST_OF_A_SITE from one IPv6 /48); write more into the activity log than `Seldom` lets
them; find a request without its id, or be handed anything without its verifier, both of 256 random bits; or learn from the
answer which of the two was wrong. What a person who is signed in can: say yes to a request whose id and code they have, with
TRIES wrong codes for each request at the most, each counted as a wrong password is (server.py), and to MOST_ANSWERED of them,
the noes counted with the yeses, in ANSWERED_WITHIN seconds.

What is handed over is decided when it is handed over, and not when the code was typed: the sign-in that said yes has to hold
still at that moment (server.py asks), and what it gives ends no later than that one could have at the most: eight hours from
signing in at the provider, thirty days from typing the password. From then on it is a sign-in of its own, and signing out in the
browser does not end it. So a yes is worth the account for as long, and a browser that somebody left open would give it to whoever
sits down at it: where the password was not typed in the last TYPED_WITHIN seconds, it is typed again to say yes.

Kept in memory alone: a restart forgets every request. The challenge is kept, and the code once it is worked out, and never
the verifier, so what is held here hands nobody a sign-in. Nothing here waits for anything: each of these is done in one piece
on the event loop, so that of two who say yes at once, or of two polls at once, one is first and the other finds it done.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import re
import secrets
import time
from dataclasses import dataclass, field

from .oidc import challenge_of

CODE_FOR = 300.0  # seconds from the beginning in which the code can be typed
HANDED_WITHIN = 60.0  # seconds after that in which the program has to come for what it was given
POLL_EVERY = 3  # seconds a program is asked to leave between two polls
TOO_SOON = 1.0  # seconds since the last poll below which one is refused
TRIES = 5  # wrong codes typed for one request before it is over
MOST = 1000  # requests kept at once, from everybody together
MOST_OF_ONE = 20  # ...and from one address (an IPv6 network, a /64, counts as one, as for wrong passwords)
MOST_OF_A_SITE = 100  # ...and from one IPv6 /48, which is what one home, office or rented server may have: 65,536 of those
TYPED_WITHIN = 600.0  # seconds since a password was typed for the browser's sign-in, after which a yes needs it again
MOST_ANSWERED = 20  # requests one account answers, yes and no together: each writes into the activity log...
ANSWERED_WITHIN = 300.0  # ...in so many seconds
SAID_EVERY = 60.0  # seconds: what anybody can bring about is written into the activity log once in so long for an address...
SAID_IN_ALL = 10  # ...and so many times in it for all of them together (Seldom)

LETTERS = "BCDFGHJKLMNPQRSTVWXZ"  # of a code: no vowels, so that it spells nothing, and no digit to be taken for a letter
_ID = re.compile(r"[A-Za-z0-9_-]{43}")  # what this program makes an id as (secrets.token_urlsafe(32))
CHALLENGE = r"^[A-Za-z0-9_-]{43}$"  # SHA-256, base64url without padding
VERIFIER = r"^[A-Za-z0-9._~-]{43,128}$"  # (RFC 7636 4.1)
LONGEST_WALL = 300  # letters of the address a program says it is connected to
_WALL = re.compile(r"(https?)://(?:[a-z0-9_][a-z0-9._-]*|\[[0-9a-f:]*:[0-9a-f:]*\])(?::([1-9][0-9]{0,4}))?")
_OWN_PORT = {"http": "80", "https": "443"}  # (left out where a browser writes an address)


def _now() -> float:
    return time.monotonic()  # (the clock that only goes forward: one put right neither ends a code nor keeps it)


def _whole(seconds: float) -> int:
    """What is left, in whole seconds, one that has begun counted. (To the thousandth first: a time put forward by 300 s and
    taken from itself comes out a hair above 300 at some, and was said as 301 where the clock had not moved on meanwhile. On
    Windows it moves in steps of 16 ms before Python 3.13.)"""
    return max(0, math.ceil(round(seconds, 3)))


def site_of(counted: str) -> str:
    """The /48 which an IPv6 network is in; an IPv4 address is one by itself. (`counted` as security.Limiter.counted_as gives it.)"""
    return str(ipaddress.ip_network(counted).supernet(new_prefix=48)) if counted.endswith("/64") else counted


def is_an_address(text: str) -> bool:
    """Whether this is an address as a browser writes the one of a page (its origin): scheme, host in small letters, and a port
    where it is not the scheme's own.

    Its shape alone is looked at, and it is used as it came from here on, letter by letter: the code is worked out over it, and
    it is compared and shown so. Nothing here parses it and prints it anew: one Python writes the IPv6 address ::ffff:c000:207
    as ::ffff:192.0.2.7 and another does not, and the two sides had different codes. An address written in some other way than a
    browser's is only another address than the page's, and asked about."""
    found = _WALL.fullmatch(text) if len(text) <= LONGEST_WALL else None
    return found is not None and (found[2] is None or (int(found[2]) <= 65535 and found[2] != _OWN_PORT[found[1]]))


def code_of(verifier: str, key: str, wall: str) -> str:
    """The code of the request `key`, begun with this verifier by a program that is connected to `wall`. Worked out by the program
    in the same way, whoever made it: written down in the guide, and not to be changed."""
    said = hmac.digest(verifier.encode("ascii"), f"qkvm-handoff-1\n{key}\n{wall}".encode("ascii"), hashlib.sha256)
    number, letters = int.from_bytes(said, "big") % len(LETTERS) ** 8, ""
    for _ in range(8):
        number, digit = divmod(number, len(LETTERS))
        letters = LETTERS[digit] + letters
    return f"{letters[:4]}-{letters[4:]}"


def as_typed(text: str) -> str:
    """A code as a person types it, for comparing: in capitals, without blanks and dashes."""
    return re.sub(r"[\s-]", "", text).upper()


@dataclass(frozen=True)
class Yes:
    """Who said yes, and what has to stand still when the program comes for it."""

    session: str  # the sign-in that said it (security.Sessions.key_of: a hash of its cookie)
    user: str  # the account's id
    mark: str  # what the account signed in with (server.auth_mark)
    ends: int  # how often accounts' sign-ins had been ended together by then (security.Sessions.ends)
    address: str  # where that browser was


@dataclass
class Handoff:
    """One request: begun by a program, waiting for a person, and then for the program."""

    id: str
    challenge: str
    wall: str  # the address the program says it is connected to, as it said it
    address: str  # where it was begun from (security.client_ip)
    counted: str  # what it is counted under (security.Limiter.counted_as)
    at: float = field(default_factory=lambda: _now())
    asked: float = field(default_factory=time.time)  # the same, as a date, for the person to see
    code: str = ""  # '' until its program has asked for the first time: worked out from what it says then
    wrong: int = 0  # codes typed for it that were not its own
    yes: Yes | None = None
    yes_at: float = 0.0
    over: tuple[str, str] | None = None  # why it will never be handed over (code, said): told to the program that asks
    polled: float = float("-inf")
    stolen_said: bool = False  # a poll with another verifier was looked at for the activity log: once is enough

    site: str = field(init=False)  # ...and in which network of networks (site_of)

    def __post_init__(self) -> None:
        self.site = site_of(self.counted)

    def runs_out(self) -> float:
        return self.at + CODE_FOR if self.yes is None else self.yes_at + HANDED_WITHIN

    def left(self) -> int:
        return _whole(self.runs_out() - _now())


class Seldom:
    """Entries of one kind in the activity log which anybody can bring about, signed in or not: one in SAID_EVERY seconds for an
    address, and so many in it for all of them together. The rest is counted, and the next entry says how many there were."""

    def __init__(self, in_all: int) -> None:
        self.in_all = in_all
        self._said: dict[str, float] = {}  # when one was last written, by address
        self._unsaid = 0

    def take(self, counted: str) -> dict[str, int] | None:
        """What to write beside this one (`unsaid`: how many before it were not), or None where it is not written either."""
        now = _now()
        self._said = {key: at for key, at in self._said.items() if now - at < SAID_EVERY}
        if counted in self._said or len(self._said) >= self.in_all:
            self._unsaid += 1
            return None
        self._said[counted] = now
        unsaid, self._unsaid = self._unsaid, 0
        return {"unsaid": unsaid} if unsaid else {}


class Handoffs:
    """The requests under way."""

    def __init__(self) -> None:
        self._kept: dict[str, Handoff] = {}
        self.begun = Seldom(SAID_IN_ALL)  # a program began one. (What comes of it says by itself when and from where it was begun.)
        self.turned_away = Seldom(1)  # ...or could not, too many being under way
        self.not_its_own = Seldom(SAID_IN_ALL)  # somebody asked for one with another verifier than it was begun with
        self._answered: dict[str, list[float]] = {}  # when each account said yes or no, the oldest first

    def _prune(self) -> None:
        now = _now()
        self._kept = {key: each for key, each in self._kept.items() if now < each.runs_out()}

    def __len__(self) -> int:
        self._prune()
        return len(self._kept)

    def begin(self, challenge: str, wall: str, address: str, counted: str) -> Handoff | None:
        """A new one. None where too many are kept, of this address, of its site or in all: the oldest do not make room for a new
        one, or anybody could push out everybody's."""
        self._prune()
        made = Handoff(secrets.token_urlsafe(32), challenge, wall, address, counted)
        near = [each.counted for each in self._kept.values() if each.site == made.site]
        if len(self._kept) >= MOST or len(near) >= MOST_OF_A_SITE or near.count(counted) >= MOST_OF_ONE:
            return None
        self._kept[made.id] = made
        return made

    def _found(self, key: str) -> Handoff | None:
        found = self._kept.get(key) if _ID.fullmatch(key) else None
        if found is not None and _now() >= found.runs_out():
            del self._kept[key]
            return None
        return found

    def waiting(self, key: str) -> Handoff | None:
        """The request of this id where it still waits for a person; None for any other: never begun, run out, answered."""
        found = self._found(key)
        return found if found is not None and found.yes is None and found.over is None else None

    def answers_again_in(self, user: str) -> int:
        """Seconds until this account can answer a request again; 0: now. (Whoever is signed in begins as many as they answer. A
        loop of it wrote two entries a turn with no password checked, and pushed out of the activity log what others had done.)"""
        now = _now()
        self._answered = {who: left for who, each in self._answered.items() if (left := [at for at in each if now - at < ANSWERED_WITHIN])}
        said = self._answered.get(user, [])
        return _whole(said[-MOST_ANSWERED] + ANSWERED_WITHIN - now) if len(said) >= MOST_ANSWERED else 0

    def answered(self, user: str) -> None:
        """This account said yes or no to one."""
        self._answered.setdefault(user, []).append(_now())

    @staticmethod
    def is_its_code(one: Handoff, typed: str) -> bool:
        return bool(one.code) and hmac.compare_digest(as_typed(typed).encode("utf-8", "replace"), as_typed(one.code).encode("ascii"))

    @staticmethod
    def say_yes(one: Handoff, yes: Yes) -> None:
        """This person's sign-in is to be handed on. (Asked of one that `waiting` gave in the same breath: it has no yes yet.)"""
        one.yes, one.yes_at = yes, _now()

    def polled_by(self, key: str, verifier: str) -> tuple[Handoff | None, Handoff | None]:
        """(the request, where this is the verifier it was begun with; the request, where it is another's). An id that is not
        known gives neither, and whoever asks is told the same of both. The first time it is the right one, the code is worked out."""
        found = self._found(key)
        if found is None:
            return None, None
        if not hmac.compare_digest(challenge_of(verifier), found.challenge):
            return None, found
        if not found.code:
            found.code = code_of(verifier, found.id, found.wall)
        return found, None

    @staticmethod
    def too_soon(one: Handoff) -> bool:
        """Whether its program asks again sooner than it should. (Counted from the last time that was not: one that asks without
        a pause is let through once in so long, and not never.)"""
        now = _now()
        if now - one.polled < TOO_SOON:
            return True
        one.polled = now
        return False

    def let_go(self, one: Handoff) -> None:
        """It is done with: handed over, or never to be. Its id is not known from here on."""
        self._kept.pop(one.id, None)
