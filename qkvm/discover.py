"""Find KVMs on the networks this computer is on, for the Add KVM dialog.

Left to itself, a search asks the computer's main network (networks.main_of: never a VPN's) and the machines of its tailnet
(tailnet.py). Since 0.6.1 an admin may choose others for it: the further networks this computer is on, and one that is typed
(networks.py).

Until then no address range somebody typed in was ever looked at, so that this could not turn into a tool for scanning
other people. It still must not, and what holds that now is:

- Only an admin can ask for a search, and an admin may point a tile at any address as it is: each address is asked the
  same few questions, by nobody signed in, that adding it by hand asks.
- Only private addresses (RFC 1918, and the shared space a tailnet is in): nobody's machine on the internet can be asked.
- It is bounded: networks.MOST addresses in one search, one search at a time.
- The answer names KVMs, servers' controllers, PCs with Intel AMT and VNC servers, and nothing else: not which addresses
  answered as something else, nor which are silent.
- A search beyond the computer's own network and its tailnets is written down: who, which networks, how much was found.
- No choice is kept: the next search asks the computer's own network and its tailnets again, unless told otherwise.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from . import amt, networks, tailnet
from .kvm import ANSWERED_WITHIN, MAX_PROBE, KvmError, bounded, certificate_mark, fetch_certificate, listens, other_way, read_json, stopped
from .netbind import lan_ip
from .rfb import greeting
from .vncdevice import vnc_url

log = logging.getLogger("qkvm")

AT_ONCE = 64  # addresses asked at the same time
# Seconds between one address and the next being begun. Begun in one moment, those asked at once also run out of time in one
# moment, round after round, and this program does nothing else until it is through with them all: the video that others watch
# through it stood still as often. Apart, they stay so for the whole search, which takes AT_ONCE times this longer.
APART = 0.01
ANSWER_WITHIN = 4.0  # seconds an address has to answer in full, once it has the connection; a search must not hang on one that dawdles
# Seconds an address has to take a connection. The system sends a first packet that got lost again after a second: at 0.7 s, as
# this was until 0.4.2, one lost packet hid a KVM, and so did this program standing still for as long. No search takes longer
# for it: an address nobody is at is waited for longer still (ANSWER_WITHIN), by the question whether a VNC server is there.
CONNECT_WITHIN = 3.0
# A question that ran out of time was heard out only if this program ran for so many seconds of its wait (_HeldUp): else the
# silence may be this computer's own, not the address's, and the address is asked once more.
LISTENED = 1.5
LOOK_EVERY = 0.1  # seconds between two looks at whether this program stood still
# How late a look must come to count as that, and it then counts whole. Windows ends every sleep some milliseconds late, which
# Python's clock shows there from 3.13 on: counted, they made 0.3 s of standing still in 4 s of a computer with nothing to do.
STOOD_STILL_FROM = 0.05
MOST_SAID = 10  # addresses a line of the log or a note names; of the others, how many
# What the system says where it has no connection to give: files, buffers, memory or ports of its own used up. Nothing was asked.
NONE_TO_GIVE = {
    number for number, name in errno.errorcode.items()
    if name in ("EMFILE", "ENFILE", "ENOBUFS", "ENOMEM", "EADDRNOTAVAIL", "WSAEMFILE", "WSAENOBUFS", "WSAEADDRNOTAVAIL")
}  # fmt: skip
AMT_PORTS = amt.PORTS  # where a PC with Intel AMT would answer on an address: (scheme, port), the preferred way first
VNC_PORTS = (5900, 5901)  # where a VNC server listens as a rule: the first display, and the second
TAILNETS = {"tailscale": "Tailscale", "netbird": "NetBird"}  # each by the word a search is given for it, and by its name


@dataclass(frozen=True)
class Target:
    """One address to ask, and where each make of KVM would answer on it."""

    host: str
    kvmd: str  # GLKVM / PiKVM serve HTTPS
    jetkvm: str  # a JetKVM serves plain HTTP, and HTTPS beside it once its owner turns that on (asked for too)
    name: str = ""  # what the network calls this machine, where that is known
    network: str = field(default="", compare=False)  # which of a search's networks it is of, for how far that has come


@dataclass(frozen=True)
class Choice:
    """What an admin chose for a search: the networks (networks.chosen), and which tailnets (words of TAILNETS)."""

    networks: tuple[ipaddress.IPv4Network, ...] = ()
    tailnets: frozenset[str] = frozenset()


class Search:
    """One search under way: how far it has come, and the way to stop it with what it has found."""

    def __init__(self) -> None:
        self.began = time.monotonic()
        self.of = 0  # addresses it asks, once they are known
        self.begun = 0  # ...those that were sent anything
        self.asked = 0  # ...and those it is done with
        self.found = 0  # ...of which so many are a KVM's (one that answers at two addresses counts twice here)
        self.network = ""  # where the address is that was asked last
        self.stopped = ""  # why it was stopped, where it was
        self._said = ""  # ...as whoever asked for it is told, where that is more than that it was
        self._tasks: Sequence[asyncio.Task[Any]] = ()

    def under_way(self, tasks: Sequence[asyncio.Task[Any]]) -> None:
        self._tasks, self.of = tasks, len(tasks)
        if self.stopped:  # (while the tailnets were still asked for their machines)
            self.stop(self.stopped)

    def note(self, done: int, of: int) -> str:
        """That it was stopped, for whoever asked for it. (After those it is done with: up to AT_ONCE more had been asked, and
        had not answered yet.)"""
        return f"The search was stopped{f' after {done:,} of its {_addresses(of)}' if done else ''}{f': {self._said}' if self._said else ''}."

    def stop(self, why: str, said: str = "") -> bool:
        """No further address is asked, and those being asked are let go of. What was found is the search's answer. (One that
        is done with every address is not stopped any more: it has its answer.) Whether it was this that stopped it."""
        if self._tasks and all(task.done() for task in self._tasks):
            return False
        first = not self.stopped
        if first:
            self.stopped, self._said = why, said
        for task in self._tasks:  # (told once more where it was stopped already: one may not have noticed)
            task.cancel()
        return first


def _towards_the_internet() -> ipaddress.IPv4Address | None:
    """This computer's address on its way to the internet, whatever kind of interface it is at (nothing is sent for it)."""
    try:
        return ipaddress.IPv4Address(str(lan_ip()))
    except ValueError:
        return None


@dataclass
class Wanted:
    """Every address worth asking, the names of the networks they come from, and why a tailnet that is there was not
    asked (`notes`: a sentence each, for the admin who searched)."""

    targets: list[Target]
    networks: list[str]
    notes: list[str]


async def own_networks() -> tuple[list[networks.Network], frozenset[ipaddress.IPv4Address], str | None]:
    """The networks this computer is on, for an admin to choose from, its own addresses, and why none of the first is ticked,
    where none is. Nothing is sent."""
    towards, there = await asyncio.gather(asyncio.to_thread(_towards_the_internet), asyncio.to_thread(networks.interfaces))
    own = frozenset(one.address for one in there) | ({towards} if towards is not None else set())
    return networks.own_networks(towards, there), own, networks.left_out(towards, there)


async def tailnets_there(netbird: bool) -> list[str]:
    """Which tailnets there are to ask for their machines, by the words of TAILNETS: Tailscale's command or its local API's
    socket, NetBird's command or (`netbird`) its management API as an admin set it up. Nobody is asked anything for it."""

    def look() -> list[str]:
        tailscale = tailnet.tailscale_command() is not None or tailnet.local_api_socket() is not None
        return [word for word, there in (("tailscale", tailscale), ("netbird", netbird or tailnet.netbird_command() is not None)) if there]

    return await asyncio.to_thread(look)


async def _nobody() -> list[tuple[str, str]]:
    """In place of a tailnet that was not chosen."""
    return []


async def targets(netbird: tailnet.NetbirdApi | None = None, choice: Choice | None = None) -> Wanted:
    """Every address worth asking: this computer's main network, and the machines of its tailnet; or what was chosen for this
    search. `netbird`: NetBird's management API, where an admin set it up (asked where its client is not on this computer)."""
    hosts: list[str] = []
    of: dict[str, str] = {}
    names: dict[str, str] = {}
    said: list[str] = []
    notes: list[str] = []
    listed, own, left_out = await own_networks()
    if choice is None and left_out is not None:
        notes.append(left_out)
    for network in choice.networks if choice is not None else [one.network for one in listed if one.main]:
        said.append(str(network))
        for host in networks.asked_of(network, own):
            hosts.append(host)
            of[host] = str(network)
    # Both tailnets at once: each is given its few seconds, and one that is not there costs nothing.
    asked = await asyncio.gather(
        tailnet.tailscale_peers() if choice is None or "tailscale" in choice.tailnets else _nobody(),
        tailnet.netbird_peers(netbird) if choice is None or "netbird" in choice.tailnets else _nobody(),
        return_exceptions=True,
    )
    for called, peers in zip(TAILNETS.values(), asked, strict=True):
        if isinstance(peers, tailnet.Unasked):
            notes.append(str(peers))
            continue
        if not isinstance(peers, (list, Exception)):
            raise peers  # (the search being stopped: not an error of the search)
        if isinstance(peers, Exception):
            # An error of the program's own is no reason for the search not to be made: said by its kind (its words may hold
            # what a tailnet sent), with the whole of it in the log.
            log.error("%s could not be asked for the machines of its tailnet", called, exc_info=peers)
            notes.append(f"{called} could not be asked: {_own_error(peers)}")
            continue
        if peers:
            said.append(called)
        for peer, name in peers:
            if peer not in of:
                hosts.append(peer)
                of[peer], names[peer] = called, name
    return Wanted([Target(host, f"https://{host}", f"http://{host}", names.get(host, ""), of[host]) for host in hosts], said, notes)


class _HeldUp:
    """For how long this program has stood still, in all, since a search began: its event loop held by other work of its own (a
    large garbage collection), or the whole of it by a computer with no time for it. Seen by a task that sleeps for a moment,
    again and again, and looks how much longer that took. An answer that came meanwhile is lost with the wait it was in: the
    wait is over at the same moment the answer is first looked at."""

    def __init__(self) -> None:
        self._before, self._looked = 0.0, time.monotonic()

    def so_far(self) -> float:
        """With what the task has not come to see yet: a question that ran out of time is told of it at the same moment."""
        late = time.monotonic() - self._looked - LOOK_EVERY
        return self._before + (late if late >= STOOD_STILL_FROM else 0.0)

    async def watch(self) -> None:
        while True:
            await asyncio.sleep(LOOK_EVERY)
            self._before, self._looked = self.so_far(), time.monotonic()


class _Asked:
    """The questions put to one address, and how each that got no answer failed: in the log (at debug, a line each), and for
    the search, which must not take an address this computer could not hear, or could not ask, for one nobody is at."""

    def __init__(self, client: httpx.AsyncClient, held: _HeldUp) -> None:
        self._client, self._held = client, held
        self._ports: dict[int, asyncio.Task[OSError | None]] = {}  # a bare connection to each port that is asked, and how it failed
        self.unheard = False  # a question ran out of time while this program stood still for most of its wait
        self.none_to_give = ""  # the system had no connection to give for a question: why, by its name
        self.dawdled = False  # a connection was taken, and no answer came in time

    async def get(self, url: str) -> httpx.Response:
        """What is answered at this URL. Raises what `bounded` raises."""
        began, held = time.monotonic(), self._held.so_far()
        request = self._client.build_request("GET", url)
        request.extensions[ANSWERED_WITHIN] = ANSWER_WITHIN
        try:
            await self._somebody_there(request.url)
            # (In all, what a connection and its TLS may take as well: stopped while it is made, one is left half open.)
            reply = await bounded(self._client, request, MAX_PROBE, 2 * CONNECT_WITHIN + ANSWER_WITHIN)
        except (httpx.HTTPError, KvmError) as ex:
            self._failed(url, ex, time.monotonic() - began, self._held.so_far() - held)
            raise
        log.debug("a search asked %s: answered %d", url, reply.status_code)
        return reply

    async def _somebody_there(self, url: httpx.URL) -> None:
        """Returns where a connection is taken at the port of this URL, tried once for all the questions to it, and raises what the
        HTTP library does where none is. Most addresses of a network answer nothing: six connections of the library's to each, none
        of them ever made, were most of a search's work, and left so much garbage that collecting it held everything else up."""
        port = url.port or (443 if url.scheme == "https" else 80)
        if port not in self._ports:
            self._ports[port] = asyncio.create_task(self._connected(url.host, port))
        failed = await self._ports[port]
        if isinstance(failed, TimeoutError):
            raise httpx.ConnectTimeout("no connection in time")
        if failed is not None:
            raise httpx.ConnectError("no connection") from failed

    @staticmethod
    async def _connected(host: str, port: int) -> OSError | None:
        """Makes a connection and lets go of it: None, or the error where there was none (a TimeoutError: not in time)."""
        try:
            async with asyncio.timeout(CONNECT_WITHIN):
                _, writer = await asyncio.open_connection(host, port)
        except OSError as ex:
            # (Without its traceback, which leads by way of the time limit back to the task this is the result of: a ring, as below.)
            return ex.with_traceback(None)
        writer.transport.abort()
        return None

    async def greeted(self, host: str, port: int) -> bool:
        """Whether a VNC server greets whoever connects there."""
        began, held = time.monotonic(), self._held.so_far()
        failed: list[OSError] = []
        # (Without its traceback, which leads back to this list: kept, each was a ring that only the garbage collector undoes.)
        if await greeting(host, port, ANSWER_WITHIN, failed=lambda ex: failed.append(ex.with_traceback(None))) is not None:
            return True
        waited, stood_still = time.monotonic() - began, self._held.so_far() - held
        if why := self._none_given(failed[0] if failed else None):
            log.debug("a search asked for a VNC server at %s, port %d: %s", host, port, why)
        # (Out of time, not refused: a moment less, as a loop's clock may be a tick ahead.)
        self.unheard |= waited > ANSWER_WITHIN - 0.1 and waited - stood_still < LISTENED
        return False

    def _none_given(self, error: OSError | None) -> str:
        """Why the system had no connection to give for a question, in words, and kept for the search; "" where that is not it."""
        if error is None or error.errno not in NONE_TO_GIVE:
            return ""
        self.none_to_give = errno.errorcode[error.errno]
        return f"this computer had no connection to give ({self.none_to_give})"

    def _failed(self, url: str, ex: httpx.HTTPError | KvmError, waited: float, stood_still: float) -> None:
        out_of_time = isinstance(ex, httpx.TimeoutException) or (isinstance(ex, KvmError) and ex.code == "timeout")
        cause = _system_error(ex)
        if out_of_time and isinstance(ex, (httpx.ConnectTimeout, httpx.PoolTimeout)):
            why = "no connection in time"
        elif out_of_time:
            why = "a connection, and no answer in time"
            self.dawdled = True
        elif none := self._none_given(cause):
            why = none
        elif isinstance(ex, httpx.ConnectError):
            why = f"no connection ({type(cause or ex).__name__})"
        else:
            why = f"no answer to be read ({type(ex).__name__})"
        self.unheard |= out_of_time and waited - stood_still < LISTENED
        log.debug(
            "a search asked %s: %s, after %.1f s%s", url, why, waited,
            f", of which this program stood still for {stood_still:.1f} s" if stood_still >= LOOK_EVERY else "",
        )  # fmt: skip


def _system_error(ex: BaseException) -> OSError | None:
    """The system's own error behind one of the HTTP library's, where there is one (the library says "all connection attempts
    failed" for every one of them)."""
    found, cause = None, ex.__cause__ or ex.__context__
    while cause is not None:
        if isinstance(cause, OSError) and cause.errno is not None:
            found = cause
        cause = cause.__cause__ or cause.__context__
    return found


async def _what_is(asked: _Asked, target: Target) -> dict[str, Any] | None:
    """Ask one address whether it is a KVM this program can talk to. No login is attempted."""

    async def kvmd() -> dict[str, Any] | None:
        try:
            reply = await asked.get(f"{target.kvmd}/api/auth/check")
            body = read_json(reply) if reply.status_code in (200, 401, 403) else None
        except (httpx.HTTPError, ValueError, KvmError):
            return None
        # kvmd answers in its own shape, logged in or not: {"ok": ..., "result": {...}}.
        if isinstance(body, dict) and "ok" in body and isinstance(body.get("result"), dict):
            try:
                mark = certificate_mark(await fetch_certificate(target.kvmd))  # its own, whichever address it was asked at
            except (KvmError, ValueError):
                mark = None
            return {"address": target.host, "kind": "kvmd", "url": target.kvmd, "name": target.name, "mark": mark}
        return None

    async def jetkvm() -> dict[str, Any] | None:
        async def says_so(address: str | None) -> bool:
            if address is None:
                return False
            try:
                reply = await asked.get(f"{address}/device/status")
                body = read_json(reply) if reply.status_code == 200 else None
            except (httpx.HTTPError, ValueError, KvmError):
                return False
            return isinstance(body, dict) and "isSetup" in body

        # Asked both ways at once. With its HTTPS mode on it answers both, and HTTPS is then its address.
        secure = other_way(target.jetkvm) if target.jetkvm.startswith("http://") else None
        plain, over_https = await asyncio.gather(says_so(target.jetkvm), says_so(secure))
        if not (plain or over_https):
            return None
        return {"address": target.host, "kind": "jetkvm", "url": secure if over_https else target.jetkvm, "name": target.name}

    async def redfish() -> dict[str, Any] | None:
        try:
            reply = await asked.get(f"{target.kvmd}/redfish/v1/")
            body = read_json(reply) if reply.status_code == 200 else None
        except (httpx.HTTPError, ValueError, KvmError):
            return None
        # A server's management controller shows the root of its Redfish service to anyone.
        if isinstance(body, dict) and "RedfishVersion" in body:
            return {"address": target.host, "kind": "redfish", "url": target.kvmd, "name": target.name}
        return None

    async def intel_amt() -> dict[str, Any] | None:
        # A PC with Intel AMT answers on ports of its own, and says what it is to anybody: asked both ways at
        # once, and taken over TLS where it answers that way. Listed at its plain address only where nothing
        # listens on its TLS port (as amt.detect decides it): where something there is slow (a scan waits a few
        # seconds), or fails the TLS handshake, it is listed at its TLS address, and adding it says what
        # is wrong there; the plain way is the person's to type. Where something that is no engine answers
        # there, it is not listed at all: offered at either address, the password would go to one of two things.
        host = f"[{target.host}]" if ":" in target.host else target.host
        candidates = [f"{scheme}://{host}:{port}" for scheme, port in AMT_PORTS]
        answers = dict(zip(candidates, await asyncio.gather(*(amt.what_answers(asked.get, candidate) for candidate in candidates)), strict=True))
        secure = next((candidate for candidate in candidates if candidate.startswith("https://")), None)
        found = next((candidate for candidate, answered in answers.items() if answered == "amt"), None)
        if found is None:
            return None
        if found.startswith("http://") and secure is not None:
            if answers[secure] == "other":
                return None
            # (Asked with a bare connection, which tells a refusal from a TLS handshake that failed.)
            if await listens(secure):
                found = secure
        return {"address": target.host, "kind": "amt", "url": found, "name": target.name}

    async def vnc() -> dict[str, Any] | None:
        """A VNC server greets whoever connects with its protocol version before a byte is sent to it: that is the whole question.
        Asked on both ports at once: one after the other, a silent address (most of a network's) took twice the time, and a
        search of a /24 longer than the page waited for it. Where both greet, or the first has, the first is it."""
        asking = [asyncio.create_task(asked.greeted(target.host, port)) for port in VNC_PORTS]
        try:
            for port, greets in zip(VNC_PORTS, asking, strict=True):
                if await greets:
                    return {"address": target.host, "kind": "vnc", "url": vnc_url(f"{target.host}:{port}"), "name": target.name}
            return None
        finally:
            await stopped(asking)

    first, second, third, fourth, fifth = await asyncio.gather(kvmd(), jetkvm(), redfish(), intel_amt(), vnc())
    return first or second or third or fourth or fifth


async def scan(netbird: tailnet.NetbirdApi | None = None, choice: Choice | None = None, search: Search | None = None) -> dict[str, Any]:
    """Look for KVMs. Takes ANSWER_WITHIN for every AT_ONCE addresses that answer nothing: 16 s for a /24. `netbird` as for targets.

    What is not found was asked and did not answer as a KVM does, or it is said. An address that ran out of time while this
    program itself stood still is asked once more; what was not heard out then either, and what this computer had no
    connection to ask, is a sentence in the notes. Which question failed, and why, is in the log at debug, and the addresses
    that took a connection and did not answer in time are in its one line on the search.

    `choice`: what to look through, in place of this computer's own network and its tailnets. `search`: how far it has come,
    for whoever waits for it, and the way to stop it; one that was stopped answers with what it had found.
    """
    began = time.monotonic()
    search = search or Search()
    wanted = await (targets(netbird) if choice is None else targets(netbird, choice))
    gate, in_turn = asyncio.Semaphore(AT_ONCE), asyncio.Lock()
    held = _HeldUp()
    unheard: list[str] = []
    not_asked: dict[str, str] = {}
    dawdled: list[str] = []
    # Nothing secret is sent and the answer only says "there is a KVM here", so certificates are not checked. As many
    # connections as the addresses asked at once need (six each): held to the library's hundred, the questions past them
    # waited for one while silent addresses had them all, and were given up unasked after two seconds, a KVM's among them.
    waits = httpx.Timeout(2.0, connect=CONNECT_WITHIN, pool=None)
    limits = httpx.Limits(max_connections=None, max_keepalive_connections=20)
    watching = asyncio.create_task(held.watch())
    try:
        async with httpx.AsyncClient(verify=False, timeout=waits, limits=limits, follow_redirects=False, trust_env=False) as client:

            async def ask(target: Target) -> dict[str, Any] | Exception | None:
                async with gate:
                    async with in_turn:
                        await asyncio.sleep(APART)
                    search.network = target.network
                    search.begun += 1
                    try:
                        asked = _Asked(client, held)
                        found = await _what_is(asked, target)
                        if asked.unheard:
                            asked = _Asked(client, held)
                            found = await _what_is(asked, target) or found
                    except Exception as ex:  # (one address is no reason for the rest not to be asked: see below)
                        search.asked += 1
                        return ex
                    search.asked += 1
                    search.found += found is not None
                    if found is None and asked.none_to_give:
                        not_asked[target.host] = asked.none_to_give
                    elif found is None and asked.unheard:
                        unheard.append(target.host)
                    elif found is None and asked.dawdled:
                        dawdled.append(target.host)
                    return found

            asking = [asyncio.create_task(ask(target)) for target in wanted.targets]
            search.under_way(asking)
            try:
                # (One that was let go of as the search was stopped answers with that, and is none of the answers.)
                answers = [answer for answer in await asyncio.gather(*asking, return_exceptions=True) if not isinstance(answer, asyncio.CancelledError)]
            finally:
                await stopped(asking)
    finally:
        await stopped([watching])
    failed = [answer for answer in answers if isinstance(answer, Exception)]
    if failed:
        # Said once for the search, not once for each of 254 addresses: the first in the log, how many in the search's notes.
        log.error("%d of the %d addresses of a search could not be asked whether they are a KVM", len(failed), len(answers), exc_info=failed[0])
        wanted.notes.append(f"{_addresses(len(failed))} could not be asked: {_own_error(failed[0])}")
    if not_asked:
        reasons = ", ".join(sorted(set(not_asked.values())))
        wanted.notes.append(f"{_addresses(len(not_asked))} could not be asked: the computer qKVM runs on had no connection to give just now ({reasons}). Search again in a moment.")
    if unheard:
        wanted.notes.append(f"{_addresses(len(unheard))} could not be heard: the computer qKVM runs on was too busy while {'it was' if len(unheard) == 1 else 'they were'} asked, twice ({_named(unheard)}). Search again.")
    found = [answer for answer in answers if isinstance(answer, dict)]
    if search.stopped:
        wanted.notes.append(search.note(len(answers), len(wanted.targets)))
    log.info(
        "a search asked %s%s in %.1f s: %d found%s%s", _addresses(search.begun), f" of {len(wanted.targets)}, and was stopped," if search.stopped else "",
        time.monotonic() - began, len(found),
        f"; {_named(dawdled)} took a connection and did not answer in time" if dawdled else "",
        f"; this program stood still for {held.so_far():.1f} s of it" if held.so_far() >= 0.5 else "",
    )  # fmt: skip
    said = {"found": once(found), "scanned": len(answers), "networks": wanted.networks, "notes": wanted.notes}
    return {**said, "stopped": True} if search.stopped else said


def _addresses(count: int) -> str:
    return f"{count:,} address{'' if count == 1 else 'es'}"


def _named(hosts: list[str]) -> str:
    """The addresses by name, the first MOST_SAID of them, and how many more."""
    more = len(hosts) - MOST_SAID
    return ", ".join(hosts[:MOST_SAID]) + (f" and {more} more" if more > 0 else "")


def _own_error(ex: Exception) -> str:
    """An error of the program's own, as a search says it: by its kind alone, and where the rest of it is."""
    return f"an error of qKVM's own ({type(ex).__name__}); qkvm.log has it"


def once(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What was found, with a KVM that answered at two addresses listed once.

    Under the first address it answered at: the network is asked before the VPN, so that is the nearer
    one. The others are kept as "also", for somebody who would rather use one of those.
    """
    listed: list[dict[str, Any]] = []
    by_mark: dict[str, dict[str, Any]] = {}
    for entry in found:
        entry.setdefault("mark", None)
        entry["also"] = []
        first = by_mark.get(entry["mark"]) if entry["mark"] else None
        if first is not None:
            first["also"].append({"address": entry["address"], "url": entry["url"], "name": entry["name"]})
            first["name"] = first["name"] or entry["name"]
            continue
        if entry["mark"]:
            by_mark[entry["mark"]] = entry
        listed.append(entry)
    return listed
