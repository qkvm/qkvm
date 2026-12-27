"""Find KVMs on the networks this computer is on, for the Add KVM dialog.

Only the computer's own private network and the machines of its tailnet are looked at (tailnet.py), never an
address range somebody typed in: this must not turn into a tool for scanning other people.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

from . import amt, tailnet
from .kvm import ANSWERED_WITHIN, MAX_PROBE, KvmError, bounded, certificate_mark, fetch_certificate, listens, other_way, read_json, stopped
from .netbind import lan_ip
from .rfb import greeting
from .vncdevice import vnc_url

log = logging.getLogger("qkvm")

AT_ONCE = 64  # addresses asked at the same time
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
TAILNET = tailnet.SHARED  # Tailscale addresses: only peers are asked, not the whole range


@dataclass(frozen=True)
class Target:
    """One address to ask, and where each make of KVM would answer on it."""

    host: str
    kvmd: str  # GLKVM / PiKVM serve HTTPS
    jetkvm: str  # a JetKVM serves plain HTTP, and HTTPS beside it once its owner turns that on (asked for too)
    name: str = ""  # what the network calls this machine, where that is known


def _own_addresses() -> list[ipaddress.IPv4Address]:
    """This computer's address on its main network (the one its internet traffic leaves by).

    Other interfaces are left alone on purpose: they are often a VPN into somebody else's
    network, or a virtual switch with nothing but this computer's own virtual machines on it.
    """
    try:
        address = ipaddress.IPv4Address(str(lan_ip()))
    except ValueError:
        return []
    usable = address.is_private and not address.is_loopback and not address.is_link_local
    return [address] if usable else []


@dataclass
class Wanted:
    """Every address worth asking, the names of the networks they come from, and why a tailnet that is there was not
    asked (`notes`: a sentence each, for the admin who searched)."""

    targets: list[Target]
    networks: list[str]
    notes: list[str]


async def targets(netbird: tailnet.NetbirdApi | None = None) -> Wanted:
    """Every address worth asking: this computer's own network, and the machines of its tailnet. `netbird`: NetBird's
    management API, where an admin set it up (asked where its client is not on this computer)."""
    hosts: list[str] = []
    names: dict[str, str] = {}
    networks: list[str] = []
    notes: list[str] = []
    for address in await asyncio.to_thread(_own_addresses):
        if address in TAILNET:
            continue
        network = ipaddress.ip_network(f"{address}/24", strict=False)  # at most 254 addresses
        networks.append(str(network))
        hosts += [str(host) for host in network.hosts() if host != address]
    # Both tailnets at once: each is given its few seconds, and one that is not there costs nothing.
    asked = await asyncio.gather(tailnet.tailscale_peers(), tailnet.netbird_peers(netbird), return_exceptions=True)
    for called, peers in zip(("Tailscale", "NetBird"), asked, strict=True):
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
            networks.append(called)
        for peer, name in peers:
            if peer not in hosts:
                hosts.append(peer)
                names[peer] = name
    return Wanted([Target(host, f"https://{host}", f"http://{host}", names.get(host, "")) for host in hosts], networks, notes)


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
        self.unheard = False  # a question ran out of time while this program stood still for most of its wait
        self.none_to_give = ""  # the system had no connection to give for a question: why, by its name
        self.dawdled = False  # a connection was taken, and no answer came in time

    async def get(self, url: str) -> httpx.Response:
        """What is answered at this URL. Raises what `bounded` raises."""
        began, held = time.monotonic(), self._held.so_far()
        request = self._client.build_request("GET", url)
        request.extensions[ANSWERED_WITHIN] = ANSWER_WITHIN
        try:
            # (In all, what a connection and its TLS may take as well: stopped while it is made, one is left half open.)
            reply = await bounded(self._client, request, MAX_PROBE, 2 * CONNECT_WITHIN + ANSWER_WITHIN)
        except (httpx.HTTPError, KvmError) as ex:
            self._failed(url, ex, time.monotonic() - began, self._held.so_far() - held)
            raise
        log.debug("a search asked %s: answered %d", url, reply.status_code)
        return reply

    async def greeted(self, host: str, port: int) -> bool:
        """Whether a VNC server greets whoever connects there."""
        began, held = time.monotonic(), self._held.so_far()
        failed: list[OSError] = []
        if await greeting(host, port, ANSWER_WITHIN, failed=failed.append) is not None:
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


async def scan(netbird: tailnet.NetbirdApi | None = None) -> dict[str, Any]:
    """Look for KVMs. Takes ANSWER_WITHIN for every AT_ONCE addresses that answer nothing: 16 s for a /24. `netbird` as for targets.

    What is not found was asked and did not answer as a KVM does, or it is said. An address that ran out of time while this
    program itself stood still is asked once more; what was not heard out then either, and what this computer had no
    connection to ask, is a sentence in the notes. Which question failed, and why, is in the log at debug, and the addresses
    that took a connection and did not answer in time are in its one line on the search.
    """
    began = time.monotonic()
    wanted = await targets(netbird)
    gate = asyncio.Semaphore(AT_ONCE)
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
                    try:
                        asked = _Asked(client, held)
                        found = await _what_is(asked, target)
                        if asked.unheard:
                            asked = _Asked(client, held)
                            found = await _what_is(asked, target) or found
                    except Exception as ex:  # (one address is no reason for the rest not to be asked: see below)
                        return ex
                    if found is None and asked.none_to_give:
                        not_asked[target.host] = asked.none_to_give
                    elif found is None and asked.unheard:
                        unheard.append(target.host)
                    elif found is None and asked.dawdled:
                        dawdled.append(target.host)
                    return found

            answers = await asyncio.gather(*(ask(target) for target in wanted.targets))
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
    log.info(
        "a search asked %s in %.1f s: %d found%s%s", _addresses(len(answers)), time.monotonic() - began, len(found),
        f"; {_named(dawdled)} took a connection and did not answer in time" if dawdled else "",
        f"; this program stood still for {held.so_far():.1f} s of it" if held.so_far() >= 0.5 else "",
    )  # fmt: skip
    return {"found": once(found), "scanned": len(wanted.targets), "networks": wanted.networks, "notes": wanted.notes}


def _addresses(count: int) -> str:
    return f"{count} address{'' if count == 1 else 'es'}"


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
