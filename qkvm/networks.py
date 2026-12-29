"""The networks "Find KVMs" may look through: those this computer is on, and one an admin types (0.6.1; discover.py).

What the system says of its own interfaces is read, and nothing is sent: on Windows by GetIpAddrTable, GetIpForwardTable,
GetIfTable2 and GetIfStackTable, on Linux and macOS by getifaddrs, with what Linux says under /sys/class/net and in
/proc/net/route (ctypes: the standard library).

The main network is one of an adapter with hardware behind it that leads to the internet (`main_of`). It is ticked unless
somebody unticks it, and a search without a choice asks it. Never a VPN's, a tailnet's or a virtual switch's, though all
traffic may leave by it: those are often somebody else's network. They are listed, to be ticked. There are two exceptions
(`for_card`), both where no real adapter has an address: a switch of Hyper-V's that has taken the card over, and what leads out
of a container of LXC's.

What may be looked through at all (`chosen`): networks of private IPv4 addresses (RFC 1918) and of the shared space
100.64.0.0/10, MOST addresses in one search, and in them neither this computer's own addresses nor one the wall never
sends to (egress.py: a cloud's metadata service sits in the shared space). Nothing public, no loopback, no link-local.
"""

from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import logging
import os
import re
import sys
import uuid
from collections.abc import Collection, Iterable, Iterator
from ctypes import wintypes as w
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import egress
from .kvm import plain
from .netbind import TAILSCALE_NET

if sys.platform == "win32":
    import winreg

log = logging.getLogger("qkvm")

MOST = 1024  # addresses of networks one search asks at the most (a tailnet's machines are a list of their own: tailnet.MOST_PEERS)
AROUND = 24  # the part of a network taken where it is larger than a search may be: the 254 addresses around this computer's own
MOST_TYPED = 32  # networks one search is given at the most
MOST_LISTED = 32  # interfaces' networks listed at the most (a computer with many containers has one for each)
SPACES = tuple(space for space in egress.PRIVATE if isinstance(space, ipaddress.IPv4Network))  # RFC 1918, and 100.64.0.0/10
ADAPTERS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"  # where Windows keeps each adapter's driver
ROOT = Path("/")  # (a stand-in for a whole system in the tests)
SYS_NET = Path("/sys/class/net")
ROUTES = Path("/proc/net/route")
CARRIES = ("", "bridge", "bond", "vlan")  # what Linux may call an interface that is the card's it stands on (never "vxlan": a tunnel)
_WRITTEN = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}")


@dataclass(frozen=True)
class Interface:
    """One IPv4 address of this computer, and what the system says of the interface it is on."""

    address: ipaddress.IPv4Address
    prefix: int
    name: str = ""  # what the system calls the interface: "Ethernet", "vEthernet (Default Switch)", "eth0"
    virtual: bool = False  # the system says that no hardware is behind it (a virtual switch, a VPN)
    about: str = ""  # ...and what it says it is, where it says so: "Hyper-V Virtual Ethernet Adapter", "bridge"
    loopback: bool = False  # this computer itself, whatever range the address is of
    for_card: bool = False  # virtual, and in the place of this computer's card all the same (a switch of Hyper-V's; LXC's way out)
    way_out: int | None = None  # the system's cost of its default route by this interface (the less, the sooner taken); None: it has none


@dataclass(frozen=True)
class Network:
    """One network a search may look through, as the page lists it."""

    network: ipaddress.IPv4Network
    address: ipaddress.IPv4Address  # this computer's own there
    name: str = ""
    virtual: bool = False
    about: str = ""
    main: bool = False  # ticked unless somebody unticks it (main_of)
    part_of: ipaddress.IPv4Network | None = None  # the whole network, where only the part around this computer is listed
    guessed: bool = False  # the system says this computer's address alone, and not how large the network is (a VPN's /32)


# --- what the system says of its interfaces ------------------------------------------------------------------------------


# (The system's structures, made once: Python keeps the types of pointers to them and of arrays of them for good. Made anew at
# every look they were up to 15 KB each time.)
class _Row(ctypes.Structure):  # MIB_IPADDRROW
    _fields_ = [("address", ctypes.c_ubyte * 4), ("index", w.DWORD), ("mask", ctypes.c_ubyte * 4), ("broadcast", w.DWORD), ("reassembly", w.DWORD), ("unused", w.USHORT), ("kind", w.USHORT)]


class _Way(ctypes.Structure):  # MIB_IPFORWARDROW
    _fields_ = [("to", w.DWORD), ("mask", w.DWORD), ("policy", w.DWORD), ("next", w.DWORD), ("index", w.DWORD), ("other", w.DWORD * 4), ("cost", w.DWORD), ("costs", w.DWORD * 4)]


class _Stands(ctypes.Structure):  # MIB_IFSTACK_ROW
    _fields_ = [("upper", w.ULONG), ("lower", w.ULONG)]


class _Said(ctypes.Structure):  # MIB_IF_ROW2
    _fields_ = [
        ("luid", ctypes.c_uint64), ("index", w.ULONG), ("guid", ctypes.c_ubyte * 16), ("alias", w.WCHAR * 257), ("description", w.WCHAR * 257),
        ("physical_length", w.ULONG), ("physical", ctypes.c_ubyte * 32), ("permanent", ctypes.c_ubyte * 32), ("mtu", w.ULONG), ("type", w.ULONG),
        ("tunnel", ctypes.c_int), ("media", ctypes.c_int), ("medium", ctypes.c_int), ("access", ctypes.c_int), ("direction", ctypes.c_int),
        ("flags", ctypes.c_ubyte), ("oper", ctypes.c_int), ("admin", ctypes.c_int), ("connected", ctypes.c_int), ("network", ctypes.c_ubyte * 16),
        ("connection", ctypes.c_int), ("counts", ctypes.c_uint64 * 20),
    ]  # fmt: skip


class _Name(ctypes.Structure):  # sockaddr_in: its family is told by the two bytes before the port, which differ on macOS
    _fields_ = [("family", ctypes.c_ubyte * 2), ("port", ctypes.c_ubyte * 2), ("address", ctypes.c_ubyte * 4)]


class _Entry(ctypes.Structure):  # struct ifaddrs
    pass


_Entry._fields_ = [
    ("next", ctypes.POINTER(_Entry)), ("name", ctypes.c_char_p), ("flags", ctypes.c_uint),
    ("address", ctypes.POINTER(_Name)), ("mask", ctypes.POINTER(_Name)), ("other", ctypes.c_void_p), ("data", ctypes.c_void_p),
]  # fmt: skip


def interfaces() -> list[Interface]:
    """Every IPv4 address of this computer's interfaces that are up. Empty where the system does not say (it is in the log)."""
    try:
        return list(_windows() if sys.platform == "win32" else _posix())
    except (OSError, AttributeError, ValueError) as ex:
        log.warning("the system did not say which networks this computer is on: %s", ex)
        return []


def _windows() -> Iterator[Interface]:
    if sys.platform != "win32":  # (for the type checker, which looks at this as the platform it runs on)
        return
    helper: Any = ctypes.WinDLL("iphlpapi")
    ways: dict[int, int] = {}
    for way in _rows(helper.GetIpForwardTable, _Way):
        if way.to == 0 and way.mask == 0:
            ways[way.index] = min(way.cost, ways.get(way.index, way.cost))
    with _given(helper, helper.GetIfTable2, _Said) as entries:
        up = {entry.index: entry for entry in entries if entry.oper == 1}
        cards = {mac for entry in up.values() if entry.flags & 1 for mac in _macs(entry)}  # InterfaceAndOperStatusFlags.HardwareInterface
        # (A switch of Hyper-V's that is joined to a card has this computer's address, and as a rule the card's own hardware
        # address: the card itself is left with no address.)
        real = {entry.index for entry in up.values() if entry.flags & 1 or not cards.isdisjoint(_macs(entry)[:1])}
        there = [(ipaddress.IPv4Address(bytes(row.address)), row, up[row.index]) for row in _rows(helper.GetIpAddrTable, _Row) if row.index in up]
        taken_over = any(entry.flags & 1 for entry in up.values()) and not any(found.index in real and not address.is_loopback and not address.is_link_local for address, _, found in there)
        in_place = {index for index in _on_a_switch(helper, up.values()) if index in ways} if taken_over else set()
        for address, row, found in there:
            virtual = found.index not in real
            loopback = found.type == 24  # IF_TYPE_SOFTWARE_LOOPBACK
            prefix = _prefix(ipaddress.IPv4Address(bytes(row.mask)))
            yield _made(address.packed, prefix, found.alias, virtual, found.description if virtual else "", loopback, ways.get(row.index), found.index in in_place)


def _macs(entry: _Said) -> list[bytes]:
    """The hardware address an interface has now, and the one it was made with (a Wi-Fi card may show each network another):
    those that Windows knows."""
    return [mac for mac in (bytes(entry.physical[: entry.physical_length]), bytes(entry.permanent[: entry.physical_length])) if any(mac)]


def _on_a_switch(helper: Any, entries: Iterable[_Said]) -> set[int]:
    """The interfaces that stand on a switch of Hyper-V's, through whatever lies between (a filter or two, as a rule). The
    adapter with the address says itself neither what it is nor whose."""
    try:
        switches = _switches()
        found = {entry.index for entry in entries if uuid.UUID(bytes_le=bytes(entry.guid)) in switches}
        with _given(helper, helper.GetIfStackTable, _Stands) as rows:
            stands = [(row.upper, row.lower) for row in rows]
        while more := {upper for upper, lower in stands if lower in found} - found:
            found |= more
        return found
    except OSError as ex:
        log.warning("Windows did not say which adapters are a switch's of Hyper-V's: %s", ex)
        return set()


def _switches() -> set[uuid.UUID]:
    """Hyper-V's switches, each by the id Windows gives an adapter. Told by their driver: a name is anybody's to give."""
    switches: set[uuid.UUID] = set()
    if sys.platform == "win32":
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, ADAPTERS) as adapters:
            for at in range(winreg.QueryInfoKey(adapters)[0]):
                try:
                    with winreg.OpenKey(adapters, winreg.EnumKey(adapters, at)) as one:
                        if str(winreg.QueryValueEx(one, "ComponentId")[0]).lower() in ("vms_vsmp", "vms_mp"):
                            switches.add(uuid.UUID(str(winreg.QueryValueEx(one, "NetCfgInstanceId")[0])))
                except (OSError, ValueError):  # (no adapter, or one that says neither)
                    continue
    return switches


@contextlib.contextmanager
def _given(helper: Any, call: Any, row: Any) -> Iterator[Any]:
    """The rows of one of Windows' newer tables, there until this is left: how many, and then, where the first may stand, the rows."""
    table = ctypes.c_void_p()
    helper.FreeMibTable.argtypes, helper.FreeMibTable.restype = [ctypes.c_void_p], None
    if said := call(ctypes.byref(table)):
        raise OSError(f"{call.__name__} said {said}")
    try:
        first = table.value or 0
        yield ctypes.cast(first + max(ctypes.sizeof(w.ULONG), ctypes.alignment(row)), ctypes.POINTER(row))[: w.ULONG.from_address(first).value]
    finally:
        helper.FreeMibTable(table)


def _rows(table: Any, row: Any) -> Any:
    """The rows of one of Windows' older tables: how many, and then one after the other."""
    size = w.ULONG(0)
    for _ in range(4):  # (one more row since its size was asked: asked again)
        room = ctypes.create_string_buffer(max(size.value, 4))
        said = table(room, ctypes.byref(size), False)
        if said != 122:  # ERROR_INSUFFICIENT_BUFFER
            break
    if said == 232:  # ERROR_NO_DATA: none
        return ()
    if said:
        raise OSError(f"{table.__name__} said {said}")
    return (row * w.DWORD.from_buffer(room).value).from_buffer(room, ctypes.sizeof(w.DWORD))


def _posix() -> Iterator[Interface]:
    libc: Any = ctypes.CDLL(None, use_errno=True)
    first = ctypes.POINTER(_Entry)()
    libc.getifaddrs.argtypes, libc.freeifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_Entry))], [ctypes.POINTER(_Entry)]
    linux = sys.platform.startswith("linux")
    ways = _linux_ways_out() if linux else {}
    there: list[tuple[str, Interface]] = []
    if libc.getifaddrs(ctypes.byref(first)):
        raise OSError(ctypes.get_errno(), "getifaddrs")
    try:
        entry = first
        while entry:
            one = entry.contents
            entry = one.next
            if not one.address or not one.mask or not one.flags & 1:  # (no address of any kind, or not up: IFF_UP)
                continue
            family = one.address.contents.family
            if (family[1] if sys.platform == "darwin" else int.from_bytes(bytes(family), sys.byteorder)) != 2:  # AF_INET
                continue
            name = one.name.decode(errors="replace")
            device = name.split(":", 1)[0]
            virtual, about = _linux_said(device) if linux else (bool(one.flags & 0x10), "")  # IFF_POINTOPOINT
            prefix = _prefix(ipaddress.IPv4Address(bytes(one.mask.contents.address)))
            there.append((device, _made(bytes(one.address.contents.address), prefix, name, virtual, about, bool(one.flags & 8), ways.get(device))))  # IFF_LOOPBACK
    finally:
        libc.freeifaddrs(first)
    yield from _linux_in_place(there) if linux else (one for _, one in there)


def _linux_in_place(there: list[tuple[str, Interface]]) -> Iterator[Interface]:
    """The interfaces found, each by Linux's name for it. In LXC the one that leads out is in the place of the card: its other
    end is at the bridge of the computer that runs the container, on the network that one is on, as a rule."""
    real = any(not one.virtual and not one.loopback and not one.address.is_link_local for _, one in there)
    in_place = not real and _in_lxc()
    for name, one in there:
        yield replace(one, for_card=True) if in_place and one.way_out is not None and _leads_out(SYS_NET / name) else one


def _in_lxc() -> bool:
    """Whether this is a container of LXC's (Proxmox, Incus), by what the system says of it: systemd by the container's kind, and
    where there is no systemd, the files under /proc that LXC has its own for. One of Docker's, Podman's or Kubernetes' inside it is
    theirs: its network is one for containers."""
    if any(name in os.environ for name in ("QKVM_CONTAINER", "KUBERNETES_SERVICE_HOST")) or any((ROOT / mark).exists() for mark in (".dockerenv", "run/.containerenv")):
        return False
    try:
        return (ROOT / "run/systemd/container").read_text(encoding="ascii", errors="replace").strip() == "lxc"
    except OSError:
        pass
    try:
        mounts = (line.split() for line in (ROOT / "proc/self/mounts").read_text(encoding="utf-8", errors="replace").splitlines())
        return any(mount[2:3] == ["fuse.lxcfs"] and mount[1].startswith("/proc/") for mount in mounts)  # (outside the containers it is elsewhere)
    except OSError:
        return False


def _linux_ways_out() -> dict[str, int]:
    """The interfaces Linux has a default route by in its main table, each with that route's cost. (A VPN that takes all
    traffic has a table of its own, as a rule, or two halves of the internet in this one: the card's route stays.)"""
    ways: dict[str, int] = {}
    try:
        for line in ROUTES.read_text(encoding="ascii", errors="replace").splitlines()[1:]:
            name, to, _, flags, _, _, cost, mask, *_ = line.split()
            if int(to, 16) == int(mask, 16) == 0 and int(flags, 16) & 0x201 == 1:  # RTF_UP, and not RTF_REJECT
                ways[name] = min(int(cost), ways.get(name, int(cost)))
    except (OSError, ValueError) as ex:
        log.warning("Linux did not say which way this computer's internet traffic leaves: %s", ex)
    return ways


def _linux_said(name: str) -> tuple[bool, str]:
    """Whether Linux has no hardware behind an interface, and its own word for what it is ("bridge", "wireguard", "vxlan")."""
    try:
        there = SYS_NET / name
        if _on_a_card(there):
            return False, ""
        return True, _kind(there)
    except (OSError, ValueError):
        return True, ""


def _kind(there: Path) -> str:
    said = re.search(r"^DEVTYPE=([a-z0-9_-]{1,20})$", (there / "uevent").read_text(encoding="ascii", errors="replace"), re.MULTILINE)
    return said[1] if said else ""


def _on_a_card(there: Path) -> bool:
    """Whether an interface is a card, or stands on one: the bridge a server of virtual machines has its address on, two cards
    taken together, a VLAN. (Docker's own bridge stands on none.)"""
    return (there / "device").exists() or any(_on_a_card(below) for below in _below(there))


def _below(there: Path) -> Iterator[Path]:
    """What an interface stands on and carries on as it is."""
    if _kind(there) in CARRIES:
        yield from (there.parent / below.name.removeprefix("lower_") for below in there.glob("lower_*"))


def _leads_out(there: Path) -> bool:
    """Whether an interface is a cable (or stands on one) whose other end is at another interface, as LXC's is at the bridge
    outside the container. A VPN's has none: it is tied to itself, or to nothing."""
    try:
        own, other, kind = (int((there / file).read_text(encoding="ascii")) for file in ("ifindex", "iflink", "type"))
        cable = kind == 1 and other not in (0, own) and _kind(there) in CARRIES  # ARPHRD_ETHER
        return cable or any(_leads_out(below) for below in _below(there))
    except (OSError, ValueError):
        return False


def _prefix(mask: ipaddress.IPv4Address) -> int:
    """The length of a mask; 32 for one that is no mask."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return 32


def _made(address: bytes, prefix: int, name: str, virtual: bool, about: str, loopback: bool, way_out: int | None, for_card: bool = False) -> Interface:
    said = plain(about, 80) or ""
    called = plain(name, 80) or ""
    return Interface(ipaddress.IPv4Address(address), prefix, called, virtual, "" if said == called else said, loopback, for_card, way_out)


# --- the networks there are ---------------------------------------------------------------------------------------------


def private(address: ipaddress.IPv4Address) -> bool:
    return any(address in space for space in SPACES)


def main_of(towards: ipaddress.IPv4Address | None, there: Iterable[Interface]) -> Interface | None:
    """The interface this computer's main network is at: one with hardware behind it, or in its card's place, that has a default route. Of several the
    one the system uses (`towards`: this computer's address on its way to the internet; macOS says no more than that), then the
    one of the least cost, then the first by address. Whether its network may be ticked is another question (`tickable`)."""
    ways = [one for one in there if (not one.virtual or one.for_card) and not one.loopback and (one.way_out is not None or one.address == towards)]
    return min(ways, key=lambda one: (one.address != towards, one.way_out or 0, one.address), default=None)


def tickable(address: ipaddress.IPv4Address) -> bool:
    """Whether the network around it may be ticked before anybody chose: a private one, and not of the shared space, where a
    carrier's other customers are."""
    return private(address) and address not in TAILSCALE_NET


def left_out(towards: ipaddress.IPv4Address | None, there: Collection[Interface]) -> str | None:
    """Why no network is ticked, where there are some to tick and none is: for the admin who searches."""
    main = main_of(towards, there)
    if main is not None and tickable(main.address):
        return None
    if main is not None and not private(main.address):
        return f"The main network of the computer qKVM runs on ({around(main.address)}) is not looked through: it is in none of the private ranges ({', '.join(map(str, SPACES))})."
    if not (listed := own_networks(towards, there)):
        return None
    if main is None:
        return "No network is ticked for you: none is known to lead to the internet by a real network adapter of the computer qKVM runs on. Tick one, or type one."
    network = next((one.network for one in listed if main.address in one.network), around(main.address))  # (listed, or beyond the last line)
    return f"No network is ticked for you: {network} is in the range carriers and tailnets use ({TAILSCALE_NET}), and other people's devices may be on it."


def around(address: ipaddress.IPv4Address) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network((address, AROUND), strict=False)


def own_networks(towards: ipaddress.IPv4Address | None, there: Collection[Interface]) -> list[Network]:
    """The networks this computer is on, the main one first (main_of), if there is one to be ticked (else `left_out` says why).
    Each as large as it is; where that is more than one search may ask (of the main one: more than a /24), or a single address,
    the 254 around this computer's own. A tailnet is none of them: its machines are listed by it."""
    listed: list[Network] = []
    main = main_of(towards, there)
    if main is not None and not tickable(main.address):
        main = None
    for one in sorted(there, key=lambda one: one is not main):
        if one.loopback or not private(one.address) or (one.virtual and not one.for_card and one.address in TAILSCALE_NET):
            continue
        whole = ipaddress.IPv4Network((one.address, one.prefix), strict=False)
        network = around(one.address) if size(whole) > (254 if one is main else MOST) or one.prefix > 30 else whole
        part_of = whole if whole.num_addresses > network.num_addresses else None
        same = next((place for place, other in enumerate(listed) if other.network == network), None)
        if same is None:
            listed.append(Network(network, one.address, one.name, one.virtual, one.about, one is main, part_of, one.prefix > 30))
            continue
        other = listed[same]  # two ways into one network (its cable and its Wi-Fi)
        if one.name and one.name not in other.name.split(", "):
            other = replace(other, name=f"{other.name}, {one.name}".removeprefix(", "))
        listed[same] = replace(other, virtual=other.virtual and one.virtual, about=other.about if one.virtual else "", guessed=other.guessed and one.prefix > 30)
    return listed[:MOST_LISTED]


# --- what a search may be given -------------------------------------------------------------------------------------------


class NotAllowed(ValueError):
    """A network that is not looked through: the message says why, in a sentence for the admin who asked."""


def read(text: str) -> ipaddress.IPv4Network:
    """A network as it is written (10.0.5.0/24; an address of it does as well), where a search may be given it."""
    said = text.strip()
    if not _WRITTEN.fullmatch(said):
        raise NotAllowed(f"{plain(said, 40) or 'That'!r} is not a network: write its address and its size, as in 10.0.5.0/24")
    try:
        network = ipaddress.IPv4Network(said, strict=False)
    except ValueError:
        raise NotAllowed(f"{said} is not a network: write its address and its size, as in 10.0.5.0/24") from None
    if not any(network.subnet_of(space) for space in SPACES):
        raise NotAllowed(f"{network} is not a private network: only addresses in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 100.64.0.0/10 are looked through")
    return network


def size(network: ipaddress.IPv4Network) -> int:
    """How many addresses of it can be a machine's (its first and its last are the network's own, but for the smallest two)."""
    return network.num_addresses if network.prefixlen > 30 else network.num_addresses - 2


def chosen(written: Iterable[str]) -> list[ipaddress.IPv4Network]:
    """The networks of one search, each once, in the order they were given. Raises NotAllowed: for one that may not be looked
    through, and for more than MOST addresses in all. Counted, and not listed: a /8 is refused as fast as a /21."""
    given = [read(text) for text in written]
    kept = [one for place, one in enumerate(given) if not any(one.subnet_of(other) and (one != other or place > at) for at, other in enumerate(given) if at != place)]
    count = sum(size(network) for network in kept)
    if count > MOST:
        raise NotAllowed(f"That is {count:,} addresses, and one search asks {MOST:,} at the most: untick a network, or type a smaller one (a /24 is 254)")
    return kept


def asked_of(network: ipaddress.IPv4Network, own: Collection[ipaddress.IPv4Address]) -> list[str]:
    """The addresses of it a search asks: not this computer's own, nor one the wall never sends to (egress.py)."""
    return [str(host) for host in network.hosts() if host not in own and egress.judge(str(host), private_ok=True, own=()) is None]
