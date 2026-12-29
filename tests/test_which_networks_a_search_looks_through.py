"""Which networks "Find KVMs" may look through, as an admin chooses them (qkvm/networks.py, discover.Choice, server.find_kvms).

No address of any network is asked here: what an address is, is stood in for (discover._what_is), and so are this
computer's interfaces, but for the one test that reads the real ones, which sends nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import ipaddress
import json
import re
import sys
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from qkvm import discover, networks, server, tailnet
from qkvm.networks import Interface, NotAllowed
from tests.test_discover import fast  # noqa: F401  (a fixture, by name)
from tests.test_hardening import KEPT_AS_THE_PROGRAM, LiveWall
from tests.test_sso import STARTED, through_proxy
from tests.test_users import OTHER, account, browser
from tests.test_wall import CSRF, PASSWORD, wait_until, wall

HERE = ipaddress.IPv4Address("192.168.7.20")
INTERFACES = [
    Interface(ipaddress.IPv4Address("127.0.0.1"), 8, "lo", True, "loopback"),
    Interface(ipaddress.IPv4Address("172.23.0.1"), 20, "vEthernet (Default Switch)", True, "Hyper-V Virtual Ethernet Adapter"),
    Interface(HERE, 24, "Ethernet", way_out=25),
    Interface(ipaddress.IPv4Address("10.0.5.4"), 26, "Ethernet 2"),
    Interface(ipaddress.IPv4Address("10.8.0.6"), 32, "Office", True, "WireGuard Tunnel"),
    Interface(ipaddress.IPv4Address("100.92.0.7"), 32, "Tailscale", True, "Tailscale Tunnel"),
    Interface(ipaddress.IPv4Address("169.254.10.9"), 16, "Ethernet 3"),
    Interface(ipaddress.IPv4Address("203.0.113.9"), 24, "Fibre"),
]


@pytest.fixture(autouse=True)
def this_computer(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discover, "lan_ip", lambda: str(HERE))
    monkeypatch.setattr(networks, "interfaces", lambda: list(INTERFACES))


class Asked:
    """What a search asked, in place of asking it: `found` answer as a KVM does, and `held` waits before any answer."""

    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.found: set[str] = set()
        self.wait = 0.0
        self.hold_after = 10_000  # so many addresses answer at once, the rest wait until they are let go of
        self.lets_go_after = 0.0  # ...which they take so long to do

    async def what_is(self, asked: object, target: discover.Target) -> dict[str, Any] | None:
        self.hosts.append(target.host)
        if len(self.hosts) > self.hold_after:
            try:
                await asyncio.sleep(15)  # (longer than any test looks on, and not so long that one that fails waits for minutes)
            except asyncio.CancelledError:
                until = time.monotonic() + self.lets_go_after
                while (left := until - time.monotonic()) > 0:  # (told to stop again meanwhile)
                    with contextlib.suppress(asyncio.CancelledError):
                        await asyncio.sleep(left)
                raise
        await asyncio.sleep(self.wait)
        return {"address": target.host, "kind": "kvmd", "url": target.kvmd, "name": target.name} if target.host in self.found else None


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> Iterator[Asked]:
    made = Asked()
    monkeypatch.setattr(discover, "_what_is", made.what_is)
    yield made


def written_down(admin: Any) -> list[dict[str, Any]]:
    return [entry for entry in admin.get("/api/v1/audit").json()["entries"] if entry["event"] == "networks_searched"]


# --- which networks there are ------------------------------------------------------------------------------------


def test_the_system_says_which_networks_this_computer_is_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    there = networks.interfaces()
    own = next(one for one in there if str(one.address) == "127.0.0.1")
    assert own.prefix == 8 and own.name and own.loopback
    assert [one for one in there if one.loopback and not one.virtual] == [] or sys.platform == "darwin"
    if sys.platform != "darwin":
        assert own.virtual  # (no hardware is behind it, and the system says so)


def test_a_look_at_the_interfaces_leaves_no_types_behind(monkeypatch: pytest.MonkeyPatch) -> None:
    # (Python keeps some of them for good: a search looks once a second, in a program that runs for months.)
    monkeypatch.undo()
    assert networks.interfaces()
    before = len(ctypes.Structure.__subclasses__())
    for _ in range(3):
        networks.interfaces()
    assert len(ctypes.Structure.__subclasses__()) == before


def test_its_own_network_comes_first_and_the_others_as_large_as_they_are() -> None:
    listed = networks.own_networks(HERE, INTERFACES)
    assert [(str(one.network), one.name, one.main, one.virtual, str(one.part_of) if one.part_of else None) for one in listed] == [
        ("192.168.7.0/24", "Ethernet", True, False, None),
        ("172.23.0.0/24", "vEthernet (Default Switch)", False, True, "172.23.0.0/20"),  # larger than one search asks: the part around this computer
        ("10.0.5.0/26", "Ethernet 2", False, False, None),
        ("10.8.0.0/24", "Office", False, True, None),  # a VPN that gives one address and names no network
    ]
    assert listed[1].about == "Hyper-V Virtual Ethernet Adapter" and listed[0].about == ""
    # A main network larger than a /24 is asked as before, the 254 around this computer, and says what it is a part of.
    large = networks.own_networks(HERE, [Interface(HERE, 22, "eth0")])
    assert [(str(one.network), str(one.part_of)) for one in large] == [("192.168.7.0/24", "192.168.4.0/22")]
    # A smaller one is asked as large as it is, and no further: what is beside it is somebody else's.
    for prefix, network in ((25, "192.168.7.0/25"), (28, "192.168.7.16/28"), (30, "192.168.7.20/30")):
        [small] = networks.own_networks(HERE, [Interface(HERE, prefix, "eth0")])
        assert (str(small.network), small.main, small.part_of, small.guessed) == (network, True, None, False)
    [alone] = networks.own_networks(HERE, [Interface(HERE, 32, "eth0")])
    assert (str(alone.network), alone.main, alone.guessed) == ("192.168.7.0/24", True, True) and [one.guessed for one in listed] == [False, False, False, True]
    # Its cable and its Wi-Fi on one network are one line, and no virtual one where one of the two is real.
    both = networks.own_networks(HERE, [Interface(ipaddress.IPv4Address("192.168.7.21"), 24, "Wi-Fi"), Interface(HERE, 24, "Ethernet")])
    assert [(one.name, one.main) for one in both] == [("Ethernet, Wi-Fi", True)]
    mixed = networks.own_networks(None, [Interface(ipaddress.IPv4Address("10.0.5.3"), 24, "tap0", True, "tap"), Interface(ipaddress.IPv4Address("10.0.5.4"), 24, "eth1")])
    assert [(one.name, one.main, one.virtual, one.about) for one in mixed] == [("tap0, eth1", False, False, "")]
    # Its size is known where one of the two says it, whichever comes first.
    for order in ([at("10.0.5.3", 32, "wg0", None, True), at("10.0.5.4", 24, "eth1")], [at("10.0.5.4", 24, "eth1"), at("10.0.5.3", 32, "wg0", None, True)]):
        assert [(str(one.network), one.guessed) for one in networks.own_networks(None, order)] == [("10.0.5.0/24", False)]
    assert networks.own_networks(HERE, []) == networks.own_networks(None, []) == []  # (the system did not say: nothing is taken for granted)
    # A private address on the loopback (Linux under Windows has one, and so has a computer that announces an address of its own)
    # is this computer and no network: it is not offered, whatever its range.
    itself = Interface(ipaddress.IPv4Address("10.255.255.254"), 32, "lo", True, loopback=True)
    assert networks.own_networks(None, [itself]) == []


LAB = ipaddress.IPv4Address("198.18.0.1")  # private by Python's word, and in none of the ranges that are looked through
LEFT_OUT = (
    "The main network of the computer qKVM runs on (198.18.0.0/24) is not looked through: it is in none of the private ranges "
    "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10)."
)
NO_WAY = "No network is ticked for you: none is known to lead to the internet by a real network adapter of the computer qKVM runs on. Tick one, or type one."
CARRIERS = "No network is ticked for you: 100.80.3.0/24 is in the range carriers and tailnets use (100.64.0.0/10), and other people's devices may be on it."


def at(address: str, prefix: int, name: str, way_out: int | None = None, virtual: bool = False) -> Interface:
    return Interface(ipaddress.IPv4Address(address), prefix, name, virtual, "Tunnel" if virtual else "", way_out=way_out)


@pytest.mark.parametrize(
    ("towards", "there", "ticked", "why"),
    [
        # A VPN that takes all the traffic, by a route of less cost or by two halves of the internet: the cable's network all the same.
        ("10.8.0.6", [at("10.8.0.6", 24, "Office", 5, True), at("192.168.7.20", 24, "Ethernet", 25)], "192.168.7.0/24", None),
        ("10.8.0.6", [at("10.8.0.6", 32, "Office", None, True), at("192.168.7.20", 24, "Ethernet", 25)], "192.168.7.0/24", None),
        # An exit node of a tailnet, whose address is none that a search is told (netbind.lan_ip).
        (None, [at("100.92.0.7", 32, "Tailscale", 0, True), at("192.168.7.20", 24, "Ethernet", 25)], "192.168.7.0/24", None),
        # Of several real ones the one in use, then the one of the least cost, then the first by address; never one without a way out.
        ("10.0.5.4", [at("192.168.7.20", 24, "Ethernet", 25), at("10.0.5.4", 24, "Wi-Fi", 50)], "10.0.5.0/24", None),
        ("10.8.0.6", [at("10.8.0.6", 24, "Office", 5, True), at("10.0.5.4", 24, "Wi-Fi", 50), at("192.168.7.20", 24, "Ethernet", 25), at("10.0.9.4", 24, "Ethernet 2")], "192.168.7.0/24", None),
        (None, [at("192.168.7.20", 24, "Ethernet", 25), at("10.0.5.4", 24, "Wi-Fi", 25)], "10.0.5.0/24", None),
        # None of them real, or none with a way out: nothing is ticked, and it is said. (In a container both are so, as a rule.)
        ("172.17.0.2", [at("172.17.0.2", 16, "eth0", 0, True)], None, NO_WAY),
        ("10.8.0.6", [at("10.8.0.6", 24, "Office", 5, True), at("192.168.7.20", 24, "Ethernet")], None, NO_WAY),
        # A carrier's network, whose other customers are nobody of ours; and one that is not looked through at all.
        (None, [at("100.80.3.9", 24, "Mobile", 25), at("192.168.7.20", 24, "Ethernet", 50)], None, CARRIERS),
        (None, [at("198.18.0.1", 15, "Ethernet", 25), at("10.0.5.4", 24, "Ethernet 2")], None, LEFT_OUT),
        # Nothing there to tick: the box says that already.
        ("203.0.113.9", [at("100.92.0.7", 32, "Tailscale", 0, True)], None, None),
        (None, [], None, None),
    ],
)  # fmt: skip
def test_the_network_ticked_at_first_is_a_real_adapters_and_never_a_vpns(towards: str | None, there: list[Interface], ticked: str | None, why: str | None) -> None:
    address = ipaddress.IPv4Address(towards) if towards else None
    for order in (there, there[::-1]):
        listed = networks.own_networks(address, order)
        assert [str(one.network) for one in listed if one.main] == ([ticked] if ticked else [])
        assert not [one for one in listed if one.main and (one.virtual or not one.name)] and (not ticked or listed[0].main)
        assert networks.left_out(address, order) == why
    # The others stay in the list, a virtual one by that name; a tailnet's own is a list of machines, and none of these.
    assert {one.name: one.virtual for one in listed} == {one.name: one.virtual for one in there if one.name != "Tailscale" and str(one.address) != "198.18.0.1"}


def linux(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **there: tuple[str, ...]) -> None:
    """Interfaces under a /sys/class/net of this test's own: of each its kind (DEVTYPE), "device" where a card is behind it, and
    what it stands on. (As Linux 6 has them: each was made there, and its files read.)"""
    monkeypatch.setattr(networks, "SYS_NET", tmp_path)
    for name, said in there.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "uevent").write_text(f"{said[0]}INTERFACE={name}\nIFINDEX=7\n", encoding="ascii")
        for what in said[1:]:
            (tmp_path / name / what).mkdir()


def test_linux_says_what_stands_on_a_card(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    linux(
        tmp_path, monkeypatch, eth0=("", "device"), wlan0=("DEVTYPE=wlan\n", "device"),
        vmbr0=("DEVTYPE=bridge\n", "lower_tap100i0", "lower_eth0"), tap100i0=("",), bond0=("DEVTYPE=bond\n", "lower_eth0"),
        lan10=("DEVTYPE=vlan\n", "lower_bond0"), macvlan0=("", "lower_eth0"),
        docker0=("DEVTYPE=bridge\n", "lower_veth1a2b3c"), veth1a2b3c=("",), wg0=("DEVTYPE=wireguard\n",), tun0=("",), tailscale0=("",), wt0=("DEVTYPE=wireguard\n",),
        vxlan0=("DEVTYPE=vxlan\n", "lower_eth0"), br9=("DEVTYPE=bridge\n", "lower_vxlan0"), dummy0=("",),
    )  # fmt: skip
    said = {there.name: networks._linux_said(there.name) for there in tmp_path.iterdir()}
    assert {name for name, (virtual, _) in said.items() if not virtual} == {"eth0", "wlan0", "vmbr0", "bond0", "lan10", "macvlan0"}
    assert said["wg0"] == said["wt0"] == (True, "wireguard") and said["docker0"] == (True, "bridge") and said["tun0"] == (True, "")
    assert networks._linux_said("gone0") == (True, "")  # (not known to be real is not real)


ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
tun0\t00000000\t0108080A\t0003\t0\t0\t0\t00000080\t0\t0\t0
eth0\t00000000\t0107A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t00000000\t0207A8C0\t0003\t0\t0\t90\t00000000\t0\t0\t0
tun0\t00000080\t0108080A\t0003\t0\t0\t0\t00000080\t0\t0\t0
wlan0\t00000000\t0107A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth1\t0007A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
*\t00000000\t00000000\t0201\t0\t0\t4278198272\t00000000\t0\t0\t0
"""


def test_linux_says_by_which_interfaces_there_is_a_way_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (An OpenVPN that takes all traffic: two halves of the internet, and no default route. The last is one that refuses.)
    monkeypatch.setattr(networks, "ROUTES", tmp_path / "route")
    assert networks._linux_ways_out() == {}
    (tmp_path / "route").write_text(ROUTES, encoding="ascii")
    assert networks._linux_ways_out() == {"eth0": 90, "wlan0": 600}


# What Linux says of an adapter under /sys/class/net: DEVTYPE, its type, its own number, the number of what it is tied to, and
# further files. (Read on Linux 6, where each of them was made. "@": a "cable", whose other end is in another network namespace.)
KINDS: dict[str, tuple[str, int, int, int, tuple[str, ...]]] = {
    "veth": ("", 1, 2, 23, ()), "macvlan": ("", 1, 2, 4, ()), "card": ("", 1, 3, 3, ("device",)), "dummy": ("", 1, 5, 5, ()), "gretap": ("", 1, 6, 0, ()),
    "wireguard": ("wireguard", 65534, 7, 7, ()), "tun": ("", 65534, 8, 8, ("tun_flags",)), "tap": ("", 1, 9, 9, ("tun_flags",)),
    "bridge over eth0": ("bridge", 1, 10, 10, ("lower_eth0",)), "docker's bridge": ("bridge", 1, 11, 11, ("lower_veth1a2b3c",)),
}  # fmt: skip
LXCFS = "proc /proc proc rw 0 0\nlxcfs /proc/cpuinfo fuse.lxcfs rw,nosuid,nodev,relatime,user_id=0,group_id=0,allow_other 0 0\n"
BY_SYSTEMD, BY_LXCFS = {"run/systemd/container": "lxc"}, {"proc/self/mounts": LXCFS}
ETH0 = ("eth0", "veth", "192.168.7.20/24", 0)
LANS = ("192.168.7.0/24", None)
UNKNOWN = (None, NO_WAY)


@pytest.mark.parametrize(
    ("system", "there", "towards", "expected"),
    [
        (BY_SYSTEMD, [ETH0], "192.168.7.20", LANS),
        (BY_LXCFS, [ETH0], "192.168.7.20", LANS),  # (Alpine, which has no systemd to say it)
        (BY_SYSTEMD, [("eth0", "macvlan", "192.168.7.20/24", 0)], "192.168.7.20", LANS),
        (BY_SYSTEMD, [("eth0", "veth", None, None), ("br0", "bridge over eth0", "192.168.7.20/24", 0)], "192.168.7.20", LANS),
        (BY_SYSTEMD, [("eth1", "veth", "10.0.5.4/24", None), ("eth2", "veth", "100.96.4.1/24", None), ETH0, ("veth1a2b3c", "veth", None, None), ("docker0", "docker's bridge", "172.17.0.1/16", None)], "192.168.7.20", LANS),
        # A VPN in the container that has the traffic: never its network. The LAN's while its own way out is there still.
        (BY_SYSTEMD, [("wg0", "wireguard", "10.8.0.6/24", None), ETH0], "10.8.0.6", LANS),
        *((BY_SYSTEMD, [("vpn0", kind, "10.8.0.6/24", 0), ("eth0", "veth", "192.168.7.20/24", None)], "10.8.0.6", UNKNOWN) for kind in ("wireguard", "tun", "tap", "gretap", "dummy")),
        # A card given to the container is the real one there, if it has an address: a link-local one is none.
        (BY_SYSTEMD, [("eth1", "card", "10.0.6.21/24", 100), ETH0], "192.168.7.20", ("10.0.6.0/24", None)),
        (BY_SYSTEMD, [("eth1", "card", "10.0.6.21/24", None), ETH0], "192.168.7.20", UNKNOWN),
        (BY_SYSTEMD, [("eth1", "card", "169.254.10.9/16", None), ETH0], "192.168.7.20", LANS),
        # Whatever else is ticked or not goes for it too: a carrier's network, and one that is not looked through at all.
        (BY_SYSTEMD, [("eth0", "veth", "100.80.3.9/24", 0)], "100.80.3.9", (None, CARRIERS)),
        (BY_SYSTEMD, [("eth0", "veth", "198.18.0.1/15", 0)], "198.18.0.1", (None, LEFT_OUT)),
        # Docker, Podman and Kubernetes, in LXC too, and whatever is no container at all.
        ({}, [ETH0], "192.168.7.20", UNKNOWN),
        ({"proc/self/mounts": "overlay / overlay rw 0 0\n"}, [ETH0], "192.168.7.20", UNKNOWN),
        ({"proc/self/mounts": "lxcfs /var/lib/lxcfs fuse.lxcfs rw 0 0\n"}, [ETH0], "192.168.7.20", UNKNOWN),  # (the computer that runs the containers)
        *((BY_LXCFS | inner, [ETH0], "192.168.7.20", UNKNOWN) for inner in (
            {".dockerenv": ""}, {"run/.containerenv": ""}, {"$QKVM_CONTAINER": "1"}, {"$KUBERNETES_SERVICE_HOST": "10.43.0.1"},
            {"run/systemd/container": "docker"}, {"run/systemd/container": "podman"}, {"run/systemd/container": "systemd-nspawn"},
        )),
        (BY_SYSTEMD | {".dockerenv": ""}, [ETH0], "192.168.7.20", UNKNOWN),
    ],
)  # fmt: skip
def test_in_lxc_the_network_it_leaves_by_is_its_own_and_in_docker_none_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, system: dict[str, str], there: list[tuple[str, str, str | None, int | None]], towards: str, expected: tuple[str | None, str | None]
) -> None:
    for name in ("QKVM_CONTAINER", "KUBERNETES_SERVICE_HOST"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(networks, "ROOT", tmp_path)
    monkeypatch.setattr(networks, "SYS_NET", tmp_path / "sys")
    for path, said in system.items():
        if path.startswith("$"):
            monkeypatch.setenv(path[1:], said)
        else:
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_text(said, encoding="ascii")
    found = []
    for name, kind, address, way_out in there:
        devtype, number, index, link, more = KINDS[kind]
        folder = tmp_path / "sys" / name
        for made in (folder, *(folder / one for one in more)):
            made.mkdir(parents=True)
        for file, said in (("uevent", f"DEVTYPE={devtype}\nINTERFACE={name}\n" if devtype else f"INTERFACE={name}\n"), ("type", f"{number}\n"), ("ifindex", f"{index}\n"), ("iflink", f"{link}\n")):
            (folder / file).write_text(said, encoding="ascii")
        if address:
            text, prefix = address.split("/")
            virtual, about = networks._linux_said(name)
            found.append((name, Interface(ipaddress.IPv4Address(text), int(prefix), name, virtual, about, way_out=way_out)))
    assert [one.virtual for name, one in found] == [kind != "card" for _, kind, address, _ in there if address]
    address, said = ipaddress.IPv4Address(towards), list(networks._linux_in_place(found))
    listed = networks.own_networks(address, said)
    assert ([str(one.network) for one in listed if one.main] or [None])[0] == expected[0] and networks.left_out(address, said) == expected[1]
    # Only what leads out is in the card's place. (Another cable's network in the shared space is not even listed.)
    assert {one.way_out is not None for one in said if one.for_card} <= {True} and not [one for one in listed if str(one.address) == "100.96.4.1"]
    # It is called what it is all the same, as nothing but its place is another.
    assert [replace(one, for_card=False) for one in said] == [one for _, one in found]


CARD, ANOTHER, SWITCHS = (bytes.fromhex(mac) for mac in ("020000aabb01", "020000aabb02", "00155d000001"))
HYPER_V = "Hyper-V Virtual Ethernet Adapter"
SWITCH = uuid.UUID("11111111-2222-3333-4444-555555555555")


def windows(monkeypatch: pytest.MonkeyPatch, adapters: list[dict[str, Any]], routes: list[tuple[int, str, int]], on: tuple[tuple[int, int], ...] = ()) -> list[int]:
    """Windows' own tables, as iphlpapi would give them: its adapters, each with its addresses, its routes (by which adapter, the
    mask of where to, the cost), and what stands on what. Handed back: the tables that were given back to it."""
    known: Any = networks
    freed: list[int] = []

    def packed(text: str) -> Any:
        return (ctypes.c_ubyte * 4)(*ipaddress.IPv4Address(text).packed)

    def older(rows: list[Any]) -> Any:
        said = len(rows).to_bytes(4, "little") + b"".join(bytes(row) for row in rows)

        def table(room: Any, size: Any, _: bool) -> int:
            short = size._obj.value < len(said)
            size._obj.value = len(said)
            if not short:
                ctypes.memmove(room, said, len(said))
            return 122 if short else 0

        return table

    def newer(rows: list[Any], row: Any) -> Any:
        class Table(ctypes.Structure):
            _fields_ = [("count", ctypes.c_uint32), ("rows", row * len(rows))]

        table = Table(len(rows), (row * len(rows))(*rows))

        def give(where: Any) -> int:
            where._obj.value = ctypes.addressof(table)
            return 0

        return give

    def said(one: dict[str, Any]) -> Any:
        row, mac, permanent = known._Said(), one.get("mac", b""), one.get("permanent", one.get("mac", b""))
        row.index, row.alias, row.description, row.type = one["index"], one["name"], one.get("about", ""), 24 if one["name"] == "Loopback" else 6
        row.flags, row.oper, row.guid[:] = int(one.get("card", False)), 1 if one.get("up", True) else 2, one.get("guid", uuid.UUID(int=0)).bytes_le
        row.physical_length, row.physical[: len(mac)], row.permanent[: len(permanent)] = len(mac), mac, permanent
        return row

    class Helper:
        GetIpAddrTable = staticmethod(older([known._Row(address=packed(text.split("/")[0]), index=one["index"], mask=packed(str(ipaddress.IPv4Network(text, strict=False).netmask))) for one in adapters for text in one.get("at", ())]))
        GetIpForwardTable = staticmethod(older([known._Way(mask=int.from_bytes(ipaddress.IPv4Address(mask).packed, "little"), index=index, cost=cost) for index, mask, cost in routes]))
        GetIfTable2 = staticmethod(newer([said(one) for one in adapters], known._Said))
        GetIfStackTable = staticmethod(newer([known._Stands(upper, lower) for upper, lower in on], known._Stands))

        class FreeMibTable:
            def __new__(cls, given: Any) -> Any:
                return freed.append(given.value)

    monkeypatch.undo()
    monkeypatch.setattr(ctypes, "WinDLL", lambda name: Helper)
    monkeypatch.setattr(networks, "_switches", lambda: {SWITCH})
    return freed


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own tables")
def test_windows_says_what_is_real_and_what_has_a_way_out(monkeypatch: pytest.MonkeyPatch) -> None:
    # (With a switch of Hyper-V's that is joined to the card: the card has no address of its own then, and the switch has the card's.)
    adapters: list[dict[str, Any]] = [
        {"index": 3, "name": "Ethernet", "about": "A card", "mac": CARD, "card": True}, {"index": 4, "name": "Wi-Fi", "mac": ANOTHER, "card": True, "up": False, "at": ["192.168.9.4/24"]},
        {"index": 5, "name": "vEthernet (LAN)", "about": HYPER_V, "mac": CARD, "at": ["192.168.7.20/24"]}, {"index": 6, "name": "vEthernet (Default Switch)", "about": f"{HYPER_V} #2", "mac": SWITCHS, "at": ["172.23.0.1/20"]},
        {"index": 7, "name": "Office", "about": "WireGuard Tunnel", "at": ["10.8.0.6/32"]}, {"index": 1, "name": "Loopback", "at": ["127.0.0.1/8"]},
    ]  # fmt: skip
    routes = [(7, "0.0.0.0", 5), (4, "0.0.0.0", 10), (5, "0.0.0.0", 45), (5, "0.0.0.0", 25), (5, "0.0.0.0", 65), (6, "255.255.240.0", 1)]
    freed = windows(monkeypatch, adapters, routes)
    there = networks.interfaces()
    assert [(one.name, one.virtual, one.way_out) for one in there] == [
        ("vEthernet (LAN)", False, 25), ("vEthernet (Default Switch)", True, None), ("Office", True, 5), ("Loopback", True, None),
    ]  # fmt: skip
    assert len(freed) == 1 and there[3].loopback and there[2].about == "WireGuard Tunnel" and there[0].about == ""
    first = networks.own_networks(ipaddress.IPv4Address("10.8.0.6"), there)[0]
    assert (first.name, first.main) == ("vEthernet (LAN)", True)
    # A Wi-Fi card may show each network an address of its own: the switch may have that one, or the one the card was made with.
    # (One that says none of the two makes nothing real that says none either.)
    for now, made_with, real in ((ANOTHER, CARD, True), (CARD, ANOTHER, True), (ANOTHER, ANOTHER, False), (ANOTHER, bytes(6), False)):
        adapters[0] |= {"mac": now, "permanent": made_with}
        adapters[4]["mac"] = bytes(6)
        windows(monkeypatch, adapters, routes)
        said = {one.name: one.virtual for one in networks.interfaces()}
        assert (said["vEthernet (LAN)"], said["Office"]) == (not real, True)


def on_a_switch(address: str, name: str = "vEthernet (LAN)", index: int = 48) -> dict[str, Any]:
    return {"index": index, "name": name, "about": HYPER_V, "mac": SWITCHS, "at": [address]}


LAN, OFFICE, CABLE = on_a_switch("192.168.7.20/24"), {"index": 7, "name": "Office", "about": "WireGuard Tunnel", "at": ["10.8.0.6/24"]}, {"index": 9, "name": "Ethernet 2", "mac": ANOTHER, "card": True, "at": ["10.0.6.21/24"]}
OUT, OFFICES = (48, "0.0.0.0", 25), (7, "0.0.0.0", 5)
A_CARD = {"index": 3, "name": "Ethernet", "about": "A card", "mac": CARD, "card": True}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own tables")
@pytest.mark.parametrize(
    ("towards", "there", "routes", "ticked", "why"),
    [
        ("192.168.7.20", [A_CARD, LAN], [OUT], "192.168.7.0/24", None),
        ("192.168.7.20", [A_CARD, on_a_switch("172.23.0.1/20", "vEthernet (Default Switch)", 55), LAN], [OUT], "192.168.7.0/24", None),
        # A VPN has all the traffic: never its network. The switch's, as a card's would be, while its own way out is there still.
        ("10.8.0.6", [A_CARD, OFFICE, LAN], [OFFICES, OUT], "192.168.7.0/24", None),
        ("10.8.0.6", [A_CARD, OFFICE, LAN], [OFFICES], None, "unknown"),
        ("10.0.6.21", [A_CARD, LAN, on_a_switch("10.0.6.21/24", "vEthernet (Second)", 55)], [OUT, (55, "0.0.0.0", 35)], "10.0.6.0/24", None),
        ("192.168.7.20", [A_CARD | {"at": ["169.254.10.9/16"]}, LAN], [OUT], "192.168.7.0/24", None),
        # No card, or one that is not up: the switch leads into this computer. One with an address is under no switch.
        ("192.168.7.20", [LAN], [OUT], None, "unknown"),
        ("192.168.7.20", [A_CARD | {"up": False}, LAN], [OUT], None, "unknown"),
        ("192.168.7.20", [A_CARD, LAN, CABLE], [OUT, (9, "0.0.0.0", 35)], "10.0.6.0/24", None),
        ("192.168.7.20", [A_CARD, LAN, CABLE], [OUT], None, "unknown"),
        # Nothing but a switch of Hyper-V's: no VPN, and no other maker's adapter that has the name of one.
        ("10.8.0.6", [A_CARD, OFFICE], [OFFICES], None, "unknown"),
        ("192.168.7.20", [A_CARD, LAN | {"index": 74}], [(74, "0.0.0.0", 25)], None, "unknown"),
        ("100.80.3.9", [A_CARD, on_a_switch("100.80.3.9/24"), on_a_switch("100.96.4.1/24", "vEthernet (Inner)", 55)], [OUT], None, "carrier's"),
    ],
)  # fmt: skip
def test_a_switch_that_has_taken_the_cards_place_has_this_computers_own_network(
    monkeypatch: pytest.MonkeyPatch, towards: str, there: list[dict[str, Any]], routes: list[tuple[int, str, int]], ticked: str | None, why: str | None
) -> None:
    # As Windows 11 has it: the adapter, one or two filters, and the switch, which alone is known by its driver. And a circle, which ends.
    layers = ((48, 47), (47, 42), (55, 54), (54, 53), (53, 42), (74, 27), (27, 74), (3, 2))
    switch = {"index": 42, "name": "vSwitch (LAN)", "guid": SWITCH}
    freed = windows(monkeypatch, [*there, switch], routes, layers)
    address, said = ipaddress.IPv4Address(towards), networks.interfaces()
    listed = networks.own_networks(address, said)
    assert [(str(one.network), one.main) for one in listed][:1] == [(ticked, True)] if ticked else not [one for one in listed if one.main]
    assert networks.left_out(address, said) == {None: None, "unknown": NO_WAY, "carrier's": CARRIERS}[why]
    # It has no hardware behind it for all that, and is called so. (A carrier's by it is listed; that of another switch is not.)
    assert {one.name: (one.virtual, one.about) for one in listed} == {
        one["name"]: (False, "") if one.get("card") else (True, one["about"]) for one in there if one.get("up", True) and one.get("at", ["169.254."])[0][:8] not in ("169.254.", "100.96.4")
    }
    assert len(freed) in (1, 2) and len(set(freed)) == len(freed)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own tables")
def test_what_windows_does_not_say_of_its_switches_costs_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused() -> set[uuid.UUID]:
        raise PermissionError("no")

    windows(monkeypatch, [A_CARD, LAN], [OUT], ((48, 42),))
    monkeypatch.setattr(networks, "_switches", refused)
    [lan] = networks.interfaces()
    assert (lan.name, lan.virtual) == ("vEthernet (LAN)", True) and networks.left_out(lan.address, [lan]) == NO_WAY


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own registry")
def test_the_switches_are_read_by_their_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    said = {"0001": ("{11111111-2222-3333-4444-555555555555}", "VMS_VSMP"), "0002": ("{21111111-2222-3333-4444-555555555555}", "vms_mp"), "0003": ("{31111111-2222-3333-4444-555555555555}", "wintun"), "0004": ("no id", "vms_mp"), "0005": (7, "vms_mp"), "Properties": None}

    class Key:
        def __init__(self, name: str) -> None:
            self.name = name

        def __enter__(self) -> Key:
            return self

        def __exit__(self, *_: object) -> None:
            pass

    def opened(under: Any, name: str) -> Key:
        if name in said and said[name] is None:
            raise PermissionError(name)
        return Key(name)

    registry: Any = networks.winreg
    monkeypatch.setattr(registry, "OpenKey", opened)
    monkeypatch.setattr(registry, "QueryInfoKey", lambda key: (len(said), 0, 0))
    monkeypatch.setattr(registry, "EnumKey", lambda key, at: list(said)[at])
    monkeypatch.setattr(registry, "QueryValueEx", lambda key, value: ((said[key.name] or ())[value == "ComponentId"], 1))
    assert networks._switches() == {SWITCH, uuid.UUID("21111111-2222-3333-4444-555555555555")}
    # And what this computer says, whatever it is: read without a complaint, by whoever is signed in.
    monkeypatch.undo()
    assert isinstance(networks._switches(), set)


def test_a_main_network_that_is_not_looked_through_is_not_offered_and_said(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # (A lab, or a VPN program that takes the default route with such an address. It was ticked, and refused at the first press.)
    assert networks.own_networks(LAB, [Interface(LAB, 15, "eth0")]) == []
    in_a_lab = [Interface(LAB, 15, "eth0", way_out=5), *INTERFACES]
    monkeypatch.setattr(networks, "interfaces", lambda: in_a_lab)
    monkeypatch.setattr(discover, "lan_ip", lambda: str(LAB))
    monkeypatch.setattr(tailnet, "tailscale_command", lambda: "tailscale")

    async def peers() -> list[tuple[str, str]]:
        return [("100.64.0.9", "nas")]

    monkeypatch.setattr(tailnet, "tailscale_peers", peers)
    with wall(tmp_path) as admin:
        said = admin.get("/api/v1/discover").json()
        assert [one["network"] for one in said["networks"] if one["main"]] == [] and len(said["networks"]) == 4 and said["left_out"] == LEFT_OUT
        result = admin.post("/api/v1/discover").json()
        assert result["networks"] == ["Tailscale"] and result["scanned"] == 1 and result["notes"] == [LEFT_OUT]
        monkeypatch.setattr(discover, "lan_ip", lambda: str(HERE))
        assert admin.get("/api/v1/discover").json()["left_out"] is None and admin.post("/api/v1/discover").json()["notes"] == []


def test_a_vpn_that_all_traffic_leaves_by_is_neither_asked_unchosen_nor_searched_unsaid(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # (Its network was ticked, and asked by a search without a choice: 253 addresses of somebody's office, and not one line in the log.)
    monkeypatch.setattr(discover, "lan_ip", lambda: "10.8.0.6")
    with wall(tmp_path) as admin:
        listed = admin.get("/api/v1/discover").json()["networks"]
        assert [(one["network"], one["main"], one["virtual"]) for one in listed if one["main"] or one["name"] == "Office"] == [("192.168.7.0/24", True, False), ("10.8.0.0/24", False, True)]
        assert admin.post("/api/v1/discover").json()["networks"] == ["192.168.7.0/24"] and written_down(admin) == []
        assert len(asked.hosts) == 253 and all(host.startswith("192.168.7.") for host in asked.hosts)
        assert admin.post("/api/v1/discover", json={"networks": ["10.8.0.0/24"]}).json()["networks"] == ["10.8.0.0/24"]
        assert [entry["networks"] for entry in written_down(admin)] == [["10.8.0.0/24"]]
        # In the image as a rule: the containers' own network, by an adapter with no hardware behind it.
        monkeypatch.setattr(discover, "lan_ip", lambda: "172.17.0.2")
        monkeypatch.setattr(networks, "interfaces", lambda: [at("172.17.0.2", 16, "eth0", 0, True)])
        asked.hosts.clear()
        said = admin.get("/api/v1/discover").json()
        assert [(one["network"], one["main"], one["virtual"]) for one in said["networks"]] == [("172.17.0.0/24", False, True)] and said["left_out"] == NO_WAY
        result = admin.post("/api/v1/discover").json()
        assert result["scanned"] == 0 and result["notes"] == [NO_WAY] and asked.hosts == []


# --- what a search may be given ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "8.8.8.0/24", "0.0.0.0/0", "127.0.0.0/24", "169.254.169.0/24", "169.254.169.254/32", "169.254.0.0/16", "192.0.2.0/24", "198.18.0.0/24", "224.0.0.0/24", "240.0.0.0/24", "255.255.255.255/32",
        "172.32.0.0/24", "172.15.255.0/24", "192.169.0.0/24", "11.0.0.0/24", "100.128.0.0/24", "100.63.255.0/24",
        "192.168.0.0/15", "172.16.0.0/11", "10.0.0.0/7", "100.64.0.0/9",  # (a private network and its neighbours, which are somebody else's)
        "fd00::/120", "::ffff:10.0.0.0/120", "10.0.5.0", "10.0.5.0/", "10.0.5.0/33", "10.0.5.0/255.255.255.0", "10.0.5/24", "010.0.5.0/24", "10.0.5.256/24",
        "\u0661\u0660.0.5.0/24", "10.0.5.0/24\n10.0.6.0/24", "10.0.5.0-255", "nas.local/24", "http://10.0.5.0/24", "", "  ",
    ],
)  # fmt: skip
def test_nothing_but_a_private_network_is_looked_through(text: str) -> None:
    with pytest.raises(NotAllowed) as refused:
        networks.chosen([text])
    assert "as in 10.0.5.0/24" in str(refused.value) or "is not a private network" in str(refused.value)


def test_a_search_is_bounded_and_says_so_in_plain_words() -> None:
    assert [str(one) for one in networks.chosen([" 10.0.5.77/24 ", "10.0.5.0/25", "10.0.5.0/24", "192.168.0.0/23"])] == ["10.0.5.0/24", "192.168.0.0/23"]
    assert [str(one) for one in networks.chosen(["10.4.0.0/22"])] == ["10.4.0.0/22"]  # 1,022
    assert networks.chosen([f"10.0.{n}.0/24" for n in range(4)]) and networks.chosen(["10.0.5.9/32", "10.0.5.8/31"])  # 1,016
    began = time.monotonic()
    for given, count in ((["10.4.0.0/21"], "2,046"), ([f"10.0.{n}.0/24" for n in range(5)], "1,270"), (["10.4.0.0/22", "192.168.7.0/24"], "1,276"), (["10.0.0.0/8"], "16,777,214")):
        with pytest.raises(NotAllowed) as refused:
            networks.chosen(given)
        assert str(refused.value) == f"That is {count} addresses, and one search asks 1,024 at the most: untick a network, or type a smaller one (a /24 is 254)"
    assert time.monotonic() - began < 1  # (counted, not listed)


def test_neither_this_computer_nor_a_clouds_own_address_is_asked() -> None:
    own = {one.address for one in INTERFACES}
    assert len(networks.asked_of(ipaddress.IPv4Network("192.168.7.0/24"), own)) == 253 and "192.168.7.20" not in networks.asked_of(ipaddress.IPv4Network("192.168.7.0/24"), own)
    shared = networks.asked_of(ipaddress.IPv4Network("100.100.100.0/24"), own)
    assert len(shared) == 253 and "100.100.100.200" not in shared  # a cloud's metadata service, which egress.py refuses for good
    assert networks.asked_of(ipaddress.IPv4Network("10.0.5.9/32"), own) == ["10.0.5.9"]
    # The one most clouds have is in no range that may be typed (the test above); nor is it asked if a network that holds it were given.
    assert networks.asked_of(ipaddress.IPv4Network("169.254.169.254/32"), own) == networks.asked_of(ipaddress.IPv4Network("169.254.169.0/24"), own) == []
    link_local = networks.own_networks(None, [at("169.254.169.1", 16, "Ethernet", 25)])
    assert link_local == [] and [networks.around(one) for one in [ipaddress.IPv4Address("169.254.169.1")] if networks.tickable(one)] == []


def test_a_search_asks_what_was_chosen_and_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def peers(name: str, *found: tuple[str, str]) -> Any:
        async def listed(*given: object) -> list[tuple[str, str]]:
            calls.append(name)
            return list(found)

        return listed

    monkeypatch.setattr(tailnet, "tailscale_peers", peers("tailscale", ("100.64.0.9", "nas"), ("10.0.5.9", "twice")))
    monkeypatch.setattr(tailnet, "netbird_peers", peers("netbird", ("100.64.0.10", "lab")))

    def wanted(*written: str, tailnets: tuple[str, ...] = ()) -> discover.Wanted:
        calls.clear()
        return asyncio.run(discover.targets(None, discover.Choice(tuple(networks.chosen(written)), frozenset(tailnets))))

    typed = wanted("10.0.5.0/28")
    assert [target.host for target in typed.targets] == [f"10.0.5.{n}" for n in range(1, 15) if n != 4]  # (.4 is this computer there)
    assert typed.networks == ["10.0.5.0/28"] and calls == [] and {target.network for target in typed.targets} == {"10.0.5.0/28"}
    both = wanted("10.0.5.8/29", tailnets=("tailscale",))
    assert both.networks == ["10.0.5.8/29", "Tailscale"] and calls == ["tailscale"]
    assert [(target.host, target.network, target.name) for target in both.targets][-2:] == [("10.0.5.14", "10.0.5.8/29", ""), ("100.64.0.9", "Tailscale", "nas")]
    assert [target.host for target in wanted(tailnets=("netbird",)).targets] == ["100.64.0.10"] and calls == ["netbird"]
    # Without a choice: the main network and both tailnets, whatever else this computer is on.
    calls.clear()
    usual = asyncio.run(discover.targets())
    assert usual.networks == ["192.168.7.0/24", "Tailscale", "NetBird"] and sorted(calls) == ["netbird", "tailscale"] and len(usual.targets) == 253 + 3


# --- as an admin asks for it ----------------------------------------------------------------------------------------


def test_the_networks_are_listed_before_anybody_is_asked(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    async def never(*given: object) -> list[tuple[str, str]]:
        raise AssertionError("a tailnet was asked for its machines")

    monkeypatch.setattr(tailnet, "tailscale_peers", never)
    monkeypatch.setattr(tailnet, "netbird_peers", never)
    monkeypatch.setattr(tailnet, "tailscale_command", lambda: "tailscale")
    with wall(tmp_path) as admin:
        said = admin.get("/api/v1/discover").json()
        assert [one["network"] for one in said["networks"]] == ["192.168.7.0/24", "172.23.0.0/24", "10.0.5.0/26", "10.8.0.0/24"]
        assert said["networks"][0] == {"network": "192.168.7.0/24", "address": "192.168.7.20", "name": "Ethernet", "main": True, "virtual": False, "about": "", "part_of": None, "guessed": False}
        assert said["networks"][1]["part_of"] == "172.23.0.0/20" and said["networks"][1]["virtual"] is True
        assert said["tailnets"] == [{"id": "tailscale", "name": "Tailscale"}] and said["search"] is None and said["container"] is False
        assert asked.hosts == []
        account(admin, "olga", "operator")
        operator = browser(admin, "olga")
        for method in ("GET", "POST", "DELETE"):
            assert operator.request(method, "/api/v1/discover").status_code == 403
        assert operator.post("/api/v1/discover/count", json={"networks": ["10.0.5.0/24"]}).status_code == 403


def test_how_many_addresses_a_search_would_ask_is_the_walls_own_number(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The page reckoned for itself: a network that lies in another one counted twice, and could not be searched.)
    with wall(tmp_path) as admin:
        for given, kept, count in (
            (["192.168.7.0/24", "192.168.4.0/22"], ["192.168.4.0/22"], 1021), (["192.168.7.0/24", "10.0.5.0/26"], ["192.168.7.0/24", "10.0.5.0/26"], 253 + 61),
            (["100.100.100.0/24", " 100.100.100.7/24"], ["100.100.100.0/24"], 253), (["192.168.7.20/32"], ["192.168.7.20/32"], 0), ([], [], 0),
        ):  # fmt: skip
            assert admin.post("/api/v1/discover/count", json={"networks": given}).json() == {"networks": kept, "addresses": count}
        assert admin.post("/api/v1/discover", json={"networks": ["192.168.7.0/24", "192.168.4.0/22"]}).json()["scanned"] == 1021 == len(asked.hosts)
        for given, why in ((["192.168.7.0/24", "10.4.0.0/22"], "That is 1,276 addresses, and one search asks 1,024"), (["8.8.8.0/24"], "8.8.8.0/24 is not a private network"), (["10.0.9"], "'10.0.9' is not a network")):
            refused = admin.post("/api/v1/discover/count", json={"networks": given})
            assert refused.status_code == 422 and refused.json()["message"].startswith(why)
        # A look at how far a search has come, once a second in every box that follows it, counts nothing: on a computer with
        # many networks that held everybody's live video up.
        monkeypatch.setattr(networks, "asked_of", None)
        assert admin.get("/api/v1/discover").status_code == 200


@pytest.mark.parametrize(
    "body",
    [
        {"networks": []}, {"tailnets": []}, {"networks": ["8.8.8.0/24"]}, {"networks": ["10.0.0.0/8"]}, {"networks": ["192.168.7.0/24", "10.4.0.0/22"]}, {"networks": "10.0.5.0/24"}, {"networks": [5]},
        {"networks": ["10.0.5.0/28", "127.0.0.0/28"]}, {"networks": ["10.0.5.1/32"] * 33}, {"networks": ["1" * 65]}, {"networks": ["10.0.5.0/28"], "tailnets": ["everybody"]}, [],
    ],
)  # fmt: skip
def test_a_search_that_may_not_be_made_asks_nobody(tmp_path: Path, asked: Asked, body: Any) -> None:
    with wall(tmp_path) as admin:
        reply = admin.post("/api/v1/discover", json=body)
        assert reply.status_code == 422 and reply.json()["code"] == "invalid" and reply.json()["message"]
        assert asked.hosts == [] and written_down(admin) == []


def test_a_search_of_ones_own_choosing_is_written_down_and_the_usual_one_is_not(tmp_path: Path, asked: Asked) -> None:
    asked.found = {"10.0.5.9", "192.168.7.31"}
    with wall(tmp_path) as admin:
        assert admin.post("/api/v1/discover").json()["networks"] == ["192.168.7.0/24"] and len(asked.hosts) == 253
        assert admin.post("/api/v1/discover", json={}).json()["networks"] == ["192.168.7.0/24"]  # (nothing said is no choice, as before there was one)
        assert admin.post("/api/v1/discover", json={"networks": ["192.168.7.0/24"], "tailnets": ["tailscale"]}).json()["scanned"] == 253
        assert written_down(admin) == []
        result = admin.post("/api/v1/discover", json={"networks": ["192.168.7.0/24", "10.0.5.8/29", "10.8.0.0/30"]}).json()
        assert [entry["address"] for entry in result["found"]] == ["192.168.7.31", "10.0.5.9"] and "stopped" not in result
        assert result["networks"] == ["192.168.7.0/24", "10.0.5.8/29", "10.8.0.0/30"] and result["scanned"] == 253 + 6 + 2
        wait_until(lambda: len(written_down(admin)) == 1, "it was not written down")
        entry = written_down(admin)[0]
        assert entry["user"] and entry["networks"] == ["10.0.5.8/29", "10.8.0.0/30"] and entry["asked"] == 261 and entry["found"] == 2 and "note" not in entry
        # And nothing of it is kept: the next search without a choice is the usual one, and no file has it.
        asked.hosts.clear()
        assert admin.post("/api/v1/discover").json()["networks"] == ["192.168.7.0/24"]
        assert "10.0.5.8" not in (tmp_path / "qkvm.json").read_text(encoding="utf-8")


class Beside:
    """A search asked for in a thread, as a page waits for it, and its answer."""

    def __init__(self, client: Any, body: Any = None) -> None:
        self.reply: httpx.Response | None = None
        self._thread = threading.Thread(target=self._ask, args=(client, body), daemon=True)
        self._thread.start()

    def __enter__(self) -> Beside:
        return self

    def __exit__(self, *_: object) -> None:
        self._thread.join(30)  # (Starlette's TestClient waits for ever for a request that is under way as it leaves: a test that fails would)

    def _ask(self, client: Any, body: Any) -> None:
        self.reply = client.post("/api/v1/discover", json=body)

    def answer(self) -> httpx.Response:
        self._thread.join(30)
        assert self.reply is not None, "the search never answered"
        return self.reply


CHOSEN = {"networks": ["10.0.5.0/28", "10.0.6.0/24"]}


def test_a_search_says_how_far_it_has_come_and_is_stopped_with_what_it_found(tmp_path: Path, asked: Asked) -> None:
    asked.found, asked.hold_after = {"10.0.5.9"}, 100
    with wall(tmp_path) as admin:
        assert admin.delete("/api/v1/discover").status_code == 404
        account(admin, "ada", "admin")
        other = browser(admin, "ada")
        search = Beside(admin, CHOSEN)
        wait_until(lambda: (admin.get("/api/v1/discover").json()["search"] or {}).get("asked") == 100, "it never came as far")
        said = admin.get("/api/v1/discover").json()["search"]
        assert (said["running"], said["mine"], said["network"], said["asked"], said["of"]) == (True, True, "10.0.6.0/24", 100, 13 + 254) and said["seconds"] >= 0
        # Another admin sees that there is one, and whose; theirs has to wait, and a Stop meant for their own does not end it.
        theirs = other.get("/api/v1/discover").json()["search"]
        assert theirs["mine"] is False and theirs["by"] == said["by"] and "result" not in theirs
        refused = other.delete("/api/v1/discover")
        assert refused.status_code == 409 and refused.json()["code"] == "busy" and said["by"] in refused.json()["message"]
        assert other.post("/api/v1/discover", json=CHOSEN).status_code == 409
        wait_until(lambda: len(asked.hosts) == 100 + discover.AT_ONCE, "the next were never asked")
        began = time.monotonic()
        assert admin.delete("/api/v1/discover").json() == {"stopped": True}
        result = search.answer().json()
        assert time.monotonic() - began < 5  # (those being asked are not waited for)
        assert result["stopped"] is True and result["scanned"] == 100 and [entry["address"] for entry in result["found"]] == ["10.0.5.9"]
        assert result["notes"][-1] == "The search was stopped after 100 of its 267 addresses."
        wait_until(lambda: len(written_down(admin)) == 1, "it was not written down")
        # (What went out is what is written down: those it was not done with had their questions already.)
        assert (written_down(admin)[0]["asked"], written_down(admin)[0]["found"], written_down(admin)[0]["note"]) == (len(asked.hosts), 1, "stopped by whoever asked for it")
        assert len(asked.hosts) == 164
        assert other.get("/api/v1/discover").json()["search"] is None  # what was found is for whoever asked
        assert admin.delete("/api/v1/discover").status_code == 404
        # And there is room for the next.
        asked.hold_after = 10_000
        assert other.post("/api/v1/discover", json={"networks": ["10.0.5.0/28"]}).status_code == 200


@pytest.mark.parametrize(("done", "said"), [(0, "The search was stopped."), (1, "The search was stopped after 1 of its 13 addresses.")])
def test_a_stopped_search_says_after_how_many_it_was(tmp_path: Path, asked: Asked, done: int, said: str) -> None:
    # (Not how many "were asked": those it is not done with had been asked as well.)
    asked.hold_after = done
    with wall(tmp_path) as admin:
        search = Beside(admin, {"networks": ["10.0.5.0/28"]})
        wait_until(lambda: len(asked.hosts) == 13 and (admin.get("/api/v1/discover").json()["search"] or {}).get("asked") == done, "it never came as far")
        assert admin.delete("/api/v1/discover").json() == {"stopped": True}
        assert search.answer().json()["notes"] == [said]


@pytest.mark.parametrize("way", ["removed", "role", "signed out"])
def test_a_search_ends_with_the_right_to_it(tmp_path: Path, asked: Asked, way: str) -> None:
    asked.hold_after = 5
    with wall(tmp_path) as admin:
        ada = account(admin, "ada", "admin")
        other = browser(admin, "ada")
        search = Beside(other, CHOSEN)
        wait_until(lambda: len(asked.hosts) > 5, "it never began")
        if way == "removed":
            assert admin.delete(f"/api/v1/users/{ada}").status_code in (200, 204)
        elif way == "role":
            assert admin.put(f"/api/v1/users/{ada}", json={"name": "ada", "role": "viewer"}).status_code == 200
        else:
            assert admin.post(f"/api/v1/users/{ada}/logout").status_code in (200, 204)
        reply = search.answer()
        assert reply.status_code in (401, 403) and "10.0." not in reply.text
        wait_until(lambda: len(written_down(admin)) == 1, "it was not written down")
        assert written_down(admin)[0]["note"] == "stopped: whoever asked for it may no longer do that"
        assert admin.get("/api/v1/discover").json()["search"] is None


# --- a page that goes ------------------------------------------------------------------------------------------------


@pytest.fixture
def shortly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.Looking, "LOOK_EVERY", 0.1)
    monkeypatch.setattr(server.Looking, "LEFT", 1.5)


def gone_page(live: LiveWall, session: httpx.Client, body: Any) -> None:
    """A page that asks for a search and is closed: its connection goes before the answer."""
    with httpx.Client(base_url=live.url, headers=CSRF, cookies=session.cookies, timeout=1.0) as page, pytest.raises(httpx.ReadTimeout):
        page.post("/api/v1/discover", json=body)


def test_a_search_whose_page_was_closed_is_stopped_and_says_so(tmp_path: Path, asked: Asked, shortly: None) -> None:
    asked.hold_after = 5
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        account(admin, "ada", "admin")  # type: ignore[arg-type]
        with httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as other:
            assert other.post("/api/v1/login", json={"name": "ada", "password": OTHER}).status_code == 200
            gone_page(live, other, CHOSEN)
        assert admin.get("/api/v1/discover").json()["search"]["by"] == "ada"  # (still there: a page that is loaded anew may ask for it)
        wait_until(lambda: admin.get("/api/v1/discover").json()["search"] is None, "it held up everybody else's", timeout=10)
        wait_until(lambda: len(written_down(admin)) == 1, "it was not written down")
        assert written_down(admin)[0]["note"] == "stopped: its page was closed" and written_down(admin)[0]["user"] == "ada"
        asked.hold_after = 10_000
        assert admin.post("/api/v1/discover", json=CHOSEN).status_code == 200


def test_a_page_that_was_loaded_anew_takes_its_search_up_again(tmp_path: Path, asked: Asked, shortly: None) -> None:
    asked.hold_after, asked.found = 10_000, {"10.0.6.200"}
    asked.wait = 0.9  # (five rounds of 64: some four and a half seconds in all, three times what a page is waited for)
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        gone_page(live, admin, CHOSEN)
        running = admin.get("/api/v1/discover").json()["search"]
        assert running["running"] is True and running["mine"] is True

        def ended() -> bool:
            time.sleep(0.2)
            said: dict[str, Any] | None = admin.get("/api/v1/discover").json()["search"]
            assert said is not None, "it was stopped though its page asked for it"
            return said["running"] is False

        wait_until(ended, "it never ended", timeout=20)
        done = admin.get("/api/v1/discover").json()["search"]
        assert done["id"] == running["id"] and [entry["address"] for entry in done["result"]["found"]] == ["10.0.6.200"]
        assert done["result"]["scanned"] == 267 and "stopped" not in done["result"] and "mark" not in json.dumps(done)
        assert "note" not in written_down(admin)[0]


def test_a_page_that_only_waits_is_not_taken_for_a_closed_one(tmp_path: Path, asked: Asked, shortly: None) -> None:
    # (A hidden page: the browser lets it ask nothing for a minute at a time, and its connection stands.)
    asked.wait = 0.9
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        result = admin.post("/api/v1/discover", json=CHOSEN).json()
        assert result["scanned"] == 267 and "stopped" not in result


def test_a_search_that_fails_is_written_down_as_that(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*given: object) -> discover.Wanted:
        raise RuntimeError("a bug")

    monkeypatch.setattr(discover, "targets", broken)
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        assert admin.post("/api/v1/discover", json=CHOSEN).status_code == 500
        assert admin.get("/api/v1/discover").json()["search"] is None
        wait_until(lambda: len(written_down(admin)) == 1, "it was not written down")
        assert written_down(admin)[0]["note"] == "it failed: qkvm.log says why" and written_down(admin)[0]["found"] == 0


def test_a_search_that_qkvms_own_stop_cuts_off_is_written_down(tmp_path: Path, asked: Asked) -> None:
    # (The web server lets go of a request that is not through three seconds after qKVM was told to stop: at the first wait
    # of the request's end nothing after it is done any more.)
    asked.hold_after, asked.found = 100, {"10.0.5.9"}
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM, timeout_graceful_shutdown=1) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200

        def asks() -> None:
            with httpx.Client(base_url=live.url, headers=CSRF, cookies=admin.cookies, timeout=30) as page, contextlib.suppress(httpx.HTTPError):
                page.post("/api/v1/discover", json=CHOSEN)

        page = threading.Thread(target=asks, daemon=True)
        page.start()
        wait_until(lambda: len(asked.hosts) == 164, "it never began")
    page.join(10)
    lines = [json.loads(line) for line in (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()]
    entry = next(line for line in lines if line["event"] == "networks_searched")
    assert entry["note"] == "stopped, as qKVM was" and entry["networks"] == CHOSEN["networks"] and entry["asked"] == len(asked.hosts) == 164 and entry["found"] == 1 and entry["user"]


class Slow:
    """In place of the look at the networks there are, which a search begins with: its first waits until it is let go of."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, ends_with: Exception | None = None) -> None:
        self.waits, self.go, self._ends_with, self._look = threading.Event(), threading.Event(), ends_with, discover.own_networks
        monkeypatch.setattr(discover, "own_networks", self.look)

    async def look(self) -> Any:
        if not self.waits.is_set():
            self.waits.set()
            await asyncio.to_thread(self.go.wait, 20)
            if self._ends_with is not None:
                raise self._ends_with
        return await self._look()


def test_a_stop_counts_from_the_first_moment(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # Before it asks anybody a search looks which networks there are, and with NetBird's API what the computer is called, which
    # takes seconds where the name service does not answer. Stop, or the box closed, was "No search is running" until then, and
    # every address was asked.
    with wall(tmp_path) as admin:
        slow = Slow(monkeypatch)
        with Beside(admin, CHOSEN) as search:
            assert slow.waits.wait(20)
            said, stop = admin.get("/api/v1/discover").json()["search"], admin.delete("/api/v1/discover").json()
            slow.go.set()
            assert stop == {"stopped": True} and (said["running"], said["mine"], said["asked"], said["of"]) == (True, True, 0, 0)
            result = search.answer().json()
            assert result["stopped"] is True and result["scanned"] == 0 and result["notes"] == ["The search was stopped."] and asked.hosts == []


@pytest.mark.parametrize("why", ["an error", "the right to it"])
def test_a_search_that_never_began_holds_up_nobody(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch, why: str) -> None:
    with LiveWall(tmp_path, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        ada = account(admin, "ada", "admin")  # type: ignore[arg-type]
        with httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as other:
            assert other.post("/api/v1/login", json={"name": "ada", "password": OTHER}).status_code == 200
            slow = Slow(monkeypatch, RuntimeError("a bug") if why == "an error" else None)
            search = Beside(other, CHOSEN)
            assert slow.waits.wait(20)
            if why == "the right to it":
                assert admin.delete(f"/api/v1/users/{ada}").status_code in (200, 204)
            slow.go.set()
            assert search.answer().status_code == (500 if why == "an error" else 401)
        assert admin.get("/api/v1/discover").json()["search"] is None and asked.hosts == [] and written_down(admin) == []
        assert admin.post("/api/v1/discover", json=CHOSEN).json()["scanned"] == 267


# --- one that would not end -----------------------------------------------------------------------------------------


def test_a_search_has_an_end_of_its_own(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # A network that answers slowly on purpose held the one search there is for minutes, longer than its page waits.
    patience = re.search(r"^const FIND_PATIENCE = ([0-9]+);", (Path(server.__file__).parent / "static" / "app.js").read_text(encoding="utf-8"), re.MULTILINE)
    assert patience is not None and server.Looking.LONGEST + 20 <= int(patience[1]) / 1000
    # (And none is cut short because nobody answers: the largest there is, with both tailnets' machines and the wait for them.)
    assert server.Looking.LONGEST > (networks.MOST + 2 * tailnet.MOST_PEERS) / discover.AT_ONCE * (discover.ANSWER_WITHIN + 0.2) + tailnet.ASK_WITHIN
    monkeypatch.setattr(server.Looking, "LOOK_EVERY", 0.1)
    monkeypatch.setattr(server.Looking, "LONGEST", 2.0)
    asked.found, asked.hold_after = {"10.0.5.9"}, 100
    with wall(tmp_path) as admin:
        began = time.monotonic()
        result = admin.post("/api/v1/discover", json=CHOSEN).json()
        assert 2 <= time.monotonic() - began < 6
        assert result["stopped"] is True and result["scanned"] == 100 and [entry["address"] for entry in result["found"]] == ["10.0.5.9"]
        assert result["notes"] == ["The search was stopped after 100 of its 267 addresses: one search takes 2 seconds at the most."]
        assert written_down(admin)[0]["note"] == "stopped: one search takes 2 seconds at the most"


def test_another_admin_may_stop_a_search_and_the_log_says_who(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    asked.hold_after = 100
    with wall(tmp_path) as admin:
        account(admin, "ada", "admin")
        account(admin, "bea", "admin")
        other, third = browser(admin, "ada"), browser(admin, "bea", port=50002)
        with Beside(admin, {"networks": ["10.0.6.0/25"]}) as search:
            wait_until(lambda: (other.get("/api/v1/discover").json()["search"] or {}).get("asked") == 100, "it never came as far")
            theirs = other.get("/api/v1/discover").json()["search"]
            # One that is named, and never one that has taken its place meanwhile.
            assert other.delete("/api/v1/discover", params={"of": "0" * 12}).status_code == 404
            assert other.delete("/api/v1/discover").status_code == 409
            assert (other.get("/api/v1/discover").json()["search"] or {})["running"] is True
            # (A tailnet that takes its time keeps a search that is stopped from letting go at once: here an address does.)
            monkeypatch.setattr(asked, "lets_go_after", 1.0)
            assert other.delete("/api/v1/discover", params={"of": theirs["id"]}).json() == {"stopped": True}
            # Stopped already: whoever asks for it again stopped nothing, and is not written down as if they had.
            for client in (third, admin, other):
                assert client.delete("/api/v1/discover", params={"of": theirs["id"]}).json() == {"stopped": True}
            result = search.answer().json()
        assert result["scanned"] == 100 and result["notes"] == ["The search was stopped after 100 of its 126 addresses: ada stopped it."]
        assert written_down(admin)[0]["note"] == "stopped by ada" and written_down(admin)[0]["user"] == theirs["by"]
        [stopped] = [entry for entry in admin.get("/api/v1/audit").json()["entries"] if entry["event"] == "search_stopped"]
        assert (stopped["user"], stopped["account"]) == ("ada", theirs["by"])
        assert other.delete("/api/v1/discover", params={"of": theirs["id"]}).status_code == 404
        assert other.get("/api/v1/discover").json()["search"] is None
        # An old id while another search runs: said as that, and the other one is left alone.
        with Beside(admin, {"networks": ["10.0.5.0/28"]}):
            wait_until(lambda: other.get("/api/v1/discover").json()["search"] is not None, "it never began")
            over = other.delete("/api/v1/discover", params={"of": theirs["id"]})
            assert over.status_code == 404 and over.json()["message"] == "That search is over"
            assert other.get("/api/v1/discover").json()["search"]["running"] is True and admin.delete("/api/v1/discover").json() == {"stopped": True}


# --- what a search is not --------------------------------------------------------------------------------------------


def test_a_search_is_not_a_person_who_uses_the_sign_in(tmp_path: Path, asked: Asked, monkeypatch: pytest.MonkeyPatch) -> None:
    # It asks once a second whether it may go on. Counted as a request of the person's, that kept the sign-in from ending, and an
    # identity proxy's word for it as good as new: the header it goes by was the one its request had come with, minutes before.
    monkeypatch.setattr(server.Looking, "LOOK_EVERY", 0.05)
    asked.hold_after = 5
    with wall(tmp_path, **STARTED) as admin:
        ada = admin.post("/api/v1/users", json={"name": "ada@example.org", "role": "admin"}).json()["user"]["id"]
        hers = through_proxy(admin, "ada@example.org")
        assert hers.get("/api/v1/session").json()["user"]["sso"] is True
        [session] = [one for one in admin.core.sessions._sessions.values() if one.user == ada]  # type: ignore[attr-defined]
        with Beside(hers, {"networks": ["10.0.5.0/28"]}) as search:
            wait_until(lambda: len(asked.hosts) > 5, "it never began")
            session.seen, session.vouched = was = session.seen - 300, session.vouched - 300
            time.sleep(0.5)  # (some ten looks)
            assert (session.seen, session.vouched) == was
            # And it ends when the sign-in does: for want of use, here.
            session.seen -= session.ttl
            reply = search.answer()
            assert reply.status_code == 401 and "10.0." not in reply.text
            assert written_down(admin)[0]["note"] == "stopped: whoever asked for it may no longer do that"
