""""Find KVMs on my network" in a browser: what the search says, and why a tailnet that is there was not in it.

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing. Nothing is
asked on any network: the search's list of addresses and the asking of each are stood in for.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, Route, expect

from qkvm import discover, networks, server, tailnet
from qkvm.discover import Target, Wanted
from qkvm.networks import Interface
from tests.test_in_a_browser import a_wall, browser, looking, sign_in, top  # noqa: F401  (fixtures, by name)
from tests.test_users import OTHER, account
from tests.test_wall import CSRF, wait_until
from tests.test_which_networks_a_search_looks_through import HERE, INTERFACES, LAB, LEFT_OUT, NO_WAY, Beside, at, written_down

REFUSED = "Tailscale's local API did not say who is in the tailnet (403: status access denied)"


def test_a_search_that_finds_nothing_says_so_and_why_a_tailnet_was_not_asked(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    async def targets(netbird: object = None, choice: object = None) -> Wanted:
        return Wanted([Target("127.0.0.9", "http://127.0.0.1:9", "http://127.0.0.1:9")], ["test network"], [REFUSED])

    async def nothing_there(client: Any, target: Target) -> None:
        return None

    monkeypatch.setattr(discover, "targets", targets)
    monkeypatch.setattr(discover, "_what_is", nothing_there)
    monkeypatch.setattr(networks, "interfaces", lambda: list(INTERFACES))
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page)
        box.get_by_role("button", name="Search").click()
        expect(box).to_contain_text("Asked 1 address on test network. No KVM was found that is not on the wall already.")
        expect(box.locator("p.muted", has_text=REFUSED)).to_have_count(1)
        # Nothing of what was not to be shown stands there as a word ("false", where a part had nothing to show).
        assert "false" not in box.inner_text()


def the_box(page: Page, to_search: bool = True) -> Locator:
    """The box the search has to itself, from the wall's Add KVMs."""
    top(page).get_by_role("button", name="Find KVMs on my network").click()
    box = page.locator("dialog.finder[open]")  # (one that was closed is there until it has faded)
    expect(box.locator(".find-list input").first).to_be_visible()
    expect(box.get_by_role("button", name="Search")).to_be_enabled(enabled=to_search)
    box.evaluate("box => Promise.all(box.getAnimations({ subtree: true }).map(one => one.finished.catch(() => {}))).then(() => 0)")  # (it has come to its place)
    return box


class Network:
    """In place of every address: which of them were asked, which are a KVM's, and how long each takes to say so."""

    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.kvms: set[str] = set()
        self.takes = 0.0

    async def what_is(self, asked: Any, target: Target) -> dict[str, Any] | None:
        self.hosts.append(target.host)
        await asyncio.sleep(self.takes)
        return {"address": target.host, "kind": "kvmd", "url": target.kvmd, "name": target.name} if target.host in self.kvms else None


@pytest.fixture
def network(monkeypatch: pytest.MonkeyPatch) -> Network:
    made = Network()

    async def peers(*given: object) -> list[tuple[str, str]]:
        return [("100.64.0.9", "nas")]

    monkeypatch.setattr(discover, "_what_is", made.what_is)
    monkeypatch.setattr(discover, "lan_ip", lambda: str(HERE))
    monkeypatch.setattr(networks, "interfaces", lambda: list(INTERFACES))
    monkeypatch.setattr(tailnet, "tailscale_command", lambda: "tailscale")
    monkeypatch.setattr(tailnet, "tailscale_peers", peers)
    return made


def places(box: Locator) -> list[Any]:
    """Where each of the box's buttons and its field stand, and how large they are."""
    return [box.get_by_role("button", name=name).bounding_box() for name in ("Stop", "Search", "Networks", "Put the ticked ones in the list")] + [box.get_by_label("Another network").bounding_box(), box.bounding_box()]


def test_the_networks_are_chosen_before_anybody_is_asked(tmp_path: Path, browser: Browser, network: Network) -> None:  # noqa: F811
    network.kvms = {"10.0.9.8", "192.168.7.31"}
    with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page)
        what = box.locator(".find-what")
        # As ever unless somebody says otherwise: its main network, and the tailnet. The rest is there, by the system's names, and not ticked.
        expect(what).to_have_text("Asks the 253 addresses of 192.168.7.0/24, and the machines of Tailscale. This takes some seconds.")
        assert [box.get_by_label(name).is_checked() for name in ("192.168.7.0/24", "172.23.0.0/24", "10.0.5.0/26", "10.8.0.0/24", "Tailscale")] == [True, False, False, False, True]
        expect(box.locator(".check", has_text="172.23.0.0/24")).to_contain_text("vEthernet (Default Switch), virtual (Hyper-V Virtual Ethernet Adapter), the part of 172.23.0.0/20 around 172.23.0.1")
        assert network.hosts == []
        before = places(box)
        search, typed = box.get_by_role("button", name="Search"), box.get_by_label("Another network")
        # What cannot be searched is said as it is typed, and nothing is asked for it.
        for text, said in (
            ("10.0.9", "'10.0.9' is not a network: write its address and its size, as in 10.0.5.0/24."),
            ("10.0.8.0/22", "That is 1,276 addresses, and one search asks 1,024 at the most: untick a network, or type a smaller one (a /24 is 254)."),
            ("8.8.8.0/24", "8.8.8.0/24 is not a private network: only addresses in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 100.64.0.0/10 are looked through."),
        ):
            typed.fill(text)
            expect(what).to_have_text(said)
            expect(search).to_be_disabled()
            typed.press("Enter")
        # The main one lies in the one that is typed: it counts once, and is asked once.
        typed.fill("192.168.4.0/22")
        expect(what).to_have_text("Asks the 1,021 addresses of 192.168.4.0/22, and the machines of Tailscale. This can take about a minute.")
        expect(search).to_be_enabled()
        typed.fill("10.0.8.0/22")
        box.get_by_label("192.168.7.0/24").uncheck()
        expect(what).to_have_text("Asks the 1,022 addresses of 10.0.8.0/22, and the machines of Tailscale. This can take about a minute.")
        box.get_by_label("Tailscale").uncheck()
        typed.fill("")
        expect(what).to_have_text("Nothing is ticked. Tick a network, or type one.")
        expect(search).to_be_disabled()
        assert network.hosts == [] and places(box) == before
        # One that is typed, looked through at Enter: that one, and nothing else.
        typed.fill("10.0.9.0/28")
        typed.press("Enter")
        expect(box.locator(".media-said")).to_have_text("Asked 14 addresses on 10.0.9.0/28. 1 KVM not on the wall yet.")
        assert network.hosts == [f"10.0.9.{n}" for n in range(1, 15)] and places(box) == before
        assert written_down(admin)[0]["networks"] == ["10.0.9.0/28"]
        # Pressed before the wall has said that it may not be searched, it refuses that as well; the choice is still there to mend.
        page.route("**/api/v1/discover/count", lambda route: None)
        typed.fill("8.8.8.0/24")
        search.click()
        expect(box.locator(".media-said.error")).to_contain_text("8.8.8.0/24 is not a private network")
        page.unroute("**/api/v1/discover/count")
        assert len(network.hosts) == 14 and places(box) == before
        # Closed and opened again the choice is as it was left, for as long as this page is open, and no longer.
        typed.fill("10.0.9.0/28")
        box.get_by_role("button", name="Close").click()
        box = the_box(page)
        expect(box.get_by_label("Another network")).to_have_value("10.0.9.0/28")
        assert not box.get_by_label("192.168.7.0/24").is_checked()
        box.get_by_role("button", name="Search").click()
        expect(box.get_by_role("button", name="Put the ticked ones in the list")).to_be_enabled()
        box.get_by_role("button", name="Networks").click()
        expect(box.get_by_label("10.0.5.0/26")).to_be_visible()
        box.get_by_role("button", name="Search").click()
        box.get_by_role("button", name="Put the ticked ones in the list").click()
        expect(top(page).get_by_label("Addresses")).to_have_value("https://10.0.9.8")
        page.reload()
        page.locator("#add-device").click()
        box = the_box(page)
        assert box.get_by_label("192.168.7.0/24").is_checked() and box.get_by_label("Another network").input_value() == ""


def test_a_main_network_that_is_not_looked_through_is_said(tmp_path: Path, browser: Browser, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    in_a_lab = [Interface(LAB, 15, "Ethernet", way_out=5), *INTERFACES]
    monkeypatch.setattr(networks, "interfaces", lambda: in_a_lab)
    monkeypatch.setattr(discover, "lan_ip", lambda: str(LAB))
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page)
        expect(box.locator(".find-list p.muted")).to_have_text(LEFT_OUT)
        # What is ticked can be searched as it is: the tailnet alone.
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said")).to_have_text("Asked 1 address on Tailscale. No KVM was found that is not on the wall already.")


def test_a_switch_in_the_cards_place_is_ticked_and_called_virtual(tmp_path: Path, browser: Browser, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    switch = Interface(HERE, 24, "vEthernet (LAN)", True, "Hyper-V Virtual Ethernet Adapter", way_out=25, for_card=True)
    monkeypatch.setattr(networks, "interfaces", lambda: [switch])
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        line = the_box(page).locator(".find-list .check").first
        expect(line).to_contain_text("vEthernet (LAN), the main network of the computer qKVM runs on, virtual (Hyper-V Virtual Ethernet Adapter)")
        expect(line.locator("input")).to_be_checked()


def test_no_network_is_ticked_where_every_adapter_is_virtual_and_it_is_said(tmp_path: Path, browser: Browser, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    # (A container's own network, and a VPN that all traffic leaves by: neither is asked before somebody ticks it.)
    monkeypatch.setattr(networks, "interfaces", lambda: [at("172.17.0.2", 16, "eth0", 10, True), at("10.8.0.6", 32, "wg0", 0, True)])
    monkeypatch.setattr(discover, "lan_ip", lambda: "10.8.0.6")
    monkeypatch.setattr(tailnet, "tailscale_command", lambda: None)
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page, to_search=False)
        why, lines, what, search = box.locator(".find-list p.muted"), box.locator(".find-list .check"), box.locator(".find-what"), box.get_by_role("button", name="Search")
        expect(why).to_have_text(NO_WAY)
        above, first = why.bounding_box(), lines.first.bounding_box()
        assert above and first and above["y"] + above["height"] <= first["y"]
        assert [line.locator("input").is_checked() for line in lines.all()] == [False, False]
        expect(lines.nth(0)).to_contain_text("eth0, virtual (Tunnel), the part of 172.17.0.0/16 around 172.17.0.2")
        expect(lines.nth(1)).to_contain_text("wg0, virtual (Tunnel), the 254 addresses around 10.8.0.6, as its size is not known")
        expect(what).to_have_text("Nothing is ticked. Tick a network, or type one.")
        expect(search).to_be_disabled()
        before = places(box)
        box.get_by_label("10.8.0.0/24").check()
        expect(what).to_have_text("Asks the 253 addresses of 10.8.0.0/24. This takes some seconds.")
        expect(search).to_be_enabled()
        assert network.hosts == [] and places(box) == before


def test_a_long_search_says_how_far_it_is_and_is_stopped(tmp_path: Path, browser: Browser, network: Network) -> None:  # noqa: F811
    network.kvms, network.takes = {"192.168.7.2"}, 0.8
    with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page)
        before = places(box)
        box.get_by_label("Another network").fill("10.0.8.0/23")
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said.working")).to_have_text(re.compile(r"Asking 192\.168\.7\.0/24: \d+ of 764 addresses done\."))
        assert places(box) == before and box.get_by_label("Another network").is_disabled()
        box.get_by_role("button", name="Stop").click()
        expect(box).to_contain_text(re.compile(r"The search was stopped after \d+ of its 764 addresses\."))
        expect(box.locator(".media-said")).to_contain_text("1 KVM not on the wall yet.")
        expect(box.get_by_role("button", name="Stop")).to_be_disabled()
        assert places(box) == before and len(network.hosts) < 764
        # The box closed while it looks stops it as well: nobody is there for what it finds.
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said.working")).to_contain_text("addresses done")
        box.get_by_role("button", name="Close").click()
        until = time.monotonic() + 10
        while admin.get("/api/v1/discover").json()["search"]["running"]:
            assert time.monotonic() < until, "it went on for nobody"
            time.sleep(0.1)
        assert [entry["note"] for entry in written_down(admin)] == ["stopped by whoever asked for it"] * 2


def test_a_page_loaded_anew_takes_its_search_up_again(tmp_path: Path, browser: Browser, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    network.kvms, network.takes = {"100.64.0.9"}, 2.0  # (the last that is asked)
    monkeypatch.setattr(server.Looking, "LEFT", 4.0)
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        the_box(page).get_by_role("button", name="Search").click()
        expect(page.locator(".media-said.working")).to_contain_text("addresses done")
        page.reload()
        page.locator("#add-device").click()
        find = page.get_by_role("button", name="Find KVMs on my network")
        find.click()
        expect(page.locator(".media-said.working")).to_contain_text("addresses done")
        # This box only follows it: closed, it stops nothing, and opened again it follows on.
        top(page).get_by_role("button", name="Close").click()
        expect(page.locator("dialog.finder")).to_have_count(0)
        find.click()
        expect(page.locator(".media-said.working")).to_contain_text("addresses done")
        expect(page.locator(".media-said")).to_have_text("Asked 254 addresses on 192.168.7.0/24 and Tailscale. 1 KVM not on the wall yet.")


def test_a_search_whose_request_is_cut_off_on_its_way_is_followed_to_its_end(tmp_path: Path, browser: Browser, network: Network) -> None:  # noqa: F811
    # (A proxy between the page and the wall that gives a request up after a minute, say: the wall goes on, for the same account.)
    network.kvms, network.takes = {"192.168.7.31"}, 0.6
    with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        beyond: list[threading.Thread] = []

        def cut(route: Route) -> None:
            if route.request.method != "POST":
                route.continue_()
                return
            beyond.append(threading.Thread(target=admin.post, args=("/api/v1/discover",), daemon=True))
            beyond[0].start()
            route.fulfill(status=504, content_type="text/html", body="<html>504 Gateway Time-out</html>")

        page.route("**/api/v1/discover", cut)
        page.locator("#add-device").click()
        box = the_box(page)
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said")).to_have_text("Asked 254 addresses on 192.168.7.0/24 and Tailscale. 1 KVM not on the wall yet.")
        beyond[0].join(10)
        assert len(beyond) == 1  # (followed, and not asked for again)


def test_a_search_that_never_began_is_not_answered_with_the_one_before_it(tmp_path: Path, browser: Browser, network: Network) -> None:  # noqa: F811
    # (What a search found is kept for two minutes, for a page that did not get it.)
    network.kvms = {"10.0.9.8"}
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        box = the_box(page)
        box.get_by_label("Another network").fill("10.0.9.0/28")
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said")).to_contain_text("1 KVM not on the wall yet.")
        page.route("**/api/v1/discover", lambda route: route.abort() if route.request.method == "POST" else route.continue_())
        box.get_by_role("button", name="Networks").click()
        box.get_by_label("Another network").fill("10.0.10.0/28")
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said.error")).to_contain_text("qKVM")  # (that it does not answer, in the page's words for it)
        expect(box.get_by_role("button", name="Put the ticked ones in the list")).to_be_disabled()
        expect(box.get_by_role("button", name="Search")).to_be_enabled()


def test_the_page_says_where_it_looks_before_it_does_and_waits_for_a_long_search(tmp_path: Path, browser: Browser, network: Network, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    # On a network where most addresses answer nothing a search took longer than the page's ordinary patience, 30 s: it said
    # "qKVM took too long to answer", and what the wall had found was never shown. (This test waits as long as that, and a bit.)
    async def targets(netbird: object = None, choice: object = None) -> Wanted:
        await asyncio.sleep(32)
        return Wanted([Target("127.0.0.9", "http://127.0.0.1:9", "http://127.0.0.1:9", "rack-kvm")], ["test network"], [])

    async def a_kvm(client: Any, target: Target) -> dict[str, Any]:
        return {"address": target.host, "kind": "kvmd", "url": target.kvmd, "name": target.name}

    monkeypatch.setattr(discover, "targets", targets)
    monkeypatch.setattr(discover, "_what_is", a_kvm)
    with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        given_up: list[str] = []
        page.on("requestfailed", lambda request: given_up.append(request.method))
        box = the_box(page)
        expect(box.locator(".find-what")).to_contain_text("Asks the 253 addresses of 192.168.7.0/24, and the machines of Tailscale.")
        box.get_by_role("button", name="Search").click()
        expect(box.locator(".media-said.working")).to_have_text("Asking which machines there are...")
        expect(box.locator(".media-said")).to_have_text("Asked 1 address on test network. 1 KVM not on the wall yet.", timeout=60_000)
        expect(box.locator(".find-list")).to_contain_text("rack-kvm")
        assert given_up == []  # (it was the page's own patience that lasted, not its second way to the answer)


def test_a_search_of_another_admins_is_said_and_can_be_stopped(tmp_path: Path, browser: Browser, network: Network) -> None:  # noqa: F811
    network.takes = 2.0
    with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page, contextlib.ExitStack() as beside:
        sign_in(page, live)
        account(admin, "ada", "admin")  # type: ignore[arg-type]
        ada = beside.enter_context(httpx.Client(base_url=live.url, headers=CSRF, timeout=30))
        assert ada.post("/api/v1/login", json={"name": "ada", "password": OTHER}).status_code == 200
        theirs = beside.enter_context(Beside(ada))
        wait_until(lambda: len(network.hosts) > 0, "it never began")
        page.locator("#add-device").click()
        box = the_box(page)
        said, stop, search = box.locator(".media-said"), box.get_by_role("button", name="Stop"), box.get_by_role("button", name="Search")
        words = "ada is looking for KVMs just now. One search runs at a time: Stop ends that one."
        expect(said).to_have_text(words)
        search.click()
        expect(said).to_have_text(words)
        expect(stop).to_be_enabled()
        stop.click()
        expect(said).to_have_text("The search of ada is stopped.")
        expect(stop).to_be_disabled()
        assert theirs.answer().json()["stopped"] is True
        network.takes = 0.0
        search.click()
        expect(said).to_contain_text("Asked 254 addresses")


@pytest.mark.parametrize("how", ["Stop", "Close"])
def test_a_stop_that_overtakes_the_search_on_its_way_ends_it(tmp_path: Path, browser: Browser, network: Network, how: str) -> None:  # noqa: F811
    # (Two requests, and the second may be there first: "No search is running". With the box closed nobody was left to press
    # Stop again, and the search held up everybody else's to its end.)
    network.takes = 1.0
    with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        held: list[Route] = []
        page.route("**/api/v1/discover", lambda route: held.append(route) if route.request.method == "POST" else route.continue_())
        page.locator("#add-device").click()
        box = the_box(page)
        box.get_by_role("button", name="Search").click()
        with page.expect_response(lambda reply: reply.request.method == "DELETE" and reply.status == 404):
            box.get_by_role("button", name=how).click()
        assert len(held) == 1 and network.hosts == []
        with page.expect_response(lambda reply: reply.request.method == "DELETE" and reply.status == 200):
            held[0].continue_()
        until = time.monotonic() + 5
        while (admin.get("/api/v1/discover").json()["search"] or {}).get("running"):
            assert time.monotonic() < until, "it went on for nobody"
            time.sleep(0.1)
        assert len(network.hosts) < 254
        if how == "Stop":
            expect(box).to_contain_text("The search was stopped")
            expect(box.get_by_role("button", name="Stop")).to_be_disabled()
