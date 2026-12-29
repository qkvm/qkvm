"""The page, in a browser: what a person presses, and what they then see.

Every other test here asks the program as a script would, over HTTP. None of them runs the page's own
script, and that is where a person meets the wall. Here a real browser is driven through it, against the
app on a port of its own and stand-in KVMs. Three things are held for every page of every test, whatever
else it is about: the script throws nothing, it breaks none of the rules the server sets for the page
(the Content-Security-Policy), and it asks nobody but its own wall for anything.

Needs Playwright and a browser for it. Both are for these tests only and nothing a wall is installed
with; where they are missing the tests are skipped:

    pip install playwright && python -m playwright install chromium
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Error, Locator, Page, Request, expect, sync_playwright

from qkvm import exchange, kvm, update, vault
from tests import PREPARING
from tests.fake_amt import AmtState, FakeAmt
from tests.fake_jetkvm import FakeJetKvm, JetState
from tests.fake_kvm import FakeKvm, FakeState
from tests.fake_redfish import BmcState, FakeBmc
from tests.scripted_device import Scripted, as_json
from tests.test_hardening import KEPT_AS_THE_PROGRAM, LiveWall
from tests.test_totp import code_for, switch_on
from tests.test_users import OTHER
from tests.test_wall import CSRF, PASSWORD, closed_port

DEVICE_PASSWORD = FakeState().password
PATIENCE = 15_000  # milliseconds something on the page may take to come, on a machine that is busy with other things
# A page itself may take longer: with all its cores busy Chromium has stood still for 15 seconds, before it connected at all
# (at opening its first UDP socket, by its own log; the wall had nothing to do). That says nothing about the wall.
LOADING = 120_000
expect.set_options(timeout=PATIENCE)


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault, "SCRYPT_N", 2**12)
    monkeypatch.setattr(kvm, "FRAME_MIN_AGE", 0)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "STATUS_FIRST_WAIT", 10)
    monkeypatch.setattr(kvm, "FIRST_CONTACT_WAIT", 10)
    monkeypatch.setattr(kvm, "PICTURE_PATIENCE", 10)
    monkeypatch.setattr(update, "DEFAULT_REPO", "")  # tests never ask the real GitHub for releases


@pytest.fixture(scope="module")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        try:
            chromium = playwright.chromium.launch()
        except Error as ex:
            if os.environ.get("CI"):
                raise  # where these tests are meant to run, a browser that is missing is a failure and no reason to skip
            pytest.skip(f"no browser for Playwright (python -m playwright install chromium): {str(ex).splitlines()[0]}")
        yield chromium
        chromium.close()


@pytest.fixture
def fakes() -> Iterator[list[FakeKvm]]:
    """Two stand-in KVMs: one with a power board, both with a picture."""
    made = [FakeKvm(FakeState(atx=True)).start(), FakeKvm(FakeState(colour=(135, 74, 32), hostname="mail")).start()]
    yield made
    for fake in made:
        fake.stop()


@contextmanager
def a_wall(data: Path, *devices: tuple[str, FakeKvm], **options: Any) -> Iterator[tuple[LiveWall, httpx.Client]]:
    """A wall on a port of its own with its first account made, and that account as a script beside the browser."""
    with LiveWall(data, **KEPT_AS_THE_PROGRAM) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        for name, fake in devices:
            reply = admin.post("/api/v1/devices", json={"url": fake.url, "password": DEVICE_PASSWORD, "name": name, **options})
            assert reply.status_code == 201, reply.text
        yield live, admin


class Watch:
    """What a page did besides what it was asked to."""

    def __init__(self, page: Page, origin: str) -> None:
        self.thrown: list[str] = []
        self.against_the_rules: list[str] = []
        self.elsewhere: list[str] = []
        self.errors_of_the_wall: list[str] = []
        ours = (origin + "/", "data:", "blob:")
        page.on("pageerror", lambda error: self.thrown.append(str(error)))
        page.on("console", lambda said: self.against_the_rules.append(said.text) if "Content Security Policy" in said.text else None)
        page.on("request", lambda request: None if request.url.startswith(ours) else self.elsewhere.append(request.url))
        page.on("response", lambda reply: self.errors_of_the_wall.append(f"{reply.status} {reply.url}") if reply.status == 500 else None)

    def said(self) -> str:
        found = {
            "the page's script threw": self.thrown,
            "the page broke its own Content-Security-Policy": self.against_the_rules,
            "the page asked somebody other than its wall": self.elsewhere,
            "the wall answered with an error of its own": self.errors_of_the_wall,
        }
        return "; ".join(f"{what}: {which}" for what, which in found.items() if which)


@contextmanager
def looking(browser: Browser, live: LiveWall, **options: Any) -> Iterator[Page]:
    """A browser of its own (cookies, storage), looking at this wall. What it must never do is checked when it is done."""
    context = browser.new_context(**options)
    context.set_default_timeout(PATIENCE)
    context.set_default_navigation_timeout(LOADING)
    page = context.new_page()
    watch = Watch(page, live.url)
    try:
        yield page
    except BaseException as ex:
        if watch.said():
            ex.add_note(watch.said())  # why a button never came is often said here
        raise
    finally:
        context.close()
    assert not watch.said(), watch.said()


def sign_in(page: Page, live: LiveWall, password: str = PASSWORD, name: str = "", then: str = "") -> None:
    given = PREPARING * 1000
    page.goto(live.url + "/" + then, timeout=given)
    if name:
        page.locator("#auth-card input[autocomplete=username]").fill(name, timeout=given)
    page.locator("#auth-card input[type=password]").fill(password, timeout=given)
    page.get_by_role("button", name="Sign in").click(timeout=given)
    expect(page.locator("#shell")).to_be_visible(timeout=given)


def top(page: Page) -> Locator:
    """The dialog that lies on top: the only one anything can be pressed in."""
    return page.locator("dialog[open]").last


def told(page: Page, text: str) -> None:
    """The page said so, in one of the notices at its edge."""
    expect(page.locator("#toasts .toast", has_text=text).first).to_be_visible()


@contextmanager
def the_wall_as_it_was(page: Page) -> Iterator[list[Any]]:
    """The page keeps the wall it has while this lasts: what it fetches of a newer one waits (it is yielded), and is let through
    at the end. The page looks at every machine every few seconds, and by itself closes a question about a tile that an edit
    has put another machine under; a test of what a yes given before that does must not depend on which comes first."""
    fetched: list[Any] = []
    page.route("**/api/v1/wall", lambda route: fetched.append(route))
    yield fetched
    for route in fetched:
        route.continue_()
    page.unroute("**/api/v1/wall")


def tile(page: Page, name: str) -> Locator:
    return page.locator(f'#wall article[aria-label="{name}. Press Enter to enlarge."]')


def settings(page: Page, tab: str) -> Locator:
    """Settings, opened from its button, at one of its sections. What comes back is the section."""
    page.locator("#open-settings").click()
    top(page).locator(f'[role=tab][data-tab="{tab}"]').click()
    pane = top(page).locator("[role=tabpanel]")
    expect(pane.locator("p.loading")).to_have_count(0)
    return pane


def until(page: Page, happened: Callable[[], bool], or_else: str) -> None:
    """Waits for something that happens outside the page (at a stand-in device), while the page carries on."""
    for _ in range(150):
        if happened():
            return
        page.wait_for_timeout(100)
    raise AssertionError(or_else)


WHOLE = """el => { const r = el.getBoundingClientRect(), at = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
  return r.top >= 0 && r.bottom <= innerHeight && at !== null && (el.contains(at) || at.contains(el)); }"""


def wheeled_to(page: Page, what: Locator, turn: int) -> None:
    """The wheel, over the middle of the window, brings this whole into sight; `turn` is one notch of it, below zero for up."""
    size = page.viewport_size
    assert size is not None
    page.mouse.move(size["width"] / 2, size["height"] / 2)

    def in_sight() -> bool:
        if what.evaluate(WHOLE):
            return True
        page.mouse.wheel(0, turn)
        return False

    until(page, in_sight, f"the wheel does not bring {what} into sight")


ASK = """async ([method, path, body]) => (await fetch(path, { method, cache: 'no-store',
  headers: { 'X-QKVM': '1', 'Content-Type': 'application/json' }, body: body === null ? undefined : JSON.stringify(body) })).status"""


def asks(page: Page, method: str, path: str, body: Any = None) -> int:
    """What the wall answers when this page's own script asks, with everything the page has: the number."""
    return int(page.evaluate(ASK, [method, path, body]))


def test_the_first_run_from_a_password_to_a_picture(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with LiveWall(tmp_path) as live, looking(browser, live) as page:
        page.goto(live.url)
        expect(page.get_by_role("heading", name="Create your password")).to_be_visible()
        both = page.locator("#auth-card input[type=password]")
        both.nth(0).fill(PASSWORD)
        both.nth(1).fill(PASSWORD + " not the same")
        page.get_by_role("button", name="Continue").click()
        expect(page.locator("#auth-card p.error")).to_be_visible()  # two passwords that differ make no account
        assert httpx.get(live.url + "/api/v1/session").json()["initialized"] is False
        both.nth(1).fill(PASSWORD)
        page.get_by_role("button", name="Continue").click()

        # The recovery key is shown this once, and there is no going on until it is said to be kept.
        expect(page.get_by_role("heading", name="Keep your recovery key")).to_be_visible()
        key = page.get_by_label("Recovery key", exact=True).input_value()
        assert len(key) >= 20
        onward = page.get_by_role("button", name="Continue")
        expect(onward).to_be_disabled()
        page.get_by_label("I have saved the recovery key").check()
        onward.click()

        expect(page.get_by_role("heading", name="Where should qKVM be reachable?")).to_be_visible()
        page.get_by_role("button", name="Continue").click()

        expect(page.get_by_role("heading", name="Add your KVMs")).to_be_visible()
        page.locator("#auth-card textarea").fill(fakes[0].url)
        page.locator("#auth-card input[type=password]").fill(DEVICE_PASSWORD)
        page.get_by_role("button", name="Check and add").click()
        expect(page.locator("#auth-card ul.results li.ok")).to_contain_text("added")
        page.get_by_role("button", name="Finish").click()

        # The wall, with the one KVM on it and its picture drawn.
        expect(page.locator("#wall article.has-frame")).to_have_count(1)
        expect(page.locator("#wall article")).to_have_attribute("data-state", "online")

        # The key the page showed is the key: it sets a new password.
        reset = httpx.post(live.url + "/api/v1/recover", headers=CSRF, json={"recovery_key": key, "new_password": OTHER})
        assert reset.status_code == 200, reset.text


@pytest.mark.parametrize("size", [(1920, 950), (1280, 640), (390, 760)], ids=["a screen", "a small window", "a phone"])
def test_the_last_step_of_the_first_run_has_its_buttons_in_sight(tmp_path: Path, browser: Browser, fakes: list[FakeKvm], size: tuple[int, int]) -> None:
    # "Finish" was under the lower edge of the window on a screen of 1920 by 1080, and nothing said that there was more.
    with a_wall(tmp_path) as (live, _), looking(browser, live, viewport={"width": size[0], "height": size[1]}) as page:
        sign_in(page, live)
        page.evaluate("setupNetwork()")
        # (Where it listens, and no word on how: with HTTPS on it said "http://127.0.0.1" all the same.)
        expect(page.locator("#auth-card")).to_contain_text("127.0.0.1, always on")
        expect(page.locator("#auth-card")).not_to_contain_text("http://")
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_role("heading", name="Add your KVMs")).to_be_visible()
        finish, add = (page.get_by_role("button", name=name) for name in ("Finish", "Check and add"))
        for button in (finish, add):
            expect(button).to_be_in_viewport(ratio=1)
            place = button.bounding_box()
            assert place is not None and page.evaluate("([x, y]) => document.elementFromPoint(x, y).textContent", [place["x"] + place["width"] / 2, place["y"] + place["height"] / 2]) == button.inner_text()
        # Nothing of what scrolls shows under them, down to the window's edge.
        assert page.evaluate("[2, 8, 14].every(up => document.elementFromPoint(document.querySelector('#auth-card .foot').getBoundingClientRect().x + 90, innerHeight - up).closest('.foot'))")
        page.locator("#auth-card textarea").fill(f"{fakes[0].url}\n{fakes[1].url}")
        page.locator("#auth-card input[type=password]").fill(DEVICE_PASSWORD)
        add.click()
        said = page.locator("#auth-card ul.results li")
        expect(said.nth(1)).to_have_class("ok")
        expect(said.nth(1)).to_be_in_viewport(ratio=1)
        line, foot = said.nth(1).bounding_box(), page.locator("#auth-card .foot").bounding_box()
        assert line is not None and foot is not None and line["y"] + line["height"] <= foot["y"] + 1, (line, foot)
        expect(finish).to_be_in_viewport(ratio=1)
        finish.click()
        expect(page.locator("#wall article")).to_have_count(2)


def test_no_browser_draws_a_second_eye_in_a_password_box() -> None:
    # (Edge's own, which no other browser has: it is asked of the styles, as the tests' browser cannot show it.)
    rules = (Path(vault.__file__).parent / "static" / "app.css").read_text(encoding="utf-8")
    assert re.search(r"^\.password-box input::-ms-reveal \{ display: none; \}", rules, re.MULTILINE)


@pytest.mark.parametrize(("width", "height"), [(1366, 620), (844, 390)], ids=["a laptop", "a phone on its side"])
def test_all_of_the_first_runs_last_step_can_be_reached_in_a_low_window(tmp_path: Path, browser: Browser, width: int, height: int) -> None:
    # The card is higher than these windows. Its top stood over the window's edge, with no way to it: "What to add" and, on a
    # phone, the addresses were there and could not be seen.
    with LiveWall(tmp_path) as live, looking(browser, live, viewport={"width": width, "height": height}) as page:
        page.goto(live.url)
        for box in (0, 1):
            page.locator("#auth-card input[type=password]").nth(box).fill(PASSWORD)
        page.get_by_role("button", name="Continue").click()
        page.get_by_label("I have saved the recovery key").check()
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_role("heading", name="Where should qKVM be reachable?")).to_be_visible()
        page.get_by_role("button", name="Continue").click()
        heading = page.get_by_role("heading", name="Add your KVMs")
        expect(heading).to_be_visible()
        wheeled_to(page, page.get_by_role("button", name="Finish"), 40)
        for what in (page.locator("#auth-card textarea"), page.locator("#auth-card select"), heading, page.locator("#auth-card .steps")):
            wheeled_to(page, what, -40)
        wheeled_to(page, page.get_by_role("button", name="Finish"), 40)


def test_signing_in_with_a_wrong_password_and_then_the_right_one(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, _), looking(browser, live) as page:
        page.goto(live.url)
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        assert "Build server" not in page.content()  # nothing of the wall is in the page of somebody who is not signed in
        page.locator("#auth-card input[type=password]").fill("not the password at all")
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#auth-card p.error")).to_be_visible()
        expect(page.locator("#shell")).to_be_hidden()
        assert page.locator("#wall article").count() == 0

        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#wall article")).to_have_count(2)
        expect(page.locator("#wall article.has-frame")).to_have_count(2)
        expect(page.locator("#auth")).to_be_hidden()

        # What signs this browser in is out of reach of any script in the page, and goes to no other site.
        assert page.evaluate("document.cookie") == ""
        cookies = page.context.cookies()
        assert len(cookies) == 1 and cookies[0]["httpOnly"] is True and cookies[0]["sameSite"] == "Strict", cookies
        kept = page.evaluate("JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
        assert PASSWORD not in kept and cookies[0]["value"] not in kept, kept

        # A page fetched again is still signed in; the password is asked once.
        page.reload()
        expect(page.locator("#wall article")).to_have_count(2)


MARKUP = '<img src=x onerror="window.reached=1">'
NAMED = '<b onclick="window.reached=3">Build</b> server'
NOTHING_MADE_OF_IT = "img[src='x'], [onerror], [onclick], b[onclick], script:not([src]), u, i.rack"


def test_what_a_device_or_a_person_wrote_is_shown_as_it_was_written(tmp_path: Path, browser: Browser) -> None:
    # A device says what it is called and what it is; an import file brings names; an admin types them. All of
    # it ends up in the page, and none of it is anything but text there.
    fake = FakeKvm(FakeState(model=MARKUP, hostname="<script>window.reached=2</script>", atx=True)).start()
    try:
        with a_wall(tmp_path, (NAMED, fake), group="<i class=rack>Rack</i>") as (live, admin), looking(browser, live) as page:
            made = admin.post("/api/v1/actions", json={"name": "<u>Lock</u>", "kind": "keys", "keys": "MetaLeft,KeyL"})
            assert made.status_code == 201, made.text
            sign_in(page, live)

            def nothing_was_made_of_it() -> None:
                assert page.evaluate("window.reached") is None
                assert page.locator(NOTHING_MADE_OF_IT).count() == 0

            expect(page.locator("#wall article .name")).to_have_text(NAMED)
            expect(page.locator("#wall article")).to_have_attribute("data-state", "online")
            nothing_was_made_of_it()

            page.get_by_role("button", name=f"Actions for {NAMED}").click()
            expect(top(page).locator("h2")).to_have_text(NAMED)
            expect(top(page).locator("p.muted").first).to_contain_text(MARKUP)  # what the device says it is
            expect(top(page).get_by_role("button", name="<u>Lock</u>")).to_be_visible()
            nothing_was_made_of_it()
            top(page).get_by_role("button", name="Lock screen").click()
            told(page, f"{NAMED}: Win+L sent")
            top(page).get_by_role("button", name="Ctrl+Alt+Del").click()
            expect(top(page).locator("p").first).to_have_text(f"Ctrl+Alt+Del on {NAMED}?")
            nothing_was_made_of_it()
            top(page).get_by_role("button", name="Cancel").click()
            top(page).get_by_role("button", name="Enlarge").click()
            expect(page.locator("#focus-name")).to_have_text(NAMED)
            nothing_was_made_of_it()
            page.keyboard.press("Escape")
            expect(page.locator("#focus")).to_be_hidden()

            expect(page.locator("#group option", has_text="Rack")).to_have_text("<i class=rack>Rack</i>")
            for tab in ("devices", "actions", "activity"):
                pane = settings(page, tab)
                expect(pane).to_contain_text({"devices": NAMED, "actions": "<u>Lock</u>", "activity": NAMED}[tab])
                nothing_was_made_of_it()
                top(page).get_by_role("button", name="Close").click()
                expect(page.locator("dialog[open]")).to_have_count(0)
    finally:
        fake.stop()


def test_a_picture_that_is_none_is_said_on_its_tile_and_troubles_no_other(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # It begins as a picture does and says a size, which is all the wall looks at before passing it on: the
    # browser is the one that has to read it.
    broken = b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4, "big") + b"IHDR" + (640).to_bytes(4, "big") + (360).to_bytes(4, "big") + bytes(range(256)) * 40
    odd = FakeKvm(FakeState(picture=broken)).start()
    try:
        with a_wall(tmp_path, ("Odd one", odd), ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_class(re.compile(r"\bhas-frame\b"))
            expect(tile(page, "Odd one").locator(".veil")).to_contain_text("The KVM sent a picture that could not be shown")
            expect(tile(page, "Odd one")).not_to_have_class(re.compile(r"\bhas-frame\b"))
            # Enlarged, the same is said, and stepping on from it shows the next one's picture.
            tile(page, "Odd one").focus()
            page.keyboard.press("Enter")
            expect(page.locator("#focus-veil")).to_contain_text("could not be shown")
            page.keyboard.press("ArrowRight")
            expect(page.locator("#focus-name")).to_have_text("Build server")
            page.wait_for_function("() => document.querySelector('#focus-canvas').width > 1")
            expect(page.locator("#toasts .toast.error")).to_have_count(0)
    finally:
        odd.stop()


def test_a_key_is_sent_at_a_click_and_what_can_cost_work_only_after_a_yes(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    fake = fakes[0]
    with a_wall(tmp_path, ("Build server", fake)) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
        page.get_by_role("button", name="Actions for Build server").click()
        menu = top(page)
        menu.get_by_role("button", name="Lock screen").click()
        told(page, "Build server: Win+L sent")
        assert fake.state.actions == ["shortcut MetaLeft,KeyL"]

        def asked_first(button: str, sent: str, warning: str = "") -> None:
            """Pressed, it asks. "Cancel" sends nothing; the button that names the thing sends it, once."""
            before = list(fake.state.actions)
            menu.get_by_role("button", name=button).click()
            expect(page.locator("dialog[open]")).to_have_count(2)
            expect(top(page).locator("h2")).to_have_text(button)
            if warning:
                expect(top(page).locator(".note.warn")).to_have_text(warning)
            top(page).get_by_role("button", name="Cancel").click()
            expect(page.locator("dialog[open]")).to_have_count(1)
            page.wait_for_timeout(400)
            assert fake.state.actions == before  # not sent
            menu.get_by_role("button", name=button).click()
            page.keyboard.press("Escape")  # nor by the key that closes a dialog
            expect(page.locator("dialog[open]")).to_have_count(1)
            page.wait_for_timeout(400)
            assert fake.state.actions == before
            menu.get_by_role("button", name=button).click()
            top(page).locator(".actions button").last.click()
            until(page, lambda: fake.state.actions != before, f"{button}: never sent")
            expect(page.locator("dialog[open]")).to_have_count(1)
            assert fake.state.actions == before + [sent], fake.state.actions

        asked_first("Ctrl+Alt+Del", "shortcut ControlLeft,AltLeft,Delete")
        asked_first("Press reset button", "atx reset", "A hard reset. Unsaved work is lost.")
        # (The stand-in's picture is none that can be compared: never a plain "done" for what nobody looked at.)
        # A note, and no warning: it looks as "done" does.
        seen = page.locator("#toasts .toast", has_text="Build server: pressed; qKVM did not see what became of it: look at the machine before pressing again")
        expect(seen.first).to_have_class(re.compile(r"\bok\b"))
        expect(page.locator("#toasts .toast.error")).to_have_count(0)
        asked_first("Hold power button", "atx power_long", "A long press cuts the power. Unsaved work is lost.")


def test_a_menu_opened_before_its_tile_was_pointed_elsewhere_sends_nothing_there(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The outside review 6.2 re-check, R1.) A menu stays open while the wall is fetched again, and its buttons that act at a click
    # sent what the tile was at by the time of the click: Lock screen in the menu headed "Build server" went to the machine
    # an admin's edit had put under the tile meanwhile. The menu sends the machine it was opened for; the wall refuses it.
    # (The second re-check, H1.) Its question named the tile as it was by the click, the request the machine the menu was
    # opened for: once the wall is fetched again, a menu and its question whose tile is at another machine are closed.
    first, second = fakes
    spare = FakeKvm().start()
    try:
        with a_wall(tmp_path, ("Build server", first)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
            page.get_by_role("button", name="Actions for Build server").click()
            menu = top(page)
            device = admin.get("/api/v1/wall").json()["devices"][0]["id"]
            # Clicked before the wall is fetched again: the machine the menu was opened for goes with it, and is refused.
            with the_wall_as_it_was(page) as fetched:
                edited = admin.put(f"/api/v1/devices/{device}", json={"name": "Build server", "url": second.url, "username": "admin", "password": DEVICE_PASSWORD})
                assert edited.status_code == 200, edited.text
                menu.get_by_role("button", name="Lock screen").click()
                told(page, "Build server: ")
                until(page, lambda: bool(fetched), "the page never fetched the wall again")
            page.wait_for_timeout(400)
            assert first.state.actions == [] and second.state.actions == [], (first.state.actions, second.state.actions)
            told(page, "Nothing was sent")
            expect(page.locator("dialog[open]")).to_have_count(0)  # (the menu it was clicked in is out of date)
            # Opened anew, with a question open from it: an edit puts the first KVM back under the tile, and one more KVM added
            # elsewhere has the wall fetch every tile again at its next look. Both are closed, and nothing is sent.
            page.get_by_role("button", name="Actions for Build server").click()
            top(page).get_by_role("button", name="Ctrl+Alt+Del").click()
            expect(page.locator("dialog[open]")).to_have_count(2)
            expect(top(page).locator("p").first).to_have_text("Ctrl+Alt+Del on Build server?")
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "Build server", "url": first.url, "username": "admin", "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text
            assert admin.post("/api/v1/devices", json={"url": spare.url, "password": DEVICE_PASSWORD, "name": "Spare"}).status_code == 201
            expect(tile(page, "Spare")).to_have_count(1)
            expect(page.locator("dialog[open]")).to_have_count(0)
            page.wait_for_timeout(400)
            assert first.state.actions == [] and second.state.actions == [], (first.state.actions, second.state.actions)
    finally:
        spare.stop()


def test_keys_from_a_menu_opened_while_another_input_was_on_screen_are_not_sent(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The outside review 6.2 re-check, R2.) On a KVM with several inputs the menu says keys go to the computer on screen. Switched at
    # the KVM's own buttons while the menu was open, its Lock screen went to the other computer. It names the input it showed.
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=0)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            lit = tile(page, "Rack KVM").locator(".ports button")
            expect(lit.nth(0)).to_have_attribute("aria-pressed", "true")
            page.get_by_role("button", name="Actions for Rack KVM").click()
            menu = top(page)
            several.state.active_port = 1  # (switched at the KVM itself)
            expect(lit.nth(1)).to_have_attribute("aria-pressed", "true")
            menu.get_by_role("button", name="Lock screen").click()
            told(page, "Rack KVM: ")
            page.wait_for_timeout(400)
            assert several.state.actions == []
            told(page, "Nothing was sent")
            expect(page.locator("dialog[open]")).to_have_count(0)
            # Opened again, its buttons go to the computer on screen now.
            page.get_by_role("button", name="Actions for Rack KVM").click()
            top(page).get_by_role("button", name="Lock screen").click()
            told(page, "Rack KVM: Win+L sent")
            assert several.state.actions == ["shortcut MetaLeft,KeyL"]
    finally:
        several.stop()


def test_a_kvm_with_several_inputs_is_offered_no_keys_while_it_cannot_be_told_which_is_on_screen(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The outside review 6.2 second re-check, H3.) Its switch stopped answering: the port buttons went from its tile, and its menu went
    # on offering Lock screen, which named no input and went to whichever computer was on screen. None is offered then.
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=0)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            lit = tile(page, "Rack KVM").locator(".ports button")
            expect(lit.nth(0)).to_have_attribute("aria-pressed", "true")
            several.state.switch_fails = 10**6  # (its switch answers 502 from now on)
            expect(lit).to_have_count(0)
            page.get_by_role("button", name="Actions for Rack KVM").click()
            menu = top(page)
            expect(menu).to_contain_text("qKVM cannot tell which computer this KVM shows")
            for name in ("Lock screen", "Ctrl+Alt+Del", "Send keys...", "Type text..."):
                expect(menu.get_by_role("button", name=name)).to_have_count(0)
            page.keyboard.press("Escape")
            expect(page.locator("dialog[open]")).to_have_count(0)
            # Its switch answers again: the menu offers them, and they name the input lit.
            several.state.switch_fails = 0
            expect(lit.nth(0)).to_have_attribute("aria-pressed", "true")
            sent: list[Any] = []
            page.on("request", lambda request: sent.append(request.post_data_json) if request.method == "POST" and request.url.endswith("/actions") else None)
            page.get_by_role("button", name="Actions for Rack KVM").click()
            top(page).get_by_role("button", name="Lock screen").click()
            told(page, "Rack KVM: Win+L sent")
            assert several.state.actions == ["shortcut MetaLeft,KeyL"]
            assert [body.get("input") for body in sent] == [0], sent
    finally:
        several.stop()


def test_every_keyboard_action_the_page_sends_names_the_input_or_says_the_kvm_has_one(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The outside review 6.2 narrow look at the third re-check's fixes, HIGH 5.) Keys for a KVM the page took for one of a single input
    # named nothing: the wall could not tell them from a script's, and sent them wherever they landed. They say so now
    # (`one_input`), which the wall holds them to; keys for a KVM with several name the input lit. Never neither.
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=0)).start()
    desk = FakeKvm(FakeState()).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several), ("Desk", desk)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Rack KVM").locator(".ports button").nth(0)).to_have_attribute("aria-pressed", "true")
            expect(page.locator('#wall article[data-state="online"]')).to_have_count(2)
            sent: list[Any] = []
            page.on("request", lambda request: sent.append(request.post_data_json) if request.method == "POST" and request.url.endswith("/actions") else None)
            for name in ("Rack KVM", "Desk"):
                page.get_by_role("button", name=f"Actions for {name}").click()
                top(page).get_by_role("button", name="Lock screen").click()
                told(page, f"{name}: Win+L sent")
                page.keyboard.press("Escape")  # (the menu stays open after a button that acts at a click)
                expect(page.locator("dialog[open]")).to_have_count(0)
            assert [(body.get("input"), body.get("one_input")) for body in sent] == [(0, None), (None, True)], sent
            assert several.state.actions == ["shortcut MetaLeft,KeyL"] and desk.state.actions == ["shortcut MetaLeft,KeyL"]
    finally:
        several.stop()
        desk.stop()


# Holds every answer to the page's question of how the machines are (GET /api/v1/status) until the test lets them go.
HOLD_THE_STATUS = """(() => {
    const original = window.fetch.bind(window);
    const gate = new Promise(resolve => { window.letTheStatusGo = resolve; });
    window.fetch = async (...given) => {
        const answer = await original(...given);
        if (new URL(answer.url).pathname === '/api/v1/status') {
            window.statusHeld = true;
            await gate;
        }
        return answer;
    };
})()"""

KEYBOARD_BUTTONS = ("Lock screen", "Ctrl+Alt+Del", "Send keys...", "Type text...")


def test_a_menu_opened_before_the_page_has_word_of_a_kvm_with_several_inputs_offers_no_keys_that_name_none(tmp_path: Path, browser: Browser) -> None:
    # (The outside review 6.2 third re-check, H1.) The wall knew the KVM has several inputs; the page, just opened, had no status of it
    # yet, and its menu offered Lock screen, which named no input and would have gone to whichever computer was on screen. Its
    # keys wait for the page's word of the machine; a menu opened before then offers none, and is closed once it comes.
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=0)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, admin), looking(browser, live) as page:
            until(page, lambda: next(iter(admin.get("/api/v1/status").json().values())).get("several_inputs") is True, "the wall never saw its inputs")
            page.add_init_script(HOLD_THE_STATUS)
            sign_in(page, live)
            page.get_by_role("button", name="Actions for Rack KVM").click()
            menu = top(page)
            expect(menu).to_be_visible()
            page.wait_for_function("window.statusHeld === true")
            expect(menu).to_contain_text("qKVM has had no word from this machine yet")
            for name in KEYBOARD_BUTTONS:
                expect(menu.get_by_role("button", name=name)).to_have_count(0)
            page.evaluate("window.letTheStatusGo()")
            expect(tile(page, "Rack KVM").locator(".ports button").nth(0)).to_have_attribute("aria-pressed", "true")
            expect(page.locator("dialog[open]")).to_have_count(0)  # (taken without an input: closed once the page knows)
            sent: list[Any] = []
            page.on("request", lambda request: sent.append(request.post_data_json) if request.method == "POST" and request.url.endswith("/actions") else None)
            page.get_by_role("button", name="Actions for Rack KVM").click()
            top(page).get_by_role("button", name="Lock screen").click()
            told(page, "Rack KVM: Win+L sent")
            assert several.state.actions == ["shortcut MetaLeft,KeyL"]
            assert [body.get("input") for body in sent] == [0], sent
    finally:
        several.stop()


def test_two_clicks_while_the_page_waits_for_its_first_word_of_a_machine_open_one_menu(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The outside review 6.2's narrow look, LOW.) Its Actions pressed twice while the page waited for its first word of the machine (up to
    # two seconds), and two menus came, one over the other. One menu for one selection.
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        page.add_init_script(HOLD_THE_STATUS)
        sign_in(page, live)
        until(page, lambda: page.evaluate("window.statusHeld === true"), "the page never asked how the machine is")
        page.get_by_role("button", name="Actions for Build server").click()
        page.get_by_role("button", name="Actions for Build server").click()
        expect(top(page)).to_be_visible()
        page.wait_for_timeout(500)
        assert page.locator("dialog[open]").count() == 1
        page.evaluate("window.letTheStatusGo()")
        top(page).get_by_role("button", name="Close").click()
        expect(page.locator("dialog[open]")).to_have_count(0)
        assert fakes[0].state.actions == []


def test_a_menu_opened_while_a_kvm_seemed_to_have_one_input_is_closed_once_it_shows_several(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    # (H1, the bugs round of the same re-check.) Its switch did not answer from the start: a KVM of one input as far as anybody
    # knew, and its menu offered Lock screen with no input to name. Its switch answered with the second input on screen while
    # the menu was open, and the Lock screen still in it went there. The menu is closed once the KVM is known to have several.
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    monkeypatch.setattr(kvm, "ABOUT_TTL", 0)
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], switch_fails=10**6)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            rack = tile(page, "Rack KVM")
            expect(rack).to_have_attribute("data-state", "online")
            expect(rack.locator(".ports button")).to_have_count(0)
            page.get_by_role("button", name="Actions for Rack KVM").click()
            expect(top(page).get_by_role("button", name="Lock screen")).to_be_visible()
            several.state.active_port = 1
            several.state.switch_fails = 0
            expect(rack.locator(".ports button").nth(1)).to_have_attribute("aria-pressed", "true")
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert several.state.actions == []
    finally:
        several.stop()


@pytest.mark.parametrize("several_before", [True, False])
def test_a_tile_pointed_at_another_machine_shows_and_offers_nothing_of_the_one_before(tmp_path: Path, browser: Browser, several_before: bool) -> None:
    # (The outside review 6.2 third re-check, H2.) A tile rebuilt for the machine an admin's edit put under it took the status of the one
    # before: the port buttons of a KVM with several inputs on a KVM of one; and, the other way round, keys offered as for a KVM
    # of one input, naming none, on one with several. It shows nothing of the one before, and offers keys once it has the new
    # one's word.
    two, one = [(200, 30, 30), (30, 200, 30)], []
    before, after = (FakeKvm(FakeState(ports=two if several_before else one)).start(), FakeKvm(FakeState(ports=one if several_before else two)).start())
    try:
        with a_wall(tmp_path, ("Former", before)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Former")).to_have_attribute("data-state", "online")
            expect(tile(page, "Former").locator(".ports button")).to_have_count(2 if several_before else 0)
            shown = admin.get("/api/v1/wall").json()["devices"][0]
            page.route("**/api/v1/status", lambda route: route.fulfill(json={}))  # (no word of the new machine for now)
            edited = admin.put(f"/api/v1/devices/{shown['id']}", json={"name": "Current", "url": after.url, "username": "admin", "password": DEVICE_PASSWORD})
            assert edited.status_code == 200 and edited.json()["device"]["target"] != shown["target"], edited.text
            page.evaluate("reloadWall()")
            expect(tile(page, "Current")).to_have_count(1)
            expect(tile(page, "Current").locator(".ports button")).to_have_count(0)
            page.get_by_role("button", name="Actions for Current").click()
            menu = top(page)
            expect(menu).to_contain_text("qKVM has had no word from this machine yet")
            for name in KEYBOARD_BUTTONS:
                expect(menu.get_by_role("button", name=name)).to_have_count(0)
            assert before.state.actions == after.state.actions == []
    finally:
        before.stop()
        after.stop()


def test_a_page_with_the_wall_as_it_was_takes_no_status_of_the_machine_an_edit_put_under_a_tile(tmp_path: Path, browser: Browser) -> None:
    # (The outside review 6.2's narrow look, HIGH 6.) The page had the wall as it was before an admin pointed a tile at another KVM, and took
    # that one's status under the old one's name: its two port buttons on the tile of a KVM of one input (and, with the edit
    # taken back, the old `target` good again for what was offered by them). A status says the machine it is of: one of
    # another than the tile's is not taken, and the wall is fetched again.
    former, current = FakeKvm(FakeState()).start(), FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)])).start()
    try:
        with a_wall(tmp_path, ("Former", former)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Former")).to_have_attribute("data-state", "online")
            shown = admin.get("/api/v1/wall").json()["devices"][0]
            fetched: list[Any] = []
            page.route("**/api/v1/wall", lambda route: fetched.append(route))  # the wall as it was stays on the page until let through
            edited = admin.put(f"/api/v1/devices/{shown['id']}", json={"name": "Former", "url": current.url, "username": "admin", "password": DEVICE_PASSWORD})
            assert edited.status_code == 200 and edited.json()["device"]["target"] != shown["target"], edited.text
            until(page, lambda: admin.get("/api/v1/status").json()[shown["id"]].get("several_inputs") is True, "the wall never saw the new KVM's inputs")
            page.evaluate("lookNow()")
            assert tile(page, "Former").locator(".ports button").count() == 0  # nothing of the other machine on the old one's tile
            until(page, lambda: bool(fetched), "the page never fetched the wall again")
            for route in fetched:
                route.continue_()
            page.unroute("**/api/v1/wall")
            # Fetched again, the tile is at the new KVM, and takes its word.
            expect(tile(page, "Former").locator(".ports button")).to_have_count(2)
            assert page.evaluate(f"tiles.get('{shown['id']}').device.target") == edited.json()["device"]["target"]
            assert former.state.actions == current.state.actions == []
    finally:
        former.stop()
        current.stop()


def test_refusals_for_a_machine_put_in_a_tiles_place_fetch_the_wall_once_at_a_time(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The second fresh review of the HA round, a nit.) Each refusal `machine_changed` fetched the wall again on its own, whatever was
    # under way already; they share the one fetch that is out, as a status or a picture of another machine does.
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(1)
        asked: list[str] = []
        page.on("request", lambda request: asked.append(request.url) if urlsplit(request.url).path == "/api/v1/wall" else None)
        page.evaluate("for (let n = 0; n < 3; n += 1) lookAgainAfter({ code: 'machine_changed' })")
        page.wait_for_timeout(1000)
        assert len(asked) == 1, asked


def test_a_menu_with_the_wall_as_it_was_offers_no_computers_to_wake_of_the_machine_an_edit_put_under_its_tile(tmp_path: Path, browser: Browser) -> None:
    # (The sweep of the second fresh review of the HA round.) The menu's "Wake ..." buttons came from a list asked by the tile's id
    # alone: on a page with the wall as it was, the computers the other KVM wakes, under the old one's name. The list names the
    # machine the menu was opened for: refused, no such button, and the wall is fetched again (and the menu closed).
    first = FakeKvm(FakeState(wol=[{"mac": "02:00:00:00:00:01", "name": "build-01"}])).start()
    second = FakeKvm(FakeState(wol=[{"mac": "02:00:00:00:00:02", "name": "only-there"}])).start()
    try:
        with a_wall(tmp_path, ("Rack", first)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            shown = admin.get("/api/v1/wall").json()["devices"][0]
            expect(tile(page, "Rack")).to_have_attribute("data-state", "online")
            asked: list[tuple[int, str]] = []
            page.on("response", lambda reply: asked.append((reply.status, reply.url)) if urlsplit(reply.url).path.endswith("/wol") else None)
            page.get_by_role("button", name="Actions for Rack").click()
            expect(top(page).get_by_role("button", name="Wake build-01")).to_be_visible()
            assert parse_qs(urlsplit(asked[-1][1]).query).get("target") == [shown["target"]], asked
            page.keyboard.press("Escape")
            fetched: list[Any] = []
            page.route("**/api/v1/wall", lambda route: fetched.append(route))  # (the wall as it was stays on the page until let through)
            page.route("**/api/v1/status", lambda route: route.fulfill(json={}))
            edited = admin.put(f"/api/v1/devices/{shown['id']}", json={"name": "Rack", "url": second.url, "username": "admin", "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text
            page.get_by_role("button", name="Actions for Rack").click()
            until(page, lambda: len(asked) >= 2, "the menu never listed the computers to wake")
            assert asked[-1][0] == 409, asked
            page.wait_for_timeout(300)
            expect(page.get_by_role("button", name="Wake only-there")).to_have_count(0)
            until(page, lambda: bool(fetched), "the page never fetched the wall again")
            for route in fetched:
                route.continue_()
            assert second.state.actions == [] and first.state.actions == []
    finally:
        first.stop()
        second.stop()


MIDDLE_PIXEL = """el => { const c = el.getContext('2d'); return [...c.getImageData(Math.floor(el.width / 2), Math.floor(el.height / 2), 1, 1).data].slice(0, 3); }"""
# How many pixels of a canvas are near each of two colours (the two stand-ins' desks: their moving bar is white in both).
COLOURS_SEEN = """([el, colours]) => { const d = el.getContext('2d').getImageData(0, 0, el.width, el.height).data;
  return colours.map(([r, g, b]) => { let n = 0; for (let i = 0; i < d.length; i += 4) if (Math.abs(d[i] - r) + Math.abs(d[i + 1] - g) + Math.abs(d[i + 2] - b) < 40) n += 1; return n; }); }"""


def test_a_page_with_the_wall_as_it_was_shows_no_picture_of_the_machine_an_edit_put_under_a_tile(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The fresh review of the HA round, L2.) A tile's pictures were asked by its id alone: a page with the wall as it was showed the
    # screen of the machine an admin had put under the tile, under the old one's name, until it looked at the status again. Each
    # picture names the machine the tile is at as the page has it (`target`): refused, and the wall is fetched again.
    with a_wall(tmp_path, ("Former", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        former = tile(page, "Former")
        expect(former).to_have_class(re.compile(r"\bhas-frame\b"))
        shown = admin.get("/api/v1/wall").json()["devices"][0]
        canvas = page.locator(f'#wall article[data-id="{shown["id"]}"] canvas')
        desks = [list(fakes[0].state.colour), list(fakes[1].state.colour)]
        old_desk, new_desk = canvas.evaluate(f"el => ({COLOURS_SEEN})([el, {desks}])")
        assert old_desk > 0 and new_desk == 0, (old_desk, new_desk)
        fetched: list[Any] = []
        page.route("**/api/v1/wall", lambda route: fetched.append(route))  # (the wall as it was stays on the page until let through)
        page.route("**/api/v1/status", lambda route: route.fulfill(json={}))  # (and no status says otherwise: this is the pictures')
        answers: list[tuple[int, str]] = []
        edited = admin.put(f"/api/v1/devices/{shown['id']}", json={"name": "Former", "url": fakes[1].url, "username": "admin", "password": DEVICE_PASSWORD})
        assert edited.status_code == 200 and edited.json()["device"]["target"] != shown["target"], edited.text
        page.on("response", lambda reply: answers.append((reply.status, reply.url)) if "/snapshot" in reply.url else None)
        # (A picture asked just before the edit may still be answered after it, with the machine it was asked of: so the
        # refusal is waited for, not taken as the first answer; and every picture asked named the machine as the page had it.)
        until(page, lambda: any(status == 409 for status, _ in answers), f"no picture was refused after the edit: {answers}")
        assert all(parse_qs(urlsplit(url).query).get("target") == [shown["target"]] for _, url in answers), answers
        until(page, lambda: bool(fetched), "the page never fetched the wall again")
        old_desk, new_desk = canvas.evaluate(f"el => ({COLOURS_SEEN})([el, {desks}])")
        assert new_desk == 0 and old_desk > 0, (old_desk, new_desk)  # (still the picture of the machine its name is of)
        for route in fetched:
            route.continue_()
        page.unroute("**/api/v1/wall")
        expect(former.locator("canvas")).to_have_count(1)  # (and, fetched again, the tile is the new machine's: its pictures go)
        until(page, lambda: any(status == 200 and edited.json()["device"]["target"] in url for status, url in answers), "no picture of the machine the tile is at now")


@pytest.mark.parametrize("editor", ["Type text...", "Send keys..."])
def test_the_key_and_text_editors_name_the_port_their_menu_showed_and_send_for_it(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch, editor: str) -> None:
    # (The outside review 6.2 second re-check, H2.) The menu showed port 1; while its editor was open the KVM was switched at its own
    # buttons, the page saw port 2 lit, and the editor's question asked "Type this on Rack KVM?" and sent for port 2. Its
    # question names the port the menu showed, and its request is for that one: refused, nothing sent, and how the KVM is
    # fetched again at once (the LOW of the same re-check: not at the wall's next look, seconds later).
    monkeypatch.setattr(kvm, "STATUS_TTL", 0)
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=0)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            lit = tile(page, "Rack KVM").locator(".ports button")
            expect(lit.nth(0)).to_have_attribute("aria-pressed", "true")
            page.get_by_role("button", name="Actions for Rack KVM").click()
            top(page).get_by_role("button", name=editor).click()
            several.state.active_port = 1  # (switched at the KVM itself while the editor was open)
            expect(lit.nth(1)).to_have_attribute("aria-pressed", "true")
            if editor.startswith("Type"):
                top(page).locator("textarea").fill("echo hello")
            else:
                top(page).get_by_role("combobox", name="Key").select_option(value="Escape")
            top(page).get_by_role("button", name="Continue").click()
            expect(top(page).locator("p").first).to_contain_text("Rack KVM, port 1?")
            looked: list[float] = []
            page.on("request", lambda request: looked.append(time.monotonic()) if request.url.endswith("/api/v1/status") else None)
            with page.expect_response(lambda reply: reply.url.endswith("/actions")) as answered:
                top(page).locator(".actions button").last.click()
            assert answered.value.status == 409
            refused_at = time.monotonic()
            told(page, "Nothing was sent")
            page.wait_for_timeout(1500)
            assert several.state.actions == []
            # (The wall's own looks come every four seconds, and the last one came as port 2 was seen lit.)
            assert any(refused_at - 0.5 <= at <= refused_at + 1.5 for at in looked), (refused_at, looked)
    finally:
        several.stop()


def test_a_tile_is_enlarged_and_left_again_by_the_keyboard(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article.has-frame")).to_have_count(2)
        tile(page, "Build server").focus()
        page.keyboard.press("Enter")
        expect(page.locator("#focus")).to_be_visible()
        expect(page.locator("#focus-name")).to_have_text("Build server")
        page.wait_for_function("() => document.querySelector('#focus-canvas').width > 1")  # its picture, and not a blank
        # The wall behind it is out of reach of the Tab key while it is covered.
        assert page.evaluate("[document.querySelector('#wall').inert, document.querySelector('.top').inert]") == [True, True]
        page.keyboard.press("ArrowRight")
        expect(page.locator("#focus-name")).to_have_text("Mail server")
        page.keyboard.press("Escape")
        expect(page.locator("#focus")).to_be_hidden()
        assert page.evaluate("[document.querySelector('#wall').inert, document.querySelector('.top').inert]") == [False, False]
        assert page.evaluate("document.activeElement.getAttribute('aria-label')") == "Mail server. Press Enter to enlarge."

        # A link to one tile opens that tile; a link to none, or to something that is no tile's name, opens nothing.
        mail = next(d["id"] for d in admin.get("/api/v1/wall").json()["devices"] if d["name"] == "Mail server")
        page.goto(f"{live.url}/#tile={mail}")
        page.reload()
        expect(page.locator("#focus-name")).to_have_text("Mail server")
        for odd in ("#tile=nosuchtile", "#tile=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "#tile=" + "a" * 500):
            page.goto(f"{live.url}/{odd}")
            page.reload()
            expect(page.locator("#wall article")).to_have_count(2)
            expect(page.locator("#focus")).to_be_hidden()


ICONS_OF = """(row) => [...row.querySelectorAll(':scope > button, :scope > a.btn')].filter(e => e.getClientRects().length).map(e => {
  const shown = [...e.querySelectorAll('svg.icon')].filter(svg => svg.getClientRects().length);
  const box = shown[0]?.getBoundingClientRect();
  return [e.id, shown.length, box ? [Math.round(box.width), Math.round(box.height)] : null];
})"""


def test_every_button_at_the_top_right_of_the_enlarged_view_has_its_icon_fullscreen_too(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # The office wall, 2026-11-02: Fullscreen was the one button there without an icon. Each has one, of the same set and
    # size as its neighbours; Fullscreen's says which way it goes, as the wall's own button does.
    with a_wall(tmp_path, ("Build server", fakes[0]), open_url="http://localhost:1/") as (live, _), looking(browser, live, viewport={"width": 1485, "height": 1000}) as page:
        sign_in(page, live)
        tile(page, "Build server").click()
        expect(page.locator("#focus")).to_be_visible()
        expect(page.locator("#focus-control")).to_be_visible()
        page.wait_for_function("() => consoleOverflowFrame === 0")
        expect(page.locator("#focus-more")).to_be_hidden()  # (all of them in the row, at this width)
        found = page.locator(".focus-tools").evaluate(ICONS_OF)
        assert {ident for ident, _, _ in found} >= {"focus-prev", "focus-next", "focus-control", "focus-actions", "focus-open", "focus-fullscreen", "focus-close"}, found
        assert [(ident, count) for ident, count, _ in found if count != 1] == [], found
        assert len({tuple(size) for _, _, size in found}) == 1, found
        assert page.locator("#focus-fullscreen svg.icon").evaluate_all("icons => icons.filter(i => i.getClientRects().length).map(i => i.classList.contains('i-enter'))") == [True]
        # In fullscreen it shows the way back out.
        page.locator("#focus-fullscreen").click()
        page.wait_for_function("() => document.fullscreenElement !== null")
        assert page.locator("#focus-fullscreen svg.icon").evaluate_all("icons => icons.filter(i => i.getClientRects().length).map(i => i.classList.contains('i-exit'))") == [True]
        page.locator("#focus-fullscreen").click()
        page.wait_for_function("() => document.fullscreenElement === null")


BUTTONS_OF = """(row) => [...row.querySelectorAll('button')].filter(e => e.getClientRects().length).map(e => {
  const shown = [...e.querySelectorAll('svg.icon')].filter(svg => svg.getClientRects().length);
  const box = shown[0]?.getBoundingClientRect();
  return [e.textContent.trim(), shown.length, box ? [Math.round(box.width), Math.round(box.height)] : null];
})"""


def each_with_its_icon(row: Locator) -> list[str]:
    """Every button shown in `row` has one icon, all of them of one size: what they are called."""
    found = row.evaluate(BUTTONS_OF)
    assert found and [(name, count) for name, count, _ in found if count != 1] == [], found
    assert len({tuple(size) for _, _, size in found}) == 1, found
    return [name for name, _, _ in found]


def test_every_button_in_the_row_of_keys_and_beside_every_copy_has_its_icon(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # The owner's rule: every button in a row of buttons has its icon. Under Control, Keyboard had one and the seven beside it
    # none; Copy had none beside a recovery key, the one-time codes (nor "I have kept them") or a token. Each has its own
    # now, of the set and size of its neighbours'.
    with LiveWall(tmp_path / "first") as live, looking(browser, live) as page:
        page.goto(live.url)
        both = page.locator("#auth-card input[type=password]")
        both.nth(0).fill(PASSWORD)
        both.nth(1).fill(PASSWORD)
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_role("heading", name="Keep your recovery key")).to_be_visible()
        assert each_with_its_icon(page.get_by_role("button", name="Copy").locator("xpath=..")) == ["Copy", "Save as a file"]

    with a_wall(tmp_path / "wall", ("Build server", fakes[0])) as (live, _), looking(browser, live, viewport={"width": 1700, "height": 1000}) as page:
        sign_in(page, live)
        tile(page, "Build server").click()
        page.locator("#focus-control").click()
        expect(page.locator("#focus-keys")).to_be_visible()
        page.wait_for_function("() => consoleOverflowFrame === 0")
        expect(page.locator("#focus-keys-more")).to_be_hidden()  # (all of them in the row, at this width)
        assert each_with_its_icon(page.locator("#focus-keys")) == ["Keyboard", "Ctrl+Alt+Del", "Win", "Alt+Tab", "Alt+F4", "PrtSc", "Type text...", "Relative mouse"]
        page.keyboard.press("ControlRight")
        expect(page.locator("#focus-keys")).to_be_hidden()
        page.keyboard.press("Escape")
        expect(page.locator("#focus")).to_be_hidden()

        pane = settings(page, "tokens")
        pane.get_by_role("button", name="Token for a script").click()
        form = top(page)
        form.locator('input[placeholder^="Nightly"]').fill("A script that looks")
        form.get_by_role("button", name="Make the token").click()
        expect(form.get_by_label("Token", exact=True)).to_be_visible()
        assert each_with_its_icon(form.get_by_role("button", name="Copy").locator("xpath=..")) == ["Copy"]
        form.get_by_role("button", name="I have it").click()
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)

        page.locator("#me-toggle").click()
        page.locator("#my-security").click()
        top(page).locator("[role=tabpanel]").get_by_role("button", name="Add a second step").click()
        form = top(page)
        form.locator("input[type=password]").fill(PASSWORD)
        form.get_by_role("button", name="Continue").click()
        expect(form.locator("svg.qr")).to_be_visible()
        form.get_by_label("Code", exact=True).fill(code_for(form.locator("input.mono").input_value()))
        form.get_by_role("button", name="Turn on").click()
        expect(form.locator("pre.codes")).to_be_visible()
        assert each_with_its_icon(form.get_by_role("button", name="Copy").locator("xpath=..")) == ["Copy", "Save as a file", "I have kept them"]


def test_a_kvm_is_added_from_the_wall(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall .empty")).to_contain_text("Add your KVMs to see their screens here.")
        page.locator("#add-device").click()
        form = top(page)
        expect(form.locator("h2")).to_have_text("Add KVMs")

        # With a wrong password for the device nothing is added, and the address stays in the box to try again.
        form.locator("textarea").fill(fakes[0].url)
        form.locator("input[type=password]").fill("not its password")
        form.get_by_role("button", name="Check and add").click()
        expect(form.locator("ul.results li.bad")).to_have_count(1)
        expect(form.locator("ul.results li.bad button")).to_have_count(0)  # no "add anyway" for a password that is wrong
        assert form.locator("textarea").input_value() == fakes[0].url
        assert page.locator("#wall article").count() == 0

        form.locator("input[type=password]").fill(DEVICE_PASSWORD)
        form.locator('input[placeholder="None"]').fill("Rack 1")
        form.get_by_role("button", name="Check and add").click()
        # What it is, and that the password crosses unencrypted, said where it does: in brackets, as the Desktop App says it,
        # with no dash and no dot between (the owner's rule for every word published).
        named = fakes[0].url.split("//", 1)[1]  # (named by its address, where nothing else was given it)
        expect(form.locator("ul.results li.ok")).to_have_text(f"{named} added (RM10 V0.98.3 release7, over plain HTTP)")
        expect(page.locator("#wall article")).to_have_count(1)
        # The try with the wrong password is no longer true of that address, and its line went: one line per address.
        expect(form.locator("ul.results li")).to_have_count(1)
        expect(form.locator("ul.results li.bad")).to_have_count(0)

        # One that does not answer can be added all the same, when the person says so.
        nobody = f"http://127.0.0.1:{closed_port()}"
        form.locator("textarea").fill(nobody)
        form.get_by_role("button", name="Check and add").click()
        expect(form.locator("ul.results li.bad")).to_have_count(1)
        assert page.locator("#wall article").count() == 1
        form.get_by_role("button", name="Add anyway").click()
        expect(form.locator("ul.results li.ok")).to_have_count(2)
        form.get_by_role("button", name="Close").click()
        expect(page.locator("#wall article")).to_have_count(2)
        expect(page.locator("#wall article.has-frame")).to_have_count(1)
        expect(page.locator("#group option", has_text="Rack 1")).to_have_count(1)


TABS = {
    "devices": "KVMs", "actions": "Actions", "alerts": "Alerts", "media": "Server images", "files": "Export and import", "users": "Accounts", "tokens": "Tokens",
    "security": "Security", "network": "Network", "metrics": "Metrics", "activity": "Activity", "backups": "Backups", "updates": "Updates",
    "about": "About",
}


def test_every_section_of_settings_opens(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#open-settings").click()
        box = top(page)
        expect(box.locator("[role=tab]")).to_have_text(list(TABS.values()))  # all of them, for an admin
        pane = box.locator("[role=tabpanel]")
        for key, called in TABS.items():
            box.locator(f'[role=tab][data-tab="{key}"]').click()
            expect(box.locator(f'[role=tab][data-tab="{key}"]')).to_have_attribute("aria-selected", "true")
            expect(pane.locator(".section-head strong")).to_have_text(called)
            expect(pane.locator("p.loading")).to_have_count(0)
            expect(pane.locator("p.error:visible")).to_have_count(0)
            assert pane.locator(":scope > *").count() >= 2, key  # its heading, and something under it
        # The arrow keys go from one to the next, as in any list of tabs.
        box.locator('[role=tab][data-tab="about"]').focus()
        page.keyboard.press("ArrowUp")
        expect(pane.locator(".section-head strong")).to_have_text("Updates")
        # Opened again, it is where it was left.
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)
        page.locator("#open-settings").click()
        expect(top(page).locator("[role=tabpanel] .section-head strong")).to_have_text("Updates")


@pytest.mark.parametrize("supervised", [True, False])
def test_an_update_installed_and_waiting_for_a_restart_is_said_under_a_starter_too(tmp_path: Path, browser: Browser, supervised: bool) -> None:
    # Under a starter the page follows the restart that comes after an install, and this was never seen. That restart is
    # not made where whoever asked lost the right while the package was written (test_what_an_admin_asked_for_is_not_done_
    # once_they_may_not): the next admin to look is told that it waits for one, not that this copy is the newest.
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        status = admin.get("/api/v1/update").json()
        installed = {
            **status, "repo": "owner/wall", "state": "ready", "checked_ago": 5, "available": False, "installed": "9.9.9",
            "supervised": supervised, "latest": {"version": "9.9.9", "notes": "", "url": "", "published": ""},
        }  # fmt: skip
        page.route("**/api/v1/update", lambda route: route.fulfill(json=installed) if route.request.method == "GET" else route.continue_())
        sign_in(page, live)
        pane = settings(page, "updates")
        if supervised:
            expect(pane.locator("div.note")).to_have_text(["Version 9.9.9 is installed and is used from the next start of qKVM. qkvm restart on its computer starts it now."])
        else:
            expect(pane.locator("div.note")).to_have_text(["Version 9.9.9 is installed. Restart qKVM to start using it."])
        expect(pane).not_to_contain_text("You have the newest version")


def test_an_update_this_copy_cannot_take_in_place_is_not_offered_and_the_command_that_installs_it_is_shown(tmp_path: Path, browser: Browser) -> None:
    # 0.2.0 offered "Install 0.2.1" and asked for the password before it said that the update needs a newer library than
    # this copy has (the office wall, 2026-11-02). That is known now when the update is found: no Install button and no
    # password box, but what stands in the way and the command that installs it for this copy, with a button that copies it.
    command = "/opt/qkvm/bin/python -m pip install --upgrade qkvm"
    with a_wall(tmp_path) as (live, admin), looking(browser, live, permissions=["clipboard-read", "clipboard-write"]) as page:
        newer = {
            **admin.get("/api/v1/update").json(), "repo": "owner/wall", "checked_ago": 5, "available": True, "installable": True,
            "signed": True, "latest": {"version": "9.9.9", "notes": "", "url": "", "published": ""}, "command": command,
        }  # fmt: skip
        shown = {"status": {**newer, "in_place": False, "unfit": "This version needs 'websockets>=17.4'; installed is 17.3."}}
        page.route("**/api/v1/update", lambda route: route.fulfill(json=shown["status"]) if route.request.method == "GET" else route.continue_())
        sign_in(page, live)
        pane = settings(page, "updates")

        def again() -> None:
            top(page).locator('[role=tab][data-tab="about"]').click()
            top(page).locator('[role=tab][data-tab="updates"]').click()
            expect(pane.locator("p.loading")).to_have_count(0)

        note = pane.locator("div.note")
        expect(note).to_have_count(1)
        expect(note).to_contain_text(
            "Version 9.9.9 cannot be installed from here. This version needs 'websockets>=17.4'; installed is 17.3. "
            "Install it with pip on the computer qKVM runs on, then restart qKVM:"
        )
        expect(note.locator("input")).to_have_value(command)
        expect(pane.get_by_role("button", name=re.compile("Install"))).to_have_count(0)
        expect(page.locator("dialog[open] input[type=password]")).to_have_count(0)
        copy = note.get_by_role("button", name="Copy")
        expect(copy.locator("svg.icon")).to_have_count(1)  # (every button in a row of them has its icon)
        copy.click()
        told(page, "Copied")
        assert page.evaluate("navigator.clipboard.readText()") == command

        # One that needs another Python (0.2.2's review): pip, run by this copy's, would keep the version there is. Which
        # Python it needs is said, and no command.
        shown["status"] = {**newer, "in_place": False, "unfit": "This version needs Python >=3.99; this copy runs 3.11.9.", "command": None}
        again()
        expect(note).to_have_text("Version 9.9.9 cannot be installed from here. This version needs Python >=3.99; this copy runs 3.11.9.")
        expect(note.locator("input")).to_have_count(0)
        expect(pane.get_by_role("button", name=re.compile("Install|Copy"))).to_have_count(0)

        # A container is updated by its image: the lines that do it, each with its own button.
        shown["status"] = {**newer, "container": True, "in_place": None, "unfit": None}
        again()
        expect(note.locator("input")).to_have_count(2)
        assert note.locator("input").evaluate_all("boxes => boxes.map(box => box.value)") == ["docker compose pull && docker compose up -d", "docker pull qkvm/qkvm"]
        expect(note.get_by_role("button", name="Copy").locator("svg.icon")).to_have_count(2)
        expect(pane.get_by_role("button", name=re.compile("Install"))).to_have_count(0)

        # One that could not be judged is not offered either, and the page says why.
        shown["status"] = {**newer, "in_place": None, "unfit": None, "error": "Version 9.9.9 could not be checked against this copy: The release is not signed"}
        again()
        expect(pane.locator("div.note.bad")).to_have_text("Version 9.9.9 could not be checked against this copy: The release is not signed")
        expect(pane.get_by_role("button", name=re.compile("Install"))).to_have_count(0)

        # Where it can be taken in place, it is offered as before.
        shown["status"] = {**newer, "in_place": True, "unfit": None}
        again()
        expect(pane.locator("div.note")).to_have_count(0)
        pane.get_by_role("button", name="Install 9.9.9").click()
        expect(top(page).locator("input[type=password]")).to_be_visible()


def test_an_install_refused_on_requirements_closes_its_box_and_the_view_says_why_once(tmp_path: Path, browser: Browser) -> None:
    # (0.2.2's review.) A library changed between the look and the installation, and the installation was refused on the
    # requirements: the box said why, and the view behind it still offered the install until the tab was opened again (and
    # then said the reason twice). The box closes, and the view says it once: what stands in the way, and the command.
    command = "/opt/qkvm/bin/python -m pip install --upgrade qkvm"
    reason = "This version needs 'websockets>=17.4'; installed is 17.3."
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        newer = {
            **admin.get("/api/v1/update").json(), "repo": "owner/wall", "checked_ago": 5, "available": True, "installable": True,
            "signed": True, "latest": {"version": "9.9.9", "notes": "", "url": "", "published": ""}, "command": command,
        }  # fmt: skip
        shown = {"status": {**newer, "in_place": True, "unfit": None}}

        def refused(route: Any) -> None:
            shown["status"] = {**newer, "state": "failed", "in_place": False, "unfit": reason, "error": None}  # (as the wall has it now)
            route.fulfill(status=502, json={"code": "unfit", "message": f"{reason} Install the new version with pip instead: {command}"})

        page.route("**/api/v1/update", lambda route: route.fulfill(json=shown["status"]) if route.request.method == "GET" else route.continue_())
        page.route("**/api/v1/update/install", refused)
        sign_in(page, live)
        pane = settings(page, "updates")
        pane.get_by_role("button", name="Install 9.9.9").click()
        top(page).locator("input[type=password]").fill(PASSWORD)
        top(page).get_by_role("button", name="Install", exact=True).click()
        expect(page.locator("dialog[open]")).to_have_count(1)  # (Settings alone)
        note = pane.locator("div.note")
        expect(note).to_have_count(1)
        expect(note).to_contain_text(f"Version 9.9.9 cannot be installed from here. {reason} Install it with pip")
        expect(note.locator("input")).to_have_value(command)
        expect(pane.get_by_role("button", name=re.compile("Install"))).to_have_count(0)
        assert page.locator("body").inner_text().count("installed is 17.3") == 1


def test_an_update_that_brings_libraries_says_what_it_downloads_how_far_it_is_and_is_followed_through_a_cut_request(tmp_path: Path, browser: Browser) -> None:
    # (0.3.0, updates in place.) The view says what the new version brings and downloads, and what this copy runs of its own;
    # while it installs, the box says how far it is; and a proxy that cuts the long request leaves the page following the
    # view to the end of the installation.
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        newer = {
            **admin.get("/api/v1/update").json(), "repo": "owner/wall", "checked_ago": 5, "available": True, "installable": True,
            "signed": True, "latest": {"version": "9.9.9", "notes": "", "url": "", "published": ""}, "in_place": True, "unfit": None,
            "libraries": {"fetch": ["av 17.2.0", "websockets 17.5"], "size": 48_200_000, "brought": 3}, "own_libraries": ["h11 0.16.0"],
        }  # fmt: skip
        shown = {"status": newer}
        held: list[Any] = []
        page.route("**/api/v1/update", lambda route: route.fulfill(json=shown["status"]) if route.request.method == "GET" else route.continue_())
        page.route("**/api/v1/update/install", lambda route: held.append(route))
        sign_in(page, live)
        pane = settings(page, "updates")
        brings = "It brings 3 libraries of its own and downloads 48.2 MB: av 17.2.0, websockets 17.5."
        expect(pane.locator(".setting", has_text="Version 9.9.9")).to_contain_text(brings)
        expect(pane.locator(".setting", has_text="Its libraries")).to_contain_text("It runs 1 library of its own, brought with it when it was installed in place.")
        pane.get_by_role("button", name="Install 9.9.9").click()
        box = top(page)
        expect(box).to_contain_text(brings)
        box.locator("input[type=password]").fill(PASSWORD)
        box.get_by_role("button", name="Install", exact=True).click()
        shown["status"] = {**newer, "state": "installing", "progress": "Downloading av 17.2.0 (1.0 MB of 48.2 MB)"}
        expect(box.locator("p.progress")).to_have_text("Downloading av 17.2.0 (1.0 MB of 48.2 MB)...")
        assert len(held) == 1
        shown["status"] = {**newer, "state": "ready", "available": False, "installed": "9.9.9", "supervised": False, "progress": None}
        held[0].abort()  # (a proxy that gave up on the request: the installation went on, and ended)
        told(page, "Version 9.9.9 is installed. Restart qKVM to start using it.")
        expect(page.locator("dialog[open]")).to_have_count(1)  # (Settings alone)


def test_an_install_whose_request_was_cut_is_taken_for_installed_once_qkvm_runs_the_new_version(tmp_path: Path, browser: Browser) -> None:
    # (The final review of 0.3.0, core L5.) The request cut, the installation went on, and qKVM restarted on the new version
    # (its sign-ins kept) before the page looked: the new process says it runs it (`current`) and has nothing installed.
    # That was "failed". (Where the sign-in was not kept, the page is signed out, and fetches itself anew for the version.)
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        newer = {
            **admin.get("/api/v1/update").json(), "repo": "owner/wall", "checked_ago": 5, "available": True, "installable": True,
            "signed": True, "latest": {"version": "9.9.9", "notes": "", "url": "", "published": ""}, "in_place": True, "unfit": None,
        }  # fmt: skip
        shown = {"status": newer}
        held: list[Any] = []
        page.route("**/api/v1/update", lambda route: route.fulfill(json=shown["status"]) if route.request.method == "GET" else route.continue_())
        page.route("**/api/v1/update/install", lambda route: held.append(route))
        sign_in(page, live)
        pane = settings(page, "updates")
        pane.get_by_role("button", name="Install 9.9.9").click()
        box = top(page)
        box.locator("input[type=password]").fill(PASSWORD)
        box.get_by_role("button", name="Install", exact=True).click()
        shown["status"] = {**newer, "state": "installing", "progress": "Downloading the new version"}
        expect(box.locator("p.progress")).to_have_text("Downloading the new version...")
        assert len(held) == 1
        shown["status"] = {**newer, "current": "9.9.9", "available": False, "installed": None, "state": "idle", "progress": None}
        held[0].abort()  # (a proxy that gave up on the request; qKVM installed it and restarted on it meanwhile)
        expect(page.get_by_role("heading", name="Updating to 9.9.9")).to_be_visible()  # (followed: the page reloads as it)
        expect(box.locator(".error:not([hidden])")).to_have_count(0)


MADE_OF = """(pane) => {
  const odd = [];
  const part = el => `${el.tagName.toLowerCase()}${el.className ? '.' + String(el.className).trim().replace(/ +/g, '.') : ''}`;
  const known = /^(header\\.section-head|p\\.intro|p\\.footnote|section\\.block(\\.text)?|form|div\\.note(\\.warn|\\.bad)?|div\\.toolbar|div\\.about-lead|div\\.made)$/;
  for (const child of pane.children) {
    if (child.hidden) continue;
    if (!known.test(part(child))) odd.push(`in the section: ${part(child)}`);
    if (child.tagName === 'FORM') for (const inner of child.children) if (!/^section\\.block$/.test(part(inner))) odd.push(`in its form: ${part(inner)}`);
  }
  const line = /^(div\\.setting|a\\.setting|label\\.field|label\\.check|table\\.rows(\\.libraries)?|p\\.nothing|div\\.lines-foot)$/;
  for (const frame of pane.querySelectorAll('.lines')) {
    for (const child of frame.children) if (!child.hidden && !line.test(part(child))) odd.push(`in a block: ${part(child)}`);
  }
  // What a section does as a whole is in its first line, and nowhere further down.
  for (const button of pane.querySelectorAll('button.primary, [type=submit]')) {
    if (!button.closest('.section-head')) odd.push(`a main button below the first line: ${button.textContent.trim()}`);
  }
  if (pane.querySelector('.actions')) odd.push('a row of buttons at the foot of something');
  // What is done to one line is at that line's right end.
  const edge = pane.getBoundingClientRect().right;
  for (const does of pane.querySelectorAll('.setting > .does > button, .rows td:last-child > button')) {
    const row = does.closest('.setting, tr').getBoundingClientRect();
    if (does.getBoundingClientRect().left < row.left + row.width / 2) odd.push(`a button at the left of its line: ${does.textContent.trim()}`);
  }
  // And nothing explains from under a button: what explains is the intro, or the footnote after the last block.
  const foot = pane.querySelector('p.footnote');
  if (foot && foot !== [...pane.children].filter(el => !el.hidden).pop()) odd.push('something after the footnote');
  return odd;
}"""


def test_every_section_of_settings_is_made_the_same_way(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # Twelve sections had grown twelve ways: a Save at the foot of one, in the middle of another, buttons as wide
    # as the page in a third, a sentence hanging under a button in a fourth. One shape now: what a section does
    # as a whole is at the right of its first line, which stays in sight; under it, blocks of lines that each
    # say what they are at the left and have what one does about it at the right. This holds every section to it.
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as page:
        assert admin.post("/api/v1/actions", json={"name": "Lock", "kind": "keys", "keys": "MetaLeft,KeyL"}).status_code == 201
        assert admin.post("/api/v1/tokens", json={"name": "A script"}).status_code == 201
        assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": "https://hooks.invalid/x"}).status_code == 200
        assert admin.post("/api/v1/metrics/token").status_code == 200
        sign_in(page, live)
        page.locator("#open-settings").click()
        box = top(page)
        pane = box.locator("[role=tabpanel]")
        for key in TABS:
            box.locator(f'[role=tab][data-tab="{key}"]').click()
            expect(pane.locator("p.loading")).to_have_count(0)
            expect(pane.locator(".section-head strong")).to_have_text(TABS[key])
            assert pane.evaluate(MADE_OF) == [], key
        # The first line stays where it is while the rest moves under it: its button is in reach at the end too.
        box.locator('[role=tab][data-tab="alerts"]').click()
        save = pane.locator(".section-head").get_by_role("button", name="Save")
        expect(save).to_be_visible()
        pane.evaluate("el => el.scrollTo(0, el.scrollHeight)")
        expect(pane.locator("p.footnote")).to_be_in_viewport()
        expect(save).to_be_in_viewport()
        assert pane.evaluate("el => el.scrollTop") > 100


def test_a_section_is_saved_by_the_button_in_its_first_line(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        pane = settings(page, "alerts")
        pane.get_by_label("It is over").uncheck()
        pane.get_by_label("Watch the KVMs and send alerts").check()
        pane.locator(".section-head").get_by_role("button", name="Save").click()
        told(page, "Alerts saved")
        saved = admin.get("/api/v1/alerts").json()
        assert saved["enabled"] is True and saved["recovered"] is False and saved["offline"] is True
        # Enter in one of its boxes saves as well: the button is outside the form, and still the form's.
        expect(pane.locator("p.loading")).to_have_count(0)
        pane.get_by_label("A KVM goes offline").uncheck()
        pane.get_by_label("Link in alerts").fill("https://wall.invalid:8787/")
        pane.get_by_label("Link in alerts").press("Enter")
        expect(page.locator("#toasts .toast", has_text="Alerts saved")).to_have_count(2)
        saved = admin.get("/api/v1/alerts").json()
        assert saved["offline"] is False and saved["link"] == "https://wall.invalid:8787/"

        top(page).locator('[role=tab][data-tab="network"]').click()
        expect(pane.locator(".section-head strong")).to_have_text("Network")
        pane.get_by_label("Tile refresh (seconds)").fill("2")
        pane.locator(".section-head").get_by_role("button", name="Save").click()
        told(page, "Settings saved")
        assert admin.get("/api/v1/settings").json()["interval"] == 2


def test_ones_own_password_is_changed_in_its_dialog(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        pane = settings(page, "security")
        pane.get_by_role("button", name="Change password...").click()
        form = top(page)
        expect(form.locator("h2")).to_have_text("Change password")
        boxes = form.locator("input[type=password]")
        boxes.nth(0).fill("not my password at all")
        boxes.nth(1).fill(OTHER)
        boxes.nth(2).fill(OTHER)
        form.get_by_role("button", name="Change password").click()
        expect(form.locator("p.error")).to_be_visible()  # the one it replaces has to be right
        boxes.nth(0).fill(PASSWORD)
        boxes.nth(2).fill(OTHER + " not the same")
        form.get_by_role("button", name="Change password").click()
        expect(form.locator("p.error")).to_be_visible()  # and the new one typed the same twice
        boxes.nth(2).fill(OTHER)
        form.get_by_role("button", name="Change password").click()
        told(page, "Password changed")
        expect(page.locator("dialog[open]")).to_have_count(1)  # the dialog is gone, Settings is still there
        # Cancel leaves everything as it was.
        pane.get_by_role("button", name="Change password...").click()
        top(page).get_by_role("button", name="Cancel").click()
        expect(page.locator("dialog[open]")).to_have_count(1)

        pane.get_by_role("button", name="Sign out", exact=True).click()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        page.locator("#auth-card input[type=password]").fill(PASSWORD)  # the old one opens nothing any more
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#auth-card p.error")).to_be_visible()
        page.locator("#auth-card input[type=password]").fill(OTHER)
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#wall article")).to_have_count(1)


def test_an_action_of_ones_own_is_saved_and_run_and_its_text_not_shown_again(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    fake = fakes[0]
    with a_wall(tmp_path, ("Build server", fake)) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
        pane = settings(page, "actions")
        pane.get_by_role("button", name="New action").click()
        form = top(page)
        form.locator('input[placeholder="Restart print spooler"]').fill("Say uptime")
        form.locator("input[type=radio][value=text]").check()
        form.locator("textarea").fill("uptime")
        form.get_by_role("button", name="Save").click()
        told(page, "Say uptime saved")
        expect(pane.locator("table.rows tbody tr")).to_have_count(1)
        expect(pane.locator("table.rows tbody tr")).to_contain_text("Types saved text, then Enter")

        # What it types is kept encrypted and is not handed back to any page, the one it was typed into included.
        pane.get_by_role("button", name="Edit").click()
        assert top(page).locator("textarea").input_value() == ""
        expect(top(page).locator("textarea")).to_have_attribute("placeholder", "Leave empty to keep the saved text")
        assert "uptime" not in page.content().replace("Say uptime", "")
        top(page).get_by_role("button", name="Cancel").click()
        page.keyboard.press("Escape")
        expect(page.locator("dialog[open]")).to_have_count(0)

        # On a tile it is one of the buttons. Text typed into the wrong window can do anything: it asks first.
        page.get_by_role("button", name="Actions for Build server").click()
        top(page).get_by_role("button", name="Say uptime").click()
        expect(page.locator("dialog[open]")).to_have_count(2)
        page.wait_for_timeout(300)
        assert fake.state.actions == []
        top(page).locator(".actions button").last.click()
        told(page, "Build server: Say uptime sent")
        assert fake.state.actions == ["type 'uptime\\n'"], fake.state.actions


def test_the_wall_goes_into_a_file_and_comes_back_out_of_it(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    fake = fakes[0]
    with a_wall(tmp_path / "wall", ("Build server", fake)) as (live, _), looking(browser, live, accept_downloads=True) as page:
        sign_in(page, live)
        expect(page.locator("#wall article.has-frame")).to_have_count(1)
        pane = settings(page, "files")
        pane.get_by_role("button", name="Export...", exact=True).click()
        form = top(page)
        secrets = form.locator("input[type=password]")
        secrets.nth(0).fill("short")
        secrets.nth(1).fill(PASSWORD)
        form.get_by_role("button", name="Download").click()
        expect(form.locator("p.error")).to_contain_text("10 characters")  # a passphrase that would not hold is not taken
        secrets.nth(0).fill("the passphrase of the file")
        with page.expect_download() as got:
            form.get_by_role("button", name="Download").click()
        told(page, "Exported. The file opens with its passphrase only")
        assert got.value.suggested_filename.endswith(".qkvm")
        file = tmp_path / got.value.suggested_filename
        got.value.save_as(file)
        written = file.read_text(encoding="utf-8")
        assert "sealed" in json.loads(written) and DEVICE_PASSWORD not in written and fake.url not in written

        # The KVM is taken off the wall, by its button.
        top(page).locator('[role=tab][data-tab="devices"]').click()
        pane.get_by_role("button", name="Remove").click()
        expect(top(page).locator("h2")).to_have_text("Remove Build server?")
        top(page).locator("button.danger").click()
        told(page, "Build server removed")
        expect(page.locator("#wall article")).to_have_count(0)

        # And comes back from the file: with the wrong passphrase nothing of it, with the right one all of it.
        top(page).locator('[role=tab][data-tab="files"]').click()
        pane.get_by_role("button", name="Import...", exact=True).click()
        form = top(page)
        form.locator("input[type=file]").set_input_files(file)
        expect(form.locator("input[type=password]")).to_be_visible()  # a sealed file: its passphrase is asked for
        form.locator("input[type=password]").fill("not the passphrase of it")
        form.get_by_role("button", name="Read the file").click()
        expect(form.locator("p.error")).to_be_visible()
        expect(form.get_by_role("button", name="Take in")).to_be_hidden()
        form.locator("input[type=password]").fill("the passphrase of the file")
        form.get_by_role("button", name="Read the file").click()
        expect(form).to_contain_text("KVMs and servers: 1 to add")
        expect(form.locator(".picklist")).to_contain_text("Build server")
        logins = fake.state.logins
        form.get_by_role("button", name="Take in").click()
        told(page, "1 device added")
        page.keyboard.press("Escape")
        # The password came back with it: the device lets the wall in again, and its picture is drawn.
        expect(page.locator("#wall article.has-frame")).to_have_count(1)
        assert fake.state.logins > logins


def test_an_account_that_only_looks_is_offered_nothing_else_and_refused_what_it_asks_for_anyway(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, admin), looking(browser, live) as page:
        # An admin makes the account, on the page.
        sign_in(page, live)
        pane = settings(page, "users")
        pane.get_by_role("button", name="Add account").click()
        form = top(page)
        form.locator("input[type=text]").first.fill("vera")
        assert form.locator("select").first.input_value() == "viewer"  # the least is what is offered first
        form.locator("input[type=password]").fill(OTHER)
        form.get_by_role("button", name="Add account").click()
        told(page, "vera added")
        expect(pane).to_contain_text("vera")
        build, mail = (next(d["id"] for d in admin.get("/api/v1/wall").json()["devices"] if d["name"] == name) for name in ("Build server", "Mail server"))

        with looking(browser, live) as hers:
            sign_in(hers, live, OTHER, name="vera")
            expect(hers.locator("#wall article.has-frame")).to_have_count(2)
            for hidden in ("#add-device", "#select-toggle", "#arrange"):
                expect(hers.locator(hidden)).to_be_hidden()
            expect(hers.get_by_role("button", name="Actions for Build server")).to_be_hidden()
            tile(hers, "Build server").click()
            expect(hers.locator("#focus")).to_be_visible()
            expect(hers.locator("#focus-actions")).to_be_hidden()
            hers.keyboard.press("Escape")
            expect(hers.locator("#focus")).to_be_hidden()
            hers.locator("#open-settings").click()
            expect(top(hers).locator("[role=tab]")).to_have_text(["Alerts", "Security", "About"])  # (Alerts: her own browsers, by Web Push)
            hers.keyboard.press("Escape")

            # What the page does not offer, its script asks for all the same: refused by the wall, each of them.
            assert asks(hers, "POST", f"api/v1/devices/{build}/actions", {"action": "keys", "keys": "MetaLeft,KeyL"}) == 403
            assert asks(hers, "POST", f"api/v1/devices/{build}/actions", {"action": "atx_reset"}) == 403
            assert asks(hers, "DELETE", f"api/v1/devices/{build}") == 403
            assert asks(hers, "GET", "api/v1/users") == 403
            assert asks(hers, "GET", "api/v1/audit") == 403
            assert asks(hers, "POST", "api/v1/export", {"password": OTHER, "passphrase": "", "parts": ["devices"]}) == 403
            assert fakes[0].state.actions == []

            # Limited to one machine, her page has that one and not a word of the other.
            account = next(u for u in admin.get("/api/v1/users").json()["users"] if u["name"] == "vera")
            limited = admin.put(f"/api/v1/users/{account['id']}", json={"name": "vera", "role": "viewer", "devices": [build]})
            assert limited.status_code == 200, limited.text
            hers.reload()
            expect(hers.locator("#wall article")).to_have_count(1)
            expect(tile(hers, "Build server")).to_be_visible()
            assert "Mail server" not in hers.content()
            assert asks(hers, "GET", f"api/v1/devices/{mail}/snapshot") in (403, 404)


def test_signing_out_and_a_session_that_was_ended_from_elsewhere(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(1)
        page.locator("#me-toggle").click()
        expect(page.locator("#me-name")).to_have_text("admin")
        page.locator("#sign-out").click()
        expect(top(page).locator("h2")).to_have_text("Sign out?")
        top(page).get_by_role("button", name="Cancel").click()
        expect(page.locator("#wall article")).to_have_count(1)  # asked, and answered no: still here
        page.locator("#me-toggle").click()
        page.locator("#sign-out").click()
        top(page).get_by_role("button", name="Sign out").click()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        assert page.locator("#wall article").count() == 0 and "Build server" not in page.content()
        assert asks(page, "GET", "api/v1/wall") == 401
        page.reload()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        assert page.locator("#wall article").count() == 0

        # Signed in again, with Settings open on the accounts; then every other browser of the account is
        # signed out from somewhere else. The page notices by itself, and leaves nothing of what it showed.
        sign_in(page, live)
        pane = settings(page, "users")
        expect(pane).to_contain_text("admin")
        assert admin.post("/api/v1/logout", json={"scope": "others"}).status_code == 200
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=40_000)
        expect(page.locator("#auth-card")).to_contain_text("Your session ended")
        expect(page.locator("dialog[open]")).to_have_count(0)
        expect(page.locator("#shell")).to_be_hidden()


def test_a_second_step_is_set_up_on_the_page_and_asked_for_from_then_on(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#me-toggle").click()
        page.locator("#my-security").click()
        pane = top(page).locator("[role=tabpanel]")
        pane.get_by_role("button", name="Add a second step").click()
        form = top(page)
        form.locator("input[type=password]").fill("not my password at all")
        form.get_by_role("button", name="Continue").click()
        expect(form.locator("p.error")).to_be_visible()  # the password is asked for again, and has to be right
        form.locator("input[type=password]").fill(PASSWORD)
        form.get_by_role("button", name="Continue").click()
        expect(form.locator("svg.qr")).to_be_visible()
        secret = form.locator("input.mono").input_value()
        form.get_by_label("Code", exact=True).fill("000000" if code_for(secret) != "000000" else "111111")
        form.get_by_role("button", name="Turn on").click()
        expect(form.locator("p.error")).to_be_visible()  # a code that is not the app's switches nothing on
        form.get_by_label("Code", exact=True).fill(code_for(secret))
        form.get_by_role("button", name="Turn on").click()
        told(page, "Two-factor sign-in is on")
        codes = form.locator("pre.codes").inner_text().split()
        assert len(codes) == 10 and len(set(codes)) == 10
        form.get_by_role("button", name="I have kept them").click()

        def sign_out() -> None:
            page.keyboard.press("Escape")
            expect(page.locator("dialog[open]")).to_have_count(0)
            page.locator("#me-toggle").click()
            page.locator("#sign-out").click()
            top(page).get_by_role("button", name="Sign out").click()
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()

        # From now on the password alone shows nothing: the code is asked for, and a one-time code stands in once.
        sign_out()
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        code = page.locator("#auth-card input[autocomplete=one-time-code]")
        expect(code).to_be_visible()
        expect(page.locator("#shell")).to_be_hidden()
        assert asks(page, "GET", "api/v1/wall") == 401
        page.get_by_role("button", name="No phone at hand? Use a one-time code").click()
        code.fill(codes[0])
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#wall article")).to_have_count(1)

        sign_out()
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        expect(code).to_be_visible()
        page.get_by_role("button", name="No phone at hand? Use a one-time code").click()
        code.fill(codes[0])  # the same one a second time
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#auth-card p.error")).to_be_visible()
        expect(page.locator("#shell")).to_be_hidden()
        code.fill(codes[1])
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#wall article")).to_have_count(1)


def test_where_a_second_step_is_required_nothing_is_shown_until_it_is_set_up(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as page:
        assert admin.post("/api/v1/users", json={"name": "olga", "role": "operator", "password": OTHER}).status_code == 201
        switch_on(admin, PASSWORD)  # whoever makes the rule has done it themselves
        assert admin.put("/api/v1/security", json={"require_totp": "operator"}).status_code == 200
        build = admin.get("/api/v1/wall").json()["devices"][0]["id"]

        page.goto(live.url)
        page.locator("#auth-card input[autocomplete=username]").fill("olga")
        page.locator("#auth-card input[type=password]").fill(OTHER)
        page.get_by_role("button", name="Sign in").click()
        expect(page.get_by_role("heading", name="One more step")).to_be_visible()
        expect(page.locator("#shell")).to_be_hidden()
        assert page.locator("#wall article").count() == 0 and "Build server" not in page.content()
        # The password alone opens nothing, whatever the page's script asks for.
        assert asks(page, "GET", "api/v1/wall") == 403
        assert asks(page, "GET", f"api/v1/devices/{build}/snapshot") == 403
        assert asks(page, "POST", f"api/v1/devices/{build}/actions", {"action": "keys", "keys": "MetaLeft,KeyL"}) == 403
        assert fakes[0].state.actions == []
        page.reload()  # and a page fetched again is the same page
        expect(page.get_by_role("heading", name="One more step")).to_be_visible()

        page.get_by_role("button", name="Set it up").click()
        form = top(page)
        form.locator("input[type=password]").fill(OTHER)
        form.get_by_role("button", name="Continue").click()
        secret = form.locator("input.mono").input_value()
        form.get_by_label("Code", exact=True).fill(code_for(secret))
        form.get_by_role("button", name="Turn on").click()
        expect(form.locator("pre.codes")).to_be_visible()
        # Before the wall is shown, it is asked once more who this is. An answer that does not come at that
        # moment (qKVM busy, a cable out) left the person on a page with nothing more to press, under a notice
        # that something went wrong. What switching the second step on answered is enough to go on with.
        page.route("**/api/v1/session", lambda route: route.abort())
        form.get_by_role("button", name="I have kept them").click()
        expect(page.locator("#wall article")).to_have_count(1)
        expect(page.locator("#auth")).to_be_hidden()
        expect(page.get_by_role("button", name="Actions for Build server")).to_be_visible()  # an operator's wall
        expect(page.locator("#toasts .toast.error")).to_have_count(0)


def test_a_certificate_that_changed_is_shown_and_nothing_is_sent_until_it_is_trusted(tmp_path: Path, browser: Browser) -> None:
    known = FakeKvm(tls_dir=tmp_path / "known").start()
    other: FakeKvm | None = None
    try:
        with a_wall(tmp_path / "wall", ("Build server", known)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_class(re.compile(r"\bhas-frame\b"))
            # At the same address something answers with another certificate: the device after a factory reset,
            # or something else that would like to be told the device's password.
            known.stop()
            other = FakeKvm(port=known.port, tls_dir=tmp_path / "other").start()
            review = tile(page, "Build server").get_by_role("button", name="Review certificate")
            expect(review).to_be_visible(timeout=60_000)
            review.click()
            asked = top(page)
            expect(asked.locator("h2")).to_have_text("Build server certificate")
            shown = asked.locator("code.fingerprint").all_inner_texts()
            assert len(shown) == 2 and shown[0] != shown[1] and all(len(mark) >= 40 for mark in shown), shown
            expect(asked.locator(".note.bad")).to_contain_text("do not trust it")
            asked.get_by_role("button", name="Cancel").click()
            page.wait_for_timeout(1500)
            expect(review).to_be_visible()
            # Shown, looked at, and declined: the one that answers there now has been told no password.
            assert other.state.logins == 0 and other.state.tokens == set()

            review.click()
            top(page).get_by_role("button", name="Trust this certificate").click()
            told(page, "Build server: certificate trusted")
            expect(tile(page, "Build server")).to_have_attribute("data-state", "online", timeout=60_000)
            assert other.state.logins >= 1
    finally:
        known.stop()
        if other is not None:
            other.stop()


def test_a_certificate_box_trusts_nothing_once_its_tile_is_at_another_machine(tmp_path: Path, browser: Browser) -> None:
    # (The second fresh review of the HA round, L2.) "Review certificate" and its Trust went by the tile's id alone: a box opened for one
    # machine, its tile pointed at another meanwhile, showed and pinned what that one's address answered, under the old name. The
    # box asks and trusts for the machine it was opened for (`target`): refused, nothing pinned, and the wall is fetched again.
    known, third = FakeKvm(tls_dir=tmp_path / "known").start(), FakeKvm(tls_dir=tmp_path / "third").start()
    other: FakeKvm | None = None
    try:
        with a_wall(tmp_path / "wall", ("Build server", known)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_class(re.compile(r"\bhas-frame\b"))
            device = admin.get("/api/v1/wall").json()["devices"][0]
            known.stop()
            other = FakeKvm(port=known.port, tls_dir=tmp_path / "other").start()  # (another certificate at its address)
            review = tile(page, "Build server").get_by_role("button", name="Review certificate")
            expect(review).to_be_visible(timeout=60_000)
            asked: list[str] = []
            page.on("request", lambda request: asked.append(request.url) if "/certificate" in request.url else None)
            review.click()
            expect(top(page).locator("h2")).to_have_text("Build server certificate")
            assert parse_qs(urlsplit(asked[-1]).query).get("target") == [device["target"]], asked
            fetched: list[Any] = []
            page.route("**/api/v1/wall", lambda route: fetched.append(route))  # (the wall as it was stays on the page until let through)
            edited = admin.put(f"/api/v1/devices/{device['id']}", json={"name": "Build server", "url": third.url, "username": "admin", "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text
            pinned = admin.get("/api/v1/wall").json()["devices"][0]["fingerprint"]
            top(page).get_by_role("button", name="Trust this certificate").click()
            told(page, "Build server is not the machine you saw any more")
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert admin.get("/api/v1/wall").json()["devices"][0]["fingerprint"] == pinned
            until(page, lambda: bool(fetched), "the page never fetched the wall again")
            for route in fetched:
                route.continue_()
    finally:
        third.stop()
        if other is not None:
            other.stop()


def test_a_forgotten_password_is_replaced_with_the_recovery_key_on_the_page(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with LiveWall(tmp_path) as live, looking(browser, live) as page:
        made = httpx.post(live.url + "/api/v1/setup", headers=CSRF, json={"password": PASSWORD}, timeout=PREPARING)
        assert made.status_code == 200, made.text
        key = made.json()["recovery_key"]
        page.goto(live.url)
        page.get_by_role("button", name="Forgot your password?").click()
        form = top(page)
        both = form.locator("input[type=password]")
        wrong = key[:-4] + ("AAAA" if not key.endswith("AAAA") else "BBBB")
        form.locator("input[placeholder^=XXXX]").fill(wrong)
        both.nth(0).fill(OTHER)
        both.nth(1).fill(OTHER)
        form.get_by_role("button", name="Set the new password").click()
        expect(form.locator("p.error")).to_be_visible()  # a key that is not the key changes nothing
        form.locator("input[placeholder^=XXXX]").fill(key)
        form.get_by_role("button", name="Set the new password").click()
        told(page, "Password changed. Sign in with the new one.")
        expect(page.locator("dialog[open]")).to_have_count(0)

        page.locator("#auth-card input[type=password]").fill(PASSWORD)  # the old one opens nothing any more
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#auth-card p.error")).to_be_visible()
        expect(page.locator("#shell")).to_be_hidden()
        page.locator("#auth-card input[type=password]").fill(OTHER)
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#shell")).to_be_visible()
        expect(page.locator("#wall .empty")).to_be_visible()


def test_a_link_for_a_wall_screen_is_made_on_the_page_shown_once_and_opens_the_wall(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        pane = settings(page, "tokens")
        pane.get_by_role("button", name="Link for a wall screen").click()
        form = top(page)
        form.locator('input[placeholder="Screen in the hall"]').fill("Hall")
        form.get_by_role("button", name="Make the link").click()
        link = form.get_by_label("Display link", exact=True).input_value()
        assert re.fullmatch(re.escape(live.url) + r"/#display&key=qkvm_[A-Za-z0-9_-]{20,80}", link), link
        form.get_by_role("button", name="I have it").click()
        expect(pane).to_contain_text("Hall")
        key = link.split("key=")[1]
        assert key not in page.content()  # shown the once, and in the page no longer

        with looking(browser, live) as screen:
            screen.goto(link)
            expect(screen.locator("#wall article.has-frame")).to_have_count(1)
            assert screen.evaluate("location.href") == f"{live.url}/#display"
            expect(screen.locator("#open-settings")).to_be_hidden()


def test_a_kvm_is_renamed_and_keeps_the_password_that_was_saved_for_it(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    fake = fakes[0]
    with a_wall(tmp_path, ("Build server", fake)) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
        page.get_by_role("button", name="Actions for Build server").click()
        top(page).get_by_role("button", name="Edit...").click()
        form = top(page)
        expect(form.locator("h2")).to_have_text("Edit Build server")
        # The password that is saved is not in the page: its box is empty, and left empty it is kept.
        assert form.locator("input[type=password]").input_value() == ""
        assert DEVICE_PASSWORD not in page.content()
        form.locator("input[type=text]").first.fill("Web server")
        form.get_by_role("button", name="Save", exact=True).click()
        told(page, "Web server saved")
        expect(tile(page, "Web server")).to_have_attribute("data-state", "online")
        expect(tile(page, "Web server")).to_have_class(re.compile(r"\bhas-frame\b"))
        assert page.locator("#wall article").count() == 1
        saved = admin.get("/api/v1/wall").json()["devices"][0]
        assert saved["name"] == "Web server" and saved["has_password"] is True

        # A name that is no name is refused where it is typed, and the tile keeps the one it has.
        page.get_by_role("button", name="Actions for Web server").click()
        top(page).get_by_role("button", name="Edit...").click()
        form = top(page)
        form.locator("input[type=text]").first.fill("two" + chr(0x2028) + "lines")
        form.get_by_role("button", name="Save", exact=True).click()
        expect(form.locator("p.error")).to_be_visible()
        assert admin.get("/api/v1/wall").json()["devices"][0]["name"] == "Web server"


def test_a_spinner_goes_on_turning_where_the_system_asks_for_less_motion(tmp_path: Path, browser: Browser) -> None:
    # Everything else is cut short there; a spinner that stood still said that the work had stopped, while it went on
    # (seen on a computer with Windows' animations switched off, adding a slow server's controller).
    with a_wall(tmp_path) as (live, _), looking(browser, live, reduced_motion="reduce") as page:
        sign_in(page, live)
        turning = page.evaluate(
            """() => {
                const button = document.createElement('button');
                button.className = 'primary';
                button.setAttribute('aria-busy', 'true');
                const spinner = document.createElement('span');
                spinner.className = 'spinner';
                document.body.append(button, spinner);
                const said = [getComputedStyle(button, '::after'), getComputedStyle(spinner)].map(style => [style.animationName, style.animationIterationCount]);
                button.remove();
                spinner.remove();
                return said;
            }"""
        )
        assert turning == [["spin", "infinite"], ["spin", "infinite"]], turning


def test_what_is_no_kvm_is_not_added_anyway_and_a_tile_that_signs_nobody_in_is_still_renamed(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # For a day the page offered "Add anyway" for whatever answers its sign-in with an error. An address that
    # is no KVM at all does that (a mistyped one, a printer, a router's page), and once added it was sent the
    # password every five minutes for good. The button is for a device that cannot be reached; and "Save
    # without checking" also for a tile whose device signs nobody in just now, as long as the address, the
    # user name and the password are left as they are: it can then still be given another name.
    fake = fakes[0]
    elsewhere = Scripted(lambda method, path, head, body: as_json(404, {"error": "there is no such thing here"})).start()
    try:
        with a_wall(tmp_path, ("Build server", fake)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
            page.locator("#add-device").click()
            form = top(page)
            form.locator("textarea").fill(elsewhere.url)
            form.locator("input[type=password]").fill("what would be sent there from then on")
            form.get_by_role("button", name="Check and add").click()
            expect(form.locator("ul.results li.bad")).to_have_count(1)
            expect(form.locator("ul.results li.bad")).to_contain_text("does not sign qKVM in")
            expect(form.locator("ul.results li.bad button")).to_have_count(0)
            form.get_by_role("button", name="Close").click()
            assert page.locator("#wall article").count() == 1 and len(elsewhere.asked("POST", "/api/auth/login")) == 1

            # The KVM on the wall forgets its session and answers every sign-in with an error of its own.
            fake.state.tokens.clear()
            fake.state.login_status = 503
            expect(tile(page, "Build server")).to_have_attribute("data-state", "error", timeout=20_000)
            page.get_by_role("button", name="Actions for Build server").click()
            top(page).get_by_role("button", name="Edit...").click()
            form = top(page)
            address = form.locator("input[type=text]").nth(1)
            as_it_is = address.input_value()
            form.locator("input[type=text]").first.fill("Web server")
            form.get_by_role("button", name="Save", exact=True).click()
            expect(form.locator("p.error")).to_contain_text("does not sign qKVM in")
            anyway = form.get_by_role("button", name="Save without checking")
            expect(anyway).to_be_visible()
            # It is offered for what was refused, as it was sent. Another address in the box, and it is gone at
            # once: left there, it saved unchecked whatever was typed after.
            address.fill(elsewhere.url)
            expect(anyway).to_be_hidden()
            # And for another address it is not offered, with the password for it typed as well: that would be
            # adding what is there. (It answers its sign-in with an error too: the same words, and no button.)
            form.locator("input[type=password]").fill("what would be sent there from then on")
            form.get_by_role("button", name="Save", exact=True).click()
            expect(form.locator("p.error")).to_contain_text("does not sign qKVM in")
            expect(anyway).to_be_hidden()
            address.fill(as_it_is)
            form.locator("input[type=password]").fill("")
            form.get_by_role("button", name="Save", exact=True).click()
            expect(anyway).to_be_visible()
            anyway.click()
            told(page, "Web server saved")
            saved = admin.get("/api/v1/wall").json()["devices"][0]
            assert saved["name"] == "Web server" and saved["has_password"] is True
            assert len(elsewhere.asked("POST", "/api/auth/login")) <= 2  # (asked once more at most, for the address that was tried)
    finally:
        elsewhere.stop()


def test_a_tile_whose_kvm_answers_on_https_since_is_still_renamed_without_checking(tmp_path: Path, browser: Browser) -> None:
    # (The independent review of 0.3.2, L1.) A KVM whose plain address sends everybody on to HTTPS since its tile was made:
    # an edit of the tile says so, and offers that address. Where nothing about how it is signed in to was changed, it offers
    # "Save without checking" as well, as for a device that signs nobody in (which this one is, to the wall); the box had
    # nothing else, and the tile could not be given another name or group at the address it has.
    secure = FakeKvm(FakeState(), tls_dir=tmp_path / "tls").start()
    plain = FakeKvm(FakeState()).start()
    try:
        with a_wall(tmp_path / "wall", ("Comet", plain)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Comet")).to_have_attribute("data-state", "online")
            plain.state.https_at = secure.url
            expect(tile(page, "Comet")).to_have_attribute("data-state", "error", timeout=20_000)
            page.get_by_role("button", name="Actions for Comet").click()
            top(page).get_by_role("button", name="Edit...").click()
            form = top(page)
            form.locator("input[type=text]").first.fill("Comet (old rack)")
            form.get_by_role("button", name="Save", exact=True).click()
            expect(form.locator("p.error")).to_contain_text(f"This KVM answers on HTTPS: its plain address sends everybody to {secure.url}")
            expect(form.get_by_role("button", name=f"Use {secure.url}")).to_be_visible()
            anyway = form.get_by_role("button", name="Save without checking")
            expect(anyway).to_be_visible()
            # Not with a password typed: that is never sent the plain way to a KVM that says it answers on HTTPS.
            password = form.locator("input[type=password]")
            password.fill(DEVICE_PASSWORD)
            expect(anyway).to_be_hidden()
            form.get_by_role("button", name="Save", exact=True).click()
            expect(form.locator("p.error")).to_contain_text("This KVM answers on HTTPS")
            expect(anyway).to_be_hidden()
            password.fill("")
            form.get_by_role("button", name="Save", exact=True).click()
            expect(anyway).to_be_visible()
            anyway.click()
            told(page, "Comet (old rack) saved")
            saved = admin.get("/api/v1/wall").json()["devices"][0]
            assert (saved["name"], saved["url"]) == ("Comet (old rack)", plain.url)
            assert secure.state.logins == 0
    finally:
        plain.stop()
        secure.stop()


def test_the_computer_on_screen_is_switched_from_the_tile_of_a_kvm_with_several_ports(tmp_path: Path, browser: Browser) -> None:
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30), None], active_port=0)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            strip = tile(page, "Rack KVM").locator(".ports")
            expect(strip.locator("button")).to_have_count(3)
            expect(strip.locator("button").nth(0)).to_have_attribute("aria-pressed", "true")
            expect(strip.locator("button").nth(2)).to_have_attribute("aria-label", "Port 3 of Rack KVM: nothing connected")
            strip.locator("button").nth(1).click()
            told(page, "Rack KVM: showing Port 2")
            expect(strip.locator("button").nth(1)).to_have_attribute("aria-pressed", "true")
            assert several.state.actions == ["port 1"] and several.state.active_port == 1
            expect(page.locator("#focus")).to_be_hidden()  # a press on a port is no press on the tile

            # Somebody who only looks sees which computer is on screen, and cannot change it.
            assert admin.post("/api/v1/users", json={"name": "vera", "role": "viewer", "password": OTHER}).status_code == 201
            with looking(browser, live) as hers:
                sign_in(hers, live, OTHER, name="vera")
                ports = tile(hers, "Rack KVM").locator(".ports button")
                expect(ports).to_have_count(3)
                expect(ports.nth(1)).to_have_attribute("aria-pressed", "true")
                expect(ports.nth(0)).to_be_disabled()
                build = admin.get("/api/v1/wall").json()["devices"][0]["id"]
                assert asks(hers, "POST", f"api/v1/devices/{build}/actions", {"action": "port", "port": 0}) == 403
            assert several.state.actions == ["port 1"]
    finally:
        several.stop()


def test_several_are_ticked_and_one_action_run_on_all_of_them(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator('#wall article[data-state="online"]')).to_have_count(2)
        expect(page.locator("#bulkbar")).to_be_hidden()
        tile(page, "Build server").click()  # not picking: a click enlarges
        expect(page.locator("#focus")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("#focus")).to_be_hidden()

        page.locator("#select-toggle").click()
        expect(page.locator("#bulk-count")).to_have_text("0 selected")
        expect(page.locator("#bulk-run")).to_be_disabled()
        tile(page, "Build server").click()  # picking: a click ticks
        expect(page.locator("#focus")).to_be_hidden()
        expect(page.locator("#bulk-count")).to_have_text("1 selected")
        page.locator("#bulk-all").click()
        expect(page.locator("#bulk-count")).to_have_text("2 selected")
        page.locator("#bulk-run").click()
        menu = top(page)
        expect(menu.locator("h2")).to_have_text("2 KVMs selected")

        # Even a harmless key asks first when it goes to several; nothing is sent by opening the question.
        menu.get_by_role("button", name="Lock screen").click()
        asking = top(page)
        expect(asking.locator("ul.targets li")).to_have_count(2)
        asking.get_by_role("button", name="Cancel").click()
        page.wait_for_timeout(400)
        assert fakes[0].state.actions == [] and fakes[1].state.actions == []

        # What can cost somebody their work wants a tick besides.
        menu.get_by_role("button", name="Reboot KVM").click()
        asking = top(page)
        run = asking.get_by_role("button", name="Run on 2 KVMs")
        expect(run).to_be_disabled()
        asking.get_by_label("Yes, do this on all 2 machines").check()
        expect(run).to_be_enabled()
        asking.get_by_role("button", name="Cancel").click()
        page.wait_for_timeout(400)
        assert fakes[0].state.actions == [] and fakes[1].state.actions == []

        menu.get_by_role("button", name="Lock screen").click()
        top(page).get_by_role("button", name="Run on 2 KVMs").click()
        until(page, lambda: all(fake.state.actions for fake in fakes), "the key was not sent to both")
        page.wait_for_timeout(400)
        for fake in fakes:
            assert fake.state.actions == ["shortcut MetaLeft,KeyL"], fake.state.actions  # each of them, and each once


def test_a_question_for_several_names_the_port_of_each_kvm_with_several_inputs(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The outside review 6.2 second re-check, H2.) Keys for several machines go to the computer on screen of each: the question names
    # the port of each KVM with several inputs, as the menu was opened, and each request is for that port.
    several = FakeKvm(FakeState(ports=[(200, 30, 30), (30, 200, 30)], active_port=1)).start()
    try:
        with a_wall(tmp_path, ("Rack KVM", several), ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "Rack KVM").locator(".ports button").nth(1)).to_have_attribute("aria-pressed", "true")
            expect(page.locator('#wall article[data-state="online"]')).to_have_count(2)
            page.locator("#select-toggle").click()
            page.locator("#bulk-all").click()
            page.locator("#bulk-run").click()
            top(page).get_by_role("button", name="Lock screen").click()
            asking = top(page)
            expect(asking.locator("ul.targets li", has_text="Rack KVM")).to_contain_text("port 2")
            expect(asking.locator("ul.targets li", has_text="Build server")).not_to_contain_text("port")
            sent: list[Any] = []
            page.on("request", lambda request: sent.append(request.post_data_json) if request.method == "POST" and request.url.endswith("/actions") else None)
            asking.get_by_role("button", name="Run on 2 KVMs").click()
            expect(top(page).locator("p[role=status]")).to_have_text("Done on all 2 KVMs.")
            assert sorted(str(body.get("input")) for body in sent) == ["1", "None"], sent
            assert several.state.actions == ["shortcut MetaLeft,KeyL"] and fakes[0].state.actions == ["shortcut MetaLeft,KeyL"]
    finally:
        several.stop()


def test_what_was_asked_for_one_machine_is_not_sent_once_an_admin_has_put_another_under_its_tile(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The outside review of 0.4.0, H3.) The question named Build server; while it was open an admin elsewhere pointed the tile
    # at another KVM. The yes sends nothing to either, the page says why and shows the wall anew, and sends nothing again by
    # itself; asked again, it goes to the machine the tile is at now.
    spare = FakeKvm(FakeState(colour=(20, 120, 60), hostname="spare")).start()
    try:
        with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as page:
            [build] = [shown["id"] for shown in admin.get("/api/v1/wall").json()["devices"]]
            sign_in(page, live)
            expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
            page.get_by_role("button", name="Actions for Build server").click()
            menu = top(page)
            menu.get_by_role("button", name="Ctrl+Alt+Del").click()
            expect(top(page).locator("h2")).to_have_text("Ctrl+Alt+Del")
            edit = {"name": "Build server", "url": spare.url, "username": "admin", "password": DEVICE_PASSWORD}
            with the_wall_as_it_was(page) as fetched:
                assert admin.put(f"/api/v1/devices/{build}", json=edit).status_code == 200
                top(page).locator(".actions button").last.click()
                told(page, "Build server is not the machine you saw any more")
                until(page, lambda: bool(fetched), "the page never fetched the wall again")
            page.wait_for_timeout(600)
            assert fakes[0].state.actions == [] and spare.state.actions == [], (fakes[0].state.actions, spare.state.actions)
            # (Asked again from the tile's menu anew: the menu opened before the edit is closed once the wall is shown anew,
            # as its tile is at another machine now: the re-check of the outside review's fixes, R1.)
            expect(page.locator("dialog[open]")).to_have_count(0)
            expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
            page.get_by_role("button", name="Actions for Build server").click()
            top(page).get_by_role("button", name="Ctrl+Alt+Del").click()
            top(page).locator(".actions button").last.click()
            until(page, lambda: spare.state.actions != [], "asked again, it never went to the machine the tile is at now")
            assert spare.state.actions == ["shortcut ControlLeft,AltLeft,Delete"] and fakes[0].state.actions == []
    finally:
        spare.stop()


def test_a_bulk_run_sends_nothing_to_a_tile_whose_machine_an_admin_replaced_while_its_question_was_open(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    spare = FakeKvm(FakeState(colour=(20, 120, 60), hostname="spare")).start()
    try:
        with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, admin), looking(browser, live) as page:
            build = next(shown["id"] for shown in admin.get("/api/v1/wall").json()["devices"] if shown["name"] == "Build server")
            sign_in(page, live)
            expect(page.locator('#wall article[data-state="online"]')).to_have_count(2)
            page.locator("#select-toggle").click()
            page.locator("#bulk-all").click()
            page.locator("#bulk-run").click()
            top(page).get_by_role("button", name="Lock screen").click()
            asking = top(page)
            expect(asking.locator("ul.targets li")).to_have_count(2)
            edit = {"name": "Build server", "url": spare.url, "username": "admin", "password": DEVICE_PASSWORD}
            with the_wall_as_it_was(page):
                assert admin.put(f"/api/v1/devices/{build}", json=edit).status_code == 200
                asking.get_by_role("button", name="Run on 2 KVMs").click()
                run = top(page)
                expect(run.locator("p[role=status]")).to_have_text("1 succeeded, 1 failed.")
            expect(run.locator("ul.progress li.bad")).to_contain_text("Build server is not the machine you saw any more")
            expect(run.get_by_role("button", name=re.compile("Retry"))).to_be_hidden()  # (asked of afresh, not retried from here)
            page.wait_for_timeout(400)
            assert fakes[1].state.actions == ["shortcut MetaLeft,KeyL"]
            assert fakes[0].state.actions == [] and spare.state.actions == [], (fakes[0].state.actions, spare.state.actions)
    finally:
        spare.stop()


def test_several_are_ticked_and_removed_at_once_after_a_question_that_names_them(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    spares = [FakeKvm(FakeState(colour=(20, 120, 60), hostname="spare-a")).start(), FakeKvm(FakeState(colour=(90, 30, 120), hostname="spare-b")).start()]
    try:
        named = (("Build server", fakes[0]), ("Mail server", fakes[1]), ("Spare A", spares[0]), ("Spare B", spares[1]))
        with a_wall(tmp_path, *named) as (live, admin), looking(browser, live) as page:
            ids = {device["name"]: device["id"] for device in admin.get("/api/v1/wall").json()["devices"]}
            sign_in(page, live)
            expect(page.locator("#wall article")).to_have_count(4)
            page.locator("#select-toggle").click()
            remove = page.locator("#bulk-remove")
            expect(remove).to_be_visible()
            expect(remove).to_be_disabled()  # (nothing ticked yet)
            for name in ("Build server", "Mail server", "Spare A"):
                tile(page, name).click()
            expect(page.locator("#bulk-count")).to_have_text("3 selected")

            # The question names each of them with its address, says what goes, and wants the tick before anything is sent.
            remove.click()
            asking = top(page)
            expect(asking.locator("h2")).to_have_text("Remove 3 KVMs?")
            expect(asking.locator("ul.targets li")).to_have_count(3)
            for name, fake in named[:3]:
                expect(asking.locator("ul.targets li", has_text=name)).to_contain_text(fake.url.split("://", 1)[1])
            expect(asking).to_contain_text("Their saved passwords and their history go with them, for good: this cannot be undone.")
            expect(asking).to_contain_text("Settings > Export and import")
            go = asking.get_by_role("button", name="Remove 3 KVMs")
            expect(go).to_be_disabled()
            asking.get_by_label("Yes, remove all 3 machines").check()
            expect(go).to_be_enabled()
            # Cancelled: nothing goes, and the selection is as it was.
            asking.get_by_role("button", name="Cancel").click()
            expect(page.locator("dialog[open]")).to_have_count(0)
            remove.click()
            page.keyboard.press("Escape")  # (and so is a question closed with Esc)
            expect(page.locator("dialog[open]")).to_have_count(0)
            page.wait_for_timeout(300)
            assert len(admin.get("/api/v1/wall").json()["devices"]) == 4
            expect(page.locator("#bulk-count")).to_have_text("3 selected")

            # One of them is taken off by somebody else while the question is open: nothing goes, and that is said.
            remove.click()
            asking = top(page)
            asking.get_by_label("Yes, remove all 3 machines").check()
            assert admin.delete(f"/api/v1/devices/{ids['Spare A']}").status_code == 200
            asking.get_by_role("button", name="Remove 3 KVMs").click()
            expect(asking.locator("p[role=status]")).to_have_text("Spare A is no longer on the wall, so nothing was removed. Look at the selection again.")
            expect(asking.locator("ul.progress li.bad")).to_have_text(re.compile("Spare A.*No longer on the wall"))
            expect(asking.locator("ul.progress li.skipped")).to_have_count(2)
            asking.locator(".actions").get_by_role("button", name="Close").click()
            expect(page.locator("#wall article")).to_have_count(3)
            expect(page.locator("#bulk-count")).to_have_text("2 selected")  # (what is left of the selection)
            assert [device["name"] for device in admin.get("/api/v1/wall").json()["devices"]] == ["Build server", "Mail server", "Spare B"]

            # And now for good: they go, the wall shows what is left, and select mode is left with them.
            remove.click()
            asking = top(page)
            expect(asking.locator("h2")).to_have_text("Remove 2 KVMs?")
            asking.get_by_label("Yes, remove all 2 machines").check()
            asking.get_by_role("button", name="Remove 2 KVMs").click()
            expect(asking.locator("p[role=status]")).to_have_text("2 KVMs removed.")
            expect(asking.locator("h2")).to_have_text("Remove 2 KVMs")  # (a question no more)
            expect(asking.locator("ul.progress li.ok")).to_have_count(2)
            expect(page.locator("#wall article")).to_have_count(1)
            expect(tile(page, "Spare B")).to_be_visible()
            expect(page.locator("#bulkbar")).to_be_hidden()
            expect(page.locator("#select-toggle")).to_have_attribute("aria-pressed", "false")
            asking.locator(".actions").get_by_role("button", name="Close").click()
            assert [device["name"] for device in admin.get("/api/v1/wall").json()["devices"]] == ["Spare B"]
            entries = admin.get("/api/v1/audit", params={"q": "device_removed"}).json()["entries"]
            assert sorted(entry["device"] for entry in entries if entry["event"] == "device_removed") == ["Build server", "Mail server", "Spare A"]

            # An operator has select mode, and no Remove in it; asked for all the same, the wall refuses.
            assert admin.post("/api/v1/users", json={"name": "olga", "role": "operator", "password": OTHER}).status_code == 201
            with looking(browser, live) as hers:
                sign_in(hers, live, OTHER, name="olga")
                expect(hers.locator("#wall article")).to_have_count(1)
                hers.locator("#select-toggle").click()
                expect(hers.locator("#bulkbar")).to_be_visible()
                expect(hers.locator("#bulk-remove")).to_be_hidden()
                assert asks(hers, "POST", "api/v1/devices/remove", {"ids": [ids["Spare B"]]}) == 403
            assert len(admin.get("/api/v1/wall").json()["devices"]) == 1

            # One machine alone: no tick, the question in the singular.
            page.locator("#select-toggle").click()
            tile(page, "Spare B").click()
            remove.click()
            asking = top(page)
            expect(asking.locator("h2")).to_have_text("Remove Spare B?")
            expect(asking).to_contain_text("Its saved password and its history go with it")
            expect(asking.get_by_role("checkbox")).to_have_count(0)
            # Its question closed while the request is out (held here on its way): no second Remove until it is answered,
            # and then what became of it is said where it can still be seen.
            held: list[Any] = []
            page.route("**/api/v1/devices/remove", lambda route: held.append(route))
            asking.get_by_role("button", name="Remove", exact=True).click()
            until(page, lambda: bool(held), "the request never went out")
            page.keyboard.press("Escape")
            expect(page.locator("dialog[open]")).to_have_count(0)
            expect(remove).to_be_disabled()
            expect(page.locator("#bulk-count")).to_have_text("1 selected")
            held[0].continue_()
            told(page, "Spare B removed.")
            expect(page.locator("#wall article")).to_have_count(0)
            expect(page.locator("#bulkbar")).to_be_hidden()
            page.unroute("**/api/v1/devices/remove")
            assert admin.get("/api/v1/wall").json()["devices"] == []
    finally:
        for spare in spares:
            spare.stop()


def test_the_search_and_the_filters_narrow_the_wall_and_typing_presses_no_shortcut(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    dark = FakeKvm(FakeState(signal=False)).start()
    try:
        with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1]), ("Dark one", dark)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(page.locator("#wall article:visible")).to_have_count(3)
            expect(page.locator('#filters button[data-filter="no_signal"] b')).to_have_text("1")
            page.locator("#search").fill("mail")
            expect(page.locator("#wall article:visible")).to_have_count(1)
            expect(tile(page, "Mail server")).to_be_visible()
            # Letters that are shortcuts on the wall (display mode, select, fullscreen) are letters in a box.
            page.locator("#search").press_sequentially("dsf")
            expect(page.locator("#no-match")).to_be_visible()
            expect(page.locator("#display-bar")).to_be_hidden()
            expect(page.locator("#bulkbar")).to_be_hidden()
            assert page.evaluate("document.fullscreenElement") is None
            page.locator("#search").press("Escape")
            expect(page.locator("#wall article:visible")).to_have_count(3)

            # A key held down repeats some thirty times a second, and each one narrows the wall anew before the
            # movement of the one before is over. That is typing, and the page does not call it a fault. (It did:
            # "Something went wrong on this page. Reload it if anything looks stuck.")
            page.locator("#search").focus()
            for _ in range(10):
                page.keyboard.down("m")
                page.wait_for_timeout(33)
            page.keyboard.up("m")
            expect(page.locator("#no-match")).to_be_visible()
            page.wait_for_timeout(500)
            expect(page.locator("#toasts .toast.error")).to_have_count(0)
            page.locator("#search").press("Escape")
            expect(page.locator("#wall article:visible")).to_have_count(3)

            page.locator('#filters button[data-filter="no_signal"]').click()
            expect(page.locator("#wall article:visible")).to_have_count(1)
            expect(tile(page, "Dark one")).to_be_visible()
            page.locator('#filters button[data-filter="no_signal"]').click()  # pressed again: all of them
            expect(page.locator("#wall article:visible")).to_have_count(3)
    finally:
        dark.stop()


def test_a_screen_behind_a_proxy_that_answers_for_the_wall_says_it_waits_and_keeps_its_link(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # Pulled back into 0.2.1 (core round 2, note 6, and the call made there): a screen on the wall that hands its link in
    # behind a reverse proxy whose wall does not answer (the proxy's 502 or 503, for as long as that lasts) forgot its link at
    # the first such answer, though the wall had refused nothing; and while it asked again, five seconds at a time, for as
    # long as that went on, the screen said nothing at all. Now it keeps its link, and says that it waits for the wall.
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, admin), looking(browser, live) as screen:
        key = admin.post("/api/v1/tokens", json={"name": "Hall", "kind": "display"}).json()["token"]
        answering = [False]

        def proxy(route: Any) -> None:
            if answering[0]:
                route.continue_()
            else:  # the wall behind it does not answer: the proxy answers for it
                route.fulfill(status=502, content_type="text/html", body="<html><body><h1>502 Bad Gateway</h1></body></html>")

        screen.route("**/api/v1/display", proxy)
        screen.goto(f"{live.url}/#display&key={key}")
        waiting = screen.get_by_role("heading", name="Waiting for the wall")
        expect(waiting).to_be_visible(timeout=15_000)
        expect(screen.locator("#auth-card")).to_contain_text("It keeps its link and asks again every 5 seconds")
        assert screen.evaluate("localStorage.getItem('qkvm.display-key')") == key
        answering[0] = True  # the wall is back behind the proxy
        expect(screen.locator("#wall article")).to_have_count(1, timeout=20_000)
        expect(waiting).to_have_count(0)
        expect(screen.locator("#banner")).to_be_hidden()
        assert screen.evaluate("localStorage.getItem('qkvm.display-key')") == key


def test_a_screen_on_the_wall_opens_with_its_link_and_goes_dark_when_the_link_is_taken_back(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0]), ("Mail server", fakes[1])) as (live, admin), looking(browser, live) as page:
        made = admin.post("/api/v1/tokens", json={"name": "Hall", "kind": "display"})
        assert made.status_code == 201, made.text
        key, token = made.json()["token"], made.json()["record"]["id"]
        build = next(d["id"] for d in admin.get("/api/v1/wall").json()["devices"] if d["name"] == "Build server")
        page.goto(f"{live.url}/#display&key={key}")
        expect(page.locator("#wall article.has-frame")).to_have_count(2)
        # The key is taken out of the address, where it would be on show for whoever walks past the screen.
        assert page.evaluate("location.href") == f"{live.url}/#display"
        assert key not in page.content()
        # A screen looks. It is offered nothing to press, and what its script asks for anyway is refused.
        for hidden in ("#add-device", "#select-toggle", "#open-settings"):
            expect(page.locator(hidden)).to_be_hidden()
        assert asks(page, "POST", f"api/v1/devices/{build}/actions", {"action": "keys", "keys": "MetaLeft,KeyL"}) == 403
        assert asks(page, "GET", "api/v1/tokens") == 403
        assert asks(page, "POST", "api/v1/password", {"current": key, "new": OTHER}) == 403
        assert fakes[0].state.actions == []

        # The power comes back after a cut, the browser starts again on the address it has: the wall is there.
        page.reload()
        expect(page.locator("#wall article")).to_have_count(2)

        # Taken back by an admin, the screen goes dark by itself and asks for a sign-in.
        assert admin.delete(f"/api/v1/tokens/{token}").status_code == 200
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=40_000)
        expect(page.locator("#shell")).to_be_hidden()
        assert asks(page, "GET", "api/v1/wall") == 401


def test_another_site_cannot_show_the_wall_inside_itself(tmp_path: Path, browser: Browser) -> None:
    with a_wall(tmp_path) as (live, _):
        context = browser.new_context()
        try:
            page = context.new_page()
            # (Answered here, by the test: nothing is asked of any network for it.)
            page.route("http://another.invalid/**", lambda route: route.fulfill(content_type="text/html", body=f'<iframe src="{live.url}/"></iframe>'))
            page.goto("http://another.invalid/")
            page.wait_for_load_state("load")
            page.wait_for_timeout(500)
            inside = page.frames[-1]
            assert inside is not page.main_frame
            assert inside.locator("#auth, #shell, script").count() == 0, inside.url
            # ...while the same address by itself is the page.
            page.goto(live.url)
            expect(page.locator("#auth-card")).to_be_visible()
        finally:
            context.close()


def test_a_page_from_another_port_of_the_same_address_cannot_press_anything(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # A browser keeps cookies by name and not by port: whatever else is served from the address the wall is
    # looked at under (a KVM's own page, another program on the same computer) is sent the wall's cookie along
    # with every request it makes to the wall. The cookie is therefore not what a change is believed by.
    fake = fakes[0]
    with a_wall(tmp_path, ("Build server", fake)) as (live, admin):
        build = admin.get("/api/v1/wall").json()["devices"][0]["id"]
        context = browser.new_context()
        try:
            page = context.new_page()
            sign_in(page, live)
            press = f"{live.url}/api/v1/devices/{build}/actions"
            went: list[Request] = []
            context.on("request", lambda request: went.append(request) if request.url == press else None)
            attack = f"""<script>
              const what = JSON.stringify({{ action: 'keys', keys: 'MetaLeft,KeyL' }});
              window.tried = Promise.allSettled([
                fetch('{press}', {{ method: 'POST', mode: 'no-cors', credentials: 'include', headers: {{ 'Content-Type': 'text/plain' }}, body: what }}),
                fetch('{press}', {{ method: 'POST', credentials: 'include', headers: {{ 'Content-Type': 'application/json', 'X-QKVM': '1' }}, body: what }}),
              ]).then(all => all.map(one => one.status));
            </script>
            <form method="post" action="{press}" enctype="text/plain"><input name='{{"action":"keys","keys":"MetaLeft,KeyL","x":"' value='"}}'></form>"""
            other = f"http://127.0.0.1:{closed_port()}"
            # (Answered here, by the test: nothing listens on that port.)
            page.route(other + "/**", lambda route: route.fulfill(content_type="text/html", body=attack))
            page.goto(other + "/")
            # A script there asks twice: plainly, and with the header a change needs. Neither comes to anything.
            assert page.evaluate("window.tried") == ["rejected", "rejected"]
            # A form is the oldest way. The browser goes where it points, cookie and all, and shows what the wall says.
            with page.expect_navigation():
                page.evaluate("document.querySelector('form').submit()")
            assert json.loads(page.locator("body").inner_text()) == {"code": "forbidden", "message": "Cross-site request refused"}
            page.wait_for_timeout(300)
            assert fake.state.actions == []
            # It was not for want of the cookie: that went along each time, as said above.
            cookies = [request.all_headers().get("cookie", "") for request in went]
            assert len(cookies) >= 2 and all("qkvm_session=" in cookie for cookie in cookies), cookies
            # (From the wall's own page the same request is a key press: that it is refused is not for any other reason.)
            page.goto(live.url)
            expect(page.locator("#wall article")).to_have_count(1)
            assert asks(page, "POST", f"api/v1/devices/{build}/actions", {"action": "keys", "keys": "MetaLeft,KeyL"}) == 200
            assert fake.state.actions == ["shortcut MetaLeft,KeyL"]
        finally:
            context.close()


def test_the_page_is_served_with_its_rules_and_keeps_to_them(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        reply = page.goto(live.url)
        assert reply is not None
        rules = reply.headers.get("content-security-policy", "")
        said = dict(part.strip().split(" ", 1) for part in rules.split(";") if " " in part.strip())
        assert said.get("default-src") == "'self'" or said.get("script-src") == "'self'", rules
        assert "unsafe-inline" not in said.get("script-src", said.get("default-src", "")) and "unsafe-eval" not in rules, rules
        assert said.get("frame-ancestors") == "'none'", rules
        assert reply.headers.get("x-content-type-options") == "nosniff"
        # What the rules forbid, tried from inside the page: a script written into it does not run, nor one from elsewhere.
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in").click()
        expect(page.locator("#wall article")).to_have_count(1)
    # (Outside `looking`: this page breaks the rules on purpose, and is told so.)
    with a_wall(tmp_path / "second") as (live, _):
        context = browser.new_context()
        try:
            page = context.new_page()
            refused: list[str] = []
            page.on("console", lambda message: refused.append(message.text) if "Content Security Policy" in message.text else None)
            page.goto(live.url)
            page.evaluate("""() => { const s = document.createElement('script'); s.textContent = 'window.inline = 1'; document.head.append(s);
              const d = document.createElement('div'); d.innerHTML = '<img src="x" onerror="window.handler = 1">'; document.body.append(d); }""")
            page.wait_for_timeout(500)
            assert page.evaluate("[window.inline, window.handler]") == [None, None]
            assert len(refused) >= 2, refused
        finally:
            context.close()


@pytest.mark.parametrize("motion", ["reduce", "no-preference"])
def test_nothing_is_typed_into_a_machine_by_keys_meant_for_the_page(tmp_path: Path, browser: Browser, fakes: list[FakeKvm], motion: str) -> None:
    # The wall looks; it is no console. Whatever is typed while a tile has the focus, or while one is
    # enlarged, stays with the page: the machine behind it gets none of it.
    fake = fakes[0]
    with a_wall(tmp_path, ("Build server", fake)) as (live, _), looking(browser, live) as page:
        page.emulate_media(reduced_motion=motion)
        sign_in(page, live)
        expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
        tile(page, "Build server").focus()
        page.keyboard.type("rm")
        page.keyboard.press("Space")
        # The first space opens the view and focuses its Close button. A later
        # space can activate that button, so settle the opening before typing
        # the rest; do not assume the whole string leaves the view open.
        expect(page.locator("#focus")).to_be_visible()
        page.keyboard.type("-rf /")
        page.keyboard.press("Control+Alt+Delete")
        page.keyboard.press("Escape")  # whatever the letters opened
        page.keyboard.press("Escape")
        expect(page.locator("#focus")).to_be_hidden()
        tile(page, "Build server").focus()
        expect(tile(page, "Build server")).to_be_focused()
        page.keyboard.press("Enter")
        expect(page.locator("#focus")).to_be_visible()
        page.keyboard.type("shutdown now")
        page.keyboard.press("Delete")
        page.wait_for_timeout(500)
        assert fake.state.actions == []


def test_escape_cancels_queued_enlargements_and_older_openings_do_not_return(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Build server", fakes[0])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "Build server")).to_have_attribute("data-state", "online")
        # Control transition callback delivery rather than depending on the runner's
        # animation speed. The normal keyboard handlers still receive every key.
        page.evaluate("""() => {
          window.openings = [];
          document.startViewTransition = update => {
            window.openings.push(update);
            return { ready: Promise.resolve(), finished: Promise.resolve() };
          };
        }""")
        tile(page, "Build server").focus()
        page.keyboard.press("Enter")
        assert page.evaluate("window.openings.length") == 1
        page.keyboard.press("Escape")
        page.evaluate("window.openings.shift()()")
        expect(page.locator("#focus")).to_be_hidden()
        expect(tile(page, "Build server")).to_be_focused()

        page.keyboard.press("Enter")
        page.keyboard.press("Enter")
        assert page.evaluate("window.openings.length") == 2
        page.evaluate("window.openings.pop()()")  # newest opening delivered first
        expect(page.locator("#focus")).to_be_visible()
        page.keyboard.press("Escape")  # queue its closing
        page.evaluate("window.openings.shift()()")  # stale opening must do nothing
        page.evaluate("window.openings.shift()()")  # close the requested view
        expect(page.locator("#focus")).to_be_hidden()
        expect(tile(page, "Build server")).to_be_focused()
        assert fakes[0].state.actions == []


# --- what an outside reviewer walked through, and what it found on the way ------------------------------------


def arranging(page: Page) -> None:
    page.locator("#view-toggle").click()
    page.locator("#arrange").click()
    expect(page.get_by_role("toolbar", name="Arrange the tiles")).to_be_visible()


def test_the_places_of_the_tiles_are_counted_after_one_has_moved(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # A tile moved one place on, with the movement on screen that a browser shows as it comes: the tiles
    # changed places and kept each other's numbers. (Counted right away, and moved a moment later.)
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        arranging(page)
        page.get_by_role("button", name="Alpha: one place later", exact=True).click()
        expect(page.locator("#wall article").first).to_have_attribute("data-id", admin.get("/api/v1/wall").json()["devices"][1]["id"])
        expect(page.get_by_label("Place of Alpha", exact=True)).to_have_value("2")
        expect(page.get_by_label("Place of Beta", exact=True)).to_have_value("1")


def test_an_order_is_saved_for_everybody_and_one_that_is_left_is_not(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live, reduced_motion="reduce") as page:
        sign_in(page, live)
        as_added = [device["id"] for device in admin.get("/api/v1/wall").json()["devices"]]
        arranging(page)
        assert page.evaluate("document.querySelector('.top').inert") is True  # the top bar rests meanwhile
        page.get_by_label("Place of Alpha", exact=True).fill("2")
        page.get_by_label("Place of Alpha", exact=True).press("Tab")
        page.get_by_role("button", name="Save this order", exact=True).click()
        expect(page.locator("#shell")).not_to_have_class(re.compile("arranging"))
        assert [device["id"] for device in admin.get("/api/v1/wall").json()["devices"]] == as_added[::-1]
        page.reload()
        expect(page.locator("#wall article").first).to_have_attribute("data-id", as_added[1])
        arranging(page)
        page.get_by_role("button", name="Beta: one place later", exact=True).click()
        page.keyboard.press("Escape")  # left: as it was
        expect(page.get_by_role("toolbar", name="Arrange the tiles")).to_have_count(0)
        expect(page.locator("#wall article").first).to_have_attribute("data-id", as_added[1])
        assert [device["id"] for device in admin.get("/api/v1/wall").json()["devices"]] == as_added[::-1]


def test_a_session_that_ends_while_the_tiles_are_being_arranged_takes_the_arranging_with_it(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # Signed out from elsewhere in the middle of it, and signed in again on the same page: the tiles were
    # back, and so were the bar for arranging them and a top bar that took no click, until the page was
    # fetched anew.
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        arranging(page)
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=40_000)
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.locator("#wall article")).to_have_count(2)
        assert page.evaluate("document.querySelector('.top').inert") is False
        expect(page.get_by_role("toolbar", name="Arrange the tiles")).to_have_count(0)
        expect(page.locator("#shell")).not_to_have_class(re.compile("arranging"))
        expect(page.locator("#wall .arrange")).to_have_count(0)
        page.locator("#open-settings").click()  # and the top bar takes a click
        expect(top(page).locator("h2")).to_have_text("Settings")


def test_an_order_still_being_saved_when_the_session_ended_leaves_the_next_arranging_alone(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # "Save this order" pressed, and before the wall's answer arrived the session ended from elsewhere;
    # signed in again on the same page and arranging once more. Then the answer about the first order
    # came: it ended an arranging that was not its own (the top bar took clicks again, the tiles lost
    # their handles, and the bar "Arrange" stayed for good, with a Cancel that did nothing).
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        arranging(page)
        held: list[Any] = []
        page.route("**/api/v1/wall/order", lambda route: held.append((route, route.fetch())))
        page.get_by_role("button", name="Save this order").click()
        until(page, lambda: bool(held), "the order was never sent")
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=40_000)
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.locator("#wall article")).to_have_count(2)
        arranging(page)
        route, answer = held.pop()
        route.fulfill(response=answer)  # the wall's answer about the first order, only now
        page.wait_for_timeout(700)
        assert page.locator("#toasts .toast", has_text="The order is saved").count() == 0  # (looked at now, not waited for: it is not said to somebody who is arranging anew)
        bar = page.get_by_role("toolbar", name="Arrange the tiles")
        expect(bar).to_have_count(1)
        expect(page.locator("#shell")).to_have_class(re.compile("arranging"))
        assert page.evaluate("document.querySelector('.top').inert") is True
        bar.get_by_role("button", name="Cancel").click()  # and this arranging is still left the way it is left
        expect(bar).to_have_count(0)
        expect(page.locator("#shell")).not_to_have_class(re.compile("arranging"))
        assert page.evaluate("document.querySelector('.top').inert") is False


def test_a_session_that_ended_once_sends_a_new_sign_in_back_to_the_sign_in_page_never(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # The session ended from elsewhere, and two of the page's questions were answered "signed out" a moment apart. Each
    # went the way back to the sign-in page, which asks the wall first whether there is an identity provider to offer;
    # the second answer to that came after the person had signed in again, and the sign-in page came back over the new
    # wall, its tiles gone (seen as 0 tiles in the arranging tests above, 1 run in 5 on a busy machine).
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(2)
        held: list[Any] = []
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))  # every question about the provider waits until let through here
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        page.evaluate("Promise.allSettled([api('GET', 'api/v1/status'), api('GET', 'api/v1/wall')])")  # two answers "signed out"
        until(page, lambda: bool(held), "the page never went back to the sign-in page")
        held.pop(0).continue_()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.locator("#wall article")).to_have_count(2)
        for late in held:  # any other way back to the sign-in page from that session's end: answered only now
            late.continue_()
        page.wait_for_timeout(700)
        assert page.locator("#auth").is_hidden() and page.locator("#wall article").count() == 2
        page.locator("#open-settings").click()  # and the new wall is the one in use
        expect(top(page).locator("h2")).to_have_text("Settings")


def test_a_question_of_the_ended_session_answered_signed_out_after_a_new_sign_in_leaves_the_new_wall(tmp_path: Path, browser: Browser, fakes: list[FakeKvm], monkeypatch: pytest.MonkeyPatch) -> None:
    # (The fresh review of the HA round, M1.) One of the page's questions sent under the session that ended (its own look at its
    # machines, held at the wall) was answered "signed out" only after the person had signed in again: a request that waits at
    # the wall asks at its end who is asking, and the old cookie is nobody. It put the sign-in page over the new wall. An answer
    # to a question of a wall that has gone since says nothing of the one on show.
    plain = kvm.KvmDevice.status
    hold, entered, gate = [False], threading.Event(), threading.Event()

    async def held(self: kvm.KvmDevice) -> dict[str, Any]:
        found = await plain(self)
        if hold[0]:
            hold[0] = False
            entered.set()
            while not gate.is_set():
                await asyncio.sleep(0.01)
        return found

    monkeypatch.setattr(kvm.KvmDevice, "status", held)
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(2)
        hold[0] = True
        until(page, entered.is_set, "the page never asked how its machines are")  # (its own look, held at the wall)
        try:
            assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
            page.evaluate("api('GET', 'api/v1/wall').catch(() => {})")  # (the session's end, as the page learns it)
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
            page.locator("#auth-card input[type=password]").fill(PASSWORD)
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.locator("#wall article")).to_have_count(2)
        finally:
            gate.set()  # the look asked under the ended session is answered now: "signed out"
        page.wait_for_timeout(2000)
        assert page.locator("#auth").is_hidden() and page.locator("#wall article").count() == 2, "the sign-in page came back over the new wall"


def test_an_edit_answered_signed_out_after_a_new_sign_in_leaves_the_new_wall(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (M1, with nothing held but a KVM slow to sign in.) An admin's edit pointed a tile at it, seconds of talking to it before the
    # turn of changes asks again who is asking; the session ended meanwhile, the person signed in again, and the edit's answer
    # "signed out" came after that: the sign-in page over the new wall.
    slow = FakeKvm(FakeState(slow_login=8)).start()
    try:
        with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(page.locator("#wall article")).to_have_count(2)
            beta = next(d for d in admin.get("/api/v1/wall").json()["devices"] if d["name"] == "Beta")["id"]
            page.evaluate(
                "([id, url, password]) => { window.editAnswer = undefined; api('PUT', `api/v1/devices/${id}`, { name: 'Beta', url, username: 'admin', password })"
                ".then(() => { window.editAnswer = 'ok'; }, ex => { window.editAnswer = ex.code; }); }",
                [beta, slow.url, DEVICE_PASSWORD],
            )
            until(page, lambda: slow.state.logins > 0, "the edit never reached the slow KVM")  # (counted as its sign-in begins)
            assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
            page.evaluate("api('GET', 'api/v1/wall').catch(() => {})")
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
            page.locator("#auth-card input[type=password]").fill(PASSWORD)
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.locator("#wall article")).to_have_count(2)
            assert page.evaluate("window.editAnswer") is None, "the edit was answered before the new sign-in: nothing was tried"
            until(page, lambda: page.evaluate("window.editAnswer !== undefined"), "the edit was never answered")
            page.wait_for_timeout(2000)
            assert page.locator("#auth").is_hidden(), f"the sign-in page came back over the new wall (the edit's answer: {page.evaluate('window.editAnswer')})"
    finally:
        slow.stop()


# Holds the answer to the page's first question of how the machines are (GET /api/v1/status) until the test lets it go.
FIRST_STATUS_HELD = """(() => {
    const original = window.fetch.bind(window);
    let first = true;
    const gate = new Promise(resolve => { window.letTheStatusGo = resolve; });
    window.fetch = async (...given) => {
        const answer = await original(...given);
        if (first && new URL(answer.url).pathname === '/api/v1/status') {
            first = false;
            window.statusHeld = true;
            await gate;
        }
        return answer;
    };
})()"""


def test_a_menu_waiting_for_its_first_word_of_a_machine_is_not_opened_over_the_sign_in_page(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The fresh review of the HA round, M2.) The Actions menu of a machine the page had no word of yet waits up to two seconds for a
    # look; the look was answered "signed out", the way back to the sign-in page closed the dialogs open then, and the menu opened
    # a moment later over the sign-in page, naming the machine (its host, its saved actions) to whoever was at the screen.
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, admin), looking(browser, live) as page:
        page.add_init_script(FIRST_STATUS_HELD)
        sign_in(page, live)
        until(page, lambda: page.evaluate("window.statusHeld === true"), "the page never asked how the machine is")
        held: list[Any] = []
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        page.get_by_role("button", name="Actions for Alpha").click()
        until(page, lambda: bool(held), "the page never went back to the sign-in page")
        page.wait_for_timeout(500)
        for route in held:
            route.continue_()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        page.wait_for_timeout(2500)  # (past the menu's two seconds)
        assert page.locator("dialog[open]").count() == 0, f"over the sign-in page: {top(page).inner_text()!r}"


def test_a_dialog_opened_while_the_way_back_to_the_sign_in_page_waits_is_not_left_over_it(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (M2.) The way back to the sign-in page closed the dialogs open at the first answer "signed out", then asked the wall about its
    # identity provider (up to 30 s). Settings, opened meanwhile, was answered "signed out", which no longer went the way again,
    # and stayed open over the sign-in page. Every dialog is closed as the sign-in page is shown. (The wall goes at once now, its
    # Settings button with it: the dialog is opened as a path that comes late would open it.)
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(1)
        held: list[Any] = []
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        page.evaluate("api('GET', 'api/v1/wall').catch(() => {})")
        until(page, lambda: bool(held), "the page never went back to the sign-in page")
        page.evaluate("settingsDialog()")
        expect(top(page)).to_be_visible()
        page.wait_for_timeout(1500)  # (its own questions, answered "signed out")
        for route in held:
            route.continue_()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible()
        page.wait_for_timeout(500)
        assert page.locator("dialog[open]").count() == 0, f"over the sign-in page: {top(page).inner_text()[:300]!r}"


def test_the_wall_goes_at_once_when_the_session_ends_and_the_sign_in_page_comes_without_the_providers_word(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The second fresh review of the HA round, L1.) Between the first answer "signed out" and the sign-in page, the wall (its tiles,
    # their pictures, the large view's last frame) stayed on show and took clicks while the wall was asked about its identity
    # provider, up to 30 s on a wall slow to answer. The wall goes at once, and the question has a few seconds: without an
    # answer, the sign-in page is the plain one.
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(1)
        held: list[Any] = []
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))  # (never answered)
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        page.evaluate("api('GET', 'api/v1/wall').catch(() => {})")
        until(page, lambda: bool(held), "the page never went back to the sign-in page")
        assert page.locator("#shell").is_hidden() and page.locator("#wall article").count() == 0, "the wall stayed on show"
        began = time.monotonic()
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=20_000)
        assert time.monotonic() - began < 10, time.monotonic() - began
        expect(page.locator("#auth-card")).to_contain_text("Your session ended")
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.locator("#wall article")).to_have_count(1)


def test_the_providers_button_comes_to_a_sign_in_page_whose_wall_takes_six_seconds_to_say_it(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The third fresh review of the HA round, L2.) The question whether there is an identity provider's button had 5 s also when the
    # page was first opened, and nothing asked again: on a wall that took 6 s to answer, the sign-in page had no "Sign in with
    # ...", and accounts the provider made, which have no password, had only a reload. The first opening waits for it as before;
    # the way back from a session that ended shows the plain page after 5 s, and the button comes to it when the answer does.
    late = {"on": True, "name": "Okta"}
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, admin), looking(browser, live) as page:
        held: list[Any] = []
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))
        page.goto(live.url + "/")
        until(page, lambda: bool(held), "the page never asked about its provider")
        page.wait_for_timeout(6000)
        held.pop(0).fulfill(json=late)
        expect(page.get_by_role("button", name="Sign in with Okta")).to_have_count(1)
        page.unroute("**/api/v1/oidc/offer")
        page.locator("#auth-card input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.locator("#wall article")).to_have_count(1)
        # The way back: the plain page first, the button once the answer comes, and what was typed meanwhile stays.
        page.route("**/api/v1/oidc/offer", lambda route: held.append(route))
        assert admin.post("/api/v1/logout", json={"scope": "all"}).status_code == 200
        page.evaluate("api('GET', 'api/v1/wall').catch(() => {})")
        until(page, lambda: bool(held), "the page never went back to the sign-in page")
        expect(page.get_by_role("heading", name="Sign in")).to_be_visible(timeout=20_000)
        expect(page.get_by_role("button", name="Sign in with Okta")).to_have_count(0)
        page.locator("#auth-card input[type=password]").fill("half typed")
        held.pop(0).fulfill(json=late)
        expect(page.get_by_role("button", name="Sign in with Okta")).to_have_count(1)
        expect(page.locator("#auth-card input[type=password]")).to_have_value("half typed")


def test_a_wall_fetched_again_for_a_wall_that_has_gone_since_draws_nothing(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    # (The third fresh review of the HA round, a nit.) A fetch of the wall made under one wall run (the session that ended, an account
    # signed out) and answered after another had started drew its tiles over the new wall: the old account's, where another
    # signed in meanwhile. An answer for a wall that has gone since draws nothing.
    with a_wall(tmp_path, ("Alpha", fakes[0])) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(page.locator("#wall article")).to_have_count(1)
        held: list[Any] = []

        def first_held(route: Any) -> None:
            if held:
                route.continue_()
            else:
                held.append((route, route.fetch()))  # (the wall as it is now, its answer kept back)

        page.route("**/api/v1/wall", first_held)
        page.evaluate("() => { reloadWall(); }")  # (not waited for: its answer is held)
        until(page, lambda: bool(held), "the wall was never fetched again")
        reply = admin.post("/api/v1/devices", json={"url": fakes[1].url, "password": DEVICE_PASSWORD, "name": "Beta"})
        assert reply.status_code == 201, reply.text
        page.evaluate("startWall()")  # (another wall run: as after a new sign-in)
        expect(page.locator("#wall article")).to_have_count(2)
        route, answer = held.pop()
        route.fulfill(response=answer)  # the answer for the wall before, only now
        page.wait_for_timeout(700)
        assert page.locator("#wall article").count() == 2, "the answer for the wall before was drawn over the new one"


def test_what_is_taken_in_from_a_file_is_what_its_summary_showed(tmp_path: Path, browser: Browser) -> None:
    # A file chosen and "Read the file" pressed; then, before the wall had answered, another file chosen.
    # The first one's summary came up, with a "Take in" that took the second: a list approved, another one
    # taken. An answer about a file that is no longer the chosen one is not shown, and what is taken is what
    # the summary on show was made from.
    first = json.dumps({"format": exchange.FORMAT, "version": 1, "actions": [{"name": "A harmless key", "kind": "keys", "keys": "ShiftLeft"}]})
    second = json.dumps({"format": exchange.FORMAT, "version": 1, "actions": [{"name": "Another key altogether", "kind": "keys", "keys": "ControlLeft,AltLeft,Delete"}]})
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        settings(page, "files").get_by_role("button", name="Import...", exact=True).click()
        form = top(page)
        held: list[Any] = []
        page.route("**/api/v1/import/read", lambda route: held.append((route, route.fetch())))
        page.evaluate("""() => { window.filesRead = 0; const read = File.prototype.text;
          File.prototype.text = async function () { const text = await read.call(this); window.filesRead += 1; return text; }; }""")
        picker = form.locator("input[type=file]")
        picker.set_input_files({"name": "first.json", "mimeType": "application/json", "buffer": first.encode()})
        form.get_by_role("button", name="Read the file").click()
        until(page, lambda: bool(held), "the first file was never sent to be read")
        picker.set_input_files({"name": "second.json", "mimeType": "application/json", "buffer": second.encode()})
        page.wait_for_function("window.filesRead === 2")  # the second is the chosen one now, and is read in
        route, answer = held.pop()
        route.fulfill(response=answer)  # ...and only then does the wall's answer about the first arrive
        page.wait_for_timeout(600)
        assert "A harmless key" not in form.inner_text()  # nothing of the first is on show
        expect(form.get_by_role("button", name="Take in", exact=True)).to_be_hidden()
        assert admin.get("/api/v1/actions").json()["actions"] == []
        # Read again, it is the second that is shown, and the second that is taken.
        page.unroute("**/api/v1/import/read")
        form.get_by_role("button", name="Read the file").click()
        expect(form).to_contain_text("Another key altogether")
        assert "A harmless key" not in form.inner_text()
        form.get_by_role("button", name="Take in", exact=True).click()
        told(page, "saved actions")
        assert [action["name"] for action in admin.get("/api/v1/actions").json()["actions"]] == ["Another key altogether"]


def test_a_console_over_vncs_is_said_to_be_encrypted_and_how_its_certificate_is_checked(tmp_path: Path, browser: Browser) -> None:
    # The summary of a file said "its certificate is not checked" only of addresses with https://, and the list of KVMs
    # called every other one "Unencrypted (http)": a console over vncs:// whose certificate is not checked was neither.
    file = json.dumps({
        "format": exchange.FORMAT,
        "version": 1,
        "devices": [
            {"url": "vncs://unchecked.invalid:5901", "kind": "vnc", "name": "Unchecked console", "tls": "insecure"},
            {"url": "vnc://plain.invalid:5901", "kind": "vnc", "name": "Plain console"},
        ],
    })  # fmt: skip
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        settings(page, "files").get_by_role("button", name="Import...", exact=True).click()
        form = top(page)
        form.locator("input[type=file]").set_input_files({"name": "consoles.json", "mimeType": "application/json", "buffer": file.encode()})
        form.get_by_role("button", name="Read the file").click()
        expect(form.locator(".picklist div", has_text="Unchecked console")).to_contain_text("its certificate is not checked")
        expect(form.locator(".picklist div", has_text="Plain console")).not_to_contain_text("certificate")
        form.get_by_role("button", name="Take in", exact=True).click()
        told(page, "2 devices added")
        top(page).locator('[role=tab][data-tab="devices"]').click()  # (Settings, which the import was opened from)
        pane = top(page).locator("[role=tabpanel]")
        expect(pane.locator("tr", has_text="Unchecked console")).to_contain_text("Not checked")
        expect(pane.locator("tr", has_text="Unchecked console")).not_to_contain_text("Unencrypted")
        expect(pane.locator("tr", has_text="Plain console")).to_contain_text("Unencrypted (vnc)")


def test_metrics_are_switched_on_given_a_new_token_and_switched_off(tmp_path: Path, browser: Browser) -> None:
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page, httpx.Client(base_url=live.url) as collector:
        sign_in(page, live)
        pane = settings(page, "metrics")
        assert collector.get("/metrics").status_code == 404  # off: nothing is there
        pane.get_by_role("button", name="Switch on and make a token").click()
        token = pane.get_by_label("Metrics token").input_value()
        assert collector.get("/metrics").status_code == 401
        assert collector.get("/metrics", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        pane.get_by_role("button", name="Make a new token").click()
        top(page).get_by_role("button", name="Make a new token").click()  # asked first: the one in use stops working
        expect(pane.get_by_label("Metrics token")).not_to_have_value(token)
        newer = pane.get_by_label("Metrics token").input_value()
        assert collector.get("/metrics", headers={"Authorization": f"Bearer {token}"}).status_code == 401
        assert collector.get("/metrics", headers={"Authorization": f"Bearer {newer}"}).status_code == 200
        pane.get_by_role("button", name="Switch off", exact=True).click()
        expect(pane.get_by_role("button", name="Switch on and make a token")).to_be_visible()
        assert collector.get("/metrics", headers={"Authorization": f"Bearer {newer}"}).status_code != 200


def test_a_token_for_a_script_does_what_its_role_may_and_nothing_once_taken_back(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        pane = settings(page, "tokens")
        pane.get_by_role("button", name="Token for a script").click()
        form = top(page)
        form.locator('input[placeholder^="Nightly"]').fill("A script that looks")
        form.get_by_role("combobox").first.select_option("viewer")
        form.get_by_role("button", name="Make the token").click()
        token = form.get_by_label("Token", exact=True).input_value()
        with httpx.Client(base_url=live.url, headers={**CSRF, "Authorization": f"Bearer {token}"}) as script:
            seen = script.get("/api/v1/wall").json()["devices"]
            assert len(seen) == 2
            assert script.post(f"/api/v1/devices/{seen[0]['id']}/actions", json={"action": "reboot"}).status_code == 403
            assert script.get("/api/v1/users").status_code == 403
            form.get_by_role("button", name="I have it").click()
            pane.get_by_role("button", name="Take back", exact=True).click()
            top(page).get_by_role("button", name="Take it back", exact=True).click()
            told(page, "A script that looks taken back")
            assert script.get("/api/v1/wall").status_code == 401
        assert fakes[0].state.actions == []


def test_alerts_are_set_up_tried_paused_and_their_destination_removed(tmp_path: Path, browser: Browser) -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from tests.stand_ins import stand_in

    received: list[bytes] = []

    class Taking(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *said: Any) -> None:
            pass

    taking = ThreadingHTTPServer(("127.0.0.1", 0), Taking)  # where the alerts of this test go: this computer, and nowhere else
    # (By a name of its own: the wall sends nothing to this computer, and a test's stand-in is reached by its name. 0.4.0)
    address = f"http://{stand_in(taking.server_port)}/notice"
    worker = threading.Thread(target=taking.serve_forever, daemon=True)
    worker.start()
    try:
        with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            pane = settings(page, "alerts")
            first_line = pane.locator(".section-head")
            pane.get_by_label("Watch the KVMs and send alerts").check()
            pane.get_by_label("Link in alerts").fill(live.url)
            first_line.get_by_role("button", name="Save", exact=True).click()
            told(page, "Alerts saved")
            first_line.get_by_role("button", name="Add destination").click()
            top(page).locator(".setting", has_text="Webhook (JSON)").get_by_role("button", name="Choose").click()
            box = top(page)
            box.get_by_role("textbox", name=re.compile("^Address")).fill(address)
            box.get_by_label("Send without a signature").check()
            box.get_by_role("button", name="Add", exact=True).click()
            told(page, "Destination added")
            row = pane.locator("tr", has_text="Webhook (JSON)")
            row.get_by_role("button", name="Send test").click()
            until(page, lambda: len(received) == 1, "the test alert never arrived")
            assert json.loads(received[0])["app"] == "QKVM"
            assert "/notice" not in page.content()  # the address is kept sealed: the page is shown its host alone
            pane.get_by_role("button", name="For an hour").click()
            told(page, "Alerts paused")
            assert (admin.get("/api/v1/alerts").json()["paused_until"] or 0) > time.time()
            expect(pane).to_contain_text("Paused until")
            # (The final look at 0.4.0, L2: what was already on its way when a pause begins still goes, within its tries.)
            expect(pane).to_contain_text("Nothing new is sent meanwhile; what was already on its way still goes.")
            pane.get_by_role("button", name="Send alerts again").click()
            told(page, "Alerts are sent again")
            assert not admin.get("/api/v1/alerts").json()["paused_until"]
            pane.locator("tr", has_text="Webhook (JSON)").get_by_role("button", name="Remove").click()
            top(page).get_by_role("button", name="Remove", exact=True).click()
            until(page, lambda: not admin.get("/api/v1/alerts").json()["has_webhook"], "the destination was not removed")
    finally:
        taking.shutdown()
        taking.server_close()
        worker.join(5)


def test_a_screen_on_the_wall_goes_from_one_group_to_the_next_by_itself(tmp_path: Path, browser: Browser, fakes: list[FakeKvm]) -> None:
    with a_wall(tmp_path, ("Alpha", fakes[0]), ("Beta", fakes[1])) as (live, admin), looking(browser, live) as page:
        for device, group in zip(admin.get("/api/v1/wall").json()["devices"], ("First", "Second"), strict=True):
            assert admin.put(f"/api/v1/devices/{device['id']}", json={"name": device["name"], "url": device["url"], "group": group}).status_code == 200
        sign_in(page, live)
        page.locator("#group").select_option("First")
        page.locator("#view-toggle").click()
        page.locator("#display").click()
        page.locator("#display-rotate").check()
        expect(page.locator("#display-group")).to_have_text("Second", timeout=30_000)
        expect(tile(page, "Beta")).to_be_visible()
        expect(tile(page, "Alpha")).to_be_hidden()
        page.locator("#display-exit").click()
        expect(page.locator("#display-bar")).to_be_hidden()


def test_a_jetkvm_on_the_wall_its_picture_what_it_can_wake_and_no_signal(tmp_path: Path, browser: Browser) -> None:
    jet = FakeJetKvm(JetState(extension="atx-power", wol=[{"name": "The build machine", "macAddress": "02:00:00:00:00:01"}])).start()
    try:
        with a_wall(tmp_path, ("A JetKVM", jet)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "A JetKVM")).to_have_attribute("data-state", "online", timeout=40_000)
            expect(tile(page, "A JetKVM")).to_have_class(re.compile(r"\bhas-frame\b"))
            page.get_by_role("button", name="Actions for A JetKVM").click()
            wake = top(page).get_by_role("button", name="Wake The build machine", exact=True)
            wake.click()
            assert not any(action.startswith("wol ") for action in jet.state.actions)  # asked first
            top(page).locator(".actions button").last.click()
            until(page, lambda: any(action.startswith("wol ") for action in jet.state.actions), "the machine was never woken")
            jet.state.signal = False
            expect(tile(page, "A JetKVM")).to_have_attribute("data-state", "no_signal", timeout=30_000)
            expect(tile(page, "A JetKVM").locator(".veil")).to_contain_text("No signal")
    finally:
        jet.stop()


def test_a_server_on_the_wall_has_a_power_button_and_no_keyboard(tmp_path: Path, browser: Browser) -> None:
    server = FakeBmc(BmcState(model='<img src=x onerror="window.reached=4">')).start()
    try:
        with a_wall(tmp_path, ("A server", server)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "A server")).to_have_attribute("data-state", "online", timeout=40_000)
            page.get_by_role("button", name="Actions for A server").click()
            menu = top(page)
            expect(menu.get_by_role("button", name="Send keys...")).to_have_count(0)  # a controller has no keyboard to type on
            expect(menu.get_by_role("button", name="Shut down", exact=True)).to_be_visible()
            assert page.locator("img[src='x']").count() == 0 and page.evaluate("window.reached") is None
            menu.get_by_role("button", name="Locator light on", exact=True).click()
            until(page, lambda: server.state.led == "Lit", "the light was never switched on")
            assert server.state.power == "On"  # nothing else was touched
    finally:
        server.stop()


def test_a_server_is_started_into_its_bios_setup_after_a_question_that_names_it(tmp_path: Path, browser: Browser) -> None:
    # Start into BIOS setup on the page: in the machine's own menu where its controller allows it; asked first, with the
    # server named and that it restarts (Cancel sends nothing); a yes opens its large view and sends the press with
    # `watching`; the controller is given the one-time override, then the restart.
    server = FakeBmc().start()
    try:
        with a_wall(tmp_path, ("A server", server)) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            expect(tile(page, "A server")).to_have_attribute("data-state", "online", timeout=40_000)
            [seen] = [shown["target"] for shown in admin.get("/api/v1/wall").json()["devices"]]  # (the machine the question names)
            deadline = time.monotonic() + 30
            while True:  # (offered once the page's look at the server says the controller allows it: a menu shows what was known when it opened)
                page.get_by_role("button", name="Actions for A server").click()
                menu = top(page)
                if menu.get_by_role("button", name="Start into BIOS setup").count():
                    break
                assert time.monotonic() < deadline, "Start into BIOS setup was never offered"
                page.keyboard.press("Escape")
                page.wait_for_timeout(500)
            menu.get_by_role("button", name="Start into BIOS setup").click()
            expect(top(page).locator("h2")).to_have_text("Start into BIOS setup")
            expect(top(page)).to_contain_text("A server will restart now and start straight into its BIOS setup screen, once.")
            top(page).get_by_role("button", name="Cancel").click()
            page.wait_for_timeout(400)
            assert server.state.actions == [] and not any("Boot" in change for change in server.state.changes)
            page.get_by_role("button", name="Actions for A server").click()  # (the menu closed as the question opened)
            top(page).get_by_role("button", name="Start into BIOS setup").click()
            with page.expect_request(lambda request: request.method == "POST" and request.url.endswith("/actions")) as sent:
                top(page).get_by_role("button", name="Restart into setup").click()
            assert sent.value.post_data_json == {"action": "bios_setup", "watching": True, "target": seen}
            expect(page.locator("#focus-name")).to_have_text("A server")  # its large view, to watch the setup
            until(page, lambda: server.state.actions == ["system ForceRestart"], "the server was never restarted")
            boots = [change["Boot"] for change in server.state.changes if "Boot" in change]
            assert boots == [{"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": "BiosSetup"}]
    finally:
        server.stop()


def test_a_pc_with_intel_amt_says_what_it_is_and_why_its_screen_is_not_shown_and_an_admin_switches_its_kvm_on(tmp_path: Path, browser: Browser) -> None:
    pc = FakeAmt(AmtState(kvm="disabled", listener=False)).start()  # as an engine set up by hand comes: its KVM off on the engine
    try:
        with a_wall(tmp_path, ("A PC", pc)) as (live, _), looking(browser, live) as page:  # type: ignore[arg-type]
            sign_in(page, live)
            pc_tile = tile(page, "A PC")
            expect(pc_tile).to_have_attribute("data-state", "online", timeout=40_000)
            # The tile says what the machine is (not "Server"), and why its screen is not shown, on the tile itself.
            expect(pc_tile.locator(".panel-power")).to_contain_text("PC with Intel AMT")
            expect(pc_tile.locator(".panel-why")).to_contain_text("Its screen is not shown: Its KVM is switched off on its management engine.")
            pc_tile.focus()
            page.keyboard.press("Enter")
            expect(page.locator("#focus")).to_be_visible()
            switch = page.locator("#focus-panel").get_by_role("button", name="Switch on its KVM")
            expect(switch).to_be_visible()
            switch.click()
            asked = top(page)
            expect(asked).to_contain_text("This changes a setting of A PC")  # (the PC, by its name)
            assert pc.state.changes == []  # (asked first: nothing is changed before the yes)
            asked.get_by_role("button", name="Switch on", exact=True).click()
            told(page, "Its KVM is on")
            until(page, lambda: pc.state.changes == [("CIM_KVMRedirectionSAP", "2"), ("AMT_RedirectionService", "ListenerEnabled=true")], f"the PC was told {pc.state.changes}")
            page.wait_for_function("() => document.querySelector('#focus-canvas').width > 1", timeout=40_000)  # its screen, enlarged
            page.keyboard.press("Escape")
            expect(pc_tile).to_have_class(re.compile(r"\bhas-frame\b"), timeout=40_000)  # and on its tile
            # The way back is an admin's too, under Actions; asked first as well.
            page.get_by_role("button", name="Actions for A PC").click()
            top(page).get_by_role("button", name="Switch off its KVM").click()
            top(page).get_by_role("button", name="Switch off", exact=True).click()
            told(page, "Its KVM is off")
            until(page, lambda: pc.state.changes[2:] == [("CIM_KVMRedirectionSAP", "3")], f"the PC was told {pc.state.changes}")
    finally:
        pc.stop()


def test_a_pcs_kvm_is_switched_on_and_off_in_one_place_under_actions(tmp_path: Path, browser: Browser) -> None:
    # The office wall, 2026-11-02: "Switch off its KVM" was under Actions, "Switch on its KVM" only on the Health view.
    # Actions offers whichever applies, with the same question and the same entry in the activity log.
    pc = FakeAmt(AmtState(kvm="disabled", listener=False)).start()
    try:
        with a_wall(tmp_path, ("A PC", pc)) as (live, admin), looking(browser, live) as page:  # type: ignore[arg-type]
            sign_in(page, live)
            pc_tile = tile(page, "A PC")
            expect(pc_tile.locator(".panel-why")).to_contain_text("Its KVM is switched off on its management engine", timeout=40_000)
            page.get_by_role("button", name="Actions for A PC").click()
            box = top(page)
            expect(box.get_by_role("button", name="Switch on its KVM")).to_be_visible()
            expect(box.get_by_role("button", name="Switch off its KVM")).to_have_count(0)
            expect(box.get_by_role("button", name="Switch on its KVM").locator("svg.icon")).to_have_count(1)
            box.get_by_role("button", name="Switch on its KVM").click()
            asked = top(page)
            expect(asked).to_contain_text("This changes a setting of A PC: its management engine will let whoever has its password see its screen")
            assert pc.state.changes == []  # (asked first: nothing is changed before the yes)
            asked.get_by_role("button", name="Switch on", exact=True).click()
            told(page, "Its KVM is on")
            until(page, lambda: pc.state.changes == [("CIM_KVMRedirectionSAP", "2"), ("AMT_RedirectionService", "ListenerEnabled=true")], f"the PC was told {pc.state.changes}")
            expect(page.locator("dialog[open]")).to_have_count(0)
            expect(pc_tile).to_have_class(re.compile(r"\bhas-frame\b"), timeout=40_000)
            # Now it is on: the same place offers the way back, and only that.
            page.get_by_role("button", name="Actions for A PC").click()
            box = top(page)
            expect(box.get_by_role("button", name="Switch off its KVM")).to_be_visible()
            expect(box.get_by_role("button", name="Switch on its KVM")).to_have_count(0)
            box.get_by_role("button", name="Switch off its KVM").click()
            top(page).get_by_role("button", name="Switch off", exact=True).click()
            told(page, "Its KVM is off")
            until(page, lambda: pc.state.changes[2:] == [("CIM_KVMRedirectionSAP", "3")], f"the PC was told {pc.state.changes}")
            switched = [(entry["event"], entry.get("on")) for entry in admin.get("/api/v1/audit").json()["entries"] if entry["event"] == "kvm_switched"]
            assert sorted(switched) == [("kvm_switched", False), ("kvm_switched", True)], switched
    finally:
        pc.stop()


def test_the_enlarged_view_of_a_machine_with_a_live_picture_holds_its_panel_still(tmp_path: Path, browser: Browser) -> None:
    # (The demo found it: over the live picture of a server or a PC with Intel AMT, the panel of how it is came and went
    # once a second, because a class was toggled with a value that could be undefined, which flips it instead of setting
    # it. The same went for whether a tile counts as pictured before its first frame.)
    pc = FakeAmt(AmtState(kvm="enabled")).start()
    try:
        with a_wall(tmp_path, ("A PC", pc)) as (live, _), looking(browser, live) as page:  # type: ignore[arg-type]
            sign_in(page, live)
            pc_tile = tile(page, "A PC")
            expect(pc_tile).to_have_attribute("data-state", "online", timeout=40_000)
            pc_tile.focus()
            page.keyboard.press("Enter")
            expect(page.locator("#focus")).to_be_visible()
            page.wait_for_function("() => document.querySelector('#focus-canvas').width > 1", timeout=40_000)
            seen = page.evaluate(
                """async () => {
                    const seen = [];
                    for (let i = 0; i < 16; i++) {
                        const focus = document.querySelector('#focus');
                        seen.push([focus.classList.contains('has-panel'), focus.classList.contains('pictured')]);
                        await new Promise(done => setTimeout(done, 250));
                    }
                    return seen;
                }"""
            )
            assert all(sample == seen[0] for sample in seen), f"the panel came and went over four seconds: {seen}"
            assert seen[0] == [False, True], seen  # the picture shown, the panel a button away
    finally:
        pc.stop()


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_an_account_limited_to_one_machine_has_that_one_and_no_way_to_the_other(tmp_path: Path, browser: Browser, fakes: list[FakeKvm], role: str) -> None:
    with a_wall(tmp_path, ("Allowed", fakes[0]), ("Kept from them", fakes[1])) as (live, admin), looking(browser, live) as page:
        allowed, kept = (device["id"] for device in admin.get("/api/v1/wall").json()["devices"])
        assert admin.post("/api/v1/users", json={"name": "limited", "password": OTHER, "role": role, "devices": [allowed]}).status_code == 201
        sign_in(page, live, OTHER, name="limited")
        expect(page.locator("#wall article")).to_have_count(1)
        expect(page.locator("#wall article")).to_have_attribute("data-id", allowed)
        assert "Kept from them" not in page.content()
        assert asks(page, "GET", "api/v1/users") == 403
        assert asks(page, "GET", "api/v1/settings") == 403
        assert asks(page, "GET", f"api/v1/devices/{kept}/snapshot") == 404
        # What may be done to the one that is theirs goes by the role; to the other, nothing by either.
        pressed = asks(page, "POST", f"api/v1/devices/{allowed}/actions", {"action": "keys", "keys": "ShiftLeft"})
        assert pressed == (200 if role == "operator" else 403)
        assert asks(page, "POST", f"api/v1/devices/{kept}/actions", {"action": "keys", "keys": "ShiftLeft"}) in (403, 404)
        assert fakes[1].state.actions == [] and fakes[0].state.actions == (["shortcut ShiftLeft"] if role == "operator" else [])
        if role == "operator":
            expect(page.get_by_role("button", name="Actions for Allowed")).to_be_visible()
        # A link to the tile that is kept from them opens nothing.
        page.goto(f"{live.url}/#tile={kept}")
        page.reload()
        expect(page.locator("#wall article")).to_have_count(1)
        expect(page.locator("#focus")).to_be_hidden()


def test_a_vnc_server_is_added_from_the_wall_by_choosing_the_kind(tmp_path: Path, browser: Browser) -> None:
    from tests.fake_vnc import FakeVnc, VncState

    server = FakeVnc(VncState(width=320, height=200, name="vm-one")).start()
    try:
        with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)
            form.get_by_label("What to add").select_option("vnc")
            expect(form.locator("label.field", has_text="Addresses")).to_contain_text("VNC server")  # the hint follows the choice
            expect(form.get_by_role("textbox", name=re.compile(r"^User name"))).to_be_disabled()  # a VNC server has no user name
            form.locator("textarea").fill(f"127.0.0.1:{server.port}")
            form.locator("input[type=password]").fill("secret")
            form.get_by_role("button", name="Check and add").click()
            expect(form.locator("ul.results li.ok")).to_contain_text("vm-one added")  # named after what it calls itself
            form.get_by_role("button", name="Close").click()
            expect(tile(page, "vm-one")).to_have_attribute("data-state", "online", timeout=40_000)
            expect(tile(page, "vm-one")).to_have_class(re.compile(r"\bhas-frame\b"))
            # Its edit dialog says what it is and has no user name box.
            page.get_by_role("button", name="Actions for vm-one").click()
            top(page).get_by_role("button", name="Edit...").click()
            expect(top(page).get_by_text("Type: VNC server")).to_be_visible()
            assert top(page).get_by_role("textbox", name=re.compile(r"^User name")).count() == 0
    finally:
        server.stop()


def test_a_vnc_server_over_tls_whose_certificate_changed_is_shown_and_trusted_again(tmp_path: Path, browser: Browser) -> None:
    # (The final review's F3.) The dialog showed nothing for a vncs:// address (the wall answered null for both), and its
    # Trust fetched the certificate at port 443: such a server could not be trusted again from the page.
    from tests.fake_vnc import FakeVnc, VncState

    known = FakeVnc(VncState(width=64, height=48, name="lab box"), tls_dir=tmp_path / "known").start()
    other: FakeVnc | None = None
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": known.url, "password": "secret", "name": "Lab box"})
            assert added.status_code == 201, added.text
            sign_in(page, live)
            expect(tile(page, "Lab box")).to_have_class(re.compile(r"\bhas-frame\b"))
            known.stop()
            other = FakeVnc(VncState(width=64, height=48, name="reinstalled"), port=known.port, tls_dir=tmp_path / "other").start()
            review = tile(page, "Lab box").get_by_role("button", name="Review certificate")
            expect(review).to_be_visible(timeout=60_000)
            review.click()
            asked = top(page)
            expect(asked.locator("h2")).to_have_text("Lab box certificate")
            expect(asked.locator("code.fingerprint")).to_have_count(2)
            shown = asked.locator("code.fingerprint").all_inner_texts()
            assert len(shown) == 2 and shown[0] != shown[1] and all(len(mark) >= 40 for mark in shown), shown
            expect(asked.locator(".note.bad")).to_contain_text("do not trust it")
            assert other.state.password_tries == 0  # (shown, not trusted: told nothing)
            asked.get_by_role("button", name="Trust this certificate").click()
            told(page, "Lab box: certificate trusted")
            expect(tile(page, "Lab box")).to_have_attribute("data-state", "online", timeout=60_000)
            assert other.state.password_tries >= 1
            # Its edit dialog says which certificate is remembered and offers to review it, as for an https address.
            page.get_by_role("button", name="Actions for Lab box").click()
            top(page).get_by_role("button", name="Edit...").click()
            expect(top(page).get_by_text(f"Remembered SHA-256: {shown[1]}")).to_be_visible()
            expect(top(page).get_by_role("button", name="Review certificate")).to_be_visible()
    finally:
        known.stop()
        if other is not None:
            other.stop()


def test_virtual_machines_on_proxmox_are_picked_from_its_list_and_added(tmp_path: Path, browser: Browser) -> None:
    from tests.fake_proxmox import SECRET, TOKEN_ID, FakeProxmox, Guest, PveState
    from tests.fake_vnc import VncState

    guests = {100: Guest(100, "web", screen=VncState(width=320, height=200)), 101: Guest(101, "db", status="stopped"), 102: Guest(102, "mail")}
    pve = FakeProxmox(PveState(guests=guests, containers=[300]), tls_dir=tmp_path / "pve").start()
    try:
        with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)
            form.get_by_label("What to add").select_option("proxmox")
            expect(form.locator("label.field", has_text="Addresses")).to_contain_text("API token")  # the hint follows the choice
            user = form.get_by_role("textbox", name=re.compile(r"^User name"))
            expect(user).to_have_value("")  # (no "admin": a token's ID goes there)
            user.fill(TOKEN_ID)
            form.locator("input[type=password]").fill(SECRET)
            # One Proxmox, no guest named: its guests are listed, nothing ticked, the container said apart.
            form.locator("textarea").fill(f"127.0.0.1:{pve.port}")
            form.get_by_role("button", name="Check and add").click()
            asked = form.locator("ul.results > li.ask")
            expect(asked).to_contain_text("3 virtual machines the token may see")
            expect(asked).to_contain_text("1 container is not listed")
            expect(asked.get_by_label(re.compile(r"^101 · db"))).not_to_be_checked()
            asked.get_by_label(re.compile(r"^100 · web")).check()
            asked.get_by_role("button", name="Add the ticked ones").click()
            expect(asked.locator("li.ok")).to_contain_text("web added")
            expect(asked.get_by_label(re.compile(r"^100 · web"))).to_be_disabled()  # on the wall now
            # One guest named by its ID: added at once.
            form.locator("textarea").fill(f"127.0.0.1:{pve.port}/102")
            form.get_by_role("button", name="Check and add").click()
            expect(form.locator(f'li.ok[data-url="127.0.0.1:{pve.port}/102"]')).to_contain_text("mail added")
            assert pve.state.in_the_clear == []
            form.get_by_role("button", name="Close").click()
            expect(tile(page, "web")).to_have_attribute("data-state", "online", timeout=40_000)
            expect(tile(page, "web")).to_have_class(re.compile(r"\bhas-frame\b"))
            # Its edit dialog says what it is, and asks for the token where a login is asked for.
            page.get_by_role("button", name="Actions for web").click()
            top(page).get_by_role("button", name="Edit...").click()
            expect(top(page).get_by_text("Type: Proxmox VM")).to_be_visible()
            expect(top(page).get_by_role("textbox", name=re.compile(r"^API token ID"))).to_have_value(TOKEN_ID)
    finally:
        pve.stop()


def test_a_console_link_on_the_walls_own_name_with_a_dot_at_its_end_is_not_offered(tmp_path: Path, browser: Browser) -> None:
    # I2 of the 0.2.1 review: the page and the server spell "the same host" alike. The page compared the link's host as the
    # browser reads it with the name the wall is looked at under, a dot at the end and all; the server drops that dot. A
    # link kept by 0.2.0 at "localhost." beside a wall looked at as "localhost" was offered, and with it the sign-in to the
    # wall. (A link saved from now on is kept without the dot: exchange.console_link. One kept before is read as it is.)
    from types import SimpleNamespace

    from tests.settings_file import settings_text, write_settings_text

    fake = FakeKvm(FakeState()).start()
    try:
        with a_wall(tmp_path, ("Build server", fake)):
            pass
        for name in ("qkvm.json", "qkvm.bak"):
            saved = json.loads(settings_text(tmp_path / name, encoding="utf-8"))
            saved["devices"][0]["open_url"] = "http://localhost.:9/console"
            write_settings_text(tmp_path / name, json.dumps(saved), encoding="utf-8")
        with LiveWall(tmp_path) as live:
            here = SimpleNamespace(url=live.url.replace("127.0.0.1", "localhost"))
            with looking(browser, here) as page:  # type: ignore[arg-type]
                sign_in(page, here)  # type: ignore[arg-type]
                tile(page, "Build server").get_by_role("button", name="Actions for Build server").click()
                expect(top(page)).to_contain_text("No link to its console is offered here")
                expect(top(page).get_by_role("link", name="Open console")).to_have_count(0)
    finally:
        fake.stop()
