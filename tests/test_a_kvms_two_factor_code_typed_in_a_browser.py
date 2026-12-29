"""A KVM that asks for a two-factor code, on the page: how its tile says so, who is offered the box, and what the box does.

test_who_answers_a_kvms_two_factor_code.py has the wall's side. Needs Playwright and a browser for it, as
tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, Route, expect

from qkvm import alerts, devicecode, kvm, totp
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_in_a_browser import DEVICE_PASSWORD, a_wall, browser, looking, settings, sign_in, tile, told, top, until  # noqa: F401  (fixtures, by name)

SECRET = totp.new_secret()
OTHERS_PASSWORD = "another long password"


@pytest.fixture(autouse=True)
def looked_at_often(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "STATUS_TTL", 0.5)
    monkeypatch.setattr(kvm, "STILL_THERE_EVERY", 0.5)


@pytest.fixture
def fake() -> Iterator[FakeKvm]:
    server = FakeKvm(FakeState(stock=True, totp_secret=SECRET)).start()
    yield server
    server.stop()


def code() -> str:
    return totp.code_at(SECRET, int(time.time() // totp.STEP))


def wrong() -> str:
    near = {totp.code_at(SECRET, int(time.time() // totp.STEP) + ahead) for ahead in range(-3, 12)}
    return next(digits for digits in (f"{number:06}" for number in range(100)) if digits not in near)


def account(admin: httpx.Client, name: str, role: str) -> None:
    reply = admin.post("/api/v1/users", json={"name": name, "role": role, "password": OTHERS_PASSWORD})
    assert reply.status_code == 201, reply.text


def waiting(page: Page, name: str = "Rack KVM") -> Locator:
    """The tile, saying that it needs a code."""
    shown = tile(page, name)
    expect(shown.locator(".veil strong")).to_have_text("Needs a code", timeout=30_000)
    return shown


def painted(page: Page, where: Locator, colour: str) -> bool:
    """Whether the dot has this colour of the page's own (a change of it fades)."""
    dot = where.locator(".dot").first
    wanted = page.evaluate("name => { const e = document.createElement('i'); e.style.color = `var(${name})`; document.body.append(e); const c = getComputedStyle(e).color; e.remove(); return c; }", colour)
    for _ in range(40):
        if dot.evaluate("e => getComputedStyle(e).backgroundColor") == wanted:
            return True
        page.wait_for_timeout(50)
    return False


def laid_out(*parts: Locator) -> list[list[int]]:
    """Where each stands in its box, and how large it is: by its layout, which neither the box's opening nor a scroll changes."""
    return [part.evaluate("e => [e.offsetLeft, e.offsetTop, e.offsetWidth, e.offsetHeight]") for part in parts]


def test_an_operator_types_the_code_from_the_tile_and_a_wrong_one_leaves_the_box_as_it_is(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, admin), looking(browser, live) as page:
        account(admin, "olga", "operator")
        sign_in(page, live, OTHERS_PASSWORD, "olga")
        shown = waiting(page)
        # It is no failure and does not look like one: the colour of a KVM in use elsewhere.
        assert painted(page, shown.locator("footer"), "--warn")
        assert "Login failed" not in shown.inner_text() and shown.get_by_role("button", name="Update login").count() == 0
        assert page.locator("dialog[open]").count() == 0  # (nobody gets the box by itself)
        shown.get_by_role("button", name="Type the code").click()
        box = top(page)
        expect(box.locator("h2")).to_have_text("Sign in to Rack KVM")
        expect(box).to_contain_text("It signs in the whole wall, and is not kept.")
        typed, send = box.get_by_role("textbox", name="Two-factor code"), box.get_by_role("button", name="Sign in")
        expect(typed).to_be_focused()
        before = laid_out(box, send)
        typed.fill(wrong())
        send.click()
        expect(box).to_contain_text("The KVM did not take it.")
        expect(typed).to_have_value("")
        expect(typed).to_be_focused()
        assert laid_out(box, send) == before  # (the box holds still: only what it says changed)
        now = code()
        typed.fill(f"{now[:3]} {now[3:]}")
        typed.press("Enter")
        told(page, "Rack KVM is signed in")
        expect(page.locator("dialog[open]")).to_have_count(0)
        expect(shown).to_have_attribute("data-state", "online", timeout=30_000)
        assert painted(page, shown.locator("footer"), "--ok")
        assert len(fake.state.offered) == 2
        kept = page.evaluate("JSON.stringify([{ ...localStorage }, { ...sessionStorage }, location.href])")
        assert now not in kept


def one_notice_alone(page: Page, says: str) -> None:
    """The page said this, letter for letter, and nothing before or after it."""
    expect(page.locator("#toasts .toast").first).to_be_visible(timeout=30_000)
    assert [" ".join(said.split()) for said in page.locator("#toasts .toast").all_inner_texts()] == [says]


def test_the_box_goes_by_itself_once_somebody_else_answered(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        waiting(page).get_by_role("button", name="Type the code").click()
        expect(top(page).locator("h2")).to_have_text("Sign in to Rack KVM")
        page.wait_for_timeout(5000)  # (a look or two of the page meanwhile: it stays as long as a code is needed)
        expect(page.locator("dialog[open]")).to_have_count(1)
        device = admin.get("/api/v1/wall").json()["devices"][0]["id"]
        assert admin.post(f"/api/v1/devices/{device}/code", json={"code": code()}).status_code == 200
        one_notice_alone(page, "Rack KVM is signed in")
        expect(page.locator("dialog[open]")).to_have_count(0)


def test_whoever_typed_a_code_whose_answer_was_lost_is_not_told_that_somebody_else_did(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        waiting(page).get_by_role("button", name="Type the code").click()
        box = top(page)
        # (The box has heard that a code is needed: only then does it go by itself.)
        page.wait_for_function("() => [...codeBoxes.values()].every(box => box.needed)", timeout=30_000)

        def goes_and_is_lost(route: Route) -> None:
            assert route.fetch().status == 200  # (the KVM is signed in to)
            route.abort("connectionreset")

        page.route("**/api/v1/devices/*/code", goes_and_is_lost)
        box.get_by_role("textbox", name="Two-factor code").fill(code())
        box.get_by_role("button", name="Sign in").click()
        expect(page.locator("dialog[open]")).to_have_count(0, timeout=30_000)
        one_notice_alone(page, "Rack KVM is signed in")
        assert len(fake.state.offered) == 1


def test_a_viewer_sees_what_is_needed_and_is_offered_nothing(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, admin), looking(browser, live) as page:
        account(admin, "victor", "viewer")
        sign_in(page, live, OTHERS_PASSWORD, "victor")
        assert waiting(page).locator(".veil button").count() == 0


def test_the_button_is_whole_on_a_small_tile_too(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    # A wall of four columns in a small window, and the longer of the two sentences (the KVM ended the session).
    with a_wall(tmp_path) as (live, admin), looking(browser, live, viewport={"width": 1100, "height": 700}) as page:
        added = admin.post("/api/v1/devices", json={"url": fake.url, "password": DEVICE_PASSWORD, "name": "Rack KVM", "two_factor": True, "code": code()})
        assert added.status_code == 201, added.text
        for number in range(3):
            assert admin.post("/api/v1/devices", json={"url": f"http://127.0.0.1:{9 + number}", "password": "x", "kind": "kvmd", "force": True}).status_code == 201
        fake.state.tokens.clear()
        sign_in(page, live)
        page.locator("#view-toggle").click()
        page.locator("#cols").select_option("4")
        page.keyboard.press("Escape")
        shown = waiting(page)
        assert 250 < shown.locator(".screen").evaluate("e => e.clientWidth") < 270
        room = shown.locator(".veil").evaluate("""veil => {
          const all = [...veil.children].filter(e => e.offsetHeight), screen = veil.parentElement;
          return [all[0].offsetTop, screen.clientHeight - all.at(-1).offsetTop - all.at(-1).offsetHeight, all.at(-1).tagName];
        }""")
        assert room[0] >= 0 and room[1] >= 0 and room[2] == "BUTTON", room
        # Nor at any width in between: the sentence is there where it fits, and squeezes neither the sign nor the button.
        for wide in range(255, 425, 5):
            sign, button, over, under = shown.evaluate("""(tile, wide) => {
              tile.style.width = wide + 'px';
              const veil = tile.querySelector('.veil'), sign = veil.querySelector('.veil-icon'), button = veil.querySelector('button');
              return [sign.offsetHeight, button.offsetHeight, sign.offsetTop, veil.parentElement.clientHeight - button.offsetTop - button.offsetHeight];
            }""", wide)
            assert (sign, button) == (38, 28) and over >= 0 and under >= 0, (wide, sign, button, over, under)
        shown.evaluate("tile => { tile.style.width = ''; }")
        shown.get_by_role("button", name="Type the code").click()
        expect(top(page).locator("h2")).to_have_text("Sign in to Rack KVM")


def test_the_large_view_has_the_button_too_and_says_the_same(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        waiting(page).locator("footer").click()
        large = page.locator("#focus")
        expect(large.locator("#focus-state")).to_have_text("Needs a code")
        assert painted(page, large.locator(".focus-title"), "--warn")
        large.get_by_role("button", name="Type the code").click()
        top(page).get_by_role("textbox", name="Two-factor code").fill(code())
        top(page).get_by_role("button", name="Sign in").click()
        expect(large).to_have_attribute("data-state", "online", timeout=30_000)


def test_the_menu_says_that_a_code_is_needed_in_the_colour_of_a_wait(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        shown = waiting(page)
        shown.hover()
        shown.get_by_role("button", name="Actions for Rack KVM").click()
        expect(top(page).locator(".note.warn").first).to_contain_text("two-factor code")


def test_adding_with_the_switch_and_the_code(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        form = top(page)
        switch = form.get_by_role("checkbox", name=re.compile("^This KVM asks for a two-factor code"))
        typed = form.get_by_role("textbox", name=re.compile("^Two-factor code"))
        expect(typed).to_be_disabled()
        form.locator("textarea").fill(fake.url)
        form.locator("input[type=password]").fill(DEVICE_PASSWORD)
        place = laid_out(form.get_by_role("button", name="Check and add"))
        switch.check()
        expect(typed).to_be_enabled()
        assert laid_out(form.get_by_role("button", name="Check and add")) == place
        typed.fill(code())
        form.get_by_role("button", name="Check and add").click()
        expect(form.locator("ul.results li.ok")).to_contain_text("added")
        expect(typed).to_have_value("")  # (used once)
        assert [device["two_factor"] for device in admin.get("/api/v1/wall").json()["devices"]] == [True]
        # Something else than a KVM has no such login.
        form.get_by_label("What to add").select_option("vnc")
        expect(switch).to_be_disabled()
        expect(switch).not_to_be_checked()


def test_adding_several_asks_for_each_ones_own_code(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    secret = totp.new_secret()
    second = FakeKvm(FakeState(stock=True, totp_secret=secret, hostname="second")).start()
    try:
        with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)
            form.locator("textarea").fill(f"{fake.url}\n{second.url}")
            form.locator("input[type=password]").fill(DEVICE_PASSWORD)
            form.get_by_role("checkbox", name=re.compile("^This KVM asks for a two-factor code")).check()
            form.get_by_role("textbox", name=re.compile("^Two-factor code")).fill(code())  # (whose it is, nothing says: sent to neither)
            form.get_by_role("button", name="Check and add").click()
            asked = form.locator("ul.results li.ask")
            expect(asked).to_have_count(2)
            assert fake.state.offered == [] and second.state.offered == []
            asked.nth(1).get_by_role("button", name="Type the code").click()
            expect(top(page).locator("h2")).to_have_text(f"Sign in to {second.url}")
            top(page).get_by_role("textbox", name="Two-factor code").fill(totp.code_at(secret, int(time.time() // totp.STEP)))
            top(page).get_by_role("button", name="Sign in").click()
            expect(form.locator("ul.results li.ok")).to_contain_text("added")
            # Whoever has not the first one's phone at hand puts it on the wall as it is: it needs a code there.
            asked.first.get_by_role("button", name="Add anyway").click()
            expect(form.locator("ul.results li.ok")).to_have_count(2)
            assert len(second.state.offered) == 1 and fake.state.offered == []
            assert [device["two_factor"] for device in admin.get("/api/v1/wall").json()["devices"]] == [True, True]
    finally:
        second.stop()


# What is typed in the Add box for the next KVM while a line of the one before still waits for its word.
SWITCH = re.compile("^This KVM asks for a two-factor code")
NEXT_ONES = "the password of the next one"


@pytest.fixture
def next_one() -> Iterator[FakeKvm]:
    """A KVM with a password of its own, and no two-factor login."""
    server = FakeKvm(FakeState(stock=True, password=NEXT_ONES, hostname="next")).start()
    yield server
    server.stop()


def waits_for_its_code(form: Locator, address: str) -> Locator:
    """The line of a KVM added with the switch and no code: nothing was sent to it."""
    form.locator("textarea").fill(address)
    form.locator("input[type=password]").fill(DEVICE_PASSWORD)
    form.get_by_role("checkbox", name=SWITCH).check()
    form.get_by_role("button", name="Check and add").click()
    line = form.locator(f'ul.results li[data-url="{address}"]')
    expect(line.get_by_role("button", name="Type the code")).to_be_visible()
    return line


def typed_for(page: Page, typed: str) -> None:
    """Answers the box that asks for a KVM's code."""
    top(page).get_by_role("textbox", name="Two-factor code").fill(typed)
    top(page).get_by_role("button", name="Sign in").click()


def the_next_one_is_added(form: Locator, address: str) -> None:
    form.locator("textarea").fill(address)
    form.locator("input[type=password]").fill(NEXT_ONES)
    form.get_by_role("checkbox", name=SWITCH).uncheck()
    form.get_by_role("button", name="Check and add").click()
    expect(form.locator(f'ul.results li[data-url="{address}"]')).to_contain_text("added")


def its_password_is_typed(form: Locator, address: str) -> None:
    form.locator("input[type=password]").fill(NEXT_ONES)


def the_switch_is_put_off(form: Locator, address: str) -> None:
    form.get_by_role("checkbox", name=SWITCH).uncheck()


@pytest.mark.parametrize("meanwhile", [the_next_one_is_added, its_password_is_typed, the_switch_is_put_off])
def test_a_line_that_waits_for_its_code_sends_it_behind_its_own_password(
    tmp_path: Path, browser: Browser, fake: FakeKvm, next_one: FakeKvm, meanwhile: Callable[[Locator, str], None]  # noqa: F811
) -> None:
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        form = top(page)
        line = waits_for_its_code(form, fake.url)
        meanwhile(form, next_one.url)
        line.get_by_role("button", name="Type the code").click()
        typed = code()
        typed_for(page, typed)
        expect(line).to_contain_text("added")
        assert fake.state.offered == [DEVICE_PASSWORD + typed]
        assert all(DEVICE_PASSWORD not in one and typed not in one for one in next_one.state.offered)
        assert [one["two_factor"] for one in admin.get("/api/v1/wall").json()["devices"] if one["url"] == fake.url] == [True]


@pytest.mark.parametrize("meanwhile", [the_next_one_is_added, the_switch_is_put_off])
def test_add_anyway_saves_what_was_typed_for_that_line_and_sends_nothing(
    tmp_path: Path, browser: Browser, fake: FakeKvm, next_one: FakeKvm, meanwhile: Callable[[Locator, str], None]  # noqa: F811
) -> None:
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        form = top(page)
        line = waits_for_its_code(form, fake.url)
        meanwhile(form, next_one.url)
        line.get_by_role("button", name="Add anyway").click()
        expect(line).to_contain_text("added")
        [saved] = [one for one in admin.get("/api/v1/wall").json()["devices"] if one["url"] == fake.url]
        assert saved["two_factor"] is True and fake.state.offered == []
        # And the password saved with it is its own: the code that is typed for its tile signs it in.
        assert admin.post(f"/api/v1/devices/{saved['id']}/code", json={"code": code()}).status_code == 200


@pytest.mark.parametrize("button", ["Use this address instead", "Keep both"])
def test_a_kvm_that_is_on_the_wall_already_is_sent_what_was_typed_for_its_line(tmp_path: Path, browser: Browser, button: str) -> None:  # noqa: F811
    """Its other address is typed, and its line waits for a word while the form is filled in for the next KVM."""
    fake = FakeKvm(FakeState(stock=True, totp_secret=SECRET), tls_dir=tmp_path / "its-certificate").start()
    other = fake.url.replace("127.0.0.1", "localhost")
    try:
        with a_wall(tmp_path / "data", ("Rack KVM", fake), two_factor=True, code=code()) as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)
            form.locator("textarea").fill(other)
            form.locator("input[type=password]").fill(DEVICE_PASSWORD)
            form.get_by_role("checkbox", name=SWITCH).check()
            form.get_by_role("textbox", name=re.compile("^Two-factor code")).fill(code())
            form.get_by_role("button", name="Check and add").click()
            line = form.locator(f'ul.results li[data-url="{other}"]')
            offered = line.get_by_role("button", name=button)
            expect(offered).to_be_visible()
            fake.state.tokens.clear()  # (and the session its code bought is over by then: the next one is asked for)
            sent = len(fake.state.offered)
            form.locator("input[type=password]").fill(NEXT_ONES)
            the_switch_is_put_off(form, other)
            offered.click()
            line.get_by_role("button", name="Type the code").click()
            assert len(fake.state.offered) == sent  # (not the code of the press before: it was good for that one)
            typed = code()
            typed_for(page, typed)
            expect(line).to_have_class("ok")
            assert fake.state.offered[sent:] == [DEVICE_PASSWORD + typed]
            devices = admin.get("/api/v1/wall").json()["devices"]
            assert sorted((one["url"], one["two_factor"]) for one in devices) == [(other, True)] if button != "Keep both" else [(fake.url, True), (other, True)]
    finally:
        fake.stop()


def test_the_https_address_a_kvm_names_is_not_sent_the_code_typed_for_the_plain_one(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    fake = FakeKvm(FakeState(stock=True, totp_secret=SECRET), tls_dir=tmp_path / "its-certificate").start()
    front = FakeKvm(FakeState(https_at=fake.url)).start()
    try:
        with a_wall(tmp_path / "data") as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)
            form.locator("textarea").fill(front.url)
            form.locator("input[type=password]").fill(DEVICE_PASSWORD)
            form.get_by_role("checkbox", name=SWITCH).check()
            form.get_by_role("textbox", name=re.compile("^Two-factor code")).fill(code())
            form.get_by_role("button", name="Check and add").click()
            line = form.locator(f'ul.results li[data-url="{front.url}"]')
            instead = line.get_by_role("button", name=f"Use {fake.url}")
            expect(instead).to_be_visible()
            form.locator("input[type=password]").fill(NEXT_ONES)
            the_switch_is_put_off(form, front.url)
            instead.click()
            line.get_by_role("button", name="Type the code").click()
            assert fake.state.offered == [] and front.state.offered == []
            typed = code()
            typed_for(page, typed)
            expect(line).to_contain_text("added")
            assert fake.state.offered == [DEVICE_PASSWORD + typed]
            assert [(one["url"], one["two_factor"]) for one in admin.get("/api/v1/wall").json()["devices"]] == [(fake.url, True)]
    finally:
        front.stop()
        fake.stop()


def editing(page: Page, name: str) -> Locator:
    """The box in which this KVM is edited."""
    card = tile(page, name)
    card.hover()
    card.get_by_role("button", name=f"Actions for {name}").click()
    top(page).get_by_role("button", name="Edit...").click()
    expect(top(page).get_by_role("button", name="Save", exact=True)).to_be_visible()
    return top(page)


def test_editing_asks_for_a_code_only_where_a_sign_in_is_needed(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        added = admin.post("/api/v1/devices", json={"url": fake.url, "password": DEVICE_PASSWORD, "name": "Rack KVM", "two_factor": True, "code": code()})
        assert added.status_code == 201, added.text
        sign_in(page, live)
        shown = tile(page, "Rack KVM")
        expect(shown).to_have_attribute("data-state", "online", timeout=30_000)

        form = editing(page, "Rack KVM")
        expect(form.get_by_role("checkbox", name=re.compile("^This KVM asks for a two-factor code"))).to_be_checked()
        form.get_by_role("textbox", name="Name", exact=True).fill("First rack")
        form.get_by_role("button", name="Save", exact=True).click()
        told(page, "First rack saved")  # (its session stands: no code was asked for)
        assert len(fake.state.offered) == 1
        # Its session is over: a new name can be saved without a code, and a code typed here signs it in.
        fake.state.tokens.clear()
        waiting(page, "First rack")
        form = editing(page, "First rack")
        form.get_by_role("textbox", name="Name", exact=True).fill("Second rack")
        form.get_by_role("button", name="Save", exact=True).click()
        expect(form.locator("p.error")).to_contain_text("asks for a two-factor code")
        expect(form.get_by_role("textbox", name=re.compile("^Two-factor code"))).to_be_focused()
        form.get_by_role("button", name="Save without checking").click()
        told(page, "Second rack saved")
        waiting(page, "Second rack")
        form = editing(page, "Second rack")
        form.get_by_role("textbox", name=re.compile("^Two-factor code")).fill(code())
        form.get_by_role("button", name="Save", exact=True).click()
        told(page, "Second rack saved")
        expect(tile(page, "Second rack")).to_have_attribute("data-state", "online", timeout=30_000)
        assert len(fake.state.offered) == 2


NOT_TAKEN = "The code that was typed did not sign qKVM in. The KVM did not take it."


def test_saved_without_checking_the_page_says_that_the_code_was_not_taken(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, _admin), looking(browser, live) as page:
        sign_in(page, live)
        waiting(page)
        form = editing(page, "Rack KVM")
        typed = form.get_by_role("textbox", name=re.compile("^Two-factor code"))
        typed.fill(wrong())
        form.get_by_role("button", name="Save", exact=True).click()
        expect(form.locator("p.error")).to_contain_text("The KVM did not take it.")
        typed.fill(wrong())
        form.get_by_role("button", name="Save without checking").click()
        told(page, f"Rack KVM saved. {NOT_TAKEN}")
        assert len(fake.state.offered) == 2


def test_added_without_checking_its_line_says_that_the_code_was_not_taken(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _admin), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        form = top(page)
        form.get_by_role("checkbox", name=re.compile("^This KVM asks for a two-factor code")).check()
        form.locator("textarea").fill(fake.url)
        form.locator("input[type=password]").fill(DEVICE_PASSWORD)
        # (No button of a line sends a code with "Add anyway". What the wall answers to that is said all the same.)
        page.route("**/api/v1/devices", lambda route: route.continue_(post_data=json.dumps({**json.loads(route.request.post_data or ""), "force": True, "code": wrong()})))
        form.get_by_role("button", name="Check and add").click()
        expect(form.locator("ul.results li.ok")).to_contain_text(f" added (over plain HTTP). {NOT_TAKEN}")
        assert len(fake.state.offered) == 1


def test_a_kvms_code_is_not_asked_for_as_the_accounts_own(tmp_path: Path, browser: Browser, fake: FakeKvm) -> None:  # noqa: F811
    # Marked as a code for this page, the box would be offered the code of the account that is signed in to qKVM, by a password
    # manager or a phone, and that one would go to the KVM.
    with a_wall(tmp_path, ("Rack KVM", fake), two_factor=True, force=True) as (live, _admin), looking(browser, live) as page:
        sign_in(page, live)
        shown = waiting(page)
        shown.get_by_role("button", name="Type the code").click()
        expect(top(page).get_by_role("textbox", name="Two-factor code")).to_have_attribute("autocomplete", "off")
        page.keyboard.press("Escape")
        for opened in (lambda: page.locator("#add-device").click(), lambda: editing(page, "Rack KVM")):
            opened()
            expect(top(page).get_by_role("textbox", name="Two-factor code")).to_have_attribute("autocomplete", "off")
            page.keyboard.press("Escape")
            expect(page.locator("dialog[open]")).to_have_count(0)
        # The account's own second step is what the word is for.
        assert page.evaluate("codeInput().autocomplete") == "one-time-code"


def test_the_activity_log_shows_an_alert_of_it_by_the_same_label(tmp_path: Path, browser: Browser, fake: FakeKvm, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    monkeypatch.setattr(alerts, "CHECK_EVERY", 0.1)
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        added = admin.post("/api/v1/devices", json={"url": fake.url, "password": DEVICE_PASSWORD, "name": "Rack KVM", "two_factor": True, "code": code()})
        assert added.status_code == 201, added.text
        assert admin.put("/api/v1/alerts", json={"enabled": True, "webhook": "http://127.0.0.1:9/nobody"}).status_code == 200
        known = live.core.watcher.state  # (what it knows first is no news: it takes two looks)
        until(page, lambda: known(added.json()["device"]["id"]) == "online", "the watcher never knew what is normal")
        fake.state.tokens.clear()

        def told_of() -> bool:
            return any(entry["event"] == "alert" for entry in admin.get("/api/v1/audit").json()["entries"])

        until(page, told_of, "no alert was written down")
        sign_in(page, live)
        pane = settings(page, "activity")
        expect(pane).to_contain_text("Online to Needs a code")
        pane.get_by_role("searchbox").or_(pane.locator("input[type=search]")).first.fill("Needs a code")
        expect(pane).to_contain_text("Online to Needs a code")


def test_the_sentences_are_the_ones_both_apps_say() -> None:
    # Agreed with the Desktop App (API-CHANGES-0.6.0): letter for letter.
    script = (Path(kvm.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
    for said in (
        "This KVM asks for a two-factor code",
        "For a KVM with two-factor login switched on. qKVM then never sends the password alone: somebody types the code from the authenticator app when one is needed.",
        "Six digits from the authenticator app. Used once, and not kept.",
        "Six digits from the authenticator app, needed only where qKVM has to sign in again. Used once, and not kept.",
        "Type the code",
        "This KVM asks for a two-factor code. Type the one its authenticator app shows now. It signs in the whole wall, and is not kept.",
        " is signed in",
    ):
        assert said in script, said
    assert "somebody else typed" not in script  # (whose code it was the page does not know: the answer to one's own may be lost)
    assert devicecode.TRIES == 5
