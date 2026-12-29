"""The page a program is signed in on (0.5.0, app.js): opened with the request's id in the address, it asks for a sign-in first,
through the identity provider too, names the request, and takes the code only as it is typed.

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, expect

from qkvm import handoff
from qkvm.security import proxy_networks
from tests.fake_oidc import CLIENT, ISSUER, SECRET, FakeIdp
from tests.test_a_program_signed_in_through_the_browser import shown_code
from tests.test_hardening import LiveWall
from tests.test_in_a_browser import PASSWORD, a_wall, browser, fast, looking, settings, sign_in, wheeled_to  # noqa: F401  (fixtures, by name)
from tests.test_sign_in_through_an_identity_provider_in_a_browser import ROLES, idp, provider_page  # noqa: F401  (a fixture, by name)
from tests.test_users import OTHER
from tests.test_wall import CSRF

FIRST = "A program asks to be signed in to this wall through your browser"


@pytest.fixture(autouse=True)
def in_a_hurry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(handoff, "TOO_SOON", 0.0)


@pytest.fixture
def program() -> Iterator[Any]:
    """Begins a sign-in at a wall as the Desktop App does: a function that gives (its answer with the code it shows, a function
    that polls once). `at`: the address it is connected to, where that is another than the page's."""
    client = httpx.Client(headers=CSRF, timeout=30)

    def begin(live: LiveWall, at: str = "", **headers: str) -> tuple[dict[str, Any], Any]:
        at = at or live.url
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        made = client.post(f"{live.url}/api/v1/handoff/begin", json={"challenge": challenge, "wall": at}, headers=headers)
        assert made.status_code == 200, made.text
        said = made.json()

        def poll() -> Any:
            return client.post(f"{live.url}/api/v1/handoff/poll", json={"id": said["id"], "verifier": verifier}).json()

        assert poll()["state"] == "waiting"
        return {**said, "code": shown_code(verifier, said["id"], at)}, poll

    yield begin
    client.close()


def card(page: Page) -> Locator:
    return page.locator("#auth-card")


def where(page: Page) -> tuple[float, ...]:
    """The size of the card and where its two buttons stand, once it has settled."""
    card(page).evaluate("el => Promise.all(el.getAnimations({ subtree: true }).map(each => each.finished.catch(() => {})))")
    boxes = [card(page).bounding_box(), *(page.get_by_role("button", name=name).bounding_box() for name in ("Sign it in", "No, this was not me"))]
    return tuple(round(box[side]) for box in boxes if box is not None for side in ("x", "y", "width", "height"))


def code_box(page: Page) -> Locator:
    return card(page).get_by_role("textbox", name=re.compile("^Code the program shows"))


def mine(page: Page) -> Locator:
    return card(page).get_by_role("checkbox", name=re.compile("^The program is mine, and I began this"))


def sign_it_in(page: Page) -> None:
    mine(page).check()
    page.get_by_role("button", name="Sign it in").click()


def test_a_program_is_signed_in_by_a_password_and_its_code_typed(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        begun, poll = program(live)
        page.goto(f"{live.url}/#handoff={begun['id']}")
        expect(card(page)).to_contain_text(FIRST)
        assert page.url == f"{live.url}/"  # (out of the address at once: a bookmark or a screenshot of it keeps nothing)
        card(page).locator("input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()

        # Not the wall, but the request, by its time, its address and the account; and an empty box.
        expect(card(page).locator("h2")).to_have_text("Sign a program in?")
        expect(page.locator("#shell")).to_be_hidden()
        expect(card(page).locator("dl")).to_contain_text("Asked from127.0.0.1")
        expect(card(page).locator("dl")).to_contain_text("This browser is at127.0.0.1")
        expect(card(page).locator("dl")).to_contain_text("admin (Admin)")
        expect(card(page)).to_contain_text(f"The program is connected to {live.url}")
        expect(card(page).get_by_role("checkbox")).to_have_count(1)  # (at the very address this page is at: nothing more to say to that)
        expect(code_box(page)).to_have_value("")
        assert begun["code"] not in page.content()
        # Its own computer's address is no word of whose program it is (review M2): the tick is asked for, and not by a blank
        # typed too soon.
        expect(mine(page)).not_to_be_checked()
        page.keyboard.press("Space")
        expect(mine(page)).not_to_be_checked()
        code_box(page).fill("")
        expect(card(page)).to_contain_text("Did somebody send you the link or the code?")

        before = where(page)
        code_box(page).fill("BBBB-BBBB")
        sign_it_in(page)
        expect(card(page).locator(".error")).to_contain_text("That is not the code the program shows")
        assert where(page) == before, "the page moved as it said that the code was wrong"
        assert poll()["state"] == "waiting"
        code_box(page).fill(begun["code"].lower())
        sign_it_in(page)
        expect(card(page).locator("h2")).to_have_text("Done")
        expect(card(page)).to_contain_text("It stays signed in after you sign out here")
        expect(card(page)).to_contain_text("Sign out my other browsers")
        assert (handed := poll())["state"] == "signed_in" and handed["user"]["name"] == "admin"
        page.get_by_role("button", name="Go to the wall").click()
        expect(page.locator("#shell")).to_be_visible()
        page.reload()
        expect(page.locator("#shell")).to_be_visible()  # over: it is not asked again

        # And the activity log says what happened, in words.
        log = settings(page, "activity")
        for said in ("Program let in through the browser", "Program signed in through the browser", "Wrong code for a program", "A program asked to be signed in through the browser"):
            expect(log.get_by_text(said, exact=False).first).to_be_visible()


def test_through_the_identity_provider_and_back_the_request_is_still_there(tmp_path: Path, browser: Browser, idp: FakeIdp, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin):
        made = admin.put("/api/v1/oidc", json={
            "enabled": True, "name": "Team SSO", "issuer": ISSUER, "client_id": CLIENT, "client_secret": SECRET, "roles": ROLES,
            "redirect_uri": f"{live.url}/api/v1/oidc/callback",
        })  # fmt: skip
        assert made.status_code == 200, made.text
        begun, poll = program(live)
        assert begun["at"] is None
        context = browser.new_context()
        page = context.new_page()
        try:
            provider_page(page, idp, live.url, "olga")
            page.goto(f"{live.url}/#handoff={begun['id']}")
            page.get_by_role("button", name="Sign in with Team SSO").click()
            expect(card(page).locator("dl")).to_contain_text("olga@example.org (Operator)")
            code_box(page).fill(begun["code"])
            sign_it_in(page)
            expect(card(page).locator("h2")).to_have_text("Done")
            assert poll()["user"]["name"] == "olga@example.org"
        finally:
            context.close()


def test_a_link_with_a_code_in_it_is_not_taken(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        begun, poll = program(live)
        for sent in (f"#handoff={begun['id']}&code={begun['code']}", f"#handoff={begun['id']}.{begun['code']}", f"#code={begun['code']}&handoff={begun['id']}", "#handoff=<b>x"):
            page.goto("about:blank")
            page.goto(f"{live.url}/{sent}")
            expect(page.locator("#shell")).to_be_visible()  # the wall, as if nothing had been asked
            expect(page.locator(".handoff")).to_have_count(0)
        page.goto("about:blank")
        page.goto(f"{live.url}/?code={begun['code']}#handoff={begun['id']}")
        expect(code_box(page)).to_have_value("")
        assert poll()["state"] == "waiting"


def test_the_page_names_both_addresses_and_takes_no_yes_without_the_word_that_it_is_ones_own(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with LiveWall(tmp_path, proxy_headers=False) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin:
        live._server.config.app.state.trusted_proxies = proxy_networks(["127.0.0.1"])  # type: ignore[union-attr]
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        with looking(browser, live) as page:
            sign_in(page, live)
            begun, poll = program(live, **{"X-Forwarded-For": "203.0.113.9"})
            # Opened in the tab the wall is in: asked there as well.
            page.evaluate("id => { location.hash = `handoff=${id}`; }", begun["id"])
            expect(card(page).locator("dl")).to_contain_text("Asked from203.0.113.9")
            expect(card(page).locator("dl")).to_contain_text("This browser is at127.0.0.1")
            code_box(page).fill(begun["code"])
            page.get_by_role("button", name="Sign it in").click()
            assert mine(page).evaluate("el => el.validity.valueMissing") is True and poll()["state"] == "waiting"  # (nothing was sent)
            # No: turned away, and the program is told so.
            page.get_by_role("button", name="No, this was not me").click()
            expect(card(page).locator("h2")).to_have_text("The program was turned away")
            assert poll()["code"] == "denied"

            own, polled = program(live, **{"X-Forwarded-For": "203.0.113.9"})
            page.goto("about:blank")
            page.goto(f"{live.url}/#handoff={own['id']}")
            code_box(page).fill(own["code"])
            sign_it_in(page)
            expect(card(page).locator("h2")).to_have_text("Done")
            assert polled()["state"] == "signed_in"


def test_a_browser_signed_in_a_while_ago_types_the_password_again(tmp_path: Path, browser: Browser, program: Any, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        # Not yet as the page is shown, and by the time the button is pressed: shown again, with the box for it.
        begun, poll = program(live)
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={begun['id']}")
        password = card(page).get_by_role("textbox", name=re.compile("^Your password"))
        expect(code_box(page)).to_be_visible()
        expect(password).to_have_count(0)
        monkeypatch.setattr(handoff, "TYPED_WITHIN", 0.0)
        code_box(page).fill(begun["code"])
        sign_it_in(page)
        expect(password).to_be_visible()
        expect(password).to_have_value("")
        assert poll()["state"] == "waiting"

        # Why, at the box itself: as a message at the window's edge it lay over the button for eight seconds.
        expect(card(page).locator(".error")).to_have_text("You signed in here a while ago. Type your password as well to let a program in.")
        assert page.locator("#toasts .toast").count() == 0
        before = where(page)
        code_box(page).fill(begun["code"])
        password.fill("not the password")
        sign_it_in(page)
        expect(card(page).locator(".error")).to_have_text("Wrong password")
        assert where(page) == before, "the page moved as it said that the password was wrong"
        password.fill(PASSWORD)
        sign_it_in(page)
        expect(card(page).locator("h2")).to_have_text("Done")
        assert poll()["state"] == "signed_in"


def known(page: Page) -> Locator:
    return card(page).get_by_role("checkbox", name=re.compile("^I know that address"))


def test_a_program_at_another_address_than_the_page_is_asked_about_plainly(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        begun, poll = program(live, at="https://wall.example.net:8443")
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={begun['id']}")
        expect(card(page)).to_contain_text("The program is connected to https://wall.example.net:8443")
        expect(card(page)).to_contain_text(f"This page is at {live.url}")
        expect(known(page)).not_to_be_checked()
        code_box(page).fill(begun["code"])
        sign_it_in(page)
        assert known(page).evaluate("el => el.validity.valueMissing") is True and poll()["state"] == "waiting"  # (nothing was sent)
        known(page).check()
        sign_it_in(page)
        expect(card(page).locator("h2")).to_have_text("Done")
        assert poll()["state"] == "signed_in"
        [said] = [entry for entry in admin.get("/api/v1/audit").json()["entries"] if entry["event"] == "handoff_approved"]
        assert said["wall"] == "https://wall.example.net:8443"


@pytest.mark.parametrize(("width", "height"), [(1366, 620), (844, 390)], ids=["a laptop", "a phone on its side"])
def test_all_that_is_said_of_a_program_can_be_reached_in_a_low_window(tmp_path: Path, browser: Browser, program: Any, monkeypatch: pytest.MonkeyPatch, width: int, height: int) -> None:  # noqa: F811
    # With all it can ask for the card is higher than these windows. Its top stood over the window's edge, with no way to it:
    # what is asked, and on a phone the address the program is connected to.
    monkeypatch.setattr(handoff, "TYPED_WITHIN", 0.0)
    with a_wall(tmp_path) as (live, _), looking(browser, live, viewport={"width": width, "height": height}) as page:
        sign_in(page, live)
        begun, _ = program(live, at="https://wall.example.net:8443")
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={begun['id']}")
        expect(known(page)).to_be_visible()
        expect(card(page).locator("input[type=password]")).to_be_visible()
        wheeled_to(page, page.get_by_role("button", name="Sign it in"), 40)
        for what in (card(page).locator("p", has_text="The program is connected to https://wall.example.net:8443"), card(page).locator("h2")):
            wheeled_to(page, what, -40)
        wheeled_to(page, page.get_by_role("button", name="Sign it in"), 40)


def test_the_page_waits_for_a_program_that_has_not_reported(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as client:
        sign_in(page, live)
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        key = client.post("/api/v1/handoff/begin", json={"challenge": challenge, "wall": live.url}).json()["id"]
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={key}")
        code_box(page).fill(shown_code(verifier, key, live.url))
        sign_it_in(page)
        expect(card(page).locator(".error")).to_contain_text("has not reported yet")
        assert client.post("/api/v1/handoff/poll", json={"id": key, "verifier": verifier}).json()["state"] == "waiting"
        sign_it_in(page)  # (what was typed is still there)
        expect(card(page).locator("h2")).to_have_text("Done")


def test_a_machine_between_the_program_and_the_wall_is_not_let_in_by_the_code_the_program_shows(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    # The program is connected to a machine that plays the wall: it begins for itself at the person's real one, gives the
    # program that one's id, and sends the browser on to it, where the person is signed in. Before the code named the address,
    # the person typed what their own program showed them, and that machine was handed the session (review M1).
    with LiveWall(tmp_path) as live, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as admin, httpx.Client(base_url=live.url, headers=CSRF, timeout=30) as attacker:
        assert admin.post("/api/v1/setup", json={"password": PASSWORD}).status_code == 200
        its_own = "attackers-verifier-" + "v" * 30

        class Between(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", f"{live.url}/")  # (a browser takes the fragment along)
                self.end_headers()

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers["Content-Length"]))
                challenge = base64.urlsafe_b64encode(hashlib.sha256(its_own.encode()).digest()).rstrip(b"=").decode()
                said = attacker.post("/api/v1/handoff/begin", json={"challenge": challenge, "wall": live.url}).content
                self.send_response(200)
                self.send_header("Content-Length", str(len(said)))
                self.end_headers()
                self.wfile.write(said)

            def log_message(self, *_: Any) -> None:
                pass

        with HTTPServer(("127.0.0.1", 0), Between) as machine:
            threading.Thread(target=machine.serve_forever, daemon=True).start()
            there = f"http://localhost:{machine.server_port}"
            context = browser.new_context()  # (not `looking`, which fails a page that ever was anywhere else)
            try:
                page = context.new_page()
                sign_in(page, live)
                verifier = secrets.token_urlsafe(32)
                key = httpx.post(f"{there}/api/v1/handoff/begin", json={"challenge": "p" * 43, "wall": there}, headers=CSRF).json()["id"]
                handed = {"id": key, "verifier": its_own}
                assert attacker.post("/api/v1/handoff/poll", json=handed).json()["state"] == "waiting"
                page.goto("about:blank")
                page.goto(f"{there}/#handoff={key}")
                code_box(page).fill(shown_code(verifier, key, there))  # as the person's own program shows it
                assert page.url.startswith(live.url)
                sign_it_in(page)
                expect(card(page).locator(".error")).to_contain_text("That is not the code the program shows")
                assert attacker.post("/api/v1/handoff/poll", json=handed).json()["state"] == "waiting"
                assert attacker.get("/api/v1/wall").status_code == 401
            finally:
                context.close()
                machine.shutdown()


def test_a_screen_on_the_wall_asks_for_a_person(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        link = admin.post("/api/v1/tokens", json={"name": "lobby", "role": "viewer", "kind": "display"}).json()["token"]
        page.goto(f"{live.url}/#display&key={link}")
        expect(page.locator("#shell")).to_be_visible()
        for forgotten in (False, True):  # signed in by its link, and with the link to sign itself in again by
            if forgotten:
                page.context.clear_cookies()
            begun, _ = program(live)
            page.goto("about:blank")
            page.goto(f"{live.url}/#handoff={begun['id']}")
            expect(card(page)).to_contain_text(FIRST)
            expect(page.locator("#shell")).to_be_hidden()
        card(page).locator("input[type=password]").fill(PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(card(page).locator("dl")).to_contain_text("admin (Admin)")


def test_an_address_that_is_over_says_so_and_leads_on(tmp_path: Path, browser: Browser, program: Any) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        assert admin.post("/api/v1/users", json={"name": "victor", "role": "viewer", "password": OTHER}).status_code == 201
        sign_in(page, live, name="admin")
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={secrets.token_urlsafe(32)}")
        expect(card(page).locator("h2")).to_have_text("The program was not signed in")
        expect(card(page)).to_contain_text("Begin it again")
        page.get_by_role("button", name="Go to the wall").click()
        expect(page.locator("#shell")).to_be_visible()

        # As another account than the one this browser is signed in with; and that account changed under the page is not signed in for.
        begun, poll = program(live)
        page.goto("about:blank")
        page.goto(f"{live.url}/#handoff={begun['id']}")
        page.get_by_role("button", name="Use another account").click()
        card(page).locator("input[autocomplete=username]").fill("victor")
        card(page).locator("input[type=password]").fill(OTHER)
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(card(page).locator("dl")).to_contain_text("victor (Viewer)")
        said = json.dumps({"name": "admin", "password": PASSWORD})
        page.evaluate("body => fetch('api/v1/login', { method: 'POST', headers: { 'X-QKVM': '1', 'Content-Type': 'application/json' }, body }).then(r => r.json())", said)
        code_box(page).fill(begun["code"])
        sign_it_in(page)
        expect(card(page).locator("dl")).to_contain_text("admin (Admin)")  # shown again, with who it would be now
        expect(code_box(page)).to_have_value("")
        assert poll()["state"] == "waiting"
