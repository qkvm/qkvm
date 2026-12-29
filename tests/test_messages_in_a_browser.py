"""The messages at the window's edge (0.6.1, app.js `toast`): a click or Escape takes one away, and none lies over the button
that was pressed.

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Page, expect

from tests.test_in_a_browser import a_wall, browser, fast, looking, sign_in, top  # noqa: F401  (fixtures, by name)

LONG = "This is said at length. " * 9  # (it stays for twelve seconds, the most there is: the tests are done with it long before)


def says(page: Page, message: str, kind: str) -> None:
    page.evaluate("([message, kind]) => toast(message, kind)", [message, kind])


def staying(page: Page) -> int:
    """How many messages there are that are not on their way out: asked now, not waited for (each goes by itself in the end)."""
    return page.locator("#toasts .toast:not(.leaving)").count()


def test_a_click_takes_a_message_away(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        for kind in ("error", "ok"):
            says(page, LONG, kind)
            box = page.locator("#toasts").bounding_box()
            assert box is not None and staying(page) == 1
            page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
            assert staying(page) == 0
            expect(page.locator("#toasts .toast")).to_have_count(0)


def test_escape_takes_an_error_away_first_and_leaves_what_was_typed_under_it(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        page.locator("#add-device").click()
        typed = top(page).locator("textarea")
        typed.fill("192.0.2.7")
        says(page, LONG, "error")
        page.keyboard.press("Escape")
        assert staying(page) == 0
        expect(top(page)).to_be_visible()
        expect(typed).to_have_value("192.0.2.7")

        # What is no error costs no press: it goes along with the box.
        says(page, LONG, "ok")
        page.keyboard.press("Escape")
        assert staying(page) == 0
        expect(page.locator("dialog[open]")).to_have_count(0)


def test_a_message_does_not_lie_over_the_button_that_was_pressed(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, _), looking(browser, live, viewport={"width": 1280, "height": 640}) as page:
        sign_in(page, live)
        page.evaluate("setupNetwork()")
        page.get_by_role("button", name="Continue").click()
        add = page.get_by_role("button", name="Check and add")
        add.click()  # (nothing is filled in: nothing is sent)
        says(page, LONG, "error")
        there = """el => { const r = el.getBoundingClientRect(), t = document.querySelector('.toasts').getBoundingClientRect();
          return { free: el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)), below: t.top > innerHeight / 2, across: t.left < r.right && r.left < t.right } }"""
        assert add.evaluate(there) == {"free": True, "below": False, "across": True}

        # Where it lies over nothing that was pressed it is where messages always are.
        page.keyboard.press("Escape")
        expect(page.locator("#toasts .toast")).to_have_count(0)
        page.locator("#auth-card textarea").fill("192.0.2.7")
        page.get_by_role("button", name="Show password").first.click()
        says(page, LONG, "error")
        assert add.evaluate(there)["below"] is True
