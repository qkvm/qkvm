"""A PC with Intel AMT whose screen cannot be had, in a browser: the tile and the large view say why for as long as that is
so, and show the screen by themselves once it can be had.

The reason stands in the status beside `screen: true` (a picture may be asked for again, or nobody would find out that the port
is well again), so the page has both: it says the reason, in place of a still from before too, and goes on asking, no more
often than for any other still that came to nothing. See tests/test_amt_screen.py for what the wall says when.
"""

from __future__ import annotations

import itertools
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, expect

from qkvm import amt, rfb
from tests.fake_amt import AmtState, FakeAmt
from tests.test_in_a_browser import a_wall, browser, fast, looking, sign_in, tile, told, top  # noqa: F401  (the fixtures)

SENTENCE = "Its screen is not shown: Its redirection port: Certificate does not match the one saved for this device"
PICTURED, WITH_PANEL = re.compile(r"\bpictured\b"), re.compile(r"\bhas-panel\b")
RETRY = 2.0  # seconds after a still that came to nothing until the next (the program's: 15, doubling)


@pytest.fixture
def tried(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """When the wall opened a connection to the redirection port; its stills made more often than the program's."""
    monkeypatch.setattr(amt.AmtScreen, "STILL_RETRY", RETRY)
    monkeypatch.setattr(amt.AmtScreen, "STILL_EVERY", 5.0)
    times: list[float] = []
    open_tcp = rfb.open_tcp

    async def counted(*args: Any, **named: Any) -> rfb.Stream:
        times.append(time.monotonic())
        return await open_tcp(*args, **named)

    monkeypatch.setattr(rfb, "open_tcp", counted)
    return times


def stays_said(page: Page, where: Locator, why: Locator, until: Callable[[], bool]) -> None:
    """The sentence is there, and no picture beside it, at every look until this happened."""
    give_up = time.monotonic() + 60
    while not until():
        assert time.monotonic() < give_up, "the port was not tried again"
        shown = why.text_content() if why.is_visible() else None
        assert shown == SENTENCE and not PICTURED.search(where.get_attribute("class") or ""), (shown, where.get_attribute("class"))
        page.wait_for_timeout(100)


def shown_by_itself(page: Page, where: Locator, why: Locator) -> None:
    """The PC's screen is there, and the sentence is gone, on the page as it was loaded."""
    expect(where).to_have_class(PICTURED, timeout=60_000)
    expect(why).to_be_hidden()
    assert page.evaluate("window.asItWasLoaded") is True


@pytest.mark.parametrize("ends", ["the port shows the right one", "the new one is trusted"])
def test_a_pc_whose_screen_cannot_be_had_says_why_and_shows_it_by_itself_once_it_can(tmp_path: Path, browser: Browser, tried: list[float], ends: str) -> None:  # noqa: F811
    engine = FakeAmt(AmtState(), tls_dir=tmp_path / "cert-a", redirection_tls_dir=tmp_path / "cert-b").start()
    try:
        with a_wall(tmp_path / "data", ("A PC", engine)) as (live, admin), looking(browser, live) as page:  # type: ignore[arg-type]
            asked: list[str] = []
            page.on("request", lambda request: asked.append(request.url) if "/snapshot" in request.url else None)
            sign_in(page, live)
            page.evaluate("window.asItWasLoaded = true")
            pc_tile, focus = tile(page, "A PC"), page.locator("#focus")
            on_tile, in_view = pc_tile.locator(".panel-why"), page.locator("#focus-panel .panel-why")
            expect(on_tile).to_have_text(SENTENCE, timeout=40_000)
            # A picture may be asked for all the while, and is: the port is tried at its pace, and the sentence stays.
            (status,) = admin.get("/api/v1/status").json().values()
            assert (status["screen"], status["server"]["no_screen"] in SENTENCE) == (True, True), status
            tries, requests = len(tried), len(asked)
            stays_said(page, pc_tile, on_tile, until=lambda: len(tried) >= tries + 2)
            assert len(asked) > requests
            assert min(later - earlier for earlier, later in itertools.pairwise(tried)) >= RETRY, tried
            # Enlarged, it says so as well, with the live line waiting for a picture beside it.
            pc_tile.click()
            expect(focus).to_be_visible()
            expect(in_view).to_have_text(SENTENCE)
            expect(page.locator("#focus-live")).to_have_text("Live · waiting for the first picture")
            tries = len(tried)
            stays_said(page, focus, in_view, until=lambda: len(tried) >= tries + 2)
            engine.stop()
            if ends == "the port shows the right one":
                engine = FakeAmt(engine.state, port=engine.port, tls_dir=tmp_path / "cert-a").start()
                shown_by_itself(page, focus, in_view)
                page.keyboard.press("Escape")
            else:
                page.keyboard.press("Escape")
                engine = FakeAmt(engine.state, port=engine.port, tls_dir=tmp_path / "cert-b").start()  # (on both ports, as a real engine has it)
                review = pc_tile.get_by_role("button", name="Review certificate")
                expect(review).to_be_visible(timeout=60_000)
                review.click()
                top(page).get_by_role("button", name="Trust this certificate").click()
                told(page, "A PC: certificate trusted")
            shown_by_itself(page, pc_tile, on_tile)
    finally:
        engine.stop()


def test_a_still_from_before_gives_way_to_what_keeps_the_next_one_away(tmp_path: Path, browser: Browser, tried: list[float]) -> None:  # noqa: F811
    # The still the wall keeps was handed out all the while, as "Stills, 12 min ago": nothing said that no newer one could come.
    engine = FakeAmt(AmtState(), tls_dir=tmp_path / "cert-a").start()
    try:
        with a_wall(tmp_path / "data", ("A PC", engine)) as (live, _), looking(browser, live) as page:  # type: ignore[arg-type]
            sign_in(page, live)
            page.evaluate("window.asItWasLoaded = true")
            pc_tile, focus = tile(page, "A PC"), page.locator("#focus")
            on_tile, in_view = pc_tile.locator(".panel-why"), page.locator("#focus-panel .panel-why")
            expect(pc_tile.locator(".meta")).to_contain_text(re.compile(r"Stills, \d+ (s|min) ago"), timeout=40_000)
            expect(pc_tile).to_have_class(PICTURED)
            engine.stop()
            engine = FakeAmt(engine.state, port=engine.port, tls_dir=tmp_path / "cert-a", redirection_tls_dir=tmp_path / "cert-b").start()
            expect(on_tile).to_have_text(SENTENCE, timeout=60_000)
            expect(pc_tile).to_have_class(WITH_PANEL)
            tries = len(tried)
            stays_said(page, pc_tile, on_tile, until=lambda: len(tried) >= tries + 2)
            expect(pc_tile.locator(".meta")).not_to_contain_text("ago")
            pc_tile.click()  # (nor is it what the large view begins with)
            expect(focus).to_be_visible()
            expect(in_view).to_have_text(SENTENCE)
            stays_said(page, focus, in_view, until=lambda: len(tried) >= tries + 3)
            page.keyboard.press("Escape")
            engine.stop()
            engine = FakeAmt(engine.state, port=engine.port, tls_dir=tmp_path / "cert-a").start()
            shown_by_itself(page, pc_tile, on_tile)
            expect(pc_tile.locator(".meta")).to_contain_text(re.compile(r"Stills, \d+ s ago"))
    finally:
        engine.stop()
