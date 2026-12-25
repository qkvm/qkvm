"""The lines of the Add box in a browser: each keeps the user name, the password, the group and the kind it was first sent
with, whatever is typed in the form for the next KVM by the time one of its buttons is pressed. (Read from the form then, the
next KVM's password went to the first: the review of 0.6.0, B-1.)

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip(
    "playwright.sync_api",
    reason="the browser tests need Playwright (pip install playwright)",
)

from playwright.sync_api import Browser, Locator, Request, expect

from tests.fake_kvm import FakeKvm, FakeState
from tests.test_in_a_browser import (
    DEVICE_PASSWORD,
    a_wall,
    browser,  # noqa: F401  (a fixture, by name)
    looking,
    sign_in,
    top,
)
from tests.test_wall import closed_port

NEXT_ONES = "the password of the next one"


@pytest.fixture
def secure(tmp_path: Path) -> Iterator[FakeKvm]:
    fake = FakeKvm(FakeState(), tls_dir=tmp_path / "tls").start()
    yield fake
    fake.stop()


def _typed(form: Locator, address: str, user: str, password: str, group: str) -> None:
    form.locator("textarea").fill(address)
    form.get_by_role("textbox", name="User name").fill(user)
    form.locator("input[type=password]").fill(password)
    form.locator('input[placeholder="None"]').fill(group)


def test_a_line_that_waits_sends_what_was_typed_for_it_and_not_what_the_form_holds_by_then(
    tmp_path: Path,
    browser: Browser,  # noqa: F811
    secure: FakeKvm,
) -> None:
    front = FakeKvm(FakeState(https_at=secure.url)).start()
    nobody = f"http://127.0.0.1:{closed_port()}"
    sent: list[tuple[str, str, str, str]] = []

    def note(request: Request) -> None:
        if request.method in ("POST", "PUT") and "/api/v1/devices" in request.url:
            said = request.post_data_json
            sent.append(
                (said["url"], said["username"], said["password"], said["group"])
            )

    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            sign_in(page, live)
            page.on("request", note)
            page.locator("#add-device").click()
            form = top(page)
            lines = form.locator("ul.results li")
            check = form.get_by_role("button", name="Check and add")

            # One that is sent on to HTTPS, and one that cannot be reached: both wait for a word.
            _typed(form, front.url, "admin", DEVICE_PASSWORD, "Rack 1")
            check.click()
            expect(lines).to_have_count(1)
            onto_https = form.get_by_role("button", name=f"Use {secure.url}")
            expect(onto_https).to_be_visible()
            _typed(form, nobody, "operator", "the password of the second", "Rack 2")
            check.click()
            anyway = form.get_by_role("button", name="Add anyway")
            expect(anyway).to_be_visible()
            sent.clear()

            _typed(form, "http://127.0.0.1:9", "somebody", NEXT_ONES, "Rack 3")
            onto_https.click()
            expect(form.locator("ul.results li.ok")).to_have_count(1)
            anyway.click()
            expect(form.locator("ul.results li.ok")).to_have_count(2)
            assert sent == [
                (secure.url, "admin", DEVICE_PASSWORD, "Rack 1"),
                (nobody, "operator", "the password of the second", "Rack 2"),
            ]

            # The first one's other address: "Keep both", and "Use this address instead" the same (its group stays the tile's).
            other = secure.url.replace("127.0.0.1", "localhost")
            for button, group in (
                ("Use this address instead", "Rack 1"),
                ("Keep both", "Rack 4"),
            ):
                _typed(
                    form,
                    secure.url if group == "Rack 4" else other,
                    "admin",
                    DEVICE_PASSWORD,
                    "Rack 4",
                )
                check.click()
                offered = form.get_by_role("button", name=button)
                expect(offered).to_be_visible()
                sent.clear()
                _typed(form, "http://127.0.0.1:9", "somebody", NEXT_ONES, "Rack 3")
                offered.click()
                expect(form.locator("ul.results li.ask")).to_have_count(0)
                expect(
                    form.locator("ul.results li", has_text="checking")
                ).to_have_count(0)
                assert [(one[1], one[2], one[3]) for one in sent] == [
                    ("admin", DEVICE_PASSWORD, group)
                ]
            assert NEXT_ONES not in str(admin.get("/api/v1/wall").json())
    finally:
        front.stop()


def test_the_addresses_of_one_press_are_all_sent_what_was_typed_as_it_was_pressed(
    tmp_path: Path,
    browser: Browser,  # noqa: F811
) -> None:
    """Several addresses are asked one after the other: what is typed while the first is asked is not for the second."""
    slow = [FakeKvm(FakeState()).start() for _ in range(2)]
    sent: list[tuple[str, str]] = []
    try:
        with a_wall(tmp_path / "wall") as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            page.locator("#add-device").click()
            form = top(page)

            def note(request: Request) -> None:
                if request.method == "POST" and request.url.endswith("/api/v1/devices"):
                    sent.append(
                        (
                            request.post_data_json["url"],
                            request.post_data_json["password"],
                        )
                    )

            page.on("request", note)
            _typed(
                form, "\n".join(fake.url for fake in slow), "admin", DEVICE_PASSWORD, ""
            )
            # (Typed in the very turn of the press: before the first is answered, whatever the machine's pace.)
            page.evaluate(
                """next => {
                    const form = document.querySelector('dialog[open] form');
                    form.requestSubmit();
                    form.querySelector('input[type=password]').value = next;
                }""",
                NEXT_ONES,
            )
            expect(form.locator("ul.results li.ok")).to_have_count(2)
            assert sent == [(fake.url, DEVICE_PASSWORD) for fake in slow]
    finally:
        for fake in slow:
            fake.stop()
