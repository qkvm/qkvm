"""Firmware with publicly known holes, in a browser: a quiet note in the KVM's own box, for an admin, and nothing on the wall.

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, expect

from qkvm import firmware, kvm
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_in_a_browser import a_wall, browser, looking, sign_in, tile, top  # noqa: F401  (fixtures, by name)
from tests.test_users import OTHER

# Where it is in its box, however far that is scrolled (a click scrolls it, while the box is still opening).
PLACE = "b => [b.offsetLeft, b.offsetTop, b.offsetWidth, b.offsetHeight, b.closest('.dialog-body').scrollHeight]"
NOTICE = "https://www.gl-inet.com/en-us/blogs/blog/glinet-security-notice-2026-11-20"
VECTORS = Path(__file__).parent / "fixtures" / "firmware_holes_vectors.json"
# What of a place's sentences, links and buttons reaches past its sides, or is wider than the room it has.
PAST_ITS_SIDES = """place => { const edge = place.getBoundingClientRect(); return [...place.querySelectorAll('p, a, button')].filter(one => {
  const at = one.getBoundingClientRect();
  return at.left < edge.left - 1 || at.right > edge.right + 1 || (one.tagName === 'P' && one.scrollWidth > one.clientWidth + 1);
}).map(one => one.textContent); }"""


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "STATUS_TTL", 0.2)


def actions(page: Page, name: str) -> Locator:
    expect(tile(page, name)).to_have_attribute("data-state", "online")
    tile(page, name).hover()
    tile(page, name).get_by_role("button", name=f"Actions for {name}").click()
    return top(page)


def test_an_admin_reads_what_to_do_in_the_kvms_own_box_and_the_wall_says_nothing(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    old, new = FakeKvm(FakeState(atx=True, firmware="V1.8.0 release3")).start(), FakeKvm(FakeState(atx=True, firmware="V1.10.3 release1", hostname="new")).start()
    try:
        with a_wall(tmp_path, ("Old", old), ("New", new)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            box = actions(page, "Old")
            note = box.locator(".note", has_text="publicly known holes")
            expect(note).to_have_count(1)
            assert note.get_attribute("class") == "note firmware", "no colour of a warning"
            # What is to be done before an update comes before the update.
            said = note.inner_text()
            order = ["This firmware has publicly known holes.", "do any check for signs of misuse before you restart, reset or update it", "Update it to 1.10.3 or later. Install the newest stable firmware"]
            assert [said.find(part) for part in order] == sorted(said.find(part) for part in order) and all(part in said for part in order), said
            link = note.get_by_role("link", name="Read more at www.gl-inet.com")
            expect(link).to_have_attribute("href", NOTICE)
            assert (link.get_attribute("target"), link.get_attribute("rel")) == ("_blank", "noopener noreferrer")
            # What is known opens in a box of its own, and the buttons under the note stay where they are.
            button = box.get_by_role("button", name="Press power button")
            before = button.evaluate(PLACE)
            note.get_by_role("button", name="What is known").click()
            known = top(page)
            expect(known.get_by_role("heading", name="What is known of this firmware")).to_be_visible()
            expect(known.locator("li")).to_have_count(2)
            expect(known.locator("li").nth(0)).to_contain_text("could have it connect to a server of their own")
            expect(known.locator("li").nth(1)).to_contain_text("CVE-2026-32290, CVE-2026-32291")
            expect(known.get_by_role("link")).to_have_count(2)
            known.get_by_role("button", name="Close").first.click()
            expect(known).to_have_count(1)
            assert button.evaluate(PLACE) == before
            expect(button).to_be_enabled()  # (nothing is held back for it)
            box.get_by_role("button", name="Close").first.click()
            expect(page.locator("dialog[open]")).to_have_count(0)
            # Neither tile says anything of it, and a KVM with the fixed version has no note.
            expect(page.locator("#wall")).not_to_contain_text("known holes")
            assert tile(page, "Old").locator(".meta").inner_text() == tile(page, "New").locator(".meta").inner_text()
            expect(page.locator("#toasts .toast")).to_have_count(0)
            expect(actions(page, "New").get_by_role("button", name="Press power button")).to_be_visible()
            expect(top(page).locator(".note.firmware")).to_have_count(0)
    finally:
        old.stop()
        new.stop()


def test_where_no_version_is_free_the_note_names_none(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    hole = {"id": "one", "says": "It has a hole.", "first": None, "known_as": ["CVE-2026-1"], "source": "https://www.cve.org/CVERecord?id=CVE-2026-1"}
    monkeypatch.setattr(firmware, "known_holes", lambda *_: {"update_to": None, "how": "Update it.", "holes": [hole]})
    old = FakeKvm(FakeState(atx=True)).start()
    try:
        with a_wall(tmp_path, ("Old", old)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            note = actions(page, "Old").locator(".note.firmware")
            expect(note).to_contain_text("qKVM knows of no version without them yet: ask its maker.")
            expect(note).not_to_contain_text("null")
            expect(note).not_to_contain_text("Update it")
            expect(note.get_by_role("button", name="What is known")).to_be_visible()
    finally:
        old.stop()


def test_the_longest_of_every_text_of_the_list_fits_the_box_at_its_narrowest(tmp_path: Path, browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    # Of all that the list says of the devices written down for it: the longest way to update, the longest version, and every hole.
    lines = json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    every = [found for line in lines if (found := firmware.known_holes(line["kind"], line["model"], line["version"]))]
    holes = list({hole["id"]: hole for found in every for hole in found["holes"]}.values())
    told = {"update_to": max((found["update_to"] for found in every), key=len), "how": max((found["how"] for found in every), key=len), "holes": holes}
    assert any(hole["first"] for hole in holes) and len(told["how"]) > 100
    monkeypatch.setattr(firmware, "known_holes", lambda *_: told)
    old = FakeKvm(FakeState(atx=True)).start()
    try:
        with a_wall(tmp_path, ("Old", old)) as (live, _), looking(browser, live) as page:
            sign_in(page, live)
            box = actions(page, "Old")
            note = box.locator(".note.firmware")
            for width in (1280, 390, 320):
                page.set_viewport_size({"width": width, "height": 640})
                expect(note).to_contain_text(f"Update it to {told['update_to']} or later. {told['how']}")
                assert note.evaluate(PAST_ITS_SIDES) == [], width
                expect(box).to_be_in_viewport()
            note.get_by_role("button", name="What is known").click()
            known = top(page).locator(".holes")
            expect(known.locator("li")).to_have_count(len(holes))
            assert known.evaluate(PAST_ITS_SIDES) == []
            top(page).get_by_role("button", name="Close").first.click()
            box.get_by_role("button", name="Press power button").scroll_into_view_if_needed()  # (what is under the note is reached all the same)
            expect(box.get_by_role("button", name="Press power button")).to_be_in_viewport()
    finally:
        old.stop()


def test_an_operator_is_shown_no_note(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    old = FakeKvm(FakeState(atx=True, firmware="V1.8.0 release3")).start()
    try:
        with a_wall(tmp_path, ("Old", old)) as (live, admin), looking(browser, live) as page:
            assert admin.post("/api/v1/users", json={"name": "olga", "role": "operator", "password": OTHER}).status_code == 201
            sign_in(page, live, OTHER, "olga")
            box = actions(page, "Old")
            expect(box).to_contain_text("V1.8.0 release3")
            expect(box.get_by_role("button", name="Press power button")).to_be_visible()
            expect(box.locator(".note.firmware")).to_have_count(0)
            expect(box).not_to_contain_text("known holes")
    finally:
        old.stop()
