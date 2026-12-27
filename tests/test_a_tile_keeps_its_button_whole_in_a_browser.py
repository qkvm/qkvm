"""What a tile without a picture says: its sign and its button (where there is one) are whole at every width, and the sentence
between them is left out where there is not the room for it, but not lost.

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Page, expect

from qkvm import devicecode, jetkvm, kvm
from tests.test_in_a_browser import a_wall, browser, looking, sign_in, tile  # noqa: F401  (fixtures, by name)
from tests.test_wall import closed_port

ANOTHER = (
    "The JetKVM at this address asks for a password now, and this tile has none saved: it may be another JetKVM than "
    "the one this tile was added for, which had none. Type its password only if it is this tile's JetKVM."
)
IN_USE = "Someone has this JetKVM's own console open. It shows its picture to one viewer at a time."  # (the page's own words)
UNREADABLE = "The certificate saved for this device cannot be read. Look at its certificate and trust it again."

OTHERS_PASSWORD = "another long password"

# Every kind of tile with a button, and three without: its name here, what is said of the machine (state, code, sentence), and
# the button, as an admin has it. (Somebody who may only look has none.)
CARDS = {
    "Code first": ("auth", "code_needed", devicecode.FIRST, "Type the code"),
    "Code again": ("auth", "code_needed", devicecode.ENDED, "Type the code"),
    "Login short": ("auth", "no_password", "No password saved for this device", "Update login"),
    "Login": ("auth", "auth_failed", kvm.NO_SAID, "Update login"),
    "Login kvmd": ("auth", "auth_failed", kvm.KVMD_NO_SAID, "Update login"),
    "Login JetKVM": ("auth", "auth_failed", jetkvm.JET_NO_SAID, "Update login"),
    "Another JetKVM": ("auth", "no_password", ANOTHER, "Update login"),
    "In use": ("busy", "in_use", IN_USE, "Show here"),
    "Certificate": ("error", "cert_mismatch", "Certificate does not match the one saved for this device", "Review certificate"),
    "Unreadable": ("error", "cert_invalid", UNREADABLE, "Review certificate"),
    "Other number": ("error", "another_machine", jetkvm.ANOTHER_JETKVM, None),
    "No signal": ("no_signal", "no_stream", "The computer is off, asleep or not plugged into the KVM.", None),
    "Offline": ("offline", "unreachable", "Device is unreachable", None),
}
ALL_IN_SIGHT = {"width": 1800, "height": 2000}
WIDTHS = sorted({*range(240, 421, 4), 250, 251, 252, 390, 391})  # (of a tile's picture; the tile has a border, and is 2 px more)


@contextmanager
def the_cards(browser: Browser, data: Path, role: str = "admin", **options: Any) -> Iterator[tuple[Page, dict[str, dict[str, Any]]]]:  # noqa: F811
    """A wall with a tile of each kind, and a page that looks at it. (There is one machine, and nobody at its address: the
    others, what is said of them all, and the answer where a picture is asked for, are put in on their way to the page. What
    is said of them can be changed: it is yielded too, by their names.)"""
    with a_wall(data) as (live, admin), looking(browser, live, viewport=ALL_IN_SIGHT, **options) as page:
        added = admin.post("/api/v1/devices", json={"url": f"http://127.0.0.1:{closed_port()}", "password": "x", "kind": "kvmd", "force": True})
        assert added.status_code == 201, added.text
        wall = admin.get("/api/v1/wall").json()
        only = wall["devices"][0]
        wall["devices"] = [only | {"id": f"card-{number}", "name": name, "tls": "pinned" if name == "Unreadable" else only["tls"]}
                           for number, name in enumerate(CARDS)]
        said = {name: {"state": state, "error": {"code": code, "message": text}, "target": only["target"]}
                for name, (state, code, text, _) in CARDS.items()}
        by_id = {device["id"]: said[device["name"]] for device in wall["devices"]}
        page.route("**/api/v1/wall", lambda route: route.fulfill(json=wall))
        page.route("**/api/v1/status", lambda route: route.fulfill(json=by_id))
        page.route("**/snapshot?*", lambda route: route.fulfill(status=502, json=by_id[urlsplit(route.request.url).path.split("/")[-2]]["error"]))
        if role == "admin":
            sign_in(page, live)
        else:
            made = admin.post("/api/v1/users", json={"name": "victor", "role": role, "password": OTHERS_PASSWORD})
            assert made.status_code == 201, made.text
            sign_in(page, live, OTHERS_PASSWORD, "victor")
        for name, (_, _, text, button) in CARDS.items():
            expect(tile(page, name).locator(".veil > span:not(.veil-icon)")).to_have_text(text)
            expect(tile(page, name).locator(".veil button")).to_have_text([button] if button and role == "admin" else [])
        yield page, said


# What is where in every tile, its columns being so wide (null: as they are): looked at once the page has laid itself out and drawn that.
WHERE = """async wide => {
  const wall = document.querySelector('#wall');
  if (wide) Object.assign(wall.style, { gridTemplateColumns: `repeat(4, ${wide}px)`, justifyContent: 'start' });
  await Promise.all([...wall.children].flatMap(tile => tile.getAnimations()).map(entrance => entrance.finished.catch(() => {})));  // (over, or given up)
  for (let drawn = 0; drawn < 2; drawn++) await new Promise(requestAnimationFrame);
  const seen = {};
  for (const tile of wall.querySelectorAll('article.tile')) {
    const screen = tile.querySelector('.screen').getBoundingClientRect();
    const box = one => {
      const e = tile.querySelector(one);
      if (!e || !e.getClientRects().length) return null;
      const r = e.getBoundingClientRect();
      return { left: r.left - screen.left, top: r.top - screen.top, right: r.right - screen.left, bottom: r.bottom - screen.top,
        w: e.offsetWidth, h: e.offsetHeight };
    };
    seen[tile.querySelector('.name').textContent] = { width: screen.width, height: screen.height, sign: box('.veil-icon'),
      heading: box('.veil strong'), sentence: box('.veil > span:not(.veil-icon)'), button: box('.veil button'), tools: box('.tile-tools') };
  }
  return seen;
}"""


def is_said(card: dict[str, Any]) -> bool:
    """Whether the sentence is there to be read by the eye."""
    return card["sentence"] is not None and card["sentence"]["h"] > 2


def room(card: dict[str, Any]) -> float:
    """What is left of the picture's height over and under all that the tile says."""
    return float(card["height"] - ((card["button"] or card["sentence"])["bottom"] - card["sign"]["top"]))


def wrong_with(name: str, card: dict[str, Any], button: bool) -> list[str]:
    """What is not as it should be on a tile whose picture is this wide."""
    shown = {part: card[part] for part in ("sign", "heading", "sentence", "button") if card[part] and (part != "sentence" or is_said(card))}
    if card["width"] <= 250:  # (a wall of very many: the heading alone)
        return [] if list(shown) == ["heading"] else [f"shows {list(shown)}"]
    found = []
    if card["sign"] is None or (card["sign"]["w"], card["sign"]["h"]) != (38, 38):
        found.append(f"sign {card['sign'] and card['sign']['h']} px high")
    if (card["button"] and card["button"]["h"]) != (28 if button else None):
        found.append(f"button {card['button'] and card['button']['h']} px high")
    over, under = min(part["top"] for part in shown.values()), card["height"] - max(part["bottom"] for part in shown.values())
    if min(over, under) < 7:  # (8, and what the page's whole pixels are out by)
        found.append(f"{over:.1f} px over and {under:.1f} px under it")
    for part, box in shown.items():
        if box["left"] < 0 or box["right"] > card["width"]:
            found.append(f"{part} out at the side")
        if card["tools"] and box["right"] > card["tools"]["left"] and box["top"] < card["tools"]["bottom"]:
            found.append(f"{part} under the tools in the corner")
    if CARDS[name][1] == "code_needed" and is_said(card) and card["width"] <= 390:
        found.append("the sentence of a code")
    return found


@pytest.mark.parametrize("role", ["admin", "viewer"])
@pytest.mark.parametrize(("scale", "scheme"), [(1, "dark"), (1.5, "light")])
def test_the_sign_and_the_button_are_whole_at_every_width(tmp_path: Path, browser: Browser, scale: float, scheme: str, role: str) -> None:  # noqa: F811
    with the_cards(browser, tmp_path, role, device_scale_factor=scale, color_scheme=scheme) as (page, _):
        assert page.evaluate("[devicePixelRatio, document.documentElement.dataset.theme]") == [scale, scheme]
        wrong: dict[str, list[str]] = {}
        said: dict[str, dict[int, float]] = {name: {} for name in CARDS}
        for wide in WIDTHS:
            seen = page.evaluate(WHERE, wide + 2)
            assert set(seen) == set(CARDS)
            for name, card in seen.items():
                assert card["width"] == wide
                if found := wrong_with(name, card, bool(CARDS[name][3]) and role == "admin"):
                    wrong.setdefault(name, []).append(f"{wide}: {', '.join(found)}")
                if is_said(card):
                    said[name][wide] = room(card) if card["sign"] else 0
        assert not wrong, "\n".join(f"{name}, {len(rows)} widths: {rows[0]}; {rows[-1]}" for name, rows in wrong.items())
        for name, left in said.items():
            if name in ("Another JetKVM", "Other number") and not left:
                continue  # (the longest there are: where the page's font is a wide one, it takes a larger tile)
            least = min(left)
            assert list(left) == [wide for wide in WIDTHS if wide >= least], (name, list(left))  # (from one width on, not on and off)
            # Nor does it go before it has to: with a line more of it, at the next smaller width, there was not the room.
            assert least in (251, 391) or left[least] < 16 + 18 + 4, (name, least, left[least])


def test_the_sentence_that_a_tile_leaves_out_is_read_out_there_and_stands_in_the_large_view(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with the_cards(browser, tmp_path) as (page, _):
        for wide in (240, 251, 300, 391):
            seen = page.evaluate(WHERE, wide + 2)
            assert wide == 391 or not (is_said(seen["Another JetKVM"]) or is_said(seen["Code again"])), wide
            for name, (state, code, text, _) in CARDS.items():
                heading = page.evaluate("([state, code]) => WORDS.code_states[code] || WORDS.states[state]", [state, code])
                heard = " ".join(tile(page, name).locator(".veil").aria_snapshot().split())
                assert heading in heard and text in heard, (wide, name, heard)
        for size in ({"width": 1100, "height": 700}, {"width": 375, "height": 700}):  # (a phone's, too)
            page.set_viewport_size(size)  # type: ignore[arg-type]
            for name in ("Another JetKVM", "Code again"):
                tile(page, name).focus()
                page.keyboard.press("Enter")
                sentence = page.locator("#focus-veil > span:not(.veil-icon)")
                expect(sentence).to_have_text(CARDS[name][2])
                box, screen = sentence.bounding_box(), page.locator("#focus-screen").bounding_box()
                assert box and screen and box["height"] > 30, (size, name, box)
                assert screen["y"] < box["y"] and box["y"] + box["height"] < screen["y"] + screen["height"], (size, name, box, screen)
                page.keyboard.press("Escape")
                expect(page.locator("#focus")).to_be_hidden()


def test_what_a_tile_leaves_out_goes_with_what_it_says_now(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with the_cards(browser, tmp_path) as (page, said):
        # As somebody has it: four columns in a small window, and the page just opened.
        page.set_viewport_size({"width": 1100, "height": 700})
        page.locator("#view-toggle").click()
        page.locator("#cols").select_option("4")
        page.reload()
        shown = tile(page, "Another JetKVM")
        expect(shown.locator(".veil button")).to_have_text("Update login")
        seen = page.evaluate(WHERE, None)["Another JetKVM"]
        assert 250 < seen["width"] < 280 and not is_said(seen) and not wrong_with("Another JetKVM", seen, True), seen
        # Its size stays, and what is said of it changes: to less, and back again.
        for text in ("Short.", ANOTHER):
            said["Another JetKVM"]["error"]["message"] = text
            page.evaluate("lookNow()")  # (what the page does by itself every few seconds)
            expect(shown.locator(".veil > span:not(.veil-icon)")).to_have_text(text)
            assert is_said(page.evaluate(WHERE, None)["Another JetKVM"]) is (text == "Short."), text
