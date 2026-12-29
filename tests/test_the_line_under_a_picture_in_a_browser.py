"""The line under a machine's picture: its name comes first, whole up to two thirds of the line, and what else is known gives way
in a fixed order where there is too little room: the address, the model, the numbers. What stays goes last (a warning, "over
plain HTTP", how old a still is). All of it is whole in the line's title.

A name was down to one letter beside a long model. The desktop app has the same rule, with the same numbers.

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

from tests.fake_kvm import fake_frame
from tests.test_in_a_browser import a_wall, browser, looking, sign_in, tile  # noqa: F401  (fixtures, by name)
from tests.test_wall import closed_port

NUMBERS = {"width": 1920, "height": 1080, "signal": True}
MODEL = "Example Computers Office Desk 7"
UNWIRED = "The KVM's board says the power light is off while the screen shows a picture."


def seen_as_a_server(kind: str, model: str, **amt: Any) -> dict[str, Any]:
    server = {"power": "On", "health": "OK", "fans": [], "temperatures": [], "unwell": [], **({"amt": amt} if amt else {})}
    return {"kind": kind, "picture": False, "video": {"signal": False}, "about": {"model": model}, "server": server, "atx": {"power": True}}


# Its name on the wall: its address, what is said of it, and its line's parts (model, numbers and the like, what stays).
MACHINES: dict[str, tuple[str, dict[str, Any], tuple[str, str, str]]] = {
    "office-pc": (
        "10.1.2.37", {**seen_as_a_server("amt", MODEL, plain=True, view="stills"), "screen": True},
        (MODEL, "", "over plain HTTP · Stills, 3 min ago"),
    ),
    "works": ("192.168.100.120", {"video": NUMBERS, "atx": {"enabled": True, "power": True}, "health": {"temp": 41.2}}, ("", "1920×1080 · Power on · 41°C", "")),  # noqa: RUF001
    "web-01": ("10.1.2.4", seen_as_a_server("redfish", "Example Systems Rack Server 1U Gen 10 Plus"), ("Example Systems Rack Server 1U Gen 10 Plus", "", "")),
    "bench": (
        "10.1.2.5", {"video": NUMBERS, "atx": {"enabled": True, "power": False, "note": {"message": UNWIRED}}, "usb": {"keyboard": False}, "health": {"temp": 38}},
        ("", "1920×1080 · 38°C", "Power unknown · USB not connected"),  # noqa: RUF001
    ),
    "installer": (
        "10.1.2.6", {"video": NUMBERS, "media": {"drive": "cd", "name": "example-linux-13.2-amd64-netinst.iso"}},
        ("", "1920×1080 · CD: example-linux-13.2-amd64-netinst.iso", ""),  # noqa: RUF001
    ),
    "the backup server in the basement, behind the boiler, left": ("10.1.2.7", {"video": NUMBERS, "health": {"temp": 52}}, ("", "1920×1080 · 52°C", "")),  # noqa: RUF001
    "the other backup server, in the attic, over the plain port": (
        "10.1.2.8", seen_as_a_server("amt", MODEL, plain=True, view="health"), (MODEL, "", "over plain HTTP · Health only"),
    ),
    "10.1.2.9": ("10.1.2.9", {"video": NUMBERS}, ("", "1920×1080", "")),  # (called by its address, which is not said twice)  # noqa: RUF001
}  # fmt: skip
TWICE = "works"  # this one is on the wall at another address too, and has the button that says so


@contextmanager
def the_wall(browser: Browser, data: Path) -> Iterator[tuple[Page, dict[str, dict[str, Any]]]]:  # noqa: F811
    """A wall with these machines, and a page that looks at it. (There is one, and nobody at its address: the others, what is
    said of them and their pictures are put in on their way to the page. What is said can be changed: it is yielded too.)"""
    with a_wall(data) as (live, admin), looking(browser, live, viewport={"width": 2100, "height": 1200}) as page:
        added = admin.post("/api/v1/devices", json={"url": f"http://127.0.0.1:{closed_port()}", "password": "x", "kind": "kvmd", "force": True})
        assert added.status_code == 201, added.text
        wall = admin.get("/api/v1/wall").json()
        only = wall["devices"][0]
        wall["devices"], said = [], {}
        for number, (name, (host, status, _)) in enumerate(MACHINES.items()):
            said[name] = {"state": "online", "target": only["target"], **status}
            wall["devices"].append(only | {
                "id": f"m-{number}", "name": name, "host": host, "kind": status.get("kind", "kvmd"), "picture": status.get("picture", True),
                "amt_view": (status.get("server") or {}).get("amt", {}).get("view", "stills"),
                "same_as": [{"id": "elsewhere", "name": "works, over the VPN", "host": "100.64.0.9"}] if name == TWICE else [],
            })  # fmt: skip
        names = {device["id"]: device["name"] for device in wall["devices"]}
        picture = fake_frame(320, 180, (30, 60, 90), 0)

        def snapshot(route: Any) -> None:
            still = names[urlsplit(route.request.url).path.split("/")[-2]] == "office-pc"
            route.fulfill(body=picture, content_type="image/png", headers={"X-KVM-Signal": "1", **({"X-KVM-Still": "1", "X-KVM-Age": "180"} if still else {})})

        page.route("**/api/v1/wall", lambda route: route.fulfill(json=wall))
        page.route("**/api/v1/status", lambda route: route.fulfill(json={device_id: said[name] for device_id, name in names.items()}))
        page.route("**/snapshot?*", snapshot)
        sign_in(page, live)
        for name, (_, _, parts) in MACHINES.items():
            expect(tile(page, name).locator(".meta")).to_have_text(" · ".join(part for part in parts if part))
        yield page, said


# The line of every tile, its columns being so wide (null: as they are): how wide each part of it is shown (0 where it is not), and
# how wide it would be whole. `line`: what there is beside the dot. Looked at once the page has laid itself out and drawn that.
LINES = """async wide => {
  const wall = document.querySelector('#wall');
  if (wide) Object.assign(wall.style, { gridTemplateColumns: `repeat(4, ${wide}px)`, justifyContent: 'start' });
  await Promise.all([...wall.children].flatMap(tile => tile.getAnimations()).map(entrance => entrance.finished.catch(() => {})));
  for (let drawn = 0; drawn < 2; drawn++) await new Promise(requestAnimationFrame);
  const seen = {};
  for (const tile of wall.querySelectorAll('article.tile')) {
    const footer = tile.querySelector('footer');
    const inside = footer.getBoundingClientRect();
    const twin = footer.querySelector('.twin');
    const one = { tile: tile.getBoundingClientRect().width, line: inside.width - 20 - 16, twin: twin ? twin.getBoundingClientRect().width + 8 : 0,
      shown: {}, whole: {}, left: {}, over: 0 };
    for (const [part, at] of [['name', '.name'], ['host', '.host > span'], ['model', '.model > span'], ['known', '.known > span'], ['stays', '.stays > span']]) {
      const element = footer.querySelector(at);
      if (!element) continue;
      const box = element.getBoundingClientRect();
      const there = part === 'name' || box.top < element.parentElement.getBoundingClientRect().bottom - 1;  // (else on the line under it, unseen)
      one.whole[part] = element.scrollWidth;
      one.shown[part] = there ? box.width : 0;
      if (there) one.left[part] = box.left - inside.left;
      if (there) one.over = Math.max(one.over, box.right - (inside.right - 10));
    }
    seen[tile.querySelector('.name').textContent] = one;
  }
  return seen;
}"""


def by_the_rule(one: dict[str, Any]) -> dict[str, float]:
    """How wide each part of a line is to be shown: the rule in numbers, as both apps have it."""
    whole, line = one["whole"], one["line"]
    shown = {"name": min(whole["name"], line * 2 / 3)}
    room = line - one["twin"] - 8 - 6 - shown["name"]  # (8 px between two parts, and 6 more before what stands at the right)
    for part, least in (("stays", 0), ("known", 36), ("model", 36), ("host", 8 + 36)):  # (the address with the 8 px before it)
        if part in whole:
            fits = min(whole[part], max(0.0, room))
            room -= fits
            shown[part] = fits if fits == whole[part] or fits >= least else 0.0
    shown["name"] = min(whole["name"], shown["name"] + max(0.0, room))
    return shown


def wrong_with(name: str, one: dict[str, Any]) -> list[str]:
    shown, whole, due = one["shown"], one["whole"], by_the_rule(one)
    found = [f"{part} {shown[part]:.1f} of {whole[part]} px, and not {due[part]:.1f}" for part in due if abs(shown[part] - due[part]) > 2]
    if whole["name"] <= one["line"] * 2 / 3 and shown["name"] < whole["name"] - 1:
        found.append("the name is cut")
    for first, later in (("host", "model"), ("model", "known"), ("known", "stays")):  # (nothing gives way before what goes sooner is gone)
        if shown.get(first) and later in shown and shown[later] < whole[later] - 1:
            found.append(f"{later} is cut while {first} is there")
    if one["over"] > 1:
        found.append(f"{one['over']:.1f} px out at the side")
    order = [one["left"][part] for part in ("name", "host", "model", "known", "stays") if part in one["left"]]
    if order != sorted(order):
        found.append(f"out of order: {one['left']}")
    return found


def test_the_name_comes_first_at_every_width(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with the_wall(browser, tmp_path) as (page, _):
        wrong = []
        for wide in (250, 320, 480, 240, 280, 366, 400, 440):
            seen = page.evaluate(LINES, wide)
            assert set(seen) == set(MACHINES)
            for name, one in seen.items():
                assert abs(one["tile"] - wide) < 1 and set(one["whole"]) == {"name", *(["host"] if MACHINES[name][0] != name else []), *(
                    kind for kind, words in zip(("model", "known", "stays"), MACHINES[name][2], strict=True) if words)}, (wide, name, one)
                wrong += [f"{wide}: {name}: {what}" for what in wrong_with(name, one)]
            for name in ("office-pc", "works", "web-01", "bench", "installer"):
                assert seen[name]["shown"]["name"] >= seen[name]["whole"]["name"] - 1, (wide, name, seen[name])
        assert not wrong, "\n".join(wrong)
        # And what goes first where, as somebody sees it. (Widths at which any font is far from the edge.)
        narrow, wider = page.evaluate(LINES, 250), page.evaluate(LINES, 480)
        assert narrow["office-pc"]["shown"]["host"] == narrow["office-pc"]["shown"]["model"] == 0 < narrow["office-pc"]["shown"]["stays"]
        assert narrow["web-01"]["shown"]["host"] == 0 < narrow["web-01"]["shown"]["model"]
        assert wider["office-pc"]["shown"]["stays"] >= wider["office-pc"]["whole"]["stays"] - 1
        assert wider["works"]["shown"]["host"] > 44


@pytest.mark.parametrize("size", [{"width": 1920, "height": 1080}, {"width": 390, "height": 844}], ids=["a screen", "a phone"])
def test_the_line_as_the_page_lays_the_wall_out_itself(tmp_path: Path, browser: Browser, size: dict[str, int]) -> None:  # noqa: F811
    with the_wall(browser, tmp_path) as (page, _):
        page.set_viewport_size(size)  # type: ignore[arg-type]
        seen = page.evaluate(LINES, None)
        wrong = [f"{name} ({one['tile']:.0f} px): {what}" for name, one in seen.items() for what in wrong_with(name, one)]
        assert not wrong, "\n".join(wrong)


def test_what_is_cut_is_whole_in_the_lines_title(tmp_path: Path, browser: Browser) -> None:  # noqa: F811
    with the_wall(browser, tmp_path) as (page, said):
        for name, (host, status, parts) in MACHINES.items():
            why = [UNWIRED] if "note" in (status.get("atx") or {}) else []
            lines = [name, *([host] if host != name else []), " · ".join(part for part in parts if part), *why]
            expect(tile(page, name).locator("footer")).to_have_attribute("title", "\n".join(lines))
        # It goes with what is said now; and why the power is not known is still said over the words themselves.
        expect(tile(page, "bench").locator(".meta")).to_have_attribute("title", UNWIRED)
        said["bench"] |= {"atx": {"enabled": True, "power": True}, "usb": {"keyboard": True}}
        page.evaluate("lookNow()")
        expect(tile(page, "bench").locator("footer")).to_have_attribute("title", "bench\n10.1.2.5\n1920×1080 · Power on · 38°C")  # noqa: RUF001
        expect(tile(page, "bench").locator(".meta")).not_to_have_attribute("title", UNWIRED)
