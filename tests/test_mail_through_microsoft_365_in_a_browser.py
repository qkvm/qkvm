"""Settings > Alerts in a browser: a destination of Microsoft 365 (m365.py) added in a box like the others', tried, edited,
and the end of its client secret shown in time. Needs Playwright, as tests/test_in_a_browser.py does."""

from __future__ import annotations

import datetime
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, expect

from qkvm import alerts
from tests.fake_m365 import CLIENT, GCC_HIGH_GRAPH, GRAPH, MAILBOX, SECRET, TENANT, FakeM365
from tests.test_alert_destinations_in_a_browser import add_box, where
from tests.test_in_a_browser import a_wall, browser, looking, settings, sign_in, told, top  # noqa: F401  (fixtures, by name)

KIND = "Email (Microsoft 365)"


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alerts, "CHECK_EVERY", 0.1)


@pytest.fixture
def microsoft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeM365]:
    fake = FakeM365(tmp_path / "microsoft", monkeypatch)
    yield fake
    fake.close()


def day(ahead: int) -> str:
    return (datetime.date.today() + datetime.timedelta(days=ahead)).isoformat()


def test_it_is_added_in_a_box_like_the_others_tried_and_edited(tmp_path: Path, browser: Browser, microsoft: FakeM365) -> None:  # noqa: F811
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        pane = settings(page, "alerts")
        box = add_box(page, pane, "Slack")
        size = where(box)
        expect(box.get_by_label(re.compile("^May be a private address"))).to_have_count(1)
        box.get_by_role("button", name="Cancel").click()
        box = add_box(page, pane, KIND)
        assert where(box) == size
        expect(box.get_by_label(re.compile("^Minimal content"))).to_have_count(1)
        expect(box.get_by_label(re.compile("^May be a private address"))).to_have_count(0)  # (its hosts are Microsoft's: there is no such switch)
        box.get_by_role("textbox", name=re.compile("^Name")).fill("Ops mail")
        box.get_by_role("textbox", name=re.compile("^Tenant")).fill(TENANT)
        box.get_by_role("textbox", name=re.compile("^Application ID")).fill(CLIENT)
        box.get_by_label(re.compile("^The secret ends")).fill(day(200))
        box.get_by_role("textbox", name=re.compile("^Mailbox")).fill(MAILBOX)
        box.get_by_role("textbox", name=re.compile("^To ")).fill("ops@example.com, oncall@example.com")
        # What Entra shows beside the value: its ID. Said in the box, which stays open.
        secret = box.get_by_role("textbox", name=re.compile("^Client secret"))
        secret.fill("12345678-aaaa-2222-bbbb-3333cccc4444")
        box.get_by_role("button", name="Add", exact=True).click()
        expect(box.locator("p.error")).to_contain_text("That is the ID of the client secret")
        assert where(box) == size
        secret.fill(SECRET)
        box.get_by_role("button", name="Add", exact=True).click()
        told(page, "Destination added")
        row = pane.locator("tr", has_text="Ops mail")
        expect(row).to_contain_text(GRAPH)
        expect(row).not_to_contain_text("secret")  # (its end is far)
        row.get_by_role("button", name="Send test").click()
        told(page, "Test alert delivered (HTTP 202 Accepted)")
        assert [each["emailAddress"]["address"] for each in microsoft.mails[0]["message"]["toRecipients"]] == ["ops@example.com", "oncall@example.com"]
        assert SECRET not in page.content()
        # Edited: the saved secret is kept, and asked for again where the application or its cloud is another.
        row.get_by_role("button", name="Edit").click()
        box = top(page)
        secret = box.get_by_role("textbox", name=re.compile("^Client secret"))
        expect(secret).to_have_value("")
        expect(secret).to_have_attribute("placeholder", "Saved. Enter another to replace it.")
        expect(box.get_by_label(re.compile("^The secret ends"))).to_have_value(day(200))
        client = box.get_by_role("textbox", name=re.compile("^Application ID"))
        client.fill("99999999-aaaa-2222-bbbb-3333cccc4444")
        assert secret.evaluate("el => el.required") is True
        expect(secret).to_have_attribute("placeholder", "Type it again: it is reached elsewhere now")
        client.fill(CLIENT.upper())  # (the same one)
        assert secret.evaluate("el => el.required") is False
        cloud = box.get_by_label(re.compile("^Microsoft's cloud"))
        cloud.select_option("gcc_high")
        assert secret.evaluate("el => el.required") is True
        secret.fill(SECRET)
        box.get_by_role("button", name="Save", exact=True).click()
        told(page, "Destination saved")
        expect(pane.locator("tr", has_text="Ops mail")).to_contain_text(GCC_HIGH_GRAPH)
        [saved] = admin.get("/api/v1/alerts/destinations").json()["destinations"]
        assert saved["config"] == {
            "cloud": "gcc_high", "tenant": TENANT, "client_id": CLIENT, "secret_expires": day(200), "sender": MAILBOX, "to": ["ops@example.com", "oncall@example.com"],
        }  # fmt: skip


def test_the_list_says_when_a_client_secret_ends(tmp_path: Path, browser: Browser, microsoft: FakeM365) -> None:  # noqa: F811
    said = {"kind": "m365", "tenant": TENANT, "client_id": CLIENT, "client_secret": SECRET, "sender": MAILBOX, "to": ["ops@example.com"]}
    with a_wall(tmp_path) as (live, admin), looking(browser, live) as page:
        for days in (31, 30, 1, 0, -1):
            assert admin.post("/api/v1/alerts/destinations", json={**said, "name": f"Ends {days}", "secret_expires": day(days)}).status_code == 201
        sign_in(page, live)
        pane = settings(page, "alerts")
        rows = pane.locator("tr[data-destination]")
        expect(rows).to_have_count(5)
        expect(rows.nth(0)).not_to_contain_text("client secret")
        expect(rows.nth(1)).to_contain_text(f"Its client secret ends in 30 days ({day(30)})")
        expect(rows.nth(2)).to_contain_text(f"Its client secret ends in 1 day ({day(1)})")
        expect(rows.nth(3)).to_contain_text(f"Its client secret ends today ({day(0)})")
        expect(rows.nth(4)).to_contain_text(f"Its client secret ended on {day(-1)}: enter a new one")
