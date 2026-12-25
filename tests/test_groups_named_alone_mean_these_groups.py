"""Groups named by a script that says nothing of single KVMs are what it is limited to.

`devices` left out says every KVM, and made the groups count for nothing: a token, an account and an alert destination asked
for with `groups` alone were for every KVM, with nothing said (0.2.0 to 0.4.2; found while 0.5.0 was made ready).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.fake_kvm import FakeKvm
from tests.test_users import OTHER, browser
from tests.test_wall import add, wall


@pytest.fixture
def two_kvms() -> Iterator[tuple[FakeKvm, FakeKvm]]:
    lab, office = FakeKvm().start(), FakeKvm().start()
    yield lab, office
    lab.stop()
    office.stop()


def seen_by(admin: TestClient, asked: dict[str, Any]) -> tuple[TestClient, dict[str, Any]]:
    """Whoever carries a token asked for so, and what the wall says that it keeps of it."""
    made = admin.post("/api/v1/tokens", json={"name": "a script", "role": "operator", **asked})
    assert made.status_code == 201, made.text
    robot = TestClient(admin.app, headers={"Authorization": f"Bearer {made.json()['token']}"}, client=("192.0.2.50", 51020))
    robot.portal = admin.portal
    return robot, made.json()["record"]


def names(client: TestClient) -> list[str]:
    return sorted(each["name"] for each in client.get("/api/v1/wall").json()["devices"])


def test_a_token_for_a_group_is_not_one_for_every_kvm(tmp_path: Path, two_kvms: tuple[FakeKvm, FakeKvm]) -> None:
    lab, office = two_kvms
    with wall(tmp_path) as admin:
        add(admin, lab.url, name="Lab 1", group="Lab")
        front = add(admin, office.url, name="Front desk")
        robot, kept = seen_by(admin, {"groups": ["lab"]})
        assert (kept["devices"], kept["groups"]) == ([], ["lab"]) and names(robot) == ["Lab 1"]
        assert robot.post(f"/api/v1/devices/{front}/actions", json={"action": "reboot"}).status_code == 404

        # What says every KVM still does: nothing named, no group that is one, and null, as the page's own box sends it.
        for every in ({}, {"groups": []}, {"groups": [" "]}, {"devices": None, "groups": ["Lab"]}):
            robot, kept = seen_by(admin, every)
            assert kept["devices"] is None and names(robot) == ["Front desk", "Lab 1"], every
        robot, kept = seen_by(admin, {"devices": [front]})
        assert names(robot) == ["Front desk"]


def test_an_account_for_a_group_is_not_one_for_every_kvm(tmp_path: Path, two_kvms: tuple[FakeKvm, FakeKvm]) -> None:
    lab, office = two_kvms
    with wall(tmp_path) as admin:
        add(admin, lab.url, name="Lab 1", group="Lab")
        add(admin, office.url, name="Front desk")
        said = {"name": "olga", "role": "operator", "password": OTHER, "groups": ["Lab"]}
        olga = admin.post("/api/v1/users", json=said).json()["user"]["id"]
        assert names(browser(admin, "olga")) == ["Lab 1"]
        # An edit that names the groups alone does not lift the limit either; an admin has none, whatever is named.
        assert admin.put(f"/api/v1/users/{olga}", json={"name": "olga", "role": "viewer", "groups": ["Lab"]}).status_code == 200
        assert names(browser(admin, "olga", port=50002)) == ["Lab 1"]
        assert admin.put(f"/api/v1/users/{olga}", json={"name": "olga", "role": "admin", "groups": ["Lab"]}).status_code == 200
        assert names(browser(admin, "olga", port=50003)) == ["Front desk", "Lab 1"]


def test_a_destination_for_a_group_is_not_told_of_every_kvm(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        to = {"kind": "slack", "url": "https://hooks.slack.com/services/T000/B000/abcdefgh"}
        for asked, devices, groups in (({"groups": ["Lab"]}, [], ["Lab"]), ({}, None, []), ({"devices": None, "groups": []}, None, [])):
            made = admin.post("/api/v1/alerts/destinations", json={**to, **asked})
            assert made.status_code == 201, made.text
            kept = made.json()["destination"]
            assert (kept["devices"], kept["groups"]) == (devices, groups), asked
