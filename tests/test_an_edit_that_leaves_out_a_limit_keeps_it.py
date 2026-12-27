"""An edit that says nothing of a limit does not lift it.

`devices` and `groups` left out of an edit said "every KVM", as they do of a new one: an account that was limited to a KVM or
two was one for all of them once a script had given it another password, and an alert destination was told of all of them once
its name was changed, with nothing said (0.2.0 and 0.4.0; found while 0.5.0 was made ready). What is left out stays as it was.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.test_groups_named_alone_mean_these_groups import names, two_kvms  # noqa: F401 (a fixture)
from tests.test_signing_in_through_an_identity_provider import idp, settings  # noqa: F401 (a fixture)
from tests.fake_kvm import FakeKvm
from tests.test_users import OTHER, browser
from tests.test_wall import add, wall

SLACK = {"kind": "slack", "url": "https://hooks.slack.com/services/T000/B000/abcdefgh"}


def account(admin: TestClient, **asked: Any) -> str:
    made = admin.post("/api/v1/users", json={"name": "olga", "role": "operator", "password": OTHER, **asked})
    assert made.status_code == 201, made.text
    return str(made.json()["user"]["id"])


def limits(admin: TestClient, user: str, **asked: Any) -> tuple[Any, Any]:
    """What an edit that says this, and what it has to, leaves the account limited to."""
    reply = admin.put(f"/api/v1/users/{user}", json={"name": "olga", "role": "operator", **asked})
    assert reply.status_code == 200, reply.text
    return reply.json()["user"]["devices"], reply.json()["user"]["groups"]


def test_an_account_stays_limited_where_an_edit_does_not_say_to_what(tmp_path: Path, two_kvms: tuple[FakeKvm, FakeKvm]) -> None:  # noqa: F811
    lab, office = two_kvms
    with wall(tmp_path) as admin:
        first = add(admin, lab.url, name="Lab 1")
        front = add(admin, office.url, name="Front desk")
        olga = account(admin, devices=[first])
        assert limits(admin, olga, password=OTHER + "!") == ([first], [])
        here = browser(admin, "olga", OTHER + "!")
        assert names(here) == ["Lab 1"]
        assert here.post(f"/api/v1/devices/{front}/actions", json={"action": "reboot"}).status_code == 404
        # Each by itself: the other stays.
        assert limits(admin, olga, groups=["Office"]) == ([first], ["Office"])
        assert limits(admin, olga, devices=[front]) == ([front], ["Office"])
        assert limits(admin, olga, role="viewer") == ([front], ["Office"])
        assert limits(admin, olga, devices=[]) == ([], ["Office"])
        assert limits(admin, olga, groups=[]) == ([], [])  # (no KVM and no group: none at all, as it was asked for)
        assert names(here) == []


def test_every_kvm_is_said_openly(tmp_path: Path, two_kvms: tuple[FakeKvm, FakeKvm]) -> None:  # noqa: F811
    with wall(tmp_path) as admin:
        first = add(admin, two_kvms[0].url, name="Lab 1")
        for asked in ({"devices": None}, {"devices": None, "groups": []}, {"devices": None, "groups": ["Lab"]}):
            olga = account(admin, devices=[first], groups=["Lab"])
            assert limits(admin, olga, **asked) == (None, []), asked
            assert limits(admin, olga) == (None, [])  # (and one for every KVM stays that)
            assert limits(admin, olga, groups=["Lab"]) == ([], ["Lab"])  # (groups named alone are meant alone, as of a new one)
            assert limits(admin, olga, role="admin") == (None, [])
            admin.delete(f"/api/v1/users/{olga}")


LIMITED = {
    "devices": [], "groups": ["Lab"], "enabled": False, "minimal": True, "events": ["offline"], "least": "error",
    "quiet_from": 1320, "quiet_to": 360, "quiet_days": ["sat", "sun"],
}  # fmt: skip


def test_a_destination_stays_limited_where_an_edit_does_not_say_to_what(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        made = admin.post("/api/v1/alerts/destinations", json={**SLACK, "name": "Ops", **LIMITED})
        assert made.status_code == 201, made.text
        where = f"/api/v1/alerts/destinations/{made.json()['destination']['id']}"

        def left(**asked: Any) -> dict[str, Any]:
            reply = admin.put(where, json={"kind": "slack", "name": "Ops", **asked})
            assert reply.status_code == 200, reply.text
            return {limit: reply.json()["destination"][limit] for limit in LIMITED}

        assert left(name="On call") == LIMITED
        for limit, other in {"enabled": True, "minimal": False, "events": ["offline", "recovered"], "least": "info", "quiet_days": [], "groups": ["Office"]}.items():
            assert left(**{limit: other}) == {**LIMITED, limit: other}, limit  # (what is said is taken, and nothing else changes)
            assert left(**{limit: LIMITED[limit]}) == LIMITED
        # Every one of them lifted, each said openly.
        everything = left(enabled=True, minimal=False, events=None, least="info", devices=None, quiet_from=-1, quiet_to=-1, quiet_days=[])
        assert (everything["devices"], everything["groups"], everything["quiet_from"], everything["enabled"]) == (None, [], -1, True)
        assert len(everything["events"]) > 2 and left() == everything
        assert left(groups=["Lab"])["devices"] == []


@pytest.mark.usefixtures("idp")
def test_the_email_domain_stays_where_the_settings_of_the_sign_in_do_not_name_one(tmp_path: Path) -> None:
    with wall(tmp_path) as admin:
        said = settings(anyone="viewer")
        del said["domain"]

        def domain(**asked: Any) -> str:
            reply = admin.put("/api/v1/oidc", json={**said, **asked})
            assert reply.status_code == 200, reply.text
            return str(reply.json()["domain"])

        assert domain() == ""  # (nothing saved yet)
        assert domain(domain="example.org") == domain(name="Our sign-in") == "example.org"
        assert domain(domain="") == domain() == ""


@pytest.mark.parametrize("danger", [True, False])
def test_a_saved_action_is_asked_about_as_before_where_an_edit_does_not_say(tmp_path: Path, danger: bool) -> None:
    with wall(tmp_path) as admin:
        body = {"name": "Close window", "kind": "keys", "keys": "AltLeft,F4"}
        assert admin.post("/api/v1/actions", json=body).json()["action"]["danger"] is False
        action = admin.post("/api/v1/actions", json={**body, "danger": danger}).json()["action"]["id"]
        assert admin.put(f"/api/v1/actions/{action}", json={**body, "name": "Close it"}).json()["action"]["danger"] is danger
        assert admin.put(f"/api/v1/actions/{action}", json={**body, "danger": not danger}).json()["action"]["danger"] is not danger
