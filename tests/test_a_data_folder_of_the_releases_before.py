"""The data folders of the releases before this one, opened by this version: nothing in them is lost, and it all works.

tests/fixtures/data-<release>.tar was made by tools/make_a_data_folder.py with that release, run as a person runs it,
through its own API; its made.json says what each account, machine and destination was given. (0.3.2's folder, and what only
it needs, has a test of its own: test_a_data_folder_of_0_3_2.py.)

This version opens each: the accounts sign in as they did and see what they saw, the tokens work, every kind of machine is
reached with the password saved for it, every secret opens as what was typed, the activity log is intact and nobody has
to guess where it began, the history goes back to before the update, and the settings are what they were. After the first
save by this version every value the release wrote is still in the settings file, unchanged. The export of the release
imports, and its backup is brought back with its recovery kit, by this version.

Nothing here leaves this computer: what is sent to an alert destination is taken where it leaves (egress.post), the
browser's push service is a stand-in, the devices are moved to where today's stand-ins are, as in 0.3.2's test, and a name
that is not this computer's is looked up nowhere (nothing_leaves).
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from qkvm import cli, oidc, server, totp
from qkvm.store import sealed_for
from tests import fake_amt, fake_jetkvm, fake_kvm, fake_proxmox, fake_push, fake_redfish, fake_vnc
from tests.settings_file import settings_text, write_settings_text
from tests.test_a_data_folder_of_0_3_2 import TEST_ALERT, all_online, fast, sent, sign_in, unpacked
from tests.test_wall import snap, wait_until, wall

__all__ = ["fast", "sent"]  # (the fixtures of 0.3.2's test: no real GitHub, and what is sent taken where it leaves)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
RELEASES = ("0.4.2", "0.5.0")
# Each folder holds a storage key, made up for this test alone: it is kept in the maintainers' repository and not
# published (no key goes out). tools/make_a_data_folder.py makes one anew from the release.
here = [pytest.param(each, marks=pytest.mark.skipif(not (FIXTURES / f"data-{each}.tar").exists(), reason=f"tests/fixtures/data-{each}.tar is not here: make it with tools/make_a_data_folder.py")) for each in RELEASES]


@pytest.fixture(autouse=True)
def nothing_leaves(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """No name but this computer's own is looked up: the folder knows alert destinations at public services."""
    real, asked, own = socket.getaddrinfo, [], {None, "", "localhost", socket.gethostname().lower()}

    def getaddrinfo(host: Any, *args: Any, **more: Any) -> Any:
        name = host.decode() if isinstance(host, bytes) else host
        try:
            ours = name is None or name.lower() in own or not ipaddress.ip_address(name).is_global
        except ValueError:
            ours = False
        if not ours:
            asked.append(name)
            raise socket.gaierror(socket.EAI_NONAME, "not in a test")
        return real(host, *args, **more)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    yield
    assert asked == [], "it would have gone out to these"


@pytest.fixture(autouse=True)
def no_backup_by_the_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The folders were backed up by the clock last on the day they were made: every day after it, the next one is due as the
    wall starts, and one open for half a minute on a slow computer made it (and wrote so in the settings that are compared)."""
    monkeypatch.setattr(server, "BACKUP_LOOK", 3600.0)


@pytest.fixture
def service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[fake_push.FakePush]:
    push = fake_push.FakePush(tmp_path / "push")
    push.put_in_place(monkeypatch)
    yield push
    push.close()


class Addresses(dict[str, str]):
    """Each stand-in's address, by the machine's name; and the stand-ins themselves."""

    machines: dict[str, Any]


@contextmanager
def stand_ins(made: dict[str, Any], where: Path) -> Iterator[Addresses]:
    """Today's stand-ins for the machines of the folder, each on a port that is free, with the password, the certificate and
    the numbers the release knew it by."""
    started: list[Any] = []
    addresses = Addresses()
    addresses.machines = {}
    try:
        for device in made["devices"]:
            tls, password = where / "devices" / device["tls"] if "tls" in device else None, device["password"]
            if device["kind"] == "kvmd":
                one: Any = fake_kvm.FakeKvm(fake_kvm.FakeState(password=password), tls_dir=tls)
            elif device["kind"] == "jetkvm":
                one = fake_jetkvm.FakeJetKvm(fake_jetkvm.JetState(password=password, device_id=device["device_id"]))
            elif device["kind"] == "redfish":
                one = fake_redfish.FakeBmc(fake_redfish.BmcState(username=device["username"], password=password, uuid=device["uuid"], root_uuid=device["root_uuid"]), tls_dir=tls)
            elif device["kind"] == "vnc":
                one = fake_vnc.FakeVnc(fake_vnc.VncState(password=password))
            elif device["kind"] == "amt":
                one = fake_amt.FakeAmt(fake_amt.AmtState(username=device["username"], password=password))
            else:
                assert device["kind"] == "proxmox"
                guest = fake_proxmox.Guest(device["vmid"], "guest", uuid=device["uuid"])
                one = fake_proxmox.FakeProxmox(fake_proxmox.PveState(token_id=device["username"], secret=password, guests={device["vmid"]: guest}), tls_dir=tls)
            started.append(one.start())
            addresses.machines[device["name"]] = one
            addresses[device["name"]] = one.guest_url(device["vmid"]) if device["kind"] == "proxmox" else one.url
        yield addresses
    finally:
        for one in started:
            one.stop()


def moved(data: Path, addresses: dict[str, str]) -> dict[str, Any]:
    """Each machine of the wall in `data` at the address its stand-in has now, in its settings (and their second copy where
    there is one); nothing else of them changes. The settings, as this version finds them."""
    settings: dict[str, Any] = {}
    for name in ("qkvm.bak", "qkvm.json"):
        if name == "qkvm.bak" and not (data / name).exists():
            continue
        settings = json.loads(settings_text(data / name))
        for device in settings["devices"]:
            device["url"] = addresses[device["name"]]
        write_settings_text(data / name, json.dumps(settings))
    return settings


def changed(before: Any, after: Any, at: str = "") -> list[str]:
    """Where a value of `before` is gone from `after`, or another. (What `after` has besides is this version's own.)"""
    if isinstance(before, dict) and isinstance(after, dict):
        return [each for key, value in before.items() for each in (changed(value, after[key], f"{at}/{key}") if key in after else [f"{at}/{key} is gone"])]
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        return [each for n, pair in enumerate(zip(before, after, strict=True)) for each in changed(*pair, f"{at}/{n}")]
    return [] if before == after and type(before) is type(after) else [f"{at} is another"]


def reached(client: TestClient, ids: list[str]) -> None:
    """Every machine online, with its picture where it has one asked for, as the open wall asks (a JetKVM is connected to then)."""

    def looked() -> bool:
        for device in ids:
            client.get(snap(device), params={"w": 480})
        return all_online(client, ids)

    wait_until(looked, f"not every machine came online: {client.get('/api/v1/status').json()}", timeout=90)


def secrets_open(client: TestClient, made: dict[str, Any]) -> None:
    """Every secret the release saved opens as what was typed, or shown, then."""
    core: Any = client.core  # type: ignore[attr-defined]
    store, read = core.store, core.vault.read
    by_name = {device.name: device for device in store.devices}
    for device in made["devices"]:
        assert read(by_name[device["name"]].secret, by_name[device["name"]].id) == device["password"], device["name"]
    [text] = [action for action in store.actions if action.kind == "text"]
    assert read(text.secret, f"action:{text.id}") == next(action["text"] for action in made["actions"] if action["kind"] == "text")
    for wanted, record in zip(made["destinations"], store.destinations, strict=True):
        assert json.loads(read(record.secret, sealed_for(record.id))) == wanted["secrets"], wanted["kind"]
    [push] = store.pushes
    subscribed = json.loads(read(push.secret, f"push:{push.id}"))
    assert subscribed == {"endpoint": made["browser"]["endpoint"], **made["browser"]["keys"]}
    assert read(store.oidc.secret, oidc.SEALED_FOR) == made["provider"]["client_secret"]
    [otto] = [user for user in store.users if user.name == "otto"]
    assert read(otto.totp, f"totp:{otto.id}").replace(" ", "") == made["totp_secret"]


@pytest.mark.parametrize("release", here)
def test_this_version_opens_the_data_folder_and_nothing_in_it_is_lost(release: str, tmp_path: Path, sent: list[dict[str, Any]], service: fake_push.FakePush) -> None:
    made = unpacked(tmp_path, FIXTURES / f"data-{release}.tar", release)
    data, ids = tmp_path / "data", made["ids"]
    lines = [json.loads(line) for line in (data / "audit.log").read_text(encoding="utf-8").splitlines()]
    with stand_ins(made, tmp_path) as addresses:
        before = moved(data, addresses)
        with wall(data, sign_in=False) as client:
            assert client.get("/api/v1/session").json()["initialized"] is True
            # The tokens the release gave out, before anybody signs in: each sees what it saw.
            def seen(**headers: str) -> set[str]:
                reply = client.get("/api/v1/wall", headers=headers)
                assert reply.status_code == 200, reply.text
                return {device["name"] for device in reply.json()["devices"]}

            everything, lab = set(ids), {"Rack KVM", "Comet"}
            assert seen(Authorization=f"Bearer {made['tokens']['reads']}") == everything
            assert seen(Authorization=f"Bearer {made['tokens']['acts']}") == {"Server", *lab}
            assert client.get("/metrics", headers={"Authorization": f"Bearer {made['tokens']['metrics']}"}).status_code == 200
            assert client.get("/metrics", headers={"Authorization": f"Bearer {made['tokens']['reads']}"}).status_code == 401
            assert client.post("/api/v1/display", json={"key": made["tokens"]["screen"]}).status_code == 200
            assert seen() == everything
            client.cookies.clear()
            # The admin, with the password of then.
            assert sign_in(client, "ada", "a wrong one").status_code == 401
            assert sign_in(client, "ada", made["accounts"]["ada"]["password"]).status_code == 200
            listed = client.get("/api/v1/wall").json()["devices"]
            assert [device["id"] for device in listed] == made["order"]
            for device in made["devices"]:
                [shown] = [each for each in listed if each["name"] == device["name"]]
                assert (shown["id"], shown["kind"], shown["group"], shown["username"], shown["has_password"]) == (ids[device["name"]], device["kind"], device["group"], device["username"], True), shown
                assert (shown["alerts"], shown["fingerbot_strength"]) == (device.get("alerts", True), device.get("fingerbot_strength", "firm")), shown
                assert (shown["no_signal_minutes"], shown["unchanged_minutes"]) == (device.get("no_signal_minutes", 0), device.get("unchanged_minutes", 0)), shown
                if device["kind"] == "amt":
                    assert (shown["amt_view"], shown["open_in"]) == ("health", made["open_in"]), shown
            secrets_open(client, made)
            reached(client, list(ids.values()))
            assert [(action["name"], action["kind"], action["danger"]) for action in client.get("/api/v1/actions").json()["actions"]] == [(action["name"], action["kind"], action.get("danger", False)) for action in made["actions"]]
            # Every destination, as it was; and the alerts paused as they were (the pause taken back, one is sent, with its token).
            assert {key: value for key, value in client.get("/api/v1/alerts").json().items() if key in ("enabled", "no_signal", "link")} == {"enabled": True, "no_signal": False, "link": made["link"]}
            places = client.get("/api/v1/alerts/destinations").json()["destinations"]
            for wanted, place in zip(made["destinations"], places, strict=True):
                assert (place["id"], place["kind"], place["known"], place["enabled"], place["last_error"]) == (wanted["id"], wanted["kind"], True, wanted["enabled"], None), place
                assert {field: place[field] for field in wanted["said"]} == wanted["said"], place
            [ntfy] = [place for place in made["destinations"] if place["kind"] == "ntfy"]
            assert client.post("/api/v1/alerts/pause", json={"minutes": 0}).status_code == 200
            client.post(f"/api/v1/alerts/destinations/{ntfy['id']}/test")
            [test] = [each for each in sent if each["headers"].get("Title") == TEST_ALERT]
            assert test["url"] == ntfy["secrets"]["url"] and test["headers"]["Authorization"] == f"Bearer {ntfy['secrets']['token']}"
            [browser] = client.get("/api/v1/push").json()["browsers"]
            assert browser["name"] == made["browser"]["name"] and client.get("/api/v1/push").json()["key"] == made["browser"]["key"]
            # The settings.
            settings = client.get("/api/v1/settings").json()
            assert (settings["interval"], client.get("/api/v1/settings/media").json()["folder"], client.get("/api/v1/update").json()["auto_check"]) == (made["interval"], made["images"], False)
            backups = client.get("/api/v1/backups").json()
            assert (backups["enabled"], backups["folder"], backups["keep"], backups["history"]) == (True, made["backup"]["folder"], 5, True), backups
            provider = client.get("/api/v1/oidc").json()
            assert {field: provider[field] for field in ("enabled", "name", "issuer", "client_id", "roles")} == {field: made["provider"][field] for field in ("enabled", "name", "issuer", "client_id", "roles")}
            # The activity log: every line of the release there, in the one chain with this version's own, which is intact.
            events = [entry["event"] for entry in client.get("/api/v1/audit", params={"limit": 500}).json()["entries"]]
            assert all(line["event"] in events for line in lines) and len(events) >= len(lines)
            checked = client.post("/api/v1/audit/check").json()["result"]
            assert (checked["intact"], checked["unproved"], checked["before"]) == (True, 0, 0), checked
            # The history: each machine seen from before this version started.
            for name, device in ids.items():
                summary = client.get(f"/api/v1/devices/{device}/history", params={"what": "summary", "since": made["made"] - 3600}).json()
                assert summary["first_seen"] is not None and summary["first_seen"] <= made["made"], (name, summary)
            # The accounts.
            users = {user["name"]: user for user in client.get("/api/v1/users").json()["users"]}
            assert {name: (user["role"], user["suspended"], user["totp"]) for name, user in users.items()} == {
                name: (account["role"], account.get("suspended", False), name == "otto") for name, account in made["accounts"].items()
            }  # fmt: skip
            assert (users["vera"]["devices"], users["vera"]["groups"]) == ([ids["Rack KVM"]], ["office"])
            assert client.post("/api/v1/logout", json={"scope": "this"}).status_code == 200
            assert sign_in(client, "sam", made["accounts"]["sam"]["password"]).json()["code"] == "suspended"
            assert sign_in(client, "vera", made["accounts"]["vera"]["password"]).status_code == 200
            assert seen() == {"Rack KVM", "Desk KVM", "Office PC"}
            assert client.post("/api/v1/logout", json={"scope": "this"}).status_code == 200
            otto = made["accounts"]["otto"]["password"]
            assert sign_in(client, "otto", otto).json()["code"] == "code_required"
            assert sign_in(client, "otto", otto, totp.code_at(made["totp_secret"], int(time.time() // 30))).status_code == 200
            assert client.post("/api/v1/logout", json={"scope": "this"}).status_code == 200
            assert sign_in(client, "otto", otto, made["one_time_codes"][0]).status_code == 200
            assert sign_in(client, "otto", otto, made["one_time_codes"][0]).status_code == 401, "a code that works once worked twice"
    # What the release wrote is all there after this version saved it. What was used above is another, and nothing else: the
    # pause taken back, the tokens' last use, how far the activity log has come, and otto's code.
    after = json.loads(settings_text(data / "qkvm.json"))
    lost = [each for each in changed(before, after) if not each.startswith(("/alerts/paused_until ", "/activity_position/", "/users/")) and not (each.startswith("/tokens/") and "/used " in each)]
    assert lost == [], lost
    for one, two in zip(before["users"], after["users"], strict=True):
        assert [each for each in changed(one, two) if not (one["name"] == "otto" and each.startswith(("/totp_codes", "/totp_step")))] == [], one["name"]
    # Started once more on what this version saved, it does with the secrets what they are for: the saved text is typed, the
    # browser is told, a backup is made with the key of then (whose kit opens it).
    more = tmp_path / "more"
    more.mkdir()
    with stand_ins(made, tmp_path) as addresses:
        moved(data, addresses)
        with wall(data, sign_in=False) as client:
            assert sign_in(client, "ada", made["accounts"]["ada"]["password"]).status_code == 200
            reached(client, list(ids.values()))
            [text] = [action for action in client.get("/api/v1/actions").json()["actions"] if action["kind"] == "text"]
            ran = client.post(f"/api/v1/devices/{ids['Rack KVM']}/actions", json={"action": "custom", "custom_id": text["id"]})
            typed = next(action["text"] for action in made["actions"] if action["kind"] == "text") + "\n"
            assert ran.status_code == 200 and f"type {typed!r}" in addresses.machines["Rack KVM"].state.actions, ran.text
            [browser] = client.get("/api/v1/push").json()["browsers"]
            told = client.post(f"/api/v1/push/{browser['id']}/test")
            assert told.status_code == 200, told.text
            assert service.wait_for(1)[-1].path == urlsplit(made["browser"]["endpoint"]).path
            kept = client.get("/api/v1/backups").json()
            put = client.put("/api/v1/backups", json={**{field: kept[field] for field in ("enabled", "hour", "keep", "history")}, "folder": str(more)})
            assert put.status_code == 200, put.text
            ran = client.post("/api/v1/backups/run")
            assert ran.status_code == 200 and not ran.json().get("error"), ran.text
    [fresh] = [each for each in more.iterdir() if each.is_file()]
    assert cli.main(["--restore", str(fresh), "--backup-key", str(tmp_path / made["backup"]["kit"]), "--data-dir", str(tmp_path / "restored" / "data")]) == 0


@pytest.mark.parametrize("release", here)
def test_this_version_takes_the_releases_export_and_brings_its_backup_back(release: str, tmp_path: Path) -> None:
    made = unpacked(tmp_path, FIXTURES / f"data-{release}.tar", release)
    names = sorted(made["ids"])
    with stand_ins(made, tmp_path) as addresses:
        file, other = (tmp_path / made["export"]["file"]).read_text(encoding="utf-8"), tmp_path / "another"
        parts = ["devices", "actions", "alerts", "wall", "signin"]
        with wall(other) as admin:
            there = admin.post("/api/v1/import/read", json={"file": file, "passphrase": made["export"]["passphrase"]}).json()
            assert there["encrypted"] and sorted(device["name"] for device in there["devices"]) == names and all(device["password"] for device in there["devices"]), there
            taken = admin.post("/api/v1/import", json={"file": file, "passphrase": made["export"]["passphrase"], "take": parts})
            assert taken.status_code == 200 and (taken.json()["devices"], taken.json()["actions"]) == (len(names), len(made["actions"])), taken.text
            assert [place["kind"] for place in admin.get("/api/v1/alerts/destinations").json()["destinations"]] == [place["kind"] for place in made["destinations"]]
        moved(other, addresses)
        with wall(other) as admin:
            reached(admin, [device["id"] for device in admin.get("/api/v1/wall").json()["devices"]])
        # Its backup, brought back into an empty folder as a person does it, and signed in to as before.
        back = tmp_path / "back" / "data"
        back.parent.mkdir()
        assert cli.main(["--restore", str(tmp_path / made["backup"]["file"]), "--backup-key", str(tmp_path / made["backup"]["kit"]), "--data-dir", str(back)]) == 0
        moved(back, addresses)
        with wall(back, sign_in=False) as client:
            assert sign_in(client, "ada", made["accounts"]["ada"]["password"]).status_code == 200
            secrets_open(client, made)
            reached(client, list(made["ids"].values()))
            assert client.post("/api/v1/audit/check").json()["result"]["intact"] is True
            for name, device in made["ids"].items():
                summary = client.get(f"/api/v1/devices/{device}/history", params={"what": "summary", "since": made["made"] - 3600}).json()
                assert summary["first_seen"] is not None and summary["first_seen"] <= made["made"], (name, summary)


def test_what_is_gone_or_another_is_told_from_what_came_to_it() -> None:
    before = {"a": 1, "b": [{"c": "x"}], "d": {"e": None}}
    assert changed(before, {**before, "new": 1, "d": {"e": None, "f": 2}}) == []
    assert changed(before, {"a": 1.0, "b": [{"c": "y"}], "d": {}}) == ["/a is another", "/b/0/c is another", "/d/e is gone"]
    assert changed(before, {**before, "b": []}) == ["/b is another"]
