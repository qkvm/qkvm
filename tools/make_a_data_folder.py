"""Make tests/fixtures/data-<version>.tar: a data folder as a released qKVM leaves it, for the test that opens it with the
version of today (tests/test_a_data_folder_of_the_releases_before.py). For 0.4.2 and every release after it; 0.3.2's folder
has a script of its own (make_0_3_2_data.py).

    git archive <the release> | tar -x -C SOURCE           (the release as published: a tag of github.com/qkvm/qkvm)
    python tools/make_a_data_folder.py --source SOURCE [--at FOLDER]

Run from app/, with a Python that has the libraries that release pins. The release runs from SOURCE, as `python -m qkvm`,
started and stopped as a person would; its own stand-ins (SOURCE/tests) stand in for the devices, on loopback. Everything
is done through its own API, as the page does it: accounts of every role (one with two-factor sign-in, one that may see
some machines only, one suspended), tokens of both kinds and the one for monitoring, a machine of every kind with its
password, saved actions, an alert destination of every kind that release knows with its secrets, a browser that is told
the alerts, a sign-in provider, the settings, a wrong password, a while of the devices watched (the history), an export
encrypted with a passphrase, and a backup with its recovery kit.

Nothing is asked or told outside this computer: the alerts are off, then paused, while anything changes; the destinations
at public services are switched off, the others are at 127.83.2.9, where nothing listens, and the browser's push service is
a name nobody has (example.com); the update check asks 127.0.0.1. FOLDER is where it works (a new folder in it, taken away afterwards): the wall's settings keep the whole path of
its backups and images, so it is to be one whose path names nobody. At the end every file, and the settings opened, are
searched for this account's home folder and this computer's name; found there, no archive is made.

The archive holds data/ (qkvm.log left out: it names the folders of the computer that made it), data.keys/ (the server
storage key), devices/<name>/ (the certificates the HTTPS stand-ins showed), the export, the backup, its kit, and
made.json: every name, address and secret given or shown, made up for this and for nothing else.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent.parent  # app/
NOWHERE = "127.83.2.9"  # loopback, and nothing else's: where the destinations are that are not at a public service
PASSPHRASE = "export-fixture-passphrase"
# What the devices, the accounts and the destinations are given: made up for these fixtures, and for nothing else.
ACCOUNTS: dict[str, dict[str, Any]] = {
    "ada": {"role": "admin", "password": "ada-fixture-password"},
    "otto": {"role": "operator", "password": "otto-fixture-password"},  # (with two-factor sign-in)
    "vera": {"role": "viewer", "password": "vera-fixture-password", "sees": ["Rack KVM"], "groups": ["office"]},
    "sam": {"role": "viewer", "password": "sam-fixture-password", "suspended": True},
}
DEVICES: list[dict[str, Any]] = [
    {"name": "Rack KVM", "kind": "kvmd", "username": "admin", "password": "rack-kvm-fixture", "group": "lab", "no_signal_minutes": 15, "unchanged_minutes": 60},
    {"name": "Comet", "kind": "kvmd", "username": "admin", "password": "comet-fixture", "group": "lab", "tls": "comet", "alerts": False, "fingerbot_strength": "light"},
    {"name": "Desk KVM", "kind": "jetkvm", "username": "admin", "password": "desk-kvm-fixture", "group": "office", "device_id": "0a11f0c1e2d3b4a5"},
    {"name": "Server", "kind": "redfish", "username": "admin", "password": "server-fixture", "group": "", "tls": "server",
     "uuid": "5e7e0a42-0000-4000-8000-00000000c0de", "root_uuid": "5e7e0a42-0000-4000-8000-0000000005e7"},
    {"name": "Desk", "kind": "vnc", "username": "admin", "password": "vncpass1", "group": ""},
    {"name": "Office PC", "kind": "amt", "username": "admin", "password": "Office-PC-fixture-1", "group": "office"},
    {"name": "Guest", "kind": "proxmox", "username": "wall@pve!fixture", "password": "5c1d0b9e-4f2a-4e8f-9a3b-7d6c5e4f3a2b", "group": "", "tls": "pve", "vmid": 100,
     "uuid": "5e7e0a42-0000-4000-8000-000000000100"},
]  # fmt: skip
OPEN_IN = {"rustdesk": "123456789", "rdp": "office-pc.example.org"}  # (of the office PC)
ACTIONS = [{"name": "Type the user name", "kind": "text", "text": "operator", "enter": True}, {"name": "Task manager", "kind": "keys", "keys": "ControlLeft,ShiftLeft,Escape", "danger": True}]
# A destination of every kind a release may know. `secret`: which of its fields are kept sealed.
DESTINATIONS: list[dict[str, Any]] = [
    {"kind": "ntfy", "name": "Phone", "url": f"https://{NOWHERE}:8443/qkvm-fixture", "token": "tk_fixture0123456789", "private": True, "secret": ["url", "token"]},
    {"kind": "webhook", "name": "Own program", "url": f"http://{NOWHERE}:8080/hook?key=fixture-0123456789", "private": True, "log_seal": True, "remind": 60, "secret": ["url"]},
    {"kind": "email", "name": "Mail", "host": NOWHERE, "port": 587, "user": "wall", "password": "mail-fixture-password", "sender": "wall@example.org", "to": ["it@example.org"],
     "private": True, "quiet_from": 1320, "quiet_to": 420, "quiet_days": ["sat", "sun"], "secret": ["password"]},
    {"kind": "slack", "name": "Slack", "url": "https://hooks.slack.com/services/T0FIXTURE/B0FIXTURE/fixture0123456789abcdef", "events": ["offline", "recovered"], "least": "error", "secret": ["url"]},
    {"kind": "teams", "name": "Teams", "url": "https://prod-01.westeurope.logic.azure.com/workflows/fixture/triggers/manual/paths/invoke?sig=fixture0123456789", "minimal": True, "secret": ["url"]},
    {"kind": "telegram", "name": "Telegram", "token": "123456789:AAfixture0123456789", "chat": "-1001234567890", "groups": ["lab"], "secret": ["token"]},
    {"kind": "discord", "name": "Discord", "url": "https://discord.com/api/webhooks/123456789012345678/fixture0123456789abcdef", "secret": ["url"]},
    {"kind": "pagerduty", "name": "PagerDuty", "key": "fixture0123456789fixture01234567", "region": "eu", "secret": ["key"]},
    {"kind": "resend", "name": "Resend", "key": "re_fixture0123456789", "sender": "wall@example.org", "to": ["it@example.org", "on-call@example.org"], "secret": ["key"]},
    {"kind": "googlechat", "name": "Google Chat", "url": "https://chat.googleapis.com/v1/spaces/AAAAfixture/messages?key=fixture0123456789&token=fixture0123456789", "secret": ["url"]},
    {"kind": "matrix", "name": "Matrix", "url": f"https://{NOWHERE}:8448", "token": "syt_fixture_0123456789", "room": "!fixture0123456789:example.org", "private": True, "secret": ["url", "token"]},
    {"kind": "pushover", "name": "Pushover", "token": "fixture0123456789fixture012345", "key": "ufixture0123456789fixture01234", "secret": ["token", "key"]},
    {"kind": "gotify", "name": "Gotify", "url": f"https://{NOWHERE}:8444", "token": "Afixture0123456", "private": True, "secret": ["url", "token"]},
    {"kind": "m365", "name": "Microsoft 365", "cloud": "global", "tenant": "example.onmicrosoft.com", "client_id": "5e7e0a42-0000-4000-8000-00000000a365", "client_secret": "fixture~0123456789~0123456789~01234",
     "secret_expires": "2099-12-31", "sender": "wall@example.org", "to": ["it@example.org"], "secret": ["client_secret"]},
]  # fmt: skip
SEEN_ALIKE = ("name", "private", "minimal", "events", "least", "groups", "quiet_from", "quiet_to", "quiet_days", "remind", "log_seal")  # (what a destination says of itself, but its kind's own)
PROVIDER = {
    "enabled": False, "name": "Example ID", "issuer": "https://id.example.org/realms/fixture", "client_id": "qkvm-fixture", "client_secret": "provider-fixture-secret",
    "groups_claim": "groups", "roles": [{"group": "wall-admins", "role": "admin"}, {"group": "wall-viewers", "role": "viewer"}], "redirect_uri": "",
}  # fmt: skip
LINK = "https://wall.example.org/"
INTERVAL = 2.5
WATCHED = 45  # seconds the devices are watched, for the history


def stand_ins(tls: Path) -> list[Any]:
    """The release's own stand-ins for the devices, each on a port that was free; each one's address goes into DEVICES."""
    from tests import fake_amt, fake_jetkvm, fake_kvm, fake_proxmox, fake_redfish, fake_vnc  # type: ignore[import-not-found,unused-ignore]

    started: list[Any] = []
    for device in DEVICES:
        folder, password = tls / device["tls"] if "tls" in device else None, device["password"]
        if device["kind"] == "kvmd":
            one: Any = fake_kvm.FakeKvm(fake_kvm.FakeState(password=password), tls_dir=folder)
        elif device["kind"] == "jetkvm":
            one = fake_jetkvm.FakeJetKvm(fake_jetkvm.JetState(password=password, device_id=device["device_id"]))
        elif device["kind"] == "redfish":
            one = fake_redfish.FakeBmc(fake_redfish.BmcState(username=device["username"], password=password, uuid=device["uuid"], root_uuid=device["root_uuid"]), tls_dir=folder)
        elif device["kind"] == "vnc":
            one = fake_vnc.FakeVnc(fake_vnc.VncState(password=password))
        elif device["kind"] == "amt":
            one = fake_amt.FakeAmt(fake_amt.AmtState(username=device["username"], password=password))
        else:
            guest = fake_proxmox.Guest(device["vmid"], "guest", uuid=device["uuid"])
            one = fake_proxmox.FakeProxmox(fake_proxmox.PveState(token_id=device["username"], secret=password, guests={device["vmid"]: guest}), tls_dir=folder)
        started.append(one.start())
        device["url"] = one.guest_url(device["vmid"]) if device["kind"] == "proxmox" else one.url
    return started


def asked(reply: Any, *statuses: int) -> Any:
    if reply.status_code not in (statuses or (200, 201)):
        raise SystemExit(f"it answered {reply.request.method} {reply.request.url.path} with {reply.status_code}: {reply.text[:500]}")
    return reply.json() if reply.content and reply.headers.get("content-type", "").startswith("application/json") else reply


def browser() -> dict[str, Any]:
    """A browser's subscription to the alerts, as its page hands it over; its push service is told nothing."""
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return {"endpoint": "https://push.example.com/send/fixture-0123456789", "keys": {"p256dh": b64(point), "auth": b64(b"fixture-16-bytes")}, "name": "Chrome on Android"}


def filled(ada: Any, otto: Any, root: Path) -> dict[str, Any]:
    """Everything a person sets up, through the API; what was shown for it."""
    from qkvm import destinations, totp

    shown: dict[str, Any] = {"recovery_key": asked(ada.post("/api/v1/setup", json={"name": "ada", "password": ACCOUNTS["ada"]["password"]}))["recovery_key"]}
    asked(ada.put("/api/v1/update", json={"auto_check": False}))
    ids = {}
    for device in DEVICES:
        body = {key: value for key, value in device.items() if key in ("name", "url", "username", "password", "group", "alerts", "fingerbot_strength", "no_signal_minutes", "unchanged_minutes")}
        kind = {"kind": device["kind"]} if device["kind"] in ("vnc", "proxmox") else {}  # (the others are asked what they are)
        ids[device["name"]] = asked(ada.post("/api/v1/devices", json={**body, **kind}))["device"]["id"]
    asked(ada.put(f"/api/v1/devices/{ids['Office PC']}/open-in", json=OPEN_IN))
    asked(ada.put(f"/api/v1/devices/{ids['Office PC']}/view", json={"view": "health"}))
    order = [ids[device["name"]] for device in reversed(DEVICES)]
    asked(ada.put("/api/v1/wall/order", json={"ids": order}))
    for name, account in ACCOUNTS.items():
        if name == "ada":
            continue
        limited = {"devices": [ids[each] for each in account["sees"]], "groups": account["groups"]} if "sees" in account else {}
        made = asked(ada.post("/api/v1/users", json={"name": name, "role": account["role"], "password": account["password"], **limited}))["user"]
        if account.get("suspended"):
            asked(ada.put(f"/api/v1/users/{made['id']}", json={"name": name, "role": account["role"], "suspended": True, "devices": None, "groups": []}))
    shown["tokens"] = {
        "reads": asked(ada.post("/api/v1/tokens", json={"name": "monitoring", "role": "viewer"}))["token"],
        "acts": asked(ada.post("/api/v1/tokens", json={"name": "script", "role": "operator", "devices": [ids["Server"]], "groups": ["lab"]}))["token"],
        "screen": asked(ada.post("/api/v1/tokens", json={"name": "Screen in the hall", "kind": "display"}))["token"],
        "metrics": asked(ada.post("/api/v1/metrics/token"))["token"],
    }
    for action in ACTIONS:
        asked(ada.post("/api/v1/actions", json=action))
    asked(otto.post("/api/v1/login", json={"name": "otto", "password": ACCOUNTS["otto"]["password"]}))
    shown["totp_secret"] = asked(otto.post("/api/v1/totp/begin", json={"password": ACCOUNTS["otto"]["password"]}))["secret"].replace(" ", "")
    shown["one_time_codes"] = asked(otto.post("/api/v1/totp/enable", json={"code": totp.code_at(shown["totp_secret"], int(time.time() // 30))}))["recovery_codes"]
    asked(ada.post("/api/v1/login", json={"name": "ada", "password": "not the password"}), 401)  # (a line of its own in the activity log)
    until = time.monotonic() + WATCHED
    while time.monotonic() < until:  # (the wall open in a browser: a JetKVM is connected to where its picture is asked for)
        for device in ids.values():
            ada.get(f"/api/v1/devices/{device}/snapshot", params={"w": 480})
        time.sleep(1)
    watched = asked(ada.get("/api/v1/status"))
    shown["states"] = {name: watched[device]["state"] for name, device in ids.items()}
    if set(shown["states"].values()) != {"online"}:
        raise SystemExit(f"it did not reach every device: {shown['states']}")
    # The alerts: off until all of them are there, and paused (as before work on the machines) when they are switched on.
    shown["destinations"] = []
    for one in DESTINATIONS:
        if one["kind"] not in destinations.KINDS:
            continue
        body = {key: value for key, value in one.items() if key != "secret"}
        public = NOWHERE not in (body.get("url", "") + body.get("host", ""))
        reply = asked(ada.post("/api/v1/alerts/destinations", json={**body, "enabled": not public}))
        kept = {field: one[field] for field in one["secret"]} | ({"signing": reply["signing_secret"]} if "signing_secret" in reply else {})
        said = {field: reply["destination"][field] for field in SEEN_ALIKE if field in reply["destination"]}
        shown["destinations"].append({"id": reply["destination"]["id"], "kind": one["kind"], "enabled": not public, "said": said, "secrets": kept})
    key = asked(ada.post("/api/v1/push/key"))["key"]
    shown["browser"] = {**browser(), "key": key}
    asked(ada.post("/api/v1/push", json=shown["browser"]))
    asked(ada.post("/api/v1/alerts/pause", json={"minutes": 7 * 24 * 60}))
    asked(ada.put("/api/v1/alerts", json={"enabled": True, "offline": True, "no_signal": False, "problem": True, "recovered": True, "link": LINK}))
    # The settings, a backup and an export.
    asked(ada.put("/api/v1/oidc", json=PROVIDER))
    images, backups = root / "images", root / "backups"
    images.mkdir()
    backups.mkdir()
    asked(ada.put("/api/v1/settings/media", json={"folder": str(images), "address": ""}))
    here = asked(ada.get("/api/v1/settings"))
    asked(ada.put("/api/v1/settings", json={"bind": ["local"], "port": here["port"], "https": False, "interval": INTERVAL}))
    kit = asked(ada.post("/api/v1/backups/key", json={"password": ACCOUNTS["ada"]["password"]}))
    (root / "recovery-kit.txt").write_text(kit["kit"], encoding="utf-8")
    asked(ada.put("/api/v1/backups", json={"enabled": True, "folder": str(backups), "hour": (time.localtime().tm_hour + 12) % 24, "keep": 5, "history": True}))
    run = asked(ada.post("/api/v1/backups/run"))
    if run.get("running") or run.get("error"):
        raise SystemExit(f"it made no backup: {run}")
    [made] = [each for each in backups.iterdir() if each.is_file()]
    shown["backup"] = {"file": f"backups/{made.name}", "kit": "recovery-kit.txt", "folder": str(backups)}
    export = ada.post("/api/v1/export", json={"password": ACCOUNTS["ada"]["password"], "passphrase": PASSPHRASE, "parts": ["devices", "actions", "alerts", "wall", "signin"]})
    asked(export)
    (root / "export.qkvm").write_bytes(export.content)
    shown.update(ids=ids, order=order, images=str(images), export={"file": "export.qkvm", "passphrase": PASSPHRASE})
    asked(ada.post("/api/v1/logout", json={"scope": "this"}))
    return shown


def made_by(source: Path, root: Path) -> dict[str, Any]:
    """The data folder, made by the release running from `source`, in `root`; what was shown, for made.json."""
    import httpx

    devices = stand_ins(root / "devices")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    environment = {name: value for name, value in os.environ.items() if not name.startswith("QKVM_")}
    libraries = [each for each in (str(source), os.environ.get("PYTHONPATH", "")) if each]  # (the release first, then what this Python was given)
    environment.update(PYTHONPATH=os.pathsep.join(libraries), PYTHONDONTWRITEBYTECODE="1", QKVM_UPDATE_API="http://127.0.0.1:9", QKVM_UPDATE_FILES="http://127.0.0.1:9")
    data = ["--data-dir", str(root / "data")]
    wall = subprocess.Popen([sys.executable, "-m", "qkvm", *data, "--port", str(port), "--bind", "local"], env=environment, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 120
        while True:
            try:
                if httpx.get(base + "/healthz", timeout=5, trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if wall.poll() is not None or time.monotonic() > deadline:
                raise SystemExit("it did not start")
            time.sleep(0.5)
        with httpx.Client(base_url=base, headers={"X-QKVM": "1"}, timeout=120, trust_env=False) as ada, httpx.Client(base_url=base, headers={"X-QKVM": "1"}, timeout=120, trust_env=False) as otto:
            shown = filled(ada, otto, root)
    finally:
        subprocess.run([sys.executable, "-m", "qkvm", "stop", *data], env=environment, cwd=root, capture_output=True, timeout=120)
        try:
            wall.wait(60)
        except subprocess.TimeoutExpired:
            wall.kill()
            raise SystemExit("it did not stop") from None
        finally:
            for device in devices:
                device.stop()
    if wall.returncode != 0:
        raise SystemExit(f"it ended with {wall.returncode}")
    return shown


def names_somebody(root: Path) -> list[str]:
    """The files under `root` (qkvm.log aside) that hold this account's home folder or this computer's name; the settings
    are looked at opened too."""
    from tests.settings_file import settings_text  # type: ignore[import-not-found,unused-ignore]

    home, computer = str(Path.home()), platform.node()
    words = {each.lower().encode() for each in (home, home.replace("\\", "/"), home.replace("\\", "\\\\"), computer) if len(each) > 3}
    found = []
    for path in sorted(each for each in root.rglob("*") if each.is_file() and each.name != "qkvm.log"):
        held = path.read_bytes().lower()
        if path.name in ("qkvm.json", "qkvm.bak"):
            held += settings_text(path).lower().encode()
        if any(word in held for word in words):
            found.append(path.relative_to(root).as_posix())
    return found


def archive(root: Path, out: Path) -> None:
    """data/, data.keys/, devices/, the export, the backup with its kit and made.json, as they are, named by nobody."""

    def anonymous(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
        if info.name == "data/qkvm.log":
            return None
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        return info

    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tar:
        for name in ("data", "data.keys", "devices", "export.qkvm", "backups", "recovery-kit.txt", "made.json"):
            tar.add(root / name, arcname=name, filter=anonymous)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, required=True, help="the release, as git archive leaves it")
    parser.add_argument("--at", type=Path, help="where to work: a folder whose path names nobody (default: the temporary folder)")
    parser.add_argument("--out", type=Path, help="the archive (default: tests/fixtures/data-<version>.tar)")
    options = parser.parse_args(argv)
    source = options.source.resolve()
    sys.path.insert(0, str(source))  # (before app/tools, and nothing of app/ itself is on the path)
    import qkvm
    from qkvm._version import __version__ as version

    if Path(qkvm.__file__).resolve().parent != source / "qkvm":
        raise SystemExit(f"qkvm comes from {qkvm.__file__}, not from {source}")
    out = (options.out or HERE / "tests" / "fixtures" / f"data-{version}.tar").resolve()
    root = Path(tempfile.mkdtemp(prefix="qkvm-fixture-", dir=options.at))
    try:
        shown = made_by(source, root)
        record = {"version": version, "made": int(time.time()), "accounts": ACCOUNTS, "devices": DEVICES, "actions": ACTIONS, "open_in": OPEN_IN, "provider": PROVIDER, "link": LINK, "interval": INTERVAL, **shown}
        (root / "made.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8", newline="\n")
        if found := names_somebody(root):
            raise SystemExit(f"no archive was made: this account's home folder or this computer's name is in {', '.join(found)} (give --at a folder whose path names nobody)")
        archive(root, out)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"{out}: {out.stat().st_size} bytes, a data folder of qKVM {version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
