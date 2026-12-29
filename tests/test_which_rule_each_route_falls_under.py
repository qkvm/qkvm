"""Every route of the wall, and which of the rules that go by the path it falls under: one written list.

Five rules in server.py decide by the path of a request: who may make it (_VIEWER, _OPERATOR; whatever
is in neither takes an admin), what an account that still has to set up two-factor sign-in may do
(_ENROLLING), what a token may not do (_OWN_ACCOUNT) and what is handled one at a time (_CHANGES). The
first three refuse what they no longer match. The last two let it through: a route that slips out of
_CHANGES is changed two at once, and nothing fails. A reviewer who took eight routes out of that rule
found 141 tests beside them still passing. So here is the list as it is meant, written down, and the
app is asked whether it agrees: a route that is added, or renamed, or whose rule was touched, has to be
put here on purpose.

And what the rules are asked about is the path the router serves: one with a line feed after it was
served as the path without, and matched no rule.
"""

from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest

from qkvm import server, update
from qkvm.core import Core
from tests.test_wall import fast, wall  # noqa: F401

# (method, path): (the least role that may ask, its marks).
#   C  one of the changes handled one at a time (_CHANGES)
#   T  takes that turn itself, in its handler, for the part that changes what is saved (it talks to a device first)
#   O  what an account does for itself, and a token may not (_OWN_ACCOUNT)
#   E  all that an account may do before its two-factor sign-in is set up (_ENROLLING)
#   F  carries a file (_FILES)
# A POST, PUT or DELETE with neither C nor T changes nothing that is saved, and says below why not.
ROUTES: dict[tuple[str, str], tuple[str, str]] = {
    ("GET", "/"): ("nobody", ""),
    ("GET", "/healthz"): ("nobody", ""),
    ("GET", "/metrics"): ("nobody", ""),  # (asks for a token of its own)
    ("GET", "/static/{name}"): ("nobody", ""),
    # An image mounted on a server, read by its controller (0.3.0, A4): by an address made for that mount alone, from the
    # controller's own address alone, with the mount's user and password over HTTPS (served.py). It changes nothing.
    ("GET", "/media/{token}/{name}"): ("nobody", ""),
    ("HEAD", "/media/{token}/{name}"): ("nobody", ""),
    ("GET", "/api/v1/session"): ("nobody", ""),
    ("POST", "/api/v1/setup"): ("nobody", "C"),
    ("POST", "/api/v1/login"): ("nobody", "T"),  # (for a code that is used up; the session itself is kept in memory)
    # The recovery key, and an account's own password below, are checked beside every change, and the turn is taken for the
    # change alone: anybody may send /recover, and its check in the turn held every change of the wall (review of 0.2.0).
    ("POST", "/api/v1/recover"): ("nobody", "T"),
    ("POST", "/api/v1/display"): ("nobody", ""),  # a session, in memory
    ("POST", "/api/v1/logout"): ("viewer", "E"),  # a session, in memory
    ("POST", "/api/v1/password"): ("viewer", "TO"),
    ("POST", "/api/v1/totp/begin"): ("viewer", "OE"),  # what is begun is kept in memory until it is enabled
    ("POST", "/api/v1/totp/enable"): ("viewer", "COE"),
    ("POST", "/api/v1/totp/codes"): ("viewer", "TO"),
    ("POST", "/api/v1/totp/disable"): ("viewer", "TO"),
    ("GET", "/api/v1/about"): ("viewer", ""),
    ("GET", "/api/v1/wall"): ("viewer", ""),
    ("GET", "/api/v1/status"): ("viewer", ""),
    ("GET", "/api/v1/devices/{device_id}/snapshot"): ("viewer", ""),
    ("GET", "/api/v1/devices/{device_id}/history"): ("viewer", ""),  # reads what the wall saw of the machine (history.py)
    ("GET", "/api/v1/actions"): ("operator", ""),
    ("GET", "/api/v1/devices/{device_id}/wol"): ("operator", ""),
    ("POST", "/api/v1/devices/{device_id}/actions"): ("operator", ""),  # done on the device; nothing of the wall's is saved
    ("POST", "/api/v1/devices/{device_id}/live"): ("viewer", ""),  # a pass for a live line, in memory (live.py)
    ("POST", "/api/v1/devices/{device_id}/console"): ("operator", ""),  # asks the device for a way in
    ("POST", "/api/v1/devices/{device_id}/code"): ("operator", ""),  # a KVM's two-factor code (0.6.0): sent on, and not saved
    ("POST", "/api/v1/devices/{device_id}/kvm"): ("admin", ""),  # a setting of the PC's, changed on its engine; nothing of the wall's is saved
    # Virtual media (0.3.0): the media right's (server.MEDIA_ROLE, an admin's); done on the machine, nothing of the wall's is saved.
    ("GET", "/api/v1/devices/{device_id}/media"): ("admin", ""),
    ("POST", "/api/v1/devices/{device_id}/media"): ("admin", ""),
    ("POST", "/api/v1/devices/{device_id}/media/unmount"): ("admin", ""),
    # ...and an image carried through to the device's own storage (its body read by its route as it comes, server._UPLOAD),
    # how far one has come, and one deleted from there.
    ("POST", "/api/v1/devices/{device_id}/media/upload"): ("admin", ""),
    ("GET", "/api/v1/devices/{device_id}/media/upload"): ("admin", ""),
    ("POST", "/api/v1/devices/{device_id}/media/delete"): ("admin", ""),
    ("PUT", "/api/v1/devices/{device_id}/view"): ("operator", "C"),  # a PC's view (health only, stills, live KVM), kept with its tile
    ("PUT", "/api/v1/devices/{device_id}/open-in"): ("admin", "C"),  # where else it is opened (0.4.0), kept with its tile
    ("PUT", "/api/v1/wall/order"): ("admin", "C"),
    ("POST", "/api/v1/devices"): ("admin", "T"),
    ("PUT", "/api/v1/devices/{device_id}"): ("admin", "T"),
    ("DELETE", "/api/v1/devices/{device_id}"): ("admin", "C"),
    ("POST", "/api/v1/devices/remove"): ("admin", "C"),  # several at once: all of them, or none
    ("GET", "/api/v1/devices/{device_id}/certificate"): ("admin", ""),
    ("GET", "/api/v1/devices/{device_id}/alert-picture/{stamp}"): ("admin", ""),  # the picture of a screen alert, as the activity log names it
    ("POST", "/api/v1/devices/{device_id}/trust"): ("admin", "T"),
    ("GET", "/api/v1/discover"): ("admin", ""),  # the networks there are, and how far a search has come
    ("POST", "/api/v1/discover"): ("admin", ""),  # looks, and saves nothing
    ("DELETE", "/api/v1/discover"): ("admin", ""),  # ...and is stopped
    ("POST", "/api/v1/discover/count"): ("admin", ""),  # how many addresses a search would ask: asks nobody, and saves nothing
    ("GET", "/api/v1/netbird"): ("admin", ""),
    ("PUT", "/api/v1/netbird"): ("admin", "T"),  # asks NetBird's management API first
    ("POST", "/api/v1/proxmox/guests"): ("admin", ""),  # asks a Proxmox which guests a token sees, and saves nothing
    ("POST", "/api/v1/actions"): ("admin", "C"),
    ("PUT", "/api/v1/actions/{action_id}"): ("admin", "C"),
    ("DELETE", "/api/v1/actions/{action_id}"): ("admin", "C"),
    ("GET", "/api/v1/users"): ("admin", ""),
    ("POST", "/api/v1/users"): ("admin", "C"),
    ("PUT", "/api/v1/users/{user_id}"): ("admin", "C"),
    ("DELETE", "/api/v1/users/{user_id}"): ("admin", "C"),
    ("POST", "/api/v1/users/{user_id}/logout"): ("admin", ""),  # sessions, in memory
    ("GET", "/api/v1/tokens"): ("admin", ""),
    ("POST", "/api/v1/tokens"): ("admin", "C"),
    ("DELETE", "/api/v1/tokens/{token_id}"): ("admin", "C"),
    ("GET", "/api/v1/security"): ("admin", ""),
    ("PUT", "/api/v1/security"): ("admin", "C"),
    ("POST", "/api/v1/recovery"): ("admin", "T"),
    ("GET", "/api/v1/settings"): ("admin", ""),
    ("PUT", "/api/v1/settings"): ("admin", "C"),
    ("GET", "/api/v1/settings/media"): ("admin", ""),  # the folder of images for servers, and the address they reach the wall at
    ("PUT", "/api/v1/settings/media"): ("admin", "C"),
    # Backups of the whole wall to a folder (0.4.0, backup.py): an admin's, as every setting is.
    ("GET", "/api/v1/backups"): ("admin", ""),
    ("PUT", "/api/v1/backups"): ("admin", "C"),
    ("POST", "/api/v1/backups/key"): ("admin", "T"),  # the password checked first, the key kept in the turn
    ("POST", "/api/v1/backups/run"): ("admin", ""),  # sets a run going, which saves how it went in the turn itself (server.back_up)
    ("POST", "/api/v1/backups/verify"): ("admin", ""),  # reads the latest backup, and saves nothing
    ("GET", "/api/v1/alerts"): ("admin", ""),
    ("PUT", "/api/v1/alerts"): ("admin", "C"),
    ("POST", "/api/v1/alerts/pause"): ("admin", "C"),
    ("POST", "/api/v1/alerts/test"): ("admin", ""),  # sends one, and saves nothing
    # (0.4.0) Where the alerts go, each destination by itself.
    ("GET", "/api/v1/alerts/destinations"): ("admin", ""),
    ("POST", "/api/v1/alerts/destinations"): ("admin", "C"),
    ("PUT", "/api/v1/alerts/destinations/{destination_id}"): ("admin", "C"),
    ("DELETE", "/api/v1/alerts/destinations/{destination_id}"): ("admin", "C"),
    ("POST", "/api/v1/alerts/destinations/{destination_id}/test"): ("admin", ""),  # sends one, and saves nothing
    ("GET", "/api/v1/alerts/destinations/{destination_id}/log"): ("admin", ""),
    ("POST", "/api/v1/alerts/destinations/{destination_id}/secret"): ("admin", "C"),  # a new signing secret
    # Signing in through an identity provider (0.4.0): its settings are an admin's (saved under one_change, by the
    # route itself); the button's offer, its press and the way back from the provider are anybody's.
    ("GET", "/api/v1/oidc"): ("admin", ""),
    ("PUT", "/api/v1/oidc"): ("admin", "T"),
    ("POST", "/api/v1/oidc/logout"): ("admin", ""),  # signs out everyone the provider signed in
    ("GET", "/api/v1/oidc/offer"): ("nobody", ""),
    ("POST", "/api/v1/oidc/begin"): ("nobody", ""),
    ("GET", "/api/v1/oidc/callback"): ("nobody", "T"),  # makes or updates the account, under one_change
    # Signing a program in through the browser (0.5.0, handoff.py): the program's two are anybody's (it has no sign-in yet), the
    # page's two a person's, for themselves. Nothing of it is saved: the request, the yes to it and the session it gives are in
    # memory, as a sign-in's are. None takes the turn, on purpose: strangers' beginnings and an answer's check of a password would
    # hold every change of the wall in it, and after that check the answer asks everything again and is done in one piece.
    ("POST", "/api/v1/handoff/begin"): ("nobody", ""),
    ("POST", "/api/v1/handoff/poll"): ("nobody", ""),
    ("POST", "/api/v1/handoff/look"): ("viewer", "O"),  # reads
    ("POST", "/api/v1/handoff/answer"): ("viewer", "O"),
    # Checking the activity log's chain (0.4.0): an admin's, changing nothing (POST starts a check, GET reads its outcome).
    ("POST", "/api/v1/audit/check"): ("admin", ""),
    ("GET", "/api/v1/audit/check"): ("admin", ""),
    # An account's own browsers told the alerts by Web Push: any account's, for itself; a token has none.
    ("GET", "/api/v1/push"): ("viewer", "O"),
    ("POST", "/api/v1/push/key"): ("viewer", "CO"),  # the wall's key, made once
    ("POST", "/api/v1/push"): ("viewer", "CO"),
    ("DELETE", "/api/v1/push/{push_id}"): ("viewer", "CO"),
    ("POST", "/api/v1/push/{push_id}/test"): ("viewer", "TO"),  # sends one; a browser its push service says is gone is taken off in the turn
    ("GET", "/api/v1/metrics"): ("admin", ""),
    ("POST", "/api/v1/metrics/token"): ("admin", "C"),
    ("DELETE", "/api/v1/metrics/token"): ("admin", "C"),
    ("GET", "/api/v1/update"): ("admin", ""),
    ("PUT", "/api/v1/update"): ("admin", "C"),
    ("POST", "/api/v1/update/check"): ("admin", ""),  # asks, and saves nothing of the settings
    ("POST", "/api/v1/update/install"): ("admin", ""),  # puts the new version beside the settings, which it leaves alone
    ("GET", "/api/v1/audit"): ("admin", ""),
    ("GET", "/api/v1/audit/export"): ("admin", ""),
    ("POST", "/api/v1/export"): ("admin", ""),  # reads
    ("POST", "/api/v1/import/read"): ("admin", "F"),  # reads the file, and saves nothing
    ("POST", "/api/v1/import"): ("admin", "TF"),
}
# The lines that are no request over HTTP: a WebSocket. The guard does not run for one, and no rule above is asked:
# it is let in by a pass from the route of the same path (live.py), or closed.
LINES = {"/api/v1/devices/{device_id}/live"}


NAMED = re.compile("{[^}]+}")  # where a path has a name in it: {device_id}


@pytest.fixture
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> object:
    monkeypatch.setattr(update, "DEFAULT_REPO", "")
    return server.create_app(Core(tmp_path))


def test_every_route_falls_under_the_rule_it_is_meant_to(app: object) -> None:
    found: dict[tuple[str, str], tuple[str, str]] = {}
    handlers: dict[tuple[str, str], object] = {}
    lines: set[str] = set()
    for route in app.routes:  # type: ignore[attr-defined]
        sample = NAMED.sub("ab12cd34", route.path)
        if getattr(route, "methods", None) is None:  # a WebSocket
            lines.add(route.path)
            continue
        for method in route.methods:
            call = f"{method} {sample}"
            role = "nobody" if sample in server.PUBLIC or sample.startswith(server.PUBLIC_UNDER) else server.required_role(method, sample)
            marks = "".join(
                letter
                for letter, holds in (
                    ("C", server._CHANGES.fullmatch(call)),
                    ("T", "one_change" in inspect.getsource(route.endpoint) and not server._CHANGES.fullmatch(call)),
                    ("O", server._OWN_ACCOUNT.fullmatch(call)),
                    ("E", server._ENROLLING.fullmatch(call)),
                    ("F", sample in server._FILES),
                )
                if holds
            )
            found[(method, route.path)] = (role, marks)
            handlers[(method, route.path)] = route.endpoint
    assert found == ROUTES, {key: (found.get(key), ROUTES.get(key)) for key in found.keys() | ROUTES.keys() if found.get(key) != ROUTES.get(key)}
    assert lines == LINES
    # Everything of the wall's own is under the one version, and nothing without one.
    api = [path for _, path in found if path.startswith("/api/")]
    assert len(api) == 109 and all(path.startswith("/api/v1/") for path in api) and all(path.startswith("/api/v1/") for path in lines)
    # What was public before a sign-in, and no more than that: the paths of PUBLIC, and what is below PUBLIC_UNDER, which is
    # the page's files and a mounted image, nothing else.
    assert {path for (_, path), (role, _) in ROUTES.items() if role == "nobody" and not path.startswith(server.PUBLIC_UNDER)} == server.PUBLIC
    assert server.PUBLIC_UNDER == ("/static/", "/media/")
    assert {path for _, path in ROUTES if path.startswith(server.PUBLIC_UNDER)} == {"/static/{name}", "/media/{token}/{name}"}


def test_what_the_rules_are_asked_is_the_same_whatever_stands_for_a_name(app: object) -> None:
    # The list above was made with one stand-in for every {name} in a path. A rule that took only some
    # names (a letter it does not expect in an id) would let the others fall to the next rule.
    for (method, path), (role, marks) in ROUTES.items():
        if "{" not in path or role == "nobody":
            continue
        for name in ("0", "a" * 64, "Ab_9-x"):
            asked = NAMED.sub(name, path)
            assert server.required_role(method, asked) == role, (method, asked)
            assert bool(server._CHANGES.fullmatch(method + " " + asked)) == ("C" in marks), (method, asked)


@pytest.mark.parametrize("odd", ["%0A", "%0D", "%09", "%00", "%7F", "%1F", "%0A%0A", "%0D%0A"])
def test_a_path_with_a_character_that_is_none_in_it_is_no_path(tmp_path: Path, odd: str) -> None:
    with wall(tmp_path) as admin:
        assert admin.get("/api/v1/wall").status_code == 200
        users = admin.get("/api/v1/users").json()
        for method, path, body in (
            ("GET", f"/api/v1/wall{odd}", None),
            ("GET", f"/api/v1{odd}/wall", None),
            ("GET", f"/healthz{odd}", None),
            ("GET", f"/{odd}", None),
            ("POST", f"/api/v1/users{odd}", {"name": "twin", "role": "viewer", "password": "a password for twin 1"}),
            ("PUT", f"/api/v1/alerts{odd}", {}),
            ("POST", f"/api/v1/logout{odd}", {}),
        ):
            reply = admin.request(method, path, json=body)
            assert (reply.status_code, reply.json()["code"]) == (404, "not_found"), (method, path, reply.status_code)
            assert reply.headers["x-content-type-options"] == "nosniff"  # (it leaves like every other answer)
        assert admin.get("/api/v1/users").json() == users  # nobody was made, and nobody signed out
        # A letter written as its number is the letter, and is served as before.
        assert admin.get("/api/v1/%77all").status_code == 200
        admin.cookies.clear()
        assert admin.get(f"/api/v1/wall{odd}").status_code == 404  # to nobody, the same as to an admin
