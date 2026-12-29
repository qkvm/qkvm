"""A tile's look at a server asks it several questions, one after another. What it had read of the computer first was written
down only once all the others had been answered: over what somebody's list of images had read meanwhile, or their mount had
set. Until the next look, ten seconds later, a start from the image was offered where the server allows none, or refused
where it allows one, and it was said wrongly whether the server starts from it."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any

import pytest

from qkvm import redfish
from tests.fake_redfish import FakeBmc
from tests.test_redfish import fast  # noqa: F401  (the same short waits, by name)
from tests.test_virtual_media_on_a_server import a_server, bmc, images, media, media_settings, mount, quick  # noqa: F401  (the fixtures)
from tests.test_wall import wait_until, wall


class HeldLook:
    """One look of the tile's, held once it has read the computer, until it is let go on; and what the driver knew as it ended."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.wanted, self.has_read, self.may_go_on, self.over = (threading.Event() for _ in range(4))
        self.boot: tuple[str, ...] = ()
        self.mounted: dict[str, Any] = {}
        sensors, look = redfish.RedfishDevice._sensors, redfish.RedfishDevice._read_status
        holding: list[asyncio.Task[Any] | None] = []

        async def held(device: redfish.RedfishDevice, places: dict[str, str]) -> Any:  # (its first question after the computer)
            if self.wanted.is_set() and not holding:
                holding.append(asyncio.current_task())
                self.has_read.set()
                async with asyncio.timeout(30):
                    while not self.may_go_on.is_set():
                        await asyncio.sleep(0.01)
            return await sensors(device, places)

        async def looks(device: redfish.RedfishDevice) -> dict[str, Any]:
            status = await look(device)
            if asyncio.current_task() in holding and not self.over.is_set():
                offer = device.media_offer()
                self.boot, self.mounted = tuple(offer.boot) if offer is not None else (), device.media_now() or {}
                self.over.set()
            return status

        monkeypatch.setattr(redfish.RedfishDevice, "_sensors", held)
        monkeypatch.setattr(redfish.RedfishDevice, "_read_status", looks)

    def begun(self, admin: Any) -> None:
        self.wanted.set()

        def reading() -> bool:
            admin.get("/api/v1/status").raise_for_status()
            return self.has_read.is_set()

        wait_until(reading, "no look at the server was begun", 10)

    def ended(self) -> None:
        self.may_go_on.set()
        assert self.over.wait(20), "the look did not end"


def test_a_look_that_read_the_server_before_a_list_of_images_did_does_not_go_over_what_that_read(
    tmp_path: Path, images: Path, bmc: FakeBmc, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:  # fmt: skip
    bmc.state.media_fetch = False  # (not read back: this wall answers in-process, at no address)
    look = HeldLook(monkeypatch)
    with wall(tmp_path) as admin:
        device = a_server(admin, bmc)
        media_settings(admin, images, "http://127.0.0.1:9")
        assert mount(admin, device, boot="until_unmounted").json()["mounted"]["first"] is True
        look.begun(admin)  # (it has read that the server may start from the image, and does)
        bmc.state.boot_targets, bmc.state.boot_override = ["None", "Pxe", "Hdd", "BiosSetup"], ("Disabled", "None")
        listed = admin.get(media(device)).json()
        assert (listed["offers"]["boot"], listed["mounted"]["first"]) == ([], None)
        look.ended()
        assert look.boot == (), "a start from the image is offered again, and the server allows none"
        assert look.mounted["drive"] == "cd" and look.mounted["first"] is None, "it is said again that the server starts from the image"


def test_a_look_that_read_the_server_before_a_mount_does_not_go_over_what_that_set(
    tmp_path: Path, images: Path, bmc: FakeBmc, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:  # fmt: skip
    bmc.state.media_fetch = False
    look = HeldLook(monkeypatch)
    with wall(tmp_path) as admin:
        device = a_server(admin, bmc)
        media_settings(admin, images, "http://127.0.0.1:9")
        look.begun(admin)  # (it has read that the server starts as ever)
        assert mount(admin, device, boot="until_unmounted").json()["mounted"]["first"] is True
        look.ended()
        assert look.mounted["drive"] == "cd" and look.mounted["first"] is True, "it is said no more that the server starts from the image"
