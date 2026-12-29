"""The folder for server images on a share whose server is gone: a look into it stands for minutes, or for good.

Each opening of the Media box took one thread of the pool the whole wall works in, and with the sixth of them, on a computer with two
processors (the twelfth with eight), nobody could sign in and no setting be saved any more, until the share answered or qKVM
was started again. Now the folder is looked into by threads of its own, one look for everybody who asks, waited for no longer
than a page waits for its answer; and it is said that the folder does not answer. One that is only slow is waited for.
"""

from __future__ import annotations

import os
import re
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from qkvm import served, server
from tests.fake_redfish import BmcState, FakeBmc
from tests.no_threads import HOW, NoThreads
from tests.test_live import Wall
from tests.test_redfish import fast  # noqa: F401  (the same short waits, by name)
from tests.test_virtual_media_on_a_server import DEBIAN, a_server, images, media, media_settings, mount, quick, sent  # noqa: F401
from tests.test_wall import wait_until, wall

LOOKING = "server-images"


@pytest.fixture
def bmc() -> Iterator[FakeBmc]:
    fake = FakeBmc(BmcState(virtual_media="standard")).start()
    yield fake
    fake.stop()


class Gone:
    """Folders whose share is gone: whatever is asked of them does not come back, until the share does."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *folders: Path) -> None:
        self.folders = [str(folder) for folder in folders]
        self.back, self.asked = threading.Event(), list[tuple[str, str]]()  # (what was asked, and of which folder)
        listing, isdir = served.listing, os.path.isdir

        def listed(folder: str) -> Any:
            self.stand("listing", folder)
            return listing(folder)

        def is_there(folder: Any) -> bool:
            self.stand("isdir", folder)
            return isdir(folder)

        monkeypatch.setattr(served, "listing", listed)
        monkeypatch.setattr(server.os.path, "isdir", is_there)

    def stand(self, what: str, folder: Any) -> None:
        if folder in self.folders and not self.back.is_set():
            self.asked.append((what, folder))
            self.back.wait(120)


@pytest.fixture
def goes(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Gone]]:
    """The share of these folders goes, from here on."""
    made: list[Gone] = []

    def gone(*folders: Path) -> Gone:
        for each in ("LISTED_WITHIN", "THERE_WITHIN"):
            monkeypatch.setattr(served, each, 0.5)
        made.append(Gone(monkeypatch, *folders))
        return made[0]

    yield gone
    for each in made:
        each.back.set()
    no_look_under_way()


def no_look_under_way() -> None:
    wait_until(lambda: not any(thread.name == LOOKING for thread in threading.enumerate()), "the looks never ended", 60)


def test_nobody_is_kept_from_signing_in_by_a_folder_that_does_not_answer(tmp_path: Path, images: Path, bmc: FakeBmc, goes: Callable[..., Gone], monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    come: list[int] = []
    look = served.Served.images

    async def looked(self: served.Served) -> Any:
        come.append(1)
        return await look(self)

    monkeypatch.setattr(served.Served, "images", looked)
    with Wall(tmp_path / "wall") as live:
        admin = live.browser()
        device = a_server(admin, bmc)
        media_settings(admin, images, live.url)
        share = goes(images)
        many = (os.cpu_count() or 1) + 4 + 3  # (more than the wall's pool has threads, on any computer)
        with ThreadPoolExecutor(many) as pages:
            opened = [pages.submit(admin.get, media(device), timeout=60) for _ in range(many)]
            wait_until(lambda: len(come) == many, "the Media box was not opened that often", 60)
            try:
                live.browser()  # (signs in)
                assert admin.put("/api/v1/settings/media", json={"folder": str(images), "address": ""}).status_code == 504
                media_settings(admin, "", live.url)  # (no folder: nothing to be looked at, and it is saved)
                for each in opened:
                    reply = each.result(60)
                    assert reply.status_code == 200 and reply.json()["images"] == [], reply.text
                    assert reply.json()["unseen"] == [f"The folder for server images ({images}) did not answer within 0.5 s (a share whose server is gone, or still waking up?)."]
            finally:
                asked = list(share.asked)
                share.back.set()
        assert asked == [("listing", str(images)), ("isdir", str(images))]  # (one look for all of them)


def test_a_mount_and_the_setting_say_that_the_folder_does_not_answer_and_do_nothing(tmp_path: Path, images: Path, bmc: FakeBmc, goes: Callable[..., Gone], monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    with Wall(tmp_path / "wall") as live:
        admin = live.browser()
        device = a_server(admin, bmc)
        media_settings(admin, images, live.url)
        another = tmp_path / "another"
        share = goes(images, another)
        reply = mount(admin, device)
        assert (reply.status_code, reply.json()["code"]) == (409, "action_failed"), reply.text
        assert reply.json()["message"] == f"The folder for server images ({images}) did not answer within 0.5 s (a share whose server is gone, or still waking up?). Nothing was sent."
        assert not sent(bmc, "InsertMedia")
        before = admin.get("/api/v1/settings/media").json()
        for _ in range(2):  # (however often it is tried)
            reply = admin.put("/api/v1/settings/media", json={"folder": str(another), "address": live.url})
            assert (reply.status_code, reply.json()["code"]) == (504, "timeout"), reply.text
            assert reply.json()["message"] == f"The folder for server images ({another}) did not answer within 0.5 s (a share whose server is gone, or still waking up?): nothing was saved"
        assert admin.get("/api/v1/settings/media").json() == before
        assert share.asked == [("listing", str(images)), ("isdir", str(another))]
        # The share is back: the next look finds the folder as it is.
        monkeypatch.setattr(served, "LISTED_WITHIN", 60)
        share.back.set()
        no_look_under_way()
        assert [one["name"] for one in admin.get(media(device)).json()["images"]][-1] == DEBIAN
        assert mount(admin, device).status_code == 200


def test_folders_that_do_not_answer_hold_a_few_threads_and_no_more(tmp_path: Path, goes: Callable[..., Gone]) -> None:
    folders = [tmp_path / f"share {number}" for number in range(6)]
    with wall(tmp_path / "wall") as admin:
        share = goes(*folders)
        said = []
        for folder in folders:
            said.append(admin.put("/api/v1/settings/media", json={"folder": str(folder), "address": ""}))
            assert said[-1].status_code == 504, said[-1].text
        assert "did not answer" in said[0].json()["message"]
        assert said[-1].json()["message"] == f"qKVM cannot look into {folders[-1]} now: other folders it was asked for have not answered yet: nothing was saved"
        assert len(share.asked) == served.MOST_LOOKS == sum(thread.name == LOOKING for thread in threading.enumerate())
        assert admin.put("/api/v1/settings/media", json={"folder": "", "address": ""}).status_code == 200  # (nothing to be looked at)


@pytest.mark.parametrize("how", [*HOW, "said"])
def test_a_look_that_finds_no_thread_is_said_and_the_next_one_goes(tmp_path: Path, images: Path, monkeypatch: pytest.MonkeyPatch, how: str) -> None:  # noqa: F811
    with wall(tmp_path / "wall") as admin:
        none = NoThreads(monkeypatch, LOOKING, times=1, how=how)
        body = {"folder": str(images), "address": ""}
        reply = admin.put("/api/v1/settings/media", json=body)
        assert none.refused == 1 and reply.status_code == 504, reply.text
        assert reply.json()["message"] == f"qKVM cannot look into {images} now: this computer is out of threads or memory just now: nothing was saved"
        assert admin.put("/api/v1/settings/media", json=body).status_code == 200


def names(admin: Any, device: str) -> list[str]:
    reply = admin.get(media(device), timeout=60).json()
    assert reply["unseen"] == []
    return [one["name"] for one in reply["images"]]


def test_folders_tried_in_the_settings_stop_no_mount_from_the_one_that_is_set(tmp_path: Path, images: Path, bmc: FakeBmc, goes: Callable[..., Gone], monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    tried = [tmp_path / f"share {number}" for number in range(served.MOST_LOOKS)]
    with Wall(tmp_path / "wall") as live:
        admin = live.browser()
        device = a_server(admin, bmc)
        media_settings(admin, images, live.url)
        goes(*tried)
        for folder in tried:
            assert admin.put("/api/v1/settings/media", json={"folder": str(folder), "address": live.url}).status_code == 504
        monkeypatch.setattr(served, "LISTED_WITHIN", 60)  # (this one answers: however long a busy computer takes over it)
        assert DEBIAN in names(admin, device)
        assert mount(admin, device).status_code == 200


@pytest.mark.parametrize("asked", ["the Media box", "a mount"])
def test_a_folder_that_is_only_slow_is_waited_for(tmp_path: Path, images: Path, bmc: FakeBmc, goes: Callable[..., Gone], monkeypatch: pytest.MonkeyPatch, asked: str) -> None:  # noqa: F811
    # (Disks that wake up, some hundred images over a slow line: it takes longer than the setting would be waited for.)
    with Wall(tmp_path / "wall") as live:
        admin = live.browser()
        device = a_server(admin, bmc)
        media_settings(admin, images, live.url)
        share = goes(images)
        monkeypatch.setattr(served, "LISTED_WITHIN", 60)
        threading.Timer(3 * served.THERE_WITHIN, share.back.set).start()
        if asked == "a mount":
            assert mount(admin, device).status_code == 200
        else:
            assert DEBIAN in names(admin, device)
        assert share.asked == [("listing", str(images))]


def test_the_page_waits_longer_for_the_media_box_than_the_folder_is_waited_for() -> None:
    assert served.LISTED_WITHIN >= 30 > served.THERE_WITHIN  # (every other change waits for the setting's)
    script = (Path(server.__file__).parent / "static" / "app.js").read_text(encoding="utf-8")
    patience = re.search(r"const MEDIA_LIST_PATIENCE = (\d+);", script)
    assert patience is not None and int(patience.group(1)) >= (served.LISTED_WITHIN + 20) * 1000  # (the server is asked first)
    asked = re.findall(r"api\('GET', `api/v1/devices/[^`]*/media\$\{seen\}`(.*?)\)", script)
    assert asked == [", undefined, MEDIA_LIST_PATIENCE"] * 2, asked


def test_an_image_put_into_the_folder_is_there_the_next_time(tmp_path: Path, images: Path, bmc: FakeBmc) -> None:  # noqa: F811
    with Wall(tmp_path / "wall") as live:
        admin = live.browser()
        device = a_server(admin, bmc)
        media_settings(admin, images, live.url)
        before = names(admin, device)
        (images / "new one.iso").write_bytes((images / DEBIAN).read_bytes())
        assert sorted(names(admin, device)) == sorted([*before, "new one.iso"])
        (images / "new one.iso").unlink()
        assert names(admin, device) == before


def test_a_look_gives_its_place_back_where_the_memory_has_run_out(tmp_path: Path, images: Path, goes: Callable[..., Gone], monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    # (Something was made between the look and its answer. With no memory for it the look never ended, for anybody who asked.)
    def no_memory(*_: Any) -> Any:
        raise MemoryError

    with wall(tmp_path / "wall") as admin:
        goes()
        monkeypatch.setattr(threading, "excepthook", lambda _: None)  # (its thread ended by it)
        monkeypatch.setattr(served, "functools", SimpleNamespace(partial=no_memory), raising=False)
        monkeypatch.setattr(served, "THERE_WITHIN", 10)
        assert admin.put("/api/v1/settings/media", json={"folder": str(images), "address": ""}).status_code == 200
        assert not admin.core.served.looks._under_way
