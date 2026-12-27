"""The Media box of a kvmd KVM (a GL.iNet Comet, a PiKVM), in a browser (0.3.0, A2): what an image goes in as (a CD-ROM
drive, a USB flash drive read-only or writable as chosen), an image uploaded from this computer with its progress said in
place, one deleted; and the box holding still through all of it (one size and place, its controls where they stood, only
its list scrolling).

Needs Playwright and a browser for it, as tests/test_in_a_browser.py does; skipped where they are missing.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright.sync_api", reason="the browser tests need Playwright (pip install playwright)")

from playwright.sync_api import Browser, Locator, Page, expect

from qkvm import kvm
from qkvm.kvm import MEDIA_NOTES
from tests.fake_kvm import FakeKvm, FakeState
from tests.test_in_a_browser import DEVICE_PASSWORD, a_wall, browser, looking, sign_in, tile, told, top, until  # noqa: F401  (fixtures, by name)
from tests.test_virtual_media_in_a_browser import where_everything_stands

DEBIAN = "debian-13.iso"


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kvm, "STATUS_TTL", 0.2)
    monkeypatch.setattr(kvm, "ERROR_HOLD", 0)
    monkeypatch.setattr(kvm, "MSD_EVERY", 0.5)
    MEDIA_NOTES.mounted.clear()
    MEDIA_NOTES.hashes.clear()


@pytest.fixture
def comet() -> Iterator[FakeKvm]:
    images = {DEBIAN: 700_000_000, **{f"rescue-{n:02}.iso": 50_000_000 + n for n in range(30)}}
    state = FakeState(msd=True, msd_images={name: {"complete": True, "removable": True, "size": size, "mod_ts": 1.0, "sha256": ""} for name, size in images.items()})
    fake = FakeKvm(state).start()
    yield fake
    fake.stop()


def open_the_box(page: Page, name: str = "comet") -> Locator:
    tile(page, name).get_by_role("button", name=f"Actions for {name}").click()
    top(page).get_by_role("button", name="Media...").click()
    box = top(page)
    expect(box.locator("h2")).to_have_text(f"Virtual media of {name}")
    return box


def enabled(select: Locator) -> list[str]:
    return list(select.evaluate("select => [...select.options].filter(option => !option.disabled).map(option => option.value)"))


def an_image(tmp_path: Path, name: str, size: int) -> tuple[Path, str]:
    path = tmp_path / name
    data = (hashlib.sha256(name.encode()).digest() * (size // 32 + 1))[:size]
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def test_a_kvms_media_box_mounts_as_chosen_uploads_with_its_progress_in_place_and_deletes(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # An upload whose progress is there to be seen until this test has seen it: a minute for it, let go of below. (The page says
    # how far it has come once a second, and one of a few seconds was over between two looks where the computer was busy.)
    comet.state.msd_write_rate = 100_000
    upload_path, sha = an_image(tmp_path, "rescue-new.iso", 6_000_000)
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, admin), looking(browser, live, viewport={"width": 1280, "height": 860}) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        box = open_the_box(page)
        debian = box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))
        expect(debian).to_be_visible(timeout=20_000)
        listed = where_everything_stands(page, box)
        assert listed["mount"][0] > listed["upload"][0] and listed["mount"][1] == listed["upload"][1] == listed["delete"][1]
        assert listed["upload"][1] < listed["unmount"][1] < listed["mount as"][1] < listed["start from it"][1] < listed["list"][1]
        expect(box.locator(".media-head .muted")).to_contain_text("On the KVM's own storage · 6.0 GB free of 8.0 GB")
        expect(box.locator(".media-foot")).to_contain_text("pick the KVM's drive in the machine's boot menu")
        # What it goes in as: a CD-ROM drive, or a USB flash drive, read-only or writable; a disk is no kvmd KVM's. A KVM cannot be
        # told to start from it, and without a power board it is not restarted from here.
        mount_as, how = box.get_by_label("Mount as"), box.get_by_label("Start from it")
        assert enabled(mount_as) == ["cd", "flash", "flash_rw"] and enabled(how) == ["none"]
        expect(box.get_by_role("checkbox", name=re.compile(r"^Restart it now"))).to_be_disabled()
        expect(box.get_by_role("button", name="Upload...")).to_be_enabled()

        # Mounted as a USB flash drive, writable as chosen: the question says what that means, and the KVM has it so.
        debian.check()
        mount_as.select_option("flash_rw")
        box.get_by_role("button", name="Mount", exact=True).click()
        question = top(page)
        expect(question.locator("h2")).to_have_text("Mount debian-13.iso")
        expect(question).to_contain_text("comet gets debian-13.iso as a USB flash drive, writable: the machine can change and delete what is on it, and nothing else is done: pick the KVM's drive in its boot menu at its next start.")
        question.get_by_role("button", name="Mount", exact=True).click()
        told(page, "comet: Mount debian-13.iso done")
        expect(box.locator(".media-now")).to_contain_text("debian-13.iso · USB flash drive · writable · mounted by admin at")
        assert comet.state.msd_drive == {"image": DEBIAN, "connected": True, "cdrom": False, "rw": True}
        # Mounted, it is not deleted: its Delete is disabled while it is picked.
        expect(box.get_by_role("button", name="Delete", exact=True)).to_be_disabled()
        assert where_everything_stands(page, box) == listed

        # An upload: asked first, its progress said in its line as it comes, and the box still where it was meanwhile.
        with page.expect_file_chooser() as chooser:
            box.get_by_role("button", name="Upload...").click()
        chooser.value.set_files(str(upload_path))
        question = top(page)
        expect(question.locator("h2")).to_have_text("Upload rescue-new.iso")
        expect(question).to_contain_text("rescue-new.iso (6.0 MB) is carried through qKVM to the KVM's own storage of comet")
        question.get_by_role("button", name="Upload", exact=True).click()
        expect(box.locator(".media-said")).to_contain_text(re.compile(r"Uploading rescue-new\.iso: [0-9.]+ (kB|MB) of 6\.0 MB \([0-9]+ %\)"), timeout=30_000)
        assert where_everything_stands(page, box) == listed
        comet.state.msd_write_rate = 0  # (seen: the rest of it as fast as it comes)
        told(page, "comet: Upload rescue-new.iso done")
        expect(box.locator(".media-said")).to_have_text(f"rescue-new.iso is on the KVM, SHA-256 {sha}")
        assert comet.state.msd_images["rescue-new.iso"]["sha256"] == sha
        new = box.get_by_role("radio", name=re.compile(r"^rescue-new\.iso"))
        expect(new).to_be_visible()
        expect(box.locator(".media-list label", has_text="rescue-new.iso")).to_contain_text(f"uploaded from qKVM, SHA-256 {sha[:16]}")
        assert where_everything_stands(page, box) == listed

        # Deleted: asked first, naming it and the machine; gone from the KVM and from the list.
        new.check()
        box.get_by_role("button", name="Delete", exact=True).click()
        question = top(page)
        expect(question).to_contain_text("rescue-new.iso is deleted from the KVM's own storage of comet.")
        question.get_by_role("button", name="Delete", exact=True).click()
        told(page, "comet: Delete rescue-new.iso done")
        expect(new).to_have_count(0)
        assert "rescue-new.iso" not in comet.state.msd_images
        assert where_everything_stands(page, box) == listed

        # The tile says what is in the drive, to whoever looks at it.
        box.get_by_role("button", name="Close").click()
        expect(tile(page, "comet").locator(".meta")).to_contain_text("Flash: debian-13.iso")
        activity = admin.get("/api/v1/audit", params={"q": "rescue-new.iso"}).json()["entries"]
        assert {entry["event"] for entry in activity} == {"media_uploaded", "media_deleted"}
        assert next(entry for entry in activity if entry["event"] == "media_uploaded")["sha256"] == sha


def test_closing_the_box_stops_its_upload_and_leaves_nothing_on_the_kvm(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    comet.state.msd_write_pause = 0.05  # (slow: it is closed in the middle)
    # (Larger than what the network's buffers between the browser, the wall and the KVM hold: on GitHub's Linux runner
    # 8 MB was all in flight when the box closed, and the KVM got it whole. At 4 MB/s, what is buffered drains in time.)
    comet.state.msd_write_rate = 4_000_000
    upload_path, _ = an_image(tmp_path, "stopped.iso", 64_000_000)
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, admin), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        box = open_the_box(page)
        expect(box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))).to_be_visible(timeout=20_000)
        with page.expect_file_chooser() as chooser:
            box.get_by_role("button", name="Upload...").click()
        chooser.value.set_files(str(upload_path))
        expect(top(page)).to_contain_text("closing it stops the upload")
        top(page).get_by_role("button", name="Upload", exact=True).click()
        expect(box.locator(".media-said")).to_contain_text("Uploading stopped.iso", timeout=20_000)
        until(page, lambda: any(write["name"] == "stopped.iso" and write["received"] > 0 for write in comet.state.msd_writes), "the upload never reached the KVM")
        box.get_by_role("button", name="Close").click()
        until(page, lambda: "stopped.iso" not in comet.state.msd_images and comet.state.msd_writing is None, "what the stopped upload wrote is on the KVM still")
        until(page, lambda: bool(admin.get("/api/v1/audit", params={"q": "media_upload_failed"}).json()["entries"]), "the stopped upload was not written down")
        assert comet.state.msd_writes[-1]["complete"] is False


def test_a_media_box_that_is_too_small_for_its_buttons_still_holds_still(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # A phone's width: the first line's three buttons stay on it, and nothing moves as the images come.
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, _), looking(browser, live, viewport={"width": 390, "height": 760}) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        box = open_the_box(page)
        looking_for_them = where_everything_stands(page, box)
        expect(box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))).to_be_visible(timeout=20_000)
        listed = where_everything_stands(page, box)
        assert listed == looking_for_them
        assert listed["box"][0] >= 0 and listed["box"][0] + listed["box"][2] <= 390
        for name in ("upload", "delete", "mount"):
            assert listed[name][0] + listed[name][2] <= listed["box"][0] + listed["box"][2], name
        assert listed["upload"][1] == listed["mount"][1], listed
        # (Upload and Delete keep only their icons there, named by their tooltips; the box's first line keeps its title.)
        assert listed["upload"][2] == listed["delete"][2] == 32, listed
        assert box.locator(".media-head strong").evaluate("title => title.scrollWidth <= title.clientWidth")


def test_what_the_kvm_would_refuse_at_once_is_said_before_a_byte_of_it_goes(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The requalification of 0.3.0, Windows 3.11: an upload the wall refuses before it reads it is answered at once, and
    # the connection closed under a browser still sending, which may then see it reset, and not the answer. So what the
    # box knows the wall would refuse is said there, and nothing is sent: the wall still refuses it where it comes anyway.)
    comet.state.msd_free = 1_000_000
    named_so, _ = an_image(tmp_path, DEBIAN, 1000)
    too_big, _ = an_image(tmp_path, "big.iso", 2_000_000)
    empty = tmp_path / "empty.iso"
    empty.write_bytes(b"")
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        sent: list[str] = []
        page.on("request", lambda request: sent.append(request.url) if "/media/upload" in request.url and request.method == "POST" else None)
        box = open_the_box(page)
        expect(box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))).to_be_visible(timeout=20_000)
        expect(box.locator(".media-head .muted")).to_contain_text("1.0 MB free of 8.0 GB")
        for path, words in (
            (named_so, "debian-13.iso is on the KVM's own storage already: delete it first, or upload it under another name."),
            (too_big, "The KVM's own storage has 1.0 MB free, and big.iso is 2.0 MB: delete an image there first."),
            (empty, "An empty file is no image."),
        ):
            with page.expect_file_chooser() as chooser:
                box.get_by_role("button", name="Upload...").click()
            chooser.value.set_files(str(path))
            expect(box.locator(".media-said")).to_have_text(words)
            expect(box.locator(".media-said")).to_have_class(re.compile(r"\berror\b"))
            expect(top(page).locator("h2")).to_have_text("Virtual media of comet")  # (no question: nothing to upload)
    assert sent == [] and comet.state.msd_writes == []


def test_an_image_larger_than_a_cd_rom_drive_reads_is_said_so_at_its_mount(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (Linux's USB gadget, a kvmd KVM's and a JetKVM's drive, gives a CD-ROM drive's machine only the start of an image
    # larger than 256*60*75 sectors, and says so in the kernel's log alone: a Windows image is larger.)
    comet.state.msd_images["windows-11.iso"] = {"complete": True, "removable": True, "size": 5_800_000_000, "mod_ts": 1.0, "sha256": ""}
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        box = open_the_box(page)
        large = box.get_by_role("radio", name=re.compile(r"^windows-11\.iso"))
        expect(large).to_be_visible(timeout=20_000)
        warning = "Linux's USB gadget, which KVMs such as this one are built on, gives the machine only the first 2.36 GB of an image in a CD-ROM drive, so one this large may not be read whole. As a USB flash drive it is (whether the machine starts from it there is the image's to say)."
        for drive, warned in (("cd", True), ("flash", False)):
            large.check()
            box.get_by_label("Mount as").select_option(drive)
            box.get_by_role("button", name="Mount", exact=True).click()
            question = top(page)
            expect(question.locator("h2")).to_have_text("Mount windows-11.iso")
            if warned:
                expect(question).to_contain_text(warning)
            else:
                expect(question).not_to_contain_text("2.36 GB")
            question.get_by_role("button", name="Cancel").click()
        # (One that a CD-ROM drive reads whole is not warned about.)
        box.get_by_role("radio", name=re.compile(r"^debian-13\.iso")).check()
        box.get_by_label("Mount as").select_option("cd")
        box.get_by_role("button", name="Mount", exact=True).click()
        expect(top(page).locator("h2")).to_have_text("Mount debian-13.iso")
        expect(top(page)).not_to_contain_text("2.36 GB")
    assert comet.state.msd_drive["connected"] is False


def test_a_box_whose_tile_was_moved_to_another_kvm_meanwhile_changes_nothing_there_and_closes(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The desktop app's finding 21: the box stays open across an edit of its tile. Opened for this KVM, its tile edited to
    # another's address meanwhile, it sent its mount there, where an image of the same name was. It sends the machine it
    # listed with every change now; the wall refuses one listed for another machine, and the box closes.)
    other = FakeKvm(FakeState(msd=True, msd_images={name: {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""} for name in (DEBIAN, "only-there.iso")})).start()
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": comet.url, "password": DEVICE_PASSWORD, "name": "comet"})
            assert added.status_code == 201, added.text
            device = added.json()["device"]["id"]
            sign_in(page, live)
            expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
            box = open_the_box(page)
            debian = box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))
            expect(debian).to_be_visible(timeout=20_000)
            debian.check()
            # Meanwhile, from somewhere else, its tile is edited to the other KVM's address, by its name as it was; and this page has
            # not fetched the wall again yet (once it has, the box is closed: test_a_media_box_closes_once_the_wall_fetched_again...).
            held: list[Any] = []
            page.route("**/api/v1/wall", lambda route: held.append(route))
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "comet", "url": other.url, "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text

            def at_the_other() -> bool:
                admin.get("/api/v1/status")  # (a look at it, which finds what its drive offers)
                listed = admin.get(f"/api/v1/devices/{device}/media")
                return listed.status_code == 200 and any(image["id"] == "only-there.iso" for image in listed.json()["images"])

            until(page, at_the_other, "the tile never spoke to the other KVM")
            box.get_by_role("button", name="Mount", exact=True).click()
            question = top(page)
            expect(question.locator("h2")).to_have_text("Mount debian-13.iso")
            question.get_by_role("button", name="Mount", exact=True).click()
            told(page, "comet is not the machine its images were listed for any more")
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert other.state.msd_drive["connected"] is False and other.state.msd_calls == [], other.state.msd_calls
            assert comet.state.msd_calls == []
            for route in held:
                route.continue_()
            page.unroute("**/api/v1/wall")
            page.evaluate("reloadWall()")
            # Opened again, the box lists the machine the tile is at now, and what is chosen from that is done there.
            box = open_the_box(page)
            expect(box.get_by_role("radio", name=re.compile(r"^only-there\.iso"))).to_be_visible(timeout=20_000)
            box.get_by_role("radio", name=re.compile(r"^debian-13\.iso")).check()
            box.get_by_role("button", name="Mount", exact=True).click()
            top(page).get_by_role("button", name="Mount", exact=True).click()
            told(page, "comet: Mount debian-13.iso done")
            assert other.state.msd_drive["image"] == DEBIAN and other.state.msd_drive["connected"] is True
            assert comet.state.msd_calls == []
    finally:
        other.stop()


def test_an_upload_from_a_box_whose_tile_was_moved_to_another_kvm_meanwhile_sends_nothing_and_closes(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The independent review of 0.3.2, L4.) The wall refuses an upload listed for another machine (409 `moved`) before it
    # reads a byte of it, and closes the connection under a browser still sending: its answer can be lost, and the box then
    # said that qKVM did not answer and that it may have been done, and stayed open, where nothing was. The box asks for its
    # list again before a byte goes; where the tile is at another machine by now, it says so and closes, as for the other
    # three changes, and nothing is sent.
    other = FakeKvm(FakeState(msd=True, msd_images={DEBIAN: {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""}})).start()
    upload_path, _ = an_image(tmp_path, "rescue.iso", 2_000_000)
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": comet.url, "password": DEVICE_PASSWORD, "name": "comet"})
            assert added.status_code == 201, added.text
            device = added.json()["device"]["id"]
            sign_in(page, live)
            expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
            sent: list[str] = []
            page.on("request", lambda request: sent.append(request.url) if "/media/upload" in request.url and request.method == "POST" else None)
            box = open_the_box(page)
            expect(box.get_by_role("radio", name=re.compile(r"^rescue-00\.iso"))).to_be_visible(timeout=20_000)
            # Meanwhile, from somewhere else, its tile is edited to the other KVM's address, by its name as it was; and this page has
            # not fetched the wall again yet (once it has, the box is closed: test_a_media_box_closes_once_the_wall_fetched_again...).
            held: list[Any] = []
            page.route("**/api/v1/wall", lambda route: held.append(route))
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "comet", "url": other.url, "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text

            def at_the_other() -> bool:
                admin.get("/api/v1/status")  # (a look at it, which finds what its drive offers)
                listed = admin.get(f"/api/v1/devices/{device}/media")
                return listed.status_code == 200 and not any(image["id"] == "rescue-00.iso" for image in listed.json()["images"])

            until(page, at_the_other, "the tile never spoke to the other KVM")
            with page.expect_file_chooser() as chooser:
                box.get_by_role("button", name="Upload...").click()
            chooser.value.set_files(str(upload_path))
            question = top(page)
            expect(question.locator("h2")).to_have_text("Upload rescue.iso")
            question.get_by_role("button", name="Upload", exact=True).click()
            told(page, "comet is not the machine you saw any more")  # (its list, asked again for the machine it was opened for, is refused)
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert sent == [], sent
            assert other.state.msd_writes == [] and comet.state.msd_writes == []
    finally:
        other.stop()


def test_what_is_under_way_in_the_box_spins_and_counts_its_seconds(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The owner, at the trial on test server .23: a mount that took its time showed "Mounting..." alone, and nothing
    # said it was still going. Now the line spins while it is, and says for how long.)
    comet.state.msd_write_pause = 0.05
    comet.state.msd_write_rate = 2_000_000  # (3 s for it, however large the pieces: long enough to count a second)
    upload_path, _ = an_image(tmp_path, "slow.iso", 6_000_000)
    with a_wall(tmp_path / "wall", ("comet", comet)) as (live, _), looking(browser, live) as page:
        sign_in(page, live)
        expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
        box = open_the_box(page)
        expect(box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))).to_be_visible(timeout=20_000)
        expect(box.locator(".media-said.working")).to_have_count(0)
        with page.expect_file_chooser() as chooser:
            box.get_by_role("button", name="Upload...").click()
        chooser.value.set_files(str(upload_path))
        top(page).get_by_role("button", name="Upload", exact=True).click()
        working = box.locator(".media-said.working")
        expect(working).to_be_visible()
        expect(working).to_have_attribute("data-waited", re.compile(r"^[1-9][0-9]* s$"), timeout=5_000)
        assert working.evaluate("line => getComputedStyle(line, '::before').animationName") == "spin"
        page.emulate_media(reduced_motion="reduce")  # (the owner's PC keeps motion down: it turns there too)
        assert working.evaluate("line => getComputedStyle(line, '::before').animationIterationCount") == "infinite"
        page.emulate_media(reduced_motion="no-preference")
        told(page, "comet: Upload slow.iso done")
        expect(box.locator(".media-said.working")).to_have_count(0)
        assert box.locator(".media-said").get_attribute("data-waited") is None


def test_a_media_box_opened_for_one_kvm_does_not_come_to_list_or_change_the_one_an_edit_put_under_its_tile(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The second fresh review of the HA round, HIGH; older, from 0.3.2.) The Media box is made for the machine its tile is at when it
    # opens, and was not watched: an edit that pointed the tile at another KVM left it open, also once the page had fetched the
    # wall again, and it listed again after its mount by the tile's id alone, taking the other KVM's images and `listed` as its
    # own: the next mount went to the other KVM, under the box opened for the first. It lists for the machine it was opened for
    # (`target`), and it closes once the wall shows its tile at another.
    other = FakeKvm(FakeState(msd=True, msd_images={name: {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""} for name in (DEBIAN, "only-there.iso")})).start()
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": comet.url, "password": DEVICE_PASSWORD, "name": "comet"})
            assert added.status_code == 201, added.text
            device, first = added.json()["device"]["id"], added.json()["device"]["target"]
            sign_in(page, live)
            expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
            box = open_the_box(page)
            debian = box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))
            expect(debian).to_be_visible(timeout=20_000)
            # A mount on this KVM: done. The box lists again after it; that look is held until an edit has put the other KVM there.
            held: list[Any] = []
            page.route(f"**/api/v1/devices/{device}/media?*", lambda route: held.append(route) if route.request.method == "GET" else route.continue_())
            page.route(f"**/api/v1/devices/{device}/media", lambda route: held.append(route) if route.request.method == "GET" else route.continue_())
            debian.check()
            box.get_by_role("button", name="Mount", exact=True).click()
            top(page).get_by_role("button", name="Mount", exact=True).click()
            told(page, "comet: Mount debian-13.iso done")
            until(page, lambda: bool(held), "the box never listed again after its mount")
            assert comet.state.msd_drive["image"] == DEBIAN
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "comet", "url": other.url, "password": DEVICE_PASSWORD})
            assert edited.status_code == 200 and edited.json()["device"]["target"] != first, edited.text
            now = edited.json()["device"]["target"]
            answers: list[tuple[int, str]] = []
            page.on("response", lambda reply: answers.append((reply.status, reply.url)) if f"/devices/{device}/media" in reply.url and reply.request.method == "GET" else None)
            for route in held:  # the look asked after the mount, answered only now that the tile is at the other KVM
                route.continue_()
            page.unroute(f"**/api/v1/devices/{device}/media?*")
            page.unroute(f"**/api/v1/devices/{device}/media")
            until(page, lambda: bool(answers), "the held look was never answered")
            assert answers[0][0] == 409 and f"target={first}" in answers[0][1], answers  # (its own machine's list, or none)
            expect(page.locator("dialog[open]")).to_have_count(0)  # (the box made for the first KVM is closed)
            until(page, lambda: page.evaluate(f"tiles.get('{device}').device.target") == now, "the page never fetched the wall again")
            page.wait_for_timeout(500)
            assert other.state.msd_calls == [], other.state.msd_calls
            # Opened again, it is the other KVM's box, and lists for it.
            box = open_the_box(page)
            expect(box.get_by_role("radio", name=re.compile(r"^only-there\.iso"))).to_be_visible(timeout=20_000)
    finally:
        other.stop()


def test_a_media_box_closes_once_the_wall_fetched_again_shows_its_tile_at_another_machine(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The same review.) Its tile pointed at another KVM while it was open, and the page fetched the wall again: the box made for the
    # first stayed open with the first one's images, its buttons ready to act on the machine the tile is at now.
    other = FakeKvm(FakeState(msd=True, msd_images={"only-there.iso": {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""}})).start()
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": comet.url, "password": DEVICE_PASSWORD, "name": "comet"})
            device = added.json()["device"]["id"]
            sign_in(page, live)
            expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
            box = open_the_box(page)
            expect(box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))).to_be_visible(timeout=20_000)
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "comet", "url": other.url, "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text
            page.evaluate("reloadWall()")
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert other.state.msd_calls == []
    finally:
        other.stop()


def test_a_question_of_a_media_box_whose_tile_is_at_another_machine_is_not_left_on_show(tmp_path: Path, browser: Browser, comet: FakeKvm) -> None:  # noqa: F811
    # (The third fresh review of the HA round, L1.) The Media box closes once the wall shows its tile at another machine; its own
    # questions ("Mount ...?", "Delete ...?", "Unmount ...?", "Upload ...?") were boxes of their own and stayed, naming the first
    # machine and taking a yes (refused at the wall, by `listed`). They close with it, as an action's question does.
    other = FakeKvm(FakeState(msd=True, msd_images={"only-there.iso": {"complete": True, "removable": True, "size": 700_000_000, "mod_ts": 1.0, "sha256": ""}})).start()
    try:
        with a_wall(tmp_path / "wall") as (live, admin), looking(browser, live) as page:
            added = admin.post("/api/v1/devices", json={"url": comet.url, "password": DEVICE_PASSWORD, "name": "comet"})
            device = added.json()["device"]["id"]
            sign_in(page, live)
            expect(tile(page, "comet")).to_have_attribute("data-state", "online", timeout=30_000)
            box = open_the_box(page)
            debian = box.get_by_role("radio", name=re.compile(r"^debian-13\.iso"))
            expect(debian).to_be_visible(timeout=20_000)
            debian.check()
            box.get_by_role("button", name="Mount", exact=True).click()
            expect(top(page).locator("h2")).to_have_text("Mount debian-13.iso")
            edited = admin.put(f"/api/v1/devices/{device}", json={"name": "comet", "url": other.url, "password": DEVICE_PASSWORD})
            assert edited.status_code == 200, edited.text
            page.evaluate("reloadWall()")
            expect(page.locator("dialog[open]")).to_have_count(0)
            assert other.state.msd_calls == [] and comet.state.msd_calls == []
    finally:
        other.stop()
