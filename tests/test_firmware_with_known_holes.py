"""Firmware with publicly known holes: the file that lists them, and how a version is judged by it.

The file (qkvm/firmware_holes.json) is shipped by the Desktop App as well, which must come to the same: what is told of a
device is written down by hand in tests/fixtures/firmware_holes_vectors.json, and both programs are held to every line of it.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from qkvm import firmware

FILE = Path(firmware.__file__).with_name("firmware_holes.json")
LISTED: dict[str, Any] = json.loads(FILE.read_text(encoding="utf-8"))
WRITTEN: dict[str, Any] = json.loads((Path(__file__).parent / "fixtures" / "firmware_holes_vectors.json").read_text(encoding="utf-8"))
VECTORS: list[dict[str, Any]] = WRITTEN["vectors"]
ROWS = [(hole, row) for hole in LISTED["holes"] for row in hole["affected"]]
# Models a device of each family may name (None: it names none), for the rows that are of every model.
MODELS: dict[str, list[str | None]] = {
    name: [*family["own_models"], None] if "own_models" in family else [start + "R640" for start in family["model_starts"]] if "model_starts" in family else ["Any one", None]
    for name, family in LISTED["families"].items()
}


def told(kind: Any, model: Any, version: Any) -> tuple[list[str], str | None]:
    found = firmware.known_holes(kind, model, version)
    if found is None:
        return [], None
    assert found["holes"], "something is told, and no hole"
    return [hole["id"] for hole in found["holes"]], found["update_to"]


def as_said(family: dict[str, Any], version: str) -> str:
    """These numbers as a device of the family says its version."""
    return str(family["version"]["start"] + version + (" Dec 9 2026" if family["version"].get("dated") else ""))


# --- how a version is judged --------------------------------------------------------------------------------------


@pytest.mark.parametrize("line", VECTORS, ids=[f"{line['kind']}-{line['model']!a}-{line['version']!a}" for line in VECTORS])
def test_what_is_told_of_a_device_is_what_was_written_down_by_hand(line: dict[str, Any]) -> None:
    assert told(line["kind"], line["model"], line["version"]) == (line["holes"], line["update_to"]), line["why"]


def below(number: str) -> str | None:
    """The version just before this one, as far as its last number tells; None where that is a nought."""
    parts = number.split(".")
    if int(parts[-1]) == 0:
        return None
    return ".".join([*parts[:-1], str(int(parts[-1]) - 1).zfill(len(parts[-1]))])


@pytest.mark.parametrize(("hole", "row"), ROWS, ids=[f"{hole['id']}-{row['family']}-{row['before']}" for hole, row in ROWS])
def test_each_row_holds_from_its_first_version_to_the_last_before_its_end(hole: dict[str, Any], row: dict[str, Any]) -> None:
    family = LISTED["families"][row["family"]]
    for model in row.get("models") or MODELS[row["family"]]:
        def ids(version: str, model: str | None = model) -> list[str]:
            return told(family["kind"], model, as_said(family, version))[0]

        assert hole["id"] not in ids(row["before"]), "told of the version that is out of it"
        last = below(row["before"])
        if last is not None:
            assert hole["id"] in ids(last)
        if "from" in row:
            assert hole["id"] in ids(row["from"])
            before_it = below(row["from"])
            assert before_it is None or hole["id"] not in ids(before_it)


def text_of(version: tuple[int, ...]) -> str:
    return ".".join(map(str, version))


def at_the_edges(name: str) -> list[tuple[int, ...]]:
    """Versions of a family at, just before and past each number its rows name, in each of its places."""
    found: set[tuple[int, ...]] = set()
    for _, row in ROWS:
        for key in ("from", "before", "fixed"):
            if row["family"] == name and key in row:
                for place in range(len(numbers(row[key]))):
                    for by in (-1, 0, 1, 9):
                        version = list(numbers(row[key]))
                        version[place] = max(0, version[place] + by)
                        found.add(tuple(version))
    return sorted(found)


def read_plainly(name: str, model: str | None, version: tuple[int, ...]) -> list[str]:
    """The holes of a version by a reading of the file of this test's own."""
    return [
        hole["id"] for hole in LISTED["holes"]
        if any(row["family"] == name and ("models" not in row or model in row["models"]) and numbers(row.get("from", "0")) <= version < numbers(row["before"]) for row in hole["affected"])
    ]  # fmt: skip


@pytest.mark.parametrize("name", LISTED["families"])
def test_the_version_told_is_free_of_every_hole_the_list_knows(name: str) -> None:
    # An old PiKVM was told to update to 4.242, which mends the hole it has and has one it had not (the review, A1): that the
    # version found is judged again, for every version at the edges of every row and every model the file names.
    family = LISTED["families"][name]
    models = {model for _, row in ROWS if row["family"] == name for model in row.get("models", [])}
    seen = 0
    for model in [*sorted(models), *MODELS[name]]:
        for version in at_the_edges(name):
            found = firmware.known_holes(family["kind"], model, as_said(family, text_of(version)))
            named_there = [hole["id"] for hole in found["holes"]] if found else []
            assert named_there == read_plainly(name, model, version), (model, version)
            if found is None:
                continue
            seen += 1
            to = found["update_to"].split(" ")[0]
            named = numbers(text_of(numbers(to)[: family["version"]["numbers"]]))  # (Intel AMT's is told with its build)
            assert named > version, (model, version, to)
            assert told(family["kind"], model, as_said(family, text_of(named))) == ([], None), f"{model} {text_of(version)}: told to update to {to}"
    assert seen


def of_a_list(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *affected: dict[str, Any], **family: Any) -> None:
    """The program with a list of its own: one hole for each row, of one family."""
    other = tmp_path / "firmware_holes.json"
    holes = [{"id": f"hole-{n}", "says": "It has a hole.", "known_as": ["CVE-2026-1"], "sources": ["https://example.org/"], "affected": [{"family": "one", **row}]} for n, row in enumerate(affected, 1)]
    one = {"name": "One", "kind": "kvmd", "version": {"start": "one ", "numbers": 2, "early": ["-dev"]}, "update": "Update it.", **family}
    other.write_text(json.dumps({"format": 1, "read": "2026-12-22", "families": {"one": one}, "holes": holes}), encoding="utf-8")
    monkeypatch.setattr(firmware, "FILE", other)
    firmware.forget()


@pytest.fixture
def forgotten() -> Iterator[None]:
    yield
    firmware.forget()  # (first of all the ends: the list's place is put back after it, and it is read when next asked for)


@pytest.mark.usefixtures("forgotten")
def test_the_version_to_update_to_is_followed_as_far_as_it_takes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    of_a_list(
        monkeypatch, tmp_path,
        {"before": "1.5", "fixed": "1.5"}, {"from": "1.5", "before": "2.3", "fixed": "2.3", "fixed_says": "2.3 (or so)"}, {"from": "2.0", "before": "4.0", "fixed": "4.1", "fixed_says": "4.1 at last"},
    )  # fmt: skip
    assert told("kvmd", None, "one 1.0") == (["hole-1"], "4.1 at last")  # (1.5 has the second, 2.3 the third: only what 1.0 has is told of)
    assert told("kvmd", None, "one 2.1") == (["hole-2", "hole-3"], "4.1 at last")
    assert told("kvmd", None, "one 4.1") == ([], None)


@pytest.mark.usefixtures("forgotten")
def test_it_is_followed_too_where_a_version_ends_with_its_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (The file names numbers alone. Judged as they stand there, without a day, they are of no shape such a family has: the
    # version found would have been said to be free of holes without a look.)
    dated = {"version": {"start": "", "numbers": 3, "dated": True}}
    of_a_list(monkeypatch, tmp_path, {"before": "1.5.00", "fixed": "1.5.00"}, {"from": "1.5.00", "before": "2.3.00", "fixed": "2.4.00"}, **dated)
    assert told("kvmd", None, "1.0.00 May 28 2025") == (["hole-1"], "2.4.00")
    assert told("kvmd", None, "1.0.00") == ([], None) == told("kvmd", None, "2.4.00 May 28 2025")


@pytest.mark.usefixtures("forgotten")
def test_where_no_version_is_free_none_is_named_and_the_search_ends(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (No list of ours says so: a hole whose fixed version is itself within a hole mended no further on. It ends, and says no number.)
    for rows in (
        [{"before": "1.5", "fixed": "1.5"}, {"from": "1.5", "before": "9.0", "fixed": "1.5"}],
        [{"before": "1.5", "fixed": "1.5"}, {"from": "1.2", "before": "9.0", "fixed": "1.2"}],
        [{"before": "9.0", "fixed": "1.0"}],
    ):
        of_a_list(monkeypatch, tmp_path, *rows)
        found = firmware.known_holes("kvmd", None, "one 1.0")
        assert found is not None and found["update_to"] is None and found["holes"][0]["id"] == "hole-1", rows


@pytest.mark.usefixtures("forgotten")
def test_an_early_build_of_the_first_version_with_a_hole_is_not_told_of(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    of_a_list(monkeypatch, tmp_path, {"from": "2.0", "before": "3.0", "fixed": "3.0"})
    assert told("kvmd", None, "one 2.0") == (["hole-1"], "3.0") == told("kvmd", None, "one 2.1-dev7")
    assert told("kvmd", None, "one 2.0-dev7") == ([], None) == told("kvmd", None, "one 3.0-dev7")


ODD: list[Any] = [None, True, False, 0, 4.226, 10**400, float("nan"), [], ["V1.8.0"], {}, {"a": 1}, b"V1.8.0", "\x00", "V1.8.0\x00", "\ud800", "V" * 100_000, "1." * 50_000, "9" * 100_000]


def test_nothing_odd_is_told_of_or_fails() -> None:
    deep: Any = []
    for _ in range(100_000):
        deep = [deep]
    for odd in [*ODD, deep]:
        for kind in ("kvmd", "jetkvm", "redfish", "amt"):
            assert firmware.known_holes(kind, "RM10", odd) is None
            assert firmware.known_holes(kind, odd, "something") is None
        assert firmware.known_holes(odd, "RM10", "V1.8.0") is None
        assert told("kvmd", odd, "V1.8.0") == ([], None)  # (its holes are of models, and this is none)
    # Where no model is needed, an odd one does not hide what the version says.
    assert told("amt", "\u00fc", "11.8.92") == (["intel-amt-2022-11"], "11.8.93")
    assert told("kvmd", None, "kvmd 4.242") == (["pikvm-2026-12-redirect"], "4.243")


def test_what_is_told_says_what_to_do_and_where_it_is_from() -> None:
    found = firmware.known_holes("kvmd", "RM10", "V1.8.0 release3")
    assert found is not None and set(found) == {"update_to", "how", "holes"}
    assert found["update_to"] == "1.10.3" and found["how"] == LISTED["families"]["glinet"]["update"]
    for hole in found["holes"]:
        assert set(hole) == {"id", "says", "first", "known_as", "source"}
        listed = next(one for one in LISTED["holes"] if one["id"] == hole["id"])
        assert (hole["says"], hole["known_as"], hole["source"]) == (listed["says"], listed["known_as"], listed["sources"][0])
        assert hole["first"] == listed.get("first")
    # What is to be done before an update is with the hole it is about, and nowhere else.
    assert [hole["id"] for hole in found["holes"] if hole["first"]] == ["glinet-2026-11"]
    assert [hole["known_as"] for hole in found["holes"] if hole["first"]] == [["CVE-2026-156900"]]  # (the number it was given on 2026-12-22)


# --- the file ----------------------------------------------------------------------------------------------------


def numbers(text: str) -> tuple[int, ...]:
    assert re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9})*", text), text
    return tuple(int(part) for part in text.split("."))


def test_the_file_is_of_the_shape_both_programs_read() -> None:
    assert set(LISTED) == {"format", "read", "families", "holes"} and LISTED["format"] == 1
    assert re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", LISTED["read"])
    for name, family in LISTED["families"].items():
        assert {"name", "kind", "version", "update"} <= set(family) <= {"name", "kind", "version", "update", "model_starts", "own_models"}, name
        assert family["kind"] in {"kvmd", "jetkvm", "redfish", "amt"}
        assert {"start", "numbers"} <= set(family["version"]) <= {"start", "numbers", "builds", "early", "dated"}, name
        assert "dated" not in family["version"] or (family["version"]["dated"] is True and not {"builds", "early"} & set(family["version"])), name
        assert 2 <= family["version"]["numbers"] <= 4 and not family["version"]["start"][-1:].isdigit(), name
        assert not set(family["version"].get("builds", [])) & set(family["version"].get("early", [])), name
    ids = [hole["id"] for hole in LISTED["holes"]]
    assert len(set(ids)) == len(ids) and all(re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)+", one) for one in ids)
    for hole in LISTED["holes"]:
        assert {"id", "says", "known_as", "sources", "affected"} <= set(hole) <= {"id", "says", "first", "known_as", "sources", "affected"}, hole["id"]
        assert hole["known_as"] and hole["sources"] and hole["affected"], hole["id"]
        assert all(re.fullmatch(r"CVE-20[0-9]{2}-[0-9]{4,7}|GHSA(-[0-9a-z]{4}){3}|vdb-submit-[0-9]+", one) for one in hole["known_as"]), hole["id"]
        for source in hole["sources"]:
            at = urlsplit(source)
            assert at.scheme == "https" and at.hostname and at.username is None and at.port is None, source
            assert source.isascii() and not re.search(r"[\s\"'<>\\]", source), source
        for row in hole["affected"]:
            assert {"family", "before", "fixed"} <= set(row) <= {"family", "models", "from", "before", "fixed", "fixed_says"}, hole["id"]
            count = LISTED["families"][row["family"]]["version"]["numbers"]
            assert all(len(numbers(row[key])) == count for key in ("from", "before", "fixed") if key in row), hole["id"]
            assert numbers(row.get("from", "0")) < numbers(row["before"]) <= numbers(row["fixed"]), hole["id"]
            assert row.get("fixed_says", row["fixed"]).startswith(row["fixed"]), hole["id"]
    used = {row["family"] for _, row in ROWS}
    assert used == set(LISTED["families"]), "a family nothing is known of"


def test_the_file_stays_within_what_the_desktop_app_reads() -> None:
    # The Desktop App refuses the whole file, and tells nothing, where one of these is passed: an entry added here must not
    # silence it unseen. (Its numbers, as they are in the contract between the two.)
    assert len(FILE.read_bytes()) <= 256 * 1024 and len(LISTED["families"]) <= 64 and len(LISTED["holes"]) <= 500
    for name, family in LISTED["families"].items():
        words = [name, family["version"]["start"], *family["version"].get("builds", []), *family["version"].get("early", []), *family.get("model_starts", []), *family.get("own_models", [])]
        assert len(family.get("own_models", [])) <= 64, name
        assert max(map(len, words)) <= 64 and len(family["name"]) <= 200 and len(family["update"]) <= 400, name
    for hole in LISTED["holes"]:
        assert max(len(hole["affected"]), *(len(row.get("models", [])) for row in hole["affected"])) <= 64, hole["id"]
        assert max(len(hole["known_as"]), len(hole["sources"])) <= 16 and max(map(len, hole["sources"])) <= 500, hole["id"]
        assert max(map(len, [hole["id"], *hole["known_as"], *(name for row in hole["affected"] for name in row.get("models", []))])) <= 64, hole["id"]
        assert max(len(hole["says"]), len(hole.get("first", ""))) <= 400 and max(len(row.get("fixed_says", "")) for row in hole["affected"]) <= 200, hole["id"]


def test_what_a_person_reads_is_one_plain_sentence() -> None:
    said = [hole[key] for hole in LISTED["holes"] for key in ("says", "first") if key in hole] + [family["update"] for family in LISTED["families"].values()]
    for sentence in said:
        assert sentence.isascii() and sentence.endswith(".") and len(sentence) <= 220, sentence
        assert " - " not in sentence and "--" not in sentence and '"' not in sentence, sentence
        assert not re.search(r"[.!?] [A-Z]", sentence), f"more than one: {sentence}"


def test_the_vectors_are_of_this_file_and_leave_no_hole_out() -> None:
    assert WRITTEN["for_file"] == {"format": LISTED["format"], "read": LISTED["read"]}
    assert {one for line in VECTORS for one in line["holes"]} == {hole["id"] for hole in LISTED["holes"]}
    assert all((line["update_to"] is None) == (not line["holes"]) for line in VECTORS)


@pytest.mark.parametrize("broken", [None, "", "{", "[]", '{"format": 2, "families": {}, "holes": []}', '{"format": 1}', '{"format": 1, "families": {"x": {"kind": "kvmd"}}, "holes": []}'])
def test_a_file_that_is_missing_or_does_not_read_tells_nothing_and_says_so_once(tmp_path: Path, broken: str | None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    # (A copy of the program that lost it, or was given another's: what is told of firmware is an extra, and no wall stops for it.)
    other = tmp_path / "firmware_holes.json"
    if broken is not None:
        other.write_text(broken, encoding="utf-8")
    monkeypatch.setattr(firmware, "FILE", other)
    firmware.forget()
    try:
        with caplog.at_level(logging.WARNING, logger="qkvm"):
            for version in ("V1.8.0", "V1.8.1", "V1.8.2"):
                assert firmware.known_holes("kvmd", "RM10", version) is None
        assert len([line for line in caplog.records if "firmware_holes.json" in line.getMessage()]) == 1
    finally:
        monkeypatch.undo()
        firmware.forget()
    assert firmware.known_holes("kvmd", "RM10", "V1.8.0") is not None
