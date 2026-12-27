"""Firmware with publicly known holes: what is told of a device by the version it says it runs.

What is known is in firmware_holes.json, and ships with the program: nothing is asked outside, and no device is asked
anything more for it. The Desktop App ships the same file and judges the same way: the rules are in the contract between
the two, and tests/fixtures/firmware_holes_vectors.json holds both of them to it.

It tells, and does no more: nothing is refused for it. And it tells only what is certain. A version of a shape the file
does not name (a fork's, one somebody built, one with a word more) says nothing, as does one of which the file cannot say
whether the hole is in it, or that names a model another maker's system runs on.

Whoever renews the file reads every fact at the source the entry names. A JetKVM and a JetKVM Mini count their versions
each by itself: a row is for the one or the other, by the model.
"""

from __future__ import annotations

import functools
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger("qkvm")

FILE = Path(__file__).with_name("firmware_holes.json")
FORMAT = 1
LONGEST = 40  # characters of a version: as many as are read from a device
# The day a version was made, behind its numbers ("1.14.00 May 28 2025"): its shape, and no calendar.
DAY = " (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{1,2} [0-9]{4}"


@dataclass(frozen=True)
class _Family:
    kind: str
    model_starts: tuple[str, ...]  # small letters; none: any model, and none at all
    own_models: tuple[str, ...]  # small letters; a device that names a model names one of these (none here: any)
    start: str  # what a version begins with, before its numbers
    dated: bool  # a version ends with a DAY: one without it is of another shape
    version: re.Pattern[str]
    update: str

    def says(self, numbers: tuple[int, ...]) -> str:
        """A version of these numbers as a device says it (of whichever day)."""
        return self.start + ".".join(map(str, numbers)) + (" Jan 1 2000" if self.dated else "")


@dataclass(frozen=True)
class _Row:
    hole: int  # its place among the holes
    family: _Family
    models: tuple[str, ...]  # small letters; none: any model, and none at all
    start: tuple[int, ...]  # the first version with the hole; (): from the beginning
    before: tuple[int, ...]  # the first without it
    fixed: tuple[int, ...]
    fixed_says: str


def _numbers(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _any_of(words: list[str]) -> str:
    return "(?:" + "|".join(map(re.escape, words)) + ")[0-9]+" if words else "(?!)"  # ("(?!)": never there)


def _family(said: dict[str, Any]) -> _Family:
    shape = said["version"]
    dated = bool(shape.get("dated"))
    # (ASCII: without it a "K" of another script is a "k" to a comparison that takes capitals for small letters.)
    version = re.compile(
        f"{re.escape(shape['start'])}([0-9]{{1,9}}(?:\\.[0-9]{{1,9}}){{{shape['numbers'] - 1}}})"
        f"(?:{_any_of(shape.get('builds', []))}|(?P<early>{_any_of(shape.get('early', []))}))?{DAY if dated else ''}",
        re.ASCII | re.IGNORECASE,
    )
    starts, own = (tuple(model.lower() for model in said.get(key, [])) for key in ("model_starts", "own_models"))
    return _Family(said["kind"], starts, own, shape["start"], dated, version, said["update"])


@functools.cache
def _listed() -> tuple[tuple[_Row, ...], tuple[dict[str, Any], ...]]:
    """The file, made ready: every row, in its order, and what is told of each hole. A file that is not there or does not
    read is said once, in the log, and nothing is told of any device: no wall stops for it."""
    try:
        said = json.loads(FILE.read_text(encoding="utf-8"))
        if said["format"] != FORMAT:
            raise ValueError(f"its format is {said['format']}, not {FORMAT}")
        families = {name: _family(family) for name, family in said["families"].items()}
        holes = tuple(
            {"id": hole["id"], "says": hole["says"], "first": hole.get("first"), "known_as": hole["known_as"], "source": hole["sources"][0]}
            for hole in said["holes"]
        )
        rows = tuple(
            _Row(
                number, families[row["family"]], tuple(model.lower() for model in row.get("models", [])), _numbers(row["from"]) if "from" in row else (),
                _numbers(row["before"]), _numbers(row["fixed"]), row.get("fixed_says", row["fixed"]),
            )
            for number, hole in enumerate(said["holes"]) for row in hole["affected"]
        )  # fmt: skip
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, re.error) as ex:
        log.warning("firmware_holes.json does not read (%s: %s): no device's firmware is judged", type(ex).__name__, ex)
        return (), ()
    return rows, holes


def _holds(row: _Row, kind: str, model: str, version: str) -> bool:
    family = row.family
    if family.kind != kind or (family.model_starts and not model.startswith(family.model_starts)) or (row.models and model not in row.models):
        return False
    if family.own_models and model and model not in family.own_models:
        return False  # (another maker's system, by the model it names; an older one of the family's own names none)
    found = family.version.fullmatch(version)
    if found is None:
        return False
    numbers = _numbers(found[1])
    # (An early build is one from before its number was released: whether what came with that number is in it, nobody can say.)
    return numbers < row.before and (numbers > row.start or (numbers == row.start and not found["early"]))


def _told(kind: str, model: str, version: str) -> dict[int, _Row]:
    """The holes of a version, each with the first row that says so."""
    told: dict[int, _Row] = {}
    for row in _listed()[0]:
        if row.hole not in told and _holds(row, kind, model, version):
            told[row.hole] = row
    return told


def _mended_last(told: dict[int, _Row]) -> _Row:
    return max(told.values(), key=lambda row: row.fixed)  # (of equals the first)


@functools.lru_cache(maxsize=4096)
def _judged(kind: str, model: str, version: str) -> dict[str, Any] | None:
    told = _told(kind, model, version)
    if not told:
        return None
    # The version to update to is judged as the device's own is: one that mends what this one has may have a hole this one
    # had not. So on to the version that mends those, until one has none the list knows. Each step goes to a later version;
    # one that does not finds no more, and no version is named.
    row = _mended_last(told)
    to: str | None = row.fixed_says
    while further := _told(kind, model, row.family.says(row.fixed)):
        later = _mended_last(further)
        if later.fixed <= row.fixed:
            to = None
            break
        row, to = later, later.fixed_says
    holes = _listed()[1]
    return {"update_to": to, "how": row.family.update, "holes": [holes[number] for number in told]}


def known_holes(kind: object, model: object, version: object) -> dict[str, Any] | None:
    """What is told of a device's firmware, by its kind and by the model and version it says; None: nothing. What comes back
    is shared by all who ask the same: to be read, and not changed."""
    if not isinstance(kind, str) or not isinstance(version, str) or not 0 < len(version) <= LONGEST or not version.isascii():
        return None
    if not isinstance(model, str):
        model = ""  # (it names none)
    return _judged(kind, model.lower() if model.isascii() else "?", version)  # ("?": it names one, and none of the file's)


def forget() -> None:
    """The file is read again when next asked (for the tests)."""
    _listed.cache_clear()
    _judged.cache_clear()
