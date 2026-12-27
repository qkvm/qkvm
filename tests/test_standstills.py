"""A test that is run again where the computer stood still (tests/standstills.py): only then, twice at the most, and never
silently. (How a standstill is told from a program that is slow: tests/test_rfb_costs.py.)"""

from __future__ import annotations

import warnings
from pathlib import Path

import pytest

from tests import standstills
from tests.standstills import MOST_RUNS, Standstills, once_more_where_it_stood_still


@pytest.fixture(autouse=True)
def switched_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STANDSTILLS_ONCE", raising=False)  # (a run of the tests may have it off for the others)


def run(good_from: int, stood: float, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[int, list[str], bool]:
    """A test that fails until its run `good_from`, on a computer that stands still for `stood` seconds in each: how often it
    ran, what was warned of, and whether it passed in the end."""
    monkeypatch.setattr(Standstills, "between", lambda self, earlier, later: stood)
    folders: list[Path] = []

    @once_more_where_it_stood_still("this one's length of time")
    def test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        assert not list(tmp_path.glob("*.txt")) and standstills.MOST_RUNS == MOST_RUNS, "a run began with what the one before left"
        (tmp_path / "left.txt").write_text("", encoding="ascii")
        monkeypatch.setattr(standstills, "MOST_RUNS", 99)
        folders.append(tmp_path)
        assert len(folders) >= good_from, f"run {len(folders)}"

    with warnings.catch_warnings(record=True) as warned:
        warnings.simplefilter("always")
        try:
            test(tmp_path=tmp_path, monkeypatch=monkeypatch)
            passed = True
        except AssertionError as ex:
            assert str(ex).startswith(f"run {len(folders)}"), ex  # (the last run's own words)
            passed = False
    return len(folders), [str(one.message) for one in warned], passed


def test_a_test_that_fails_is_run_again_only_where_the_computer_stood_still(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calm, still = tmp_path / "calm", tmp_path / "still"
    calm.mkdir()
    still.mkdir()
    assert run(2, 0.0, monkeypatch, calm) == (1, [], False)
    ran, warned, passed = run(2, 0.7, monkeypatch, still)
    assert (ran, passed) == (2, True)
    assert len(warned) == 1 and warned[0].startswith("run 1 failed, the computer having stood still for 0.70 s in it: AssertionError: run 1"), warned


def test_a_test_that_goes_on_failing_is_red_after_its_third_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    ran, warned, passed = run(99, 0.7, monkeypatch, tmp_path)
    assert (ran, len(warned), passed) == (3, 2, False)


def test_the_repeats_can_be_switched_off(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("STANDSTILLS_ONCE", "1")
    assert run(2, 0.7, monkeypatch, tmp_path) == (1, [], False)
