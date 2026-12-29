"""A release is made only of a commit that is on the protected branch main (the review of 850745e, P2).

The tags v* may only not be moved or deleted: whoever may write to the repository may make one, on any commit. The
release workflow asked for nothing but a green test run of the tagged commit, and a push to any branch runs the tests:
a commit that never went through main (its required checks, its review, its linear history) could be released. Now
the first thing a release does, before it waits for the tests and before anything is built, signed or published, is
to ask GitHub where main is (by the branch's own name, so that a tag called main is not taken for it) and whether the
tagged commit lies in its history; check-required-ci.py --on-main decides, and test-required-ci.py tries its answers.
"""
from __future__ import annotations

import re

from tests.workflow_text import WORKFLOWS, jobs, steps, uncommented, waits_for

RELEASE = WORKFLOWS / "release.yml"


def test_the_first_thing_a_release_asks_is_whether_its_commit_is_on_main() -> None:
    gate = steps(jobs(RELEASE)["tested_commit"])
    checks = [index for index, step in enumerate(gate) if "check-required-ci.py --on-main" in step]
    assert checks, "the release asks whether the tagged commit is on main"
    step = gate[checks[0]]
    # main itself, by the branch's full name: a tag named main, which anyone who may write can make, is not main.
    assert re.search(r"gh api [^\n]*repos/\$GITHUB_REPOSITORY/git/ref/heads/main\b", step), step
    assert re.search(r"gh api [^\n]*repos/\$GITHUB_REPOSITORY/compare/\$main\.\.\.\$GITHUB_SHA\b", step), step
    assert "$GITHUB_SHA" in step.split("check-required-ci.py --on-main", 1)[1].split("\n", 1)[0]
    waiting = [index for index, step in enumerate(gate) if "gh run list" in step]
    assert waiting and checks[0] < waiting[0], "asked before the release waits hours for the tests"
    assert all("uses: actions/checkout@" in earlier or earlier.startswith("name: The tag is a version of three numbers\n")
               for earlier in gate[: checks[0]]), "nothing but the checkout (and the tag's shape) before it"


def test_the_release_waits_for_its_tests_as_long_as_they_may_take() -> None:
    # 0.4.2's tag was given up on after 165 minutes, while its Tests, green in the end, took 200. A job of
    # Tests may take its own limit, and wait for a runner first: 150 minutes are kept for that (0.4.2's waited about 75).
    # Until 0.6.1 it was another whole limit, which no longer fits, since GitHub ends any job after 360 minutes. The step ends
    # its wait by the clock and says so, before the job's limit cuts it off without a word.
    gate = jobs(RELEASE)["tested_commit"]
    limit = re.search(r"^    timeout-minutes: (\d+)$", gate, flags=re.M)
    waited = re.search(r"^ *give_up=\$\(\(SECONDS \+ (\d+) \* 60\)\)", gate, flags=re.M)
    assert limit and waited, gate
    assert re.search(r'^ *while \[ "\$SECONDS" -lt "\$give_up" \]; do$', gate, flags=re.M), "the wait is by the clock"
    slowest = max(int(minutes) for minutes in re.findall(r"^    timeout-minutes: (\d+)", uncommented((WORKFLOWS / "tests.yml").read_text(encoding="utf-8")), flags=re.M))
    assert slowest + 150 <= int(waited.group(1)) <= int(limit.group(1)) - 5 and int(limit.group(1)) <= 360


def test_nothing_is_built_signed_or_published_before_that_answer() -> None:
    every = jobs(RELEASE)
    on_the_tag = {name for name, job in every.items() if re.search(r"^    if: .*github\.event_name == 'push'", job, flags=re.M)}
    assert {"tested_commit", "build", "images_amd64", "images_arm64", "sign", "signature", "draft"} <= on_the_tag
    for name in on_the_tag - {"tested_commit"}:
        assert "tested_commit" in waits_for(every, name), name
    # A publication is a run of its own (a person publishing the draft): it can wait for no job of the tag's run, and
    # publishes only what it has held to the signature, which only the sign job makes, after the answer.
    signers = {name for name, job in every.items() if "-m qkvm.release publish" in job}
    assert signers == {"sign"}
    checkers = {name for name, job in every.items() if name not in on_the_tag and re.search(r"/usr/bin/python3 -m qkvm\.release verify\b[^\n]*--signed", job)}
    assert checkers, "the publication checks the signature"
    for name, job in every.items():
        if name not in on_the_tag:
            assert "if: github.event_name == 'release'" in job, name
            # Each checks the signature itself, or waits for a job that did and holds its files to the list it checked.
            if name not in checkers:
                assert waits_for(every, name) & checkers, name
                assert "SUMS: ${{ needs.published.outputs.sums }}" in job and '= "$SUMS"' in job, name
