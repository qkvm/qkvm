#!/usr/bin/env python3
"""Regression tests for the making of a release's lock (make-libraries.py), with PyPI's listings stood in for: nothing is
resolved or downloaded here. Needs packaging, as the script does."""

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("make_libraries", Path(__file__).with_name("make-libraries.py"))
MAKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MAKE)
from qkvm import _libraries  # noqa: E402  (the checkout, put on the path by make-libraries.py)


def listed(file):
    digest = hashlib.blake2b(file.encode(), digest_size=32).hexdigest()
    return {
        "filename": file, "packagetype": "bdist_wheel", "yanked": False, "size": 1000,
        "url": f"https://files.pythonhosted.org/packages/{digest[:2]}/{digest[2:4]}/{digest[4:]}/{file}",
        "digests": {"sha256": hashlib.sha256(file.encode()).hexdigest()},
    }


AV = [
    "av-17.2.0-cp311-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
    "av-17.2.0-cp311-abi3-manylinux_2_28_x86_64.whl",
    "av-17.2.0-cp311-abi3-musllinux_1_2_x86_64.whl",
    "av-17.2.0-cp311-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
    "av-17.2.0-cp311-abi3-win_amd64.whl",
    "av-17.2.0-cp311-abi3-macosx_11_0_arm64.whl",
]
PURE = ["h11-0.16.0-py3-none-any.whl"]
LISTINGS = {("av", "17.2.0"): [listed(file) for file in AV] + [{"filename": "av-17.2.0.tar.gz", "packagetype": "sdist"}], ("h11", "0.16.0"): [listed(file) for file in PURE]}
SIZES = {file: 5000 for file in AV + PURE}


def chosen(target, av_file):
    return [
        {"name": "av", "version": "17.2.0", "file": av_file, "sha256": hashlib.sha256(av_file.encode()).hexdigest()},
        {"name": "h11", "version": "0.16.0", "file": PURE[0], "sha256": hashlib.sha256(PURE[0].encode()).hexdigest()},
    ]


class TheLock(unittest.TestCase):
    def test_the_tags_of_a_target_are_what_pip_takes_there(self):
        linux = {str(tag) for tag in MAKE.tags("cp311-linux-x86_64")}
        self.assertIn("cp311-abi3-manylinux_2_17_x86_64", linux)
        self.assertIn("cp311-abi3-manylinux_2_39_x86_64", linux)
        self.assertIn("py3-none-any", linux)
        self.assertNotIn("cp311-abi3-manylinux_2_40_x86_64", linux)
        self.assertNotIn("cp311-abi3-musllinux_1_2_x86_64", linux)
        self.assertIn("cp314-cp314-win_amd64", {str(tag) for tag in MAKE.tags("cp314-win-amd64")})

    def test_every_build_that_fits_a_target_is_listed_and_the_lock_is_one_the_program_reads(self):
        made = MAKE.lock("9.9.9", {
            "cp311-linux-x86_64": chosen("cp311-linux-x86_64", AV[1]),
            "cp311-linux-aarch64": chosen("cp311-linux-aarch64", AV[3]),
            "cp311-win-amd64": chosen("cp311-win-amd64", AV[4]),
        }, LISTINGS, SIZES)  # fmt: skip
        read = _libraries.read(made, "9.9.9")
        files = {target: {library.name: [wheel.file for wheel in library.wheels] for library in libraries} for target, libraries in read.targets.items()}
        self.assertEqual(files["cp311-linux-x86_64"]["av"], [AV[0], AV[1]])  # both glibc builds, so a wall takes what pip would
        self.assertEqual(files["cp311-linux-aarch64"]["av"], [AV[3]])
        self.assertEqual(files["cp311-win-amd64"], {"av": [AV[4]], "h11": PURE})
        self.assertEqual(json.loads(made)["targets"]["cp311-win-amd64"]["libraries"][0]["wheels"][0]["unpacked"], 5000)
        requirements = MAKE.requirements(read, "cp311-linux-x86_64").splitlines()
        self.assertEqual(requirements[0], "av==17.2.0 " + " ".join(f"--hash=sha256:{hashlib.sha256(file.encode()).hexdigest()}" for file in AV[:2]))

    def test_a_file_pip_chose_that_pypi_does_not_list_with_its_hash_stops_it(self):
        wrong = chosen("cp311-win-amd64", AV[4])
        wrong[0]["sha256"] = "0" * 64
        with self.assertRaises(SystemExit):
            MAKE.lock("9.9.9", {"cp311-win-amd64": wrong}, LISTINGS, SIZES)

    def test_a_dependency_is_judged_by_the_markers_of_each_target_and_not_by_the_python_that_runs_pip(self):
        # (The final review of 0.3.0, core L1.) pip judges the markers of what it resolves by the Python that runs it,
        # whatever target it is told: run on Linux 3.13, a dependency for Windows alone, or for Pythons before 3.12, was
        # left out of those targets' locks. Here as a locker on Windows 3.14 would have it (winonly in, the others out).
        top = ['winonly; sys_platform == "win32"', 'linuxonly; sys_platform == "linux"', 'old>=1; python_version < "3.12"', 'extraonly; extra == "more"']
        items = [item("qkvm", ["top"]), item("top", top), item("winonly")]
        self.assertEqual(MAKE.needed(items, "cp311-linux-x86_64"), ({"top"}, ["linuxonly", "old>=1"]))
        self.assertEqual(MAKE.needed(items, "cp314-linux-aarch64"), ({"top"}, ["linuxonly"]))
        self.assertEqual(MAKE.needed(items, "cp313-win-amd64"), ({"top", "winonly"}, []))
        self.assertEqual(MAKE.needed(items, "cp311-win-amd64"), ({"top", "winonly"}, ["old>=1"]))
        environment = MAKE.environments("cp312-win-amd64")[0]
        self.assertEqual((environment["sys_platform"], environment["platform_machine"], environment["python_version"]), ("win32", "AMD64", "3.12"))

    def test_what_a_target_needs_that_pip_left_out_is_asked_for_and_what_it_does_not_need_is_not_locked(self):
        asked = []

        def pip(command, check):
            report = Path(command[command.index("--report") + 1])
            wanted = asked_of(command)
            asked.append(wanted)
            items = [item("top", ['winonly; sys_platform == "win32"', 'linuxonly; sys_platform == "linux"', 'old; python_version < "3.12"']), item("winonly")]
            items += [item(name.split(">")[0]) for name in wanted if name != "top"]
            report.write_text(json.dumps({"install": items}), encoding="utf-8")

        real, MAKE.subprocess.run = MAKE.subprocess.run, pip
        try:
            with tempfile.TemporaryDirectory() as work:
                chosen = MAKE.resolved(wheel(Path(work), ["top"]), "cp311-linux-x86_64", Path(work))
        finally:
            MAKE.subprocess.run = real
        self.assertEqual(sorted(each["name"] for each in chosen), ["linuxonly", "old", "top"])
        self.assertEqual(asked, [["top"], ["top", "linuxonly", "old"]])

    def test_the_wheels_own_requirements_are_asked_of_pip_as_each_targets_markers_take_them(self):
        # (0.4.1.) Given the wheel, pip judged its markers by the Python that ran it: on 3.13 it asked a 3.11 target for the
        # PyAV of 3.12 and later, which has no build for 3.11, and the libraries job would have stopped there.
        own = ['av>=19.0.2; python_version >= "3.12"', 'av>=18.1.1; python_version < "3.12"', "h11>=0.16", 'winonly; sys_platform == "win32"', 'extraonly; extra == "more"']
        asked = {}

        def pip(command, check):
            report = Path(command[command.index("--report") + 1])
            wanted = asked_of(command)
            asked[command[command.index("--python-version") + 1], command[command.index("--platform") + 1]] = wanted
            report.write_text(json.dumps({"install": [item(name.split(">")[0]) for name in wanted]}), encoding="utf-8")

        real, MAKE.subprocess.run = MAKE.subprocess.run, pip
        try:
            with tempfile.TemporaryDirectory() as work:
                built = wheel(Path(work), own)
                old = MAKE.resolved(built, "cp311-linux-x86_64", Path(work))
                new = MAKE.resolved(built, "cp313-win-amd64", Path(work))
        finally:
            MAKE.subprocess.run = real
        self.assertEqual(asked[("3.11", MAKE.PLATFORMS["linux-x86_64"][0])], ["av>=18.1.1", "h11>=0.16"])
        self.assertEqual(asked[("3.13", "win_amd64")], ["av>=19.0.2", "h11>=0.16", "winonly"])
        self.assertFalse(any(str(built) in each for each in asked.values()))
        self.assertEqual(sorted(each["name"] for each in old), ["av", "h11"])
        self.assertEqual(sorted(each["name"] for each in new), ["av", "h11", "winonly"])


class TheEnvironments(unittest.TestCase):
    def test_each_target_is_installed_for_the_sbom_from_the_downloaded_wheels_by_hash_and_nothing_else(self):
        # (0.4.0: the SBOM is read from these. Real pip does it in tests/test_every_release_lists_what_it_brings_in.py.)
        ran = []
        real, MAKE.subprocess.run = MAKE.subprocess.run, lambda command, check: ran.append(command)
        try:
            with tempfile.TemporaryDirectory() as folder:
                work = Path(folder)
                wheel = work / "qkvm-9.9.9-py3-none-any.whl"
                wheel.write_bytes(b"the wheel")
                locked = work / "cp312-win-amd64.txt"
                locked.write_text("h11==0.16.0 --hash=sha256:" + "a" * 64 + "\n", encoding="utf-8")
                MAKE.installed("cp312-win-amd64", wheel, work, locked, work / "into")
                asked = (work / "environment-cp312-win-amd64.txt").read_text(encoding="utf-8")
        finally:
            MAKE.subprocess.run = real
        [command] = ran
        self.assertEqual(command[1:4], ["-m", "pip", "install"])
        for pair in (["--target", str(work / "into")], ["--find-links", str(work)], ["--only-binary", ":all:"], ["--python-version", "3.12"], ["--abi", "cp312"], ["--platform", "win_amd64"], ["--implementation", "cp"]):
            at = command.index(pair[0])
            self.assertEqual(command[at : at + 2], pair)
        for flag in ("--no-index", "--require-hashes", "--no-deps", "--no-compile", "--no-cache-dir"):
            self.assertIn(flag, command)
        self.assertEqual(command[-2:], ["-r", str(work / "environment-cp312-win-amd64.txt")])
        self.assertEqual(asked.splitlines(), ["h11==0.16.0 --hash=sha256:" + "a" * 64, f"qkvm @ {wheel.resolve().as_uri()} --hash=sha256:{hashlib.sha256(b'the wheel').hexdigest()}"])


def wheel(folder, requires):
    """A built wheel of qkvm whose METADATA says `requires`."""
    path = folder / "qkvm-9.9.9-py3-none-any.whl"
    lines = ["Metadata-Version: 2.4", "Name: qkvm", "Version: 9.9.9", *(f"Requires-Dist: {each}" for each in requires)]
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("qkvm/__init__.py", "")
        archive.writestr("qkvm-9.9.9.dist-info/METADATA", "\n".join(lines) + "\n")
    return path


def asked_of(command):
    """What a pip command asks for: its arguments after the last of its options (each target's last is a --platform)."""
    return command[max(at for at, word in enumerate(command) if word == "--platform") + 2 :]


def item(name, requires=()):
    """An entry of pip's report (--report) of what it would install: its metadata and where it is downloaded from."""
    file = f"{name}-1.0-py3-none-any.whl"
    return {
        "metadata": {"name": name, "version": "1.0", "requires_dist": list(requires)},
        "download_info": {"url": listed(file)["url"], "archive_info": {"hashes": {"sha256": hashlib.sha256(file.encode()).hexdigest()}}},
    }


if __name__ == "__main__":
    sys.exit(unittest.main())
