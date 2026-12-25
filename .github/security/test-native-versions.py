#!/usr/bin/env python3
"""Regression tests for the gate on native libraries the scanner cannot see; stdlib only."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import re
import tempfile
import unittest

HERE = Path(__file__).parent


def load(name, module):
    spec = importlib.util.spec_from_file_location(module, HERE / name)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


GATE = load("check-native-versions.py", "native_gate")
COLLECTOR = load("native-versions.py", "native_collector")
MINIMUMS = json.loads((HERE / "native-minimums.json").read_text(encoding="utf-8"))
DOCKERFILE = HERE.parent.parent / "Dockerfile"

# The base image the Dockerfile builds on, by digest, and the CPython in it: python:3.14-slim as Docker Hub served it on
# 2026-12-22 (its index alone, read only; built 2026-12-19), which names its amd64 and arm64 images 3.14.11-slim-trixie.
BASE_IMAGE = ("python:3.14-slim", "sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76", "3.14.11")

# What the wheels of 0.4.2 bundle on Python 3.12 on, as in the image (native-versions.py on Linux amd64, Python 3.12 to
# 3.14, 2026-12-21: av 19.1.0, cryptography 51.0.1, pylibsrtp 1.2.0; the same read out of the wheels for Linux arm64 and
# Windows), and CPython as the base image has it (BASE_IMAGE below), which the image takes as it is.
SHIPPED = {
    "cpython": "3.14.11",
    "ffmpeg": "9.1",
    "libvpx": "v1.17.0",
    "libopus": "libopus 1.6.1",
    "libdav1d": "1.5.5",
    "cryptography-openssl": "OpenSSL 4.1.1 1 Dec 2026",
    "pylibsrtp-libsrtp": "libsrtp2 2.8.3",
    "pylibsrtp-openssl": "OpenSSL 3.5.10 1 Dec 2026",
}
# What the wheels for Python 3.11 bundle: av 18.1.1, the newest PyAV for 3.11 (av 19 needs 3.12), has FFmpeg 8.1.3 and
# dav1d 1.5.4 (native-versions.py on Linux amd64, Python 3.11, 2026-12-21, and read out of the wheels for Linux arm64 and
# Windows); the rest as above.
SHIPPED_ON_311 = {**SHIPPED, "ffmpeg": "8.1.3", "libdav1d": "1.5.4"}
# What 0.4.1's pylibsrtp 1.1.0 links, on every target: OpenSSL 3.5.9 has 13 low advisories that 3.5.10 fixes.
PYLIBSRTP_OF_0_4_1 = {"pylibsrtp-libsrtp": "libsrtp2 2.8.2", "pylibsrtp-openssl": "OpenSSL 3.5.9 29 Sep 2026"}


def recorded(arch="amd64", **raw):
    return {"schema": 1, "arch": arch, "raw": {**SHIPPED, **raw}, "context": {}}


class NativeVersions(unittest.TestCase):
    def evaluate(self, record, minimums=None, arch="amd64"):
        return GATE.evaluate(record, deepcopy(MINIMUMS) if minimums is None else minimums, arch)

    def test_what_the_image_ships_today_passes_on_both_architectures(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                versions, blocked = self.evaluate(recorded(arch), arch=arch)
                self.assertEqual(blocked, [])
                self.assertEqual(set(versions), set(SHIPPED))

    def test_the_image_builds_on_the_base_whose_cpython_is_the_minimum(self):
        # The base of 0.2.0 carried 3.13.16, without 3.13.18's fixes, and that of 0.4.2 has 3.13.18, without 3.14.11's
        # (Expat's, which reads what an Intel AMT computer answers; asyncio's TLS, which serves the wall's https): the base
        # image and the minimum move together, in one change.
        tag, digest, cpython = BASE_IMAGE
        froms = re.findall(r"^FROM\s+(\S+)", DOCKERFILE.read_text(encoding="utf-8"), flags=re.M)
        self.assertEqual(froms[0], f"{tag}@{digest}")
        self.assertEqual(MINIMUMS["components"]["cpython"]["minimum"], cpython)
        self.assertEqual(SHIPPED["cpython"], cpython)

    def test_the_kept_minimums_are_what_the_wheels_ship_today_on_each_python(self):
        # Raised on purpose only, with its reason; never lowered to let an older library through. FFmpeg's and dav1d's are
        # lower on Python 3.11, whose newest PyAV bundles 8.1.3 and 1.5.4; the image and Python 3.12 on have 9.1 and 1.5.5.
        for name, text in SHIPPED.items():
            with self.subTest(component=name):
                entry = MINIMUMS["components"][name]
                self.assertEqual(GATE.version_of(name, text), GATE.parse_version(entry["minimum"]))
                older = {} if SHIPPED_ON_311[name] == text else {"3.11": SHIPPED_ON_311[name]}
                self.assertEqual(entry.get("on_python", {}), older)

    def test_python_311s_older_libraries_are_blocked_on_every_other_python_and_in_the_image(self):
        for arch in ("amd64", "arm64"):
            for name in ("ffmpeg", "libdav1d"):
                older = {name: SHIPPED_ON_311[name]}
                for cpython in ("3.12.3", "3.13.18", "3.14.8", "3.110.1", "3.10.2"):
                    with self.subTest(arch=arch, component=name, cpython=cpython):
                        _, blocked = GATE.evaluate(recorded(arch, cpython=cpython, **older), deepcopy(MINIMUMS), arch, wheels_only=True)
                        self.assertTrue(len(blocked) == 1 and name in blocked[0] and "below" in blocked[0], blocked)
                with self.subTest(arch=arch, component=name, image=True):
                    _, blocked = self.evaluate(recorded(arch, **older), arch=arch)
                    self.assertTrue(len(blocked) == 1 and name in blocked[0], blocked)

    def test_a_python_that_is_not_said_or_cannot_be_read_is_given_no_lower_minimum(self):
        for cpython in ("3.11.0rc1", "3.11", "", None):
            with self.subTest(cpython=cpython):
                _, blocked = GATE.evaluate(recorded(**{**SHIPPED_ON_311, "cpython": cpython}), deepcopy(MINIMUMS), "amd64", wheels_only=True)
                self.assertEqual(sorted(row.split()[0] for row in blocked), ["ffmpeg", "libdav1d"], blocked)
        record = recorded(**SHIPPED_ON_311)
        del record["raw"]["cpython"]
        _, blocked = GATE.evaluate(record, deepcopy(MINIMUMS), "amd64", wheels_only=True)
        self.assertEqual(len(blocked), 2)

    def test_what_the_python_311_wheels_ship_passes_as_an_update_in_place_and_0_4_0s_ffmpeg_does_not(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                record = recorded(arch, **{**SHIPPED_ON_311, "cpython": "3.11.15"})
                _, blocked = GATE.evaluate(record, deepcopy(MINIMUMS), arch, wheels_only=True)
                self.assertEqual(blocked, [])
                record = recorded(arch, **{**SHIPPED_ON_311, "cpython": "3.11.15", "ffmpeg": "8.1.1"})
                _, blocked = GATE.evaluate(record, deepcopy(MINIMUMS), arch, wheels_only=True)
                self.assertTrue(len(blocked) == 1 and "ffmpeg" in blocked[0], blocked)

    def test_0_4_1s_pylibsrtp_is_blocked_on_every_python(self):
        # Its OpenSSL 3.5.9 has 13 low advisories fixed by 3.5.10; pylibsrtp 1.2.0 links 3.5.10 and libsrtp 2.8.3.
        for arch in ("amd64", "arm64"):
            for shipped, cpython in ((SHIPPED, "3.13.18"), (SHIPPED_ON_311, "3.11.15")):
                with self.subTest(arch=arch, cpython=cpython):
                    record = recorded(arch, **{**shipped, "cpython": cpython, **PYLIBSRTP_OF_0_4_1})
                    _, blocked = GATE.evaluate(record, deepcopy(MINIMUMS), arch, wheels_only=True)
                    self.assertEqual(sorted(row.split()[0] for row in blocked), ["pylibsrtp-libsrtp", "pylibsrtp-openssl"], blocked)
                    self.assertTrue(all("below" in row for row in blocked), blocked)

    def test_an_image_of_the_python_before_is_blocked(self):
        # (0.4.2's image has 3.13.18; 3.14.10 is the 3.14 before the fixes named with the minimum.)
        for cpython in ("3.13.18", "3.13.19", "3.14.10"):
            with self.subTest(cpython=cpython):
                _, blocked = self.evaluate(recorded(cpython=cpython))
                self.assertTrue(len(blocked) == 1 and "cpython" in blocked[0] and "below" in blocked[0], blocked)

    def test_a_library_below_its_minimum_blocks(self):
        older = {
            "cpython": "3.14.8", "ffmpeg": "8.0.2", "libvpx": "v1.15.2", "libopus": "libopus 1.5.2",
            "libdav1d": "1.5.2", "cryptography-openssl": "OpenSSL 3.5.4 30 Sep 2025",
            "pylibsrtp-libsrtp": "libsrtp2 2.6.0", "pylibsrtp-openssl": "OpenSSL 3.0.15 3 Sep 2024",
        }
        for name, text in older.items():
            with self.subTest(component=name):
                _, blocked = self.evaluate(recorded(**{name: text}))
                self.assertTrue(any(name in row and "below" in row for row in blocked), blocked)

    def test_a_newer_library_passes(self):
        _, blocked = self.evaluate(recorded(ffmpeg="9.2", libvpx="v1.18.0", libdav1d="1.5.6", **{"pylibsrtp-openssl": "OpenSSL 3.6.1 1 Jan 2027"}))
        self.assertEqual(blocked, [])

    def test_a_version_that_cannot_be_read_blocks(self):
        for name, text in (("ffmpeg", "N-123456-gabcdef"), ("cpython", "3.14.0rc1"), ("libopus", "1.6.1"),
                           ("cryptography-openssl", "LibreSSL 4.0.0"), ("libvpx", ""), ("pylibsrtp-libsrtp", "libsrtp 2.7")):
            with self.subTest(component=name, text=text):
                _, blocked = self.evaluate(recorded(**{name: text}))
                self.assertTrue(any(name in row and "cannot" in row for row in blocked), blocked)

    def test_a_component_missing_or_unknown_is_refused(self):
        record = recorded()
        record["raw"].pop("libdav1d")
        with self.assertRaises(GATE.InvalidInput):
            self.evaluate(record)
        record = recorded(libwebp="1.6.0")
        with self.assertRaises(GATE.InvalidInput):
            self.evaluate(record)
        minimums = deepcopy(MINIMUMS)
        minimums["components"].pop("libdav1d")
        with self.assertRaises(GATE.InvalidInput):
            self.evaluate(recorded(), minimums)

    def test_the_minimums_must_say_why(self):
        mutations = [
            lambda doc: doc["components"]["ffmpeg"].update(reason=""),
            lambda doc: doc["components"]["ffmpeg"].pop("reason"),
            lambda doc: doc["components"]["ffmpeg"].update(minimum="8.1.x"),
            lambda doc: doc["components"]["ffmpeg"].update(extra="x"),
            lambda doc: doc["components"]["ffmpeg"].update(source=" "),
            lambda doc: doc.update(schema=2),
            lambda doc: doc["components"].update(libwebp={"minimum": "1.6.0", "source": "x", "reason": "y"}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python={}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python={"3.11": "9.1"}),  # (no lower than the others')
            lambda doc: doc["components"]["ffmpeg"].update(on_python={"3.11": "9.1.0"}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python={"3.11.2": "8.1.3"}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python={"3": "8.1.3"}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python={"3.11": "8.1.x"}),
            lambda doc: doc["components"]["ffmpeg"].update(on_python="3.11"),
            lambda doc: doc["components"]["cpython"].update(on_python={"3.11": "3.11.2"}),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                minimums = deepcopy(MINIMUMS)
                mutate(minimums)
                with self.assertRaises(GATE.InvalidInput):
                    self.evaluate(recorded(), minimums)

    def test_what_an_update_installed_in_place_runs_is_gated_without_the_computers_own_cpython(self):
        versions, blocked = GATE.evaluate(recorded(cpython="3.12.2"), deepcopy(MINIMUMS), "amd64", wheels_only=True)
        self.assertEqual(blocked, [])
        self.assertNotIn("cpython", versions)
        _, blocked = GATE.evaluate(recorded(cpython="3.11.2", ffmpeg="7.1.2"), deepcopy(MINIMUMS), "amd64", wheels_only=True)
        self.assertEqual(len(blocked), 1)
        _, blocked = self.evaluate(recorded(cpython="3.11.2"))
        self.assertEqual(len(blocked), 1)  # (the image's own CPython is gated as before)

    def test_the_record_must_be_of_this_architecture(self):
        with self.assertRaises(GATE.InvalidInput):
            self.evaluate(recorded("arm64"), arch="amd64")

    def test_the_collector_asks_for_exactly_what_is_gated(self):
        self.assertEqual(set(COLLECTOR.COMPONENTS), set(GATE.PATTERNS))
        self.assertEqual(set(MINIMUMS["components"]), set(GATE.PATTERNS))

    def test_the_command_line_says_no_with_its_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            record_file = Path(directory) / "native-versions.json"
            minimums_file = HERE / "native-minimums.json"
            for record, expected, said in ((recorded(), 0, "PASS:"), (recorded(ffmpeg="7.1.2"), 1, "BLOCKED:"),
                                           ({"schema": 1}, 2, "INVALID INPUT:")):
                with self.subTest(expected=expected):
                    record_file.write_text(json.dumps(record), encoding="utf-8")
                    output = io.StringIO()
                    with redirect_stdout(output), redirect_stderr(output):
                        self.assertEqual(GATE.main([str(record_file), "--minimums", str(minimums_file), "--arch", "amd64"]), expected)
                    self.assertIn(said, output.getvalue())


if __name__ == "__main__":
    unittest.main()
