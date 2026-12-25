#!/usr/bin/env python3
"""Gate the native code the vulnerability scanner cannot see against the minimums kept in the repository.

    check-native-versions.py native-versions.json --minimums native-minimums.json --arch amd64

native-versions.json is what native-versions.py printed inside the image: each component's own words. A version is
read out of them by a pattern of its own, exactly; a component that is below its minimum, or whose version cannot be
read, blocks the image. Every component recorded must have a minimum, and every minimum a component recorded, each
with the reason it is what it is. Exit status: 0 = passed, 1 = blocked, 2 = malformed or incomplete input.

Where the wheels for one Python bundle an older library than the others' (no newer wheel is made for it), `on_python`
names that Python and its own lower minimum: {"3.11": "8.1.3"}. It holds for what an update installed in place runs on
that Python (--wheels-only), and for nothing else: the image, any other Python, and one whose version cannot be read are
held to the minimum itself.

A minimum keeps a release from going out with a library older than the reviewed one; it does not know of an advisory
published later. When one is, raise the minimum to the fixed version (with the reason), and the gate holds every image
to it from then on.
"""

import argparse
import json
from pathlib import Path
import re
import sys

ARCHITECTURES = {"amd64", "arm64"}
VERSION = re.compile(r"\d+(?:\.\d+)+")
PYTHON = re.compile(r"3\.\d+")
# How each component says its version (see native-versions.py), and nothing looser.
PATTERNS = {
    "cpython": re.compile(r"(\d+\.\d+\.\d+)"),
    "ffmpeg": re.compile(r"n?(\d+\.\d+(?:\.\d+)?)"),
    "libvpx": re.compile(r"v(\d+\.\d+\.\d+)"),
    "libopus": re.compile(r"libopus (\d+\.\d+(?:\.\d+)?)"),
    "libdav1d": re.compile(r"(\d+\.\d+\.\d+)"),
    "cryptography-openssl": re.compile(r"OpenSSL (\d+\.\d+\.\d+)(?: .*)?"),
    "pylibsrtp-libsrtp": re.compile(r"libsrtp2 (\d+\.\d+\.\d+)"),
    "pylibsrtp-openssl": re.compile(r"OpenSSL (\d+\.\d+\.\d+)(?: .*)?"),
}


class InvalidInput(ValueError):
    """The record or the minimums cannot safely be interpreted."""


def parse_version(text):
    if not isinstance(text, str) or not VERSION.fullmatch(text):
        raise InvalidInput(f"not a version: {text!r}")
    return tuple(int(part) for part in text.split("."))


def version_of(name, text):
    """The version a component's own words give, or None where they are not what that component says."""
    match = PATTERNS[name].fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


def padded(version, length):
    return version + (0,) * (length - len(version))


def text_value(value, label):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise InvalidInput(f"{label} must be a nonempty string without outer whitespace")
    return value


def below(version, minimum):
    length = max(len(version), len(minimum))
    return padded(version, length) < padded(minimum, length)


def minimums_of(document, python=None):
    """Each component's minimum; `python` ("3.11"): of what the wheels for that Python bring."""
    if not isinstance(document, dict) or set(document) != {"schema", "components"} or document["schema"] != 1:
        raise InvalidInput("minimums must be {schema: 1, components: {...}}")
    components = document["components"]
    if not isinstance(components, dict) or set(components) != set(PATTERNS):
        raise InvalidInput(f"minimums must name exactly: {', '.join(sorted(PATTERNS))}")
    minimums = {}
    for name, entry in components.items():
        if not isinstance(entry, dict) or set(entry) - {"on_python"} != {"minimum", "source", "reason"}:
            raise InvalidInput(f"{name} must have exactly a minimum, a source and a reason (and on_python, where one Python's is lower)")
        text_value(entry["source"], f"{name}.source")
        text_value(entry["reason"], f"{name}.reason")
        minimum = parse_version(entry["minimum"])
        lower = {}
        if "on_python" in entry:
            if name == "cpython" or not isinstance(entry["on_python"], dict) or not entry["on_python"]:
                raise InvalidInput(f"{name}.on_python must name a Python and its minimum")
            for version, text in entry["on_python"].items():
                lower[version] = parse_version(text)
                if not PYTHON.fullmatch(version) or not below(lower[version], minimum):
                    raise InvalidInput(f"{name}.on_python must name a Python as 3.11 is, and a minimum lower than {entry['minimum']}")
        minimums[name] = lower.get(python, minimum)
    return minimums


def evaluate(record, document, arch, wheels_only=False):
    """Each component's version, and what blocks the image. `wheels_only`: of what the wheels bring alone (the libraries an
    update installed in place runs, on a release's runner): the CPython is the computer's own, and is not asked."""
    if arch not in ARCHITECTURES:
        raise InvalidInput(f"unsupported architecture: {arch}")
    python = None
    if wheels_only and isinstance(record, dict) and isinstance(record.get("raw"), dict):
        said = version_of("cpython", record["raw"].get("cpython"))
        python = f"{said[0]}.{said[1]}" if said else None
    minimums = minimums_of(document, python)
    if wheels_only:
        minimums.pop("cpython")
        record = {**record, "raw": {name: text for name, text in record.get("raw", {}).items() if name != "cpython"}} if isinstance(record, dict) and isinstance(record.get("raw"), dict) else record
    if not isinstance(record, dict) or record.get("schema") != 1 or not isinstance(record.get("raw"), dict):
        raise InvalidInput("the record is not what native-versions.py prints")
    if record.get("arch") != arch:
        raise InvalidInput(f"the record is of {record.get('arch')!r}, not {arch}")
    raw = record["raw"]
    if set(raw) != set(minimums):
        raise InvalidInput(f"the record must name exactly: {', '.join(sorted(minimums))}")
    versions, blocked = {}, []
    for name in sorted(raw):
        version = version_of(name, raw[name])
        if version is None:
            blocked.append(f"{name}: cannot read a version from {raw[name]!r}")
            continue
        versions[name] = version
        if below(version, minimums[name]):
            blocked.append(f"{name} {'.'.join(map(str, version))} is below its minimum {'.'.join(map(str, minimums[name]))}")
    return versions, blocked


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise InvalidInput(f"duplicate JSON object key: {key}")
        value[key] = item
    return value


def load_json(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_object)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("record", help="what native-versions.py printed inside the image")
    parser.add_argument("--minimums", required=True)
    parser.add_argument("--arch", required=True, choices=sorted(ARCHITECTURES))
    parser.add_argument("--wheels-only", action="store_true", help="the wheels' own components only (not the CPython): an update installed in place")
    arguments = parser.parse_args(argv)
    try:
        record = load_json(arguments.record)
        versions, blocked = evaluate(record, load_json(arguments.minimums), arguments.arch, arguments.wheels_only)
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidInput) as error:
        print(f"INVALID INPUT: {error}", file=sys.stderr)
        return 2
    for name in sorted(versions):
        print(f"RECORDED: {name} {'.'.join(map(str, versions[name]))} ({record['raw'][name]})")
    for row in blocked:
        print(f"BLOCKED: {row}")
    print(f"{'FAIL' if blocked else 'PASS'}: {arguments.arch}; {len(versions)} bundled native components read; {len(blocked)} blocked.")
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
