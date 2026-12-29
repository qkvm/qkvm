"""Start-up: python -m qkvm [--bind local,tailscale] [--port 8787].

Two small jobs happen here before the program proper (qkvm.cli) is loaded:

* An update installed from inside the app lives in the data folder. Its files are put in
  front of the ones this copy shipped with.
* The wall runs as a child of this process, so that it can be started again after an
  update, and put back on the previous version when a new one will not start.

This file uses nothing but the standard library and is kept as small as it can be: with
_where, which says where the data folder is, it is the part of the program that an in-app
update cannot replace.
"""

# (No "from __future__" line here, which every other file of the program begins with: it is an import like
# any other, and would be looked for in the current folder before the lines below have run.)
import os
import sys


def _here() -> str:
    try:
        return os.getcwd()
    except OSError:  # started in a folder that is gone by now
        return ""


if __name__ == "__main__" and not sys.flags.safe_path and sys.path and sys.path[0] in ("", _here()):
    # Typed as `python -m qkvm`, the folder it is typed in is the first place Python looks in for everything
    # that is imported from here on: a file called json.py lying there (in Downloads, on a share) would be
    # run in its place, by this part of the program, before it had done anything at all. This program is
    # found already; nothing else it needs lies in that folder. (`python -P -m qkvm` does not look there in
    # the first place, and is what the guide says to type. Only that keeps out a file that Python itself
    # loads to find a module named with -m, before the first line here has run: types.py on every version,
    # and more on the older ones. From here on, nothing is taken from that folder.)
    del sys.path[0]

import errno  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import signal  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

# (_where is imported where the data folder is asked for, not here: an update's own copy of this file is loaded by its
# _libs under a name of its own, for its rules, and is then no part of the package to import from.)

RESTART = 75  # exit status with which the wall asks to be started again
CHILD = "QKVM_CHILD"  # set in the environment of the process that actually serves
NO_CONSOLE = "QKVM_NO_CONSOLE"  # "1" in its environment where what it prints goes nowhere (its stdout a real nowhere, below)
QUICK = 30.0  # a new version that dies within this many seconds of starting is rolled back
ASKS = ("stop", "restart", "status")  # about the copy that runs already (see cli.py): no wall of their own is started
CONTAINER = "QKVM_CONTAINER"  # set in the image, where a new version is a new image and nothing in the volume is run
VERSION = re.compile(r"\d+\.\d+(\.\d+)?")  # what an installed update is called, and so the name of its folder
TOLD: "list[str]" = []  # what this start said before the program proper sets up its log: handed to it, for the log (main)


def data_dir(argv: list[str]) -> Path:
    """Where settings (and installed updates) live: the value of -d / --data-dir, or the folder qKVM keeps at home."""
    # (Read the way the program itself reads its options, which takes no shortened names: an option the two
    # understood differently sent this part to another folder than the program.)
    said: list[str] = []
    value_of = None  # the option whose value the next word is
    for arg in argv:
        if value_of is not None:
            said.append(arg)
            value_of = None
        elif arg in ("-d", "--data-dir"):
            value_of = arg
        elif arg.startswith("--data-dir="):
            said.append(arg.split("=", 1)[1])
        elif arg.startswith("-d") and not arg.startswith("--") and len(arg) > 2:
            said.append(arg[2:].removeprefix("="))
    if len(said) > 1:
        # Given twice, this part took the first and the program the last: an update of one folder was run for the wall of
        # the other. Neither takes it; the program says the same.
        print("qkvm: --data-dir is given more than once: give it once", file=sys.stderr, flush=True)
        raise SystemExit(2)
    # (Given and empty, it is the folder at home to the program: so it is here, and not "this folder".)
    from ._where import default_data_dir

    return Path(said[0]) if said and said[0] else default_data_dir()


LIBRARIES = "libraries.json"  # beside an update's package, where it brings libraries of its own (update.py, _libs.py)
MAX_LIBRARIES_NOTE = 1_000_000  # bytes: the note names some thirty libraries, a few kilobytes


def target() -> str:
    """This Python, as a release's list of libraries names what its builds are for: cp314-win-amd64, cp313-linux-x86_64,
    cp312-linux-aarch64. Any other Python is named all the same (a free-threaded one with a t, a 32-bit one, one without
    glibc), and no release has a build for it."""
    import sysconfig

    name = f"{'cp' if sys.implementation.name == 'cpython' else sys.implementation.name}{sys.version_info[0]}{sys.version_info[1]}"
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        name += "t"
    where = sysconfig.get_platform()
    if sys.maxsize <= 2**32 and where.endswith(("x86_64", "amd64", "aarch64", "arm64")):
        where += "-32bit"  # (a 32-bit Python on a 64-bit system names the system)
    if where.startswith("linux"):
        asked = getattr(os, "confstr", None)  # (Linux has it; the types of Windows do not)
        try:
            libc = (asked("CS_GNU_LIBC_VERSION") if asked else "") or ""
        except (ValueError, OSError):
            libc = ""
        if not libc.startswith("glibc"):
            where += "-nonglibc"  # (musl, as on Alpine)
    return f"{name}-{where}"


def made_for(version_folder: Path) -> "str | None":
    """The Python an update's libraries were brought for, as `target` names it; None where it brought none (installed by an
    updater that brings none). ValueError where its note cannot be read."""
    note = version_folder / LIBRARIES
    try:
        with open(note, "rb") as stream:
            text = stream.read(MAX_LIBRARIES_NOTE + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("cannot be read") from None
    try:
        said = json.loads(text) if len(text) <= MAX_LIBRARIES_NOTE else None
    except (ValueError, RecursionError):
        said = None
    if not isinstance(said, dict) or not isinstance(said.get("target"), str):
        raise ValueError("cannot be read")
    return str(said["target"])


_folders: list[Any] = []  # (this copy's _folders.py, once loaded)


def own_folders() -> Any:
    """This copy's _folders.py (who may change a folder on Windows), loaded from beside this file under a name of its own.

    Not imported as qkvm._folders: what this part loads under the package's names stays loaded, as installed, for the whole
    process, and an update's code that asks for qkvm._folders is to get its own. (An update's cli that asked 0.2.0's
    _where for names it did not have never started.) This part's own judgement of an update is the installed copy's.
    """
    if not _folders:
        import importlib.util

        spec = importlib.util.spec_from_file_location("qkvm-starter-folders", Path(__file__).with_name("_folders.py"))
        if spec is None or spec.loader is None:
            raise ImportError("_folders.py is not beside the starter")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _folders.append(module)
    return _folders[0]


def own(path: Path) -> bool:
    """Whether what is at `path` is this user's, and nobody else's to write."""
    return not_own(path) is None


def not_own(path: Path, found: "os.stat_result | None" = None) -> str | None:
    """Why what is at `path` is not this user's alone to write, in a few words; None where it is. (`found`: what not_whole
    found there, in a folder judged already and not through a link: on POSIX it is not asked again, and on Windows the drive
    it is on, the folder's, is not asked about again.)"""
    if sys.platform == "win32":
        # By its owner and its ACL, as a storage key is judged (_vault_windows.validate_private): SYSTEM and the Administrators
        # count as this user. It said "fine" without looking, and any user of the computer could have an update run as the wall.
        try:
            why = own_folders().not_alone(path, drive_known=True) if found is not None else own_folders().not_alone(path)
        except Exception:  # (missing, unreadable, not Python, raising at import, or failing when asked: any of them)
            return "cannot be looked at"  # (this copy without a _folders.py that works: nothing in the data folder is run on its word)
        return None if why is None else str(why)
    try:
        found = path.stat() if found is None else found
    except OSError:
        return "cannot be looked at"
    if found.st_uid != os.getuid():
        return "belongs to another user"
    return "can be written to by others" if found.st_mode & 0o022 else None


def a_link(found: "os.stat_result") -> bool:
    """Whether what was found (lstat, or a folder's entry not followed) is a link: a symlink, or on Windows any reparse point
    that names another place (a junction; WSL's links), which is what the name-surrogate bit of its tag says."""
    return stat.S_ISLNK(found.st_mode) or bool(getattr(found, "st_file_attributes", 0) & 0x400 and getattr(found, "st_reparse_tag", 0) & 0x20000000)


def not_whole(package: Path) -> "tuple[Path, str] | None":
    """The first file or folder in the update's package that is a link, or not this user's alone to write, with why; None
    where there is none.

    All of it is run or served, by the account that holds every device password: the starter judged the package's folder
    and not what is in it, and a file in it that another account may change, or one that is a link to another place, had
    that account's code run (the first review of 0.2.1, I3). Nothing is followed: a link in it is refused, whatever it leads
    to. (This copy's own package, with what Python writes beside its code, about a hundred entries: well under a millisecond
    on Linux, a few milliseconds on Windows, where each entry's ACL is read.)
    """
    pending = [package]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as listing:
                entries = list(listing)
        except OSError:
            return folder, "cannot be looked at"
        for entry in entries:
            path = Path(entry.path)
            try:
                found = entry.stat(follow_symlinks=False)
            except OSError:
                return path, "cannot be looked at"
            why = "is a link" if a_link(found) else not_own(path, found)
            if why is not None:
                return path, why
            if stat.S_ISDIR(found.st_mode):
                pending.append(path)
    return None


def not_own_way(data: Path, leads: "list[Path] | None" = None) -> "tuple[Path, str] | None":
    """The first of the data folder and the links on the way to it (this copy's _folders.way) that is not this user's alone,
    with why; None where none is. "cannot be looked at" where the way cannot be followed to its end, or judged at all.

    Whoever may write the data folder may rename updates/ and put one of their own in its place between the look and the
    run, and whoever may change a link on the way may point it at a folder of theirs: the update's own folders, private,
    were run all the same (the round 4 review, M4). By not_own's rule; a link on POSIX by its owner (its own mode is
    nothing: whoever owns it may not change it either, but it is theirs to remove and make again, which the folder it lies
    in allows its owner), as a link on Windows is by its own ACL (not_own). `leads`: is given all that was judged, the folder
    itself last.
    """
    try:
        found, whole = own_folders().way(data)
    except Exception:  # (this copy without a _folders.py that works: nothing in the data folder is run on its word)
        return data, "cannot be looked at"
    if not whole:
        return data, "cannot be looked at"
    if leads is not None:
        leads += found
    for place in found:
        try:
            if sys.platform != "win32" and os.path.islink(place):
                why = None if os.lstat(place).st_uid in (os.getuid(), 0) else "belongs to another user"
            else:
                why = not_own(place)
        except OSError:
            why = "cannot be looked at"
        if why is not None:
            return place, why
    return None


def not_own_place(data: Path, *inside: Path) -> "tuple[Path, str] | None":
    """The first of the data folder with the way to it (not_own_way) and the places `inside` it, in this order, that is a link
    or not this user's alone to write, with why; None where none is. (A link on the way is judged there; inside, any is
    refused.) Asked by a start before it runs an update (active_update), and by the installer before it puts one there, loads
    it and names it (update.Updater._alone): one judgement, so that none is installed where none would be run."""
    refused = not_own_way(data)
    if refused is not None:
        return refused
    for path in inside:
        try:
            why = "is a link" if a_link(os.lstat(path)) else not_own(path)
        except OSError:
            why = "cannot be looked at"
        if why is not None:
            return path, why
    return None


def made(path: Path, append: bool = False) -> int:
    """os.open of a file the starter writes into the data folder: what it makes is its owner's alone from its first moment, on
    Windows by this copy's _folders.open_private (whatever the folder gives: the round 4 review, M1), on POSIX by its mode.
    `append`: written on where it is there; otherwise made, and not there before (FileExistsError)."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_EXCL)
    if sys.platform == "win32":
        try:
            return int(own_folders().open_private(path, flags))
        except OSError:
            raise
        except Exception:  # (this copy without a _folders.py that works: made as the folder gives, which the start says)
            pass
    return os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)


REPLACE_WAITS = (0.1, 0.2, 0.4, 0.8, 1.6)  # seconds between the tries of a replace refused while the file is open elsewhere


def written(file: Path, text: str, still: "Any" = None) -> bool:
    """Put `text` in `file`: in one piece or not at all, and its owner's alone, whatever the shell this was started from lets others do.

    `still`: asked before every try after the first (a replace refused while another handle reads the file); where it says
    no (the file is no longer what `text` was made from: another program wrote it meanwhile), nothing is written, and
    False is answered. True: written."""
    being_written = file.with_name(file.name + ".new")
    try:
        being_written.unlink()  # (left by a start that was cut off: made anew, its own)
    except FileNotFoundError:
        pass
    descriptor = made(being_written)
    with os.fdopen(descriptor, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())  # on the disk before it takes the name: a power cut leaves zeros of the length of what never got there
    if sys.platform != "win32":
        os.chmod(being_written, 0o600)  # (it may have been there already, from a start that was cut off, as somebody else's to write)
    for wait in (*REPLACE_WAITS, None):
        try:
            os.replace(being_written, file)
            break
        except PermissionError:
            # On Windows a file that another handle has open (the program reading the note at this very moment) cannot be
            # replaced; the reader lets go within moments. The one try there was left the update on trial without a word.
            if wait is None:
                raise
            time.sleep(wait)
            # ...and the reader may be the program, or `qkvm --roll-back`, about to write the note itself: what it wrote
            # meanwhile is never put back to what was read before (the review of 0.4.0's last round, M1).
            if still is not None and not still():
                try:
                    being_written.unlink()
                except OSError:
                    pass
                return False
    if sys.platform != "win32":  # ...and the name, in its folder (Windows has no such asking: its journal keeps a rename whole)
        try:
            folder = os.open(file.parent, os.O_RDONLY)
        except OSError:
            return True  # (written all the same: what is not certain is only that a power cut this very moment keeps it)
        try:
            os.fsync(folder)
        except OSError:
            pass
        finally:
            os.close(folder)
    return True


def version_of(package: Path) -> tuple[int, ...] | None:
    """The version a copy of the qkvm package says it is, without importing it."""
    try:
        text = (package / "_version.py").read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r'__version__\s*=\s*"(\d+)\.(\d+)(?:\.(\d+))?"', text)
    return tuple(int(part or 0) for part in match.groups()) if match else None


def newer(version: str) -> bool:
    """Whether a version, by its name (VERSION), is newer than this copy."""
    shipped = version_of(Path(__file__).parent)
    named = [int(part) for part in version.split(".")]
    return shipped is None or tuple(named + [0] * (3 - len(named))) > shipped


def note(data: Path) -> dict[str, object] | None:
    """What `updates/current.json` says, as far as it is plain values; None where it cannot be read ({}: read, and no record).

    Only what is a text, a number, yes, no or nothing is handed on. The note is compared and written again
    by whoever asks for it, and something nested deep beside a proper version can be read and then neither
    compared nor written: that was an error in the starter half a minute into a start, and the wall
    stopped with it.
    """
    try:
        current = json.loads((data / "updates" / "current.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(current, dict):
        return {}
    return {key: value for key, value in current.items() if value is None or isinstance(value, (str, int, float, bool))}


def pointer(data: Path) -> dict[str, object] | None:
    """What `updates/current.json` says, where it names a version as one is named; None otherwise."""
    current = note(data)
    if current is None or not isinstance(current.get("version"), str) or not VERSION.fullmatch(str(current["version"])):
        return None  # "../elsewhere", or "1.2.3.tmp" (what a half-unpacked one is called): not a version, and not run
    return current


def passed_over(updates: Path, place: Path, why: str) -> None:
    """Say why the update in `updates` is not run: to whoever started this, and for the log (main)."""
    line = f"the update in {updates} is not used: {place} {why}. This runs the version that was installed with the program."
    print(f"qkvm: {line}", file=sys.stderr, flush=True)
    TOLD.append(line)


def active_update(data: Path, tell: bool = False) -> Path | None:
    """The qkvm folder of the installed update, if there is one, it is newer than this copy, and it is to be run.

    Not in a container: there a new version is a new image, the program installs none, and what lies in
    the volume is not code. And only where the folders it lies in are this user's own and nobody else's to
    write: `sudo qkvm --disable-2fa NAME`, typed by an administrator about a service's data folder, would
    otherwise run, as root, what the service's account (or whoever got to write there) put in it. `tell`:
    say so where an update is passed over for that.
    """
    current = pointer(data)
    if current is None or os.environ.get(CONTAINER) == "1":
        return None
    updates = data / "updates"
    package = updates / str(current["version"]) / "qkvm"
    installed, shipped = version_of(package), version_of(Path(__file__).parent)
    if installed is None or shipped is None or installed <= shipped:
        return None  # nothing usable, or this copy has since been replaced by something newer
    # The data folder and the way to it first; the folders it lies in and its pointer, none of them a link (the package's own
    # folder, followed, would have the walk go where the link leads); then all that is in the version's folder: its package,
    # and the libraries it brought (lib/) with their note.
    refused = not_own_place(data, updates, updates / "current.json", package.parent, package) or not_whole(package.parent)
    if refused is None:
        # Libraries brought for another Python do not load under this one (a Python upgraded under the update, or a copy of
        # this program installed with another Python over the same data folder): this copy's own files run instead.
        try:
            made, here = made_for(package.parent), target()
        except ValueError as ex:
            refused = package.parent / LIBRARIES, str(ex)
        else:
            if made is not None and made != here:
                refused = package.parent / LIBRARIES, f"names libraries for {made}, and this Python is {here}"
    if refused is not None:
        if tell:
            passed_over(updates, *refused)
        return None
    return package


HELD: "list[int]" = []  # the file of the update this process runs that is open until it ends (held_update)
LOOKS = 3  # times an update is opened and looked at, where the way to it changes meanwhile, before the installed version runs


def held_update(data: Path, tell: bool = True) -> Path | None:
    """active_update, for the process that then runs it: on Windows with the update held where it lies until this process ends.

    The folders above the data folder are not judged: on a drive other than the system's most are open to others, who can put
    another data folder in its place between the look and the load, or later, while the wall loads what it needs and starts
    its video workers. But no folder above an open file can be renamed or removed. So the update's _version.py is opened
    first, then the folder it truly lies in is judged, then it is run from there, and the file stays open.

    It is run only where that folder is the one the way to `data` leads to when it is judged, and the version the one named
    there (lies_in): whoever may change the way could have had one folder opened and another judged. Where it is not, or the
    file could not be opened, all of it is done again, LOOKS times in all, and then this copy's own version runs, which is
    said (where `tell`). So does whatever else goes wrong here. One thing leaves a start as it was before the hold: a Windows
    that does not say where the file lies (lies_in). Elsewhere an open file holds nothing: there it is active_update alone.
    """
    if sys.platform != "win32":
        return active_update(data, tell)
    missed: "tuple[Path, str] | None" = None
    for _ in range(LOOKS):
        current = pointer(data)
        if current is None or os.environ.get(CONTAINER) == "1":
            break
        version = str(current["version"])
        inside = Path("updates", version, "qkvm", "_version.py")
        try:
            held = os.open(data / inside, os.O_RDONLY | os.O_BINARY)
        except OSError as ex:
            if isinstance(ex, FileNotFoundError) and not newer(version):
                break  # (deleted by hand, and older than this copy: it would not be run, and nothing is missed)
            missed = data / inside, "cannot be opened"
            continue
        update = None
        try:
            missed = data, "did not lead to one and the same update while it was looked at"
            folder, refused = lies_in(held, data, inside)
            if refused is not None:
                if tell:
                    passed_over(data / "updates", *refused)
                return None
            if folder is not None:
                found = active_update(folder, tell)
                if found is None or found.parent.name == version:
                    update = found
                    return update
        except Exception:
            missed = data / "updates", "cannot be looked at"
        finally:
            if update is None:
                os.close(held)
            else:
                HELD.append(held)
    if missed is not None and tell:
        passed_over(data / "updates", *missed)
    return None


def update_run(data: Path) -> "dict[str, object] | None":
    """What the note says of the update that a start runs, for the starter: judged as its child judges it (held_update), with
    nothing said and nothing held. None where the installed version runs: by the note alone, an update the child passed over was
    taken for one that ran, and for proven once the installed version had stayed up, or was gone back from untried."""
    found = held_update(data, tell=False)
    while HELD:  # (the starter itself runs none)
        os.close(HELD.pop())
    return pointer(data) if found else None


def lies_in(held: int, data: Path, inside: Path) -> "tuple[Path | None, tuple[Path, str] | None]":
    """The data folder to judge and to run the update from whose file, `inside` it, is open (`held`): the one it truly lies in,
    which stays where it is from then on. Or, as the second, why it is not run; neither, where that is not the folder the way to
    `data` leads to by now. `data` itself where that is the path it truly has, and where Windows does not say which one it has
    (some drives made by a program): then as given, as before."""
    try:
        whole = own_folders().path_of(held)
    except Exception:  # (or this copy's _folders.py cannot ask)
        return data, None
    plain = own_folders().as_written(whole)
    if os.path.abspath(data / inside) in (plain, whole):
        return data, None  # (no link is on the way, and none can be put there while the file is open)
    leads: "list[Path]" = []
    refused = not_own_way(data, leads)
    if refused is not None:
        return None, refused
    to, true = str(leads[-1]), Path(whole if plain is None else plain)
    if os.path.normcase(true) != os.path.normcase(os.path.join(own_folders().as_written(to) or to, inside)):
        return None, None
    other = not_by_its_path(data, str(Path(whole).parents[3]), own_folders().longest_path(os.path.dirname(os.path.dirname(whole))))
    if other is not None:
        return None, (other[0], f"{other[1]}; {other[2]}")
    return true.parents[3], None


def not_by_its_path(data: Path, whole: str, longest: int) -> "tuple[Path, str, str] | None":
    """On Windows, the data folder that `data` leads to, why no update is run from it by the path it truly has (`whole`), and what
    to do; None where one is. `longest`: characters in the longest path of the update's files in `whole`. Asked by a start (lies_in),
    and by the installer before it downloads one and before it tries it (update.Updater._alone): one judgement, as not_own_place.

    Behind a link an update could be run by the other path, which may be the shorter one, but can be led elsewhere at any
    moment. Given by the path it truly has, in whatever capitals, the folder is as it always was."""
    plain = own_folders().as_written(whole)
    if os.path.normcase(os.path.abspath(data)) in (os.path.normcase(whole), os.path.normcase(plain or whole)):
        return None
    folder, root = Path(plain or whole), Path(whole).anchor
    to = (own_folders().as_written(root) or root) + "qkvm"
    # (Not "or name it by its own path": where Windows is not set to take long paths, an update cannot even be written there.)
    to_do = f"with qKVM stopped, move that folder to a shorter path, {to} say, and {folder.name}.keys beside it, which holds its storage key, to {to}.keys; then start qKVM with the new path in --data-dir"
    if plain is None:
        return folder, "is reached by another path, and has a name on its own that ends in a dot or a space", to_do
    most, limit = longest - len(whole) + len(plain), own_folders().LONGEST
    if most <= limit:
        return None
    return (
        folder,
        f"is reached by another path, and its own is too long: the update's files there have paths of up to {most} characters, and Windows loads no library by one of more than {limit}",
        to_do,
    )


def proven(data: Path, version: object) -> None:
    """Note with the installed update that it has started and stayed up: from here on, a start that ends badly is not its doing."""
    file = data / "updates" / "current.json"
    current = pointer(data)
    if current is None or current["version"] != version or current.get("proven") is True:
        return
    try:
        # (Looked at once more, as late as can be: the program may have installed a newer one in this very
        # moment, and what it wrote is not to be put back to what was read before.)
        if pointer(data) == current:
            written(file, json.dumps({**current, "proven": True}), still=lambda: pointer(data) == current)
    except OSError as ex:
        # Then it is on trial once more at the next start: nothing worse, and said.
        noted(data, f"the updated version ({version}) started and stayed up, but that could not be written down ({ex.strerror or ex}): it is on trial again at the next start")


def noted(data: Path, line: str) -> None:
    """Say it where the program is started from, and in its log: who looks for why the version changed looks there."""
    print(f"qkvm: {line}", file=sys.stderr, flush=True)
    try:
        with os.fdopen(made(data / "qkvm.log", append=True), "a", encoding="utf-8") as log:
            log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')},000 WARNING qkvm: {line}\n")
    except OSError:
        pass


def roll_back(data: Path) -> bool:
    """Go back to the version that ran before the last update. False if there was no update."""
    file = data / "updates" / "current.json"
    current = note(data)
    if not current:
        # It cannot be read, or what is read is no record: no update is noted, and there is nothing to go back
        # from. (Which of the two a note of brackets nested a hundred thousand deep is depends on the Python: most
        # give up on it, the newest on Linux reads it without a word, as a list. Taken for a note with nothing in
        # it, it was deleted and "gone back" was said, on that Python alone.)
        return False
    previous = current.get("previous")
    if isinstance(previous, str) and VERSION.fullmatch(previous):
        # In one piece or not at all: cut off halfway, it would name no version, and the next start would run neither.
        # The one gone back to is on trial again only if it never got through one: a version that ran is
        # not taken back for a start that ends badly, and one that never did is, as far as the shipped files.
        if not written(file, json.dumps({"version": previous, "previous": None, "proven": current.get("previous_proven") is True}), still=lambda: note(data) == current):
            raise OSError(errno.EAGAIN, "the update's note was changed by another program meanwhile: nothing was changed, try again")
    else:
        file.unlink(missing_ok=True)  # back to the files this copy shipped with
    return True


def gone_back(data: Path) -> bool:
    """`roll_back`, for the starter itself: where it cannot be written down (a full disk), that is said, and the version stays."""
    try:
        return roll_back(data)
    except OSError as ex:
        print(f"qkvm: the updated version did not start, and going back to the previous one could not be written down ({ex.strerror or ex})", file=sys.stderr, flush=True)
        return False


# On Linux with glibc the wall's process grew 1 to 3 MB an hour in the soaks while Python's own memory stayed level: memory
# freed and kept by malloc, fragmented over its arenas (one malloc_trim(0) took a farm wall from 488 to 321 MB). The wall is
# started with two arenas, and a trim threshold of its own: set, it is also fixed (glibc's own grows to 32 MB, and with it the
# size from which a block is a mapping of its own, given back whole when it is freed). Whoever runs the wall and set either
# keeps their own. (The starter itself stays at some 14 MB.) A farm wall of 250 stand-ins, 2.5 hours: 255 MB as glibc comes,
# 226 with two arenas alone, 192 with the threshold too, and the same 193 with a threshold of 1 MB; growing 6, 10, 3 MB an hour.
# Its cost: any threshold set also holds the size from which a block is a mapping of its own at 128 KB, so every picture of
# a real KVM's size (200 KB) is one; served 40 a second, 3.70 ms of CPU each against 3.52 as glibc comes (and 3.72 with
# 1 MB, which holds that size alike): about one hundredth of a core more. A larger mapping size would bring back the heap.
ARENAS = 2
TRIM_THRESHOLD = 131072  # bytes: glibc's own as it starts, held there


def allocator(environment: "dict[str, str]") -> None:
    """Into the wall's environment, on Linux with glibc: MALLOC_ARENA_MAX and MALLOC_TRIM_THRESHOLD_, each where it is not set."""
    asked = getattr(os, "confstr", None)  # (Linux has it; the types of Windows do not)
    if not sys.platform.startswith("linux") or asked is None:
        return
    try:
        libc = asked("CS_GNU_LIBC_VERSION") or ""
    except (ValueError, OSError):
        libc = ""
    if libc.startswith("glibc"):  # (musl, as on Alpine, has neither, nor needs them)
        environment.setdefault("MALLOC_ARENA_MAX", str(ARENAS))
        environment.setdefault("MALLOC_TRIM_THRESHOLD_", str(TRIM_THRESHOLD))


def supervise(argv: list[str]) -> int:
    """Run the wall as a child process, starting it again whenever it asks for that."""
    # The child is this program, from the folder this copy of it lies in, and from nowhere else: `python -m`
    # by itself looks in the folder the command was typed in first, and a file called json.py lying there
    # (in Downloads, in /tmp, on a share) was run as the account that holds every device password.
    if sys.platform != "win32":
        os.umask(0o077)  # what this part writes into the data folder is its owner's alone, like what the program writes
    here = str(Path(__file__).resolve().parent.parent)
    path = os.pathsep.join(part for part in (here, os.environ.get("PYTHONPATH", "")) if part)
    environment = {**os.environ, CHILD: "1", "PYTHONPATH": path}
    allocator(environment)
    data = data_dir(argv)
    told_to_stop: list[int] = []  # not empty once somebody has said so: a service manager, or a person with Ctrl+C
    # Started without a window (pythonw, a scheduled task) this process has nowhere to print to, and a child
    # that inherits "nowhere" from it gets a handle that fails on the first line. It is given a real nowhere.
    stdout = subprocess.DEVNULL if sys.stdout is None else None
    stderr = subprocess.DEVNULL if sys.stderr is None else None
    # And told so: given that nowhere it has a stdout, and took it for a console (a setup code went to it, and the log said it
    # was shown: the round 5 review).
    environment[NO_CONSOLE] = "1" if sys.stdout is None else ""
    while True:
        started = time.monotonic()
        # stdin is a pipe that is never written to: the child watches it to notice if this process dies.
        child = subprocess.Popen([sys.executable, "-P", "-m", "qkvm", *argv], env=environment, stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
        on_trial = update_run(data)  # the update this start runs, where it runs one

        # (Its type is written as text: without the "from __future__" line a type is worked out where it
        # stands, here at every start of the wall, and nothing in this part is to depend on that going well.)
        def stop(number: int, _frame: object, child: "subprocess.Popen[bytes]" = child) -> None:
            # `docker stop` sends SIGTERM to this process only, a service manager to both; hand it to the
            # child so it can close its listeners properly instead of being cut off when we exit.
            told_to_stop.append(number)
            child.terminate()

        signal.signal(signal.SIGTERM, stop)
        try:
            if on_trial is not None and on_trial.get("proven") is not True:
                try:
                    status = child.wait(QUICK)
                except subprocess.TimeoutExpired:
                    # It started and stayed up. What ends a later start badly (no memory left, a full disk,
                    # a crash somebody can cause) is not this version failing to start: it is kept.
                    proven(data, on_trial["version"])
                    status = child.wait()
            else:
                status = child.wait()
        except KeyboardInterrupt:
            # Ctrl+C reaches the child as well; let it shut down cleanly.
            told_to_stop.append(signal.SIGINT)
            status = child.wait()
        if told_to_stop:
            # The child then ends as a process does that a signal ended, with a status that says so. That is
            # what was asked for: not a failure to report, not a reason to start again or to undo an update.
            return 0
        if status == RESTART:
            continue
        crashed = status not in (0, 2)  # 2 is "could not start": bad option, port taken, already running
        now = update_run(data)
        if crashed and time.monotonic() - started < QUICK and now is not None and now.get("proven") is not True and gone_back(data):
            noted(data, f"the updated version ({now['version']}) did not start; going back to the previous one")
            continue
        return status


WSAECONNRESET = 10054  # Windows: "An existing connection was forcibly closed by the remote host"


def quiet_resets() -> None:
    """On Windows, no ERROR line and traceback in the log for a connection the other end reset as it was being closed.

    Windows' event loop closes a connection with a shutdown() of its socket first (its connection-lost callback), and that
    raises WinError 10054 where the other end had reset it already: a browser or a device that dropped it. The loop then
    logs the error that nobody did anything about, with its traceback, three times an hour in a soak. Exactly that case is
    let pass; every other error of the loop is logged as before. (On the loop, not as a filter of its logger: the program's
    logging clears those as it sets itself up.) A Python whose loop has no such callback is left as it is."""
    try:
        from asyncio import proactor_events

        the_callback = proactor_events._ProactorBasePipeTransport._call_connection_lost.__code__  # type: ignore[attr-defined]
        loop = proactor_events.BaseProactorEventLoop
        logged = loop.default_exception_handler
    except Exception:  # (named otherwise in some later Python: nothing is changed, and the line is logged as it was)
        return
    if getattr(logged, "qkvm_quiets_resets", False):
        return  # (put on already: by this starter, and now by the wall as well, for a wall whose starter has none)

    def handler(self: Any, context: "dict[str, Any]") -> None:
        found = context.get("exception")
        # (Only where it replaced nothing: the callback runs the program's own connection_lost() first, and an error there
        # becomes the 10054's __context__ when the shutdown in its `finally` then fails too. That error is the program's.)
        if isinstance(found, ConnectionResetError) and getattr(found, "winerror", None) == WSAECONNRESET and found.__context__ is None and found.__cause__ is None:
            last = found.__traceback__
            while last is not None and last.tb_next is not None:
                last = last.tb_next
            if last is not None and last.tb_frame.f_code is the_callback:
                return  # (raised by the callback's own shutdown(): nothing of the program's was under way)
        logged(self, context)

    handler.qkvm_quiets_resets = True  # type: ignore[attr-defined]
    loop.default_exception_handler = handler  # type: ignore[method-assign]


def main() -> int:
    argv = sys.argv[1:]
    passthrough = {"-h", "--help", "--version", "--reset-password", "--disable-2fa", "--roll-back"}
    # A restore from a backup (cli.restore_from) is a command of its own, run here and with this copy's own program: not as the
    # starter's child, whose input is a pipe (the key it asks for could not be typed), nor with an update's code from the folder.
    restoring = any(arg == "--restore" or arg.startswith("--restore=") for arg in argv)
    if os.environ.get(CHILD) != "1" and not restoring and not passthrough.intersection(argv) and argv[:1] not in ([word] for word in ASKS):
        return supervise(argv)

    if "--roll-back" in argv:
        if sys.platform != "win32":
            os.umask(0o077)
        try:
            went_back = roll_back(data_dir(argv))
        except OSError as ex:
            print(f"qkvm: could not go back to the previous version: {ex.strerror or ex}", file=sys.stderr, flush=True)
            return 1
        print("Back on the previous version." if went_back else "No update is installed; nothing to roll back.")
        return 0

    # A question about the copy that runs is answered by this copy's own files, and so is one about the
    # program itself (--help, --version). Nothing that lies in the folder it is asked about is run: whoever
    # asks may be more than whoever owns that folder.
    asking = argv[:1] in ([word] for word in ASKS) or bool({"-h", "--help", "--version"}.intersection(argv))
    update = None if asking or restoring else held_update(data_dir(argv))
    if update is not None:
        if sys.platform != "win32":
            # What Python writes beside the update's code (__pycache__) is judged with it at the next start: made as the shell
            # this was typed in lets others write (a group, under umask 002), it had every later start pass the update over.
            os.umask(0o077)
        import qkvm

        qkvm.__path__.insert(0, str(update))
    if sys.platform == "win32":
        quiet_resets()
    from qkvm.cli import main as run

    # (Handed over only where something was said: then it runs this copy's own program, never an update's, which may be of
    # a version that takes no such thing.)
    return run(argv, starter_said=tuple(TOLD)) if TOLD else run(argv)


if __name__ == "__main__":
    sys.exit(main())
