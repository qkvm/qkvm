"""On Windows a video worker's Python and PyAV lie in a folder qKVM makes (its runtime), with no compiled files: every start
compiled some sixty modules of the library anew, most of the processor time a start took. qKVM compiles them once, as it makes
the folder, from the sources in it: here, that the worker loads those and compiles next to nothing itself, that each fits its
source and is not used where it does not, and that a worker can neither change one nor put one anywhere its Python looks."""
from __future__ import annotations

from collections.abc import Iterator
import contextlib
import importlib.util
import json
import marshal
from pathlib import Path
import struct
import sys
import threading
import zipfile

import pytest

if sys.platform != "win32":
    pytest.skip("the runtime folder is made on Windows alone", allow_module_level=True)

from qkvm import _video_windows as windows
from qkvm import _video_worker

WITHIN = 120.0  # seconds for a worker to do what a test has it do: room for a slow computer, not a bound of qKVM's
WORKER = Path(_video_worker.__file__).read_text(encoding="utf-8")
HEADER = struct.Struct("!4sIIIIII")


def pyav() -> Path:
    """Where PyAV is installed (the folder its two are copied from)."""
    spec = importlib.util.find_spec("av")
    assert spec is not None and spec.origin is not None
    return Path(spec.origin).resolve().parent.parent


@contextlib.contextmanager
def a_runtime_of_its_own(monkeypatch: pytest.MonkeyPatch, script: Path, package: Path | None = None) -> Iterator[Path]:
    """A runtime folder made for one test, with `script` as its worker, taken away after: never the one other workers use."""
    with monkeypatch.context() as context:
        context.setattr(windows, "_bundle", None)
        try:
            yield windows.bundle(package or pyav(), script)
        finally:
            windows.cleanup_runtime()


def answers(script: Path, asks: bytes = b"") -> bytes:
    """What `script` says as a real video worker (in the runtime there is), given `asks` and then the end of its input."""
    process = windows.AppProcess(pyav(), script)
    timer = threading.Timer(WITHIN, process.kill)
    timer.start()
    try:
        process.stdin.write(asks)
        process.stdin.close()
        said = bytes(process.stdout.read())
        assert process.wait(timeout=WITHIN) == 0, said[-2000:]
        return said
    finally:
        timer.cancel()
        process.kill()
        process.wait(timeout=WITHIN)
        for stream in (process.stdin, process.stdout):
            with contextlib.suppress(OSError):
                stream.close()


def archive_of(root: Path) -> Path:
    """The runtime's library: one archive."""
    (archive,) = root.glob("python*.zip")
    return archive


def library(root: Path) -> dict[str, bytes]:
    """All the runtime's library, by the names in its archive: the sources, and what was compiled of them (`.pyc`)."""
    with zipfile.ZipFile(archive_of(root)) as archive:
        assert archive.testzip() is None and len(set(archive.namelist())) == len(archive.namelist())
        return {name: archive.read(name) for name in archive.namelist()}


# The worker as it is, but it says at its end what it compiled itself: each compile it made (since its first line), and each
# module the archive gave as a source (those from before its first line too).
SAYS_WHAT_IT_COMPILED = WORKER.replace(
    "from __future__ import annotations\n",
    "from __future__ import annotations\nimport sys\nmade = []\n"
    "sys.addaudithook(lambda event, args: made.append(str(args[1])) if event == 'compile' else None)\n",
    1,
).replace('if __name__ == "__main__":\n    main()', "") + '''
main()
made += [str(m.__spec__.origin) for m in list(sys.modules.values()) if getattr(m, "__spec__", None) and ".zip" in str(m.__spec__.origin)]
loaded = len(sys.modules)
import json
sys.stdout.buffer.write(b"@@" + json.dumps([loaded, sorted({name for name in made if name.endswith(".py")})]).encode())
sys.stdout.buffer.flush()
'''


def test_a_worker_compiles_next_to_nothing_itself(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """From its start to its end, a picture made in between. (What is larger than MOST_COMPILED is left as source, and a
    Python newer than these may load a module or two that qKVM does not know of: they cost it time, nothing else. More than a
    few: LOADED in _video_windows.py wants them. PyAV's own sources are small, and stay sources: the same of them.)"""
    script = tmp_path / "worker.py"
    script.write_text(SAYS_WHAT_IT_COMPILED, encoding="utf-8")
    with a_runtime_of_its_own(monkeypatch, script) as root:
        said = answers(script, HEADER.pack(b"QKV1", 3, 64, 64, 32, 5, 64 * 64 * 3) + bytes(64 * 64 * 3))
        ready, picture = HEADER.unpack(said[:28]), HEADER.unpack(said[28:56])
        assert (ready[1], ready[4], picture[1], picture[2:4]) == (0, 1, 3, (64, 64)), said[:56]
        loaded, made = json.loads(said.rsplit(b"@@", 1)[1])
        # (By the runtime's own name: the folder above it may be said in its short form by one and not the other. PyAV's
        # libraries compile a line or two of their own under names that are no file's.)
        parts = [name.replace("\\", "/").partition(f"/{root.name}/") for name in made]
        from_source = [inside for _, found, inside in parts if found]
        sizes = {f"{archive_of(root).name}/{name}": len(data) for name, data in library(root).items()}
        sizes |= {path.relative_to(root).as_posix(): path.stat().st_size for path in (root / "site-packages").rglob("*.py")}
    assert loaded > 100, "the worker loaded less than it ever did: this test looks at something else"
    of_pyav = {name: sizes[name] for name in from_source if name.startswith("site-packages/")}
    unknown = [name for name in from_source if name not in of_pyav and sizes[name] <= windows.MOST_COMPILED]
    assert len(unknown) <= 5, unknown
    assert sum(of_pyav.values()) < 32 * 1024, of_pyav


def test_every_compiled_file_is_qkvms_own_of_the_source_beside_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Made from the runtime's own sources, as the worker's Python would make them there, to be checked against them at each
    load. No compiled file of the installed Python's or PyAV's is in the runtime, and nothing of it but the library's."""
    package = tmp_path / "installed"
    (package / "av" / "__pycache__").mkdir(parents=True)
    (package / "av.libs").mkdir()
    (package / "av" / "__init__.py").write_text("MARK = 'the source'\n", encoding="utf-8")
    planted = marshal.dumps(compile("MARK = 'planted'", "x", "exec"))  # (in a file that Python loads unchecked)
    (package / "av" / "__pycache__" / f"__init__.{sys.implementation.cache_tag}.pyc").write_bytes(importlib.util.MAGIC_NUMBER + b"\1\0\0\0" + bytes(8) + planted)
    with a_runtime_of_its_own(monkeypatch, Path(_video_worker.__file__), package) as root:
        files = library(root)
        loose = [path for path in root.rglob("*") if path.suffix == ".pyc" or path.name == "__pycache__"]
    assert loose == []
    made = {name: data for name, data in files.items() if not name.endswith(".py")}
    assert {"encodings/__init__.pyc", "enum.pyc", "ctypes/__init__.pyc", "logging/__init__.pyc"} <= set(made)
    assert set(made) <= {name + "c" for name in windows.LOADED}
    for name, data in made.items():
        source = files[name[:-1]]
        assert len(source) <= windows.MOST_COMPILED, name
        assert data[:4] == importlib.util.MAGIC_NUMBER, name
        assert int.from_bytes(data[4:8], "little") == 0b11, f"{name}: not one that Python checks against its source"
        assert data[8:16] == importlib.util.source_hash(source), name
        # (Asserts kept, and no __future__ of qKVM's own: as the worker's Python would compile it itself.)
        assert marshal.loads(data[16:]) == compile(source, name, "exec", dont_inherit=True, optimize=0), name


def test_the_library_is_all_there_but_what_no_worker_has_a_use_for(monkeypatch: pytest.MonkeyPatch) -> None:
    """The archive holds the installed library's every source, as it is, but for the packages installed beside it, its own
    tests and the few that make windows or install packages."""
    installed = Path(sys.base_prefix) / "Lib"
    left_out = {"site-packages", "test", "tests", "idlelib", "tkinter", "ensurepip"}
    expected = {name: path for path in installed.rglob("*.py") if not left_out.intersection((name := path.relative_to(installed)).parts)}
    with a_runtime_of_its_own(monkeypatch, Path(_video_worker.__file__)) as root:
        files = library(root)
    assert {name for name in files if name.endswith(".py")} == {name.as_posix() for name in expected}
    assert len(expected) > 300 and all(files[name.as_posix()] == path.read_bytes() for name, path in expected.items())


@pytest.mark.parametrize("source", [b"def (:\n", b"x = 1\0\n", b"(" * 10_000, b"#" * windows.MOST_COMPILED + b"\n"], ids=["wrong", "zero", "deep", "large"])
def test_what_does_not_compile_or_is_too_large_stays_the_source_it_is(source: bytes, tmp_path: Path) -> None:
    """The wall's event loop stands still while a module is compiled: one that is too large for that is each worker's own."""
    archive = tmp_path / "library.zip"
    with zipfile.ZipFile(archive, "w") as made:
        made.writestr("enum.py", source)
        made.writestr("struct.py", b"x = 1\n")
        made.writestr("other.py", b"x = 1\n")  # (no worker loads it)
        windows.compile_loaded(made)
    with zipfile.ZipFile(archive) as made:
        assert sorted(made.namelist()) == ["enum.py", "other.py", "struct.py", "struct.pyc"]
        assert made.read("enum.py") == source


def test_a_compiled_file_that_does_not_fit_its_source_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The worker's Python compares each with its source as it loads it. Here one source was changed after, and the compiled
    file of another module is one of another Python: the worker loads what the sources say."""
    script = tmp_path / "worker.py"
    script.write_text("import reprlib, textwrap\nprint([reprlib.MARK, textwrap.dedent('  x'), textwrap.__file__[-4:]])\n", encoding="utf-8")
    with a_runtime_of_its_own(monkeypatch, script) as root:
        files = library(root)
        files["reprlib.py"] += b"\nMARK = 'changed'\n"
        files["textwrap.pyc"] = b"\0\0\r\n" + files["textwrap.pyc"][4:16] + b"no code of this Python's"
        assert "reprlib.pyc" in files
        with zipfile.ZipFile(archive_of(root), "w") as new:
            for name, data in files.items():
                new.writestr(name, data)
        said = answers(script).decode().strip()
    assert said == "['changed', 'x', 'p.py']"


# Run in the worker after the same lockdown: every right that would let it change what its Python loads, asked of Windows for
# each file and folder of the runtime as they are then (long after qKVM wrote the last of them), then the plain ways.
TRIES = WORKER.replace('if __name__ == "__main__":\n    main()', "") + '''
sys.path.insert(0, sys.argv[1])
import av, ctypes, importlib, json, shutil
from ctypes import wintypes as wt
windows_lockdown()
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
kernel.CreateFileW.restype = ctypes.c_void_p
kernel.CloseHandle.argtypes = [ctypes.c_void_p]
root = os.path.dirname(os.path.abspath(__file__))
import enum
enum_file = os.path.relpath(enum.__file__, root)
def asked(path, right):
    """0 where Windows gives the worker `right` to `path`, else why not (5: access denied)."""
    handle = kernel.CreateFileW(path, right, 7, None, 3, 0x02000000, None)
    if handle == ctypes.c_void_p(-1).value:
        return ctypes.get_last_error()
    kernel.CloseHandle(handle)
    return 0
# FILE_WRITE_DATA or FILE_ADD_FILE, FILE_APPEND_DATA or FILE_ADD_SUBDIRECTORY, FILE_WRITE_EA, FILE_DELETE_CHILD,
# FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER
RIGHTS = (0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000)
files, folders, given, unread = [], [], [], []
for at, inner, names in os.walk(root):
    folders.append(at)
    files += [os.path.join(at, name) for name in names]
for path in files + folders:
    given += [(path, hex(right)) for right in RIGHTS if asked(path, right) != 5]
    if asked(path, 0x80000000):  # (GENERIC_READ: the question is asked right, and of what is there)
        unread.append(path)
def refused(what, *args):
    try:
        what(*args)
    except PermissionError:
        return
    given.append((what.__name__, str(args)))
def planted(path):
    with open(path, "wb") as stream:
        stream.write(b"x")
# Every folder its Python looks in for a module or its compiled file.
looks = {root, os.getcwd(), *sys.path, *sys.path_importer_cache}
for module in list(sys.modules.values()):
    looks.update(getattr(module, "__path__", None) or [])
looks = sorted({os.path.abspath(path) for path in looks})
for path in looks:
    if os.path.isdir(path):
        refused(planted, os.path.join(path, "planted.py"))
        refused(os.mkdir, os.path.join(path, "planted"))
        cache = os.path.join(path, "__pycache__")
        if os.path.isdir(cache):
            refused(planted, os.path.join(cache, "planted." + sys.implementation.cache_tag + ".pyc"))
            refused(os.rename, cache, cache + "-away")
        else:
            refused(os.mkdir, cache)
    elif os.path.exists(path):
        refused(planted, path)
        refused(os.rename, path, path + "-away")
for path in files:
    if path.endswith((".zip", ".py", ".exe", "_ctypes.pyd")):
        refused(planted, path)
        refused(os.remove, path)
outside = [path for path in looks if os.path.basename(root) not in path.split(os.sep)]
print(json.dumps({"given": given[:20], "unread": unread[:5], "outside": outside, "files": len(files), "looks": len(looks),
                  "prefix": sys.pycache_prefix, "compiled": enum_file}), flush=True)
'''


def test_a_worker_can_neither_change_a_compiled_file_nor_put_one_where_its_python_looks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """From inside a real worker, which a flaw in the decoder could take over: a compiled file it could write, in a folder
    every later worker loads from, would be run by each of them. No file or folder of the runtime gives it any right to
    change, replace, remove or add, once all of them are written; and its Python looks nowhere else."""
    script = tmp_path / "worker.py"
    script.write_text(TRIES, encoding="utf-8")

    def everything(root: Path) -> dict[str, bytes | None]:
        return {path.relative_to(root).as_posix(): path.read_bytes() if path.is_file() else None for path in root.rglob("*")}

    with a_runtime_of_its_own(monkeypatch, script) as root:
        before = everything(root)
        said = json.loads(answers(script))
        after = everything(root)
        assert said["compiled"] == f"{archive_of(root).name}\\enum.pyc", "it did not load what qKVM compiled"
    assert said["given"] == [] and said["unread"] == [] and said["outside"] == [] and said["prefix"] is None, said
    assert said["files"] == sum(data is not None for data in before.values()) and said["looks"] >= 8, said
    assert before == after
