# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of remove_empty_dir and check_removable: the cases of the brief, and
# the algorithm against both backends with failures, races and unusual
# metadata injected through a wrapping backend, mirrored from the Rust crate.
#
# Authors: Chris Morrison
#
# Copyright (C) 2026 Xanagobe Development Operations
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see https://www.gnu.org/licenses/.
# ***************************************************************************

"""Tests of junk_cleaner._remove_empty."""

from __future__ import annotations

import ast
import builtins
import copy
import dataclasses
import dis
import errno
import functools
import importlib
import inspect
import os
import pickle
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager, suppress
from pathlib import Path
from types import FrameType, SimpleNamespace
from typing import Any

import pytest

from junk_cleaner import (
    ContainsNonJunkError,
    DataError,
    FileKind,
    IncompleteCleanError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    NotADirectoryError,
    NotAFileError,
    PathNotFoundError,
    Platform,
    RemoveOutcome,
    RuleKind,
    _is_junk,
    _remove_empty,
    check_clean,
    check_removable,
    classify_name,
    clean_dir,
    find_directory,
    remove_empty_dir,
)
from junk_cleaner._appledouble import BLANK_FORK
from junk_cleaner._backend import (
    BEING_DELETED,
    IN_USE,
    UNIDENTIFIED,
    BeingDeletedError,
    Excerpt,
    HeldOpenError,
    Meta,
)
from junk_cleaner._clean_dir import CleanOutcome, _clean
from junk_cleaner._remove_empty import (
    _TOO_LONG,
    MAX_RELISTS,
    FdBackend,
    PathBackend,
    _as_win32_names,
    _canonical,
    _deletion_denied,
    _descriptor_path,
    _enclosing_unsafe,
    _f_getpath,
    _Identity,
    _meta_of,
    _mount_id,
    _parent_location,
    _Place,
    _removal_blocker,
    _resolve,
    _split,
    _verify_identity,
    _Walk,
    _without_verbatim,
)
from test_is_junk import appledouble_file, nt_listed

POSIX = os.name == "posix"


def _run(
    backend: Any,
    path: Any,
    recursive: bool,
    remove: bool,
    *,
    unsafe: bool = False,
    host: Platform | None = Platform.MACOS,
    now: int | None = None,
    reboot: Any = _remove_empty._Running.PLATFORM,
) -> RemoveOutcome:
    """Remove (or check) the tree at ``path`` through ``backend``, judged as on macOS by default.

    The package's own ``_run``, with the platform given rather than read:
    the scenarios of 0.3.x were written for the judgement of macOS, where
    ``.DS_Store`` and ``._NAME`` keep their protection (a describer waits
    for a fresh look at its folder, a companion for one at its file), and
    they test it on every platform, as the Rust crate's helper ``run`` does
    with ``mac(...)``. A test of another platform's judgement gives
    ``host=None``. ``now`` sets the clock against which ages are reckoned
    (the clock's own by default), and ``reboot`` Windows' list of pending
    reboot operations, as its strings (the system's own by default; None, a
    list that cannot be read).
    """
    return _remove_empty._run(
        backend, path, recursive, remove, unsafe=unsafe, host=host, now=now, reboot=reboot
    )


#: The words of the refusal of a folder that left its place, or was
#: replaced, during a removal (the same as the Rust crate's).
MOVED = "it was moved or replaced while it was being removed"
#: The words of the refusal that another program's handle causes (the same
#: as the Rust crate's), spelled out here so that a change of the text in
#: the package fails this suite.
HELD_OPEN = (
    "another program holds it open in a way that the removal cannot share "
    "(a console's current folder, for example)"
)

#: Whether this process runs as the superuser (never on Windows, which has no
#: user numbers). A test of sys.platform, which mypy follows: checking as
#: Windows, it does not look at os.geteuid, which Windows lacks.
SUPERUSER = sys.platform != "win32" and os.geteuid() == 0

#: The read-only flag of statvfs. Windows has none, and the test that reads
#: it needs the descriptor backend, which Windows lacks too; assigned in two
#: arms of a test that mypy follows, so that it checks each platform's.
if sys.platform == "win32":
    ST_RDONLY = 0
else:
    ST_RDONLY = os.ST_RDONLY
WINDOWS = sys.platform == "win32"


class PinnedPathBackend(PathBackend):
    """The path backend, claiming to pin its folders (see :class:`PinnedFdBackend`)."""

    def pins_folders(self) -> bool:
        """Claim to pin: the walk then looks at no chain, and nothing pins anything."""
        return True


class PinnedFdBackend(FdBackend):  # pragma: not windows
    """The descriptor backend, claiming to pin its folders.

    The walk keeps the folders it works in where it found them in one of
    two ways, by what its backend can do: a backend that pins its folders
    needs no look at the chain of folders, and any other has the walk look
    at the chain before every deletion, relisting and removal. Each
    platform's own backends have one of the two (POSIX and the path backend
    look, Windows pins), so these subclasses run every scenario through the
    other one too, on every platform, as the Rust crate's ``Claiming``
    does: claiming to pin on POSIX and with paths (where the walk then looks
    at nothing, and nothing pins: the scenarios in which a folder moves are
    run without them), and claiming not to on Windows (where the walk looks,
    while the backend pins anyway).
    """

    def pins_folders(self) -> bool:
        """Claim to pin: the walk then looks at no chain, and nothing pins anything."""
        return True


#: Every backend of this platform: the path backend everywhere, and the
#: handle-based backend of POSIX systems (descriptors) or of Windows, each as
#: it is and claiming the other way of keeping its folders in place.
BACKENDS: list[Any] = [
    PathBackend(),
    PinnedPathBackend(),
    *([FdBackend(), PinnedFdBackend()] if _remove_empty._USE_FD else []),
]
#: The backends of this platform that do not pin their folders, as they are:
#: on them a folder can be moved while the walk holds it, as the scenarios
#: of finding RA2 do (on Windows the folders are pinned, and cannot be).
UNPINNED: list[Any] = [PathBackend(), *([FdBackend()] if _remove_empty._USE_FD else [])]
if sys.platform == "win32":
    from junk_cleaner._windows import WindowsBackend, native

    class UnpinnedWindowsBackend(WindowsBackend):
        """The Windows backend, claiming not to pin its folders (see :class:`PinnedFdBackend`)."""

        def pins_folders(self) -> bool:
            """Claim not to pin: the walk then looks at the chain, while the folders are pinned."""
            return False

    BACKENDS.extend([WindowsBackend(native()), UnpinnedWindowsBackend(native())])
#: A device number no real file system has, for staged mount points.
ELSEWHERE = 2**63


def LATER() -> int:  # noqa: N802 - named as the constants it stands beside
    """Eleven minutes from now, in nanoseconds since the Unix epoch.

    Every file made just before has then passed the quiet period of a
    ``._NAME`` read for its content (ten minutes: the owner's decision on
    finding A2 of the hostile review of 0.4.0), so that the reading decides.
    """
    return time.time_ns() + 660 * 10**9


@pytest.fixture(params=BACKENDS, ids=lambda backend: type(backend).__name__)
def backend(request: pytest.FixtureRequest) -> Any:
    """Each backend in turn, each as it is and claiming the other way of keeping folders."""
    return request.param


@pytest.fixture(params=UNPINNED, ids=lambda backend: type(backend).__name__)
def unpinned(request: pytest.FixtureRequest) -> Any:
    """Each backend in turn that does not pin its folders, as it is."""
    return request.param


def deletes_bound(backend: Any) -> bool:
    """Whether ``backend`` deletes a file judged by its age or by its content.

    A ``.tmp``, or a companion off macOS, whose deletion is bound to the file
    as it was judged: a backend that pins its folders binds the deletion
    itself, and any other needs the file's identity, at its judgement and at
    the look before its unlink (``_Walk._unchanged``). The path backend reads
    none on Windows, and keeps every such file, refused with
    :data:`~junk_cleaner._backend.UNIDENTIFIED`: it fails closed. As the Rust
    crate's tests' ``deletes_bound``.
    """
    if backend.pins_folders():
        return True
    status = backend.stat_path(os.path.dirname(os.path.abspath(__file__)))
    return status.device is not None and status.inode is not None


def unidentified(error: BaseException) -> bool:
    """Whether ``error`` refuses only files kept as unidentified (see :func:`deletes_bound`).

    A removal that stopped part-way on one included.
    """
    if isinstance(error, IncompleteCleanError):
        return bool(error.failures) and all(unidentified(each) for each in error.failures)
    if isinstance(error, IncompleteRemovalError):
        return error.__cause__ is not None and unidentified(error.__cause__)
    return isinstance(error, OSError) and error.strerror == UNIDENTIFIED


# --- POSIX objects, in a form that mypy checks on every platform ------------------
#
# The tests that make these are skipped where they cannot run; the tests of
# sys.platform below are ones that mypy follows, so that checking as Windows
# it sees only the skip, and checking as POSIX only the call.


def make_fifo(path: Path) -> None:
    """Make a named pipe at ``path`` (POSIX only, as the tests that call it are)."""
    if sys.platform == "win32":
        pytest.skip("named pipes are POSIX")
    else:
        os.mkfifo(path)


def unix_socket() -> socket.socket:
    """A new Unix-domain socket (POSIX only, as the tests that call it are)."""
    if sys.platform == "win32":
        pytest.skip("Unix-domain sockets are POSIX")
    else:
        return socket.socket(socket.AF_UNIX)


def tree(base: Path, spec: list[str], name: str = "t") -> Path:
    """Build a tree ``name`` under ``base`` (``x/`` a directory, ``a -> b`` a link)."""
    root = base / name
    root.mkdir(parents=True)
    for item in spec:
        if item.endswith("/"):
            (root / item).mkdir(parents=True, exist_ok=True)
        elif " -> " in item:
            link, target = item.split(" -> ")
            (root / link).symlink_to(target)
        else:
            (root / item).write_bytes(b"")
    return root


def counts(outcome: RemoveOutcome) -> tuple[int, int]:
    """The counts as a pair."""
    return outcome.directories_removed, outcome.files_removed


def link_directory(link: Path, target: Path) -> None:
    """Make ``link`` lead to the directory ``target``: a symbolic link, or a junction on Windows.

    A junction needs no privilege on Windows, where a symbolic link does
    (developer mode or administrator rights), and it is the link with which
    finding C2 of the hostile review attacked the removal there. Both are
    name surrogates, which every backend calls a symbolic link.
    """
    if WINDOWS:
        subprocess.run(  # noqa: S603
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
            check=True,
            capture_output=True,
        )
    else:
        link.symlink_to(target)


def reports_inodes(backend: Any, directory: Path) -> bool:
    """Whether ``backend`` reads an identity (an inode or a file identifier) for directories.

    That is what lets the walk notice a directory replaced between its
    examination and its opening, and recognise an unsafe directory by
    identity; the path backend on Windows reads none, as the Rust crate's
    does not, and is not asked to.
    """
    opened = backend.open_dir(str(directory))
    try:
        return backend.stat_dir(opened).inode is not None
    finally:
        backend.close(opened)


class Faulty:
    """A backend that wraps another and lets a test interfere.

    ``hook(op, name)`` runs before each operation and may act on the file
    system or return an OSError to raise; ``meta_hook(op, name, meta)`` may
    alter returned metadata; ``list_hook(names)`` may alter the names a
    listing returns (a folder that stores a file under another spelling
    than the one by which a look finds it, as a volume that ignores case
    does, is staged so on every volume).
    """

    def __init__(
        self,
        inner: Any,
        hook: Callable[[str, str], OSError | None] | None = None,
        meta_hook: Callable[[str, str, Meta], Meta] | None = None,
        list_hook: Callable[[list[str]], list[str]] | None = None,
    ) -> None:
        """Wrap ``inner`` with the hooks given."""
        self.inner = inner
        self.hook = hook or (lambda _op, _name: None)
        self.meta_hook = meta_hook or (lambda _op, _name, meta: meta)
        self.list_hook = list_hook or (lambda names: names)

    def _before(self, op: str, name: str) -> None:
        """Run the hook for an operation and raise the error it returns, if any."""
        error = self.hook(op, name)
        if error is not None:
            raise error

    def open_dir(self, path: str) -> Any:
        """Open a directory by path, once the hook has run."""
        self._before("open_dir", path)
        return self.inner.open_dir(path)

    def open_dir_at(self, directory: Any, name: str) -> Any:
        """Open a subdirectory, once the hook has run."""
        self._before("open_dir_at", name)
        return self.inner.open_dir_at(directory, name)

    def stat_at(self, directory: Any, name: str) -> Meta:
        """Read an entry's metadata, once the hook has run, through the metadata hook."""
        self._before("stat_at", name)
        return self.meta_hook("stat_at", name, self.inner.stat_at(directory, name))

    def stat_dir(self, directory: Any) -> Meta:
        """Read a directory's metadata, once the hook has run, through the metadata hook."""
        self._before("stat_dir", "")
        return self.meta_hook("stat_dir", "", self.inner.stat_dir(directory))

    def stat_path(self, path: str) -> Meta:
        """Read the metadata of a path, once the hook has run, through the metadata hook."""
        self._before("stat_path", path)
        return self.meta_hook("stat_path", path, self.inner.stat_path(path))

    def path_of(self, directory: Any) -> str | None:
        """Read the path of an open directory back, once the hook has run."""
        self._before("path_of", "")
        return self.inner.path_of(directory)  # type: ignore[no-any-return]

    def named_streams(self, directory: Any) -> bool:
        """Ask whether a directory carries named streams, once the hook has run."""
        self._before("streams", "")
        return self.inner.named_streams(directory)  # type: ignore[no-any-return]

    def list(self, directory: Any) -> list[str]:
        """List a directory, once the hook has run, through the listing hook."""
        self._before("list", "")
        return self.list_hook(self.inner.list(directory))

    def pins_folders(self) -> bool:
        """Whether the wrapped backend pins its folders (or claims to)."""
        return self.inner.pins_folders()  # type: ignore[no-any-return]

    def unlink_at(self, directory: Any, name: str, expected: Meta | None = None) -> None:
        """Remove a file, once the hook has run."""
        self._before("unlink", name)
        self.inner.unlink_at(directory, name, expected)

    def unlink_aged(
        self, directory: Any, name: str, expected: Meta | None, newest: int | None
    ) -> None:
        """Remove a file judged junk by its age, once the hook (of an unlink) has run."""
        self._before("unlink", name)
        self.inner.unlink_aged(directory, name, expected, newest)

    def read_at(self, directory: Any, name: str, offset: int, length: int) -> Excerpt:
        """Read part of a file, once the hook has run."""
        self._before("read", name)
        return self.inner.read_at(directory, name, offset, length)  # type: ignore[no-any-return]

    def rmdir_at(self, directory: Any, name: str, expected: Meta | None = None) -> None:
        """Remove an empty directory, once the hook has run."""
        self._before("rmdir", name)
        self.inner.rmdir_at(directory, name, expected)

    def check_writable(self, directory: Any) -> None:
        """Check a directory for writing, once the hook has run."""
        self._before("writable", "")
        self.inner.check_writable(directory)

    def check_deletable_bound(self, directory: Any, name: str) -> None:
        """Ask whether a bound deletion would be refused, once the hook (as deletable) has run."""
        self._before("deletable", name)
        self.inner.check_deletable_bound(directory, name)

    def check_deletable(self, directory: Any, name: str) -> None:
        """Ask whether an entry may be deleted, once the hook has run."""
        self._before("deletable", name)
        self.inner.check_deletable(directory, name)

    def effective_uid(self) -> int | None:
        """Report the user of the wrapped backend."""
        return self.inner.effective_uid()  # type: ignore[no-any-return]

    def close(self, directory: Any) -> None:
        """Release a directory through the wrapped backend."""
        self.inner.close(directory)


def inject(inner: Any, target: str, wanted: str, nth: int, error: OSError) -> Faulty:
    """Raise ``error`` at the ``nth`` call of ``target`` on ``wanted`` (any name if empty)."""
    seen = 0

    def hook(op: str, name: str) -> OSError | None:
        """Fail the chosen call of the chosen operation; let every other call through."""
        nonlocal seen
        if op == target and (not wanted or name == wanted):
            seen += 1
            if seen == nth:
                return error
        return None

    return Faulty(inner, hook)


def denied() -> PermissionError:
    """A fresh permission error."""
    return PermissionError(errno.EACCES, "Permission denied")


def mounted_at(inner: Any, nth: int, field: str = "device") -> Faulty:
    """Stage a file system mounted at the ``nth`` directory opened (stat_dir, from 1).

    Every status gets a device, as on Unix (the path backend on Windows has
    none), and every opened directory a mount, as on Linux; the ``nth``
    opened directory then gets another value of ``field``. stat_dir is
    called for the parent (1), the target opened for phase 1 (2), each
    subdirectory opened, and the target reopened for phase 2.
    """
    seen = 0

    def meta_hook(op: str, _name: str, meta: Meta) -> Meta:
        """Give the status its device and mount, and move the chosen one elsewhere."""
        nonlocal seen
        meta = dataclasses.replace(meta, device=meta.device or 1)
        if op != "stat_dir":
            return meta
        seen += 1
        meta = dataclasses.replace(meta, mount=meta.mount or 1)
        if seen != nth:
            return meta
        if field == "mount":
            return dataclasses.replace(meta, mount=ELSEWHERE)
        return dataclasses.replace(meta, device=ELSEWHERE)

    return Faulty(inner, meta_hook=meta_hook)


def on_another_device(inner: Any, wanted: str) -> Faulty:
    """Stage the entry ``wanted`` (as stat_at reads it) on another device: a mount point.

    Every other status is given a device too, as POSIX systems and the
    Windows handle backend give one and the path backend on Windows does
    not: without one, nothing could differ from the staged device (the Rust
    crate's tests stage it so, for the same reason).
    """

    def meta_hook(op: str, name: str, meta: Meta) -> Meta:
        """Give the status a device, and move the chosen entry elsewhere."""
        meta = dataclasses.replace(meta, device=1 if meta.device is None else meta.device)
        if op == "stat_at" and name == wanted:
            return dataclasses.replace(meta, device=ELSEWHERE)
        return meta

    return Faulty(inner, meta_hook=meta_hook)


@contextmanager
def access_control(path: Path, rule: str) -> Iterator[None]:
    """Put a macOS access control entry on ``path`` for the duration of a block."""
    subprocess.run(["chmod", "+a", rule, str(path)], check=True)  # noqa: S603, S607
    try:
        yield
    finally:
        subprocess.run(["chmod", "-a", rule, str(path)], check=True)  # noqa: S603, S607


# --- The brief ------------------------------------------------------------------


def test_empty_directory_is_removed(tmp_path: Path) -> None:
    """Brief: an empty directory is removed and is gone."""
    root = tree(tmp_path, [])
    assert remove_empty_dir(root) == RemoveOutcome(1, 0)
    assert not root.exists()


def test_temp_files_only_is_removed(tmp_path: Path) -> None:
    """Brief: a directory holding only .temp files (in any ASCII case) is removed."""
    root = tree(tmp_path, ["a.temp", "b.TEMP", "c.temp"])
    assert remove_empty_dir(root, recursive=False).files_removed == 3
    assert not root.exists()


def test_python_file_blocks_removal(tmp_path: Path) -> None:
    """Brief: a .py file blocks the removal, which removes nothing."""
    root = tree(tmp_path, ["a.temp", "script.py"])
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(root)
    assert caught.value.entry_name == "script.py"
    assert caught.value.path == str(root / "script.py")
    assert caught.value.reason is NonJunkReason.UNLISTED
    assert (root / "a.temp").exists()


def test_nested_junk_is_removed_recursively(tmp_path: Path) -> None:
    """Brief: a nested tree of junk is removed recursively."""
    root = tree(tmp_path, ["a/b/", "x.temp", "a/.DS_Store", "a/b/Thumbs.db"])
    assert counts(remove_empty_dir(root, recursive=True)) == (3, 3)
    assert not root.exists()


def test_nested_non_junk_removes_nothing(tmp_path: Path) -> None:
    """Brief: a non-junk file deep in the tree blocks the removal; nothing is removed."""
    root = tree(tmp_path, ["a/b/", "x.temp", "a/.DS_Store", "a/b/notes.txt"])
    with pytest.raises(ContainsNonJunkError):
        remove_empty_dir(root, recursive=True)
    for name in ["x.temp", "a/.DS_Store", "a/b/notes.txt"]:
        assert (root / name).exists()


def test_subdirectory_blocks_flat_removal(tmp_path: Path) -> None:
    """Brief: without recursion, a subdirectory blocks the removal."""
    root = tree(tmp_path, ["sub/"])
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(root)
    assert caught.value.reason is NonJunkReason.SUBDIRECTORY
    assert (root / "sub").exists()


def test_missing_path_is_not_found(tmp_path: Path) -> None:
    """Brief: a missing path raises PathNotFoundError."""
    with pytest.raises(PathNotFoundError) as caught:
        remove_empty_dir(tmp_path / "absent", recursive=True)
    assert caught.value.filename == str(tmp_path / "absent")


def test_file_is_not_a_directory(tmp_path: Path) -> None:
    """Brief: a file raises NotADirectoryError (also the built-in exception)."""
    root = tree(tmp_path, ["a.temp"])
    with pytest.raises(builtins.NotADirectoryError) as caught:
        remove_empty_dir(root / "a.temp")
    assert isinstance(caught.value, NotADirectoryError)
    assert caught.value.kind is FileKind.REGULAR_FILE


def test_unsafe_junk_names_its_rule(tmp_path: Path) -> None:
    """An unsafe file blocks removal, and the message names the rule as Rust does."""
    root = tree(tmp_path, ["Cargo.lock"])
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(root)
    assert str(caught.value).startswith(
        f"found non-junk entry '{root / 'Cargo.lock'}': "
        'extension "lock" lists it as lock, but not as safe to delete: '
    )


def test_check_changes_nothing(tmp_path: Path) -> None:
    """A check reports what would be removed and changes nothing."""
    root = tree(tmp_path, ["a/", "x.temp", "a/y.temp"])
    outcome = check_removable(root, recursive=True)
    assert str(outcome) == "2 directories, 2 files"
    assert (root / "a" / "y.temp").exists()
    with pytest.raises(ContainsNonJunkError):
        check_removable(root)


def test_outcomes_use_correct_plurals() -> None:
    """Outcomes describe themselves with correct plurals."""
    assert str(RemoveOutcome(1, 1)) == "1 directory, 1 file"
    assert str(RemoveOutcome()) == "0 directories, 0 files"
    assert str(RemoveOutcome(2, 3)) == "2 directories, 3 files"
    assert RemoveOutcome(2, 3).total == 5


# --- Scenarios against both backends ---------------------------------------------


def test_empty_and_junk_directories(backend: Any, tmp_path: Path) -> None:
    """Empty and junk-only directories are removed, recursively or not."""
    for index, recursive in enumerate([False, True]):
        root = tree(tmp_path / str(index), [])
        assert counts(_run(backend, root, recursive, remove=True)) == (1, 0)
    root = tree(tmp_path, ["a.temp", ".DS_Store", "Thumbs.db"])
    assert counts(_run(backend, root, False, remove=True)) == (1, 3)
    assert not root.exists()


def test_checking_changes_nothing(backend: Any, tmp_path: Path) -> None:
    """A check counts and changes nothing."""
    root = tree(tmp_path, ["a/", "a/x.temp", "b.temp"])
    assert counts(_run(backend, root, True, remove=False)) == (2, 2)
    assert (root / "a" / "x.temp").exists()


def test_deep_refusal(backend: Any, tmp_path: Path) -> None:
    """The first offender is reported depth first in byte order; nothing is removed."""
    root = tree(tmp_path, ["a/", "a/z.py", "a/y.temp", "b.py", ".DS_Store"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.path == os.path.join(str(root), "a", "z.py")
    assert (root / ".DS_Store").exists()


def test_bad_targets(backend: Any, tmp_path: Path) -> None:
    """Files, missing paths and paths through files are refused."""
    root = tree(tmp_path, ["file.temp"])
    with pytest.raises(NotADirectoryError):
        _run(backend, root / "file.temp", False, remove=True)
    for path in [root / "missing", root / "missing" / "deeper", root / "file.temp" / "deeper"]:
        with pytest.raises(PathNotFoundError):
            _run(backend, path, False, remove=True)


def test_dot_dot_paths_are_resolved(backend: Any, tmp_path: Path) -> None:
    """A path ending in .. removes the directory it names."""
    root = tree(tmp_path, ["x/", "x/a.temp"])
    assert counts(_run(backend, str(root / "x" / ".."), True, remove=True)) == (2, 1)
    assert not root.exists()


def test_deep_trees(backend: Any, tmp_path: Path) -> None:
    """A deep tree is removed level by level."""
    root = tree(tmp_path, [])
    path = root
    for _ in range(64):
        path = path / "d"
        path.mkdir()
        (path / "x.temp").write_bytes(b"")
    assert counts(_run(backend, root, True, remove=True)) == (65, 64)


def test_vanishing_entries_are_skipped(backend: Any, tmp_path: Path) -> None:
    """Entries that vanish between listing and examination are skipped."""
    root = tree(tmp_path, ["a.temp", "gone.temp", "sub/"])

    def hook(op: str, name: str) -> OSError | None:
        """Remove gone.temp and sub just before this process looks at them."""
        if op == "stat_at" and name == "gone.temp" and (root / "gone.temp").exists():
            (root / "gone.temp").unlink()
        if op == "open_dir_at" and name == "sub" and (root / "sub").exists():
            (root / "sub").rmdir()
        return None

    assert counts(_run(Faulty(backend, hook), root, True, remove=True)) == (1, 1)


def test_removals_by_others_are_tolerated(backend: Any, tmp_path: Path) -> None:
    """Files and directories removed by someone else are skipped and not counted."""
    root = tree(tmp_path, ["a.temp", "b.temp"])

    def hook(op: str, name: str) -> OSError | None:
        """Remove b.temp, then the target, just before this process does."""
        if op == "unlink" and name == "b.temp":
            (root / "b.temp").unlink(missing_ok=True)
        if op == "rmdir" and name == "t" and root.exists():
            root.rmdir()
        return None

    assert counts(_run(Faulty(backend, hook), root, False, remove=True)) == (0, 1)


def test_newcomers(backend: Any, tmp_path: Path) -> None:
    """Junk that appears is removed after a relisting; anything else stops the removal."""
    root = tree(tmp_path / "1", ["a.temp"])
    staged: list[bool] = []

    def junk(op: str, name: str) -> OSError | None:
        """Write a .DS_Store just before the first attempt to remove the target."""
        if op == "rmdir" and name == "t" and not staged:
            staged.append(True)
            (root / ".DS_Store").write_bytes(b"")
        return None

    assert counts(_run(Faulty(backend, junk), root, False, remove=True)) == (1, 2)

    root2 = tree(tmp_path / "2", ["a.temp"])

    def other(op: str, name: str) -> OSError | None:
        """Write a file that is not junk just before the target is removed."""
        if op == "rmdir" and name == "t":
            (root2 / "new.py").write_bytes(b"")
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, other), root2, False, remove=True)
    assert counts(caught.value.removed) == (0, 1)
    assert isinstance(caught.value.__cause__, ContainsNonJunkError)
    assert (root2 / "new.py").exists()

    root3 = tree(tmp_path / "3", [])

    def plain(op: str, name: str) -> OSError | None:
        """Write a file that is not junk before anything has been removed."""
        if op == "rmdir" and name == "t":
            (root3 / "new.py").write_bytes(b"")
        return None

    with pytest.raises(ContainsNonJunkError):
        _run(Faulty(backend, plain), root3, False, remove=True)


def test_persistently_non_empty_directories_give_up(backend: Any, tmp_path: Path) -> None:
    """A directory that stays not empty is given up after the bounded relists."""
    root = tree(tmp_path, ["a.temp"])
    attempts = 0

    def hook(op: str, _name: str) -> OSError | None:
        """Count each attempt to remove a directory, and refuse it as not empty."""
        nonlocal attempts
        if op == "rmdir":
            attempts += 1
            return OSError(errno.ENOTEMPTY, "Directory not empty")
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, hook), root, False, remove=True)
    assert counts(caught.value.removed) == (0, 1)
    assert isinstance(caught.value.__cause__, JunkCleanerIOError)
    assert caught.value.__cause__.errno == errno.ENOTEMPTY
    assert attempts == MAX_RELISTS + 1

    root2 = tree(tmp_path / "2", [])
    lists = 0

    def relist_fails(op: str, _name: str) -> OSError | None:
        """Refuse every rmdir as not empty, and fail the relisting that follows."""
        nonlocal lists
        if op == "rmdir":
            return OSError(errno.EEXIST, "File exists")
        if op == "list":
            # Phase 1 and phase 2 each list the target once; the third listing is the
            # relisting after the refused rmdir, and it fails.
            lists += 1
            if lists == 3:
                return denied()
        return None

    with pytest.raises(JunkCleanerIOError):
        _run(Faulty(backend, relist_fails), root2, False, remove=True)


@pytest.mark.parametrize(
    ("op", "name", "nth", "expected"),
    [
        # Each row: the operation, the name it concerns (empty for any), which call of
        # it fails (from 1), and the entry the error must name ("" for the target,
        # ".." for its parent). The first writability check is the parent's, the
        # second the target's, the third sub's; entries are taken in byte order.
        ("stat_at", "a.temp", 1, "a.temp"),
        ("open_dir_at", "sub", 1, "sub"),
        ("stat_dir", "", 3, "sub"),
        ("list", "", 2, "sub"),
        ("list", "", 1, ""),
        ("writable", "", 1, ".."),
        ("writable", "", 2, ""),
        ("writable", "", 3, "sub"),
    ],
)
def test_check_phase_failures(
    backend: Any, tmp_path: Path, op: str, name: str, nth: int, expected: str
) -> None:
    """Failures in phase 1 name the entry, and nothing is removed."""
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp"])
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(inject(backend, op, name, nth, denied()), root, True, remove=True)
    assert caught.value.errno == errno.EACCES
    expected_path = {"": str(root), "..": str(root.parent)}.get(expected, str(root / expected))
    assert caught.value.filename == expected_path
    assert (root / "sub" / "b.temp").exists()


@pytest.mark.parametrize(
    ("op", "name", "nth"),
    [
        # The parent cannot be opened or read; the target cannot be read or opened
        # (the second open is phase 2's, after the whole tree was checked); the
        # target opened for either phase cannot be read. All before anything is
        # removed.
        ("open_dir", "", 1),
        ("stat_dir", "", 1),
        ("stat_at", "t", 1),
        ("open_dir_at", "t", 1),
        ("open_dir_at", "t", 2),
        ("stat_dir", "", 2),
        ("stat_dir", "", 3),
    ],
)
def test_target_failures(backend: Any, tmp_path: Path, op: str, name: str, nth: int) -> None:
    """Failures on the parent, the target and its reopening are I/O errors."""
    root = tree(tmp_path, ["a.temp"])
    with pytest.raises(JunkCleanerIOError):
        _run(inject(backend, op, name, nth, denied()), root, False, remove=True)
    assert (root / "a.temp").exists()


def test_target_vanishing_between_phases(backend: Any, tmp_path: Path) -> None:
    """A target gone when phase 2 reopens it is not found."""
    root = tree(tmp_path, ["a.temp"])
    with pytest.raises(PathNotFoundError):
        _run(
            inject(backend, "open_dir_at", "t", 2, FileNotFoundError(errno.ENOENT, "gone")),
            root,
            False,
            remove=True,
        )


def test_removal_phase_failures(backend: Any, tmp_path: Path) -> None:
    """Phase 2 failures are plain before anything is removed and incomplete after."""
    root = tree(tmp_path, ["a.temp", "b.temp"])
    with pytest.raises(JunkCleanerIOError):
        _run(inject(backend, "unlink", "a.temp", 1, denied()), root, False, remove=True)
    for index, (op, name, nth) in enumerate(
        [("unlink", "b.temp", 1), ("rmdir", "t", 1), ("stat_at", "b.temp", 2)]
    ):
        fresh = tree(tmp_path / str(index), ["a.temp", "b.temp"])
        with pytest.raises(IncompleteRemovalError) as caught:
            _run(inject(backend, op, name, nth, denied()), fresh, False, remove=True)
        assert caught.value.removed.files_removed >= 1
    # A subdirectory that fails to open or list in phase 2: the second opening of
    # sub, and the fourth listing (phase 1 lists the target and sub, phase 2 the
    # target and then sub), fail after a.temp, which sorts first, is gone.
    for index, (op, name, nth) in enumerate([("open_dir_at", "sub", 2), ("list", "", 4)]):
        fresh = tree(tmp_path / f"s{index}", ["a.temp", "sub/", "sub/b.temp"])
        with pytest.raises(IncompleteRemovalError):
            _run(inject(backend, op, name, nth, denied()), fresh, True, remove=True)


def alter(backend: Any, target: str, wanted: str, change: Callable[[Meta], Meta]) -> Faulty:
    """Alter the metadata of ``wanted`` returned by ``target``."""

    def meta_hook(op: str, name: str, meta: Meta) -> Meta:
        """Apply the change to the metadata of the chosen entry only."""
        return change(meta) if op == target and name == wanted else meta

    return Faulty(backend, meta_hook=meta_hook)


def test_staged_metadata(backend: Any, tmp_path: Path) -> None:
    """Mount points, unusual kinds, flags and sticky directories are honoured."""
    root = tree(tmp_path / "m", ["sub/"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(on_another_device(backend, "sub"), root, True, remove=True)
    assert caught.value.reason is NonJunkReason.MOUNT_POINT

    root = tree(tmp_path / "r", [])
    with pytest.raises(JunkCleanerIOError) as busy:
        _run(on_another_device(backend, "t"), root, True, remove=True)
    assert busy.value.errno == errno.EBUSY

    root = tree(tmp_path / "o", ["odd.temp"])
    with pytest.raises(ContainsNonJunkError) as odd:
        _run(
            alter(
                backend,
                "stat_at",
                "odd.temp",
                lambda meta: dataclasses.replace(meta, kind=FileKind.OTHER),
            ),
            root,
            True,
            remove=True,
        )
    assert odd.value.reason is NonJunkReason.NOT_REGULAR
    assert odd.value.kind is FileKind.OTHER

    for index, (name, spec) in enumerate([("a.temp", ["a.temp"]), ("sub", ["sub/"]), ("t", [])]):
        root = tree(tmp_path / f"f{index}", spec)
        with pytest.raises(JunkCleanerIOError) as flagged:
            _run(
                alter(
                    backend, "stat_at", name, lambda meta: dataclasses.replace(meta, immutable=True)
                ),
                root,
                True,
                remove=True,
            )
        assert flagged.value.errno == errno.EACCES

    uid = backend.effective_uid()
    if uid is not None and uid != 0:
        root = tree(tmp_path / "s", ["a.temp"])
        stat_dirs = 0

        def sticky(op: str, name: str, meta: Meta) -> Meta:
            """Stage a sticky target owned by one stranger, and a.temp owned by another.

            The target's status is read by name before it is opened, and from
            the open directory after (the second stat_dir; the first is the
            parent's): its entries are judged against the latter.
            """
            nonlocal stat_dirs
            if op == "stat_at" and name == "a.temp":
                return dataclasses.replace(meta, owner=2**31 - 2)
            if op == "stat_dir":
                stat_dirs += 1
            if (op == "stat_at" and name == "t") or (op == "stat_dir" and stat_dirs == 2):
                return dataclasses.replace(meta, owner=2**31 - 3, sticky=True)
            return meta

        with pytest.raises(JunkCleanerIOError) as refused:
            _run(Faulty(backend, meta_hook=sticky), root, False, remove=False)
        assert "sticky" in str(refused.value)


def test_files_are_not_opened_as_directories(backend: Any, tmp_path: Path) -> None:
    """Opening a file as a directory fails, by path and by name."""
    root = tree(tmp_path, ["file.temp"])
    directory = backend.open_dir(str(root))
    try:
        with pytest.raises(builtins.NotADirectoryError):
            backend.open_dir_at(directory, "file.temp")
        with pytest.raises(builtins.NotADirectoryError):
            backend.open_dir(str(root / "file.temp"))
    finally:
        backend.close(directory)


@pytest.mark.skipif(not POSIX, reason="needs POSIX links, pipes and sockets")
def test_links_pipes_and_sockets(backend: Any, tmp_path: Path) -> None:
    """Links, pipes and sockets block removals; a link is never a target."""
    root = tree(tmp_path, ["real/", "link.temp -> real"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.kind is FileKind.SYMLINK
    linked = tree(tmp_path / "l", ["real/", "alias -> real"])
    with pytest.raises(NotADirectoryError) as not_directory:
        _run(backend, linked / "alias", True, remove=True)
    assert not_directory.value.kind is FileKind.SYMLINK
    assert (linked / "real").exists()
    piped = tree(tmp_path / "p", [])
    make_fifo(piped / "p.temp")
    with pytest.raises(ContainsNonJunkError) as fifo:
        _run(backend, piped, False, remove=True)
    assert fifo.value.kind is FileKind.FIFO
    socketed = tree(tmp_path / "k", [])
    previous = Path.cwd()
    os.chdir(socketed)
    try:
        with unix_socket() as server:
            server.bind("s.temp")
            with pytest.raises(ContainsNonJunkError) as sock:
                _run(backend, socketed, False, remove=True)
    finally:
        os.chdir(previous)
    assert sock.value.kind is FileKind.SOCKET


@pytest.mark.skipif(not POSIX, reason="needs /dev")
def test_devices_are_recognised(backend: Any) -> None:
    """Both backends read the kinds of devices from /dev."""
    dev = backend.open_dir("/dev")
    try:
        assert backend.stat_at(dev, "null").kind is FileKind.CHAR_DEVICE
        for name in backend.list(dev):
            meta = backend.stat_at(dev, name)
            if meta.kind is FileKind.BLOCK_DEVICE:
                break
    finally:
        backend.close(dev)


@pytest.mark.skipif(
    not POSIX or SUPERUSER or not _remove_empty._USE_FD,
    reason="needs an ordinary POSIX user",
)
def test_unwritable_subdirectories(tmp_path: Path) -> None:
    """A subdirectory this process may not modify.

    Both backends ask the kernel beforehand (``faccessat`` through the
    descriptor, ``access`` by path) and refuse up front, naming the
    subdirectory, with nothing removed.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp"])
    (root / "sub").chmod(0o555)
    try:
        with pytest.raises(JunkCleanerIOError) as fd:
            _run(FdBackend(), root, True, remove=True)
        with pytest.raises(JunkCleanerIOError) as portable:
            _run(PathBackend(), root, True, remove=True)
    finally:
        (root / "sub").chmod(0o755)
    for refused in (fd.value, portable.value):
        assert refused.filename == str(root / "sub")
        assert refused.errno == errno.EACCES
    assert (root / "a.temp").exists(), "nothing removed"
    assert (root / "sub" / "b.temp").exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="chflags is a macOS command")
def test_immutable_files_are_predicted(backend: Any, tmp_path: Path) -> None:
    """A file locked with chflags is predicted to be refused; nothing is removed."""
    root = tree(tmp_path, ["a.temp", "b.temp"])
    # chflags uchg makes b.temp immutable; both backends read st_flags on macOS
    # and refuse before removing a.temp. The flag is cleared in "finally".
    subprocess.run(["chflags", "uchg", str(root / "b.temp")], check=True)  # noqa: S603, S607
    try:
        with pytest.raises(JunkCleanerIOError):
            _run(backend, root, False, remove=True)
    finally:
        subprocess.run(["chflags", "nouchg", str(root / "b.temp")], check=True)  # noqa: S603, S607
    assert (root / "a.temp").exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="access control lists of macOS")
@pytest.mark.parametrize(
    ("entry", "rule"), [("b.temp", "everyone deny delete"), ("sub", "everyone deny delete_child")]
)
def test_access_control_lists_are_predicted(
    backend: Any, tmp_path: Path, entry: str, rule: str
) -> None:
    """An access control list that denies a deletion is predicted; nothing is removed.

    It may deny the deletion of a file, or of every entry of a directory;
    macOS puts such a list on ~/Desktop by default.
    """
    root = tree(tmp_path, ["a.temp", "b.temp", "sub/", "sub/c.temp"])
    with access_control(root / entry, rule), pytest.raises(JunkCleanerIOError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.errno == errno.EACCES
    assert (root / "a.temp").exists(), "nothing removed"


@pytest.mark.skipif(sys.platform != "darwin", reason="access control lists of macOS")
def test_access_control_lists_on_the_target(backend: Any, tmp_path: Path) -> None:
    """A target whose own deletion is denied is refused before anything is removed."""
    root = tree(tmp_path, ["a.temp"])
    with access_control(root, "everyone deny delete"), pytest.raises(JunkCleanerIOError) as caught:
        _run(backend, root, False, remove=True)
    assert caught.value.filename == str(root)
    assert "denies its deletion" in str(caught.value)
    assert (root / "a.temp").exists()


def test_deletion_checks_ignore_what_they_cannot_answer(backend: Any, tmp_path: Path) -> None:
    """Only a refusal counts: a vanished entry, or an error that is not one, refuses nothing."""
    root = tree(tmp_path, ["a.temp"])
    directory = backend.open_dir(str(root))
    try:
        backend.check_deletable(directory, "a.temp")
        backend.check_deletable(directory, "vanished.temp")
        # The same question through the walk's wrapper, with injected answers.
        broken = inject(backend, "deletable", "", 1, OSError(errno.EIO, "I/O error"))
        _deletion_denied(broken, "shown", directory, "a.temp")
        with pytest.raises(JunkCleanerIOError) as refused:
            _deletion_denied(inject(backend, "deletable", "", 1, denied()), "s", directory, "x")
        held = HeldOpenError(errno.EBUSY, IN_USE, "x")
        with pytest.raises(JunkCleanerIOError) as in_use:
            _deletion_denied(inject(backend, "deletable", "", 1, held), "s", directory, "x")
        # A busy device of POSIX is no refusal: the check answers nothing
        # (finding WALK-9 of the final review: any EBUSY was taken for one).
        busy = OSError(errno.EBUSY, os.strerror(errno.EBUSY), "x")
        _deletion_denied(inject(backend, "deletable", "", 1, busy), "s", directory, "x")
    finally:
        backend.close(directory)
    assert (refused.value.errno, refused.value.filename) == (errno.EACCES, "s")
    assert refused.value.strerror == (
        "the system denies its deletion (an access control list, for example)"
    )
    # Each predicted refusal says why, in the words of the Rust crate, and
    # one that another program causes is busy (ResourceBusy in Rust).
    assert (in_use.value.errno, in_use.value.filename) == (errno.EBUSY, "s")
    assert in_use.value.strerror == HELD_OPEN == IN_USE


@pytest.mark.skipif(not Path("/dev/fd").is_dir(), reason="needs /dev/fd to count descriptors")
def test_no_descriptor_leaks(tmp_path: Path) -> None:
    """Every path through the descriptor backend closes what it opened."""
    # Count this process's open descriptors, run removals that fail at every
    # stage (refused, failing in phase 1, stopping in phase 2, a subdirectory
    # failing after it was opened) and one that succeeds, twenty times over,
    # and count again: any leak would show.
    before = len(os.listdir("/dev/fd"))
    for index in range(20):
        root = tree(tmp_path / str(index), ["a.temp", "sub/", "sub/b.temp", "sub/deeper/"])
        (root / "sub" / "deeper" / "c.py").write_bytes(b"")
        with pytest.raises(JunkCleanerError):
            remove_empty_dir(root, recursive=True)
        with pytest.raises(JunkCleanerError):
            _run(inject(FdBackend(), "list", "", 3, denied()), root, True, remove=True)
        with pytest.raises(JunkCleanerError):
            _run(inject(FdBackend(), "stat_dir", "", 3, denied()), root, True, remove=True)
        with pytest.raises(JunkCleanerError):
            _run(mounted_at(FdBackend(), 2), root, True, remove=True)
        (root / "sub" / "deeper" / "c.py").unlink()
        with pytest.raises(IncompleteRemovalError):
            _run(inject(FdBackend(), "unlink", "b.temp", 1, denied()), root, True, remove=True)
        remove_empty_dir(root, recursive=True)
    assert len(os.listdir("/dev/fd")) == before


# --- Interrupts (the hostile review of 0.4.0) -------------------------------------------
#
# Every directory that a walk opens must be closed exactly once, whatever
# interrupts it: the reviewer raised a KeyboardInterrupt at the entry of each
# function of the package in turn, and found the instants at which a frame
# had given its directory up and the closing had not yet begun (the entry of
# a close written in Python, of the property _backend). These sweeps raise
# one at every instant of a walk at which CPython could deliver one, through
# a backend that keeps the account, and found more: the return of isinstance
# in the cleaning's loop, at which the frame of a folder just entered was
# held by nothing, and a first interrupt during the clean-up of a walk that
# had failed, which left the rest of its directories open.

#: The folder of the package, whose Python functions an interrupt can enter.
PACKAGE = os.path.dirname(os.path.abspath(_remove_empty.__file__))
#: The modules of the package whose code opens, holds or closes directories.
HOLDING = frozenset({"_remove_empty.py", "_clean_dir.py", "_backend.py"})


def holds_directories(code_file: str) -> bool:
    """Whether ``code_file`` is a module of the package that opens, holds or closes directories."""
    return code_file.startswith(PACKAGE) and os.path.basename(code_file) in HOLDING


class Ledger(Faulty):
    """A backend that keeps the account of every directory it opens and closes.

    It wraps another (with the hooks of :class:`Faulty`): each directory
    that ``open_dir`` or ``open_dir_at`` returns is entered as held, and
    each that ``close`` is given is struck off, or, if it is not held,
    recorded as closed twice. Its ``close`` stands for the system's: the
    account is kept first, and an interrupt can come only as it returns
    (see :class:`Interrupter`), as with ``os.close`` and ``CloseHandle``,
    which the package's backends call directly.
    """

    def __init__(
        self,
        inner: Any,
        hook: Callable[[str, str], OSError | None] | None = None,
        meta_hook: Callable[[str, str, Meta], Meta] | None = None,
    ) -> None:
        """Wrap ``inner`` with the hooks given, holding nothing yet."""
        super().__init__(inner, hook, meta_hook)
        self.held: list[Any] = []
        """The directories opened and not closed, in the order of their opening."""
        self.twice: list[Any] = []
        """The directories closed that were not held: closed twice, or never opened."""

    def open_dir(self, path: str) -> Any:
        """Open a directory by path, and enter it as held."""
        opened = super().open_dir(path)
        self.held.append(opened)
        return opened

    def open_dir_at(self, directory: Any, name: str) -> Any:
        """Open a subdirectory, and enter it as held."""
        opened = super().open_dir_at(directory, name)
        self.held.append(opened)
        return opened

    def close(self, directory: Any) -> None:
        """Strike the directory off the account, then close it through the wrapped backend."""
        if directory in self.held:
            self.held.remove(directory)
        else:
            self.twice.append(directory)
        self.inner.close(directory)


def interrupt_instant(frame: FrameType, event: str) -> bool:
    """Whether a profiling event is an instant at which an interrupt could reach a walk.

    CPython 3.11 to 3.14 delivers a pending interrupt at the entry of a
    Python function, as a call into C returns, and at a backward jump, and
    never as a Python function returns into its Python caller (measured;
    see "Interrupts" in :mod:`junk_cleaner._remove_empty`). Of those, the
    instants that concern the walk's directories:

    - the entry of a Python function of the package in a module that holds
      directories, or called from one (a function elsewhere holds none, and
      an interrupt anywhere in it reaches its caller as one at its entry
      does);
    - the return of every call into C that such a module makes (that of
      ``os.open`` included, had the package any left: it lost the
      descriptor before ``_opened`` called ``os.open`` from C);
    - the return of the ledger's ``close``, which stands for the system's.

    A backward jump leaves the walk in the state of the instant that follows
    it, which is tried; the return of a construction (``_Frame(...)``),
    which profiling does not show, is reached in each case inside the
    ``try`` that holds the directory it receives. A generator of the package
    holds no directory, and an interrupt in it reaches the walk as one as
    the call into C that drives it (``all``, ``any``, ``next``) returns,
    which is tried; its frames are left out, since profiling also reports
    as an entry the closing of one that its driver gave up early, where
    CPython delivers no interrupt.
    """
    code = frame.f_code
    if event == "call":
        caller = frame.f_back
        return (
            code.co_filename.startswith(PACKAGE)
            and not code.co_flags & inspect.CO_GENERATOR
            and (
                holds_directories(code.co_filename)
                or (caller is not None and holds_directories(caller.f_code.co_filename))
            )
        )
    if event == "c_return":
        return holds_directories(code.co_filename)
    return event == "return" and code is Ledger.close.__code__


class Interrupter:
    """A profile function that raises KeyboardInterrupt at one instant (:func:`interrupt_instant`).

    Counted from 1; ``at`` None only counts them.
    """

    def __init__(self, at: int | None) -> None:
        """Interrupt at the ``at``-th instant."""
        self.at = at
        self.seen = 0

    def __call__(self, frame: FrameType, event: str, _argument: Any) -> None:
        """Count the instant, and interrupt there if it is the chosen one."""
        if not interrupt_instant(frame, event):
            return
        self.seen += 1
        if self.seen == self.at:
            sys.setprofile(None)
            raise KeyboardInterrupt


def open_descriptors() -> set[str]:
    """The descriptors this process holds open, where ``/dev/fd`` lists them (none elsewhere)."""
    return set(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else set()


#: A walk to sweep: given a folder of its own, it builds its tree there, and
#: returns the run of the walk on it through the ledger it is then given.
Scenario = Callable[[Path], Callable[[Ledger], object]]


def sweep_interrupts(backend: Any, base: Path, scenario: Scenario) -> int:
    """Interrupt the walk of ``scenario`` at every instant in turn; return how many there were.

    The walk is run once to count the instants, then once for each, on a
    tree of its own, through a :class:`Ledger` around ``backend``, with a
    KeyboardInterrupt raised there. After each: every directory opened has
    been closed, and none twice (the ledger), and this process holds no
    descriptor that it did not hold before (where ``/dev/fd`` lists them:
    a directory that the walk gave up and never closed, or one that a
    backend's ``read_at`` or ``F_GETPATH`` opened). An interrupt, or the
    refusal that the scenario stages, ends a run; anything else raised
    fails the test (a descriptor closed twice shows so, as ``EBADF``).
    """
    counter = Interrupter(None)
    run = scenario(base / "count")
    sys.setprofile(counter)
    try:
        run(Ledger(backend))
    except JunkCleanerError:
        pass
    finally:
        sys.setprofile(None)
    assert counter.seen > 0
    for at in range(1, counter.seen + 1):
        run = scenario(base / str(at))
        ledger = Ledger(backend)
        before = open_descriptors()
        sys.setprofile(Interrupter(at))
        try:
            run(ledger)
        except (KeyboardInterrupt, JunkCleanerError):
            pass
        finally:
            sys.setprofile(None)
        assert not ledger.held, f"left open at instant {at}: {ledger.held}"
        assert not ledger.twice, f"closed twice at instant {at}: {ledger.twice}"
        assert not open_descriptors() - before, f"a descriptor left open at instant {at}"
    return counter.seen


#: The backends that the sweeps go through, each as it is and claiming the
#: other way of keeping its folders: those of this platform but the Windows
#: backend, whose removal is swept through the model of the system, on every
#: platform (see the tests of junk_cleaner._windows), and whose own closing
#: is CloseHandle, called directly. The walk's code, which every backend
#: shares, is swept here. A sweep runs the walk again for every instant, on
#: a tree of its own, under the profiler: on Windows, which makes and removes
#: files slowly, the path backend is swept as it is alone, every instant
#: still (the backend's code of Windows runs in it, and the walk's whole
#: chain of looks), and its claim to pin is swept on POSIX alone, where both
#: backends sweep it: it changes only which of the walk's shared code runs,
#: and took two fifths of these sweeps' time.
SWEPT: list[Any] = [
    PathBackend(),
    *([] if sys.platform == "win32" else [PinnedPathBackend()]),
    *([FdBackend(), PinnedFdBackend()] if _remove_empty._USE_FD else []),
]


def removal(spec: list[str], *, newcomer: bool = False) -> Scenario:
    """A scenario: the recursive removal of the tree ``spec``.

    With ``newcomer``, ``sub/new.temp`` arrives just before ``sub`` is first
    removed, so that its removal is refused as not empty and the folder is
    opened again, as itself, and listed anew.
    """

    def stage(base: Path) -> Callable[[Ledger], object]:
        """Build the tree under ``base``; return the walk on it."""
        root = tree(base, spec)
        arrived: list[bool] = []

        def arrive(op: str, name: str) -> OSError | None:
            """Bring ``sub/new.temp`` in as ``sub`` is first to be removed."""
            if newcomer and op == "rmdir" and name == "sub" and not arrived:
                arrived.append(True)
                (root / "sub" / "new.temp").write_bytes(b"")
            return None

        def walk(ledger: Ledger) -> object:
            """Remove the tree through ``ledger``."""
            ledger.hook = arrive
            return _run(ledger, root, True, remove=True)

        return walk

    return stage


#: A tree that a removal removes whole, a describer and a junk folder
#: included (whose check, phase 1, the removal walks first).
REMOVED = [
    "a.temp",
    ".DS_Store",
    "sub/",
    "sub/deep/",
    "sub/deep/c.temp",
    "__pycache__/",
    "__pycache__/x.pyc",
]
#: A tree that the check refuses three folders down, with two folders held.
REFUSED = ["a.temp", "sub/", "sub/b.temp", "sub/deep/", "sub/deep/keep.txt"]


@pytest.mark.parametrize("backend", SWEPT, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize(
    "scenario",
    [removal(REMOVED), removal(REFUSED), removal(["sub/", "sub/b.temp"], newcomer=True)],
    ids=["removed", "refused", "reopened"],
)
def test_no_interrupt_leaves_a_directory_open(
    backend: Any, scenario: Scenario, tmp_path: Path
) -> None:
    """An interrupt at any instant of a removal closes every directory it opened, once.

    Findings of the hostile review of 0.4.0: a KeyboardInterrupt at the
    entry of the descriptor backend's ``close`` (a Python function) lost the
    directory that ``_release``, ``_give_up``, ``_walk_root`` and ``_run``
    had given up, and one as ``os.open`` returned lost the directory just
    opened. And of these sweeps: one that arrived while the walk's clean-up
    closed the directories still held left the rest open. Swept over the
    removal of a whole tree (its check included), a check refused three
    folders down (whose clean-up closes two folders), and a removal refused
    as not empty, whose folder is opened again; a removal that stops
    part-way is swept by
    :func:`test_no_interrupt_leaves_a_directory_open_when_a_removal_stops`.
    """
    assert sweep_interrupts(backend, tmp_path, scenario) > 50


@pytest.mark.parametrize("backend", SWEPT, ids=lambda backend: type(backend).__name__)
def test_no_interrupt_leaves_a_directory_open_when_a_removal_stops(
    backend: Any, tmp_path: Path
) -> None:
    """An interrupt at any instant of a removal that stops part-way closes every directory, once.

    The removal stops three folders down (the deletion of ``c.temp`` is
    refused), with the folders above it held; its clean-up closes them,
    whatever interrupts it.
    """

    def stage(base: Path) -> Callable[[Ledger], object]:
        """Build the tree under ``base``; return the removal, whose deletion of c.temp fails."""
        root = tree(base, ["a.temp", "sub/", "sub/deep/", "sub/deep/c.temp", "sub/deep/d.temp"])
        failing = inject(backend, "unlink", "c.temp", 1, denied())

        def walk(ledger: Ledger) -> object:
            """Remove the tree through ``ledger``, around the failing backend."""
            ledger.inner = failing
            return _run(ledger, root, True, remove=True)

        return walk

    assert sweep_interrupts(backend, tmp_path, stage) > 50


def test_the_descriptor_backend_closes_through_the_system_directly() -> None:
    """The descriptor backend's ``close`` is ``os.close`` itself, called directly.

    No Python function stands between the walk's decision to close a
    descriptor and its closing, so no interrupt can come between them (see
    "Interrupts" in the module docs); a ``close`` written in Python, whose
    entry is an instant of an interrupt, lost the descriptor that the frame
    had given up (finding of the hostile review of 0.4.0).
    """
    assert FdBackend.close is os.close
    assert FdBackend().close is os.close


def test_opened_descriptors_are_never_lost(tmp_path: Path) -> None:
    """A descriptor that ``_opened`` opens is returned, or closed, whatever interrupts it.

    ``os.open`` is called from C, and the descriptor stored before control
    comes back to Python (see ``_opened``); an interrupt as that store
    returns closes it, and a refused opening holds nothing. The number of
    the descriptor that the interrupted opening took is the lowest free
    one, here and on Windows, which is then free again.
    """
    path = tmp_path / "a.temp"
    path.write_bytes(b"")
    descriptor = _remove_empty._opened(str(path), os.O_RDONLY)
    try:
        assert os.fstat(descriptor).st_size == 0
    finally:
        os.close(descriptor)
    with pytest.raises(FileNotFoundError):
        _remove_empty._opened(str(tmp_path / "missing"), os.O_RDONLY)

    def store_returns(frame: FrameType, event: str, argument: Any) -> None:
        """Interrupt as the store of the descriptor returns, in ``_opened``."""
        if (
            event == "c_return"
            and frame.f_code is _remove_empty._opened.__code__
            and getattr(argument, "__name__", "") == "extend"
        ):
            sys.setprofile(None)
            raise KeyboardInterrupt

    before = open_descriptors()
    sys.setprofile(store_returns)
    try:
        with pytest.raises(KeyboardInterrupt):
            _remove_empty._opened(str(path), os.O_RDONLY)
    finally:
        sys.setprofile(None)
    assert not open_descriptors() - before
    with pytest.raises(OSError) as closed:  # noqa: PT011 - each platform's own words
        os.fstat(descriptor)
    # EBADF everywhere, in each platform's words: POSIX's "Bad file
    # descriptor", and Windows' "[WinError 6] The handle is invalid"
    # (ERROR_INVALID_HANDLE, which Python maps to EBADF).
    assert closed.value.errno == errno.EBADF or getattr(closed.value, "winerror", None) == 6


def guarded_spans(scope: ast.AST) -> list[tuple[int, int]]:
    """The lines of the bodies of the ``try`` and ``with`` statements of ``scope``, its own alone.

    A ``try`` counts if it has handlers or a ``finally`` clause; the
    statements of a function, class or lambda nested in ``scope`` are
    another code object's, and are left out.
    """
    spans: list[tuple[int, int]] = []
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        guarded = isinstance(node, (ast.With, ast.AsyncWith)) or (
            isinstance(node, ast.Try) and bool(node.handlers or node.finalbody)
        )
        if guarded:
            body = node.body  # type: ignore[attr-defined]
            spans.append((body[0].lineno, body[-1].end_lineno or body[-1].lineno))
        pending.extend(ast.iter_child_nodes(node))
    return spans


def unguarded_jumps(module: Any) -> list[str]:
    """The backward jumps of ``module`` that lie in a guarded body and outside the exception table.

    Each function of the module, as this interpreter compiles it, is
    matched with its definition by name and first line; each of its
    ``JUMP_BACKWARD`` instructions whose line lies in the body of one of its
    own ``try`` or ``with`` statements must lie in a range of its exception
    table, or an interrupt delivered there (CPython delivers one at a
    backward jump) leaves the function without its handlers, its
    ``finally`` clauses or the exits of its ``with`` statements.
    """
    source = inspect.getsource(module)
    tree = ast.parse(source)
    scopes: dict[tuple[str, int], ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min([node.lineno, *(decorator.lineno for decorator in node.decorator_list)])
            scopes[node.name, first] = node
    found: list[str] = []
    pending = [compile(source, module.__file__, "exec")]
    while pending:
        code = pending.pop()
        pending.extend(constant for constant in code.co_consts if inspect.iscode(constant))
        key = (code.co_name, code.co_firstlineno)
        scope = tree if code.co_name == "<module>" else scopes.get(key)
        if scope is None:
            continue  # A comprehension or a lambda: it holds no statement.
        spans = guarded_spans(scope)
        # The table as dis reads it (Python 3.11 and later; not in typeshed).
        table = dis.Bytecode(code).exception_entries  # type: ignore[attr-defined]
        covered = [(entry.start, entry.end) for entry in table]
        for instruction in dis.get_instructions(code):
            line = instruction.positions.lineno if instruction.positions else None
            if (
                instruction.opname == "JUMP_BACKWARD"
                and line is not None
                and any(first <= line <= last for first, last in spans)
                and not any(start <= instruction.offset < end for start, end in covered)
            ):
                found.append(f"{code.co_qualname}, line {line}")
    return found


@pytest.mark.parametrize("module", ["_remove_empty", "_clean_dir", "_backend", "_windows"])
def test_no_loop_leaves_its_guard_on_an_interrupt(module: str) -> None:
    """No backward jump in a ``try`` or ``with`` of the modules that hold directories is unguarded.

    CPython 3.13 and 3.14 can leave the backward jump of a loop inside a
    ``try`` out of the ranges of the exception table; an interrupt that
    CPython delivers there leaves the function without running its
    ``finally`` clause (measured under real signals: the clean-up of the
    cleaning's walk was skipped, and the folders it held stayed open). The
    walks therefore take their turns in functions of their own, the mount ID
    is read without a loop inside its ``with``, and the waiter of the
    Windows engine cancels and settles a call in turns of their own too;
    this holds them to it on whichever interpreter runs the tests.
    """
    assert unguarded_jumps(importlib.import_module(f"junk_cleaner.{module}")) == []


# --- Companions, describers, mounts and replaced directories (the hostile review) ----


@pytest.mark.parametrize(
    ("spec", "removed"), [(["._photo.jpg"], (0, 0)), (["._photo.jpg", "a.temp"], (0, 1))]
)
def test_companions_are_checked_again(
    backend: Any, tmp_path: Path, spec: list[str], removed: tuple[int, int]
) -> None:
    """A companion whose file arrives after the check stays, with the file.

    The file arrives at the moment the removal looks for it, just before it
    would unlink the companion: with nothing removed yet, the refusal is a
    plain one; after a.temp (an ordinary entry, taken first), it is an
    incomplete removal.
    """
    root = tree(tmp_path, spec)
    photo = root / "photo.jpg"

    def hook(op: str, name: str) -> OSError | None:
        """Bring photo.jpg in at the moment the removal looks for it."""
        if op == "stat_at" and name == "photo.jpg" and not photo.exists():
            photo.write_bytes(b"")
        return None

    with pytest.raises(JunkCleanerError) as caught:
        _run(Faulty(backend, hook), root, False, remove=True)
    refusal = caught.value
    if isinstance(refusal, IncompleteRemovalError):
        assert counts(refusal.removed) == removed
        refusal = refusal.__cause__  # type: ignore[assignment]
    else:
        assert removed == (0, 0)
    assert isinstance(refusal, ContainsNonJunkError)
    assert refusal.reason is NonJunkReason.ACCOMPANIES
    assert refusal.entry_name == "._photo.jpg"
    assert refusal.rule is not None
    assert refusal.rule.key == "._*"
    assert str(refusal).endswith(
        'pattern "._*" makes it the companion of a file that is there and is not junk, '
        "whose metadata it holds"
    )
    assert (root / "._photo.jpg").exists(), "the companion stays"
    assert photo.exists()


@pytest.mark.parametrize(
    "spec", [["._a.temp", "a.temp"], ["._.DS_Store", ".DS_Store"], ["._._a", "._a"]]
)
def test_companions_go_once_their_files_have_gone(
    backend: Any, tmp_path: Path, spec: list[str]
) -> None:
    """Companions of junk, of a describer and of a companion go after what they accompany."""
    root = tree(tmp_path, spec)
    assert counts(_run(backend, root, False, remove=True)) == (1, 2)


def test_companions_whose_files_cannot_be_examined_stop_the_removal(
    backend: Any, tmp_path: Path
) -> None:
    """The second look at a companion's file failing stops the removal, naming the companion."""
    root = tree(tmp_path, ["._photo.jpg"])
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(inject(backend, "stat_at", "photo.jpg", 1, denied()), root, False, remove=True)
    assert caught.value.filename == str(root / "._photo.jpg")
    assert (root / "._photo.jpg").exists()


def test_describers_go_last(backend: Any, tmp_path: Path) -> None:
    """Describers go last, after the directory has been listed again.

    Whatever arrived meanwhile is dealt with first, and a describer never
    goes while something it could describe is there.
    """
    # A photo arrives once the junk is gone: the .DS_Store that may hold its
    # Finder comment stays.
    root = tree(tmp_path / "1", [".DS_Store", "a.temp"])

    def photo(op: str, name: str) -> OSError | None:
        """Bring a photo in as a.temp is removed."""
        if op == "unlink" and name == "a.temp":
            (root / "photo.jpg").write_bytes(b"")
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, photo), root, False, remove=True)
    assert counts(caught.value.removed) == (0, 1)
    assert isinstance(caught.value.__cause__, ContainsNonJunkError)
    assert caught.value.__cause__.reason is NonJunkReason.UNLISTED
    assert (root / ".DS_Store").exists(), "the describer stays"

    # Junk that arrives is removed first, then the describers.
    root2 = tree(tmp_path / "2", [".DS_Store", ".AppleDouble/", ".AppleDouble/a.jpg", "a.temp"])

    def junk(op: str, name: str) -> OSError | None:
        """Bring junk in as a.temp is removed."""
        if op == "unlink" and name == "a.temp":
            (root2 / "b.temp").write_bytes(b"")
        return None

    assert counts(_run(Faulty(backend, junk), root2, False, remove=True)) == (2, 4)

    # Junk that keeps arriving exhausts the bounded relisting: the removal
    # stops, and the describer stays.
    root3 = tree(tmp_path / "3", [".DS_Store", "n0.temp"])
    arrivals = 0

    def endless(op: str, name: str) -> OSError | None:
        """Bring another junk file in each time one is removed."""
        nonlocal arrivals
        if op == "unlink" and name.startswith("n"):
            arrivals += 1
            (root3 / f"n{arrivals}.temp").write_bytes(b"")
        return None

    with pytest.raises(IncompleteRemovalError) as exhausted:
        _run(Faulty(backend, endless), root3, False, remove=True)
    assert counts(exhausted.value.removed) == (0, MAX_RELISTS + 1)
    cause = exhausted.value.__cause__
    assert isinstance(cause, JunkCleanerIOError)
    assert cause.errno is None
    assert str(cause) == f"entries kept arriving in it while it was being removed: {str(root3)!r}"
    assert (root3 / ".DS_Store").exists()


def test_describer_listing_failures_stop_the_removal(backend: Any, tmp_path: Path) -> None:
    """The fresh look before the describers failing stops the removal, naming the directory."""
    root = tree(tmp_path, [".DS_Store", "a.temp"])
    # Phase 1 lists the target (1), phase 2 too (2); the third is the fresh look.
    with pytest.raises(IncompleteRemovalError) as caught:
        _run(inject(backend, "list", "", 3, denied()), root, False, remove=True)
    assert isinstance(caught.value.__cause__, JunkCleanerIOError)
    assert caught.value.__cause__.filename == str(root)
    assert (root / ".DS_Store").exists()


def test_each_describer_waits_for_a_fresh_look(backend: Any, tmp_path: Path) -> None:
    """Each describer goes only after a fresh look at its directory, not the first alone.

    Finding WALK-2 of the final review: one look was taken before the first
    describer, and the rest went on its word, so that a photo arriving as
    the first went had its sidecar data removed with the second. Here the
    photo arrives as ``.AppleDouble/a.jpg`` goes, after the look that let
    ``.AppleDouble`` go: the look before ``.DS_Store`` finds it, and
    ``.DS_Store`` stays. Without an arrival, the folder is listed once on
    its opening, then once before each of its two describers. As the Rust
    crate's ``each_describer_gate``.
    """
    root = tree(
        tmp_path / "1",
        [".AppleDouble/", ".AppleDouble/a.jpg", ".AppleDouble/b.jpg", ".DS_Store", "x.temp"],
    )

    def photo(op: str, name: str) -> OSError | None:
        """Bring a photo in as the first file of the AppleDouble folder goes."""
        if op == "unlink" and name == "a.jpg":
            (root / "photo.jpg").write_bytes(b"a photo")
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, photo), root, False, remove=True)
    assert counts(caught.value.removed) == (1, 3)
    cause = caught.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    assert (cause.reason, cause.path) == (NonJunkReason.UNLISTED, str(root / "photo.jpg"))
    assert (root / ".DS_Store").exists(), "the describer stays"

    root2 = tree(tmp_path / "2", [".AppleDouble/", ".AppleDouble/a.jpg", ".DS_Store", "x.temp"])
    listings = 0
    removing = False

    def watched(op: str, name: str) -> OSError | None:
        """Count the listings of the removal, from its first deletion on."""
        nonlocal listings, removing
        del name
        removing |= op == "unlink"
        if removing and op == "list":
            listings += 1
        return None

    assert counts(_run(Faulty(backend, watched), root2, False, remove=True)) == (2, 3)
    # Two looks before the describers, and the listing of .AppleDouble.
    assert listings == 3


def test_companions_are_judged_by_stored_names(backend: Any, tmp_path: Path) -> None:
    """The file that a companion accompanies is judged by the name its folder stores.

    Finding WALK-6 of the final review: on a case-insensitive volume (macOS,
    Windows), ``._Thumbs.db`` finds a ``THUMBS.DB`` that arrived after the
    check, which the rules do not call junk: the companion stays. On a
    case-sensitive one (Linux), ``Thumbs.db`` is not there, the companion
    goes, and ``THUMBS.DB`` stops the removal. As the Rust crate's
    ``companions_by_stored_names``.
    """
    root = tree(tmp_path, ["._Thumbs.db", "a.temp"])

    def arrival(op: str, name: str) -> OSError | None:
        """Bring THUMBS.DB in as a.temp goes."""
        if op == "unlink" and name == "a.temp":
            (root / "THUMBS.DB").write_bytes(b"not junk by its name")
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, arrival), root, False, remove=True)
    cause = caught.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    if (root / "thumbs.db").exists():
        assert (cause.reason, cause.path) == (
            NonJunkReason.ACCOMPANIES,
            str(root / "._Thumbs.db"),
        )
        assert (root / "._Thumbs.db").exists(), "the companion stays"
    else:
        assert (cause.reason, cause.path) == (NonJunkReason.UNLISTED, str(root / "THUMBS.DB"))
    assert (root / "THUMBS.DB").exists()


def respelled(old: str, new: str) -> Callable[[list[str]], list[str]]:
    """A listing hook under which the folder stores ``old`` as ``new``."""
    return lambda names: [new if name == old else name for name in names]


def test_companions_are_judged_by_stored_names_on_every_volume(
    backend: Any, tmp_path: Path
) -> None:
    """The same as the test above, staged on every volume.

    The file the companion accompanies arrives under the companion's own
    spelling, which every volume finds, and its folder stores it under
    another (as a volume that ignores case finds ``Thumbs.db`` stored as
    ``THUMBS.DB``): judged by the stored name, which is not junk, it keeps
    the companion, though the name looked for is junk. As the Rust crate's
    ``companions_by_stored_names``.
    """
    root = tree(tmp_path, ["._Thumbs.db", "a.temp"])

    def arrival(op: str, name: str) -> OSError | None:
        """Bring Thumbs.db in as a.temp goes."""
        if op == "unlink" and name == "a.temp":
            (root / "Thumbs.db").write_bytes(b"")
        return None

    staged = Faulty(backend, arrival, list_hook=respelled("Thumbs.db", "THUMBS.DB"))
    with pytest.raises(IncompleteRemovalError) as caught:
        _run(staged, root, False, remove=True)
    cause = caught.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    assert (cause.reason, cause.path) == (NonJunkReason.ACCOMPANIES, str(root / "._Thumbs.db"))
    assert (root / "._Thumbs.db").exists(), "the companion stays"
    assert (root / "Thumbs.db").exists()


def test_companions_whose_listing_fails_stop_the_removal(backend: Any, tmp_path: Path) -> None:
    """The look at the stored names, for a companion, failing stops the removal, naming it."""
    # A companion of a companion: in the removal, the plain junk goes first,
    # then the companions in bytewise order, so that ._._Thumbs.db is judged
    # while ._Thumbs.db, which it accompanies, is still there.
    root = tree(tmp_path, ["._._Thumbs.db", "._Thumbs.db", "Thumbs.db"])
    # Each phase lists the target (1 and 2); the third listing is the look
    # at the stored name of ._Thumbs.db.
    with pytest.raises(IncompleteRemovalError) as caught:
        _run(inject(backend, "list", "", 3, denied()), root, False, remove=True)
    assert counts(caught.value.removed) == (0, 1)
    cause = caught.value.__cause__
    assert isinstance(cause, JunkCleanerIOError)
    assert (cause.errno, cause.filename) == (errno.EACCES, str(root / "._._Thumbs.db"))
    assert (root / "._._Thumbs.db").exists()
    assert (root / "._Thumbs.db").exists()


def test_entries_being_deleted_by_others_are_refused_beforehand(
    backend: Any, tmp_path: Path
) -> None:
    """An entry that another program is deleting, and still holds, is refused by the check.

    Finding TP2 of the final review: it stays in its folder until that
    program closes it, so its folder cannot go; the check refuses it, in the
    words of the Rust crate, and nothing is removed. In the removal, where
    it is met only if it was marked after the check, it has gone as far as
    the removal is concerned, and is not counted. The state comes from the
    Windows backend; here it is injected (from its status and from the
    check's question), so that the walk's decision is tested on every
    backend. As the Rust crate's ``being_deleted_by_others``.
    """
    pending = BeingDeletedError(errno.ENOENT, BEING_DELETED, "p.temp")
    for op in ("stat_at", "deletable"):
        root = tree(tmp_path / op, ["a.temp", "p.temp"])
        with pytest.raises(JunkCleanerIOError) as caught:
            _run(inject(backend, op, "p.temp", 1, pending), root, False, remove=True)
        assert (caught.value.errno, caught.value.strerror, caught.value.filename) == (
            errno.EBUSY,
            BEING_DELETED,
            str(root / "p.temp"),
        )
        assert (root / "a.temp").exists(), "nothing removed"
    # Marked between the phases, and closed at once: skipped, not counted,
    # then removed when its folder is listed again.
    root = tree(tmp_path / "later", ["a.temp", "p.temp"])
    later = inject(backend, "stat_at", "p.temp", 2, pending)
    assert counts(_run(later, root, False, remove=True)) == (1, 2)
    assert not root.exists()


def project_and_trash(base: Path) -> tuple[Path, Path, Path]:
    """A tree ``project/build`` of junk, and a volume's Trash beside it, both under ``base``.

    Returns the project (the parent of the target), the target and the Trash.
    """
    project = base / "project"
    build = project / "build"
    (build / "sub").mkdir(parents=True)
    for file in ("a.temp", "b.temp", "sub/c.temp"):
        (build / file).write_bytes(b"junk")
    trash = base / ".Trashes" / "501"
    trash.mkdir(parents=True)
    return project, build, trash


#: The backends that do not pin their folders, as they are, with the Windows
#: backend (which does) and its twin that claims not to: on Windows the move
#: of the parent fails, and the removal finishes where it was.
MOVABLE: list[Any] = [*UNPINNED]
if sys.platform == "win32":
    MOVABLE.extend([WindowsBackend(native()), UnpinnedWindowsBackend(native())])


@pytest.mark.parametrize("mover", MOVABLE, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("after", ["nothing", "another", "unreadable"])
def test_parents_moved_during_the_removal_stop_it(mover: Any, after: str, tmp_path: Path) -> None:
    """The parent of the target, moved during the removal, stops it before the next deletion.

    Findings WALK-5 and TP9 of the final review: the parent (here moved into
    a volume's Trash, a folder above it along) was never looked at, and the
    removal went on emptying the tree inside the Trash. It is looked at
    before every deletion, by the path at which it was located: whether
    something else then lies at that path, or nothing, or the look itself
    fails, the removal stops, naming the parent. A backend that pins its
    folders (Windows) holds the parent, so the move fails, and the removal
    finishes where it was. As the Rust crate's ``moved_parents``.
    """
    project, build, trash = project_and_trash(tmp_path)
    moved: list[int | None] = []
    failing = False

    def racing(op: str, name: str) -> OSError | None:
        """Move the parent away at the first deletion, then fail every look by path if asked."""
        nonlocal failing
        del name
        if op == "unlink" and not moved:
            try:
                project.rename(trash / "project")
            except OSError as error:
                moved.append(getattr(error, "winerror", error.errno) or -1)
            else:
                moved.append(None)
                if after == "another":
                    project.mkdir()
                failing = after == "unreadable"
        return denied() if failing and op == "stat_path" else None

    outcome: RemoveOutcome | None = None
    stopped: BaseException | None = None
    try:
        outcome = _run(Faulty(mover, racing), build, True, remove=True)
    except JunkCleanerError as error:
        stopped = error
    # A backend that pins its folders holds the parent: the move fails.
    if moved != [None]:
        assert moved in ([32], [5]), moved
        assert outcome is not None, stopped
        assert counts(outcome) == (2, 3)
        return
    trashed = trash / "project" / "build"
    # Whatever else, nothing was emptied inside the Trash.
    assert (trashed / "b.temp").exists(), (after, stopped)
    assert (trashed / "sub" / "c.temp").exists(), (after, stopped)
    assert outcome is None
    # The path backend verifies, by path, the parent and every folder below
    # it before each of its own operations (the Rust crate's path backend
    # leaves this to the walk): it stops at the very first deletion, naming
    # the entry, with its own words, whatever lies at the parent's path now.
    if isinstance(mover, PathBackend):
        assert isinstance(stopped, JunkCleanerIOError)
        assert stopped.filename == str(build / "a.temp")
        assert "is no longer the one that was opened" in str(stopped.strerror)
        assert (build.parent.parent / ".Trashes" / "501" / "project" / "build" / "a.temp").exists()
        return
    removed = (0, 0)
    if isinstance(stopped, IncompleteRemovalError):
        removed = counts(stopped.removed)
        stopped = stopped.__cause__
    # The first file went in the instant after its look (through the
    # descriptor that follows its folder; the path backend found nothing at
    # its path), and the next look found the parent gone from its place.
    assert removed in ((0, 1), (0, 0)), (after, removed)
    assert isinstance(stopped, JunkCleanerIOError)
    assert stopped.filename == str(project)
    if after == "unreadable":
        assert stopped.errno == errno.EACCES
    else:
        assert (stopped.errno, stopped.strerror) == (None, MOVED)


def test_late_mounts_are_refused(backend: Any, tmp_path: Path) -> None:
    """A file system mounted on a subdirectory between its status and its opening is refused."""
    root = tree(tmp_path, ["sub/", "sub/a.temp"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(mounted_at(backend, 3), root, True, remove=True)
    assert caught.value.reason is NonJunkReason.MOUNT_POINT
    assert caught.value.entry_name == "sub"
    assert (root / "sub" / "a.temp").exists()


@pytest.mark.parametrize(("nth", "field"), [(2, "device"), (3, "device"), (2, "mount")])
def test_late_mounts_on_the_target_are_refused(
    backend: Any, tmp_path: Path, nth: int, field: str
) -> None:
    """A file system mounted on the target, in either phase, is refused before anything goes.

    The device tells another file system; on Linux the mount ID also tells
    a bind mount of the same file system.
    """
    root = tree(tmp_path, ["a.temp"])
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(mounted_at(backend, nth, field), root, False, remove=True)
    assert caught.value.errno == errno.EBUSY
    assert (root / "a.temp").exists()


def test_bind_mounts_of_subdirectories_are_refused(backend: Any, tmp_path: Path) -> None:
    """A subdirectory on another mount of the same device (a Linux bind mount) is refused."""
    root = tree(tmp_path, ["sub/", "sub/a.temp"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(mounted_at(backend, 3, "mount"), root, True, remove=True)
    assert caught.value.reason is NonJunkReason.MOUNT_POINT


@pytest.mark.parametrize(("wanted", "spec"), [("sub", ["sub/", "sub/a.temp"]), ("t", ["a.temp"])])
def test_replaced_directories_are_refused(
    backend: Any, tmp_path: Path, wanted: str, spec: list[str]
) -> None:
    """A directory whose status shows another inode than what is then opened is refused.

    Every handle-based backend can tell (POSIX descriptors and Windows
    handles both read an identity); the path backend on Windows cannot.
    """
    if not reports_inodes(backend, tmp_path):
        pytest.skip("this backend reads no file identifiers here, and cannot tell")
    root = tree(tmp_path, spec)
    swapped = alter(
        backend,
        "stat_at",
        wanted,
        lambda meta: dataclasses.replace(meta, inode=(meta.inode or 0) ^ 1),
    )
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(swapped, root, True, remove=True)
    assert caught.value.errno is None
    assert "it was replaced while it was being examined" in str(caught.value)
    assert (root / "a.temp").exists() or (root / "sub" / "a.temp").exists()


@pytest.mark.parametrize("target", [".TRASHES", ".trashes", ".Trashes/501", ".fseventsd/x/y"])
def test_unsafe_targets_are_refused(backend: Any, tmp_path: Path, target: str) -> None:
    """An unsafe directory is refused as the target in any spelling, and so is anything inside."""
    root = tmp_path.joinpath(*target.split("/"))
    root.mkdir(parents=True)
    (root / "a.temp").write_bytes(b"")
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, False, remove=True)
    inside = "/" in target
    assert caught.value.reason is (NonJunkReason.INSIDE_UNSAFE if inside else NonJunkReason.UNSAFE)
    assert caught.value.rule is not None
    assert caught.value.entry_name == root.name
    assert (root / "a.temp").exists()


@pytest.mark.parametrize(
    ("folder", "key"),
    [
        (".trash", ".Trash"),
        (".TRASHES", ".Trashes"),
        ("$recycle.bin", "$Recycle.Bin"),
        (".Trash-1001", ".Trash-*"),
        (".trash-1234", ".Trash-*"),
    ],
)
@pytest.mark.parametrize("recursive", [False, True])
@pytest.mark.parametrize("remove", [False, True])
def test_unsafe_folders_are_refused_in_any_spelling(
    backend: Any, tmp_path: Path, folder: str, key: str, *, recursive: bool, remove: bool
) -> None:
    """An unsafe folder met in a walk is refused under any ASCII spelling, or by a pattern.

    With or without ``recursive``, in the check and in the removal alike,
    before anything is removed; the refusal names the folder as it is stored
    and the rule that decided, as the Rust crate's does. The defect of 2nd
    December 2026: ``base/.trash``, holding only a ``.DS_Store``, was compared
    exactly with ``.Trash``, entered, and removed with ``base``, though named
    as the target it was refused.
    """
    root = tree(tmp_path, ["a.temp", f"{folder}/", f"{folder}/.DS_Store"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, recursive, remove=remove)
    assert caught.value.reason is NonJunkReason.UNSAFE
    assert caught.value.rule is not None
    assert caught.value.rule.key == key
    assert caught.value.path == str(root / folder)
    assert caught.value.entry_name == folder
    assert (root / "a.temp").exists()
    assert (root / folder / ".DS_Store").exists()


@pytest.mark.parametrize(
    ("target", "key", "inside"),
    [
        (".trash", ".Trash", False),
        ("$recycle.bin", "$Recycle.Bin", False),
        (".Trash-1001", ".Trash-*", False),
        (".trash-1234", ".Trash-*", False),
        (".trash/old", ".Trash", True),
        (".TRASH-1001/files", ".Trash-*", True),
    ],
)
def test_unsafe_targets_are_refused_by_their_rules(
    backend: Any, tmp_path: Path, target: str, key: str, *, inside: bool
) -> None:
    """A target refused by name names the rule of the one judgement of folder names.

    An unsafe name in another ASCII case, or a directory pattern; a folder
    inside one is refused as lying inside it, by the same rule.
    """
    root = tmp_path.joinpath(*target.split("/"))
    root.mkdir(parents=True)
    (root / "a.temp").write_bytes(b"")
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.reason is (NonJunkReason.INSIDE_UNSAFE if inside else NonJunkReason.UNSAFE)
    assert caught.value.rule is not None
    assert caught.value.rule.key == key
    assert caught.value.path == str(root)
    assert (root / "a.temp").exists()


@pytest.mark.parametrize("recursive", [False, True])
def test_unsafe_names_inside_junk_folders_go_with_them(
    backend: Any, tmp_path: Path, *, recursive: bool
) -> None:
    """Everything inside a junk folder is junk, whatever it is called.

    A folder named like an unsafe one inside ``__pycache__`` goes with it,
    in any spelling, with or without ``recursive`` (the owner's decision of
    2nd December 2026, which keeps the rule that a junk folder goes whole).
    """
    root = tree(
        tmp_path,
        [
            "__pycache__/",
            "__pycache__/.Trashes/",
            "__pycache__/.Trashes/a.txt",
            "__pycache__/.trash/",
            "__pycache__/.Trash-1001/",
        ],
    )
    outcome = _run(backend, root, recursive, remove=True)
    assert (outcome.directories_removed, outcome.files_removed) == (5, 1)
    assert not root.exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="the volume of a Mac that ignores case")
def test_another_spelling_of_the_trash_on_the_macs_own_volume(tmp_path: Path) -> None:
    """On the Mac's own volume, ``base/.trash`` is the folder ``base/.Trash``: refused.

    The two names reach the same inode, and removing ``base`` recursively is
    refused at ``base/.trash``, by the rule ``.Trash``, with nothing removed:
    the reproduction of the report of 2nd December 2026, which found the
    walk removing it there. A Mac whose temporary folder lies on a volume
    that tells case apart cannot stage the case, and fails.
    """
    base = tmp_path / "base"
    trash = base / ".trash"
    trash.mkdir(parents=True)
    (trash / ".DS_Store").write_bytes(b"")
    folded = os.stat(base / ".Trash")
    stored = os.stat(trash)
    assert (folded.st_dev, folded.st_ino) == (stored.st_dev, stored.st_ino)
    for remove in (check_removable, remove_empty_dir):
        with pytest.raises(ContainsNonJunkError) as caught:
            remove(str(base), recursive=True)
        assert caught.value.reason is NonJunkReason.UNSAFE
        assert caught.value.rule is not None
        assert caught.value.rule.key == ".Trash"
        assert caught.value.path == str(trash)
        assert str(caught.value) == (
            f"found non-junk entry '{trash}': directory name \".Trash\" lists it as "
            "os-metadata, but not as safe to delete: Trash folder of macOS (~/.Trash) and of "
            "Linux desktops at a volume root; it holds trashed files."
        )
    assert (trash / ".DS_Store").exists()


def test_unsafe_directories_are_recognised_by_identity(backend: Any, tmp_path: Path) -> None:
    """A target that is, by identity, the directory an unsafe rule names is refused.

    Staged by giving ``t`` the identity of a real ``.Trashes`` beside it, as
    a case-insensitive volume (a long s in place of the s) or a Windows 8.3
    name would, as the backend itself reads that identity. A
    ``$RECYCLE.BIN`` beside it, another directory, is passed over.
    """
    if not reports_inodes(backend, tmp_path):
        pytest.skip("this backend reads no file identifiers here, and cannot tell")
    root = tree(tmp_path, ["a.temp"])
    (tmp_path / ".Trashes").mkdir()
    (tmp_path / "$RECYCLE.BIN").mkdir()
    parent = backend.open_dir(str(tmp_path))
    try:
        trash = backend.stat_at(parent, ".Trashes")
    finally:
        backend.close(parent)
    staged = alter(
        backend,
        "stat_at",
        "t",
        lambda meta: dataclasses.replace(meta, device=trash.device, inode=trash.inode),
    )
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(staged, root, False, remove=True)
    assert caught.value.reason is NonJunkReason.UNSAFE
    assert caught.value.rule is not None
    assert caught.value.rule.key == ".Trashes"
    assert (root / "a.temp").exists()


def test_folded_spellings_of_unsafe_directories(tmp_path: Path) -> None:
    """On a volume that folds case, a long s (U+017F) in ``.Trashes`` still opens it: refused."""
    trash = tmp_path / ".Trashes"
    trash.mkdir()
    (trash / "a.temp").write_bytes(b"")
    folded = tmp_path / ".Tra\u017fhes"
    if not folded.exists():
        pytest.skip("the volume does not fold Unicode case")
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(str(folded))
    assert caught.value.reason is NonJunkReason.UNSAFE
    assert (trash / "a.temp").exists()


def test_unsafe_targets_reached_through_dot_dot(tmp_path: Path) -> None:
    """A path ending in .. that resolves to an unsafe directory is refused, whatever its case.

    Python's realpath keeps the case as typed, where the C library's keeps
    the stored case; the refusal holds either way, because it ignores the
    ASCII case of the name.
    """
    root = tree(tmp_path, ["sub/"], name=".Trashes")
    spellings = [root / "sub" / ".."]
    if (tmp_path / ".trashes").exists():  # A case-insensitive volume.
        spellings.append(tmp_path / ".trashes" / "sub" / "..")
    for path in spellings:
        with pytest.raises(ContainsNonJunkError) as caught:
            check_removable(str(path), recursive=True)
        assert caught.value.reason is NonJunkReason.UNSAFE
        assert caught.value.entry_name.lower() == ".trashes"
    assert (root / "sub").exists()


@pytest.mark.parametrize("suffix", ["/", "/.", "/sub/.."])
def test_refused_targets_name_the_entry(tmp_path: Path, suffix: str) -> None:
    """The entry name of a refused target is the name it resolved to, not '', '.' or '..'."""
    root = tree(tmp_path, ["sub/"], name=".Trashes")
    path = str(root) + suffix
    with pytest.raises(ContainsNonJunkError) as caught:
        check_removable(path)
    assert caught.value.entry_name == ".Trashes"
    assert caught.value.path == path


def test_enclosing_unsafe_directories_are_found_in_the_location() -> None:
    """Every name of the location of the parent is searched, in any ASCII case."""
    rule = _enclosing_unsafe(os.path.join(os.sep, "nowhere", ".spotlight-v100", "x", ".."))
    assert rule is not None
    assert rule.key == ".Spotlight-V100"
    assert _enclosing_unsafe(os.path.join(os.sep, "nowhere", "fine")) is None
    assert _enclosing_unsafe(os.path.join(os.sep, "nowhere", "$RECYCLE.BIN-not")) is None


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("\\\\?\\C:\\x\\$RECYCLE.BIN", "C:\\x\\$RECYCLE.BIN"),
        ("\\\\?\\UNC\\server\\share\\x", "\\\\server\\share\\x"),
        ("\\\\?\\unc\\server\\share", "\\\\server\\share"),
        ("\\??\\C:\\x", "C:\\x"),
        ("\\??\\UNC\\server\\share\\x", "\\\\server\\share\\x"),
        ("C:\\x", "C:\\x"),
        ("/private/var/x", "/private/var/x"),
        ("\\\\server\\share", "\\\\server\\share"),
    ],
)
def test_verbatim_prefixes_are_dropped(given: str, expected: str) -> None:
    """A path read back from Windows loses its verbatim prefix, and nothing else."""
    assert _without_verbatim(given) == expected


def test_targets_are_named_as_win32_names_them() -> None:
    """On Windows the target is named as Win32 names it, unless it is verbatim (decision 5).

    The full-path function stands for GetFullPathNameW, which the guest
    tests run for real; here the decision alone is tested, everywhere.
    """
    calls: list[str] = []

    def full_path(path: str) -> str:
        """Record the call, and strip the trailing dots and spaces as Win32 would."""
        calls.append(path)
        return "C:\\" + "\\".join(part.rstrip(". ") for part in path[3:].split("\\"))

    assert _as_win32_names("C:\\par.\\bar. .", full_path) == "C:\\par\\bar"
    assert calls == ["C:\\par.\\bar. ."]
    for exact in ["\\\\?\\C:\\x\\bar.", "\\??\\C:\\x\\bar ", "C:\\x\\a\0b."]:
        assert _as_win32_names(exact, full_path) is exact
    assert len(calls) == 1, "verbatim paths and paths holding a NUL are never rewritten"


@pytest.mark.skipif(WINDOWS, reason="descriptors are POSIX's; the function is never used there")
def test_descriptor_paths_are_read_back(tmp_path: Path) -> None:
    """The path of an open descriptor comes from /proc/self/fd on Linux, F_GETPATH on macOS.

    The Linux form is staged in a folder of links like /proc/self/fd, so
    that it is tested everywhere; a link that is not absolute, one to a
    deleted directory, and one that is not there give no path, and neither
    does a platform that has no way to read one.
    """
    fd_folder = tmp_path / "fd"
    fd_folder.mkdir()
    (fd_folder / "7").symlink_to("/home/user/folder")
    (fd_folder / "8").symlink_to("relative")
    (fd_folder / "9").symlink_to("/home/user/gone (deleted)")
    assert _descriptor_path(7, "linux", str(fd_folder)) == "/home/user/folder"
    assert _descriptor_path(7, "android", str(fd_folder)) == "/home/user/folder"
    for missing in [8, 9, 10]:
        assert _descriptor_path(missing, "linux", str(fd_folder)) is None
    assert _descriptor_path(7, "freebsd", str(fd_folder)) is None
    if sys.platform in ("darwin", "linux"):
        descriptor = os.open(tmp_path, os.O_RDONLY)
        try:
            assert _descriptor_path(descriptor) == os.path.realpath(tmp_path)
        finally:
            os.close(descriptor)
        # A descriptor that F_GETPATH (or /proc) cannot read gives no path,
        # and the caller falls back, as the Rust crate does (finding WALK-7
        # of the final review: F_GETPATH failing refused the removal here).
        assert _descriptor_path(descriptor) is None


#: A name of 200 bytes, of which a few make a chain of folders deeper than
#: macOS can report (MAXPATHLEN: 1,024 bytes).
DEEP_NAME = "d" * 200


def deep_chain(base: Path) -> list[str]:
    """Make, under ``base``, a chain of folders whose deepest lies beyond 1,024 bytes; its names.

    The chain is made relative to descriptors, since a path that long can
    be given to no system call. The deepest folder holds ``t`` (with
    ``a.temp`` and ``keep.txt``) and an empty ``x``.
    """
    levels = (1_024 + 64 - len(os.fsencode(os.path.realpath(base)))) // (len(DEEP_NAME) + 1) + 1
    descriptor = os.open(base, os.O_RDONLY)
    try:
        for _ in range(levels):
            os.mkdir(DEEP_NAME, dir_fd=descriptor)
            deeper = os.open(DEEP_NAME, os.O_RDONLY, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = deeper
        for folder in ("t", "x"):
            os.mkdir(folder, dir_fd=descriptor)
        for name in ("a.temp", "keep.txt"):
            os.close(os.open(f"t/{name}", os.O_WRONLY | os.O_CREAT, dir_fd=descriptor))
    finally:
        os.close(descriptor)
    return [DEEP_NAME] * levels


def enter(base: Path, names: list[str]) -> None:
    """Make the folder reached from ``base`` through ``names`` the current one, by descriptors."""
    descriptor = os.open(base, os.O_RDONLY)
    try:
        for name in names:
            deeper = os.open(name, os.O_RDONLY, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = deeper
        # A test of sys.platform, which mypy follows: Windows has no fchdir,
        # and the test that calls this runs on macOS alone.
        if sys.platform == "win32":
            pytest.skip("descriptors are POSIX's")
        else:
            os.fchdir(descriptor)
    finally:
        os.close(descriptor)


@pytest.mark.skipif(sys.platform != "darwin", reason="MAXPATHLEN and F_GETPATH are macOS's")
def test_paths_longer_than_macos_reports_are_refused_in_their_own_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A target deeper than macOS can report (1,024 bytes) is refused clearly, never as a full disk.

    ``F_GETPATH`` answers ENOSPC ("No space left on device") for a path that
    does not fit in ``MAXPATHLEN`` bytes, and the four functions reported
    that (finding of the hostile review of 0.4.0). In a real chain of
    folders deeper than that, each of them now refuses, removing nothing:

    - the target given by its absolute path: its parent cannot be opened,
      ENAMETOOLONG as the system says it (the Rust programs say the same);
    - the target given from a current folder that lies that deep: its
      parent cannot be located, ENAMETOOLONG in words of its own, as the
      Rust crate refuses it (the second review of 0.4.0: it was refused as a
      parent that cannot be located, the cause alone saying why), with no
      ENOSPC behind it;
    - ``.`` and ``x/..``: the target cannot be made canonical, ENAMETOOLONG
      in words of its own (the Rust programs say the same of the ERANGE,
      "Result too large", of the C library's ``realpath``).
    """
    names = deep_chain(tmp_path)
    deepest = os.path.join(tmp_path, *names)
    assert len(os.fsencode(os.path.realpath(tmp_path))) + len(names) * 201 > 1_024
    descriptor = os.open(tmp_path, os.O_RDONLY)
    for name in names:
        deeper = os.open(name, os.O_RDONLY, dir_fd=descriptor)
        os.close(descriptor)
        descriptor = deeper
    try:
        with pytest.raises(OSError, match="longer than macOS can report") as caught:
            _f_getpath(descriptor)
        assert (caught.value.errno, caught.value.strerror) == (errno.ENAMETOOLONG, _TOO_LONG)
        assert caught.value.__cause__ is None
        assert caught.value.__suppress_context__
        assert _descriptor_path(descriptor) is None
    finally:
        os.close(descriptor)
    functions: list[Callable[[str], object]] = [
        functools.partial(check_removable, recursive=True),
        functools.partial(remove_empty_dir, recursive=True),
        functools.partial(check_clean, recursive=True),
        functools.partial(clean_dir, recursive=True),
    ]
    monkeypatch.chdir(tmp_path)  # The current folder is given back afterwards.
    for function in functions:
        with pytest.raises(JunkCleanerIOError) as opened:
            function(os.path.join(deepest, "t"))
        assert opened.value.errno == errno.ENAMETOOLONG
        enter(tmp_path, names)
        with pytest.raises(JunkCleanerIOError) as located:
            function("t")
        assert (located.value.errno, located.value.strerror, located.value.filename) == (
            errno.ENAMETOOLONG,
            _TOO_LONG,
            "t",
        )
        cause = located.value.__cause__
        assert isinstance(cause, OSError)
        assert (cause.errno, cause.strerror) == (errno.ENAMETOOLONG, _TOO_LONG)
        assert cause.__cause__ is None
        assert cause.__suppress_context__
        for current, given in ([*names, "t"], "."), (names, "x/.."):
            enter(tmp_path, current)
            with pytest.raises(JunkCleanerIOError) as canonical:
                function(given)
            assert (canonical.value.errno, canonical.value.strerror) == (
                errno.ENAMETOOLONG,
                _TOO_LONG,
            )
            assert canonical.value.filename == given
            assert "No space" not in str(canonical.value)
        enter(tmp_path, [*names, "t"])
        assert sorted(os.listdir(".")) == ["a.temp", "keep.txt"], "nothing is removed"
        os.chdir(tmp_path)


def locating(
    located: str | None, named: Meta | OSError, *, pins: bool = True, at: Meta | None = None
) -> Any:
    """A :class:`LocatingBackend`, typed as the backend the function under test takes."""
    return LocatingBackend(located, named, pins=pins, at=at)


class LocatingBackend:
    """Just enough of a backend for _parent_location: a path read back, and a status."""

    def __init__(
        self, located: str | None, named: Meta | OSError, *, pins: bool, at: Meta | OSError | None
    ) -> None:
        """Answer path_of with ``located``, and stat_path with ``at`` there and ``named`` elsewhere.

        ``named`` is raised if it is an error; ``at`` (the status of the path
        read back) is ``named`` when not given. ``pins`` is what
        pins_folders answers.
        """
        self.located = located
        self.named = named
        self.at: Meta | OSError = named if at is None else at
        self.pins = pins
        self.asked: list[str] = []

    def pins_folders(self) -> bool:
        """Whether the backend pins its folders, as the test chose."""
        return self.pins

    def path_of(self, directory: Any) -> str | None:
        """The path read back (never an error: a backend that cannot read one says None)."""
        del directory
        return self.located

    def stat_path(self, path: str) -> Meta:
        """The status of ``path``, recording it, or the error raised."""
        self.asked.append(path)
        found = self.at if path == self.located else self.named
        if isinstance(found, OSError):
            raise found
        return found


def test_parents_are_looked_at_where_they_were_located() -> None:
    """The walk's look at the parent of the target: by the path at which it was located.

    What that path names must be a directory with the parent's identity:
    nothing there, a file, or another directory is the parent moved or
    replaced, reported for the parent; a failure to look is reported as it
    is, for the parent (findings WALK-5 and TP9 of the final review). The
    moved-parent scenarios stage this on the descriptor backend; here every
    answer is injected, so that it is tested on every platform (on Windows
    the backend pins, and the path backend's own verification answers
    first).
    """
    parent = Meta(FileKind.DIRECTORY, 1, 2, None, None, sticky=False, immutable=False)
    place = _Place("/where/it/lies", 1, 2, "/the/parent")
    cases: list[tuple[Meta | OSError, tuple[int | None, str] | None]] = [
        (parent, None),
        (FileNotFoundError(errno.ENOENT, "gone"), (None, MOVED)),
        (builtins.NotADirectoryError(errno.ENOTDIR, "a file above"), (None, MOVED)),
        (PermissionError(errno.EACCES, "denied"), (errno.EACCES, "denied")),
        (dataclasses.replace(parent, inode=3), (None, MOVED)),
        (dataclasses.replace(parent, kind=FileKind.REGULAR_FILE), (None, MOVED)),
    ]
    for named, expected in cases:
        backend: Any = LocatingBackend("/where/it/lies", named, pins=False, at=None)
        walk: Any = _Walk(backend, "/the/parent/t", False, place)
        if expected is None:
            walk._parent_in_place()
            assert backend.asked == ["/where/it/lies"]
            continue
        with pytest.raises(JunkCleanerIOError) as caught:
            walk._parent_in_place()
        assert (caught.value.errno, caught.value.strerror) == expected, named
        assert caught.value.filename == "/the/parent"


def test_parents_are_located_where_they_lie(tmp_path: Path) -> None:
    """The parent's place is read back from it; else its canonical path, confirmed by identity.

    A backend that pins its folders needs no confirmation of the path read
    back; one that does not must find the parent at it (its status there,
    a directory with the parent's identity), since the walk looks at the
    parent there before every deletion; a path read back that names another
    directory, nothing, or a file falls back on the canonical path, as the
    Rust crate's ``located`` does (finding WALK-7 of the final review).
    Neither available, or the canonical path naming another directory,
    refuses: the refusal of an unsafe ancestor never falls back on the path
    as given (finding RA5).
    """
    parent = Meta(FileKind.DIRECTORY, 1, 2, None, None, sticky=False, immutable=False)
    other = dataclasses.replace(parent, inode=3)
    a_file = dataclasses.replace(parent, kind=FileKind.REGULAR_FILE)
    unknown = dataclasses.replace(parent, device=None, inode=None)
    canonical = _canonical(str(tmp_path))
    read_back = locating("/where/it/lies", parent)
    assert _parent_location(read_back, str(tmp_path), None, parent, "t") == "/where/it/lies"
    assert read_back.asked == [], "a path read back from a pinned folder needs no confirmation"
    confirmed = locating("/where/it/lies", parent, pins=False)
    assert _parent_location(confirmed, str(tmp_path), None, parent, "t") == "/where/it/lies"
    assert confirmed.asked == ["/where/it/lies"]
    for elsewhere in [other, a_file, OSError(errno.ENOENT, "gone")]:
        backend: Any = LocatingBackend("/where/it/lies", parent, pins=False, at=None)
        if isinstance(elsewhere, OSError):
            backend.named = elsewhere
            backend.at = elsewhere
            with pytest.raises(JunkCleanerIOError, match="cannot be located"):
                _parent_location(backend, str(tmp_path), None, parent, "t")
            continue
        backend.at = elsewhere
        assert _parent_location(backend, str(tmp_path), None, parent, "t") == canonical
        assert backend.asked == ["/where/it/lies", canonical]
    confirmed = locating(None, parent)
    assert _parent_location(confirmed, str(tmp_path), None, parent, "t") == canonical
    assert confirmed.asked == [canonical]
    blind = locating(None, unknown)
    assert _parent_location(blind, str(tmp_path), None, parent, "t") == canonical
    with pytest.raises(JunkCleanerIOError, match="it was moved or replaced") as moved:
        _parent_location(locating(None, other), str(tmp_path), None, parent, "t")
    assert (moved.value.errno, moved.value.filename) == (None, "t")
    unlocated = "the folder that holds it cannot be located, so it cannot be shown to lie"
    with pytest.raises(JunkCleanerIOError, match=unlocated):
        _parent_location(
            locating(None, OSError(errno.ENOENT, "x")), str(tmp_path), None, parent, "t"
        )
    with pytest.raises(JunkCleanerIOError, match=unlocated):
        _parent_location(locating(None, parent), str(tmp_path / "gone"), None, parent, "t")


def test_unlocated_parents_refuse_the_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The path backend, whose parent cannot be read back, refuses when it cannot be located."""
    root = tree(tmp_path, ["a.temp"])

    def unreachable(*_arguments: Any, **_keywords: Any) -> str:
        """Fail as the canonicalisation of a path that has just vanished fails."""
        raise FileNotFoundError(errno.ENOENT, "No such file or directory")

    monkeypatch.setattr(_remove_empty, "_canonical", unreachable)
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(PathBackend(), root, False, remove=True)
    assert caught.value.errno is None
    assert caught.value.filename == str(root)
    assert "cannot be located" in str(caught.value)
    assert (root / "a.temp").exists()


class AfterOpen(Faulty):
    """A backend that acts, once, just after the parent of the target has been opened."""

    def __init__(self, inner: Any, act: Callable[[], None]) -> None:
        """Wrap ``inner``; ``act`` runs once, after the first open_dir."""
        super().__init__(inner)
        self.act: Callable[[], None] | None = act

    def open_dir(self, path: str) -> Any:
        """Open the directory, then act."""
        opened = self.inner.open_dir(path)
        if self.act is not None:
            act, self.act = self.act, None
            act()
        return opened


def unlink_directory_link(link: Path) -> None:
    """Remove the link (a junction on Windows) ``link``, never what it leads to."""
    if WINDOWS:
        os.rmdir(link)
    else:
        link.unlink()


@pytest.fixture
def trash_and_benign(tmp_path: Path) -> tuple[Path, Path, Path]:
    """A restorable item in a .Trashes folder, a benign folder, and a link leading to the item.

    Returns the item's target, the benign target, and the link ``links/p``
    (a junction on Windows) to the folder that holds the item's target.
    """
    item = tmp_path / "usb" / ".Trashes" / "501" / "Project"
    (item / "target").mkdir(parents=True)
    (item / "target" / "cache.temp").write_bytes(b"in the trash, restorable")
    benign = tmp_path / "benign"
    (benign / "target").mkdir(parents=True)
    (benign / "target" / "cache.temp").write_bytes(b"benign junk")
    (tmp_path / "links").mkdir()
    link = tmp_path / "links" / "p"
    link_directory(link, item)
    return item / "target", benign / "target", link


def test_unsafe_parents_are_judged_where_the_parent_lies(
    backend: Any, trash_and_benign: tuple[Path, Path, Path]
) -> None:
    """A parent reached through a link into .Trashes is refused, whatever the link does next.

    Finding RA5: the link retargeted to a benign folder, or removed, just
    after the parent was opened. A backend that reads the parent's place
    back from it still sees the Trash; the path backend's canonical path
    then names another directory, or none, and is refused, or (with no
    identities, on Windows) lets it work where the link now leads, which is
    no Trash. The restorable item survives every time.
    """
    item, benign, link = trash_and_benign
    target = link / "target"
    with pytest.raises(ContainsNonJunkError) as control:
        _run(backend, target, False, remove=True)
    assert control.value.reason is NonJunkReason.INSIDE_UNSAFE

    def retarget() -> None:
        """Point the link at the benign folder instead."""
        unlink_directory_link(link)
        link_directory(link, benign.parent)

    def vanish() -> None:
        """Take the link away."""
        unlink_directory_link(link)

    for act in [retarget, vanish]:
        # The link leads into the Trash when the parent is opened.
        if os.path.lexists(link):
            unlink_directory_link(link)
        link_directory(link, item.parent)
        with pytest.raises(JunkCleanerError):
            _run(AfterOpen(backend, act), target, False, remove=True)
        assert (item / "cache.temp").read_bytes() == b"in the trash, restorable"
        assert (benign / "cache.temp").exists(), "the walk never worked where the link led next"


def test_unsafe_parents_opened_elsewhere_are_not_refused(
    backend: Any, trash_and_benign: tuple[Path, Path, Path]
) -> None:
    """A link retargeted into .Trashes after the parent was opened: the walk stays outside it."""
    item, benign, link = trash_and_benign
    unlink_directory_link(link)
    link_directory(link, benign.parent)

    def into_the_trash() -> None:
        """Point the link at the Trash instead."""
        unlink_directory_link(link)
        link_directory(link, item.parent)

    try:
        _run(AfterOpen(backend, into_the_trash), link / "target", False, remove=True)
    except JunkCleanerError:
        assert isinstance(backend, PathBackend), "only the path backend resolves the path again"
    assert (item / "cache.temp").read_bytes() == b"in the trash, restorable"


def test_every_backend_reads_paths_and_streams(backend: Any, tmp_path: Path) -> None:
    """The operations the walk asks only now and then: a status by path, and streams.

    The status of a path follows links and has the identity of what the
    directory opened has; no POSIX directory carries named streams, and the
    model of Windows is tested on its own. A removal asked of the backend
    directly removes.
    """
    root = tree(tmp_path, ["a.temp"])
    directory = backend.open_dir(str(root))
    try:
        named = backend.stat_path(str(root))
        opened = backend.stat_dir(directory)
        assert named.kind is FileKind.DIRECTORY
        assert (named.device, named.inode) == (opened.device, opened.inode)
        assert backend.named_streams(directory) is False
        backend.unlink_at(directory, "a.temp")
    finally:
        backend.close(directory)
    assert not (root / "a.temp").exists()


def at_nth(
    op: str, wanted: str, nth: int, act: Callable[[], None]
) -> Callable[[str, str], OSError | None]:
    """A hook that runs ``act`` just before the ``nth`` call (from 1) of ``op`` on ``wanted``."""
    seen = 0

    def hook(current: str, name: str) -> OSError | None:
        """Count the calls of the operation, and act before the chosen one."""
        nonlocal seen
        if current == op and name == wanted:
            seen += 1
            if seen == nth:
                act()
        return None

    return hook


def stopped_as_moved(error: BaseException) -> bool:
    """Whether ``error`` (or its cause) stopped a removal as a folder moved or replaced."""
    cause = error.__cause__ if isinstance(error, IncompleteRemovalError) else error
    return isinstance(cause, JunkCleanerIOError) and cause.strerror == MOVED


@pytest.mark.parametrize("newcomer", [True, False])
def test_directories_moved_out_are_never_touched_again(
    unpinned: Any, tmp_path: Path, newcomer: bool
) -> None:
    """A junk folder moved out of the tree mid-removal: nothing in it is touched again (RA2).

    After its first file goes, @eaDir is moved to outside/Project, as its
    second file is examined in the removal (before the walk's look at the
    chain that precedes that file's deletion), a folder may take its name,
    and a document is written into the moved folder. Every backend that does
    not pin its folders stops before it deletes anything more in the moved
    folder: the walk's look finds @eaDir no longer where it was (the path
    backend, examining by path, finds the file gone first). The document,
    and the junk left in the moved folder, survive. (On Windows the folder
    cannot be moved at all while the walk holds it: see the Windows tests.)
    """
    root = tree(tmp_path, ["@eaDir/", "@eaDir/f1.jpg", "@eaDir/f2.jpg", "@eaDir/f3.jpg"])
    outside = tmp_path / "outside"
    outside.mkdir()

    def move() -> None:
        """Move @eaDir away, maybe put a folder in its place, and write into the moved one."""
        (root / "@eaDir").rename(outside / "Project")
        if newcomer:
            (root / "@eaDir").mkdir()
            (root / "@eaDir" / "newcomer.txt").write_bytes(b"NEWCOMER")
        (outside / "Project" / "report.docx").write_bytes(b"VICTIM REPORT")

    result: RemoveOutcome | IncompleteRemovalError
    try:
        result = _run(
            Faulty(unpinned, at_nth("stat_at", "f2.jpg", 2, move)), root, False, remove=True
        )
    except IncompleteRemovalError as caught:
        result = caught
    if isinstance(result, IncompleteRemovalError):
        assert counts(result.removed) == (0, 1)
        assert stopped_as_moved(result)
    else:
        # The path backend examines by path: the moved folder's files are
        # gone from its sight, and the folder, once its name is free (or
        # holds, to a backend that knows no identities, another folder), is
        # done with; nothing outside the tree is touched.
        assert isinstance(unpinned, PathBackend), result
        assert not newcomer or not reports_inodes(unpinned, tmp_path)
    assert (outside / "Project" / "report.docx").read_bytes() == b"VICTIM REPORT"
    assert sorted(os.listdir(outside / "Project")) == ["f2.jpg", "f3.jpg", "report.docx"]


def test_folders_that_leave_their_place_stop_the_removal(unpinned: Any, tmp_path: Path) -> None:
    """A folder that leaves its place stops a removal that looks at its chain (RA2).

    As the Rust crate's ``folders_leaving_their_place``: moved away (or
    replaced) as its first file is examined in the removal, the walk stops
    at once, that file and the describer staying where they went; gone once
    its removal was refused as not empty, before it is listed again, the
    walk stops; and a failure of the look at any level of the chain stops
    the removal, naming that level.
    """
    for replaced in [False, True]:
        root = tree(tmp_path / f"a{replaced}", ["sub/", "sub/a.temp", "sub/.DS_Store"])
        away = tmp_path / f"away{replaced}"

        def move(root: Path = root, away: Path = away, replaced: bool = replaced) -> None:
            """Move sub away, and maybe put another folder under its name."""
            (root / "sub").rename(away)
            if replaced:
                (root / "sub").mkdir()

        with pytest.raises(JunkCleanerError) as caught:
            _run(Faulty(unpinned, at_nth("stat_at", "a.temp", 2, move)), root, True, remove=True)
        assert (away / "a.temp").exists()
        assert (away / ".DS_Store").exists()
        assert not isinstance(caught.value, IncompleteRemovalError)
        if not replaced or reports_inodes(unpinned, tmp_path):
            assert stopped_as_moved(caught.value)

    # Gone once its removal was refused as not empty: the walk stops.
    root = tree(tmp_path / "b", ["sub/", "sub/a.temp"])
    staged: list[bool] = []

    def refuse(op: str, name: str) -> OSError | None:
        """Move sub away just before its removal, and refuse that removal as not empty."""
        if op == "rmdir" and name == "sub" and not staged:
            staged.append(True)
            (root / "sub").rename(tmp_path / "b-away")
            return OSError(errno.ENOTEMPTY, "Directory not empty")
        return None

    with pytest.raises(IncompleteRemovalError) as stopped:
        _run(Faulty(unpinned, refuse), root, True, remove=True)
    assert counts(stopped.value.removed) == (0, 1)
    assert stopped_as_moved(stopped.value)
    assert (tmp_path / "b-away").is_dir()

    # The look fails, at the target's level or at sub's, as sub's file is
    # about to go: the first look at "t" after a.temp's deletion is the
    # chain's; at "sub", the second (the first examines it as an entry).
    for level, nth in [("t", 1), ("sub", 2)]:
        root = tree(tmp_path / f"c{level}", ["a.temp", "sub/", "sub/b.temp"])
        unlinked: list[bool] = []
        seen = 0

        def fail(
            op: str,
            name: str,
            level: str = level,
            nth: int = nth,
            unlinked: list[bool] = unlinked,
        ) -> OSError | None:
            """Fail the chosen look at the chain, once a file has gone."""
            nonlocal seen
            if op == "unlink":
                unlinked.append(True)
            if unlinked and op == "stat_at" and name == level:
                seen += 1
                if seen == nth:
                    return denied()
            return None

        with pytest.raises(IncompleteRemovalError) as failed:
            _run(Faulty(unpinned, fail), root, True, remove=True)
        cause = failed.value.__cause__
        assert counts(failed.value.removed) == (0, 1)
        assert isinstance(cause, JunkCleanerIOError)
        assert cause.errno == errno.EACCES
        assert cause.filename == str(root if level == "t" else root / level)


@pytest.mark.parametrize(
    ("moment", "replaced"),
    [
        (("open_dir_at", "@eaDir", 2), False),
        (("open_dir_at", "@eaDir", 2), True),
        (("stat_at", "b.jpg", 2), False),
    ],
)
def test_subfolders_of_moved_folders_are_never_emptied(
    unpinned: Any, tmp_path: Path, moment: tuple[str, str, int], replaced: bool
) -> None:
    """The gap found by the model: a folder moved out before the walk entered its subfolder.

    sub is moved out of the tree (and maybe replaced) just before the walk
    opens its subfolder @eaDir in the removal, or once the walk is in it, a
    file gone, as it examines the next; a document is written into the
    subfolder where it now lies. Looking at the subfolder alone, the walk
    would empty it there (a junk folder, whose every file is junk); looking
    at the whole chain, it finds sub gone before it deletes anything there.
    As the Rust crate's ``subfolders_of_moved_folders``.
    """
    root = tree(tmp_path, ["sub/", "sub/@eaDir/", "sub/@eaDir/a.jpg", "sub/@eaDir/b.jpg"])
    outside = tmp_path / "outside"
    outside.mkdir()

    def move() -> None:
        """Move sub out of the tree, maybe replace it, and write into its subfolder."""
        (root / "sub").rename(outside / "Project")
        if replaced:
            (root / "sub").mkdir()
        (outside / "Project" / "@eaDir" / "report.docx").write_bytes(b"VICTIM REPORT")

    op, name, nth = moment
    with suppress(JunkCleanerError):
        _run(Faulty(unpinned, at_nth(op, name, nth, move)), root, True, remove=True)
    lies = outside / "Project" / "@eaDir"
    assert (lies / "report.docx").read_bytes() == b"VICTIM REPORT"
    assert (lies / "b.jpg").exists(), "the junk where it went stays"


def test_chains_are_looked_at_only_where_folders_are_not_pinned(
    backend: Any, tmp_path: Path
) -> None:
    """The looks at the chain, counted in the removal: one per level per deletion and removal.

    Where the backend does not pin its folders: a.temp (one look: t), b.temp
    and c.temp (two each: t, sub), sub's removal (t, then sub) and t's (t),
    with sub's examination as an entry. Where it pins: none but that
    examination. As the Rust crate's ``chain_looks``.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp", "sub/c.temp"])
    opens = 0
    looks = {"t": 0, "sub": 0}

    def count(op: str, name: str) -> OSError | None:
        """Count the looks at t and sub once the removal has begun (t opened again)."""
        nonlocal opens
        if op == "open_dir_at" and name == "t":
            opens += 1
        if op == "stat_at" and opens == 2 and name in looks:
            looks[name] += 1
        return None

    assert counts(_run(Faulty(backend, count), root, True, remove=True)) == (2, 3)
    expected = {"t": 0, "sub": 1} if backend.pins_folders() else {"t": 5, "sub": 4}
    assert looks == expected


@pytest.mark.parametrize("instead", ["nothing", "folder", "file"])
def test_refused_folders_are_reopened_as_themselves(
    backend: Any, tmp_path: Path, instead: str
) -> None:
    """A folder whose removal is refused as not empty is opened again, and must be itself.

    Its handle was given up for the removal; what opens under its name must
    be the folder walked. Gone, replaced by another folder (where identities
    are known) or by a file, the removal stops, whichever way the backend
    keeps its folders in place. As the Rust crate's ``reopenings``.
    """
    root = tree(tmp_path, ["sub/", "sub/a.temp"])
    staged: list[bool] = []

    def refuse(op: str, name: str) -> OSError | None:
        """Move sub away, put something in its place, and refuse its removal as not empty."""
        if op == "rmdir" and name == "sub" and not staged:
            staged.append(True)
            (root / "sub").rename(tmp_path / "away")
            if instead == "folder":
                (root / "sub").mkdir()
            elif instead == "file":
                (root / "sub").write_bytes(b"")
            return OSError(errno.ENOTEMPTY, "Directory not empty")
        return None

    if instead == "folder" and not reports_inodes(backend, tmp_path):
        with suppress(JunkCleanerError):
            _run(Faulty(backend, refuse), root, True, remove=True)
    else:
        with pytest.raises(IncompleteRemovalError) as caught:
            _run(Faulty(backend, refuse), root, True, remove=True)
        assert counts(caught.value.removed) == (0, 1)
        assert stopped_as_moved(caught.value)
    assert (tmp_path / "away").is_dir()


@pytest.mark.parametrize("op", ["open_dir_at", "stat_dir"])
def test_refused_folders_that_cannot_be_reopened_stop_the_removal(
    backend: Any, tmp_path: Path, op: str
) -> None:
    """The reopening fails (the third opening of sub), or the status of what opened does."""
    root = tree(tmp_path, ["sub/", "sub/a.temp"])
    refused: list[bool] = []
    opens = 0

    def fail(current: str, name: str) -> OSError | None:
        """Refuse sub's removal as not empty once, then fail its reopening."""
        nonlocal opens
        if current == "open_dir_at" and name == "sub":
            opens += 1
        if current == "rmdir" and name == "sub" and not refused:
            refused.append(True)
            return OSError(errno.ENOTEMPTY, "Directory not empty")
        if refused and current == op and (op == "stat_dir" or opens == 3):
            return denied()
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(backend, fail), root, True, remove=True)
    cause = caught.value.__cause__
    assert counts(caught.value.removed) == (0, 1)
    assert isinstance(cause, JunkCleanerIOError)
    assert (cause.errno, cause.filename) == (errno.EACCES, str(root / "sub"))


@pytest.mark.parametrize(
    ("op", "name", "nth", "refused", "shown"),
    [
        ("open_dir", "", 1, False, ".."),
        ("open_dir_at", "t", 1, False, ""),
        ("open_dir_at", "t", 2, False, ""),
        ("open_dir_at", "sub", 1, False, "sub"),
        ("open_dir_at", "sub", 3, True, "sub"),
    ],
)
@pytest.mark.parametrize("plain", [False, True], ids=["refusal", "plain"])
def test_folders_held_by_other_programs_are_in_use(
    backend: Any,
    tmp_path: Path,
    op: str,
    name: str,
    nth: int,
    refused: bool,
    shown: str,
    plain: bool,
) -> None:
    """A folder that cannot be pinned, held by another program, is refused as in use.

    The opening fails with :class:`HeldOpenError` (another program holds the
    folder in a way that the pinning cannot share): the refusal another
    program's handle causes, with its own reason, for the parent of the
    target, the target in either phase, a subfolder, and a folder opened
    again after its removal was refused (then after something was removed).
    A plain ``EBUSY`` (a busy device of POSIX, which a FUSE file system may
    return) is no refusal, and is reported as it came (finding WALK-9 of the
    final review). As the Rust crate's ``folders_held_by_others``.
    """
    root = tree(tmp_path, ["sub/", "sub/a.temp"])
    seen = 0
    rmdirs = 0

    def hold(current: str, current_name: str) -> OSError | None:
        """Refuse sub's first removal if asked, and fail the chosen opening as held."""
        nonlocal seen, rmdirs
        if refused and current == "rmdir" and current_name == "sub":
            rmdirs += 1
            if rmdirs == 1:
                return OSError(errno.ENOTEMPTY, "Directory not empty")
        if current == op and (not name or current_name == name):
            seen += 1
            if seen == nth:
                if plain:
                    return OSError(errno.EBUSY, os.strerror(errno.EBUSY), current_name)
                return HeldOpenError(errno.EBUSY, IN_USE, current_name)
        return None

    with pytest.raises(JunkCleanerError) as caught:
        _run(Faulty(backend, hold), root, True, remove=True)
    error = caught.value
    if refused:
        assert isinstance(error, IncompleteRemovalError)
        error = error.__cause__  # type: ignore[assignment]
    else:
        assert not isinstance(error, IncompleteRemovalError)
    expected = {"": str(root), "..": str(root.parent)}.get(shown, str(root / shown))
    assert isinstance(error, JunkCleanerIOError)
    reason = os.strerror(errno.EBUSY) if plain else HELD_OPEN
    assert (error.errno, error.strerror, error.filename) == (errno.EBUSY, reason, expected)


def test_directories_replaced_before_their_removal_are_never_listed_again(
    backend: Any, tmp_path: Path
) -> None:
    """The RA2 attack proper: moved out after its last file, a full folder put in its place.

    The removal of @eaDir meets the newcomer, which is not empty; the walk
    must not list @eaDir's own handle again (it would now list the moved
    folder, where a document has been written, and delete it as junk). It
    opens the name again, finds another folder (by its identity) and stops
    instead, and the document survives. The path backend of Windows reports
    no identities (as the Rust crate's does not): to it the folder under the
    name is the folder walked, and the newcomer, which lies in the tree
    under a junk folder's name, is emptied and removed; the document outside
    survives all the same.
    """
    root = tree(tmp_path, ["@eaDir/", "@eaDir/f1.jpg"])
    outside = tmp_path / "outside"
    outside.mkdir()

    def move(op: str, name: str) -> OSError | None:
        """Just before @eaDir is removed, move it away and put a full folder in its place."""
        if op == "rmdir" and name == "@eaDir" and not (outside / "Project").exists():
            (root / "@eaDir").rename(outside / "Project")
            (root / "@eaDir").mkdir()
            (root / "@eaDir" / "newcomer.txt").write_bytes(b"NEWCOMER")
            (outside / "Project" / "report.docx").write_bytes(b"VICTIM REPORT")
        return None

    if reports_inodes(backend, tmp_path):
        with pytest.raises(IncompleteRemovalError):
            _run(Faulty(backend, move), root, False, remove=True)
        assert (root / "@eaDir" / "newcomer.txt").exists()
    else:
        assert counts(_run(Faulty(backend, move), root, False, remove=True)) == (2, 2)
    assert (outside / "Project" / "report.docx").read_bytes() == b"VICTIM REPORT"


def test_directories_gone_before_their_removal_are_done_with(unpinned: Any, tmp_path: Path) -> None:
    """A directory whose name has gone when it is to be removed is done with, and not counted.

    As one that rmdir finds gone: someone else removed it, or took it away
    with nothing of the tree's left in it, and nothing more is done to it.
    (A backend that pins its folders makes no such look: none can go.)
    """
    root = tree(tmp_path, [])
    looks = 0

    def take(op: str, name: str) -> OSError | None:
        """Take the target away just before the removal looks at its place again."""
        nonlocal looks
        if op == "stat_at" and name == "t":
            looks += 1
            if looks == 2:  # The first look is the examination of the target.
                root.rename(tmp_path / "taken")
        return None

    assert counts(_run(Faulty(unpinned, take), root, False, remove=True)) == (0, 0)
    assert (tmp_path / "taken").is_dir()


def test_describers_wait_for_their_directory_to_be_in_place(unpinned: Any, tmp_path: Path) -> None:
    """The fresh look before the describers: a target moved away by then is not listed again."""
    root = tree(tmp_path, [".DS_Store", "a.temp"])
    moved = tmp_path / "moved"

    def move(op: str, name: str) -> OSError | None:
        """Move the target away, and put another in its place, as a.temp goes."""
        if op == "unlink" and name == "a.temp" and not moved.exists():
            root.rename(moved)
            root.mkdir()
            (moved / "photo.jpg").write_bytes(b"PHOTO")
        return None

    with pytest.raises(JunkCleanerError):
        _run(Faulty(unpinned, move), root, False, remove=True)
    assert (moved / ".DS_Store").exists(), "the describer of the moved folder stays"
    assert (moved / "photo.jpg").exists()


# --- The path backend's verification (stop-gap for the Windows backend) -------------


def test_directories_swapped_for_links_are_never_followed(unpinned: Any, tmp_path: Path) -> None:
    """A junk directory swapped for a link mid-removal sends nothing outside the tree.

    The attack of the review: @eaDir, where every file is junk whatever its
    name, is renamed away just before its second file is unlinked, and a
    link (a junction on Windows) to a folder of the victim's put in its
    place. The handle-based backends keep working in the directory they
    opened; the path backend verifies, before the unlink, that @eaDir is
    still the directory it opened, and refuses.
    """
    root = tree(tmp_path, ["@eaDir/", "@eaDir/a.jpg", "@eaDir/thesis.docx"])
    victim = tree(tmp_path, ["thesis.docx"], name="victim")

    def swap(op: str, name: str) -> OSError | None:
        """Swap @eaDir for a link (a junction on Windows) to the victim's folder.

        Just before thesis.docx goes. A symbolic link would need a privilege
        on Windows, and the swap would then fail rather than be staged.
        """
        if op == "unlink" and name == "thesis.docx" and not (root / "moved").exists():
            (root / "@eaDir").rename(root / "moved")
            link_directory(root / "@eaDir", victim)
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(unpinned, swap), root, False, remove=True)
    assert caught.value.removed.files_removed >= 1
    assert (victim / "thesis.docx").exists(), "nothing outside the tree is removed"


def test_directories_replaced_by_others_are_never_entered_again(
    unpinned: Any, tmp_path: Path
) -> None:
    """A junk directory replaced by another real directory mid-removal: its files are kept."""
    root = tree(tmp_path, ["@eaDir/", "@eaDir/a.jpg", "@eaDir/b.jpg"])

    def replace(op: str, name: str) -> OSError | None:
        """Put another @eaDir, holding a file, in the place of the one being emptied."""
        if op == "unlink" and name == "b.jpg" and not (root / "moved").exists():
            (root / "@eaDir").rename(root / "moved")
            (root / "@eaDir").mkdir()
            (root / "@eaDir" / "thesis.docx").write_bytes(b"")
        return None

    with pytest.raises(IncompleteRemovalError):
        _run(Faulty(unpinned, replace), root, False, remove=True)
    assert (root / "@eaDir" / "thesis.docx").exists()


def test_replaced_parents_stop_the_path_backend(tmp_path: Path) -> None:
    """The parent of the target, opened following links, must stay the directory opened."""
    root = tree(tmp_path / "p", ["a.temp"])
    parent = root.parent

    def replace(op: str, name: str) -> OSError | None:
        """Move the parent away and put an empty directory in its place."""
        if op == "rmdir" and name == "t":
            parent.rename(tmp_path / "moved")
            parent.mkdir()
        return None

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(Faulty(PathBackend(), replace), root, False, remove=True)
    cause = caught.value.__cause__
    assert isinstance(cause, JunkCleanerIOError)
    assert cause.errno is None
    assert "is no longer the one that was opened" in str(cause)
    assert (tmp_path / "moved" / "t").is_dir(), "the target was not removed through the new parent"


def test_identities_are_verified(tmp_path: Path) -> None:
    """A directory gone, turned into something else, or replaced fails its verification."""
    directory = tmp_path / "d"
    directory.mkdir()
    status = os.lstat(directory)
    identity = _Identity(str(directory), status.st_dev, status.st_ino)
    _verify_identity(identity, follow=False)
    _verify_identity(identity, follow=True)
    for wrong in [
        dataclasses.replace(identity, inode=status.st_ino ^ 1),
        dataclasses.replace(identity, path=str(tmp_path / "missing")),
    ]:
        with pytest.raises(OSError, match="is no longer the one that was opened") as caught:
            _verify_identity(wrong, follow=False)
        assert caught.value.errno is None
    # A link (a junction on Windows) to the directory is the directory when
    # followed, and a link otherwise.
    link = tmp_path / "link"
    link_directory(link, directory)
    _verify_identity(dataclasses.replace(identity, path=str(link)), follow=True)
    with pytest.raises(OSError, match="swapped for a link"):
        _verify_identity(dataclasses.replace(identity, path=str(link)), follow=False)


# --- The descriptor backend's questions to the system ---------------------------------


@pytest.mark.skipif(not _remove_empty._USE_FD, reason="needs the descriptor backend")
def test_read_only_file_systems_are_reported_as_such(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory on a read-only file system is refused with EROFS, as the kernel says.

    os.access answers only yes or no; the status of the file system tells a
    read-only mount apart from a lack of permission. The refusal is staged,
    since mounting a read-only file system needs the superuser.
    """
    root = tree(tmp_path, ["a.temp"])
    monkeypatch.setattr(os, "access", lambda *_args, **_kwargs: False)
    for flags, expected in [(ST_RDONLY, errno.EROFS), (0, errno.EACCES)]:
        monkeypatch.setattr(os, "fstatvfs", lambda _fd, flags=flags: SimpleNamespace(f_flag=flags))
        with pytest.raises(JunkCleanerIOError) as caught:
            check_removable(root)
        assert (caught.value.errno, caught.value.filename) == (expected, str(tmp_path))
        assert caught.value.strerror == os.strerror(expected)

    def unanswered(_fd: int) -> Any:
        """Fail as statvfs fails on a file system that cannot say."""
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(os, "fstatvfs", unanswered)
    with pytest.raises(JunkCleanerIOError) as caught:
        check_removable(root)
    assert caught.value.errno == errno.EACCES


def test_mount_ids_are_read_from_fdinfo(tmp_path: Path) -> None:
    """The mount ID of an open directory comes from the mnt_id line of its fdinfo (Linux)."""
    fdinfo = tmp_path / "fdinfo"
    fdinfo.mkdir()
    (fdinfo / "7").write_text("pos:\t0\nflags:\t02104000\nmnt_id:\t42\nino:\t5\n", "ascii")
    (fdinfo / "8").write_text("pos:\t0\nflags:\t02104000\n", "ascii")
    (fdinfo / "9").write_text("mnt_id:\tforty-two\n", "ascii")
    assert _mount_id(7, "linux", str(fdinfo)) == 42
    assert _mount_id(7, "android", str(fdinfo)) == 42
    assert _mount_id(7, "darwin", str(fdinfo)) is None
    assert _mount_id(8, "linux", str(fdinfo)) is None
    assert _mount_id(9, "linux", str(fdinfo)) is None
    assert _mount_id(10, "linux", str(fdinfo)) is None


@pytest.mark.skipif(sys.platform != "linux", reason="mount IDs are Linux's")
def test_mount_ids_of_real_directories(tmp_path: Path) -> None:
    """On Linux the descriptor backend reads a mount ID for every directory it opens."""
    backend = FdBackend()
    directory = backend.open_dir(str(tmp_path))
    try:
        assert backend.stat_dir(directory).mount is not None
    finally:
        backend.close(directory)


# --- Resolution of targets ----------------------------------------------------------


def test_paths_through_files_follow_each_platform(backend: Any, tmp_path: Path) -> None:
    """'file/..' is not found on POSIX, on every Python version; on Windows it names the folder.

    Each platform's semantics, as the Rust crate states them. POSIX walks
    the path and meets a file (ENOTDIR), so nothing is there, and nothing is
    removed: Python 3.11 and 3.12 drop the '..' by text, 3.13 and later
    refuse it, and the C libraries differ too, so the kernel is asked first.
    Windows resolves '..' by text before it looks at anything, so
    'inner\\a.temp\\..' names 'inner', which is removed with its junk.
    """
    root = tree(tmp_path, ["inner/", "inner/a.temp"])
    through = str(root / "inner" / "a.temp" / "..")
    if WINDOWS:
        assert counts(_run(backend, through, True, remove=True)) == (1, 1)
        assert not (root / "inner").exists()
        return
    with pytest.raises(PathNotFoundError):
        _run(backend, through, True, remove=True)
    assert (root / "inner" / "a.temp").exists()


def test_resolution_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty paths do not exist, the root is refused, and .. is made canonical."""
    with pytest.raises(PathNotFoundError):
        _resolve("")
    with pytest.raises(JunkCleanerIOError) as root:
        _resolve(os.path.abspath(os.sep))
    assert root.value.errno == errno.EINVAL
    (tmp_path / "x" / "y").mkdir(parents=True)
    parent, name = _resolve(str(tmp_path / "x" / "y" / ".."))
    assert os.path.join(parent, name) == os.path.realpath(tmp_path / "x")
    # POSIX walks the path: nothing is there. Windows resolves ".." by text,
    # so "missing\.." names the folder that holds "missing".
    missing = str(tmp_path / "missing" / "..")
    if WINDOWS:
        parent, name = _resolve(missing)
        assert os.path.join(parent, name) == os.path.realpath(tmp_path)
    else:
        with pytest.raises(PathNotFoundError):
            _resolve(missing)
    with pytest.raises(JunkCleanerIOError):
        _resolve(str(tmp_path / "a\0b" / ".."))
    with pytest.raises(JunkCleanerIOError):
        remove_empty_dir(str(tmp_path / "a\0b"))
    # The canonical path failing after the kernel has said the path is a
    # directory (a component made unsearchable in between); and a canonical
    # path that names a folder of its own (a drive that SUBST maps to a
    # folder, on Windows). On Windows a path ending in ".." is named as
    # Win32 names it before any of this, so only a root comes this far.
    through = os.path.abspath(os.sep) if WINDOWS else str(tmp_path / "x" / "y" / "..")

    def refuse(*_args: Any, **_kwargs: Any) -> str:
        """Fail as realpath fails on a component that cannot be searched."""
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(_remove_empty, "_canonical", refuse)
    with pytest.raises(JunkCleanerIOError) as refused:
        _resolve(through)
    assert refused.value.errno == errno.EACCES
    mapped = os.path.join(str(tmp_path), "mapped")
    monkeypatch.setattr(_remove_empty, "_canonical", lambda *_args, **_kwargs: mapped)
    assert _resolve(through) == (str(tmp_path), "mapped")
    if WINDOWS:
        # Too long for Win32 to name: not found, as CPython reports it.
        with pytest.raises(PathNotFoundError):
            _resolve("C:\\" + "x" * 40_000)


def folds_long_s(directory: Path) -> bool:
    """Whether the volume of ``directory`` finds ``.Trashes`` spelt with a long s (U+017F).

    A case-insensitive APFS volume folds the long s (U+017F) into "s".
    """
    return (directory / ".Trashes").is_dir() and (directory / ".Tra\u017fhes").is_dir()


def test_canonical_paths_use_the_stored_names(tmp_path: Path) -> None:
    """The canonical path gives the names the volume stores, as the C library's realpath does.

    On macOS the path is read back from an open descriptor; elsewhere
    os.path.realpath agrees with the C library. Links are resolved either way.
    """
    real = tree(tmp_path, ["sub/"], name=".Trashes")
    link = tmp_path / "link"
    link_directory(link, real)
    assert _canonical(str(link / "sub" / ".."), "linux") == os.path.realpath(real)
    assert os.path.basename(_canonical(str(link / "sub" / ".."))) == ".Trashes"
    if sys.platform == "darwin" and (tmp_path / ".TRASHES").is_dir():
        # A case-insensitive volume: the stored name, whatever the spelling.
        assert _canonical(str(tmp_path / ".TRASHES")) == _canonical(str(real))
        assert _canonical(str(tmp_path / ".TRASHES")).endswith(".Trashes")
    with pytest.raises(FileNotFoundError):
        _canonical(str(tmp_path / "missing"))


def test_unsafe_names_folded_by_the_volume(tmp_path: Path) -> None:
    """A directory inside .Trashes, spelt with a long s, is refused as the Rust crate refuses it.

    The ancestors are read from the canonical path, which on macOS names
    them as the volume stores them; a target named so itself is not (in the
    Rust crate neither), since its name is judged as given.
    """
    real = tree(tmp_path, ["501/", "501/draft.temp", "sub/"], name=".Trashes")
    if not folds_long_s(tmp_path):
        pytest.skip("the volume does not fold the long s")
    folded = tmp_path / ".Tra\u017fhes"
    with pytest.raises(ContainsNonJunkError) as inside:
        check_removable(folded / "501")
    assert inside.value.reason is NonJunkReason.INSIDE_UNSAFE
    with pytest.raises(ContainsNonJunkError) as through:
        check_removable(str(folded / "sub" / ".."), recursive=True)
    assert through.value.reason is NonJunkReason.UNSAFE
    assert through.value.entry_name == ".Trashes"
    assert (real / "501" / "draft.temp").exists()


def test_dot_dot_naming_something_else_is_not_a_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Should the kernel report a path ending in .. as something else, it is not a directory.

    No real file system does; the answer is staged. On Windows, where a
    path ending in ".." is named as Win32 names it first, the root stands
    for it.
    """
    dot_dot = os.path.abspath(os.sep) if WINDOWS else str(tmp_path / "x" / "..")
    real_stat = os.stat

    def stat_as_file(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        """Report the staged path as a regular file; pass everything else on."""
        if path == dot_dot:
            return os.stat_result((stat.S_IFREG, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat_as_file)
    with pytest.raises(NotADirectoryError) as caught:
        _resolve(dot_dot)
    assert caught.value.kind is FileKind.REGULAR_FILE


@pytest.mark.skipif(not POSIX, reason="POSIX path syntax")
def test_paths_split_like_rust() -> None:
    """Splitting follows Rust's path components."""
    assert _split("a/b") == ("a", "b")
    assert _split("b") == (".", "b")
    assert _split("a/./b/") == ("a", "b")
    assert _split("/b") == ("/", "b")
    assert _split("./a") == (".", "a")
    assert _split("a/..") is None
    assert _split(".") is None
    assert _split("/") is None


# --- Unit tests of the pieces -----------------------------------------------------


def test_meta_on_each_platform() -> None:
    """Metadata conversion follows the platform, as the Rust backends do."""
    status = os.stat_result((stat.S_IFREG | stat.S_ISVTX, 7, 3, 1, 501, 20, 0, 0, 0, 0))
    darwin = _meta_of(status, "darwin")
    assert (darwin.device, darwin.inode, darwin.owner, darwin.sticky, darwin.immutable) == (
        3,
        7,
        501,
        True,
        False,
    )
    linux = _meta_of(status, "linux", mount=9)
    assert (linux.device, linux.owner, linux.immutable, linux.mount) == (3, 501, False, 9)

    class Flagged:
        """A stand-in stat result carrying macOS flags and Windows attributes."""

        st_mode = stat.S_IFREG
        st_dev = 1
        st_ino = 2
        st_uid = 501
        st_flags = stat.UF_IMMUTABLE
        st_file_attributes = stat.FILE_ATTRIBUTE_READONLY
        st_mtime_ns = 10
        st_ctime_ns = 20

    assert _meta_of(Flagged(), "darwin").immutable  # type: ignore[arg-type]
    # The newest of the times (st_ctime is the creation time on Windows).
    assert _meta_of(Flagged(), "darwin").newest == 20  # type: ignore[arg-type]
    assert darwin.newest is None
    windows = _meta_of(Flagged(), "win32")  # type: ignore[arg-type]
    assert (windows.device, windows.inode, windows.owner, windows.sticky, windows.immutable) == (
        None,
        None,
        None,
        False,
        True,
    )

    class ReadOnlyDirectory(Flagged):
        """The same stand-in, for a directory: Windows refuses to remove it too."""

        st_mode = stat.S_IFDIR

    assert _meta_of(ReadOnlyDirectory(), "win32").immutable  # type: ignore[arg-type]

    class ReadOnlyDevice(Flagged):
        """The same stand-in, for a device, which is never removed anyway."""

        st_mode = stat.S_IFCHR

    assert not _meta_of(ReadOnlyDevice(), "win32").immutable  # type: ignore[arg-type]


def meta(owner: int) -> Meta:
    """A plain entry owned by ``owner``."""
    return Meta(FileKind.REGULAR_FILE, 1, 2, None, owner, sticky=False, immutable=False)


def test_removal_blockers() -> None:
    """Flags and the sticky rule predict refusals, as in the Rust crate."""
    directory, entry = meta(501), meta(501)
    assert _removal_blocker(directory, entry, 501) is None
    assert "read-only" in (
        _removal_blocker(directory, dataclasses.replace(entry, immutable=True), 0) or ""
    )
    assert "directory" in (
        _removal_blocker(dataclasses.replace(directory, immutable=True), entry, 501) or ""
    )
    sticky = dataclasses.replace(meta(0), sticky=True)
    other = meta(502)
    assert "sticky" in (_removal_blocker(sticky, other, 501) or "")
    assert _removal_blocker(sticky, other, 502) is None
    assert _removal_blocker(sticky, other, 0) is None
    assert _removal_blocker(dataclasses.replace(sticky, owner=501), other, 501) is None
    assert _removal_blocker(sticky, other, None) is None


def test_exceptions_carry_their_details(tmp_path: Path) -> None:
    """The exceptions of a removal carry paths, reasons and counts, in the Rust crate's words."""
    error = ContainsNonJunkError("t/a.py", NonJunkReason.UNLISTED)
    assert (error.entry_name, error.path) == ("a.py", "t/a.py")
    assert str(error) == "found non-junk entry 't/a.py': its name matches no junk rule"
    named = ContainsNonJunkError("t/.Trashes/", NonJunkReason.UNLISTED, entry_name=".Trashes")
    assert named.entry_name == ".Trashes"
    messages = {
        NonJunkReason.SUBDIRECTORY: "it is a subdirectory, and the removal is not recursive",
        NonJunkReason.MOUNT_POINT: (
            "it is the mount point of another file system, which is never crossed"
        ),
        # Shared decision 1 of the review of the Windows engines, word for word.
        NonJunkReason.NAMED_STREAMS: (
            "it carries named data streams, which are not entries "
            "and may hold data that is not junk"
        ),
    }
    for reason, text in messages.items():
        assert str(ContainsNonJunkError("p", reason)).endswith(text)
    symlink = ContainsNonJunkError("p", NonJunkReason.NOT_REGULAR, kind=FileKind.SYMLINK)
    assert str(symlink).endswith("it is a symbolic link, and only regular files are junk")
    rule = _is_junk._classify_bytes(b"x.temp", None).rule
    assert rule is not None
    noteless = dataclasses.replace(rule, safe=False, note=None)
    unsafe = ContainsNonJunkError("p", NonJunkReason.UNSAFE, rule=noteless)
    assert str(unsafe).endswith('extension "temp" lists it as temp, but not as safe to delete')
    # A reason without the rule it needs, or a rule given with a reason that
    # does not use one, falls back to the plain words.
    assert str(ContainsNonJunkError("p", NonJunkReason.UNSAFE)).endswith("matches no junk rule")
    with_rule = ContainsNonJunkError("p", NonJunkReason.UNLISTED, rule=rule)
    assert str(with_rule).endswith("its name matches no junk rule")
    trashes = find_directory(".Trashes")
    assert trashes is not None
    inside = ContainsNonJunkError("p", NonJunkReason.INSIDE_UNSAFE, rule=trashes)
    assert str(inside).endswith(
        'it lies inside a directory listed as not safe to delete (directory name ".Trashes"): '
        f"{trashes.note}"
    )
    bare = ContainsNonJunkError(
        "p", NonJunkReason.INSIDE_UNSAFE, rule=dataclasses.replace(trashes, note=None)
    )
    assert str(bare).endswith('listed as not safe to delete (directory name ".Trashes")')
    stopped = IncompleteRemovalError(RemoveOutcome(1, 2))
    assert str(stopped) == "removal stopped after removing 1 directory, 2 files"
    not_directory = NotADirectoryError(str(tmp_path), FileKind.SYMLINK)
    assert not_directory.errno == errno.ENOTDIR
    assert isinstance(not_directory, OSError)


def test_io_errors_without_an_error_number_read_well() -> None:
    """A refusal with no error number of the system is shown without "[Errno None]"."""
    assert str(JunkCleanerIOError(None, "it was replaced", "t")) == "it was replaced: 't'"
    assert str(JunkCleanerIOError(None, "it was replaced")) == "it was replaced"
    assert str(JunkCleanerIOError(errno.EACCES, "Permission denied", "t")) == (
        "[Errno 13] Permission denied: 't'"
    )
    assert str(JunkCleanerIOError("plain message")) == "plain message"


def every_exception() -> list[BaseException]:
    """One instance of every exception class of the package, with every attribute set."""
    lock = classify_name("Cargo.lock").rule
    error = ContainsNonJunkError(
        "t/.Trashes/", NonJunkReason.UNSAFE, rule=lock, entry_name=".Trashes"
    )
    error.add_note("A note added by a caller.")
    return [
        PathNotFoundError("p"),
        NotAFileError("p", FileKind.DIRECTORY),
        NotADirectoryError("p", FileKind.SYMLINK),
        error,
        ContainsNonJunkError("t/link", NonJunkReason.NOT_REGULAR, kind=FileKind.SYMLINK),
        JunkCleanerIOError(errno.EACCES, "Permission denied", "p"),
        JunkCleanerIOError(None, "it was replaced while it was being examined", "p"),
        IncompleteRemovalError(RemoveOutcome(1, 2)),
        DataError("data/extensions.toml: bad"),
        JunkCleanerError("anything"),
    ]


@pytest.mark.parametrize(
    "clone",
    [lambda error: pickle.loads(pickle.dumps(error)), copy.copy, copy.deepcopy],  # noqa: S301
    ids=["pickle", "copy", "deepcopy"],
)
def test_exceptions_survive_pickle_and_copy(clone: Callable[[Any], Any]) -> None:
    """Every exception crosses process boundaries with its attributes and message."""
    for error in every_exception():
        copied = clone(error)
        assert type(copied) is type(error)
        assert str(copied) == str(error)
        assert copied.args == error.args
        assert vars(copied) == vars(error)
        if isinstance(error, OSError):
            assert isinstance(copied, OSError)
            assert (copied.errno, copied.strerror, copied.filename) == (
                error.errno,
                error.strerror,
                error.filename,
            )


def test_refusals_cross_process_pools(tmp_path: Path) -> None:
    """A refusal in a worker reaches the caller, and other trees are unaffected.

    The scenario of the review: one tree that is not removable used to
    break the whole pool, the removable tree's result included.
    """
    kept = tree(tmp_path, ["x.py"], name="a")
    removable = tree(tmp_path, ["y.temp"], name="b")
    with ProcessPoolExecutor(max_workers=1) as pool:
        refused = pool.submit(check_removable, str(kept), True)
        allowed = pool.submit(check_removable, str(removable), True)
        with pytest.raises(ContainsNonJunkError) as caught:
            refused.result(timeout=60)
        assert allowed.result(timeout=60) == RemoveOutcome(1, 1)
    assert caught.value.entry_name == "x.py"
    assert caught.value.reason is NonJunkReason.UNLISTED


# --- Junk directories, unsafe directories and companions ----------------------


def test_junk_directories_are_removed_whole(backend: Any, tmp_path: Path) -> None:
    """A junk directory goes whole, whatever its entries are called, recursion or not."""
    root = tree(
        tmp_path,
        [
            "@eaDir/",
            "@eaDir/photo.jpg/",
            "@eaDir/photo.jpg/SYNOPHOTO_THUMB_M.jpg",
            "@eaDir/notes.txt",
            ".AppleDouble/",
            ".AppleDouble/report.pdf",
            ".DS_Store",
        ],
    )
    assert counts(_run(backend, root, False, remove=False)) == (4, 4)
    assert counts(_run(backend, root, False, remove=True)) == (4, 4)
    assert not root.exists()


@pytest.mark.parametrize("wanted", ["@eaDir", "inner"])
def test_junk_directories_stop_at_mount_points(backend: Any, tmp_path: Path, wanted: str) -> None:
    """A junk directory never crosses into another file system, at any depth."""
    root = tree(tmp_path, ["@eaDir/", "@eaDir/inner/", "@eaDir/inner/x"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(on_another_device(backend, wanted), root, True, remove=True)
    assert caught.value.reason is NonJunkReason.MOUNT_POINT
    assert (root / "@eaDir" / "inner" / "x").exists()


def test_junk_directory_newcomers_are_removed(backend: Any, tmp_path: Path) -> None:
    """Something arriving inside a junk directory mid-removal is junk too."""
    root = tree(tmp_path, ["@eaDir/", "@eaDir/a.jpg"])
    staged: list[bool] = []

    def hook(op: str, name: str) -> OSError | None:
        """Write a file with an arbitrary name into @eaDir just before it is removed."""
        if op == "rmdir" and name == "@eaDir" and not staged:
            staged.append(True)
            (root / "@eaDir" / "SYNOINDEX_MEDIA_INFO").write_bytes(b"")
        return None

    assert counts(_run(Faulty(backend, hook), root, False, remove=True)) == (2, 2)


def test_special_directories_as_targets(backend: Any, tmp_path: Path) -> None:
    """An unsafe target is refused unentered; a junk target is judged by its contents."""
    root = tree(tmp_path, [".Trashes/", ".Trashes/doc.pdf"])
    trashes = root / ".Trashes"
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, trashes, True, remove=True)
    assert caught.value.path == str(trashes)
    assert caught.value.reason is NonJunkReason.UNSAFE
    assert caught.value.rule is not None
    assert caught.value.rule.key == ".Trashes"
    apple = tree(tmp_path / "a", [".AppleDouble/", ".AppleDouble/photo.jpg"]) / ".AppleDouble"
    with pytest.raises(ContainsNonJunkError) as judged:
        _run(backend, apple, False, remove=True)
    assert judged.value.reason is NonJunkReason.UNLISTED
    assert (apple / "photo.jpg").exists()


def test_unsafe_directories_stop_the_removal(backend: Any, tmp_path: Path) -> None:
    """An unsafe directory inside the tree is refused without being entered."""
    root = tree(tmp_path, [".Trashes/", ".Trashes/501/", ".Trashes/501/doc.pdf"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.entry_name == ".Trashes"
    assert caught.value.reason is NonJunkReason.UNSAFE


def test_companions_are_removed_with_the_tree(backend: Any, tmp_path: Path) -> None:
    """Companions are junk during a removal, but never excuse their own files."""
    root = tree(tmp_path, ["._report.temp", "report.temp", "._gone.jpg"])
    assert counts(_run(backend, root, False, remove=True)) == (1, 3)
    kept = tree(tmp_path / "k", ["._photo.jpg", "photo.jpg"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, kept, False, remove=True)
    assert caught.value.entry_name == "photo.jpg"


@pytest.mark.skipif(not POSIX, reason="needs POSIX links")
def test_links_and_junk_directories(backend: Any, tmp_path: Path) -> None:
    """A link inside a junk directory, or named like one, is never junk."""
    root = tree(tmp_path, ["real/", "@eaDir/", "@eaDir/link -> ../real"])
    with pytest.raises(ContainsNonJunkError) as inside:
        _run(backend, root, True, remove=True)
    assert inside.value.kind is FileKind.SYMLINK
    named = tree(tmp_path / "n", ["real/", "@eaDir -> real"])
    with pytest.raises(ContainsNonJunkError) as link:
        _run(backend, named, True, remove=True)
    assert link.value.kind is FileKind.SYMLINK


# --- The unsafe option ---------------------------------------------------------------


def test_the_unsafe_option_removes_overridable_files_only(backend: Any, tmp_path: Path) -> None:
    """Overridable files go with the option alone; anything else unsafe still refuses.

    As the Rust crate's scenario ``unsafe_option``, against every backend: a
    tree whose unsafe files are all overridable is refused without the
    option and removed with it, in both phases; a name that a rule that is
    not overridable also matches refuses the tree with it, naming that rule;
    an unsafe folder refuses it whatever the option says, recursive or not.
    """
    spec = ["report.bak", "notes.txt~", "deep/", "deep/old.bak", ".DS_Store"]
    root = tree(tmp_path / "a", spec)
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(backend, root, True, remove=True)
    assert refused.value.path == str(root / "deep" / "old.bak")
    assert refused.value.rule is not None
    assert refused.value.rule.key == "bak"
    assert (root / "report.bak").exists()
    assert counts(_run(backend, root, True, remove=False, unsafe=True)) == (2, 4)
    assert (root / "report.bak").exists(), "a check removes nothing"
    assert counts(_run(backend, root, True, remove=True, unsafe=True)) == (2, 4)
    assert not root.exists()
    # Fail closed: an Emacs lock is not overridable, whatever else matches.
    root = tree(tmp_path / "b", ["report.bak", ".#report.bak"])
    with pytest.raises(ContainsNonJunkError) as locked:
        _run(backend, root, False, remove=True, unsafe=True)
    assert locked.value.path == str(root / ".#report.bak")
    assert locked.value.reason is NonJunkReason.UNSAFE
    assert locked.value.rule is not None
    assert locked.value.rule.key == ".#*"
    assert (root / "report.bak").exists()
    # Folders never: an unsafe folder refuses the tree with the option, in
    # any spelling, recursive or not.
    for index, (recursive, folder) in enumerate(
        [(False, ".Trashes/"), (True, ".Trashes/"), (False, ".trash/"), (True, ".trash/")]
    ):
        root = tree(tmp_path / f"c{index}", ["report.bak", folder])
        with pytest.raises(ContainsNonJunkError) as folders:
            _run(backend, root, recursive, remove=True, unsafe=True)
        assert folders.value.reason is NonJunkReason.UNSAFE
        assert folders.value.rule is not None
        assert folders.value.rule.kind is RuleKind.DIRECTORY
        assert (root / "report.bak").exists()
    # Without recursion an ordinary subfolder still refuses the tree.
    root = tree(tmp_path / "d", ["report.bak", "sub/"])
    with pytest.raises(ContainsNonJunkError) as flat:
        _run(backend, root, False, remove=True, unsafe=True)
    assert flat.value.reason is NonJunkReason.SUBDIRECTORY


def test_the_public_functions_take_the_unsafe_option(tmp_path: Path) -> None:
    """The public functions take unsafe by keyword alone, and recursive as before."""
    root = tree(tmp_path, ["report.bak", "sub/", "sub/x.bak"])
    with pytest.raises(ContainsNonJunkError):
        check_removable(root, True)
    assert counts(check_removable(root, True, unsafe=True)) == (2, 2)
    assert counts(check_removable(root, recursive=True, unsafe=True)) == (2, 2)
    with pytest.raises(TypeError):
        check_removable(root, True, True)  # type: ignore[call-arg]
    assert counts(remove_empty_dir(root, True, unsafe=True)) == (2, 2)
    assert not root.exists()


# --- The platform rule in a removal (decision 7) -------------------------------------


def test_the_platform_rule_holds_in_a_removal(backend: Any, tmp_path: Path) -> None:
    """.DS_Store and ._NAME are protected on macOS alone, in a removal as everywhere.

    As the Rust crate's scenario ``platforms``, against every backend: a
    tree of a ``.DS_Store``, companions and junk is removed alike on macOS
    and elsewhere (off macOS the two are ordinary junk, taken with the
    ordinary entries); whatever is not junk refuses the tree on both; on
    macOS the describer waits for a fresh look at its folder, one listing
    more than elsewhere. The companions here go by their names (``a.temp``
    goes before ``._a.temp``, and ``._gone`` has no file), so their deletion
    is not bound to their times, and a backend that reads no identity (the
    path backend on Windows) removes the tree too (the second hostile review
    of 0.4.0: off macOS every companion was bound, and such a backend
    refused the orphans).
    """
    for index, host in enumerate([Platform.MACOS, None]):
        root = tree(tmp_path / f"a{index}", [".DS_Store", "._a.temp", "a.temp", "._gone"])
        assert counts(_run(backend, root, False, remove=True, host=host)) == (1, 4)
        root = tree(tmp_path / f"b{index}", [".DS_Store", "keep.txt"])
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, root, False, remove=True, host=host)
        assert refused.value.reason is NonJunkReason.UNLISTED
        assert (root / ".DS_Store").exists(), "nothing removed"

    def listings(index: int, host: Platform | None) -> int:
        """The listings that removing a describer and a junk file takes, judged for ``host``."""
        root = tree(tmp_path / f"c{index}", [".DS_Store", "a.temp"])
        seen: list[str] = []

        def hook(op: str, _name: str) -> OSError | None:
            """Count the listings; inject nothing."""
            if op == "list":
                seen.append(op)
            return None

        _run(Faulty(backend, hook), root, False, remove=True, host=host)
        return len(seen)

    assert listings(0, Platform.MACOS) == listings(1, None) + 1


def test_the_groups_of_a_removal_follow_the_platform() -> None:
    """Off macOS a .DS_Store is an ordinary entry; a ._NAME and the folder describers are not.

    A ._NAME is a companion by its name everywhere: off macOS it is read
    before it goes (decision 14), after what it accompanies.
    """
    group = _remove_empty._group
    assert group(".DS_Store", Platform.MACOS) is _remove_empty._Group.DESCRIBER
    assert group(".DS_Store", None) is _remove_empty._Group.ORDINARY
    assert group("._x", Platform.MACOS) is _remove_empty._Group.COMPANION
    assert group("._x", None) is _remove_empty._Group.COMPANION
    for host in (Platform.MACOS, None):
        assert group("@eaDir", host) is _remove_empty._Group.DESCRIBER
        assert group(".AppleDouble", host) is _remove_empty._Group.DESCRIBER
        assert group("a.temp", host) is _remove_empty._Group.ORDINARY


def test_the_public_removal_judges_for_the_running_platform(tmp_path: Path) -> None:
    """remove_empty_dir judges for the platform it runs on; the counts are the same on both."""
    root = tree(tmp_path, [".DS_Store", "._a.temp", "a.temp"])
    assert counts(check_removable(root)) == (1, 3)
    assert counts(remove_empty_dir(root)) == (1, 3)
    assert not root.exists()


# --- Files judged by their age (decision 9) ------------------------------------------


def later(hours: int) -> int:
    """The clock, ``hours`` hours from now, in nanoseconds: every file made before is that old.

    A file's change time cannot be set back, so the clock of the judgement
    is set forward instead, as the Rust crate's tests do.
    """
    return time.time_ns() + hours * 3_600 * 1_000_000_000


@pytest.mark.parametrize(
    ("unsafe", "hours", "removed"),
    [(False, 1, False), (False, 721, True), (True, 47, False), (True, 49, True)],
)
def test_tmp_files_are_removed_by_their_age(
    backend: Any, tmp_path: Path, unsafe: bool, hours: int, removed: bool
) -> None:
    """A tree of .tmp files is refused while they are young, removed once old enough.

    720 hours without the unsafe option, 48 with it, in both phases; as the
    Rust crate's scenario ``ages``. A backend that cannot bind the deletion
    of a file judged by its age keeps it (see :func:`deletes_bound`).
    """
    root = tree(tmp_path, ["setup.tmp", "sub/", "sub/~WRD0001.TMP", "a.temp"])
    now = later(hours)
    if not removed:
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, root, True, remove=False, unsafe=unsafe, now=now)
        assert refused.value.reason is NonJunkReason.UNSAFE
        assert refused.value.rule is not None
        assert refused.value.rule.key == "tmp"
        assert (root / "setup.tmp").exists()
        return
    assert counts(_run(backend, root, True, remove=False, unsafe=unsafe, now=now)) == (2, 3)
    if not deletes_bound(backend):
        with pytest.raises(JunkCleanerError) as kept:
            _run(backend, root, True, remove=True, unsafe=unsafe, now=now)
        assert unidentified(kept.value), kept.value
        assert (root / "setup.tmp").exists()
        return
    assert counts(_run(backend, root, True, remove=True, unsafe=unsafe, now=now)) == (2, 3)
    assert not root.exists()


def test_office_owner_files_are_refused_at_any_age(backend: Any, tmp_path: Path) -> None:
    """~$report.tmp: the owner file ~$*, never overridable and of no age, refuses the tree."""
    root = tree(tmp_path, ["~$report.tmp"])
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(backend, root, False, remove=True, unsafe=True, now=later(10_000))
    assert refused.value.rule is not None
    assert refused.value.rule.key == "~$*"
    assert (root / "~$report.tmp").exists()


def test_tmp_files_young_again_stop_the_removal(backend: Any, tmp_path: Path) -> None:
    """A .tmp whose status, read just before its deletion, is young again stays.

    The status that the walk reads in the removal says that the file was
    just changed (a time later than the judgement's now), so it is refused,
    and the removal stops part-way, with the junk before it removed.
    """
    root = tree(tmp_path, ["a.temp", "b.tmp"])
    now = later(721)
    unlinked: list[str] = []

    def count(op: str, name: str) -> None:
        """Count the deletions, so that the renewal comes in the removal alone."""
        if op == "unlink":
            unlinked.append(name)

    def renew(op: str, name: str, meta: Meta) -> Meta:
        """Make b.tmp young again once the removal has deleted something."""
        if op == "stat_at" and name == "b.tmp" and unlinked:
            return dataclasses.replace(meta, newest=now + 1, modified=now + 1)
        return meta

    faulty = Faulty(backend, count, renew)
    with pytest.raises(IncompleteRemovalError) as stopped:
        _run(faulty, root, False, remove=True, now=now)
    assert counts(stopped.value.removed) == (0, 1)
    cause = stopped.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    assert cause.rule is not None
    assert cause.rule.key == "tmp"
    assert (root / "b.tmp").exists()


def test_aged_files_are_deleted_through_unlink_aged(tmp_path: Path) -> None:
    """The walk deletes a file judged junk by its age through unlink_aged, with its newest time.

    Any other file goes through unlink_at; the descriptor and path backends
    delete through unlink_at in either case, having examined the name just
    before. The path backend of Windows, which reads no identity, keeps the
    file judged by its age at that look, before unlink_aged (see
    :func:`deletes_bound`).
    """
    calls: list[tuple[str, str, int | None]] = []

    class Recording(PathBackend):
        """The path backend, recording how each file is deleted."""

        def unlink_at(self, directory: Any, name: str, expected: Meta | None = None) -> None:
            """Record a plain deletion, and make it."""
            calls.append(("unlink_at", name, None))
            super().unlink_at(directory, name, expected)

        def unlink_aged(
            self, directory: Any, name: str, expected: Meta | None, newest: int | None
        ) -> None:
            """Record a deletion by age, and make it."""
            calls.append(("unlink_aged", name, newest))
            super().unlink_aged(directory, name, expected, newest)

    root = tree(tmp_path, ["a.temp", "b.tmp"])
    if not deletes_bound(Recording()):
        with pytest.raises(IncompleteRemovalError) as stopped:
            _run(Recording(), root, False, remove=True, now=later(721))
        assert unidentified(stopped.value), stopped.value
        assert calls == [("unlink_at", "a.temp", None)]
        assert (root / "b.tmp").exists()
        return
    assert counts(_run(Recording(), root, False, remove=True, now=later(721))) == (1, 2)
    assert [(how, name) for how, name, _newest in calls] == [
        ("unlink_at", "a.temp"),
        ("unlink_aged", "b.tmp"),
        # The path backend deletes a file judged by its age as unlink_at does.
        ("unlink_at", "b.tmp"),
    ]
    assert calls[1][2] is not None
    if _remove_empty._USE_FD:
        fd_root = tree(tmp_path / "fd", ["c.tmp"])
        assert counts(_run(FdBackend(), fd_root, False, remove=True, now=later(721))) == (1, 1)


def test_public_removals_judge_ages_by_the_clock(tmp_path: Path) -> None:
    """The public functions read the clock: a .tmp just made is young, and refuses the tree."""
    root = tree(tmp_path, ["setup.tmp"])
    with pytest.raises(ContainsNonJunkError):
        check_removable(root, unsafe=True)
    assert (root / "setup.tmp").exists()


# --- Reading a companion off macOS (decision 14) --------------------------------------


def test_files_are_read_through_their_folders(backend: Any, tmp_path: Path) -> None:
    """Every backend reads part of a regular file through its folder, and refuses anything else.

    The bytes asked for from an offset, fewer at the end of the file, none
    past it, with the file's size, identity and newest time as its status
    gives them; a folder, or a name that is not there, is refused. As the
    Rust crate's ``files_are_read_through_their_folders``.
    """
    root = tree(tmp_path, ["sub/"])
    (root / "f").write_bytes(b"0123456789")
    directory = backend.open_dir(str(root))
    try:
        status = backend.stat_at(directory, "f")
        excerpt = backend.read_at(directory, "f", 2, 4)
        assert (excerpt.data, excerpt.size) == (b"2345", 10)
        assert (excerpt.device, excerpt.inode, excerpt.newest) == (
            status.device,
            status.inode,
            status.newest,
        )
        assert backend.read_at(directory, "f", 8, 100).data == b"89"
        assert backend.read_at(directory, "f", 50, 4).data == b""
        for name in ("sub", "missing"):
            with pytest.raises(OSError):  # noqa: PT011 - each platform's own refusal
                backend.read_at(directory, name, 0, 4)
    finally:
        backend.close(directory)


@pytest.mark.parametrize(
    ("content", "host", "goes"),
    [
        (appledouble_file(None), None, True),
        (appledouble_file(BLANK_FORK), None, True),
        (appledouble_file(b"a real fork"), None, False),
        (b"garbage", None, False),
        (appledouble_file(None), Platform.MACOS, False),
    ],
    ids=["no-fork", "placeholder", "real-fork", "garbage", "macos"],
)
def test_companions_are_read_again_before_they_go(
    backend: Any, tmp_path: Path, content: bytes, host: Platform | None, goes: bool
) -> None:
    """The removal re-checks a companion just before it is unlinked, reading it off macOS.

    A ._NAME whose file arrived after the check goes, off macOS, if it holds
    no resource fork with content, and the removal then stops at the file;
    one that holds a fork, or cannot be read with certainty, stops the
    removal, as it does on macOS whatever it holds. As the Rust crate's
    ``rechecks``. A backend that cannot bind the deletion keeps one that
    would go (see :func:`deletes_bound`).
    """
    root = tree(tmp_path, [])
    (root / "._photo.jpg").write_bytes(content)
    arrived: list[int] = []

    def arrival(op: str, name: str) -> OSError | None:
        """Let photo.jpg arrive as the removal first looks for it."""
        if op == "stat_at" and name == "photo.jpg" and not arrived:
            arrived.append(1)
            (root / "photo.jpg").write_bytes(b"")
        return None

    if goes and not deletes_bound(backend):
        with pytest.raises(JunkCleanerError) as kept_unidentified:
            _run(Faulty(backend, arrival), root, False, remove=True, host=host, now=LATER())
        assert unidentified(kept_unidentified.value), kept_unidentified.value
        assert (root / "._photo.jpg").exists()
    elif goes:
        with pytest.raises(IncompleteRemovalError) as stopped:
            _run(Faulty(backend, arrival), root, False, remove=True, host=host, now=LATER())
        assert counts(stopped.value.removed) == (0, 1)
        cause = stopped.value.__cause__
        assert isinstance(cause, ContainsNonJunkError)
        assert cause.reason is NonJunkReason.UNLISTED
        assert not (root / "._photo.jpg").exists()
    else:
        with pytest.raises(ContainsNonJunkError) as kept:
            _run(Faulty(backend, arrival), root, False, remove=True, host=host, now=LATER())
        assert kept.value.reason is NonJunkReason.ACCOMPANIES
        assert (root / "._photo.jpg").exists()


# --- Decision 15 and roots in the removal ----------------------------------------------


def test_roots_are_resolved_as_roots(tmp_path: Path) -> None:
    """A root of a file system resolves to its canonical path, which a removal refuses."""
    assert _remove_empty._resolve_target(os.path.abspath(os.sep)) == _remove_empty._canonical(
        os.path.abspath(os.sep)
    )
    assert _remove_empty._resolve_target(str(tmp_path / "t")) == (str(tmp_path), "t")
    with pytest.raises(JunkCleanerIOError) as refused:
        _remove_empty._resolve(os.path.abspath(os.sep))
    assert refused.value.strerror == "the root of a file system cannot be removed"


def test_every_test_sees_the_machines_list_empty() -> None:
    """A test not marked ``system_reboot_list`` sees the machine's list empty, on every platform.

    The fixture of ``conftest.py`` pins it so for every test, so that no
    outcome depends on what the machine's list holds (on Windows its own
    services change it while the tests run): nothing is listed, ages are
    reckoned from the modification time, and the unsafe option is in force.
    """
    assert _remove_empty._system_reboot_list() == []
    assert _remove_empty._system_reboot_list.__module__ != _remove_empty.__name__
    assert _remove_empty._reboot_values(_remove_empty._Running.PLATFORM) == []
    pending, age_by = _remove_empty._pending_here()
    assert (bool(pending), age_by) == (False, "modified")


@pytest.mark.system_reboot_list
def test_a_marked_test_reads_the_machines_own_list() -> None:
    """A test marked ``system_reboot_list`` reads the machine's list through the package itself.

    Not the pin of ``conftest.py``: the function is the module's, and its
    reading is a list of strings, or None where it cannot be read (Windows
    alone), whatever the machine's list holds.
    """
    assert _remove_empty._system_reboot_list.__module__ == _remove_empty.__name__
    values = _remove_empty._system_reboot_list()
    assert values is None or all(isinstance(value, str) for value in values)


@pytest.mark.system_reboot_list
def test_the_reboot_list_is_read_once_per_call(tmp_path: Path) -> None:
    """The strings of a call's list: the system's, read now, or those given; None, unreadable.

    Off Windows there is no list: the public functions reckon ages from the
    modification time, and find no file on it. The system's own is read
    (the test is marked so; every other test sees it empty, see
    ``conftest.py``): off Windows it is empty on any machine.
    """
    assert _remove_empty._reboot_values(None) is None
    assert _remove_empty._reboot_values(("a", "b")) == ["a", "b"]
    if sys.platform != "win32":
        assert _remove_empty._reboot_values(_remove_empty._Running.PLATFORM) == []
        assert _remove_empty._system_reboot_list() == []
        pending, age_by = _remove_empty._pending_here()
        assert (bool(pending), age_by) == (False, "modified")
    # The identity of a path, through the backend of the platform: unknown
    # where it cannot be examined.
    present = tmp_path / "present.tmp"
    present.write_bytes(b"")
    status = os.stat(present)
    if sys.platform != "win32":
        assert _remove_empty._identity_at(present) == (status.st_dev, status.st_ino)
    assert _remove_empty._identity_at(tmp_path / "missing") == (None, None)


def test_ages_are_modifications_and_listed_files_stay(backend: Any, tmp_path: Path) -> None:
    """Ages by the modification time, the fallback, and the reboot list, removing and cleaning.

    A .tmp last modified long ago (staged through the metadata hook, its
    other times just now) is old, unless the list of reboot operations
    cannot be read, when the newest of its times decides; a file on that
    list (here given by its path, examined to its identity) is never junk:
    the removal refuses it, in both phases, and the cleaning keeps it. As
    the Rust crate's ``modified_and_listed``.
    """
    long_ago = time.time_ns() - 1_000 * 3_600 * 1_000_000_000

    def aged(op: str, name: str, meta: Meta) -> Meta:
        """Make b.tmp's modification time a thousand hours old."""
        if op == "stat_at" and name == "b.tmp":
            return dataclasses.replace(meta, modified=long_ago)
        return meta

    root = tree(tmp_path / "aged", ["b.tmp"])
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(Faulty(backend, meta_hook=aged), root, False, remove=False, reboot=None)
    assert refused.value.rule is not None
    assert refused.value.rule.key == "tmp"
    assert counts(_run(Faulty(backend, meta_hook=aged), root, False, remove=False, reboot=[])) == (
        1,
        1,
    )
    for index, remove in enumerate((False, True)):
        root = tree(tmp_path / f"listed{index}", ["a.temp"])
        listed = [str(root / "a.temp")]
        with pytest.raises(ContainsNonJunkError) as held:
            _run(backend, root, False, remove=remove, reboot=listed)
        assert (held.value.path, held.value.reason) == (
            str(root / "a.temp"),
            NonJunkReason.PENDING_REBOOT,
        )
        cleaned = _clean(backend, root, recursive=True, unsafe=False, remove=remove, reboot=listed)
        assert cleaned == CleanOutcome()
        assert (root / "a.temp").exists()


def test_listed_files_are_found_by_their_final_paths(backend: Any, tmp_path: Path) -> None:
    """A file on the list found by its final path, its identity unknown, on every backend.

    The final path read back from its folder's handle, or, by a backend that
    reads none (the path-based one), made canonical; the list's spelling of
    it in upper case, its examination failing, and the statuses of the walk
    giving no identity (as the path-based backend on Windows gives none):
    refused by a removal all the same. As the Rust crate's
    ``listed_by_path``.
    """
    root = tree(tmp_path, ["a.temp"])
    directory = backend.open_dir(str(root))
    try:
        folder = backend.path_of(directory)
    finally:
        backend.close(directory)
    if folder is None:
        folder = os.path.realpath(root)
    listed = os.path.join(folder, "a.temp").upper()

    def no_identity(_op: str, _name: str, meta: Meta) -> Meta:
        """A status that gives no identity."""
        return dataclasses.replace(meta, inode=None)

    blind = Faulty(
        backend,
        lambda op, name: (
            denied() if op == "stat_path" and name.upper().endswith("A.TEMP") else None
        ),
        no_identity,
    )
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(blind, root, False, remove=False, reboot=[nt_listed(listed)])
    assert refused.value.reason is NonJunkReason.PENDING_REBOOT


def test_files_whose_listing_cannot_be_told_are_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where neither the identity nor the final path of a file can be had, it is taken to be listed.

    Through the path-based backend, which reads no path back from a folder,
    its statuses made to give no identity, and the canonical path of the
    file failing: with a list that names anything, the file is refused as
    listed (it fails closed), as the Rust crate's ``holds``. Only the file's
    canonical path fails: the target and the folder that holds it are
    located as ever (on Windows the removal refuses a target it cannot
    locate, before any file is judged), so that the walk reaches the file on
    every platform.
    """
    root = tree(tmp_path, ["a.temp"])
    real_realpath = os.path.realpath

    def no_identity(_op: str, _name: str, meta: Meta) -> Meta:
        """A status that gives no identity."""
        return dataclasses.replace(meta, inode=None)

    def unresolvable(path: Any, *, strict: bool = False) -> Any:
        """No final path can be had for the file; any other path resolves as ever."""
        if os.path.basename(os.fsdecode(path)) == "a.temp":
            raise OSError(errno.EIO, "unresolvable")
        return real_realpath(path, strict=strict)

    blind = Faulty(PathBackend(), meta_hook=no_identity)
    monkeypatch.setattr(os.path, "realpath", unresolvable)
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(blind, root, False, remove=False, reboot=["\\??\\C:\\elsewhere.tmp"])
    assert refused.value.reason is NonJunkReason.PENDING_REBOOT


def test_files_on_the_reboot_list_refuse_a_removal(backend: Any, tmp_path: Path) -> None:
    """A junk file that Windows' list of pending reboot operations names refuses the removal.

    In both phases, inside a junk folder too ("whatever its name"), with a
    reason of its own; the list is injected, as the platform and the clock
    are, each path as written (examined to its identity, which every
    backend reports; the NT form is examined verbatim, which names nothing
    on POSIX), with the "!" of replace-existing.
    """
    root = tree(tmp_path, ["a.temp", "__pycache__/", "__pycache__/x.pyc"])
    for listed, name in [
        (root / "a.temp", "a.temp"),
        (root / "__pycache__" / "x.pyc", os.path.join("__pycache__", "x.pyc")),
    ]:
        for remove in (False, True):
            with pytest.raises(ContainsNonJunkError) as refused:
                _run(backend, root, False, remove=remove, reboot=[f"!{nt_listed(listed)}"])
            assert refused.value.reason is NonJunkReason.PENDING_REBOOT
            assert refused.value.path == os.path.join(root, name)
            assert str(refused.value).endswith(
                "it is named in the system's list of files to rename or delete at the next restart"
            )
    assert sorted(os.listdir(root)) == ["__pycache__", "a.temp"]
    assert counts(_run(backend, root, False, remove=True, reboot=[])) == (2, 2)


def test_listed_folders_are_never_removed(backend: Any, tmp_path: Path) -> None:
    """A folder on the list of reboot operations is refused by a removal, empty or not, or target.

    Finding 5 of the second review of 0.4.0: only regular files were looked
    for on the list, so an empty listed folder went with its tree. Now a
    recursive removal refuses a listed folder inside the tree, in both
    phases, and a listed target, removing nothing; a cleaning, which never
    removes a folder, keeps the listed folder and what is inside it (held
    by its final path: finding F11), and removes the rest. As the Rust
    crate's ``listed_folders_are_never_removed``.
    """
    root = tree(tmp_path / "inside", ["a.temp", "staged/"])
    listed = [str(root / "staged")]
    for remove in (False, True):
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, root, True, remove=remove, reboot=listed)
        assert (refused.value.path, refused.value.reason) == (
            os.path.join(root, "staged"),
            NonJunkReason.PENDING_REBOOT,
        )
    assert sorted(os.listdir(root)) == ["a.temp", "staged"]
    target = tree(tmp_path / "target", [])
    for remove in (False, True):
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, target, True, remove=remove, reboot=[str(target)])
        assert (refused.value.path, refused.value.reason) == (
            str(target),
            NonJunkReason.PENDING_REBOOT,
        )
    assert target.is_dir()
    (root / "staged" / "b.temp").write_bytes(b"")
    cleaned = _clean(backend, root, recursive=True, unsafe=False, remove=True, reboot=listed)
    assert cleaned.removed == (str(root / "a.temp"),)
    assert (root / "staged" / "b.temp").exists()


def test_listed_files_are_refused_as_listed_whatever_their_names(
    backend: Any, tmp_path: Path
) -> None:
    """A listed file is refused for the list, whatever its name: unsafe or unlisted.

    The list is consulted before the name, as the verdict of
    :func:`~junk_cleaner.classify` is, so that a listed file is refused for
    that reason, in both phases, with the unsafe option too, which would
    make ``report.bak`` junk; a cleaning keeps it, and removes the rest.
    """
    for index, name in enumerate(["report.bak", "notes.txt"]):
        root = tree(tmp_path / f"t{index}", ["a.temp", name])
        listed = [str(root / name)]
        for remove in (False, True):
            for unsafe in (False, True):
                with pytest.raises(ContainsNonJunkError) as refused:
                    _run(backend, root, False, remove=remove, unsafe=unsafe, reboot=listed)
                assert (refused.value.path, refused.value.reason, refused.value.rule) == (
                    os.path.join(root, name),
                    NonJunkReason.PENDING_REBOOT,
                    None,
                )
        cleaned = _clean(backend, root, recursive=True, unsafe=True, remove=True, reboot=listed)
        assert [os.path.basename(path) for path in cleaned.removed] == ["a.temp"]
        assert os.listdir(root) == [name]


def test_tmp_ages_fall_back_where_the_reboot_list_is_unreadable(
    backend: Any, tmp_path: Path
) -> None:
    """A .tmp old by its modification time is removed; where the list is unreadable, it is young.

    A backend that cannot bind the deletion of a file judged by its age
    keeps it (see :func:`deletes_bound`).
    """
    root = tree(tmp_path, ["old.tmp"])
    long_ago = time.time() - 721 * 3_600
    os.utime(root / "old.tmp", (long_ago, long_ago))
    with pytest.raises(ContainsNonJunkError):
        _run(backend, root, False, remove=False, reboot=None)
    if deletes_bound(backend):
        assert counts(_run(backend, root, False, remove=True, reboot=[])) == (1, 1)
    else:
        with pytest.raises(JunkCleanerIOError) as kept:
            _run(backend, root, False, remove=True, reboot=[])
        assert unidentified(kept.value), kept.value


def test_readings_of_companions_tell_failures_apart(backend: Any, tmp_path: Path) -> None:
    """The walk's reading of a companion: certain, changed or gone (False), or a failure, raised.

    As the Rust crate's ``Walk::read_fork``; ``_fork_is_empty_at`` keeps the
    companion on any failure.
    """
    root = tree(tmp_path, [])
    (root / "._f").write_bytes(appledouble_file(None))
    directory = backend.open_dir(str(root))
    try:
        own = backend.stat_at(directory, "._f")
        walk = _remove_empty._Walk(backend, str(root), False, place=None)  # type: ignore[arg-type]
        frame = _remove_empty._Frame(directory, own, "", "", [])
        assert walk._read_fork(frame, "._f", own)
        changed = dataclasses.replace(own, newest=(own.newest or 0) + 1)
        assert not walk._read_fork(frame, "._f", changed)
        failing = Faulty(
            backend, lambda op, _name: OSError(errno.EIO, "unreadable") if op == "read" else None
        )
        broken = _remove_empty._Walk(failing, str(root), False, place=None)  # type: ignore[arg-type]
        with pytest.raises(OSError, match="unreadable"):
            broken._read_fork(frame, "._f", own)
        assert not broken._fork_is_empty_at(frame, "._f", own)
        (root / "._f").unlink()
        assert not walk._read_fork(frame, "._f", own)
    finally:
        backend.close(directory)


#: A day, in nanoseconds.
DAY = 24 * 3_600 * 1_000_000_000


class Predicting(Faulty):
    """A backend that records which check a removal or a cleaning asks of each entry."""

    def __init__(self, inner: Any) -> None:
        """Wrap ``inner``, recording the checks."""
        super().__init__(inner)
        self.checks: list[tuple[str, str]] = []

    def check_deletable(self, directory: Any, name: str) -> None:
        """Record a check of a deletion by name."""
        self.checks.append(("deletable", name))
        super().check_deletable(directory, name)

    def check_deletable_bound(self, directory: Any, name: str) -> None:
        """Record a check of a deletion bound to the file as it was judged."""
        self.checks.append(("bound", name))
        super().check_deletable_bound(directory, name)


def test_removals_say_that_the_unsafe_option_is_suspended(backend: Any, tmp_path: Path) -> None:
    """While the list of reboot operations cannot be read, a removal refuses what the option frees.

    A backup (an overridable rule) and a ``.tmp`` 3 days old (the option's
    2 days) are refused with the reason ``unsafe-suspended`` and their rule;
    without the option, a backup is refused as unsafe; with the list
    readable, both go (the ``.tmp`` where the backend can bind its deletion:
    see :func:`deletes_bound`). As the Rust crate's
    ``removals_say_that_the_unsafe_option_is_suspended``.
    """
    for name in ("report.bak", "report.tmp"):
        root = tree(tmp_path / name, [name])
        later = time.time_ns() + 3 * DAY
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, root, False, remove=False, unsafe=True, now=later, reboot=None)
        assert refused.value.reason is NonJunkReason.UNSAFE_SUSPENDED
        assert refused.value.rule is not None
        rule = refused.value.rule
        assert str(refused.value).endswith(
            f"{rule} lists it as {rule.category}; the unsafe option would let it go, but it is "
            "suspended: the system's list of files to rename or delete at the next restart "
            "could not be read"
        )
        with pytest.raises(ContainsNonJunkError) as plain:
            _run(backend, root, False, remove=False, now=later, reboot=None)
        assert plain.value.reason is NonJunkReason.UNSAFE
        if name == "report.tmp" and not deletes_bound(backend):
            with pytest.raises(JunkCleanerIOError) as kept:
                _run(backend, root, False, remove=True, unsafe=True, now=later, reboot=[])
            assert unidentified(kept.value), kept.value
            continue
        assert counts(
            _run(backend, root, False, remove=True, unsafe=True, now=later, reboot=[])
        ) == (
            1,
            1,
        )


def test_removals_predict_bound_deletions_as_they_are_made(tmp_path: Path) -> None:
    """The check of a file judged by its age asks the bound check; one judged by its name the other.

    So that a refusal that only a deletion bound to the file meets (Windows:
    a file held open for writing, finding T1 of the review of 0.4.0) is
    foreseen. As the Rust crate's
    ``removals_predict_bound_deletions_as_they_are_made``.
    """
    root = tree(tmp_path, ["a.temp", "b.tmp"])
    predicting = Predicting(PathBackend())
    later = time.time_ns() + 40 * DAY
    assert counts(_run(predicting, root, False, remove=False, now=later)) == (1, 2)
    assert sorted(predicting.checks) == [
        ("bound", "b.tmp"),
        ("deletable", "a.temp"),
        ("deletable", "t"),
    ]
