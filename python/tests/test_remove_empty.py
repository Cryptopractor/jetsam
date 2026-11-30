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

import builtins
import dataclasses
import errno
import os
import socket
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    ContainsNonJunkError,
    FileKind,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    NotADirectoryError,
    PathNotFoundError,
    RemoveOutcome,
    _is_junk,
    _remove_empty,
    check_removable,
    remove_empty_dir,
)
from junk_cleaner._remove_empty import (
    MAX_RELISTS,
    FdBackend,
    Meta,
    PathBackend,
    _meta_of,
    _removal_blocker,
    _resolve,
    _run,
    _split,
)

POSIX = os.name == "posix"
BACKENDS = [PathBackend(), *([FdBackend()] if _remove_empty._USE_FD else [])]


@pytest.fixture(params=BACKENDS, ids=lambda backend: type(backend).__name__)
def backend(request: pytest.FixtureRequest) -> Any:
    """Each backend in turn."""
    return request.param


def tree(base: Path, spec: list[str]) -> Path:
    """Build a tree ``t`` under ``base`` (``name/`` a directory, ``a -> b`` a link)."""
    root = base / "t"
    root.mkdir()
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


class Faulty:
    """A backend that wraps another and lets a test interfere.

    ``hook(op, name)`` runs before each operation and may act on the file
    system or return an OSError to raise; ``meta_hook(op, name, meta)`` may
    alter returned metadata.
    """

    def __init__(
        self,
        inner: Any,
        hook: Callable[[str, str], OSError | None] | None = None,
        meta_hook: Callable[[str, str, Meta], Meta] | None = None,
    ) -> None:
        """Wrap ``inner`` with the hooks given."""
        self.inner = inner
        self.hook = hook or (lambda _op, _name: None)
        self.meta_hook = meta_hook or (lambda _op, _name, meta: meta)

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

    def list(self, directory: Any) -> list[str]:
        """List a directory, once the hook has run."""
        self._before("list", "")
        return self.inner.list(directory)  # type: ignore[no-any-return]

    def unlink_at(self, directory: Any, name: str) -> None:
        """Remove a file, once the hook has run."""
        self._before("unlink", name)
        self.inner.unlink_at(directory, name)

    def rmdir_at(self, directory: Any, name: str) -> None:
        """Remove an empty directory, once the hook has run."""
        self._before("rmdir", name)
        self.inner.rmdir_at(directory, name)

    def check_writable(self, directory: Any) -> None:
        """Check a directory for writing, once the hook has run."""
        self._before("writable", "")
        self.inner.check_writable(directory)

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


# --- The brief ------------------------------------------------------------------


def test_empty_directory_is_removed(tmp_path: Path) -> None:
    """Brief: an empty directory is removed and is gone."""
    root = tree(tmp_path, [])
    assert remove_empty_dir(root) == RemoveOutcome(1, 0)
    assert not root.exists()


def test_tmp_files_only_is_removed(tmp_path: Path) -> None:
    """Brief: a directory holding only .tmp files is removed."""
    root = tree(tmp_path, ["a.tmp", "b.TMP", "c.tmp"])
    assert remove_empty_dir(root, recursive=False).files_removed == 3
    assert not root.exists()


def test_python_file_blocks_removal(tmp_path: Path) -> None:
    """Brief: a .py file blocks the removal, which removes nothing."""
    root = tree(tmp_path, ["a.tmp", "script.py"])
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(root)
    assert caught.value.entry_name == "script.py"
    assert caught.value.path == str(root / "script.py")
    assert caught.value.reason is NonJunkReason.UNLISTED
    assert (root / "a.tmp").exists()


def test_nested_junk_is_removed_recursively(tmp_path: Path) -> None:
    """Brief: a nested tree of junk is removed recursively."""
    root = tree(tmp_path, ["a/b/", "x.tmp", "a/.DS_Store", "a/b/Thumbs.db"])
    assert counts(remove_empty_dir(root, recursive=True)) == (3, 3)
    assert not root.exists()


def test_nested_non_junk_removes_nothing(tmp_path: Path) -> None:
    """Brief: a non-junk file deep in the tree blocks the removal; nothing is removed."""
    root = tree(tmp_path, ["a/b/", "x.tmp", "a/.DS_Store", "a/b/notes.txt"])
    with pytest.raises(ContainsNonJunkError):
        remove_empty_dir(root, recursive=True)
    for name in ["x.tmp", "a/.DS_Store", "a/b/notes.txt"]:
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
    root = tree(tmp_path, ["a.tmp"])
    with pytest.raises(builtins.NotADirectoryError) as caught:
        remove_empty_dir(root / "a.tmp")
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
    root = tree(tmp_path, ["a/", "x.tmp", "a/y.tmp"])
    outcome = check_removable(root, recursive=True)
    assert str(outcome) == "2 directories, 2 files"
    assert (root / "a" / "y.tmp").exists()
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
        (tmp_path / str(index)).mkdir()
        root = tree(tmp_path / str(index), [])
        assert counts(_run(backend, root, recursive, remove=True)) == (1, 0)
    root = tree(tmp_path, ["a.tmp", ".DS_Store", "Thumbs.db"])
    assert counts(_run(backend, root, False, remove=True)) == (1, 3)
    assert not root.exists()


def test_checking_changes_nothing(backend: Any, tmp_path: Path) -> None:
    """A check counts and changes nothing."""
    root = tree(tmp_path, ["a/", "a/x.tmp", "b.tmp"])
    assert counts(_run(backend, root, True, remove=False)) == (2, 2)
    assert (root / "a" / "x.tmp").exists()


def test_deep_refusal(backend: Any, tmp_path: Path) -> None:
    """The first offender is reported depth first in byte order; nothing is removed."""
    root = tree(tmp_path, ["a/", "a/z.py", "a/y.tmp", "b.py", ".DS_Store"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.path == os.path.join(str(root), "a", "z.py")
    assert (root / ".DS_Store").exists()


def test_bad_targets(backend: Any, tmp_path: Path) -> None:
    """Files, missing paths and paths through files are refused."""
    root = tree(tmp_path, ["file.tmp"])
    with pytest.raises(NotADirectoryError):
        _run(backend, root / "file.tmp", False, remove=True)
    for path in [root / "missing", root / "missing" / "deeper", root / "file.tmp" / "deeper"]:
        with pytest.raises(PathNotFoundError):
            _run(backend, path, False, remove=True)


def test_dot_dot_paths_are_resolved(backend: Any, tmp_path: Path) -> None:
    """A path ending in .. removes the directory it names."""
    root = tree(tmp_path, ["x/", "x/a.tmp"])
    assert counts(_run(backend, str(root / "x" / ".."), True, remove=True)) == (2, 1)
    assert not root.exists()


def test_deep_trees(backend: Any, tmp_path: Path) -> None:
    """A deep tree is removed level by level."""
    root = tree(tmp_path, [])
    path = root
    for _ in range(64):
        path = path / "d"
        path.mkdir()
        (path / "x.tmp").write_bytes(b"")
    assert counts(_run(backend, root, True, remove=True)) == (65, 64)


def test_vanishing_entries_are_skipped(backend: Any, tmp_path: Path) -> None:
    """Entries that vanish between listing and examination are skipped."""
    root = tree(tmp_path, ["a.tmp", "gone.tmp", "sub/"])

    def hook(op: str, name: str) -> OSError | None:
        """Remove gone.tmp and sub just before this process looks at them."""
        if op == "stat_at" and name == "gone.tmp" and (root / "gone.tmp").exists():
            (root / "gone.tmp").unlink()
        if op == "open_dir_at" and name == "sub" and (root / "sub").exists():
            (root / "sub").rmdir()
        return None

    assert counts(_run(Faulty(backend, hook), root, True, remove=True)) == (1, 1)


def test_removals_by_others_are_tolerated(backend: Any, tmp_path: Path) -> None:
    """Files and directories removed by someone else are skipped and not counted."""
    root = tree(tmp_path, ["a.tmp", "b.tmp"])

    def hook(op: str, name: str) -> OSError | None:
        """Remove b.tmp, then the target, just before this process does."""
        if op == "unlink" and name == "b.tmp":
            (root / "b.tmp").unlink(missing_ok=True)
        if op == "rmdir" and name == "t" and root.exists():
            root.rmdir()
        return None

    assert counts(_run(Faulty(backend, hook), root, False, remove=True)) == (0, 1)


def test_newcomers(backend: Any, tmp_path: Path) -> None:
    """Junk that appears is removed after a relisting; anything else stops the removal."""
    (tmp_path / "1").mkdir()
    root = tree(tmp_path / "1", ["a.tmp"])
    staged: list[bool] = []

    def junk(op: str, name: str) -> OSError | None:
        """Write a .DS_Store just before the first attempt to remove the target."""
        if op == "rmdir" and name == "t" and not staged:
            staged.append(True)
            (root / ".DS_Store").write_bytes(b"")
        return None

    assert counts(_run(Faulty(backend, junk), root, False, remove=True)) == (1, 2)

    (tmp_path / "2").mkdir()
    root2 = tree(tmp_path / "2", ["a.tmp"])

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

    (tmp_path / "3").mkdir()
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
    root = tree(tmp_path, ["a.tmp"])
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

    (tmp_path / "2").mkdir()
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
        ("stat_at", "a.tmp", 1, "a.tmp"),
        ("open_dir_at", "sub", 1, "sub"),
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
    root = tree(tmp_path, ["a.tmp", "sub/", "sub/b.tmp"])
    with pytest.raises(JunkCleanerIOError) as caught:
        _run(inject(backend, op, name, nth, denied()), root, True, remove=True)
    assert caught.value.errno == errno.EACCES
    expected_path = {"": str(root), "..": str(root.parent)}.get(expected, str(root / expected))
    assert caught.value.filename == expected_path
    assert (root / "sub" / "b.tmp").exists()


@pytest.mark.parametrize(
    ("op", "name", "nth"),
    [
        # The parent cannot be opened or read; the target cannot be read or opened
        # (the second open is phase 2's, after the whole tree was checked); the
        # reopened target cannot be read. All before anything is removed.
        ("open_dir", "", 1),
        ("stat_dir", "", 1),
        ("stat_at", "t", 1),
        ("open_dir_at", "t", 1),
        ("open_dir_at", "t", 2),
        ("stat_dir", "", 2),
    ],
)
def test_target_failures(backend: Any, tmp_path: Path, op: str, name: str, nth: int) -> None:
    """Failures on the parent, the target and its reopening are I/O errors."""
    root = tree(tmp_path, ["a.tmp"])
    with pytest.raises(JunkCleanerIOError):
        _run(inject(backend, op, name, nth, denied()), root, False, remove=True)
    assert (root / "a.tmp").exists()


def test_target_vanishing_between_phases(backend: Any, tmp_path: Path) -> None:
    """A target gone when phase 2 reopens it is not found."""
    root = tree(tmp_path, ["a.tmp"])
    with pytest.raises(PathNotFoundError):
        _run(
            inject(backend, "open_dir_at", "t", 2, FileNotFoundError(errno.ENOENT, "gone")),
            root,
            False,
            remove=True,
        )


def test_removal_phase_failures(backend: Any, tmp_path: Path) -> None:
    """Phase 2 failures are plain before anything is removed and incomplete after."""
    root = tree(tmp_path, ["a.tmp", "b.tmp"])
    with pytest.raises(JunkCleanerIOError):
        _run(inject(backend, "unlink", "a.tmp", 1, denied()), root, False, remove=True)
    for index, (op, name, nth) in enumerate(
        [("unlink", "b.tmp", 1), ("rmdir", "t", 1), ("stat_at", "b.tmp", 2)]
    ):
        (tmp_path / str(index)).mkdir()
        fresh = tree(tmp_path / str(index), ["a.tmp", "b.tmp"])
        with pytest.raises(IncompleteRemovalError) as caught:
            _run(inject(backend, op, name, nth, denied()), fresh, False, remove=True)
        assert caught.value.removed.files_removed >= 1
    for index, (op, name, nth) in enumerate([("open_dir_at", "sub", 2), ("list", "", 4)]):
        (tmp_path / f"s{index}").mkdir()
        fresh = tree(tmp_path / f"s{index}", ["a.tmp", "sub/", "sub/b.tmp"])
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
    (tmp_path / "m").mkdir()
    root = tree(tmp_path / "m", ["sub/"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(
            alter(backend, "stat_at", "sub", lambda meta: dataclasses.replace(meta, device=-1)),
            root,
            True,
            remove=True,
        )
    assert caught.value.reason is NonJunkReason.MOUNT_POINT

    (tmp_path / "r").mkdir()
    root = tree(tmp_path / "r", [])
    with pytest.raises(JunkCleanerIOError) as busy:
        _run(
            alter(backend, "stat_at", "t", lambda meta: dataclasses.replace(meta, device=-1)),
            root,
            True,
            remove=True,
        )
    assert busy.value.errno == errno.EBUSY

    (tmp_path / "o").mkdir()
    root = tree(tmp_path / "o", ["odd.tmp"])
    with pytest.raises(ContainsNonJunkError) as odd:
        _run(
            alter(
                backend,
                "stat_at",
                "odd.tmp",
                lambda meta: dataclasses.replace(meta, kind=FileKind.OTHER),
            ),
            root,
            True,
            remove=True,
        )
    assert odd.value.reason is NonJunkReason.NOT_REGULAR
    assert odd.value.kind is FileKind.OTHER

    for index, (name, spec) in enumerate([("a.tmp", ["a.tmp"]), ("sub", ["sub/"]), ("t", [])]):
        (tmp_path / f"f{index}").mkdir()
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
        (tmp_path / "s").mkdir()
        root = tree(tmp_path / "s", ["a.tmp"])

        def sticky(op: str, name: str, meta: Meta) -> Meta:
            """Stage a sticky target owned by one stranger, and a.tmp owned by another."""
            if op == "stat_at" and name == "a.tmp":
                return dataclasses.replace(meta, owner=2**31 - 2)
            if op == "stat_at" and name == "t":
                return dataclasses.replace(meta, owner=2**31 - 3, sticky=True)
            return meta

        with pytest.raises(JunkCleanerIOError) as refused:
            _run(Faulty(backend, meta_hook=sticky), root, False, remove=False)
        assert "sticky" in str(refused.value)


def test_files_are_not_opened_as_directories(backend: Any, tmp_path: Path) -> None:
    """Opening a file as a directory fails, by path and by name."""
    root = tree(tmp_path, ["file.tmp"])
    directory = backend.open_dir(str(root))
    try:
        with pytest.raises(builtins.NotADirectoryError):
            backend.open_dir_at(directory, "file.tmp")
        with pytest.raises(builtins.NotADirectoryError):
            backend.open_dir(str(root / "file.tmp"))
    finally:
        backend.close(directory)


@pytest.mark.skipif(not POSIX, reason="needs POSIX links, pipes and sockets")
def test_links_pipes_and_sockets(backend: Any, tmp_path: Path) -> None:
    """Links, pipes and sockets block removals; a link is never a target."""
    root = tree(tmp_path, ["real/", "link.tmp -> real"])
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.kind is FileKind.SYMLINK
    (tmp_path / "l").mkdir()
    linked = tree(tmp_path / "l", ["real/", "alias -> real"])
    with pytest.raises(NotADirectoryError) as not_directory:
        _run(backend, linked / "alias", True, remove=True)
    assert not_directory.value.kind is FileKind.SYMLINK
    assert (linked / "real").exists()
    (tmp_path / "p").mkdir()
    piped = tree(tmp_path / "p", [])
    os.mkfifo(piped / "p.tmp")
    with pytest.raises(ContainsNonJunkError) as fifo:
        _run(backend, piped, False, remove=True)
    assert fifo.value.kind is FileKind.FIFO
    (tmp_path / "k").mkdir()
    socketed = tree(tmp_path / "k", [])
    previous = Path.cwd()
    os.chdir(socketed)
    try:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind("s.tmp")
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
    not POSIX or os.geteuid() == 0 or not _remove_empty._USE_FD,
    reason="needs an ordinary POSIX user",
)
def test_unwritable_subdirectories(tmp_path: Path) -> None:
    """The descriptor backend refuses up front; the path backend stops part-way."""
    root = tree(tmp_path, ["a.tmp", "sub/", "sub/b.tmp"])
    # sub becomes read-only. The descriptor backend asks the kernel beforehand
    # (faccessat) and refuses up front; the path backend cannot ask, so it removes
    # a.tmp first and then stops, which is why its result is Incomplete.
    (root / "sub").chmod(0o555)
    try:
        with pytest.raises(JunkCleanerIOError) as fd:
            _run(FdBackend(), root, True, remove=True)
        with pytest.raises(IncompleteRemovalError):
            _run(PathBackend(), root, True, remove=True)
    finally:
        (root / "sub").chmod(0o755)
    assert fd.value.filename == str(root / "sub")
    assert (root / "sub" / "b.tmp").exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="chflags is a macOS command")
def test_immutable_files_are_predicted(backend: Any, tmp_path: Path) -> None:
    """A file locked with chflags is predicted to be refused; nothing is removed."""
    root = tree(tmp_path, ["a.tmp", "b.tmp"])
    # chflags uchg makes b.tmp immutable; both backends read st_flags on macOS
    # and refuse before removing a.tmp. The flag is cleared in "finally".
    subprocess.run(["chflags", "uchg", str(root / "b.tmp")], check=True)  # noqa: S603, S607
    try:
        with pytest.raises(JunkCleanerIOError):
            _run(backend, root, False, remove=True)
    finally:
        subprocess.run(["chflags", "nouchg", str(root / "b.tmp")], check=True)  # noqa: S603, S607
    assert (root / "a.tmp").exists()


@pytest.mark.skipif(not Path("/dev/fd").is_dir(), reason="needs /dev/fd to count descriptors")
def test_no_descriptor_leaks(tmp_path: Path) -> None:
    """Every path through the descriptor backend closes what it opened."""
    # Count this process's open descriptors, run removals that fail at every
    # stage (refused, failing in phase 1, stopping in phase 2) and one that
    # succeeds, twenty times over, and count again: any leak would show.
    before = len(os.listdir("/dev/fd"))
    for index in range(20):
        base = tmp_path / str(index)
        base.mkdir()
        root = tree(base, ["a.tmp", "sub/", "sub/b.tmp", "sub/deeper/", "sub/deeper/c.py"])
        with pytest.raises(JunkCleanerError):
            remove_empty_dir(root, recursive=True)
        with pytest.raises(JunkCleanerError):
            _run(inject(FdBackend(), "list", "", 3, denied()), root, True, remove=True)
        (root / "sub" / "deeper" / "c.py").unlink()
        with pytest.raises(IncompleteRemovalError):
            _run(inject(FdBackend(), "unlink", "b.tmp", 1, denied()), root, True, remove=True)
        remove_empty_dir(root, recursive=True)
    assert len(os.listdir("/dev/fd")) == before


# --- Unit tests of the pieces -----------------------------------------------------


def test_meta_on_each_platform() -> None:
    """Metadata conversion follows the platform, as the Rust backends do."""
    status = os.stat_result((stat.S_IFREG | stat.S_ISVTX, 7, 3, 1, 501, 20, 0, 0, 0, 0))
    darwin = _meta_of(status, "darwin")
    assert (darwin.device, darwin.owner, darwin.sticky, darwin.immutable) == (3, 501, True, False)
    linux = _meta_of(status, "linux")
    assert (linux.device, linux.owner, linux.immutable) == (3, 501, False)

    class Flagged:
        """A stand-in stat result carrying macOS flags and Windows attributes."""

        st_mode = stat.S_IFREG
        st_dev = 1
        st_uid = 501
        st_flags = stat.UF_IMMUTABLE
        st_file_attributes = stat.FILE_ATTRIBUTE_READONLY

    assert _meta_of(Flagged(), "darwin").immutable  # type: ignore[arg-type]
    windows = _meta_of(Flagged(), "win32")  # type: ignore[arg-type]
    assert (windows.device, windows.owner, windows.sticky, windows.immutable) == (
        None,
        None,
        False,
        True,
    )

    class ReadOnlyDirectory(Flagged):
        """The same stand-in, for a directory."""

        st_mode = stat.S_IFDIR

    assert not _meta_of(ReadOnlyDirectory(), "win32").immutable  # type: ignore[arg-type]


def meta(owner: int) -> Meta:
    """A plain entry owned by ``owner``."""
    return Meta(FileKind.REGULAR_FILE, 1, owner, sticky=False, immutable=False)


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


def test_resolution_errors(tmp_path: Path) -> None:
    """Empty paths do not exist, the root is refused, and .. is made canonical."""
    with pytest.raises(PathNotFoundError):
        _resolve("")
    with pytest.raises(JunkCleanerIOError) as root:
        _resolve(os.path.abspath(os.sep))
    assert root.value.errno == errno.EINVAL
    (tmp_path / "x" / "y").mkdir(parents=True)
    parent, name = _resolve(str(tmp_path / "x" / "y" / ".."))
    assert os.path.join(parent, name) == os.path.realpath(tmp_path / "x")
    with pytest.raises(PathNotFoundError):
        _resolve(str(tmp_path / "missing" / ".."))
    with pytest.raises(JunkCleanerIOError):
        _resolve(str(tmp_path / "a\0b" / ".."))
    with pytest.raises(JunkCleanerIOError):
        remove_empty_dir(str(tmp_path / "a\0b"))


def test_exceptions_carry_their_details(tmp_path: Path) -> None:
    """The exceptions of a removal carry paths, reasons and counts."""
    error = ContainsNonJunkError("t/a.py", NonJunkReason.UNLISTED)
    assert (error.entry_name, error.path) == ("a.py", "t/a.py")
    assert str(error) == "found non-junk entry 't/a.py': its name matches no junk rule"
    messages = {
        NonJunkReason.SUBDIRECTORY: "it is a subdirectory, and the removal is not recursive",
        NonJunkReason.MOUNT_POINT: (
            "it is the mount point of another file system, which is never crossed"
        ),
    }
    for reason, text in messages.items():
        assert str(ContainsNonJunkError("p", reason)).endswith(text)
    symlink = ContainsNonJunkError("p", NonJunkReason.NOT_REGULAR, kind=FileKind.SYMLINK)
    assert str(symlink).endswith("it is a symbolic link, and only regular files are junk")
    rule = _is_junk._classify_bytes(b"x.tmp").rule
    assert rule is not None
    noteless = dataclasses.replace(rule, safe=False, note=None)
    unsafe = ContainsNonJunkError("p", NonJunkReason.UNSAFE, rule=noteless)
    assert str(unsafe).endswith('extension "tmp" lists it as temp, but not as safe to delete')
    stopped = IncompleteRemovalError(RemoveOutcome(1, 2))
    assert str(stopped) == "removal stopped after removing 1 directory, 2 files"
    not_directory = NotADirectoryError(str(tmp_path), FileKind.SYMLINK)
    assert not_directory.errno == errno.ENOTDIR
    assert isinstance(not_directory, OSError)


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
    staged = alter(backend, "stat_at", wanted, lambda meta: dataclasses.replace(meta, device=-1))
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(staged, root, True, remove=True)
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
    (tmp_path / "a").mkdir()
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
    root = tree(tmp_path, ["._report.tmp", "report.tmp", "._gone.jpg"])
    assert counts(_run(backend, root, False, remove=True)) == (1, 3)
    (tmp_path / "k").mkdir()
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
    (tmp_path / "n").mkdir()
    named = tree(tmp_path / "n", ["real/", "@eaDir -> real"])
    with pytest.raises(ContainsNonJunkError) as link:
        _run(backend, named, True, remove=True)
    assert link.value.kind is FileKind.SYMLINK
