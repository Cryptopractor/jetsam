# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the fixes of the second hostile review of 0.4.0 in the removal and
# the cleaning: companions grouped by what their names are, the companion of
# a file or a folder on the list of reboot operations kept inside a junk
# folder too (L1), the companion of a listed folder kept, and the deletion of
# a companion bound to its times only where its content released it.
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

"""Tests of the fixes of the second hostile review of 0.4.0, as the Rust crate's tests of them."""

from __future__ import annotations

import dataclasses
import errno
import os
import time
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    ContainsNonJunkError,
    IncompleteCleanError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    Verdict,
    _is_junk,
    _remove_empty,
)
from junk_cleaner._backend import Meta
from junk_cleaner._clean_dir import _clean
from junk_cleaner._data import Platform
from junk_cleaner._remove_empty import _run
from test_hostile_review import listed, reboot_list
from test_is_junk import appledouble_file, settled
from test_remove_empty import BACKENDS, Faulty, tree, unidentified

#: Nanoseconds in an hour.
HOUR = 3_600 * 10**9


def later() -> int:
    """Eleven minutes from now: the quiet period of a file made just before has passed."""
    return time.time_ns() + 660 * 10**9


def recording(backend: Any) -> tuple[Faulty, list[tuple[str, str]]]:
    """``backend``, recording every unlink and every examination (``stat_at``), in order."""
    operations: list[tuple[str, str]] = []

    def record(op: str, name: str) -> None:
        """Record the operation, if it is one of those recorded."""
        if op in {"unlink", "stat_at"}:
            operations.append((op, name))

    return Faulty(backend, record), operations


def names_of(operations: list[tuple[str, str]], wanted: str) -> list[str]:
    """The names that a recording saw for the operation ``wanted``, in order."""
    return [name for op, name in operations if op == wanted]


#: The reviewer's tree (traced with a spy on ``unlinkat``): companions whose own
#: names an unsafe rule classifies (``._a.TMP``, ``._x.tmp``), and one that is
#: plainly a companion (``._Thumbs.db``), with their files.
TRACED = ["._a.TMP", "._x.tmp", "Thumbs.db", "a.TMP", "x.tmp", "._Thumbs.db"]
#: The order in which they must go: the ordinary entries, then the companions,
#: each in bytewise order. Before the fix the cleaning went ``._a.TMP ._x.tmp
#: Thumbs.db a.TMP x.tmp ._Thumbs.db``.
TRACED_ORDER = ["Thumbs.db", "a.TMP", "x.tmp", "._Thumbs.db", "._a.TMP", "._x.tmp"]
#: The same, with backups that the unsafe option lets go, which no age binds.
BACKUPS = ["._a.BAK", "._x.bak", "Thumbs.db", "a.BAK", "x.bak", "._Thumbs.db"]
#: The order in which the backups and their companions must go.
BACKUPS_ORDER = ["Thumbs.db", "a.BAK", "x.bak", "._Thumbs.db", "._a.BAK", "._x.bak"]


def deletes_by_age(backend: Any) -> bool:
    """Whether ``backend`` deletes a file judged by its age.

    See :func:`test_remove_empty.deletes_bound`.
    """
    if backend.pins_folders():
        return True
    status = backend.stat_path(os.path.dirname(os.path.abspath(__file__)))
    return status.device is not None and status.inode is not None


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "other"])
def test_companions_go_after_what_they_accompany(
    backend: Any, host: Platform | None, tmp_path: Path
) -> None:
    """Every companion goes after what it accompanies, whatever its own name's rules say of it.

    By the removal and the cleaning (the second hostile review of 0.4.0:
    grouped by their verdicts, ``._x.tmp`` and ``._a.TMP`` were ordinary
    entries, removed before their files); the reviewer's own tree where the
    backend binds the deletion of an old ``.tmp``. As the Rust crate's test.
    """
    cases: list[tuple[list[str], list[str], bool, int]] = [
        (BACKUPS, BACKUPS_ORDER, True, later()),
    ]
    if deletes_by_age(backend):
        cases.append((TRACED, TRACED_ORDER, False, time.time_ns() + 721 * HOUR))
    for index, (names, order, unsafe, now) in enumerate(cases):
        root = tree(tmp_path / f"r{index}", names)
        recorder, operations = recording(backend)
        removed = _run(recorder, root, False, remove=True, unsafe=unsafe, host=host, now=now)
        assert (removed.directories_removed, removed.files_removed) == (1, 6)
        assert names_of(operations, "unlink") == order
        root = tree(tmp_path / f"c{index}", names)
        recorder, operations = recording(backend)
        cleaned = _clean(
            recorder, root, recursive=False, unsafe=unsafe, remove=True, host=host, now=now
        )
        assert cleaned.removed == tuple(str(root / name) for name in order)
        assert names_of(operations, "unlink") == order


def test_names_are_grouped_by_what_they_are() -> None:
    """A companion whatever its own rules say of it, on every platform; a describer by its rule."""
    group, kinds = _remove_empty._group, _remove_empty._Group
    for host in (Platform.MACOS, None):
        for name in (
            "._x",
            "._x.tmp",
            "._a.TMP",
            "._a.bak",
            "._Thumbs.db",
            "._notes.md.swn",
            "._sync_abc.db",
        ):
            assert group(name, host) is kinds.COMPANION, name
        for name in ("x.tmp", "a.bak", "._", "._.", "notes", "Thumbs.db"):
            assert group(name, host) is kinds.ORDINARY, name
        assert group("@eaDir", host) is kinds.DESCRIBER
    assert group(".DS_Store", Platform.MACOS) is kinds.DESCRIBER
    assert group(".DS_Store", None) is kinds.ORDINARY


#: The reviewer's tree for L1 inside a junk folder: a listed ``setup.dll`` and
#: its companion, which holds a real fork, in a ``__pycache__``, with a file
#: that is junk there.
JUNK_FOLDER = ["__pycache__/", "__pycache__/setup.dll", "__pycache__/x.pyc"]
#: A companion holding a real resource fork.
FORK = appledouble_file(b"a real resource fork")


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "other"])
def test_companions_of_listed_files_stay_inside_junk_folders(
    backend: Any, host: Platform | None, tmp_path: Path
) -> None:
    """Inside a junk folder the companion of a listed file stays, by the cleaning and the removal.

    The second hostile review of 0.4.0: the cleaning removed
    ``__pycache__/._setup.dll``. The removal refuses the listed file in both
    phases, and nothing is removed. Where the list names nothing, nothing is
    looked at (one examination of ``setup.dll``, its own; with the list,
    two). As the Rust crate's test.
    """
    root = tree(tmp_path, JUNK_FOLDER)
    companion = root / "__pycache__" / "._setup.dll"
    companion.write_bytes(FORK)
    file = root / "__pycache__" / "setup.dll"
    reboot = reboot_list(file)
    for remove in (False, True):
        cleaned = _clean(
            backend,
            root,
            recursive=True,
            unsafe=False,
            remove=remove,
            host=host,
            now=later(),
            reboot=reboot,
        )
        assert cleaned.removed == (str(root / "__pycache__" / "x.pyc"),)
    assert companion.exists()
    assert file.exists()
    for remove in (False, True):
        with pytest.raises(ContainsNonJunkError) as refused:
            _run(backend, root, True, remove=remove, host=host, now=later(), reboot=reboot)
        assert refused.value.reason is NonJunkReason.PENDING_REBOOT
        assert refused.value.path == str(file)
    assert companion.exists()
    assert file.exists()
    for listing, looks, removed in ((reboot, 2, 0), ([], 1, 2)):
        recorder, operations = recording(backend)
        checked = _clean(
            recorder,
            root,
            recursive=True,
            unsafe=False,
            remove=False,
            host=host,
            now=later(),
            reboot=listing,
        )
        assert checked.files_removed == removed
        assert names_of(operations, "stat_at").count("setup.dll") == looks


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("fails", [False, True], ids=["arrives", "fails"])
def test_listed_files_arriving_in_junk_folders_stop_the_removal(
    backend: Any, fails: bool, tmp_path: Path
) -> None:
    """A listed file arriving after the check, inside a junk folder, stops the removal.

    The removal looks for it just before the companion's unlink, and stops,
    the companion kept; a look that fails stops it too. As the Rust crate's
    test.
    """
    root = tree(tmp_path, ["__pycache__/"])
    companion = root / "__pycache__" / "._setup.dll"
    companion.write_bytes(FORK)
    file = root / "__pycache__" / "setup.dll"
    arrived: list[int] = []

    def arrival(op: str, name: str) -> OSError | None:
        """Let setup.dll arrive (or the look fail) as the removal first looks for it."""
        if op == "stat_at" and name == "setup.dll" and not arrived:
            arrived.append(1)
            if fails:
                return PermissionError(errno.EACCES, "denied")
            file.write_bytes(b"")
        return None

    with pytest.raises(JunkCleanerError) as stopped:
        _run(
            Faulty(backend, arrival),
            root,
            True,
            remove=True,
            host=None,
            now=later(),
            reboot=reboot_list(file),
        )
    if fails:
        assert isinstance(stopped.value, JunkCleanerIOError)
        assert stopped.value.errno == errno.EACCES
        assert stopped.value.filename == str(companion)
    else:
        assert isinstance(stopped.value, ContainsNonJunkError)
        assert stopped.value.reason is NonJunkReason.ACCOMPANIES
        assert stopped.value.path == str(companion)
    assert companion.exists()


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_orphans_in_junk_folders_go_while_something_is_listed(backend: Any, tmp_path: Path) -> None:
    """Inside a junk folder an orphaned companion goes, whatever the list names elsewhere.

    The look for what it accompanies finds nothing, and lets it go, by the
    removal and the cleaning. As the Rust crate's test.
    """
    reboot = reboot_list(tmp_path / "elsewhere.dll")
    root = tree(tmp_path, ["__pycache__/", "__pycache__/._gone.pyc"], name="r")
    removed = _run(backend, root, True, remove=True, host=None, now=later(), reboot=reboot)
    assert (removed.directories_removed, removed.files_removed) == (2, 1)
    root = tree(tmp_path, ["__pycache__/", "__pycache__/._gone.pyc"], name="c")
    cleaned = _clean(
        backend,
        root,
        recursive=True,
        unsafe=False,
        remove=True,
        host=None,
        now=later(),
        reboot=reboot,
    )
    assert cleaned.removed == (str(root / "__pycache__" / "._gone.pyc"),)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_failed_looks_in_junk_folders_keep_companions(backend: Any, tmp_path: Path) -> None:
    """In the cleaning, a look inside a junk folder that fails keeps the companion, reported."""
    root = tree(tmp_path, JUNK_FOLDER)
    companion = root / "__pycache__" / "._setup.dll"
    companion.write_bytes(FORK)

    def failing(op: str, name: str) -> OSError | None:
        """Fail every examination of setup.dll."""
        if op == "stat_at" and name == "setup.dll":
            return PermissionError(errno.EACCES, "denied")
        return None

    with pytest.raises(IncompleteCleanError) as failed:
        _clean(
            Faulty(backend, failing),
            root,
            recursive=True,
            unsafe=False,
            remove=True,
            host=None,
            now=later(),
            reboot=reboot_list(root / "__pycache__" / "setup.dll"),
        )
    assert failed.value.cleaned.removed == (str(root / "__pycache__" / "x.pyc"),)
    assert any(
        isinstance(failure, JunkCleanerIOError) and failure.filename == str(companion)
        for failure in failed.value.failures
    )
    assert companion.exists()


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize(
    ("base", "recursive"), [("", False), ("", True), ("__pycache__/", True)], ids=str
)
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "other"])
def test_companions_of_listed_folders_stay(
    backend: Any, base: str, recursive: bool, host: Platform | None, tmp_path: Path
) -> None:
    """The companion of a folder on the list stays, as the files inside the folder do.

    The second hostile review of 0.4.0: off macOS the cleaning read
    ``._Staged`` and removed it. Beside the folder and inside a junk folder,
    recursive or not. As the Rust crate's test.
    """
    root = tree(tmp_path, ["__pycache__/", f"{base}Staged/", f"{base}Staged/lib.dll"])
    companion = root / f"{base}._Staged"
    companion.write_bytes(appledouble_file(None))
    cleaned = _clean(
        backend,
        root,
        recursive=recursive,
        unsafe=False,
        remove=True,
        host=host,
        now=later(),
        reboot=reboot_list(root / f"{base}Staged"),
    )
    assert cleaned == CleanOutcome()
    assert companion.exists()
    assert (root / f"{base}Staged" / "lib.dll").exists()


def test_companions_of_listed_folders_are_kept_by_classify(tmp_path: Path) -> None:
    """``classify`` keeps the companion of a listed folder; not listed, it goes off macOS."""
    (tmp_path / "Staged").mkdir()
    (tmp_path / "Staged" / "lib.dll").write_bytes(b"")
    (tmp_path / "._Staged").write_bytes(appledouble_file(None))
    pending = listed(tmp_path / "Staged")
    for judge in (settled(), _is_junk._Judge(unsafe=False, host=Platform.MACOS, now=later())):
        verdict = _is_junk._classify(tmp_path / "._Staged", judge, pending)
        assert verdict.verdict is Verdict.COMPANION
        inside = _is_junk._classify(tmp_path / "Staged" / "lib.dll", judge, pending)
        assert inside.verdict is Verdict.PENDING_REBOOT
    assert _is_junk._classify(tmp_path / "._Staged", settled()).is_junk


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_listed_folders_arriving_stop_the_removal(backend: Any, tmp_path: Path) -> None:
    """A listed folder arriving just before its companion's unlink stops the removal, kept."""
    root = tree(tmp_path, [])
    companion = root / "._Staged"
    companion.write_bytes(appledouble_file(None))
    folder = root / "Staged"
    arrived: list[int] = []

    def arrival(op: str, name: str) -> None:
        """Let the folder arrive as the removal first looks for it."""
        if op == "stat_at" and name == "Staged" and not arrived:
            arrived.append(1)
            folder.mkdir()

    with pytest.raises(ContainsNonJunkError) as stopped:
        _run(
            Faulty(backend, arrival),
            root,
            False,
            remove=True,
            host=None,
            now=later(),
            reboot=reboot_list(folder),
        )
    assert stopped.value.reason is NonJunkReason.ACCOMPANIES
    assert stopped.value.path == str(companion)
    assert companion.exists()


def blind(backend: Any) -> Faulty:
    """``backend``, every status it reads without an identity (as the path backend on Windows)."""

    def no_identity(_op: str, _name: str, meta: Meta) -> Meta:
        """The status without its inode."""
        return dataclasses.replace(meta, inode=None)

    return Faulty(backend, meta_hook=no_identity)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("now", [time.time_ns, later], ids=["young", "quiet"])
def test_orphaned_companions_are_judged_by_their_names(
    backend: Any, now: Any, tmp_path: Path
) -> None:
    """A companion whose file is gone is judged by its name alone, and its deletion is not bound.

    The removal deletes it as the cleaning does, on every backend, one that
    reads no identity included (the second hostile review of 0.4.0: off
    macOS the removal bound every companion, and refused, with no identity,
    the orphan that the cleaning deleted). As the Rust crate's test.
    """
    root = tree(tmp_path / "r", [])
    (root / "._gone.txt").write_bytes(FORK)
    removed = _run(blind(backend), root, False, remove=True, host=None, now=now())
    assert (removed.directories_removed, removed.files_removed) == (1, 1)
    root = tree(tmp_path / "c", [])
    (root / "._gone.txt").write_bytes(FORK)
    cleaned = _clean(
        blind(backend), root, recursive=False, unsafe=False, remove=True, host=None, now=now()
    )
    assert cleaned.removed == (str(root / "._gone.txt"),)


@pytest.mark.parametrize(
    "backend",
    [backend for backend in BACKENDS if not backend.pins_folders()],
    ids=lambda backend: type(backend).__name__,
)
def test_companions_read_by_their_content_are_bound(backend: Any, tmp_path: Path) -> None:
    """One that its content releases (beside a file that arrived after the check) is bound.

    Read off macOS, it is kept where no identity can be had, as the Rust
    crate's test.
    """
    root = tree(tmp_path, [])
    companion = root / "._a.txt"
    companion.write_bytes(appledouble_file(None))
    file = root / "a.txt"
    arrived: list[int] = []

    def arrival(op: str, name: str) -> None:
        """Let a.txt arrive as the removal first looks for it."""
        if op == "stat_at" and name == "a.txt" and not arrived:
            arrived.append(1)
            file.write_bytes(b"")

    def no_identity(_op: str, _name: str, meta: Meta) -> Meta:
        """The status without its inode."""
        return dataclasses.replace(meta, inode=None)

    with pytest.raises(JunkCleanerError) as unbound:
        _run(
            Faulty(backend, arrival, no_identity),
            root,
            False,
            remove=True,
            host=None,
            now=later(),
        )
    assert unidentified(unbound.value), unbound.value
    assert companion.exists()
