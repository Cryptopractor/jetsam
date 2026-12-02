# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of clean_dir and check_clean: every rule of section 5 of the design
# note of 0.4.0 against every backend, the failures a cleaning carries on
# past, and the folders it never enters, crosses or removes, mirrored from
# the Rust crate's tests of the cleaning.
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

"""Tests of junk_cleaner._clean_dir, in the style of the Rust crate's ``mod cleaning``."""

from __future__ import annotations

import copy
import dataclasses
import errno
import os
import pickle
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    ContainsNonJunkError,
    FileKind,
    IncompleteCleanError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    NotADirectoryError,
    PathNotFoundError,
    Platform,
    check_clean,
    clean_dir,
)
from junk_cleaner._appledouble import BLANK_FORK
from junk_cleaner._backend import MOVED_CLEANING, Meta
from junk_cleaner._clean_dir import (
    _ROOT_CLEANED,
    _clean,
    _clean_root,
    _is_system_root,
    _root_key,
    _system_root_paths,
    _system_roots,
    _SystemRoot,
)
from junk_cleaner._is_junk import _Judge
from junk_cleaner._pending import _NO_PENDING
from junk_cleaner._remove_empty import PathBackend
from junk_cleaner._system_folders import Protected
from test_is_junk import appledouble_file, case_insensitive, nt_listed
from test_remove_empty import (
    BACKENDS,
    DAY,
    ELSEWHERE,
    SWEPT,
    UNPINNED,
    Faulty,
    Ledger,
    Predicting,
    Scenario,
    deletes_bound,
    denied,
    inject,
    link_directory,
    on_another_device,
    reports_inodes,
    respelled,
    sweep_interrupts,
    tree,
    unidentified,
)

POSIX = os.name == "posix"


def settled() -> int:
    """Eleven minutes from now, in nanoseconds since the Unix epoch.

    Every file made just before has then passed the quiet period of a
    ``._NAME`` read for its content (ten minutes: the owner's decision on
    finding A2 of the hostile review of 0.4.0), so that the reading decides.
    """
    return time.time_ns() + 660 * 10**9


#: The words of the refusal of a folder replaced between its status and its opening.
REPLACED = "it was replaced while it was being examined"


@pytest.fixture(params=BACKENDS, ids=lambda backend: type(backend).__name__)
def backend(request: pytest.FixtureRequest) -> Any:
    """Each backend in turn, each as it is and claiming the other way of keeping folders."""
    return request.param


@pytest.fixture(params=UNPINNED, ids=lambda backend: type(backend).__name__)
def unpinned(request: pytest.FixtureRequest) -> Any:
    """Each backend in turn that does not pin its folders, as it is."""
    return request.param


def clean(
    backend: Any,
    root: Path,
    *,
    remove: bool = True,
    recursive: bool = False,
    unsafe: bool = False,
    host: Platform | None = Platform.MACOS,
    now: int | None = None,
) -> CleanOutcome:
    """Clean (or check) the tree at ``root`` through ``backend``, judged as on macOS by default.

    The package's own ``_clean``, with the platform given rather than read,
    as the Rust crate's tests give it with ``mac(...)``; a test of another
    platform's judgement gives ``host=None``.
    """
    return _clean(
        backend, root, recursive=recursive, unsafe=unsafe, remove=remove, host=host, now=now
    )


def incomplete(backend: Any, root: Path, **options: Any) -> IncompleteCleanError:
    """The failure of a cleaning (or a check) of ``root`` that must meet failures."""
    with pytest.raises(IncompleteCleanError) as caught:
        clean(backend, root, **options)
    return caught.value


def files(root: Path, outcome: CleanOutcome) -> list[str]:
    """The files of an outcome, relative to ``root``, with "/" between the components, sorted."""
    return sorted(Path(path).relative_to(root).as_posix() for path in outcome.removed)


def left(root: Path) -> list[str]:
    """Everything left in the tree at ``root``, relative, folders ending in "/", sorted."""
    names: list[str] = []
    for folder, directories, entries in os.walk(root):
        base = Path(folder).relative_to(root)
        names.extend(f"{(base / name).as_posix()}/" for name in directories)
        names.extend((base / name).as_posix() for name in entries)
    return sorted(names)


def failed(root: Path, failure: JunkCleanerError) -> tuple[str, int | None]:
    """The path of a failure, relative to ``root``, and its error number."""
    assert isinstance(failure, JunkCleanerIOError), failure
    return Path(str(failure.filename)).relative_to(root).as_posix(), failure.errno


def later(hours: int) -> int:
    """The clock, ``hours`` hours from now, in nanoseconds: every file made before is that old."""
    return time.time_ns() + hours * 3_600 * 1_000_000_000


class NotPinning(Faulty):
    """A backend that claims not to pin its folders, so that the walk looks at the chain.

    As the Rust crate's ``Claiming::<_, false>``: whatever the backend
    wrapped, the walk then looks at the parent of the target and every
    folder before each deletion.
    """

    def pins_folders(self) -> bool:
        """Claim not to pin."""
        return False


# --- What is entered, removed and kept ---------------------------------------------------

#: A tree of every kind of entry a cleaning meets, judged as on macOS.
SPEC = [
    "a.temp",
    "keep.txt",
    "report.bak",
    "sub/",
    "sub/b.temp",
    "sub/notes.md",
    "__pycache__/",
    "__pycache__/x.cpython-312.pyc",
    "__pycache__/deep/",
    "__pycache__/deep/y.pyc",
    "__pycache__/.Trashes/",
    "__pycache__/.Trashes/z.txt",
    ".Trashes/",
    ".Trashes/c.temp",
    ".trash/",
    ".trash/d.temp",
    ".Trash-1001/",
    ".Trash-1001/e.temp",
]


def test_cleanings_remove_junk_files_and_no_folder(backend: Any, tmp_path: Path) -> None:
    """What a cleaning enters, removes and keeps.

    Without ``recursive`` only the target's own junk files go, no folder is
    entered (junk folders included) and nothing else is touched; with it,
    every file of a junk folder goes at any depth (an unsafe-named folder
    inside it included), ordinary folders are cleaned, unsafe folders in any
    spelling or by pattern are never entered, and no folder is ever removed,
    empty ones included; the check reports exactly what the cleaning then
    removes, and removes nothing.
    """
    root = tree(tmp_path, SPEC)
    before = left(root)
    checked = clean(backend, root, remove=False)
    assert files(root, checked) == ["a.temp"]
    assert left(root) == before, "a check removes nothing"
    cleaned = clean(backend, root)
    assert cleaned.removed == checked.removed
    assert not (root / "a.temp").exists()
    assert (root / "sub" / "b.temp").exists()
    expected = [
        "__pycache__/.Trashes/z.txt",
        "__pycache__/deep/y.pyc",
        "__pycache__/x.cpython-312.pyc",
        "sub/b.temp",
    ]
    assert files(root, clean(backend, root, remove=False, recursive=True)) == expected
    assert files(root, clean(backend, root, recursive=True)) == expected
    assert left(root) == [
        ".Trash-1001/",
        ".Trash-1001/e.temp",
        ".Trashes/",
        ".Trashes/c.temp",
        ".trash/",
        ".trash/d.temp",
        "__pycache__/",
        "__pycache__/.Trashes/",
        "__pycache__/deep/",
        "keep.txt",
        "report.bak",
        "sub/",
        "sub/notes.md",
    ]
    # Cleaning a clean tree removes nothing and succeeds.
    assert clean(backend, root, recursive=True) == CleanOutcome()
    assert root.is_dir(), "the target is never removed"


@pytest.mark.parametrize(
    ("unsafe", "hours", "expected"),
    [
        (False, None, []),
        (True, None, ["report.bak"]),
        (False, 721, ["x.tmp"]),
        (
            True,
            49,
            [
                "report.bak",
                "x.tmp",
            ],
        ),
    ],
    ids=["plain", "unsafe", "old", "unsafe-and-old"],
)
def test_cleanings_follow_the_options_and_ages(
    backend: Any, tmp_path: Path, unsafe: bool, hours: int | None, expected: list[str]
) -> None:
    """The unsafe option and the age of .tmp in a cleaning.

    Overridable files go with the option alone; a name that a rule that is
    not overridable also matches never; folders never; a .tmp by its age,
    with and without the option (where the backend can bind its deletion:
    see :func:`test_remove_empty.deletes_bound`).
    """
    root = tree(
        tmp_path,
        ["report.bak", ".#report.bak", ".notes.swp", "x.tmp", ".Trashes/", ".Trashes/y.bak"],
    )
    now = None if hours is None else later(hours)
    if "x.tmp" in expected and not deletes_bound(backend):
        failure = incomplete(backend, root, recursive=True, unsafe=unsafe, now=now)
        assert unidentified(failure), failure
        assert (root / "x.tmp").exists()
        cleaned = failure.cleaned
        expected = [name for name in expected if name != "x.tmp"]
    else:
        cleaned = clean(backend, root, recursive=True, unsafe=unsafe, now=now)
    assert files(root, cleaned) == expected
    assert (root / ".#report.bak").exists()
    assert (root / ".notes.swp").exists()
    assert (root / ".Trashes" / "y.bak").exists(), "folders never"


def test_cleanings_judge_companions_and_describers(backend: Any, tmp_path: Path) -> None:
    """Companions and describers in a cleaning, on macOS and elsewhere.

    A companion goes once its file is gone or junk; a describer only once
    everything else in its folder is gone or junk and the folder holds no
    other subfolder; a describer folder that goes so is emptied and kept,
    one that does not is not entered; off macOS a .DS_Store is plain junk,
    and a ._NAME beside a file that stays goes only if it holds no resource
    fork with content.
    """
    leaf = [".DS_Store", "a.temp", "._a.temp", "._gone", "@eaDir/", "@eaDir/thumb.jpg"]
    root = tree(tmp_path / "a", leaf)
    # The check judges a companion beside a junk file that is still there.
    checked = clean(backend, root, remove=False, recursive=True)
    cleaned = clean(backend, root, recursive=True)
    assert checked.removed == cleaned.removed
    # The .DS_Store stays: its folder holds a subfolder (the describer folder
    # itself), which stays and may be described.
    assert files(root, cleaned) == ["._a.temp", "._gone", "@eaDir/thumb.jpg", "a.temp"]
    assert left(root) == [".DS_Store", "@eaDir/"]
    # Without any subfolder, the .DS_Store goes with the junk.
    root = tree(tmp_path / "b", [".DS_Store", "a.temp", "._a.temp"])
    assert files(root, clean(backend, root, recursive=True)) == [".DS_Store", "._a.temp", "a.temp"]
    # Beside a file that stays: the companion and the describers stay on
    # macOS, and the describer folder is not entered.
    spec = [".DS_Store", "photo.jpg", "._photo.jpg", "@eaDir/", "@eaDir/thumb.jpg"]
    root = tree(tmp_path / "c", spec)
    assert clean(backend, root, recursive=True) == CleanOutcome()
    # Beside a subfolder, which stays and may be described.
    root = tree(tmp_path / "d", [".DS_Store", "a.temp", "sub/"])
    assert files(root, clean(backend, root, recursive=True)) == ["a.temp"]
    assert (root / ".DS_Store").exists()
    # Without recursion a describer folder is never entered.
    root = tree(tmp_path / "e", ["@eaDir/", "@eaDir/thumb.jpg"])
    assert clean(backend, root) == CleanOutcome()
    # Off macOS: the .DS_Store goes beside anything; a ._NAME beside a file
    # that stays goes only if it holds no resource fork.
    root = tree(tmp_path / "f", [".DS_Store", "photo.jpg", "sub/"])
    assert files(root, clean(backend, root, recursive=True, host=None)) == [".DS_Store"]
    for index, (content, goes) in enumerate(
        [
            (appledouble_file(None), True),
            (appledouble_file(BLANK_FORK), True),
            (appledouble_file(b"a real resource fork"), False),
            (b"not AppleDouble at all", False),
        ]
    ):
        root = tree(tmp_path / f"g{index}", ["photo.jpg"])
        (root / "._photo.jpg").write_bytes(content)
        # Within its quiet period it stays, whatever it holds.
        assert clean(backend, root, remove=False, recursive=True, host=None) == CleanOutcome()
        checked = clean(backend, root, remove=False, recursive=True, host=None, now=settled())
        assert len(checked.removed) == int(goes), content
        # A backend that cannot bind the deletion keeps it (see
        # test_remove_empty.deletes_bound).
        if goes and not deletes_bound(backend):
            failure = incomplete(backend, root, recursive=True, host=None, now=settled())
            assert unidentified(failure), failure
            assert (root / "._photo.jpg").exists()
            continue
        cleaned = clean(backend, root, recursive=True, host=None, now=settled())
        assert checked.removed == cleaned.removed
        assert len(files(root, cleaned)) == int(goes), content
        assert (root / "._photo.jpg").exists() is not goes
        if goes:
            # On macOS it is never read: it stays beside its file.
            (root / "._photo.jpg").write_bytes(content)
            assert clean(backend, root, recursive=True) == CleanOutcome()


def test_companions_changed_since_their_status_are_kept(backend: Any, tmp_path: Path) -> None:
    """A ._NAME whose times differ from its status when it is read is kept: nothing is certain.

    As the Rust crate's ``rechecks``, staged through the status the walk
    reads (its newest time moved to the epoch).
    """
    root = tree(tmp_path, ["photo.jpg"])
    (root / "._photo.jpg").write_bytes(appledouble_file(None))

    def changed(op: str, name: str, meta: Meta) -> Meta:
        """Give the companion's status another newest time."""
        if op == "stat_at" and name == "._photo.jpg":
            return dataclasses.replace(meta, newest=0)
        return meta

    staged = Faulty(backend, meta_hook=changed)
    assert clean(staged, root, recursive=True, host=None) == CleanOutcome()
    assert (root / "._photo.jpg").exists()


# --- Failures ---------------------------------------------------------------------------


def test_cleanings_carry_on_past_failures(backend: Any, tmp_path: Path) -> None:
    """A cleaning carries on past every failure, and lists each with its path and cause.

    A file that cannot be removed, a folder that cannot be opened, a status
    that cannot be read, a folder replaced between its examination and its
    opening; the check predicts what it can; a describer whose folder cannot
    be listed stays.
    """
    spec = ["a.temp", "b.temp", "c.temp", "sub/", "sub/d.temp", "odd/", "odd/e.temp"]
    root = tree(tmp_path / "a", spec)

    def hook(op: str, name: str) -> OSError | None:
        """Refuse the unlink of b.temp, the opening of sub and the status of c.temp."""
        if (op, name) in {("unlink", "b.temp"), ("open_dir_at", "sub"), ("stat_at", "c.temp")}:
            return denied()
        return None

    failure = incomplete(Faulty(backend, hook), root, recursive=True)
    assert files(root, failure.cleaned) == ["a.temp", "odd/e.temp"]
    assert [failed(root, each) for each in failure.failures] == [
        ("b.temp", errno.EACCES),
        ("c.temp", errno.EACCES),
        ("sub", errno.EACCES),
    ]
    assert str(failure) == "cleaning met 3 failures"
    assert (root / "b.temp").exists()
    assert (root / "sub" / "d.temp").exists()
    # The check predicts the flags (staged through the metadata hook).
    root = tree(tmp_path / "b", ["a.temp", "b.temp"])

    def flagged(op: str, name: str, meta: Meta) -> Meta:
        """Mark b.temp immutable."""
        if op == "stat_at" and name == "b.temp":
            return dataclasses.replace(meta, immutable=True)
        return meta

    failure = incomplete(Faulty(backend, meta_hook=flagged), root, remove=False, recursive=True)
    assert files(root, failure.cleaned) == ["a.temp"]
    assert len(failure.failures) == 1
    only = failure.failures[0]
    assert isinstance(only, JunkCleanerIOError)
    assert only.strerror == "it is marked read-only, immutable or append-only"
    assert only.filename == str(root / "b.temp")
    assert str(failure) == "cleaning met 1 failure"
    assert (root / "a.temp").exists(), "a check removes nothing"
    # A folder replaced between its examination and its opening.
    root = tree(tmp_path / "c", ["sub/", "sub/a.temp"])

    def replaced(op: str, name: str, meta: Meta) -> Meta:
        """Give sub another identity as it is examined."""
        if op == "stat_at" and name == "sub" and meta.inode is not None:
            return dataclasses.replace(meta, inode=meta.inode + 1)
        return meta

    if reports_inodes(backend, root):
        failure = incomplete(Faulty(backend, meta_hook=replaced), root, recursive=True)
        first = failure.failures[0]
        assert isinstance(first, JunkCleanerIOError)
        assert (first.strerror, first.errno) == (REPLACED, None)
        assert (root / "sub" / "a.temp").exists()
    # The listing of a describer's folder fails: the describer stays.
    root = tree(tmp_path / "d", [".DS_Store"])
    failure = incomplete(inject(backend, "list", "", 2, denied()), root, recursive=True)
    assert failure.cleaned == CleanOutcome()
    assert [failed(root, each) for each in failure.failures] == [(".DS_Store", errno.EACCES)]
    assert (root / ".DS_Store").exists()


def test_cleanings_never_cross_mount_points(backend: Any, tmp_path: Path) -> None:
    """A subfolder on another device is kept, not entered, without a failure; the target may be one.

    The target examined as the root of another device (only its first
    examination, as the target's own) is cleaned all the same, where a
    removal refuses it.
    """
    root = tree(tmp_path / "a", ["usb/", "usb/a.temp", "b.temp"])
    cleaned = clean(on_another_device(backend, "usb"), root, recursive=True)
    assert files(root, cleaned) == ["b.temp"]
    root = tree(tmp_path / "b", ["a.temp"])
    examined: list[int] = []

    def mounted(op: str, name: str, meta: Meta) -> Meta:
        """Move the target's first status to another device."""
        if op == "stat_at" and name == "t" and not examined:
            examined.append(1)
            return dataclasses.replace(meta, device=ELSEWHERE)
        return meta

    if reports_inodes(backend, root):
        cleaned = clean(Faulty(backend, meta_hook=mounted), root, recursive=True)
        assert files(root, cleaned) == ["a.temp"]


def test_cleanings_refuse_their_targets_as_removals_do(backend: Any, tmp_path: Path) -> None:
    """The target is refused as a removal refuses it, and must open and be listed.

    An unsafe folder by its name in any ASCII spelling or by a pattern, a
    folder inside one, a path that does not exist or is not a directory;
    the root of a file system cannot be named; a target that cannot be
    opened, examined or listed is an error of its own, and nothing is
    removed; a junk folder named as the target is judged entry by entry.
    """
    root = tree(tmp_path / "a", [".Trashes/", ".Trashes/a.temp", "plain.temp", ".Trash-1001/"])
    for name, key in [(".Trashes", ".Trashes"), (".Trash-1001", ".Trash-*")]:
        with pytest.raises(ContainsNonJunkError) as unsafe:
            clean(backend, root / name, recursive=True)
        assert unsafe.value.reason is NonJunkReason.UNSAFE
        assert unsafe.value.rule is not None
        assert unsafe.value.rule.key == key
    (root / ".Trashes" / "501").mkdir()
    with pytest.raises(ContainsNonJunkError) as inside:
        clean(backend, root / ".Trashes" / "501", recursive=True)
    assert inside.value.reason is NonJunkReason.INSIDE_UNSAFE
    assert (root / ".Trashes" / "a.temp").exists()
    with pytest.raises(PathNotFoundError):
        clean(backend, root / "missing")
    with pytest.raises(PathNotFoundError):
        clean(backend, root / "missing" / "inner")
    with pytest.raises(NotADirectoryError):
        clean(backend, root / "plain.temp")
    # The root of the system: "/" on Unix; on Windows the root of the system
    # drive, named by SystemDrive. It need not be the drive the tests run from
    # (the pipeline's Windows runner works on D:, whose root may be cleaned),
    # so the current drive's root would test nothing there.
    system_root = Path(os.environ["SYSTEMDRIVE"] + "\\") if sys.platform == "win32" else Path("/")
    with pytest.raises(JunkCleanerIOError) as top:
        clean(backend, system_root, remove=False)
    assert top.value.strerror == _ROOT_CLEANED
    assert (
        _ROOT_CLEANED
        == "the root of the system cannot be cleaned; clean a folder inside it instead"
    )
    # The target itself must open, be examined, and be listed.
    root = tree(tmp_path / "b", ["a.temp"])
    for op, name, nth, error in [
        ("open_dir", "", 1, denied()),
        ("open_dir_at", "t", 1, denied()),
        ("stat_dir", "", 2, denied()),
        ("list", "", 1, denied()),
    ]:
        with pytest.raises(JunkCleanerIOError):
            clean(inject(backend, op, name, nth, error), root, recursive=True)
    gone = FileNotFoundError(errno.ENOENT, "gone")
    with pytest.raises(PathNotFoundError):
        clean(inject(backend, "open_dir_at", "t", 1, gone), root, recursive=True)
    assert (root / "a.temp").exists(), "nothing removed"
    # A junk folder named as the target is judged entry by entry.
    root = tree(tmp_path / "c", ["__pycache__/", "__pycache__/x.pyc", "__pycache__/y.temp"])
    cleaned = clean(backend, root / "__pycache__", recursive=True)
    assert files(root, cleaned) == ["__pycache__/y.temp"]


def test_moved_folders_are_never_cleaned_again(unpinned: Any, tmp_path: Path) -> None:
    """A folder moved out of the tree while the cleaning is inside it is never cleaned again.

    It is reported, and the cleaning goes on beside it. Only a backend that
    does not pin its folders lets a folder move.
    """
    root = tree(tmp_path, ["a/", "a/x.temp", "a/y.temp", "b/", "b/z.temp"])
    away = tmp_path / "away"
    moved: list[int] = []

    def relocating(op: str, name: str) -> OSError | None:
        """Move the folder away as its second file is examined."""
        if op == "stat_at" and name == "y.temp" and not moved:
            moved.append(1)
            (root / "a").rename(away)
        return None

    failure = incomplete(Faulty(unpinned, relocating), root, recursive=True)
    assert files(root, failure.cleaned) == ["a/x.temp", "b/z.temp"]
    assert len(failure.failures) == 1
    only = failure.failures[0]
    assert isinstance(only, JunkCleanerIOError)
    assert (only.filename, only.strerror) == (str(root / "a"), MOVED_CLEANING)
    assert (away / "y.temp").exists(), "never cleaned where it went"


def test_parents_found_replaced_stop_the_cleaning(backend: Any, tmp_path: Path) -> None:
    """The parent of the target found replaced by its path, before a deletion, stops the cleaning.

    Nothing below it is the cleaning's any more: the cleaning stops there,
    with that one failure, having removed nothing; the folders it holds are
    closed. Staged through what the look reports, as for the removal.
    """

    def lying(op: str, _name: str, meta: Meta) -> Meta:
        """Report the parent, by its path, as a file."""
        if op == "stat_path":
            return dataclasses.replace(meta, kind=FileKind.REGULAR_FILE)
        return meta

    for index, spec in enumerate(
        [["a.temp", "b.temp", "sub/", "sub/c.temp"], ["sub/", "sub/c.temp"]]
    ):
        root = tree(tmp_path / str(index), spec)
        failure = incomplete(NotPinning(backend, meta_hook=lying), root, recursive=True)
        assert failure.cleaned == CleanOutcome()
        assert len(failure.failures) == 1
        only = failure.failures[0]
        assert isinstance(only, JunkCleanerIOError)
        assert (only.filename, only.strerror) == (str(root.parent), MOVED_CLEANING)
        assert (root / "sub" / "c.temp").exists()


def test_cleanings_pass_over_gone_entries_and_give_up_unlookable_folders(
    backend: Any, tmp_path: Path
) -> None:
    """Entries gone meanwhile are passed over; a folder whose look fails is given up.

    An entry gone between its listing and its examination, or between its
    examination and its deletion, is passed over without a failure; where
    the backend does not pin its folders the walk looks at the chain first,
    which is in place, and goes on. A folder whose look fails is given up,
    with the failure, and the cleaning goes on beside it.
    """
    root = tree(tmp_path / "a", ["a.temp", "b.temp", "c.temp", "d.temp"])

    def racing(op: str, name: str) -> OSError | None:
        """Another program removes b.temp as it is examined, and d.temp as it is deleted."""
        if (op, name) in {("stat_at", "b.temp"), ("unlink", "d.temp")}:
            (root / name).unlink(missing_ok=True)
        return None

    assert files(root, clean(Faulty(backend, racing), root)) == ["a.temp", "c.temp"]
    # The look at the chain fails at the subfolder (its second status, the
    # first being its examination): given up, unless the backend pins it and
    # so never looks.
    root = tree(tmp_path / "b", ["sub/", "sub/a.temp", "z.temp"])
    unlookable = inject(backend, "stat_at", "sub", 2, denied())
    if backend.pins_folders():
        cleaned = clean(unlookable, root, recursive=True)
        assert files(root, cleaned) == ["sub/a.temp", "z.temp"]
    else:
        failure = incomplete(unlookable, root, recursive=True)
        assert files(root, failure.cleaned) == ["z.temp"]
        assert [failed(root, each) for each in failure.failures] == [("sub", errno.EACCES)]
        assert (root / "sub" / "a.temp").exists()


def test_cleanings_never_follow_links(backend: Any, tmp_path: Path) -> None:
    """Links and junctions are never followed nor removed, whatever their names."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "c.temp").write_bytes(b"")
    root = tree(tmp_path, ["a.temp"])
    link_directory(root / "folder", outside)
    link_directory(root / "__pycache__", outside)
    if POSIX:
        (root / "b.temp").symlink_to("a.temp")
    cleaned = clean(backend, root, recursive=True)
    assert files(root, cleaned) == ["a.temp"]
    assert os.path.lexists(root / "folder")
    assert (outside / "c.temp").exists()
    if POSIX:
        assert os.path.lexists(root / "b.temp")


def test_checks_of_cleanings_predict_refusals(backend: Any, tmp_path: Path) -> None:
    """The check predicts the refusals that a removal's check predicts.

    A denial of the system, and a folder that cannot be written.
    """
    root = tree(tmp_path, ["a.temp", "b.temp"])
    denying = inject(backend, "deletable", "b.temp", 1, denied())
    failure = incomplete(denying, root, remove=False)
    assert files(root, failure.cleaned) == ["a.temp"]
    assert [failed(root, each)[0] for each in failure.failures] == ["b.temp"]
    read_only = OSError(errno.EROFS, "Read-only file system")

    def unwritable(op: str, _name: str) -> OSError | None:
        """Refuse every question of writing."""
        return read_only if op == "writable" else None

    failure = incomplete(Faulty(backend, unwritable), root, remove=False)
    assert failure.cleaned == CleanOutcome()
    assert [failed(root, each) for each in failure.failures] == [
        ("a.temp", errno.EROFS),
        ("b.temp", errno.EROFS),
    ]
    assert (root / "a.temp").exists()
    assert (root / "b.temp").exists()


def test_cleanings_judge_what_companions_accompany(backend: Any, tmp_path: Path) -> None:
    """Companions of folders, links, companions and describers.

    A folder keeps its companion, a junk folder too, since every folder stays
    in a cleaning (a minor finding of the hostile review of 0.4.0:
    ``.___pycache__`` went beside a ``__pycache__`` that stayed), and so does
    a link; a companion of a companion goes once that one would (the file it
    accompanies gone, or, off macOS, holding no resource fork, its quiet
    period passed); a companion of a describer goes with it; a failure to
    look keeps it, recorded.
    """
    spec = ["__pycache__/", ".___pycache__", "sub/", "._sub", "._x", "._._x"]
    root = tree(tmp_path / "a", spec)
    assert files(root, clean(backend, root)) == ["._._x", "._x"]
    assert (root / ".___pycache__").exists()
    assert (root / "._sub").exists()
    root = tree(tmp_path / "b", ["._link"])
    link_directory(root / "link", tmp_path)
    assert clean(backend, root) == CleanOutcome()
    # Off macOS: the companion of a companion that holds no fork.
    root = tree(tmp_path / "c", ["x", "._._x"])
    (root / "._x").write_bytes(appledouble_file(None))
    assert clean(backend, root, remove=False, host=None) == CleanOutcome()
    if deletes_bound(backend):
        assert files(root, clean(backend, root, host=None, now=settled())) == ["._._x", "._x"]
    else:
        # A backend that cannot bind the deletion of the companion read keeps
        # it (see test_remove_empty.deletes_bound); its own companion, released
        # by it and judged by its name, goes all the same, as it would were the
        # deletion of the first to fail for any other reason.
        failure = incomplete(backend, root, host=None, now=settled())
        assert unidentified(failure), failure
        assert files(root, failure.cleaned) == ["._._x"]
        assert (root / "._x").exists()
    # A describer and its companion: both go, unless anything stays.
    for index, (names, removed) in enumerate(
        [([".DS_Store", "._.DS_Store"], 2), ([".DS_Store", "._.DS_Store", "keep.txt"], 0)]
    ):
        root = tree(tmp_path / f"d{index}", names)
        assert len(clean(backend, root).removed) == removed
    # The file it accompanies cannot be examined (its second status, the
    # first being its own examination): kept, recorded.
    root = tree(tmp_path / "e", ["photo.jpg", "._photo.jpg"])
    failure = incomplete(inject(backend, "stat_at", "photo.jpg", 2, denied()), root)
    assert failure.cleaned == CleanOutcome()
    assert [failed(root, each) for each in failure.failures] == [("._photo.jpg", errno.EACCES)]


def test_cleanings_judge_companions_by_stored_names(backend: Any, tmp_path: Path) -> None:
    """What a companion accompanies is judged by the name its folder stores (finding WALK-6).

    A look that finds it under the companion's own spelling while the
    folder stores it under another (as a volume that ignores case finds
    ``Thumbs.db`` stored as ``THUMBS.DB``) keeps the companion, though the
    name looked for is a junk file's, which would let it go. Staged through
    the listing on every volume, so that this does not depend on how the
    volume of the test treats case. As the Rust crate's
    ``stored_under_another_spelling``.
    """
    root = tree(tmp_path, ["Thumbs.db", "._Thumbs.db"])
    # Stored under the spelling looked for: the companion goes with it.
    assert files(root, clean(backend, root, remove=False)) == ["._Thumbs.db", "Thumbs.db"]
    # Stored under another: it stays, and so does everything else.
    staged = Faulty(backend, list_hook=respelled("Thumbs.db", "THUMBS.DB"))
    for remove in (False, True):
        assert clean(staged, root, remove=remove) == CleanOutcome()
    assert left(root) == ["._Thumbs.db", "Thumbs.db"]


@pytest.mark.parametrize(
    ("error", "removed"),
    [(FileNotFoundError(errno.ENOENT, "gone"), [".DS_Store"]), (denied(), None)],
    ids=["gone", "denied"],
)
def test_describers_are_judged_on_a_fresh_look(
    backend: Any, tmp_path: Path, error: OSError, removed: list[str] | None
) -> None:
    """A describer is judged on a fresh look at its folder.

    An entry gone meanwhile no longer counts, and one that cannot be
    examined keeps it, recorded.
    """
    root = tree(tmp_path, [".DS_Store", "keep.txt"])
    failing = inject(backend, "stat_at", "keep.txt", 2, error)
    if removed is not None:
        assert files(root, clean(failing, root)) == removed
    else:
        failure = incomplete(failing, root)
        assert failure.cleaned == CleanOutcome()
        assert failed(root, failure.failures[0])[0] == ".DS_Store"


def test_cleanings_record_folders_they_cannot_enter(backend: Any, tmp_path: Path) -> None:
    """Failures on entering a folder, and a replaced target.

    Its status read through its handle fails, or its listing fails: each is
    recorded, and the cleaning goes on beside it; one gone before it opens,
    or found on another device once opened (a file system mounted on it
    meanwhile, never crossed), is passed over. The target replaced between
    its examination and its opening is refused before anything is done.
    """
    for index, failing in enumerate(["stat_dir", "list"]):
        root = tree(tmp_path / str(index), ["sub/", "sub/a.temp", "z.temp"])
        armed: list[int] = []

        def hook(
            op: str, name: str, failing: str = failing, armed: list[int] = armed
        ) -> OSError | None:
            """Fail the first call of ``failing`` once sub has been opened."""
            if op == "open_dir_at" and name == "sub":
                armed.append(1)
            elif armed and op == failing:
                armed.clear()
                return denied()
            return None

        failure = incomplete(Faulty(backend, hook), root, recursive=True)
        assert files(root, failure.cleaned) == ["z.temp"]
        assert [failed(root, each) for each in failure.failures] == [("sub", errno.EACCES)]
    # Gone before it opens: passed over.
    root = tree(tmp_path / "g", ["sub/", "sub/a.temp", "z.temp"])
    gone = inject(backend, "open_dir_at", "sub", 1, FileNotFoundError(errno.ENOENT, "gone"))
    assert files(root, clean(gone, root, recursive=True)) == ["z.temp"]
    # Mounted on between its status and its opening.
    root = tree(tmp_path / "m", ["sub/", "sub/a.temp", "z.temp"])
    opening: list[int] = []

    def arming(op: str, name: str) -> OSError | None:
        """Arm the staging as sub is opened."""
        if op == "open_dir_at" and name == "sub":
            opening.append(1)
        return None

    def mounted(op: str, _name: str, meta: Meta) -> Meta:
        """Give every status a device, and sub's, read through its handle, another."""
        meta = dataclasses.replace(meta, device=meta.device or 1)
        if op == "stat_dir" and opening:
            opening.clear()
            return dataclasses.replace(meta, device=ELSEWHERE)
        return meta

    cleaned = clean(Faulty(backend, arming, mounted), root, recursive=True)
    assert files(root, cleaned) == ["z.temp"]
    # The target replaced: its status names another directory than the one
    # opened.
    if reports_inodes(backend, root):

        def replaced(op: str, name: str, meta: Meta) -> Meta:
            """Give the target another identity as it is examined."""
            if op == "stat_at" and name == "t" and meta.inode is not None:
                return dataclasses.replace(meta, inode=meta.inode + 1)
            return meta

        with pytest.raises(JunkCleanerIOError) as refused:
            clean(Faulty(backend, meta_hook=replaced), root, recursive=True)
        assert (refused.value.filename, refused.value.strerror) == (str(root), REPLACED)
    assert (root / "sub" / "a.temp").exists()


@pytest.mark.skipif(
    sys.platform not in ("darwin", "win32"), reason="needs the Mac's own volume, or NTFS"
)
def test_unsafe_folders_in_another_spelling_on_the_macs_own_volume(tmp_path: Path) -> None:
    """On a volume that ignores case (the Mac's own, NTFS), a folder named .trash is .Trash.

    A cleaning neither enters it nor accepts it, nor .TRASHES, as its target;
    a companion that spells its file otherwise than the folder stores it is
    kept, as the classification keeps it. Run on Windows too, whose volumes
    ignore case as the Mac's does, against every backend of the platform.
    """
    if not case_insensitive(tmp_path):
        pytest.skip("the volume of the temporary folder does not ignore case")
    for index, backend in enumerate(BACKENDS):
        root = tree(tmp_path / str(index), [".trash/", ".trash/a.temp", "b.temp"])
        assert files(root, clean(backend, root, recursive=True)) == ["b.temp"]
        assert (root / ".Trash" / "a.temp").exists(), "the volume ignores case"
        (root / "photo.jpg").write_bytes(b"")
        (root / "._Photo.jpg").write_bytes(b"")
        assert clean(backend, root) == CleanOutcome()
        (root / "._Photo.jpg").unlink()
        (root / ".TRASHES").mkdir()
        with pytest.raises(ContainsNonJunkError) as refused:
            clean(backend, root / ".trashes", recursive=True)
        assert refused.value.reason is NonJunkReason.UNSAFE
        assert refused.value.rule is not None
        assert refused.value.rule.key == ".Trashes"


# --- The public functions and what they report -------------------------------------------


def test_the_public_functions_take_their_options_by_keyword(tmp_path: Path) -> None:
    """clean_dir and check_clean judge for the running platform, with their options by keyword."""
    root = tree(tmp_path, ["a.temp", "report.bak", "__pycache__/", "__pycache__/x.pyc"])
    with pytest.raises(TypeError):
        check_clean(root, True)  # type: ignore[call-arg]
    assert files(root, check_clean(root)) == ["a.temp"]
    assert files(root, check_clean(root, recursive=True, unsafe=True)) == [
        "__pycache__/x.pyc",
        "a.temp",
        "report.bak",
    ]
    assert files(root, clean_dir(root, recursive=True)) == ["__pycache__/x.pyc", "a.temp"]
    assert files(root, clean_dir(root, unsafe=True)) == ["report.bak"]
    assert left(root) == ["__pycache__/"]
    assert clean_dir(root) == CleanOutcome()


def test_outcomes_count_their_files() -> None:
    """The outcome counts its files, in words with the number they need."""
    assert str(CleanOutcome()) == "0 files"
    assert CleanOutcome().files_removed == 0
    one = CleanOutcome(("a",))
    assert (one.files_removed, str(one)) == (1, "1 file")
    assert str(CleanOutcome(("a", "b"))) == "2 files"


def test_incomplete_cleanings_survive_pickle_and_copy() -> None:
    """The failure of a cleaning keeps what was removed and every failure across processes."""
    failures = (
        JunkCleanerIOError(errno.EACCES, "Permission denied", "/x/b.temp"),
        PathNotFoundError("/x/c"),
    )
    error = IncompleteCleanError(CleanOutcome(("/x/a.temp",)), failures)
    assert isinstance(error, JunkCleanerError)
    copies = (pickle.loads(pickle.dumps(error)), copy.copy(error), copy.deepcopy(error))  # noqa: S301
    for copied in copies:
        assert type(copied) is IncompleteCleanError
        assert copied.cleaned == error.cleaned
        assert [str(each) for each in copied.failures] == [str(each) for each in failures]
        assert str(copied) == "cleaning met 2 failures"


# --- Roots ---------------------------------------------------------------------------------


def test_roots_are_told_from_the_systems() -> None:
    """The key of a root, and whether a root is a root of the system: pure, with injected values.

    The Rust crate's ``roots_are_told_from_the_systems``, case for case.
    """
    for path, key in [
        ("/", "/"),
        ("//", "/"),
        ("C:\\", "c:"),
        ("c:\\Windows", "c:"),
        ("C:", "c:"),
        ("C:/x", "c:"),
        ("\\\\?\\C:\\", "c:"),
        ("\\??\\D:\\", "d:"),
        ("\\\\Server\\Share\\", "\\\\server\\share"),
        ("\\\\?\\UNC\\Server\\Share\\x", "\\\\server\\share"),
        ("//server/share", "\\\\server\\share"),
        ("\\\\?\\Volume{0123-ABCD}\\", "volume{0123-abcd}"),
        ("\\\\server", None),
        ("\\\\server\\", None),
        ("\\\\?\\", None),
        ("/var/folders", None),
        ("relative", None),
        ("", None),
    ]:
        assert _root_key(path) == key, path
        assert _root_key(os.fsencode(path)) == key, path

    def system(key: str, device: int | None, inode: int | None) -> _SystemRoot:
        """A root of the system written ``key``, of that identity."""
        return _SystemRoot(_root_key(key), device, inode)

    drive = [system("C:\\", 1, 5)]
    # Its spelling, in any form, whatever the identity says.
    assert _is_system_root("c:\\", (9, 9), drive)
    assert _is_system_root("\\\\?\\C:\\", (9, 9), drive)
    # Another drive: another device, whatever its identity on it.
    assert not _is_system_root("E:\\", (2, 5), drive)
    assert not _is_system_root("E:\\", (2, None), drive)
    # The same directory under another name: a subst drive, the administrative share.
    assert _is_system_root("X:\\", (1, 5), drive)
    assert _is_system_root("\\\\localhost\\C$\\", (1, 5), drive)
    # Another directory of the same volume (a subst drive of a folder).
    assert not _is_system_root("Q:\\", (1, 6), drive)
    # Failing closed: a device unknown on either side, an identity unknown on
    # the same device, no root of the system known.
    assert _is_system_root("E:\\", (None, 5), drive)
    assert _is_system_root("E:\\", (2, 5), [system("C:\\", None, None)])
    assert _is_system_root("Q:\\", (1, None), drive)
    assert _is_system_root("Q:\\", (1, 6), [system("C:\\", 1, None)])
    assert _is_system_root("E:\\", (2, 5), [])
    # POSIX: "/", by its spelling and by its identity.
    slash = [system("/", 7, 2)]
    assert _is_system_root("/", (7, 2), slash)
    assert not _is_system_root("/Volumes/USB", (8, 2), slash)


@pytest.mark.skipif(sys.platform == "win32", reason="the root of POSIX")
def test_the_root_of_posix_is_the_systems(backend: Any) -> None:
    """On POSIX the one root of the system is "/", with its identity as the backend sees it."""
    assert _system_root_paths() == ["/"]
    status = os.stat("/")
    (root,) = _system_roots(backend)
    assert root.key == "/"
    assert (root.device, root.inode) == (status.st_dev, status.st_ino)
    unreadable = Faulty(backend, lambda op, _name: denied() if op == "stat_path" else None)
    assert _system_roots(unreadable) == [_SystemRoot("/", None, None)]


#: A root of the system that is not the root of these tests' tree: the key of
#: "/", on a device that nothing is on.
NOT_THIS_TREE = [_SystemRoot("/", ELSEWHERE, 1)]


def clean_root(
    backend: Any,
    root: Path,
    systems: list[_SystemRoot],
    *,
    remove: bool = True,
    recursive: bool = True,
) -> CleanOutcome:
    """Clean (or check) the folder ``root``, taken for the root of a file system, as on macOS."""
    judge = _Judge(unsafe=False, host=Platform.MACOS, now=time.time_ns())
    return _clean_root(
        backend,
        str(root),
        str(root),
        judge=judge,
        recursive=recursive,
        remove=remove,
        systems=systems,
        pending=_NO_PENDING,
        protected=Protected(),
    )


def with_device(_op: str, _name: str, meta: Meta) -> Meta:
    """Give every status a device, as the Rust tests' ``on_another_device`` does.

    So that a backend that reports none (the path-based one on Windows) can
    tell the injected root of the system from the tree's: the machine's own
    roots are never consulted by these tests.
    """
    return meta if meta.device is not None else dataclasses.replace(meta, device=1)


def identity_of(backend: Any, root: Path) -> tuple[int | None, int | None]:
    """The identity of the folder ``root``, as ``backend`` sees it, opened."""
    directory = backend.open_dir(str(root))
    try:
        meta = backend.stat_dir(directory)
    finally:
        backend.close(directory)
    return meta.device, meta.inode


def test_roots_of_file_systems_are_cleaned_but_the_systems(backend: Any, tmp_path: Path) -> None:
    """A root, which has no parent, is cleaned opened directly; a root of the system is refused.

    Staged with a folder taken for a root, and a root of the system that is
    not it: cleaned as any target, the look before each deletion being at
    the root itself; a root of the system, or any root where no root of the
    system is known, is refused, and nothing is removed. As the Rust crate's
    ``roots``.
    """
    root = tree(tmp_path / "a", ["a.temp", "keep.txt", "sub/", "sub/b.temp"])
    cleaned = clean_root(Faulty(backend, meta_hook=with_device), root, NOT_THIS_TREE)
    assert files(root, cleaned) == ["a.temp", "sub/b.temp"]
    assert (root / "keep.txt").exists()
    assert (root / "sub").is_dir()
    for index, own in enumerate((True, False)):
        root = tree(tmp_path / f"b{index}", ["a.temp"])
        device, inode = identity_of(backend, root)
        systems = [_SystemRoot(None, device, inode)] if own else []
        for remove in (False, True):
            with pytest.raises(JunkCleanerIOError) as refused:
                clean_root(backend, root, systems, remove=remove)
            assert (refused.value.strerror, refused.value.filename) == (_ROOT_CLEANED, str(root))
        assert (root / "a.temp").exists()
    with pytest.raises(PathNotFoundError):
        clean_root(backend, tmp_path / "missing", NOT_THIS_TREE)
    # The root, found replaced by its path before a deletion, stops the
    # cleaning, having removed nothing, naming the root.
    root = tree(tmp_path / "c", ["a.temp", "b.temp"])

    def lying(op: str, name: str, meta: Meta) -> Meta:
        """Report the root, by its path, as a file (every status with a device)."""
        meta = with_device(op, name, meta)
        if op == "stat_path":
            return dataclasses.replace(meta, kind=FileKind.REGULAR_FILE)
        return meta

    with pytest.raises(IncompleteCleanError) as stopped:
        clean_root(NotPinning(backend, meta_hook=lying), root, NOT_THIS_TREE)
    assert stopped.value.cleaned == CleanOutcome()
    (only,) = stopped.value.failures
    assert isinstance(only, JunkCleanerIOError)
    assert (only.filename, only.strerror) == (str(root), MOVED_CLEANING)
    assert (root / "a.temp").exists()
    assert (root / "b.temp").exists()


def test_roots_that_cannot_be_opened_or_read_are_refused(backend: Any, tmp_path: Path) -> None:
    """A root that cannot be opened, examined or listed is an error of its own; nothing goes."""
    root = tree(tmp_path, ["a.temp"])
    for op in ("open_dir", "stat_dir", "list"):

        def refuse(called: str, _name: str, op: str = op) -> PermissionError | None:
            """Deny the operation ``op``, and no other."""
            return denied() if called == op else None

        failing = Faulty(backend, refuse)
        with pytest.raises(JunkCleanerIOError) as refused:
            clean_root(failing, root, NOT_THIS_TREE)
        assert refused.value.filename == str(root), op
    assert (root / "a.temp").exists()


# --- Interrupts (the hostile review of 0.4.0) -------------------------------------------


def cleaning(base: Path) -> Callable[[Ledger], object]:
    """A scenario: the recursive cleaning of a tree, a describer and a junk folder included."""
    root = tree(
        base,
        [
            "a.temp",
            "keep.txt",
            ".DS_Store",
            "sub/",
            "sub/deep/",
            "sub/deep/c.temp",
            "__pycache__/",
            "__pycache__/x.pyc",
            "__pycache__/inner/",
        ],
    )
    return lambda ledger: clean(ledger, root, recursive=True)


def stopping(base: Path) -> Callable[[Ledger], object]:
    """A scenario: a cleaning that stops three folders down, the parent found replaced.

    As in :func:`test_parents_found_replaced_stop_the_cleaning`: the walk
    stops at its first deletion, with the folders above it held, which its
    clean-up closes.
    """
    root = tree(base, ["sub/", "sub/deep/", "sub/deep/c.temp", "sub/deep/d.temp"])

    def lying(op: str, _name: str, meta: Meta) -> Meta:
        """Report the parent, by its path, as a file."""
        return dataclasses.replace(meta, kind=FileKind.REGULAR_FILE) if op == "stat_path" else meta

    def walk(ledger: Ledger) -> object:
        """Clean the tree through ``ledger``, around a backend that looks and lies."""
        ledger.inner = NotPinning(ledger.inner, meta_hook=lying)
        return clean(ledger, root, recursive=True)

    return walk


def abandoning(base: Path) -> Callable[[Ledger], object]:
    """A scenario: a cleaning that abandons a folder moved away while it is two folders inside it.

    As in :func:`test_moved_folders_are_never_cleaned_again`: ``sub`` is
    moved away as ``sub/deep/c.temp`` is examined, and the cleaning closes
    ``deep`` and ``sub`` and goes on beside them.
    """
    root = tree(base, ["sub/", "sub/deep/", "sub/deep/c.temp", "z.temp"])
    moved: list[bool] = []

    def relocating(op: str, name: str) -> OSError | None:
        """Move ``sub`` away as ``c.temp`` is first examined."""
        if op == "stat_at" and name == "c.temp" and not moved:
            moved.append(True)
            (root / "sub").rename(base / "away")
        return None

    def walk(ledger: Ledger) -> object:
        """Clean the tree through ``ledger``, around a backend that looks at the chain."""
        ledger.inner = NotPinning(ledger.inner, relocating)
        return clean(ledger, root, recursive=True)

    return walk


def rooting(base: Path) -> Callable[[Ledger], object]:
    """A scenario: the recursive cleaning of a folder taken for the root of a file system."""
    root = tree(base, ["a.temp", "sub/", "sub/b.temp"])

    def walk(ledger: Ledger) -> object:
        """Clean the root through ``ledger``, every status given a device (see with_device)."""
        ledger.meta_hook = with_device
        return clean_root(ledger, root, NOT_THIS_TREE)

    return walk


@pytest.mark.parametrize("backend", SWEPT, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize(
    "scenario",
    [cleaning, stopping, abandoning, rooting],
    ids=["cleaned", "stopped", "abandoned", "root"],
)
def test_no_interrupt_leaves_a_folder_open(
    backend: Any, scenario: Scenario, tmp_path: Path
) -> None:
    """An interrupt at any instant of a cleaning closes every folder it opened, once.

    Findings of the hostile review of 0.4.0: a KeyboardInterrupt at the
    entry of the property ``_backend``, or of the descriptor backend's
    ``close``, lost the folder that ``_release``, ``_enter`` and ``_clean``
    were closing. And of these sweeps: one as ``isinstance`` returned in
    the loop of the walk lost the frame of the folder just entered, which
    nothing held yet, and one that arrived while the clean-up closed the
    folders still held left the rest open. Swept (see
    :func:`~test_remove_empty.sweep_interrupts`) over a cleaning of a tree,
    one that stops three folders down, one that abandons a folder moved
    away, and the cleaning of a root.
    """
    assert sweep_interrupts(backend, tmp_path, scenario) > 50


def test_folders_moved_out_of_roots_are_never_cleaned_again(unpinned: Any, tmp_path: Path) -> None:
    """A folder moved out of a root being cleaned is never cleaned again, and is reported.

    The chain below the root is looked at by names from the root down, on
    the backends that do not pin their folders. As the Rust crate's
    ``moved_from_roots``.
    """
    root = tree(tmp_path, ["a/", "a/x.temp", "a/y.temp", "b/", "b/z.temp"])
    away = tmp_path / "away"
    moved: list[int] = []

    def relocating(op: str, name: str) -> OSError | None:
        """Move the folder away as its second file is examined."""
        if op == "stat_at" and name == "y.temp" and not moved:
            moved.append(1)
            (root / "a").rename(away)
        return None

    with pytest.raises(IncompleteCleanError) as failure:
        clean_root(Faulty(unpinned, relocating, with_device), root, NOT_THIS_TREE)
    assert files(root, failure.value.cleaned) == ["a/x.temp", "b/z.temp"]
    (only,) = failure.value.failures
    assert isinstance(only, JunkCleanerIOError)
    assert (only.filename, only.strerror) == (str(root / "a"), MOVED_CLEANING)
    assert (away / "y.temp").exists(), "never cleaned where it went"


# --- Windows' list of pending reboot operations, and readings that fail ------------------------


def test_files_on_the_reboot_list_are_kept(backend: Any, tmp_path: Path) -> None:
    """A junk file that Windows' list of pending reboot operations names is kept, without a failure.

    Given by its path, examined to its identity, with or without the "!" of
    replace-existing; the list is injected, as the tests inject the
    platform and the clock. A listed file stays, so what describes it stays
    too: its companion, and on macOS the describer of its folder.
    """
    root = tree(tmp_path, ["a.temp", "b.temp", "x.temp", "._x.temp"])
    listed = [str(root / "b.temp"), f"!{root / 'x.temp'}", ""]
    cleaned = _clean(
        backend, root, recursive=False, unsafe=False, remove=True, host=None, reboot=listed
    )
    assert files(root, cleaned) == ["a.temp"]
    assert sorted(os.listdir(root)) == ["._x.temp", "b.temp", "x.temp"]
    root = tree(tmp_path / "mac", ["x.temp", "._x.temp", ".DS_Store", "a.temp"])
    cleaned = _clean(
        backend,
        root,
        recursive=False,
        unsafe=False,
        remove=True,
        host=Platform.MACOS,
        reboot=[nt_listed(root / "x.temp")],
    )
    assert files(root, cleaned) == ["a.temp"]
    assert sorted(os.listdir(root)) == [".DS_Store", "._x.temp", "x.temp"]


def test_ages_fall_back_where_the_reboot_list_cannot_be_read(tmp_path: Path) -> None:
    """Old by its modification time, new by its change time: junk, unless the list is unreadable.

    The age of a file is the time since its last modification (decision
    15): its creation and change times no longer matter. Where Windows' list
    of pending reboot operations cannot be read, every age of the call is
    reckoned from the newest of the times, as before.
    """
    root = tree(tmp_path, ["old.tmp"])
    long_ago = time.time() - 721 * 3_600
    os.utime(root / "old.tmp", (long_ago, long_ago))
    backend = PathBackend()
    checked = _clean(backend, root, recursive=False, unsafe=False, remove=False, reboot=[])
    assert files(root, checked) == ["old.tmp"]
    kept = _clean(backend, root, recursive=False, unsafe=False, remove=False, reboot=None)
    assert kept == CleanOutcome()


def test_companions_that_cannot_be_read_are_kept_and_reported(backend: Any, tmp_path: Path) -> None:
    """Off macOS a ._NAME whose reading fails is kept, and the cleaning reports it.

    A reading that finds the file changed since its status, or gone, keeps
    it without a failure; any other failure of the reading (of the system,
    or a reading that another program's oplock held beyond the limits) is a
    failure, as the Rust crate's ``kept_failing``.
    """
    root = tree(tmp_path, ["photo.jpg"])
    (root / "._photo.jpg").write_bytes(appledouble_file(None))
    failing = Faulty(
        backend, lambda op, _name: OSError(errno.EIO, "unreadable") if op == "read" else None
    )
    with pytest.raises(IncompleteCleanError) as reported:
        clean(failing, root, host=None, now=settled())
    (only,) = reported.value.failures
    assert isinstance(only, JunkCleanerIOError)
    assert (only.filename, only.errno) == (str(root / "._photo.jpg"), errno.EIO)
    assert (root / "._photo.jpg").exists()

    def vanished(op: str, name: str) -> OSError | None:
        """Take the companion away as it is to be read."""
        if op == "read" and (root / name).exists():
            (root / name).unlink()
        return None

    assert clean(Faulty(backend, vanished), root, host=None, now=settled()) == CleanOutcome()


def test_roots_of_the_system_that_cannot_be_examined_have_no_identity(tmp_path: Path) -> None:
    """A root of the system that the backend cannot examine is kept with an unknown identity.

    On every platform, whatever its roots are (``/``, or the drive of
    Windows): :func:`_is_system_root` then takes any root on an unknown
    device for the system's (it fails closed).
    """
    del tmp_path
    unreadable = Faulty(PathBackend(), lambda op, _name: denied() if op == "stat_path" else None)
    roots = _system_roots(unreadable)
    assert roots == [_SystemRoot(_root_key(path), None, None) for path in _system_root_paths()]
    assert roots, "every platform has a root of its system"


def test_cleanings_say_that_the_unsafe_option_was_suspended(backend: Any, tmp_path: Path) -> None:
    """While the list of reboot operations cannot be read, a cleaning keeps what the option frees.

    The outcome says that the option was suspended (``unsafe_suspended``),
    and only when the option was given; the safe junk goes all the same.
    As the Rust crate's ``cleanings_say_that_the_unsafe_option_was_suspended``.
    """
    root = tree(tmp_path, ["a.temp", "report.bak"])
    checked = _clean(backend, root, recursive=False, unsafe=True, remove=False, reboot=None)
    assert files(root, checked) == ["a.temp"]
    assert checked.unsafe_suspended
    plain = _clean(backend, root, recursive=False, unsafe=False, remove=False, reboot=None)
    assert not plain.unsafe_suspended
    readable = _clean(backend, root, recursive=False, unsafe=True, remove=False, reboot=[])
    assert files(root, readable) == ["a.temp", "report.bak"]
    assert not readable.unsafe_suspended
    cleaned = _clean(backend, root, recursive=False, unsafe=True, remove=True, reboot=None)
    assert cleaned == CleanOutcome((str(root / "a.temp"),), unsafe_suspended=True)
    assert left(root) == ["report.bak"]


def test_cleanings_predict_bound_deletions_as_they_are_made(tmp_path: Path) -> None:
    """The check of a cleaning asks the bound check of a file judged by its age.

    As the removal's (see test_remove_empty). As the Rust crate's
    ``cleanings_predict_bound_deletions_as_they_are_made``.
    """
    root = tree(tmp_path, ["a.temp", "b.tmp"])
    predicting = Predicting(PathBackend())
    later = time.time_ns() + 40 * DAY
    checked = _clean(predicting, root, recursive=False, unsafe=False, remove=False, now=later)
    assert files(root, checked) == ["a.temp", "b.tmp"]
    assert sorted(predicting.checks) == [("bound", "b.tmp"), ("deletable", "a.temp")]
