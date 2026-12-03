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
import sys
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
#: The name of a folder long enough to have an 8.3 short form on Windows.
LONG_NAME = "Long folder name for short names"


def later() -> int:
    """Eleven minutes from now: the quiet period of a file made just before has passed."""
    return time.time_ns() + 660 * 10**9


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    def short_form(path: Path) -> Path | None:
        """The 8.3 short form of the existing folder ``path`` (``GetShortPathNameW``).

        None where it has none other than itself (8.3 names disabled on the
        volume) or the system cannot say.
        """
        get = ctypes.windll.kernel32.GetShortPathNameW
        get.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
        get.restype = wintypes.DWORD
        size = get(str(path), None, 0)
        buffer = ctypes.create_unicode_buffer(max(size, 1))
        if size == 0 or get(str(path), buffer, size) == 0:
            return None
        short = Path(buffer.value)
        return short if str(short) != str(path) and short.is_dir() else None

    def other_spelling(path: Path) -> Path | None:
        """Another spelling of the existing folder ``path``: its 8.3 short form.

        None where the volume makes none.
        """
        return short_form(path)

else:

    def other_spelling(path: Path) -> Path | None:
        """Another spelling of the existing folder ``path``: a symbolic link to it, made beside it.

        The same kind of other spelling as an 8.3 short name on Windows
        (``/var`` for ``/private/var`` on macOS is one), so that every
        platform tests that listed entries hold through it. As the Rust
        crate's ``other_spelling``.
        """
        alias = path.with_name("alias")
        alias.symlink_to(path, target_is_directory=True)
        return alias


@pytest.fixture
def base(tmp_path: Path) -> Path:
    """The folder that the tests of listed entries build their trees in, spelled otherwise.

    pytest resolves ``tmp_path``, which expands 8.3 short names, whereas a
    user, an installer's list and the Rust crate's temporary folders may
    spell a path short (the continuous integration of the second hostile
    review of 0.4.0 ran under ``RUNNER~1``): the trees are built in a folder
    with a long name, reached through another spelling (see
    :func:`other_spelling`: on Windows its short form, where the volume
    makes one; elsewhere a symbolic link), so that the walks' final paths
    and the list's spelling differ, as they did there.
    """
    long = tmp_path / LONG_NAME
    long.mkdir()
    return other_spelling(long) or long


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
    backend: Any, host: Platform | None, base: Path
) -> None:
    """Inside a junk folder the companion of a listed file stays, by the cleaning and the removal.

    The second hostile review of 0.4.0: the cleaning removed
    ``__pycache__/._setup.dll``. The removal refuses the listed file in both
    phases, and nothing is removed. Where the list names nothing, nothing is
    looked at (one examination of ``setup.dll``, its own; with the list,
    two). As the Rust crate's test.
    """
    root = tree(base, JUNK_FOLDER)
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
    backend: Any, fails: bool, base: Path
) -> None:
    """A listed file arriving after the check, inside a junk folder, stops the removal.

    The removal looks for it just before the companion's unlink, and stops,
    the companion kept; a look that fails stops it too. As the Rust crate's
    test.
    """
    root = tree(base, ["__pycache__/"])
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


def test_targets_are_compared_with_the_list_by_their_final_paths(base: Path) -> None:
    """A removal's target is compared with the list by its final path, where it can be had.

    Its final path (links and 8.3 short names resolved), or None where it
    cannot be had, which the list's ``holds`` takes as a path that cannot be
    told (it fails closed). As the Rust crate's ``fs::canonicalize`` of the
    target in ``run_guarded``.
    """
    folder = tree(base, [])
    assert _remove_empty._final_path(str(folder)) == os.path.realpath(folder, strict=True)
    assert _remove_empty._final_path(str(folder / "missing")) is None


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_orphans_in_junk_folders_go_while_something_is_listed(backend: Any, base: Path) -> None:
    """Inside a junk folder an orphaned companion goes, whatever the list names elsewhere.

    The look for what it accompanies finds nothing, and lets it go, by the
    removal and the cleaning. As the Rust crate's test.
    """
    reboot = reboot_list(base / "elsewhere.dll")
    root = tree(base, ["__pycache__/", "__pycache__/._gone.pyc"], name="r")
    removed = _run(backend, root, True, remove=True, host=None, now=later(), reboot=reboot)
    assert (removed.directories_removed, removed.files_removed) == (2, 1)
    root = tree(base, ["__pycache__/", "__pycache__/._gone.pyc"], name="c")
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
def test_failed_looks_in_junk_folders_keep_companions(backend: Any, base: Path) -> None:
    """In the cleaning, a look inside a junk folder that fails keeps the companion, reported."""
    root = tree(base, JUNK_FOLDER)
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
    ("inside", "recursive"), [("", False), ("", True), ("__pycache__/", True)], ids=str
)
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "other"])
def test_companions_of_listed_folders_stay(
    backend: Any, inside: str, recursive: bool, host: Platform | None, base: Path
) -> None:
    """The companion of a folder on the list stays, as the files inside the folder do.

    The second hostile review of 0.4.0: off macOS the cleaning read
    ``._Staged`` and removed it. Beside the folder and inside a junk folder
    (``inside``), recursive or not. As the Rust crate's test.
    """
    root = tree(base, ["__pycache__/", f"{inside}Staged/", f"{inside}Staged/lib.dll"])
    companion = root / f"{inside}._Staged"
    companion.write_bytes(appledouble_file(None))
    cleaned = _clean(
        backend,
        root,
        recursive=recursive,
        unsafe=False,
        remove=True,
        host=host,
        now=later(),
        reboot=reboot_list(root.joinpath(*f"{inside}Staged".split("/"))),
    )
    assert cleaned == CleanOutcome()
    assert companion.exists()
    assert (root / f"{inside}Staged" / "lib.dll").exists()


def test_companions_of_listed_folders_are_kept_by_classify(base: Path) -> None:
    """``classify`` keeps the companion of a listed folder; not listed, it goes off macOS."""
    (base / "Staged").mkdir()
    (base / "Staged" / "lib.dll").write_bytes(b"")
    (base / "._Staged").write_bytes(appledouble_file(None))
    pending = listed(base / "Staged")
    for judge in (settled(), _is_junk._Judge(unsafe=False, host=Platform.MACOS, now=later())):
        verdict = _is_junk._classify(base / "._Staged", judge, pending)
        assert verdict.verdict is Verdict.COMPANION
        inside = _is_junk._classify(base / "Staged" / "lib.dll", judge, pending)
        assert inside.verdict is Verdict.PENDING_REBOOT
    assert _is_junk._classify(base / "._Staged", settled()).is_junk


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_listed_folders_arriving_stop_the_removal(backend: Any, base: Path) -> None:
    """A listed folder arriving just before its companion's unlink stops the removal, kept."""
    root = tree(base, [])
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


#: The entries of a case of :func:`test_listed_entries_hold_through_other_spellings`
#: that are there before the list is read, with their contents.
SPELLINGS_CASE = (
    ("__pycache__/setup.dll", b""),
    ("__pycache__/._setup.dll", FORK),
    ("__pycache__/x.pyc", b""),
    ("__pycache__/swap.dll", b"before"),
    ("Staged/lib.dll", b""),
    ("._Staged", appledouble_file(None)),
)
#: The entries of such a case that every walk must leave, the list naming them
#: or what accompanies them.
SPELLINGS_KEPT = (
    "__pycache__/setup.dll",
    "__pycache__/._setup.dll",
    "__pycache__/new.dll",
    "__pycache__/._new.dll",
    "__pycache__/swap.dll",
    "Staged/lib.dll",
    "._Staged",
)


def spellings_case(made: Path, walking: Any) -> Faulty:
    """Lay out the case ``made``, and wrap ``walking`` to change it once the list is read.

    The walk lists its target only once it has read the list: at its first
    listing, ``new.dll`` arrives, with its companion, and ``swap.dll`` is
    replaced by another file (another identity).
    """
    for name in ("__pycache__", "Staged"):
        (made / name).mkdir(parents=True)
    for name, content in SPELLINGS_CASE:
        (made / name).write_bytes(content)
    changed: list[int] = []

    def change(op: str, _name: str) -> None:
        """Change the case at the first listing, once."""
        if op == "list" and not changed:
            changed.append(1)
            (made / "__pycache__" / "new.dll").write_bytes(b"")
            (made / "__pycache__" / "._new.dll").write_bytes(FORK)
            (made / "__pycache__" / "swap.dll").unlink()
            (made / "__pycache__" / "swap.dll").write_bytes(b"after")

    return Faulty(walking, change)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("identities", [True, False], ids=["identities", "paths alone"])
@pytest.mark.parametrize("listed_other", [True, False], ids=["listed otherwise", "listed final"])
def test_listed_entries_hold_through_other_spellings(
    backend: Any, identities: bool, listed_other: bool, tmp_path: Path
) -> None:
    """Listed entries hold whatever form either side is written in.

    A folder reached by another spelling than its final path (on Windows its
    8.3 short form, elsewhere a symbolic link: see :func:`other_spelling`):
    the list names its entries through the other spelling and the tree is
    walked through the final one, and the reverse (installers write short
    names, and a target may be given so; the continuous integration of the
    second hostile review of 0.4.0 ran the crate's tests under
    ``RUNNER~1``). Judged with the backend's identities, and without them
    (every status's inode taken away), so that the final paths alone decide:
    a listed file in a junk folder and its companion, which holds a fork; a
    file listed while absent, arriving after the list was read; a file
    listed while present and replaced after, another identity; a listed
    folder, its contents and its companion. The cleaning keeps them all and
    removes the junk beside them; the removal refuses the tree. Skipped, and
    said so, where the volume of Windows makes no 8.3 names. As the Rust
    crate's ``listed_entries_hold_through_other_spellings``.
    """
    long = tmp_path / LONG_NAME
    long.mkdir()
    other = other_spelling(long)
    if other is None:
        pytest.skip(f"the volume of {long} makes no 8.3 short names")
    listed_side, walked_side = (other, long) if listed_other else (long, other)
    walking = backend if identities else blind(backend)
    for case in ("removal", "cleaning"):
        listed_root = listed_side / case
        reboot = reboot_list(
            listed_root / "__pycache__" / "setup.dll",
            listed_root / "__pycache__" / "new.dll",
            listed_root / "__pycache__" / "swap.dll",
            listed_root / "Staged",
        )
        changing = spellings_case(long / case, walking)
        root = walked_side / case
        if case == "removal":
            with pytest.raises(ContainsNonJunkError) as refused:
                _run(changing, root, True, remove=True, host=None, now=later(), reboot=reboot)
            assert refused.value.reason is NonJunkReason.PENDING_REBOOT
        else:
            cleaned = _clean(
                changing,
                root,
                recursive=True,
                unsafe=False,
                remove=True,
                host=None,
                now=later(),
                reboot=reboot,
            )
            assert cleaned.removed == (str(root / "__pycache__" / "x.pyc"),)
        for kept in SPELLINGS_KEPT:
            assert (long / case / kept).exists(), (case, kept)


@pytest.mark.skipif(sys.platform != "win32", reason="the short form is Windows'; a link is refused")
@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize("identities", [True, False], ids=["identities", "paths alone"])
@pytest.mark.parametrize("listed_short", [True, False], ids=["listed short", "listed long"])
def test_listed_targets_are_refused_under_short_names(
    backend: Any, identities: bool, listed_short: bool, tmp_path: Path
) -> None:
    """A listed folder given as a removal's target under its 8.3 short form, or the reverse.

    Refused, by its identity, and by its final path where no identity
    settles it (every status's inode taken away). On Windows alone: off
    Windows the other spelling is a link, which a removal refuses as its
    target whatever the list says. Skipped, and said so, where the volume
    makes no 8.3 names. As the Rust crate's
    ``listed_targets_are_refused_under_short_names``.
    """
    long = tmp_path / LONG_NAME
    long.mkdir()
    short = other_spelling(long)
    if short is None:
        pytest.skip(f"the volume of {long} makes no 8.3 short names")
    listed_side, target = (short, long) if listed_short else (long, short)
    walking = backend if identities else blind(backend)
    with pytest.raises(ContainsNonJunkError) as refused:
        _run(walking, target, True, remove=False, host=None, reboot=reboot_list(listed_side))
    assert refused.value.reason is NonJunkReason.PENDING_REBOOT
    assert refused.value.path == str(target)
