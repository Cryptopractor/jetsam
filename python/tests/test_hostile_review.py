# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the fixes of the hostile review of 0.4.0: companions judged by
# their own rules and by what they accompany (C1), the companions of listed
# files (L1), the quiet period (A2), the bound readings of classify, the look
# before each unlink (U1), the names listed once (Q1), the roots of the
# system by their identity (S1) and names that cannot be encoded (P1).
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

"""Tests of the fixes of the hostile review of 0.4.0, as the Rust crate's tests of them."""

from __future__ import annotations

import dataclasses
import errno
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    ContainsNonJunkError,
    FileKind,
    IncompleteCleanError,
    JunkCleanerIOError,
    NonJunkReason,
    NotADirectoryError,
    PathNotFoundError,
    Verdict,
    _data,
    _is_junk,
    _remove_empty,
    check_clean,
    check_removable,
    classify,
    classify_directory_name,
    classify_name,
    clean_dir,
    is_junk_file,
    is_junk_name,
    remove_empty_dir,
)
from junk_cleaner._appledouble import BLANK_FORK
from junk_cleaner._backend import CHANGED, DENIED, MOVED, UNIDENTIFIED, Excerpt, Meta
from junk_cleaner._clean_dir import (
    _SYSTEM_VOLUME_CLEANED,
    _clean,
    _is_system_volume,
    _system_volume_paths,
    _SystemRoot,
)
from junk_cleaner._pending import _NO_PENDING, _Pending, _prepare
from junk_cleaner._remove_empty import FdBackend, PathBackend, _default_backend, _meta_of, _run
from test_is_junk import appledouble_file, elsewhere, mac, settled
from test_remove_empty import BACKENDS, Faulty, deletes_bound, tree, unidentified

POSIX = os.name == "posix"
#: Nanoseconds in an hour.
HOUR = 3_600 * 10**9


def later() -> int:
    """Eleven minutes from now: the quiet period of a file made just before has passed."""
    return time.time_ns() + 660 * 10**9


def made(directory: Path, name: str, content: bytes = b"", hours: int = 0) -> Path:
    """Create the file ``name`` in ``directory``, holding ``content``, modified ``hours`` ago."""
    path = directory / name
    path.write_bytes(content)
    modified = time.time_ns() - hours * HOUR
    os.utime(path, ns=(modified, modified))
    return path


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    #: 1st January 1601, the epoch of a ``FILETIME``, in its ticks of 100
    #: nanoseconds before the Unix epoch.
    FILETIME_EPOCH_TICKS = 116_444_736_000_000_000

    def born_long_ago(path: Path) -> None:
        """Set the creation time of ``path`` a day back, through ``SetFileTime``.

        Setting a time sets the change time to now, after every other time
        of a file modified before: the change time is then its newest.
        """
        ticks = (time.time_ns() - 24 * HOUR) // 100 + FILETIME_EPOCH_TICKS
        stamp = wintypes.FILETIME(ticks & 0xFFFF_FFFF, ticks >> 32)
        set_file_time = ctypes.WinDLL("kernel32", use_last_error=True).SetFileTime
        set_file_time.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        set_file_time.restype = wintypes.BOOL
        descriptor = os.open(path, os.O_RDWR | os.O_BINARY)
        try:
            if not set_file_time(msvcrt.get_osfhandle(descriptor), ctypes.byref(stamp), None, None):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            os.close(descriptor)

else:

    def born_long_ago(path: Path) -> None:
        """Nothing: a birth time cannot be set here, and every status gives one change time."""
        del path


def reboot_list(*paths: Path) -> list[str]:
    r"""The strings of a list of reboot operations naming ``paths``, as the system would.

    On Windows by their NT paths, ``\??\`` before each; elsewhere by their
    paths (no system there has the list; the tests stage one).
    """
    prefix = "\\??\\" if os.name == "nt" else ""
    return [prefix + str(path) for path in paths]


def listed(*paths: Path) -> _Pending:
    """The list of reboot operations naming ``paths``, examined and resolved as the system's is."""
    pending, _age_by = _prepare(_default_backend(), reboot_list(*paths))
    return pending


# --- C1: a companion's name and its own rules ----------------------------------------


@pytest.mark.parametrize("judge", [mac(unsafe=True), elsewhere(unsafe=True)], ids=["mac", "other"])
def test_companion_names_are_companions_whatever_their_rules_allow(judge: Any) -> None:
    """A name that its own rules let go and the companion pattern matches is a companion."""
    for name in (b"._a.bak", b"._Makefile~", b"._.bak", b"._.#notes.bak"):
        verdict = _is_junk._classify_aged(name, judge, None)
        assert verdict.verdict is Verdict.COMPANION, name
        assert verdict.rule is not None
        assert verdict.rule.key == "._*"
    assert _is_junk._classify_aged(b"._x.tmp", judge, 721 * HOUR).verdict is Verdict.COMPANION


def test_companion_names_are_refused_by_their_own_rules_first() -> None:
    """Without the option, or young, a companion's own unsafe rule refuses it; ages are bound."""
    plain = mac()
    verdict = _is_junk._classify_aged(b"._a.bak", plain, None)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "bak"
    assert _is_junk._classify_aged(b"._x.tmp", plain, HOUR).verdict is Verdict.UNSAFE
    assert _is_junk._junk_by_age(b"._x.tmp", plain, 721 * HOUR)
    assert not _is_junk._junk_by_age(b"._x.tmp", plain, HOUR)
    assert not _is_junk._junk_by_age(b"._x.temp", plain, 721 * HOUR)


def test_companions_on_disk_go_only_when_released(tmp_path: Path) -> None:
    """On disk: kept beside what stays, junk by the rule that let its name go once released.

    An old ``._report.tmp`` beside a young ``report.tmp``, a ``._Makefile~``
    beside an unlisted ``Makefile~``, a ``._site.bak`` beside a folder, a
    ``._.bak`` and a ``._.#notes.bak`` beside files that stay; a young
    ``._x.tmp`` whose file is gone is refused by its own rule (finding C1).
    """
    made(tmp_path, "._report.tmp", hours=721)
    made(tmp_path, "report.tmp")
    for name in ("._Makefile~", "Makefile~", "._site.bak", "._.bak", ".bak"):
        made(tmp_path, name)
    made(tmp_path, "._.#notes.bak")
    made(tmp_path, ".#notes.bak")
    made(tmp_path, "._x.tmp")
    (tmp_path / "site.bak").mkdir()
    for judge in (mac(unsafe=True), settled(unsafe=True)):
        for name in ("._report.tmp", "._Makefile~", "._site.bak", "._.bak", "._.#notes.bak"):
            assert _is_junk._classify(tmp_path / name, judge).verdict is Verdict.COMPANION, name
        young = _is_junk._classify(tmp_path / "._x.tmp", judge)
        assert young.verdict is Verdict.UNSAFE
    (tmp_path / "report.tmp").unlink()
    (tmp_path / ".bak").unlink()
    released = _is_junk._classify(tmp_path / "._report.tmp", mac())
    assert released.is_junk
    assert released.rule is not None
    assert released.rule.key == "tmp"
    assert _is_junk._classify(tmp_path / "._.bak", mac(unsafe=True)).is_junk
    # Beside an old report.tmp, which goes itself, it goes too.
    made(tmp_path, "report.tmp", hours=721)
    assert _is_junk._classify(tmp_path / "._report.tmp", mac()).is_junk
    # Off macOS, beside a young report.tmp, its content releases it once its
    # quiet period has passed.
    made(tmp_path, "report.tmp")
    made(tmp_path, "._report.tmp", appledouble_file(None), hours=721)
    assert _is_junk._classify(tmp_path / "._report.tmp", elsewhere()).verdict is Verdict.COMPANION
    assert _is_junk._classify(tmp_path / "._report.tmp", settled()).is_junk


def test_describers_judge_companions_with_their_ages() -> None:
    """A describer counts an old ``._x.tmp`` whose file is gone as gone, a young one as staying."""
    judge = mac()
    old, young = judge.now - 721 * HOUR, judge.now

    def entry(name: str, modified: int, *, kept: bool = False) -> _is_junk._Neighbour:
        """A neighbour of the describer: a regular file."""
        return _is_junk._Neighbour(
            name.encode(), _is_junk.FileKind.REGULAR_FILE, modified, modified, kept=kept
        )

    store = entry(".DS_Store", young)

    def released(companion: _is_junk._Neighbour) -> bool:
        """Whether the describer goes beside ``companion`` alone."""
        return _is_junk._describer_released(
            b".DS_Store", [store, companion], judge, folders_stay=True
        )

    assert released(entry("._x.tmp", old))
    assert not released(entry("._x.tmp", young))
    assert not released(entry("._gone", old, kept=True))
    assert released(entry("._gone", old))


# --- L1: the companions of listed files ------------------------------------------------


def test_companions_of_listed_files_are_kept_by_classify(tmp_path: Path) -> None:
    """The companion of a listed file stays, whatever it holds, on every platform (L1)."""
    made(tmp_path, "a.temp")
    made(tmp_path, "notes.txt")
    made(tmp_path, "._a.temp", appledouble_file(None))
    made(tmp_path, "._notes.txt", appledouble_file(None))
    pending = listed(tmp_path / "a.temp", tmp_path / "notes.txt")
    for judge in (settled(), mac()):
        for name in ("._a.temp", "._notes.txt"):
            assert _is_junk._classify(tmp_path / name, judge, pending).verdict is Verdict.COMPANION
    assert _is_junk._classify(tmp_path / "._notes.txt", settled(), _NO_PENDING).is_junk


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_companions_of_listed_files_are_kept_by_walks(backend: Any, tmp_path: Path) -> None:
    """The removal and the cleaning keep the companion of a listed file, whatever it holds.

    The removal looks for the file again just before the companion goes (here
    it arrives then, listed by its path); the cleaning finds it beside it.
    Not listed, the same companion goes, released by its file, which is junk
    (``a.temp``): by its name alone, so that its deletion is not bound to its
    times, and it goes on every backend, one that reads no identity included
    (the second hostile review of 0.4.0: the removal bound it, and such a
    backend refused it).
    """
    for is_listed in (True, False):
        root = tree(tmp_path / f"r{int(is_listed)}", [])
        file = root / "a.temp"
        made(root, "._a.temp", appledouble_file(None))
        arrived: list[int] = []

        def arrival(op: str, name: str, file: Path = file, arrived: list[int] = arrived) -> None:
            """Let a.temp arrive as the removal first looks for it."""
            if op == "stat_at" and name == "a.temp" and not arrived:
                arrived.append(1)
                file.write_bytes(b"")

        reboot = reboot_list(file) if is_listed else []
        arriving = Faulty(backend, arrival)
        if is_listed:
            with pytest.raises(ContainsNonJunkError) as kept:
                _run(arriving, root, False, remove=True, host=None, now=later(), reboot=reboot)
            assert kept.value.reason is NonJunkReason.ACCOMPANIES
            assert (root / "._a.temp").exists()
        else:
            removed = _run(
                arriving, root, False, remove=True, host=None, now=later(), reboot=reboot
            )
            assert removed.files_removed == 2
    root = tree(tmp_path / "c", ["a.temp"])
    made(root, "._a.temp", appledouble_file(None))
    for remove in (False, True):
        cleaned = _clean(
            backend,
            root,
            recursive=False,
            unsafe=False,
            remove=remove,
            host=None,
            now=later(),
            reboot=reboot_list(root / "a.temp"),
        )
        assert cleaned == CleanOutcome()
    assert (root / "a.temp").exists()
    assert (root / "._a.temp").exists()


# --- A2: the quiet period, and the bound readings of classify --------------------------


def test_quiet_periods_are_strict() -> None:
    """Strictly more than ten minutes since the newest time; the future, or none, is young."""
    judge = elsewhere()
    assert not _is_junk._quiet(judge, None)
    assert not _is_junk._quiet(judge, judge.now + 1)
    assert not _is_junk._quiet(judge, judge.now - _is_junk.QUIET_PERIOD_NS)
    assert _is_junk._quiet(judge, judge.now - _is_junk.QUIET_PERIOD_NS - 1)
    assert _is_junk.QUIET_PERIOD_NS == 600 * 10**9


def test_readings_of_companions_are_bound() -> None:
    """The first reading is bound to the file examined and quiet, the second to the first."""
    placeholder = appledouble_file(BLANK_FORK)
    judge = elsewhere()
    old = judge.now - HOUR

    def reader(seen: Sequence[tuple[int | None, int]]) -> Any:
        """Read ``placeholder``, each reading giving the device and newest time ``seen`` says."""
        calls: list[int] = []

        def read(_path: bytes, offset: int, length: int) -> Excerpt:
            """One reading."""
            device, newest = seen[len(calls)]
            calls.append(1)
            return Excerpt(
                placeholder[offset : offset + length], len(placeholder), device, 7, newest
            )

        return read

    def examined(device: int | None, newest: int | None = old) -> _is_junk._Examined:
        """The companion as examined."""
        return _is_junk._Examined(newest, device, 7)

    path = b"d/._photo.jpg"
    same = [(1, old), (1, old)]
    assert _is_junk._content_releases(path, examined(1), judge, reader(same))
    assert _is_junk._content_releases(path, examined(None), judge, reader(same))
    for seen in ([(2, old), (2, old)], [(1, old), (2, old)], [(1, old), (1, old + 1)]):
        assert not _is_junk._content_releases(path, examined(1), judge, reader(seen))
    assert not _is_junk._content_releases(path, examined(1), judge, reader([(1, judge.now)] * 2))

    def never(_path: bytes, _offset: int, _length: int) -> Excerpt:
        """A reading that must not happen."""
        raise AssertionError

    assert not _is_junk._content_releases(path, examined(1, judge.now), judge, never)


def test_companions_are_bound_to_an_identity_that_a_reading_can_match(tmp_path: Path) -> None:
    """On POSIX to ``os.lstat``'s identity; with an engine (Windows) to none, as the Rust crate's.

    With an engine the readings are bound to each other alone: ``os.lstat`` of
    Python 3.11 on Windows gives another volume serial number and file index
    than the engine's readings (``FileIdInfo``), and binding to it kept every
    companion read there (the continuous integration on 3.11 and Windows).
    Staged on every platform with a reading whose identity is not the
    status's.
    """
    file = made(tmp_path, "._x", appledouble_file(None))
    status = os.lstat(file)
    judge = elsewhere()
    old = judge.now - HOUR

    def engine(_path: str) -> tuple[int | None, int | None]:
        """An engine's times: both long ago."""
        return old, old

    assert _is_junk._examined(status, old, None) == _is_junk._Examined(
        old, status.st_dev, status.st_ino
    )
    assert _is_junk._examined(status, old, engine) == _is_junk._Examined(old, None, None)
    content = appledouble_file(None)

    def read(_path: bytes, offset: int, length: int) -> Excerpt:
        """A reading whose device is not the status's, as the engine's on Python 3.11."""
        return Excerpt(content[offset : offset + length], len(content), status.st_dev + 1, 7, old)

    raw = os.fsencode(file)
    assert _is_junk._content_releases(raw, _is_junk._examined(status, old, engine), judge, read)
    assert not _is_junk._content_releases(raw, _is_junk._examined(status, old, None), judge, read)


def test_the_search_only_flag_is_the_systems() -> None:
    """``O_SEARCH`` on macOS, by its value where the os module lacks it; ``O_PATH`` on Linux.

    A Python built against a macOS that does not define ``O_SEARCH`` names
    no such flag (the Python 3.11 of the continuous integration's macOS
    runners; MacPorts' 3.11 names it), and a parent that may be searched but
    not read was refused on macOS there alone.
    """
    assert _remove_empty._DARWIN_O_SEARCH == 0x4000_0000 | 0x0010_0000
    if sys.platform == "darwin":
        assert _remove_empty._SEARCH_ONLY == _remove_empty._DARWIN_O_SEARCH
        assert (
            getattr(os, "O_SEARCH", _remove_empty._DARWIN_O_SEARCH)
            == _remove_empty._DARWIN_O_SEARCH
        )
    elif sys.platform.startswith("linux"):
        assert _remove_empty._SEARCH_ONLY == os.O_PATH


def test_describers_of_unlistable_folders_are_kept(tmp_path: Path) -> None:
    """A folder that cannot be listed gives no neighbours: a describer in it is kept."""
    assert _is_junk._listing(os.fsencode(tmp_path / "missing")) is None


def test_folders_are_listed_once_for_a_judgement(tmp_path: Path) -> None:
    """A name made after the listing is not seen by it; an unlistable folder is asked again."""
    made(tmp_path, "a")
    stored = _is_junk._Stored()
    assert stored.holds(os.fsencode(tmp_path), b"a")
    made(tmp_path, "b")
    assert not stored.holds(os.fsencode(tmp_path), b"b")
    assert _is_junk._Stored().holds(os.fsencode(tmp_path), b"b")
    missing = tmp_path / "missing"
    unlisted = _is_junk._Stored()
    assert not unlisted.holds(os.fsencode(missing), b"a")
    missing.mkdir()
    made(missing, "a")
    assert unlisted.holds(os.fsencode(missing), b"a")


# --- U1: the look before each unlink, and the reading after the chain -------------------


def unpinned_backends() -> list[Any]:
    """The backends that do not pin their folders, which look at a file before its unlink."""
    return [backend for backend in BACKENDS if not backend.pins_folders()]


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
@pytest.mark.parametrize(
    ("alter", "words"),
    [
        (lambda meta: dataclasses.replace(meta, inode=(meta.inode or 0) + 1), MOVED),
        (lambda meta: dataclasses.replace(meta, modified=time.time_ns()), CHANGED),
        (lambda meta: dataclasses.replace(meta, inode=None), UNIDENTIFIED),
    ],
    ids=["another file", "changed", "unidentified"],
)
def test_files_are_looked_at_again_before_their_unlink(
    backend: Any, tmp_path: Path, alter: Any, words: str
) -> None:
    """A file not as judged at the look before its unlink is kept and reported (U1).

    Another identity (MOVED), another modification time for a file judged by
    its age (CHANGED), or no identity, then or now (UNIDENTIFIED: it cannot
    be shown to be the file judged). A backend that reads no identity at all
    (see :func:`test_remove_empty.deletes_bound`) cannot tell another
    identity, and says so.
    """
    checks = not backend.pins_folders()
    if words == MOVED and not deletes_bound(backend):
        words = UNIDENTIFIED

    def altering(nth: int) -> Any:
        """Alter the ``nth`` status of ``x.tmp``."""
        looks: list[int] = []

        def meta_hook(op: str, name: str, meta: Meta) -> Meta:
            """Count the statuses of x.tmp, and alter one."""
            if op == "stat_at" and name == "x.tmp":
                looks.append(1)
                if len(looks) == nth:
                    return alter(meta)  # type: ignore[no-any-return]
            return meta

        return Faulty(backend, meta_hook=meta_hook)

    root = tree(tmp_path / "r", ["x.tmp"])
    if checks:
        with pytest.raises(JunkCleanerIOError) as stopped:
            _run(altering(3), root, False, remove=True, now=time.time_ns() + 721 * HOUR)
        assert (stopped.value.filename, stopped.value.strerror) == (str(root / "x.tmp"), words)
        assert (root / "x.tmp").exists()
    else:
        removed = _run(altering(3), root, False, remove=True, now=time.time_ns() + 721 * HOUR)
        assert removed.files_removed == 1
    root = tree(tmp_path / "c", ["x.tmp"])
    if checks:
        with pytest.raises(IncompleteCleanError) as failed:
            _clean(
                altering(2),
                root,
                recursive=False,
                unsafe=False,
                remove=True,
                now=time.time_ns() + 721 * HOUR,
            )
        assert failed.value.cleaned == CleanOutcome()
        (only,) = failed.value.failures
        assert isinstance(only, JunkCleanerIOError)
        assert only.strerror == words
        assert (root / "x.tmp").exists()
    else:
        cleaned = _clean(
            altering(2),
            root,
            recursive=False,
            unsafe=False,
            remove=True,
            now=time.time_ns() + 721 * HOUR,
        )
        assert cleaned.removed == (str(root / "x.tmp"),)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_files_gone_at_the_look_are_not_removed(backend: Any, tmp_path: Path) -> None:
    """A file gone at the look before its unlink is not removed, and nothing is reported."""
    looks: list[int] = []

    def vanishing(op: str, name: str) -> OSError | None:
        """Report a.temp gone at its second status."""
        if op == "stat_at" and name == "a.temp":
            looks.append(1)
            if len(looks) == 2:
                return FileNotFoundError(errno.ENOENT, "gone")
        return None

    root = tree(tmp_path, ["a.temp"])
    cleaned = _clean(Faulty(backend, vanishing), root, recursive=False, unsafe=False, remove=True)
    assert (cleaned == CleanOutcome()) is not backend.pins_folders()


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_companions_are_read_after_the_chain(backend: Any, tmp_path: Path) -> None:
    """A companion is read once the chain is looked at, and looked at again before its unlink.

    A backend that cannot bind the deletion keeps it at that look, and
    unlinks nothing (see :func:`test_remove_empty.deletes_bound`).
    """
    root = tree(tmp_path, ["photo.jpg"])
    made(root, "._photo.jpg", appledouble_file(None))
    operations: list[tuple[str, str]] = []

    def record(op: str, name: str) -> None:
        """Record each operation."""
        operations.append((op, name))

    def cleaning() -> CleanOutcome:
        """The cleaning, every operation recorded."""
        return _clean(
            Faulty(backend, record),
            root,
            recursive=False,
            unsafe=False,
            remove=True,
            host=None,
            now=later(),
        )

    if deletes_bound(backend):
        assert cleaning().removed == (str(root / "._photo.jpg"),)
    else:
        with pytest.raises(IncompleteCleanError) as unbound:
            cleaning()
        assert unidentified(unbound.value), unbound.value
    read = next(index for index, (op, _) in enumerate(operations) if op == "read")
    # Past the end where nothing is unlinked.
    unlinked = max(
        (index for index, (op, _) in enumerate(operations) if op == "unlink"),
        default=len(operations),
    )
    if not backend.pins_folders():
        looked = max(index for index, (op, _) in enumerate(operations[:read]) if op == "stat_path")
        assert all(op in {"stat_path", "stat_at"} for op, _ in operations[looked:read])
        again = max(
            index
            for index, (op, name) in enumerate(operations)
            if op == "stat_at" and name == "._photo.jpg"
        )
        assert read < again < unlinked
    assert read < unlinked


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_companions_are_read_whatever_their_change_time(backend: Any, tmp_path: Path) -> None:
    """A companion whose change time is its newest is read as the file examined, and goes.

    On Windows ``os.fstat`` gives the change time in ``st_ctime`` from
    Python 3.12, and ``os.lstat`` the creation time: a companion read
    through a descriptor seemed changed since it was examined by its name
    whenever its change time was the newest of its times, and was kept, at
    random (``test_companions_are_read_after_the_chain`` in the continuous
    integration of 900306f, Python 3.12 on Windows, where the change time
    that ``os.utime`` sets fell on a later tick of the system's clock than
    the time it set). Here the change time is made the newest for certain:
    the companion modified two hours ago and, on Windows, made a day ago,
    its times set after. The list of reboot operations is the one meant
    (empty), not the machine's. A backend that cannot bind the deletion
    keeps it, refused as unidentified (see
    :func:`test_remove_empty.deletes_bound`), and only so.
    """
    root = tree(tmp_path, ["photo.jpg"])
    companion = made(root, "._photo.jpg", appledouble_file(None), hours=2)
    born_long_ago(companion)
    descriptor = os.open(companion, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        read = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    assert _meta_of(read).newest == _meta_of(os.lstat(companion)).newest

    def cleaning() -> CleanOutcome:
        """The cleaning, the quiet period of the companion passed."""
        return _clean(
            backend,
            root,
            recursive=False,
            unsafe=False,
            remove=True,
            host=None,
            now=later(),
            reboot=[],
        )

    if deletes_bound(backend):
        assert cleaning().removed == (str(companion),)
    else:
        with pytest.raises(IncompleteCleanError) as unbound:
            cleaning()
        assert unidentified(unbound.value), unbound.value
    assert (root / "photo.jpg").exists()


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_folders_are_listed_once_for_their_companions(backend: Any, tmp_path: Path) -> None:
    """The listings of a cleaning of fifty pairs do not grow with the pairs (Q1)."""
    spec = [name for index in range(50) for name in (f"f{index:02}.txt", f"._f{index:02}.txt")]
    root = tree(tmp_path, spec)
    listings: list[int] = []

    def count(op: str, _name: str) -> None:
        """Count the listings."""
        if op == "list":
            listings.append(1)

    for remove in (False, True):
        listings.clear()
        cleaned = _clean(Faulty(backend, count), root, recursive=False, unsafe=False, remove=remove)
        assert cleaned == CleanOutcome()
        assert len(listings) <= 2, len(listings)


# --- S1: the roots of the system by their identity --------------------------------------


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_system_volumes_are_refused_by_identity(backend: Any, tmp_path: Path) -> None:
    """A target that is a root of the system by its identity is refused, whatever its path (S1).

    Staged with the identity of the test's own folder given as a root of the
    system; a root whose identity is unknown refuses nothing.
    """
    root = tree(tmp_path, ["a.temp"])
    status = backend.stat_path(str(root))
    itself = [_SystemRoot(None, status.device, status.inode)]
    known = status.device is not None and status.inode is not None
    for remove in (False, True):
        if known:
            with pytest.raises(JunkCleanerIOError) as refused:
                _clean(backend, root, recursive=True, unsafe=False, remove=remove, volumes=itself)
            assert (refused.value.errno, refused.value.strerror, refused.value.filename) == (
                errno.EINVAL,
                _SYSTEM_VOLUME_CLEANED,
                str(root),
            )
    assert (root / "a.temp").exists() or not known
    unknown = [_SystemRoot(None, None, None)]
    checked = _clean(backend, root, recursive=True, unsafe=False, remove=False, volumes=unknown)
    assert checked.removed == (str(root / "a.temp"),)


def test_system_volumes_are_compared_by_known_identities() -> None:
    """Both known and the same, device and inode; and the paths of the roots compared."""

    def root(device: int | None, inode: int | None) -> _SystemRoot:
        """A root of the system of that identity."""
        return _SystemRoot(None, device, inode)

    assert _is_system_volume((1, 2), [root(1, 2)])
    assert not _is_system_volume((1, 2), [root(1, 3)])
    assert not _is_system_volume((1, 2), [root(9, 2)])
    assert not _is_system_volume((1, 2), [root(None, 2)])
    assert not _is_system_volume((None, None), [root(None, None)])
    assert not _is_system_volume((1, 2), [])
    assert _system_volume_paths("darwin")[-1] == "/System/Volumes/Data"
    assert "/System/Volumes/Data" not in _system_volume_paths("linux")


@pytest.mark.skipif(sys.platform != "darwin", reason="the data volume of macOS")
def test_the_data_volume_is_refused_on_macos() -> None:  # pragma: macos only
    """On macOS the root of the data volume is refused by its identity, checked only."""
    from junk_cleaner import check_clean  # noqa: PLC0415 - as the public function

    with pytest.raises(JunkCleanerIOError) as refused:
        check_clean("/System/Volumes/Data")
    assert refused.value.strerror == _SYSTEM_VOLUME_CLEANED


# --- The check's words for a folder it may not write --------------------------------


@pytest.mark.skipif(not POSIX, reason="POSIX permissions")
@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_checks_name_plain_permissions(backend: Any, tmp_path: Path) -> None:  # pragma: not windows
    """The check names a folder that this process may not write as such, not as an ACL.

    The superuser may write every folder; a backend that cannot ask
    beforehand predicts nothing.
    """
    if sys.platform != "win32" and os.geteuid() == 0:
        return
    root = tree(tmp_path, ["a.temp"])
    root.chmod(0o555)
    try:
        failure: IncompleteCleanError | None = None
        try:
            _clean(backend, root, recursive=False, unsafe=False, remove=False)
        except IncompleteCleanError as error:
            failure = error
    finally:
        root.chmod(0o755)
    assert failure is not None
    (only,) = failure.failures
    assert isinstance(only, JunkCleanerIOError)
    assert only.errno == errno.EACCES
    assert only.strerror != DENIED


# --- P1: names that cannot be encoded -------------------------------------------------


@pytest.mark.skipif(not POSIX, reason="every name can be encoded on Windows")
def test_unencodable_paths_are_no_files_on_posix() -> None:  # pragma: not windows
    """A ``str`` path with a lone surrogate is no file on POSIX: not junk, an I/O error."""
    path = "\ud800x.temp"
    assert is_junk_file(path) is False
    assert is_junk_file(path, unsafe=True) is False
    with pytest.raises(JunkCleanerIOError) as refused:
        classify(path)
    assert (refused.value.errno, refused.value.strerror) == (errno.EINVAL, _is_junk.UNENCODABLE)


def test_unencodable_names_are_judged_as_windows_stores_them() -> None:
    """The judgements of a name never raise: a lone surrogate is judged as its WTF-8 bytes."""
    assert is_junk_name("\ud800x.temp")
    assert classify_name("\ud800x.temp").verdict is Verdict.JUNK
    assert classify_name("\ud800").verdict is Verdict.UNLISTED
    assert classify_directory_name("\ud800").verdict is Verdict.UNLISTED
    assert _data._name_bytes("\ud800") == b"\xed\xa0\x80"
    assert _data._name_bytes(b"\xff") == b"\xff"
    assert _data._name_bytes("\udcff") == os.fsencode("\udcff")


def test_unused_backends_are_named() -> None:
    """Every backend of these tests is one of the package's (a guard of the imports)."""
    assert {type(backend).__name__ for backend in unpinned_backends()} <= {
        PathBackend.__name__,
        FdBackend.__name__,
        "WindowsBackend",
        "UnpinnedWindowsBackend",
    }


@pytest.mark.skipif(not POSIX, reason="POSIX permissions and descriptors")
def test_search_only_parents_are_opened_for_search(tmp_path: Path) -> None:  # pragma: not windows
    """A parent that may be searched but not read is opened for search; its target is cleaned.

    The removal is refused only because the parent cannot be written; the
    superuser reads every folder, and opens it as usual.
    """
    parent = tmp_path / "p"
    target = parent / "t"
    target.mkdir(parents=True)
    made(target, "a.temp")
    parent.chmod(0o111)
    refused: JunkCleanerIOError | None = None
    try:
        descriptor = FdBackend().open_dir(str(parent))
        try:
            assert FdBackend().stat_dir(descriptor).kind is _is_junk.FileKind.DIRECTORY
        finally:
            os.close(descriptor)
        cleaned = _clean(FdBackend(), target, recursive=False, unsafe=False, remove=True)
        try:
            _run(FdBackend(), target, False, remove=True)
        except JunkCleanerIOError as error:
            refused = error
    finally:
        parent.chmod(0o755)
    assert cleaned.removed == (str(target / "a.temp"),)
    superuser = sys.platform != "win32" and os.geteuid() == 0
    assert (refused is None) is superuser


def test_paths_that_go_through_their_last_name() -> None:
    """A separator, or a separator and a ``.``, at the end; not a name, ``..`` or ``name.``."""
    for through in ("link/", "a/link/.", "/", "link//"):
        assert _remove_empty._goes_through(through), through
    for not_through in ("link", "a/..", "a.", "", "."):
        assert not _remove_empty._goes_through(not_through), not_through
    # Nothing there, or a path that cannot be asked about, is no link.
    assert not _remove_empty._is_link("no such folder of these tests/x")
    assert not _remove_empty._is_link("nul\0inside")


@pytest.mark.skipif(not POSIX, reason="POSIX symbolic links")
def test_links_given_with_a_trailing_separator(  # pragma: not windows
    tmp_path: Path,
) -> None:
    """A removal refuses ``link/`` and ``link/.`` as the link; a cleaning takes its directory.

    The removal takes the link itself, as without the separator, and refuses
    it as a link in both phases, removing nothing (the owner's decision of
    2nd December 2026, fail safe: it would otherwise remove the directory
    that the link leads to, and leave the link dangling). A cleaning, which
    removes no folder, cleans the directory that it leads to, as POSIX
    resolves it, and leaves the link; a dangling link leads it nowhere.
    Without the separator both refuse the link. As the Rust crate's test of
    the same name.
    """
    real = tmp_path / "real"
    real.mkdir()
    made(real, "a.temp")
    link = tmp_path / "link"
    link.symlink_to(real)
    canonical = os.path.realpath(real)
    for given in ("link/", "link/.", "link//", "link"):
        path = str(tmp_path) + "/" + given
        assert _remove_empty._resolve_target(path) == (str(tmp_path), "link"), given
        for removal in (check_removable, remove_empty_dir):
            with pytest.raises(NotADirectoryError) as refused:
                removal(path)
            assert refused.value.kind is FileKind.SYMLINK, given
        assert link.is_symlink()
        assert (real / "a.temp").exists(), given
        through = _remove_empty._resolve_target(path, through_links=True)
        if given == "link":
            assert through == (str(tmp_path), "link")
        else:
            assert isinstance(through, tuple)
            assert os.path.join(*through) == canonical, given
    with pytest.raises(NotADirectoryError):
        check_clean(link)
    through_path = str(link) + "/"
    cleaned = clean_dir(through_path)
    assert cleaned.removed == (os.path.join(through_path, "a.temp"),)
    assert link.is_symlink()
    assert real.is_dir()
    (tmp_path / "dangling").symlink_to(tmp_path / "missing")
    dangling = str(tmp_path / "dangling") + "/"
    assert _remove_empty._resolve_target(dangling) == (str(tmp_path), "dangling")
    with pytest.raises(PathNotFoundError):
        _remove_empty._resolve_target(dangling, through_links=True)
