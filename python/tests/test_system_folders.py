# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the owner's decision S2: the folders of the operating system and of
# installed software, refused as targets by a removal and a cleaning and never
# entered by a walk, as the Rust crate's tests of system_folders.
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

"""Tests of the folders of the operating system and of installed software (decision S2)."""

from __future__ import annotations

import errno
import functools
import os
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PurePath
from types import SimpleNamespace
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    FileKind,
    JunkCleanerIOError,
    Platform,
    RemoveOutcome,
    _system_folders,
    check_clean,
    check_removable,
)
from junk_cleaner._clean_dir import _clean, _clean_root, _SystemRoot
from junk_cleaner._is_junk import _Judge
from junk_cleaner._pending import _NO_PENDING
from junk_cleaner._remove_empty import _canonical as _walk_canonical
from junk_cleaner._remove_empty import _holds_windows, _run
from junk_cleaner._system_folders import (
    ADMINISTRATIVE_SHARES,
    DATA_VOLUME,
    FUSE,
    GVFS,
    KIO_FUSE,
    LINUX,
    LINUX_EXCEPTED,
    LOCAL_SERVERS,
    MACOS,
    MACOS_EXCEPTED,
    UNDESCRIBED,
    UNEXAMINED,
    UNTOLD,
    WINDOWS_STANDARD,
    WINDOWS_VARIABLES,
    Guarded,
    Mirror,
    Mount,
    Protected,
    Shares,
    Statfs,
    _canonical,
    _data_volume,
    _device_number,
    _listed,
    _magic_in,
    _mounts_here,
    _shares_here,
    escaped,
    examine,
    filesystem_of,
    folder_words,
    fuse_share,
    gvfs_share,
    installation_root,
    installation_words,
    installed,
    key_of,
    kind_of,
    kind_of_magic,
    kio_share,
    mirrored,
    mounted_words,
    mounts_of,
    shared,
    shared_words,
    source_share,
    standard,
    unplaced_words,
    windows_folders,
)
from test_remove_empty import BACKENDS, tree

#: Whether the keys of this platform are those of Windows.
WINDOWS = sys.platform == "win32"


def guarded(folders: list[Path], excepted: list[Path]) -> Protected:
    """The folders ``folders``, and the excepted ``excepted``, as the module sees real ones."""
    return Protected.seen(
        [str(path) for path in folders], [str(path) for path in excepted], examine
    )


def cleaning(backend: Any, path: Path, protected: Protected, *, remove: bool) -> CleanOutcome:
    """The recursive cleaning (or check) of ``path`` through ``backend``, as on macOS."""
    return _clean(
        backend,
        path,
        recursive=True,
        unsafe=False,
        remove=remove,
        host=Platform.MACOS,
        reboot=[],
        systems=[],
        volumes=[],
        protected=protected,
    )


def removal(backend: Any, path: Path, protected: Protected, *, remove: bool) -> RemoveOutcome:
    """The recursive removal (or check) of ``path`` through ``backend``, as on macOS."""
    return _run(backend, path, True, remove, host=Platform.MACOS, reboot=[], protected=protected)


def refused(run: Callable[[], object], folder: Path | str) -> None:
    """Assert that ``run`` refuses its target as the folder of the system ``folder``."""
    with pytest.raises(JunkCleanerIOError) as caught:
        run()
    assert (caught.value.errno, caught.value.strerror) == (errno.EINVAL, folder_words(str(folder)))


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_folders_of_the_system_are_refused_as_targets(backend: Any, tmp_path: Path) -> None:
    """A target that is, or lies inside, a folder of the system is refused, naming it.

    By a cleaning and a removal, in both phases, nothing removed; an excepted
    folder inside it, and anything inside that, stays cleanable; a folder of
    one's own is cleaned and removed.
    """
    root = tree(
        tmp_path,
        [
            "sys/",
            "sys/inside/",
            "sys/inside/a.temp",
            "sys/kept/",
            "sys/kept/deep/",
            "sys/kept/deep/b.temp",
            "mine/",
            "mine/c.temp",
        ],
    )
    sys_folder = root / "sys"
    protected = guarded([sys_folder], [sys_folder / "kept"])
    for remove in (False, True):
        for target in (sys_folder, sys_folder / "inside"):
            refused(
                functools.partial(cleaning, backend, target, protected, remove=remove), sys_folder
            )
            refused(
                functools.partial(removal, backend, target, protected, remove=remove), sys_folder
            )
        assert (sys_folder / "inside" / "a.temp").exists()
        deep = sys_folder / "kept" / "deep"
        cleaned = cleaning(backend, deep, protected, remove=remove)
        assert cleaned.removed == (str(deep / "b.temp"),)
        cleaning(backend, sys_folder / "kept", protected, remove=remove)
    mine = root / "mine"
    assert removal(backend, mine, protected, remove=True).files_removed == 1
    assert not mine.exists()


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_folders_of_the_system_are_recognised_by_identity_and_path(
    backend: Any, tmp_path: Path
) -> None:
    """The identity of a folder above the target decides, whatever its path; so does the path.

    A link, a firmlink, a bind mount or a ``subst`` drive changes the path and
    not the identity; the canonical path decides where no identity can be had.
    """
    root = tree(tmp_path, ["sys/", "sys/inside/"])
    sys_folder = root / "sys"
    inside = sys_folder / "inside"
    device, inode = examine(str(sys_folder))
    by_identity = Protected((Guarded("elsewhere", "nothing of this tree", device, inode),))
    refused(lambda: cleaning(backend, inside, by_identity, remove=False), "elsewhere")
    key = key_of(os.path.realpath(sys_folder), windows=WINDOWS)
    by_path = Protected((Guarded(str(sys_folder), key, None, None),))
    refused(lambda: removal(backend, inside, by_path, remove=False), sys_folder)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_folders_of_the_system_are_never_entered(backend: Any, tmp_path: Path) -> None:
    """A folder of the system met inside a tree, by its identity, is never entered.

    A cleaning leaves it as it is, and a removal refuses the tree, removing
    nothing. A backend that reads no identity (the path backend on Windows)
    cannot recognise it inside a walk.
    """
    root = tree(tmp_path, ["a.temp", "sys/", "sys/b.temp"])
    sys_folder = root / "sys"
    status = backend.stat_path(str(sys_folder))
    known = status.device is not None and status.inode is not None
    protected = guarded([sys_folder], [])
    cleaned = cleaning(backend, root, protected, remove=True)
    if known:
        assert cleaned.removed == (str(root / "a.temp"),)
        assert (sys_folder / "b.temp").exists()
    else:
        assert len(cleaned.removed) == 2  # pragma: no cover - the path backend on Windows
    (root / "a.temp").write_bytes(b"")
    (sys_folder / "b.temp").write_bytes(b"")
    if known:
        with pytest.raises(JunkCleanerIOError) as stopped:
            removal(backend, root, protected, remove=True)
        assert (stopped.value.filename, stopped.value.strerror) == (
            str(sys_folder),
            folder_words(str(sys_folder)),
        )
        assert (root / "a.temp").exists()
        assert (sys_folder / "b.temp").exists()
    else:
        removal(backend, root, protected, remove=True)  # pragma: no cover - as above


def test_folders_above_that_cannot_be_examined_refuse_the_target(tmp_path: Path) -> None:
    """A folder above the target that cannot be examined refuses it; a missing one is compared.

    One that is not there is compared by its path alone; without folders to
    compare with, nothing is examined.
    """
    root = tree(tmp_path, ["sys/"])
    protected = guarded([root / "sys"], [])

    def failing(path: str) -> tuple[int | None, int | None]:
        """No folder can be examined."""
        raise PermissionError(errno.EACCES, "denied", path)

    place = os.path.join(str(root), "x")
    with pytest.raises(JunkCleanerIOError) as caught:
        protected.refuse(str(root), place, (None, None), failing)
    assert (caught.value.errno, caught.value.strerror) == (errno.EINVAL, UNEXAMINED)
    Protected().refuse(str(root), place, (None, None), failing)

    def missing(path: str) -> tuple[int | None, int | None]:
        """No folder is there."""
        raise FileNotFoundError(errno.ENOENT, "missing", path)

    protected.refuse(str(root), place, (None, None), missing)
    by_path = Protected((Guarded(str(root), key_of(str(root), windows=WINDOWS), None, None),))
    with pytest.raises(JunkCleanerIOError) as found:
        by_path.refuse(str(root), place, (None, None), missing)
    assert found.value.strerror == folder_words(str(root))


def test_folders_are_seen_as_they_are(tmp_path: Path) -> None:
    """A folder that is not there is left out; one that cannot be examined is kept by its path."""
    root = tree(tmp_path, ["sys/"])
    sys_folder = root / "sys"

    def examining(path: str) -> tuple[int | None, int | None]:
        """The folder sys cannot be examined; nothing else is there."""
        if path.endswith("sys"):
            raise PermissionError(errno.EACCES, "denied", path)
        raise FileNotFoundError(errno.ENOENT, "missing", path)

    seen = Protected.seen([str(root / "missing"), str(sys_folder)], [], examining)
    key = key_of(os.path.realpath(sys_folder), windows=WINDOWS)
    assert seen == Protected((Guarded(str(sys_folder), key, None, None),))
    # A name that no path can resolve (it holds a NUL) is kept by its path as
    # given; an absolute one, since Windows would put the current folder
    # before a relative one.
    odd = os.path.join(str(tmp_path), "nul\0inside")
    assert Protected.seen([odd], [], lambda _path: (1, 2)).folders[0].key == key_of(
        odd, windows=WINDOWS
    )


def test_paths_without_a_canonical_form_are_kept_as_given(monkeypatch: pytest.MonkeyPatch) -> None:
    """A path whose canonical form the system cannot give is kept as it was given.

    On macOS and Linux a NUL in the path is enough, but Windows' realpath
    answers for it, so the failure is staged, alike on every platform.
    """
    for failure in (OSError(errno.EIO, "unresolvable"), ValueError("embedded null character")):

        def failing(path: str, *, strict: bool = False, failure: Exception = failure) -> str:
            """Fail to resolve ``path``, as the system may (strictly, as it is asked)."""
            assert strict
            raise failure

        monkeypatch.setattr(os.path, "realpath", failing)
        assert _canonical(os.path.join(os.sep, "some", "where")) == os.path.join(
            os.sep, "some", "where"
        )


def test_identities_unknown_hold_nothing(tmp_path: Path) -> None:
    """A walk recognises a folder by an identity known in full alone."""
    root = tree(tmp_path, ["sys/"])
    protected = guarded([root / "sys"], [])
    device, inode = examine(str(root / "sys"))
    assert protected.holding(device, inode) == protected.folders[0]
    assert protected.holding(device, None) is None
    assert protected.holding(None, inode) is None
    assert protected.holding(device, (inode or 0) + 1) is None


def test_the_folders_of_macos_and_linux() -> None:
    """The folders of macOS and of Linux, as the owner decided them, and of each platform."""
    assert MACOS == (
        "/System",
        "/Library",
        "/usr",
        "/bin",
        "/sbin",
        "/private",
        "/Applications",
        "/opt",
        "/pkg",
    )
    assert MACOS_EXCEPTED == ("/private/tmp", "/private/var/tmp", "/private/var/folders")
    assert LINUX == (
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/etc",
        "/boot",
        "/opt",
        "/var",
        "/proc",
        "/sys",
        "/dev",
        "/run",
    )
    assert LINUX_EXCEPTED == (
        "/run/media",
        "/run/user",
        "/var/home",
        "/var/mnt",
        "/var/tmp",  # noqa: S108 - a folder compared with, never written to
    )
    assert _listed("darwin") == (list(MACOS), list(MACOS_EXCEPTED))
    assert _listed("linux") == (list(LINUX), list(LINUX_EXCEPTED))
    assert _listed("freebsd14") == ([], [])
    windows = _listed("win32", lambda: r"C:\Windows", {})
    assert windows == (
        [
            r"C:\Windows",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Program Files (Arm)",
            r"C:\ProgramData",
        ],
        [],
    )


def test_the_folder_of_windows_is_asked_of_the_system() -> None:
    """The folders of Windows from the system's own folder; off Windows, those of ``C:``.

    Off Windows the system has no folder of Windows to give, and the
    standard folders stand on ``C:``, as they do wherever nothing says where
    the system lies.
    """
    folders, excepted = _listed("win32", environ={})
    assert excepted == []
    drive = folders[0][:2]
    assert folders[0].lower() == f"{drive.lower()}\\windows"
    assert folders[1:] == [
        f"{drive}\\Program Files",
        f"{drive}\\Program Files (x86)",
        f"{drive}\\Program Files (Arm)",
        f"{drive}\\ProgramData",
    ]


def test_the_folders_of_windows() -> None:
    """The folders of Windows: the system's, the variables', and the standard ones on its drive.

    Each once whatever its spelling; the drive from the folder of Windows,
    else the variables, else ``SystemDrive``, else ``C:`` (it fails closed).
    """
    assert WINDOWS_VARIABLES == (
        "SystemRoot",
        "windir",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramFiles(Arm)",
        "ProgramW6432",
        "ProgramData",
        "ALLUSERSPROFILE",
    )
    assert WINDOWS_STANDARD == (
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "Program Files (Arm)",
        "ProgramData",
    )
    usual = {
        "SystemRoot": r"C:\WINDOWS",
        "windir": r"C:\WINDOWS",
        "ProgramFiles": r"C:\Program Files",
        "ProgramW6432": r"C:\Program Files",
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "ProgramFiles(Arm)": r"C:\Program Files (Arm)",
        "ProgramData": r"C:\ProgramData",
        "ALLUSERSPROFILE": r"C:\ProgramData",
        "SystemDrive": "C:",
    }
    assert windows_folders(lambda: r"C:\Windows", usual) == [
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Program Files (Arm)",
        r"C:\ProgramData",
    ]
    assert windows_folders(lambda: r"\\?\D:\Windows", {}) == [
        r"\\?\D:\Windows",
        r"D:\Program Files",
        r"D:\Program Files (x86)",
        r"D:\Program Files (Arm)",
        r"D:\ProgramData",
    ]

    def unknown() -> str:
        """The system cannot say where its folder is."""
        raise OSError(errno.EIO, "no answer")

    moved = dict.fromkeys(WINDOWS_VARIABLES, "") | {
        "windir": r"E:\Windows",
        "ProgramFiles": r"F:\Apps",
    }
    assert windows_folders(unknown, moved) == [
        r"E:\Windows",
        r"F:\Apps",
        r"E:\Program Files",
        r"E:\Program Files (x86)",
        r"E:\Program Files (Arm)",
        r"E:\ProgramData",
    ]
    assert windows_folders(unknown, {"SystemDrive": "G:"})[0] == r"G:\Windows"
    assert windows_folders(lambda: "Windows", {}) == [
        "Windows",
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Program Files (Arm)",
        r"C:\ProgramData",
    ]


def test_the_drive_of_the_folders_of_windows_is_the_systems() -> None:
    """The drive of the standard folders: the folder of Windows, ``SystemRoot``, ``windir``.

    Then ``SystemDrive``; never a variable of the programs' folders, whatever
    is missing before it (the second review of 0.4.0).
    """

    def unknown() -> str:
        """The system cannot say where its folder is."""
        raise OSError(errno.EIO, "no answer")

    programs_first = {"ProgramFiles": r"F:\Apps", "ProgramData": r"F:\Data", "SystemDrive": "G:"}
    assert windows_folders(unknown, programs_first)[2] == r"G:\Windows"
    root_second = {"SystemRoot": "", "windir": r"H:\WIN"}
    assert windows_folders(unknown, root_second)[1] == r"H:\Windows"
    system_root = {"SystemRoot": r"K:\WIN", "windir": r"H:\WIN"}
    assert windows_folders(lambda: r"J:\WIN", system_root)[3] == r"J:\Windows"


def test_what_a_signal_handler_raises_is_never_a_folder_unknown() -> None:
    """A folder of Windows whose asking is interrupted is no folder unknown: it propagates."""

    def interrupted() -> str:
        """A signal handler raises in the asking."""
        raise TimeoutError

    with pytest.raises(TimeoutError):
        windows_folders(interrupted, {})


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_roots_that_are_folders_of_the_system_are_refused(backend: Any, tmp_path: Path) -> None:
    r"""A root is refused as any target is, when it is a folder of the system by its identity.

    As ``\\localhost\ADMIN$\`` is the folder of Windows (the second review of
    0.4.0: a root never met the folders). Staged with the test's own folder
    given as a root, with a root of the system that is not it; a root that
    is no folder of the system is cleaned. A backend that reads no identity
    cannot tell the root from the system's, and refuses it as that.
    """
    root = tree(tmp_path, ["sys/", "sys/a.temp"])
    sys_folder = root / "sys"
    protected = guarded([sys_folder], [])
    elsewhere = [_SystemRoot("/", 2**64 - 1, 1)]
    status = backend.stat_path(str(sys_folder))
    known = status.device is not None and status.inode is not None

    def clean_root(protected: Protected, *, remove: bool) -> CleanOutcome:
        """The cleaning of the test's folder as a root, the folders of the system ``protected``."""
        return _clean_root(
            backend,
            str(sys_folder),
            str(sys_folder),
            judge=_Judge(unsafe=False, host=Platform.MACOS, now=time.time_ns()),
            recursive=True,
            remove=remove,
            systems=elsewhere,
            pending=_NO_PENDING,
            protected=protected,
        )

    for remove in (False, True):
        if known:
            refused(functools.partial(clean_root, protected, remove=remove), sys_folder)
        else:  # pragma: no cover - the path backend on Windows
            with pytest.raises(JunkCleanerIOError):
                clean_root(protected, remove=remove)
    assert (sys_folder / "a.temp").exists()
    if known:
        assert clean_root(Protected(), remove=True).removed == (str(sys_folder / "a.temp"),)


def test_shares_of_this_computer_are_refused() -> None:
    """A target reached through a share of this computer, or an administrative one, is refused.

    A server that is this computer, by any of its local names or its own
    name, in any case, or an administrative share that Windows makes (a
    drive's, ``ADMIN$``, ``PRINT$`` or ``IPC$``) on any server; to be cleaned
    by its local path. Any other share and any other path is not, a hidden
    share of another server (``home$``) included (the owner's decision of
    3rd December 2026). Only where shares are refused (Windows). As the Rust
    crate's ``shares_of_this_computer_are_refused``.
    """
    assert LOCAL_SERVERS == ("localhost", "127.0.0.1", "::1", "[::1]", "0--1.ipv6-literal.net", ".")
    for path, share in (
        ("\\\\localhost\\ADMIN$\\", r"\\localhost\ADMIN$"),
        (r"\\LOCALHOST\Users\me", r"\\LOCALHOST\Users"),
        (r"\\127.0.0.1\data", r"\\127.0.0.1\data"),
        (r"\\[::1]\data\x", r"\\[::1]\data"),
        ("//./c$/Windows", r"\\.\c$"),
        (r"\\?\UNC\localhost\C$\Windows", r"\\localhost\C$"),
        (r"\\?\unc\Desk-1\Music", r"\\Desk-1\Music"),
        (r"\\server\C$\Windows", r"\\server\C$"),
        (r"\\server\d$", r"\\server\d$"),
        (r"\\server\Admin$\System32", r"\\server\Admin$"),
        (r"\\server\print$\x64", r"\\server\print$"),
        (r"\\server\IPC$", r"\\server\IPC$"),
        (r"\\?\UNC\server\z$\x", r"\\server\z$"),
        (r"\\desk-1\photos", r"\\desk-1\photos"),
        (r"\\localhost\home$\me", r"\\localhost\home$"),
    ):
        assert shared(path, "DESK-1") == share, path
    assert ADMINISTRATIVE_SHARES == ("ADMIN$", "PRINT$", "IPC$")
    # Hidden shares that people make on another server are shares like any
    # other: only a drive's (one ASCII letter) and Windows's own names are
    # administrative.
    for path in (
        r"\\nas\home$\me",
        r"\\server\profiles$",
        r"\\server\cd$",
        r"\\server\$",
        r"\\server\1$",
        r"\\server\é$",
        r"\\server\admins$",
        r"\\server\c",
        r"\\?\UNC\nas\Home$\x",
        r"\\server\photos\x",
        r"\\server",
        "\\\\server\\",
        r"C:\Windows",
        r"\\?\C:\Windows",
        r"\??\C:\Windows",
        "/usr/local",
        "relative",
        r"\\desk-1\photos",
    ):
        assert shared(path, "") is None, path
    assert shared(r"\\desk-1\photos", None) is None
    # Refused, by the path given or by the place found, only where shares are
    # refused.
    shares = Protected(shares=Shares(refused=True, computer="Desk-1"))
    given = "\\\\localhost\\ADMIN$\\"
    with pytest.raises(JunkCleanerIOError) as caught:
        shares.refuse(given, "elsewhere", (None, None), examine)
    assert (caught.value.errno, caught.value.strerror, caught.value.filename) == (
        errno.EINVAL,
        shared_words(r"\\localhost\ADMIN$"),
        given,
    )
    found = r"\\?\UNC\desk-1\Music\x"
    with pytest.raises(JunkCleanerIOError):
        shares.refuse("Z:", found, (None, None), examine)
    Protected().refuse(given, found, (None, None), examine)
    assert _shares_here("win32", {"COMPUTERNAME": "DESK-1"}) == Shares(True, "DESK-1")
    # Elsewhere not by their path: the host name is the computer's.
    assert _shares_here("linux", {"COMPUTERNAME": "DESK-1"}, lambda: "") == Shares(
        statfs=Statfs.KERNEL
    )


def test_places_with_nothing_above_them_are_compared_alone(tmp_path: Path) -> None:
    """A place with no folder above it (a name alone, or a root) is compared by itself.

    And where shares are refused, a place that is no share is refused by
    nothing but the folders.
    """
    root = tree(tmp_path, ["sys/"])
    protected = replace(guarded([root / "sys"], []), shares=Shares(refused=True, computer="x"))
    top = os.path.abspath(os.sep)
    for place in ("x", top):
        protected.refuse(place, place, (None, None), examine)
    with pytest.raises(JunkCleanerIOError) as caught:
        protected.refuse("sys", str(root / "sys"), (None, None), examine)
    assert caught.value.strerror == folder_words(str(root / "sys"))


def test_the_data_volume_is_judged_as_it_is_shown(tmp_path: Path) -> None:
    """On the data volume of macOS a target through a firmlinked folder is judged as it is shown.

    ``/System/Volumes/Data/Users/x`` as ``/Users/x``, so that both have one
    answer, while a folder of the data volume that the root does not show
    stays inside ``/System``. Staged with the test's own folders, the
    firmlink by an examination that finds the same identity at both paths,
    on every platform.
    """
    root = Path(
        os.path.realpath(
            tree(
                tmp_path,
                [
                    "sys/",
                    "sys/data/",
                    "sys/data/home/",
                    "sys/data/home/x/",
                    "sys/data/hidden/",
                    "sys/data/hidden/y/",
                    "top/",
                ],
            )
        )
    )
    sys_folder = root / "sys"
    volume = sys_folder / "data"
    shown = root / "top"

    def firmlinked(path: str) -> tuple[int | None, int | None]:
        """The folder home of the volume, shown at the top as well."""
        return examine(str(volume / "home") if path == str(shown / "home") else path)

    mirror = Mirror(str(volume), str(shown))
    assert mirrored(str(volume / "home" / "x"), mirror, firmlinked) == str(shown / "home" / "x")
    assert mirrored(str(volume / "home"), mirror, firmlinked) == str(shown / "home")
    # Not through a firmlink, not on the volume, or the volume itself.
    for unmirrored in (volume / "hidden" / "y", root / "elsewhere", volume):
        assert mirrored(str(unmirrored), mirror, firmlinked) is None

    def hidden_top(path: str) -> tuple[int | None, int | None]:
        """Nothing is at the top."""
        if path.startswith(str(shown)):
            raise FileNotFoundError(errno.ENOENT, "missing", path)
        return examine(path)

    assert mirrored(str(volume / "home" / "x"), mirror, hidden_top) is None
    assert mirrored(str(volume / "home" / "x"), mirror, lambda _path: (None, None)) is None
    protected = replace(guarded([sys_folder], []), mirror=mirror)
    place = str(volume / "home" / "x")
    identity = examine(place)
    protected.refuse(place, place, identity, firmlinked)
    hidden = str(volume / "hidden" / "y")
    with pytest.raises(JunkCleanerIOError) as caught:
        protected.refuse(hidden, hidden, identity, firmlinked)
    assert caught.value.strerror == folder_words(str(sys_folder))
    assert _data_volume("darwin") == Mirror(DATA_VOLUME, "/")
    assert _data_volume("linux") is None


def test_mount_tables_are_read(tmp_path: Path) -> None:
    """The mount table of Linux is read with its escapes, its devices encoded as ``st_dev``.

    A line that cannot be read is left out; a table that cannot be read
    shows no mount.
    """
    text = (
        "22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
        "23 22 8:2 /usr/share /mnt/my\\040share rw - ext4 /dev/sda2 rw\n"
        "24 22 259:65536 /@home /home rw - btrfs /dev/nvme0n1p3 rw\n"
        "broken line\n"
        "25 22 x:y / /x rw - tmpfs tmpfs rw\n"
    )
    mounts = [
        Mount(0x0802, "/", "/", "ext4", "/dev/sda2"),
        Mount(0x0802, "/usr/share", "/mnt/my share", "ext4", "/dev/sda2"),
        Mount(
            (259 << 8) | ((65_536 & 0xFFFF_FF00) << 12),
            "/@home",
            "/home",
            "btrfs",
            "/dev/nvme0n1p3",
        ),
    ]
    assert mounts_of(text) == mounts
    assert mounts_of("1 1 8:1 /a\\134b\\9 /c - x y z")[0].root == "/a\\b\\9"
    assert mounts_of("1 1 8:1 /a\\777\\13 /c - x y z")[0].root == "/a\\777\\13"
    assert _device_number(0x1000, 0) == 0x1000 << 32
    table = tmp_path / "mountinfo"
    table.write_text(text, encoding="utf-8")
    assert _mounts_here(str(table)) == mounts
    # A share of the kernel's client, its source escaped; a line without the
    # separator, which names no kind and no source.
    shares = mounts_of(
        "40 22 0:52 / /mnt/c\\040drive rw - cifs //nas/C$\\040x rw\n41 22 0:53 / /y rw"
    )
    assert (shares[0].kind, shares[0].source, shares[0].point) == (
        "cifs",
        "//nas/C$ x",
        "/mnt/c drive",
    )
    assert (shares[1].kind, shares[1].source) == ("", "")
    assert _mounts_here(str(tmp_path / "missing")) == []


def read_back(backend: Any, path: Path) -> Path:
    """The folder at ``path`` as the walk reads it back through ``backend``.

    The path of its handle, where the backend reads one, else its canonical
    path (see :func:`junk_cleaner._remove_empty._parent_location`).
    """
    directory = backend.open_dir(str(path))
    try:
        found = backend.path_of(directory)
    finally:
        backend.close(directory)
    return Path(found if found is not None else _walk_canonical(str(path)))


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_bind_mounts_are_judged_where_their_folders_lie(backend: Any, tmp_path: Path) -> None:
    """A target that a bind mount shows at another path is judged where its folder lies.

    At the path that its folder has on a mount of the whole file system (the
    nearest that shows a folder above it) as well; where no such mount shows
    it, a target on the device of a folder of the system is refused (it
    fails closed). Staged with an injected mount table over the test's own
    folders, on every platform; the roots of mounts within their file
    system written as the table writes them, and the folders as the walk
    reads them back through ``backend``: the table names paths, and on
    Windows the engine reads a folder back in another form than
    :func:`os.path.realpath` gives, so a table written with the one would
    name no path of the other (the second review of 0.4.0: the test, written
    with the canonical form, failed there).
    """
    root = read_back(
        backend, tree(tmp_path, ["sys/", "sys/sub/", "sys/sub/x/", "alias/", "alias/x/", "own/"])
    )
    sys_folder = root / "sys"
    device = examine(str(root))[0] or 1
    top = Path(root.anchor)

    def within(path: Path) -> str:
        """``path`` as the root of a mount within its file system: from the top, with ``/``."""
        return "/" + path.relative_to(top).as_posix()

    whole = Mount(device, "/", str(top))
    alias = Mount(device, within(sys_folder / "sub"), str(root / "alias"))

    def shown(*mounts: Mount) -> Protected:
        """The folder sys, with the mount table ``mounts``."""
        return replace(guarded([sys_folder], []), mounts=mounts)

    target = root / "alias" / "x"
    protected = shown(whole, alias)
    assert protected.aliases(str(target)) == [str(sys_folder / "sub" / "x")]
    for remove in (False, True):
        refused(functools.partial(cleaning, backend, target, protected, remove=remove), sys_folder)
    # The mount point itself, and nothing but the whole file system.
    assert protected.aliases(str(root / "alias")) == [str(sys_folder / "sub")]
    assert protected.aliases(str(root / "own")) == []
    # A nearer mount of the same file system that shows a folder above; of
    # two that show the same folder, the last of the table.
    nearer = Mount(device, within(sys_folder), str(root / "own"))
    farther = Mount(device, within(sys_folder), str(root / "elsewhere"))
    protected = shown(whole, farther, nearer, alias)
    assert protected.aliases(str(target)) == [str(root / "own" / "sub" / "x")]
    # No mount of the whole file system: on the device of a folder of the
    # system, refused; on another device, judged by its path.
    with pytest.raises(JunkCleanerIOError) as caught:
        cleaning(backend, target, shown(alias), remove=False)
    assert (caught.value.errno, caught.value.strerror) == (
        errno.EINVAL,
        unplaced_words(str(sys_folder)),
    )
    elsewhere = replace(alias, device=device + 1)
    assert shown(elsewhere).aliases(str(target)) == []
    cleaning(backend, target, shown(elsewhere), remove=False)
    # Without a mount table, nothing is shown elsewhere.
    assert shown().aliases(str(target)) == []


def test_paths_are_escaped_as_the_programs_print_them() -> None:
    r"""Control characters, line separators and bidirectional controls are escaped in a path.

    As the Rust crate's ``escape_path`` writes them (``\n``, ``\x1b``,
    ``\u{2028}``), whatever is not text as ``\xff`` (POSIX) or
    ``\u{d800}`` (Windows), and a backslash doubled where it would begin an
    escape, on both forms of every platform.
    """
    for platform in ("linux", "win32"):
        assert escaped("plain/name\\x.y", platform) == "plain/name\\\\x.y"
        assert escaped("a\nb\tc\rd", platform) == "a\\nb\\tc\\rd"
        assert escaped("\x1b[31m\x7f\x00", platform) == "\\x1b[31m\\x7f\\x00"
        reordering = "\x85\u2028\u2029\u061c\u200e\u200f\u202a\u202e\u2066\u2069"
        assert escaped(reordering, platform) == (
            "\\u{85}\\u{2028}\\u{2029}\\u{61c}\\u{200e}\\u{200f}\\u{202a}\\u{202e}"
            "\\u{2066}\\u{2069}"
        )
        # Their neighbours, and other text, are not.
        assert escaped("\u202f\u2065\u206a\u200d é", platform) == "\u202f\u2065\u206a\u200d é"
        assert escaped("C:\\Pro\ngram\u202e", platform) == "C:\\Pro\\ngram\\u{202e}"
        assert escaped("a\\\\", platform) == "a\\\\\\"
        assert escaped("a\\\n", platform) == "a\\\\\\n"
        assert escaped("\\u\\v", platform) == "\\\\u\\v"
    # A lone surrogate on POSIX, which no name there can hold, as the bytes
    # that Windows would store; on Windows as itself.
    assert escaped("\ud800", "linux") == "\\xed\\xa0\\x80"
    assert escaped("a\ud800\\x", "win32") == "a\\u{d800}\\\\x"
    if sys.platform != "win32":  # pragma: not windows
        assert escaped(os.fsdecode(b"a\xff\\xb"), "linux") == "a\\xff\\\\xb"


def test_the_words_escape_the_folders_they_name() -> None:
    """The words that name a folder escape it, so that no name can break the line of a refusal."""
    named = "C:\\Pro\ngram\u202e"
    for words in (folder_words(named), unplaced_words(named), shared_words("\\\\x\ny\\z")):
        assert "\n" not in words
        assert "\u202e" not in words
    assert "C:\\Pro\\ngram\\u{202e}" in folder_words(named)


def test_sources_of_mounted_shares_are_read() -> None:
    """The sources of mounted shares are read for their server and share alone.

    Whatever user, domain, password or port they record, the percent escapes
    of macOS read back; anything that names no share is none.
    """
    for source, expected in (
        ("//nas/C$", ("nas", "C$")),
        ("//nas/c$/Windows/System32", ("nas", "c$")),
        ("\\\\nas\\share", ("nas", "share")),
        ("//DOMAIN;bob:secret@nas/ADMIN$", ("nas", "ADMIN$")),
        ("//bob@nas:445/share", ("nas", "share")),
        ("//guest:@my%20nas/C%24", ("my nas", "C$")),
        ("//[fe80::1]/c$", ("[fe80::1]", "c$")),
        ("//[fe80::1]:445/c$", ("[fe80::1]", "c$")),
        ("//fe80::1/c$", ("fe80::1", "c$")),
        ("//[::1/x", ("[::1", "x")),
        ("//nas/100%zz%4", ("nas", "100%zz%4")),
        ("//nas", None),
        ("/dev/sda2", None),
        ("/x", None),
        ("", None),
    ):
        assert source_share(source) == expected, source


def test_shares_that_fuse_clients_show_are_read() -> None:
    """The names of gvfs's folders, and the paths below kio-fuse's, are read for their share."""
    for name, expected in (
        ("smb-share:server=nas,share=c%24,user=bob", ("nas", "c$")),
        ("smb-share:domain=W,server=nas,share=photos", ("nas", "photos")),
        ("smb-share:server=nas,odd,share=ADMIN$", ("nas", "ADMIN$")),
        ("smb-share:server=nas", None),
        ("sftp:host=nas,user=bob", None),
        ("smb-server:server=nas", None),
    ):
        assert gvfs_share(name) == expected, name
    for below, expected in (
        ("smb/bob@nas:445/C$/Windows", ("nas", "C$")),
        ("smb/nas/photos", ("nas", "photos")),
        ("sftp/nas/x", None),
        ("smb/nas", None),
        ("smb", None),
        ("", None),
    ):
        assert kio_share(below) == expected, below


def test_mounted_shares_are_told_as_shares_by_their_path_are() -> None:
    """A mounted share is refused if it is one of this computer, or an administrative one.

    By a name that stands for any computer, or by this computer's own name,
    its short name or a longer one; a hidden share of another server is not.
    """

    def refused(source: str, computer: str, kind: str = "cifs") -> str | None:
        """What a walk meets at ``/mnt/x/y``, on the share of ``source`` mounted at ``/mnt/x``."""
        protected = Protected(
            mounts=(Mount(7, "/", "/mnt/x", kind, source),),
            shares=Shares(computer=computer),
        )
        return protected.entered("/mnt/x/y", (7, 1))

    for source, computer in (
        ("//nas/C$", "desk-1"),
        ("//nas/print$", "desk-1"),
        ("//nas/IPC$", "desk-1"),
        ("//127.0.0.1/photos", "desk-1"),
        ("//desk-1.local/photos", "DESK-1"),
        ("//Desk-1._smb._tcp.local/photos", "desk-1.local"),
        ("//desk-1/photos", "desk-1.example.org"),
    ):
        assert refused(source, computer) is not None, (source, computer)
    for source, computer in (
        ("//nas/home$", "desk-1"),
        ("//nas/photos", "desk-1"),
        ("//desk-2/photos", "desk-1"),
        ("//nas/photos", ""),
    ):
        assert refused(source, computer) is None, (source, computer)
    # A source that names no share fails closed.
    assert refused("/dev/sda2", "desk-1") == UNTOLD
    # Another kind of file system names no share, whatever its source.
    assert refused("//nas/C$", "desk-1", kind="nfs") is None


def test_mounts_are_told_by_their_paths_where_no_device_is_known() -> None:
    """Where the device of a folder is not known, the mount that holds its path decides.

    The longest (a backend that reads no device, as the path backend on
    Windows); a mount that does not hold it does not, whatever its device;
    where the device is known, a mount of another device does not, whatever
    its point.
    """
    protected = Protected(
        mounts=(
            Mount(7, "/", "/mnt", "cifs", "//nas/photos"),
            Mount(8, "/", "/mnt/x", "cifs", "//nas/C$"),
            Mount(9, "/", "/elsewhere", "cifs", "//nas/ADMIN$"),
        )
    )
    words = mounted_words("//nas/C$", "/mnt/x")
    assert protected.entered("/mnt/x/y", (None, None)) == words
    assert protected.entered("/mnt/y", (None, None)) is None
    assert protected.entered("/other", (None, None)) is None
    assert protected.entered("/mnt/x/y", (7, 1)) is None


def test_targets_on_mounted_shares_are_refused(tmp_path: Path) -> None:
    """A target on a mounted share that may not be reached is refused, naming share and mount.

    Never the user or the password of the mount; the mount is told by the
    device of the target and of each folder above it that lies on another
    file system, through the mount table injected over the test's own
    folders.
    """
    root = tree(tmp_path, ["share/", "share/x/"])
    place = str(root / "share" / "x")
    identity = examine(place)

    def mounted(source: str) -> Protected:
        """The test's folder share as the mount of ``source``, by the kernel's client."""
        return Protected(
            mounts=(Mount(identity[0] or 1, "/", str(root / "share"), "smb3", source),)
        )

    with pytest.raises(JunkCleanerIOError) as caught:
        mounted("//DOMAIN;bob:secret@nas/C$").refuse(place, place, identity, examine)
    words = mounted_words("//nas/C$", str(root / "share"))
    assert (caught.value.errno, caught.value.strerror, caught.value.filename) == (
        errno.EINVAL,
        words,
        place,
    )
    assert "secret" not in str(caught.value)
    assert "bob" not in str(caught.value)
    mounted("//nas/home$").refuse(place, place, identity, examine)
    # A folder above the target on another file system: the share's, the
    # target on a file system of its own below it.
    elsewhere = (2**64 - 1, 1)

    def above(path: str) -> tuple[int | None, int | None]:
        """The share's folder as examined, any other folder as it is."""
        return identity if path == str(root / "share") else examine(path)

    with pytest.raises(JunkCleanerIOError):
        mounted("//nas/C$").refuse(place, place, elsewhere, above)
    # Of a share that may be reached, every folder above is looked at.
    mounted("//nas/home$").refuse(place, place, elsewhere, above)

    # A folder above that cannot be examined is left to the folders of the
    # system, which here are none; nor has a name alone a folder above it.
    def unexaminable(path: str) -> tuple[int | None, int | None]:
        """No folder can be examined."""
        raise PermissionError(errno.EACCES, "denied", path)

    mounted("//nas/C$").refuse(place, place, elsewhere, unexaminable)
    mounted("//nas/C$").refuse("x", "x", elsewhere, unexaminable)
    # Where the file system is asked for (macOS), by its answer: the share
    # mounted where it says, which a walk never asks about.
    answered = Protected(
        shares=Shares(
            statfs=(
                Mount(0, "/", str(root), "apfs"),
                Mount(0, "/", str(root / "share"), "smbfs", "//bob:secret@nas/C%24"),
            )
        )
    )
    with pytest.raises(JunkCleanerIOError) as caught:
        answered.refuse(place, place, identity, examine)
    assert caught.value.strerror == words
    assert answered.entered(place, identity) is None
    mine = str(root / "mine")
    answered.refuse(mine, mine, identity, examine)


def test_mounted_shares_fail_closed(tmp_path: Path) -> None:
    """The check of mounted shares fails closed.

    Where the system cannot describe the file system of the target
    (``statfs`` fails, as on a share whose server has gone), or describes a
    share whose name cannot be read (on Linux, where the table cannot be
    read, or holds no mount for the device, ``statfs`` names the kind
    alone), the target is refused; another kind of file system is not; a
    folder of a FUSE file system is read from its path alone; what a signal
    handler raises propagates. Through the seams, on every platform.
    """
    root = tree(tmp_path, ["t/"])
    place = str(root / "t")
    identity = examine(place)

    def answering(mounts: tuple[Mount, ...], answers: tuple[Mount, ...]) -> Protected:
        """The mount table ``mounts``, and ``statfs`` answering ``answers``."""
        return Protected(mounts=mounts, shares=Shares(statfs=answers))

    def words(protected: Protected, place: str) -> str | None:
        """The words of the refusal of ``place``, or None."""
        try:
            protected.refuse(place, place, identity, examine)
        except JunkCleanerIOError as refused:
            return str(refused.strerror) if refused.errno == errno.EINVAL else repr(refused)
        return None

    def at_root(kind: str) -> Mount:
        """The test's folder as a file system of ``kind``, its source untold."""
        return Mount(0, "/", str(root), kind)

    # statfs fails: refused; a walk never asks.
    failing = answering((), ())
    assert words(failing, place) == UNDESCRIBED
    assert failing.entered(place, identity) is None
    # The table cannot be read: an SMB share is refused, untold; another kind
    # of file system is not.
    for kind in ("cifs", "smb3", "smbfs"):
        assert words(answering((), (at_root(kind),)), place) == UNTOLD, kind
    assert words(answering((), (at_root("ext4"),)), place) is None
    # The table holds no mount for the device: so too.
    elsewhere = Mount((identity[0] or 1) + 1, "/", "/elsewhere", "ext4", "/dev/sda2")
    assert words(answering((elsewhere,), (at_root("smb3"),)), place) == UNTOLD
    # A source of the table that names no share is untold too.
    nameless = Protected(mounts=(Mount(identity[0] or 1, "/", str(root), "cifs", "none"),))
    assert words(nameless, place) == UNTOLD
    # A FUSE file system without the table: by the path alone.
    fuse = answering((), (at_root(FUSE),))
    gvfs = os.path.join(str(root), "smb-share:server=nas,share=c%24")
    assert words(fuse, os.path.join(gvfs, "Windows")) == mounted_words("//nas/c$", gvfs)
    kio = os.path.join(str(root), "kio-fuse-AbC123", "smb", "nas", "C$")
    assert words(fuse, os.path.join(kio, "Windows")) == mounted_words("//nas/C$", kio)
    assert words(fuse, os.path.join(str(root), "kio-fuse-AbC123", "smb", "nas", "photos")) is None
    assert words(fuse, place) is None
    # Of the system: on macOS a folder of the test's own, which no share holds,
    # is not refused; elsewhere the system has no answer, and the target is
    # refused (it fails closed). So of the kernel, on Linux.
    for statfs, answers in (
        (Statfs.SYSTEM, sys.platform == "darwin"),
        (Statfs.KERNEL, sys.platform.startswith("linux")),
    ):
        refused = words(Protected(shares=Shares(statfs=statfs)), place)
        assert refused is None if answers else refused == UNDESCRIBED, (statfs, refused)


def test_folders_that_are_not_there_have_no_file_system(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder that is not there has no file system to describe, and is judged by its path."""
    root = tree(tmp_path, ["t/"])
    place = str(root / "t")

    def gone(path: str) -> Mount:
        """The folder is not there."""
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)

    monkeypatch.setattr(_system_folders, "filesystem_of", gone)
    Protected(shares=Shares(statfs=Statfs.SYSTEM)).refuse(place, place, examine(place), examine)


def test_what_a_signal_handler_raises_in_statfs_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What a signal handler raises while the system is asked propagates, never a refusal."""
    root = tree(tmp_path, ["t/"])
    place = str(root / "t")

    def interrupted(path: str) -> Mount:
        """A signal handler raises as the system is asked."""
        raise TimeoutError

    monkeypatch.setattr(_system_folders, "filesystem_of", interrupted)
    with pytest.raises(TimeoutError):
        Protected(shares=Shares(statfs=Statfs.SYSTEM)).refuse(place, place, examine(place), examine)


def test_magic_numbers_are_read_in_the_layout_of_each_architecture() -> None:
    """``f_type`` is read in the width and order of each architecture's ``struct statfs``.

    A ``long`` of 8 bytes, little-endian (x86-64, ARM64) or big-endian
    (ppc64), possibly sign-extended; a ``long`` of 4 bytes (32-bit Linux);
    and s390x's ``unsigned int`` of 4 bytes, big-endian, followed by
    ``f_bsize``, where a ``long`` read would give the size of a block.
    """
    cifs = 0xFF53_4D42
    block = (4096).to_bytes(4, "big")
    for status, machine, width, order in (
        (cifs.to_bytes(8, "little"), "x86_64", 8, "little"),
        ((cifs | 0xFFFF_FFFF_0000_0000).to_bytes(8, "little"), "aarch64", 8, "little"),
        (cifs.to_bytes(8, "big"), "ppc64", 8, "big"),
        (cifs.to_bytes(4, "little"), "i686", 4, "little"),
        (cifs.to_bytes(4, "big") + block, "s390x", 8, "big"),
    ):
        assert _magic_in(status + bytes(16), machine, width, order) == cifs, machine  # type: ignore[arg-type]
    # Read as a long, s390x's first eight bytes would name the block size.
    assert int.from_bytes(cifs.to_bytes(4, "big") + block, "big") & 0xFFFF_FFFF == 4096


def test_shares_are_read_from_paths_and_magic_numbers() -> None:
    """Shares are read from a FUSE path alone, and Linux's magic numbers name the kinds."""
    for path, expected in (
        (
            "/run/user/1000/gvfs/smb-share:server=nas,share=c%24/Windows",
            ("nas", "c$", "/run/user/1000/gvfs/smb-share:server=nas,share=c%24"),
        ),
        (
            "/run/user/1000/kio-fuse-AbC123/smb/bob@nas/C$/x",
            ("nas", "C$", "/run/user/1000/kio-fuse-AbC123/smb/bob@nas/C$"),
        ),
        ("/home/me/smb/nas/C$", None),
        ("/x/kio-fuse-1/sftp/nas/y", None),
        ("/x/kio-fuse-1/smb/nas", None),
        ("/x/y", None),
    ):
        found = fuse_share(path)
        expected_path = None if expected is None else (*expected[:2], str(PurePath(expected[2])))
        assert found == expected_path, path
    assert [
        kind_of_magic(magic) for magic in (0xFF53_4D42, 0xFE53_4D42, 0x517B, 0x6573_5546, 0xEF53)
    ] == [
        "cifs",
        "smb3",
        "smbfs",
        FUSE,
        "",
    ]


def test_targets_on_shares_that_fuse_clients_show_are_refused(tmp_path: Path) -> None:
    """The shares that a FUSE client shows as folders are told by the path below its folder.

    gvfs's by the name of the share's folder, kio-fuse's by
    ``smb/<server>/<share>``; a target in one that may not be reached is
    refused, naming the share's folder.
    """
    root = tree(tmp_path, ["smb/", "smb/nas/", "smb/nas/C$/", "smb/nas/C$/x/", "smb/nas/photos/"])
    device = examine(str(root))[0] or 1

    def shown_by(kind: str) -> Protected:
        """The test's folder as the folder of the FUSE client of ``kind``."""
        return Protected(mounts=(Mount(device, "/", str(root), kind),))

    place = str(root / "smb" / "nas" / "C$" / "x")
    identity = examine(place)
    with pytest.raises(JunkCleanerIOError) as caught:
        shown_by(KIO_FUSE).refuse(place, place, identity, examine)
    assert caught.value.strerror == mounted_words("//nas/C$", str(root / "smb" / "nas" / "C$"))
    photos = str(root / "smb" / "nas" / "photos")
    shown_by(KIO_FUSE).refuse(photos, photos, identity, examine)
    # gvfs: a folder named for the share (not made: Windows refuses a colon
    # in a name), and paths that name no share.
    gvfs = shown_by(GVFS)
    share = os.path.join(str(root), "smb-share:server=nas,share=c%24")
    words = mounted_words("//nas/c$", share)
    assert gvfs.entered(os.path.join(share, "Windows"), identity) == words
    assert gvfs.entered(os.path.join(str(root), "sftp:host=nas"), identity) is None
    assert gvfs.entered(str(root), identity) is None
    # A path outside the folder of the client, on its device.
    assert gvfs.entered("elsewhere", identity) is None


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_walks_never_enter_shares_that_may_not_be_reached(backend: Any, tmp_path: Path) -> None:
    """A walk passes by, or stops at, a folder of a share that may not be reached.

    As a FUSE client shows it: a cleaning passes it by, and a removal stops
    at it before anything is removed; the folders of other shares are
    cleaned.
    """
    root = read_back(
        backend,
        tree(
            tmp_path,
            [
                "smb/",
                "smb/nas/",
                "smb/nas/C$/",
                "smb/nas/C$/a.temp",
                "smb/nas/photos/",
                "smb/nas/photos/b.temp",
            ],
        ),
    )
    device = examine(str(root))[0] or 1
    protected = Protected(mounts=(Mount(device, "/", str(root), KIO_FUSE),))
    cleaned = cleaning(backend, root, protected, remove=True)
    photos = root / "smb" / "nas" / "photos"
    assert cleaned.removed == (str(photos / "b.temp"),)
    share = root / "smb" / "nas" / "C$"
    assert (share / "a.temp").exists()
    with pytest.raises(JunkCleanerIOError) as caught:
        removal(backend, root, protected, remove=True)
    assert caught.value.strerror == mounted_words("//nas/C$", str(share))
    assert (share / "a.temp").exists()


def test_mounted_words_escape_what_they_name() -> None:
    """The words of a mounted share name it and its mount as the programs print a path."""
    words = mounted_words("//nas/C$\n", "/mnt/a\u202eb")
    assert "\n" not in words
    assert "\u202e" not in words
    assert "(//nas/C$\\n), mounted at /mnt/a\\u{202e}b;" in words


def test_the_real_file_systems_are_read(tmp_path: Path) -> None:
    """The real file systems of this platform, through what holds on any computer.

    On macOS ``statfs`` names ``/`` as mounted at ``/``, and ``/dev`` as
    ``devfs`` at ``/dev`` (which checks the layout of the structure read);
    on Linux the mount table holds ``/`` and ``/proc``, and the kernel names
    ``/proc`` by its magic number; elsewhere the system is not asked; and
    a folder that is not there cannot be described. Where shares are
    refused by their path, and where the system is asked, by platform.
    """
    here = Protected.here()
    missing = str(tmp_path / "missing")
    if sys.platform == "darwin":  # pragma: macos only
        top = filesystem_of("/")
        assert top.point == "/"
        assert top.kind
        assert top.source
        dev = filesystem_of("/dev")
        assert (dev.point, dev.kind) == ("/dev", "devfs")
        assert here.shares.statfs is Statfs.SYSTEM
        with pytest.raises(FileNotFoundError):
            filesystem_of(missing)
    else:  # pragma: not macos
        with pytest.raises(OSError, match="not asked") as caught:
            filesystem_of("/")
        assert caught.value.errno == errno.ENOTSUP
    if sys.platform.startswith("linux"):  # pragma: linux only
        assert here.shares.statfs is Statfs.KERNEL
        assert any(mount.point == "/" for mount in here.mounts)
        assert any(mount.point == "/proc" and mount.kind == "proc" for mount in here.mounts)
        # The kernel names /proc by its magic number, PROC_SUPER_MAGIC, which
        # checks the reading of f_type.
        assert _system_folders.magic_of("/proc") == 0x9FA0
        assert kind_of("/proc").kind == ""
        with pytest.raises(FileNotFoundError):
            kind_of(missing)
    else:  # pragma: not linux
        with pytest.raises(OSError, match="not asked") as unasked:
            kind_of("/")
        assert unasked.value.errno == errno.ENOTSUP
    if sys.platform == "win32":  # pragma: windows only
        assert here.shares.statfs is Statfs.NOT
    assert here.shares.refused is (sys.platform == "win32")
    assert _shares_here("win32", {"COMPUTERNAME": "DESK-1"}) == Shares(True, "DESK-1")
    assert _shares_here("linux", {}, lambda: "desk-1") == Shares(
        computer="desk-1", statfs=Statfs.KERNEL
    )
    assert _shares_here("darwin", {}, lambda: "") == Shares(statfs=Statfs.SYSTEM)
    assert _shares_here("freebsd14", {}, lambda: "") == Shares()


def test_installations_of_windows_are_told_by_their_contents(tmp_path: Path) -> None:
    """The root of an installation of Windows is told by its contents.

    A folder holding a folder named ``Windows`` (in any ASCII case) that
    holds a folder named ``System32`` (in any ASCII case); a folder that
    holds a ``Windows`` without one, or a ``System32`` that is a file, or a
    ``Windows`` that is a file, is not one.
    """
    root = tree(
        tmp_path,
        [
            "mixed/wINDOWS/sYsTeM32/",
            "only/Windows/",
            "file/Windows/",
            "file/Windows/System32",
            "flat/",
            "flat/Windows",
            "plain/",
        ],
    )
    assert installation_root(str(root / "mixed"))
    for folder in ("only", "file", "flat", "plain", "missing"):
        assert not installation_root(str(root / folder)), folder
    assert standard("program files (ARM)")
    assert not standard("Users")


def test_installations_of_windows_are_refused_as_the_system_is(tmp_path: Path) -> None:
    """The root of an installation, and its standard folders, are refused; its users' are not.

    Naming the root or that folder, in any ASCII case; an installation
    inside the users' folders is refused, as is one nested anywhere.
    """
    root = tree(
        tmp_path,
        [
            "drive/Windows/System32/",
            "drive/Program Files (x86)/app/",
            "drive/programdata/x/",
            "drive/Users/Public/",
            "drive/Users/me/VMs/inner/WINDOWS/system32/",
            "drive/Users/me/VMs/inner/Users/",
        ],
    )
    drive = str(root / "drive")
    inner = os.path.join(drive, "Users", "me", "VMs", "inner")
    assert installed(drive) == installation_words(drive)
    for place, folder in (
        (os.path.join(drive, "Windows", "Fonts"), os.path.join(drive, "Windows")),
        (os.path.join(drive, "Windows"), os.path.join(drive, "Windows")),
        (
            os.path.join(drive, "Program Files (x86)", "app"),
            os.path.join(drive, "Program Files (x86)"),
        ),
        (os.path.join(drive, "programdata", "x"), os.path.join(drive, "programdata")),
        (os.path.join(inner, "WINDOWS", "x"), os.path.join(inner, "WINDOWS")),
    ):
        assert installed(place) == folder_words(folder), place
    assert installed(inner) == installation_words(inner)
    for place in (
        os.path.join(drive, "Users", "Public"),
        os.path.join(drive, "Users"),
        os.path.join(inner, "Users"),
        str(root),
        "relative",
    ):
        assert installed(place) is None, place
    # Through the refusal, only where installations are looked for.
    identity = examine(drive)
    with pytest.raises(JunkCleanerIOError) as caught:
        Protected(installations=True).refuse(drive, drive, identity, examine)
    assert (caught.value.errno, caught.value.strerror, caught.value.filename) == (
        errno.EINVAL,
        installation_words(drive),
        drive,
    )
    Protected().refuse(drive, drive, identity, examine)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_installations_of_windows_are_told_in_folders_that_cannot_be_read(  # pragma: not windows
    tmp_path: Path,
) -> None:
    """A folder that may be searched but not read is looked at by the usual spellings.

    A ``Windows`` whose ``System32`` cannot be looked at counts (it fails
    closed); a folder that cannot be searched, below which nothing can be
    reached, is none.
    """
    if sys.platform != "win32" and os.geteuid() == 0:
        return
    root = tree(
        tmp_path,
        [
            "searched/Windows/System32/",
            "odd/wInDoWs/System32/",
            "closed/Windows/System32/",
            "unsearched/Windows/System32/",
        ],
    )
    (root / "searched").chmod(0o311)
    (root / "odd").chmod(0o311)
    (root / "closed" / "Windows").chmod(0o000)
    (root / "unsearched").chmod(0o000)
    try:
        found = [
            installation_root(str(root / folder))
            for folder in ("searched", "odd", "closed", "unsearched")
        ]
    finally:
        for folder in ("searched", "odd", "unsearched"):
            (root / folder).chmod(0o755)
        (root / "closed" / "Windows").chmod(0o755)
    # The usual spellings alone, where the folder cannot be read: on a volume
    # that folds case, any spelling is found.
    folds = (root / "ODD").exists()
    assert found == [True, folds, True, False]


def test_installations_fail_closed_below_a_windows_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``System32`` that cannot be looked at counts; a ``Windows`` that cannot does not.

    Below a ``Windows`` found, the root's other folders may be reached, so an
    error other than absence counts (it fails closed); a ``Windows`` that
    cannot be looked at is hidden only by a folder that cannot be searched.
    Staged by the look failing, on every platform (Windows' own errors
    included, which no permission of POSIX can stage there).
    """
    root = tree(tmp_path, ["drive/Windows/System32/"])
    drive = str(root / "drive")
    real = os.stat

    def failing(name: str) -> Callable[..., os.stat_result]:
        """``os.stat``, but for a path whose last name is ``name``, which cannot be looked at."""

        def look(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            """The status of ``path``, which cannot be looked at if it is named ``name``."""
            if os.path.basename(os.fspath(path)) == name:
                raise PermissionError(errno.EACCES, "denied", path)
            return real(path, *args, **kwargs)

        return look

    monkeypatch.setattr(os, "stat", failing("System32"))
    assert installation_root(drive)
    monkeypatch.setattr(os, "stat", failing("Windows"))
    assert not installation_root(drive)


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_walks_never_enter_installations_of_windows(backend: Any, tmp_path: Path) -> None:
    """A walk passes by, or stops at, the root of an installation of Windows that it meets.

    Told by its entries, naming it: a cleaning passes it by, a removal stops
    before anything is removed; a folder that holds a ``Windows`` without a
    ``System32`` is walked as any.
    """
    root = read_back(
        backend,
        tree(
            tmp_path,
            [
                "drive/wInDoWs/System32/",
                "drive/wInDoWs/a.temp",
                "drive/Users/Public/",
                "drive/Users/Public/b.temp",
                "lookalike/Windows/",
                "lookalike/Windows/c.temp",
                "d.temp",
            ],
        ),
    )
    looked = Protected(installations=True)
    cleaned = cleaning(backend, root, looked, remove=False)
    assert cleaned.removed == (str(root / "d.temp"), str(root / "lookalike" / "Windows" / "c.temp"))
    with pytest.raises(JunkCleanerIOError) as caught:
        removal(backend, root, looked, remove=True)
    assert caught.value.strerror == installation_words(str(root / "drive"))
    assert (root / "d.temp").exists()
    public = root / "drive" / "Users" / "Public"
    assert cleaning(backend, public, looked, remove=True).removed == (str(public / "b.temp"),)


class _Answering:
    """Just enough of a backend for a walk's telling of an installation: each answer given."""

    def __init__(
        self,
        opening: BaseException | None = None,
        listing: BaseException | list[str] | None = None,
        examining: BaseException | FileKind = FileKind.DIRECTORY,
    ) -> None:
        """Answer the opening of ``Windows``, its listing and the look at ``System32`` so."""
        self.opening, self.listing, self.examining = opening, listing, examining
        self.closed: list[str] = []

    def open_dir_at(self, directory: str, name: str) -> str:
        """The folder ``name``, unless the opening fails."""
        if self.opening is not None:
            raise self.opening
        return name

    def list(self, directory: str) -> list[str]:
        """The names of ``Windows``, unless its listing fails."""
        if isinstance(self.listing, BaseException):
            raise self.listing
        return ["System32"] if self.listing is None else self.listing

    def stat_at(self, directory: str, name: str) -> Any:
        """The status of ``System32``, unless the look fails."""
        if isinstance(self.examining, BaseException):
            raise self.examining
        return SimpleNamespace(kind=self.examining)

    def close(self, directory: str) -> None:
        """Note the closing of ``directory``."""
        self.closed.append(directory)


def test_walks_tell_installations_failing_closed() -> None:
    """A walk tells an installation from its listed entries, failing closed.

    Where a ``Windows`` cannot be opened or listed, or a ``System32`` in it
    cannot be looked at for another reason than its absence; a ``Windows``
    or a ``System32`` that is no folder is none; what a signal handler raises
    propagates; every ``Windows`` opened is closed.
    """

    def told(backend: _Answering, entries: tuple[str, ...] = ("readme", "WINDOWS")) -> bool:
        """The answer of the walk for a folder of ``entries``, through ``backend``."""
        held: Any = backend
        return _holds_windows(held, "drive", list(entries))

    assert told(_Answering())
    assert not told(_Answering(), ("readme", "Windows.old"))
    assert told(_Answering(opening=PermissionError(errno.EACCES, "denied")))
    assert not told(_Answering(opening=NotADirectoryError(errno.ENOTDIR, "not a folder")))
    assert told(_Answering(listing=PermissionError(errno.EACCES, "denied")))
    assert not told(_Answering(listing=["notes"]))
    assert not told(_Answering(examining=FileNotFoundError(errno.ENOENT, "gone")))
    assert told(_Answering(examining=PermissionError(errno.EACCES, "denied")))
    assert not told(_Answering(examining=FileKind.REGULAR_FILE))
    closing = _Answering(listing=["SYSTEM32"])
    assert told(closing)
    assert closing.closed == ["WINDOWS"]
    for failing in ("opening", "listing", "examining"):
        with pytest.raises(TimeoutError):
            told(_Answering(**{failing: TimeoutError()}))


def test_the_real_installation_of_windows_is_told() -> None:
    """The real system: no root of a POSIX system holds one; Windows' system drive does."""
    assert Protected.here().installations
    if sys.platform == "win32":  # pragma: windows only
        drive = os.path.dirname(os.path.normpath(os.environ["SYSTEMROOT"]))
        assert installation_root(drive), drive
    else:  # pragma: not windows
        assert not installation_root("/")


def test_paths_are_compared_by_their_keys() -> None:
    """On Windows without verbatim prefixes, one separator, lower case; elsewhere the path."""
    for path, key in (
        ("\\\\?\\C:\\Windows\\", "c:\\windows"),
        ("\\??\\C:\\Program Files", "c:\\program files"),
        ("\\\\?\\UNC\\server\\share\\x", "\\\\server\\share\\x"),
        ("C:/ProgramData/", "c:\\programdata"),
        ("C:\\ÉTÉ", "c:\\ÉtÉ"),
    ):
        assert key_of(path, windows=True) == key, path
    for path, key in (("/usr/", "/usr"), ("/", "/"), ("//", "/"), ("/a\\b", "/a\\b")):
        assert key_of(path, windows=False) == key, path


@pytest.mark.skipif(
    not sys.platform.startswith(("darwin", "linux")), reason="the folders of macOS and Linux"
)
def test_the_real_folders_of_unix_are_refused() -> None:  # pragma: not windows
    """``/usr`` and a folder inside it are refused by both checks; a folder in ``/tmp`` is not."""
    for target in ("/usr", "/usr/bin"):
        # On a system whose /bin is /usr/bin (the merged /usr of Debian, Ubuntu
        # and Fedora), /usr/bin is that folder by its identity, and the refusal
        # names /bin, the first listed folder that it is; /usr itself is named
        # only as /usr.
        names = {"/usr"} if target == "/usr" else {"/usr", "/bin"}
        for check in (check_clean, check_removable):
            with pytest.raises(JunkCleanerIOError) as caught:
                check(target)
            assert caught.value.errno == errno.EINVAL
            assert caught.value.strerror in {folder_words(name) for name in names}
    assert any(folder.shown == "/usr" for folder in Protected.here().folders)
    with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
        check_clean(temporary)


if sys.platform == "win32":  # pragma: windows only
    from junk_cleaner._windows import native

    def test_the_real_folders_of_windows_are_refused() -> None:
        """The folder of Windows and a folder inside it are refused by both checks."""
        windows = native().windows_directory()
        assert any(folder.shown == windows for folder in Protected.here().folders)
        for target in (windows, os.path.join(windows, "System32")):
            refused(functools.partial(check_clean, target), windows)
            refused(functools.partial(check_removable, target), windows)
