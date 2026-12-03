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
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    CleanOutcome,
    JunkCleanerIOError,
    Platform,
    RemoveOutcome,
    check_clean,
    check_removable,
)
from junk_cleaner._clean_dir import _clean, _clean_root, _SystemRoot
from junk_cleaner._is_junk import _Judge
from junk_cleaner._pending import _NO_PENDING
from junk_cleaner._remove_empty import _canonical as _walk_canonical
from junk_cleaner._remove_empty import _run
from junk_cleaner._system_folders import (
    ADMINISTRATIVE_SHARES,
    DATA_VOLUME,
    LINUX,
    LINUX_EXCEPTED,
    LOCAL_SERVERS,
    MACOS,
    MACOS_EXCEPTED,
    UNEXAMINED,
    WINDOWS_STANDARD,
    WINDOWS_VARIABLES,
    Guarded,
    Mirror,
    Mount,
    Protected,
    Shares,
    _canonical,
    _data_volume,
    _device_number,
    _listed,
    _mounts_here,
    _shares_here,
    escaped,
    examine,
    folder_words,
    key_of,
    mirrored,
    mounts_of,
    shared,
    shared_words,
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
    assert _shares_here("linux", {"COMPUTERNAME": "DESK-1"}) == Shares()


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
        Mount(0x0802, "/", "/"),
        Mount(0x0802, "/usr/share", "/mnt/my share"),
        Mount((259 << 8) | ((65_536 & 0xFFFF_FF00) << 12), "/@home", "/home"),
    ]
    assert mounts_of(text) == mounts
    assert mounts_of("1 1 8:1 /a\\134b\\9 /c - x y z")[0].root == "/a\\b\\9"
    assert mounts_of("1 1 8:1 /a\\777\\13 /c - x y z")[0].root == "/a\\777\\13"
    assert _device_number(0x1000, 0) == 0x1000 << 32
    table = tmp_path / "mountinfo"
    table.write_text(text, encoding="utf-8")
    assert _mounts_here(str(table)) == mounts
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
