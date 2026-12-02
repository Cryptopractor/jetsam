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
from collections.abc import Callable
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
from junk_cleaner._clean_dir import _clean
from junk_cleaner._remove_empty import _run
from junk_cleaner._system_folders import (
    LINUX,
    MACOS,
    MACOS_EXCEPTED,
    UNEXAMINED,
    WINDOWS_STANDARD,
    WINDOWS_VARIABLES,
    Guarded,
    Protected,
    _canonical,
    _listed,
    examine,
    folder_words,
    key_of,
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

    with pytest.raises(JunkCleanerIOError) as caught:
        protected.refuse(str(root), str(root), "x", (None, None), failing)
    assert (caught.value.errno, caught.value.strerror) == (errno.EINVAL, UNEXAMINED)
    Protected().refuse(str(root), str(root), "x", (None, None), failing)

    def missing(path: str) -> tuple[int | None, int | None]:
        """No folder is there."""
        raise FileNotFoundError(errno.ENOENT, "missing", path)

    protected.refuse(str(root), str(root), "x", (None, None), missing)
    by_path = Protected((Guarded(str(root), key_of(str(root), windows=WINDOWS), None, None),))
    with pytest.raises(JunkCleanerIOError) as found:
        by_path.refuse(str(root), str(root), "x", (None, None), missing)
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

        def failing(path: str, *, failure: Exception = failure) -> str:
            """Fail to resolve ``path``, as the system may."""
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
    assert _listed("darwin") == (list(MACOS), list(MACOS_EXCEPTED))
    assert _listed("linux") == (list(LINUX), [])
    assert _listed("freebsd14") == ([], [])
    windows = _listed("win32", lambda: r"C:\Windows", {})
    assert windows == (
        [r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData"],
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
        "ProgramW6432",
        "ProgramData",
        "ALLUSERSPROFILE",
    )
    assert WINDOWS_STANDARD == ("Windows", "Program Files", "Program Files (x86)", "ProgramData")
    usual = {
        "SystemRoot": r"C:\WINDOWS",
        "windir": r"C:\WINDOWS",
        "ProgramFiles": r"C:\Program Files",
        "ProgramW6432": r"C:\Program Files",
        "ProgramFiles(x86)": r"C:\Program Files (x86)",
        "ProgramData": r"C:\ProgramData",
        "ALLUSERSPROFILE": r"C:\ProgramData",
        "SystemDrive": "C:",
    }
    assert windows_folders(lambda: r"C:\Windows", usual) == [
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
    ]
    assert windows_folders(lambda: r"\\?\D:\Windows", {}) == [
        r"\\?\D:\Windows",
        r"D:\Program Files",
        r"D:\Program Files (x86)",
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
        r"E:\ProgramData",
    ]
    assert windows_folders(unknown, {"SystemDrive": "G:"})[0] == r"G:\Windows"
    assert windows_folders(lambda: "Windows", {}) == [
        "Windows",
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
    ]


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
