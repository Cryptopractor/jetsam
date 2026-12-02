# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The folders of the operating system and of installed software, which a
# removal and a cleaning refuse as their target, or as a folder their target
# lies inside, and never enter (decision S2 of the review of 0.4.0): the
# counterpart of src/remove_empty/system_folders.rs.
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

r"""The folders of the operating system and of installed software.

The owner's decision S2 of 2nd December 2026, recorded in the review of
0.4.0: refusing only the root of the system left ``clean_dir`` of
``C:\Windows``, ``C:\Program Files`` and ``/usr`` accepted, where the
default rules would delete the ``desktop.ini`` files that give system
folders their appearance, old ``.tmp`` files and the contents of programs'
``__pycache__`` folders.

A removal and a cleaning refuse a target that is, or lies inside, one of
these folders, and a walk never enters a folder with the identity of one of
them:

- **Windows:** the folder of Windows, as the system reports it
  (``GetSystemWindowsDirectoryW``) and as the variables ``SystemRoot`` and
  ``windir`` give it; ``Program Files``, ``Program Files (x86)`` and
  ``ProgramData``, as the variables ``ProgramFiles``, ``ProgramFiles(x86)``,
  ``ProgramW6432``, ``ProgramData`` and ``ALLUSERSPROFILE`` give them; and
  the four by their standard names on the system's drive: the union of all
  of them (:func:`windows_folders`).
- **macOS:** :data:`MACOS`, except the users' temporary folders inside
  ``/private`` (:data:`MACOS_EXCEPTED`), and so ``/tmp``, ``/var/tmp`` and
  ``$TMPDIR``, which lead there.
- **Linux:** :data:`LINUX`, those that exist.
- Elsewhere none.

Home folders, other drives and mounted volumes stay cleanable.

A target is compared with them by identity (device and identity on it),
which links, firmlinks, bind mounts and ``subst`` drives do not change, and
by canonical path: the target itself, by the identity of the directory that
was examined, and then every folder above it, from the path at which its
parent was found to lie (the path read back from the parent opened), each
examined by its path. The first of them that is an excepted folder lets the
target be, and the first that is one of the folders refuses it, naming that
folder (:func:`folder_words`). A folder above the target that cannot be
examined refuses it (:data:`UNEXAMINED`): it fails closed (one that is not
there is compared by its path alone). Both are
:class:`~junk_cleaner.exceptions.JunkCleanerIOError` (``EINVAL``).

The folders are examined through the platform's own means (:func:`examine`:
``os.stat`` on POSIX, the Windows engine's handles on Windows), never
through the backend of the walk, so that what a test stages through its
backend does not change them; the identity of the target, and of each folder
met in the walk, is the backend's. As the Rust crate's
``remove_empty::system_folders``.
"""

from __future__ import annotations

import errno
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, TypeAlias

from .exceptions import JunkCleanerIOError

#: The folders of macOS that a target may be neither, nor lie inside: the
#: system, its libraries, its programs and the installed ones (``/opt``, where
#: MacPorts lives in ``/opt/local``, as ``Program Files`` on Windows), and
#: ``/private``, which holds ``/etc`` and ``/var`` (but see
#: :data:`MACOS_EXCEPTED`).
MACOS: Final = (
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/private",
    "/Applications",
    "/opt",
)

#: The users' temporary folders inside ``/private``, which stay cleanable, with
#: all that lies inside them (and so ``/tmp``, ``/var/tmp`` and ``$TMPDIR``,
#: which lead there).
MACOS_EXCEPTED: Final = ("/private/tmp", "/private/var/tmp", "/private/var/folders")

#: The folders of Linux that a target may be neither, nor lie inside: the
#: system, its libraries, its configuration, its boot files, installed
#: software, its variable data and its virtual file systems (those that exist
#: on the system).
LINUX: Final = (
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

#: The variables of the environment of Windows that name a folder of the
#: system or of installed software, in the order in which they are read.
WINDOWS_VARIABLES: Final = (
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
)

#: The standard names of those folders on the system's drive.
WINDOWS_STANDARD: Final = ("Windows", "Program Files", "Program Files (x86)", "ProgramData")

#: The refusal of a target above which a folder cannot be examined: it cannot
#: be shown to lie outside the folders of the system (it fails closed). The
#: same words as the Rust crate's.
UNEXAMINED: Final = (
    "a folder above it cannot be examined, so it cannot be shown to lie outside "
    "the folders of the operating system and of installed software"
)

#: The identity of a folder: its device and its identity on that device, each
#: where known.
Identity: TypeAlias = "tuple[int | None, int | None]"

#: Examines the folder at a path, following links: its identity, or an
#: :class:`OSError`.
Examine: TypeAlias = Callable[[str], "tuple[int | None, int | None]"]


def folder_words(folder: str) -> str:
    """The words of the refusal of a target that is, or lies inside, the folder ``folder``.

    Also of a folder with its identity met in a walk. The same words as the
    Rust crate's.
    """
    return (
        f"it is a folder of the operating system or of installed software ({folder}), "
        "or lies inside one; clean or remove a folder of your own instead"
    )


def _drive_of(path: str) -> str | None:
    r"""The drive (``C:``, its letter as given) of a path of Windows, plainly or verbatim written.

    ``\\?\C:\`` and ``\??\C:\`` included; None for any other.
    """
    for prefix in ("\\\\?\\", "\\??\\"):
        if path.startswith(prefix):
            path = path[len(prefix) :]
            break
    letter = path[:1]
    if path[1:2] == ":" and letter.isascii() and letter.isalpha():
        return path[:2]
    return None


def windows_folders(windows_directory: Callable[[], str], environ: Mapping[str, str]) -> list[str]:
    """The folders of Windows, from the folder of Windows the system reports and the environment.

    That folder (``windows_directory``: ``GetSystemWindowsDirectoryW``,
    where it can be had); the folder that each of :data:`WINDOWS_VARIABLES`
    names in ``environ``; and :data:`WINDOWS_STANDARD` on the system's
    drive: the drive of the folder of Windows, else of ``SystemRoot`` or
    ``windir``, else ``SystemDrive``, else ``C:``, so that the standard
    folders are refused wherever nothing says where the system lies (it
    fails closed). Each once, by its key; an empty value names nothing.
    Pure, so that it is tested on every platform. As the Rust crate's.
    """
    try:
        folder = windows_directory()
    except OSError:
        folder = ""
    given = [folder, *(environ.get(name, "") for name in WINDOWS_VARIABLES)]
    given = [value for value in given if value]
    drive = next(
        (found for found in map(_drive_of, given[:3]) if found is not None),
        None,
    ) or _drive_of(environ.get("SystemDrive", ""))
    standard = [f"{drive or 'C:'}\\{name}" for name in WINDOWS_STANDARD]
    folders: list[str] = []
    for value in [*given, *standard]:
        key = key_of(value, windows=True)
        if all(key_of(found, windows=True) != key for found in folders):
            folders.append(value)
    return folders


#: ASCII letters in upper case, made lower case: the case that Windows folds in
#: a key (see :func:`key_of`), as the Rust crate folds it.
_ASCII_LOWER: Final = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def key_of(path: str, *, windows: bool) -> str:
    r"""The key by which ``path`` is compared with the folders.

    On Windows (``windows``) without its verbatim prefix (``\\?\``,
    ``\??\``, and ``\\?\UNC\`` for ``\\``), with ``\`` for ``/``, ASCII
    letters in lower case and no separator at its end; elsewhere the path,
    with no ``/`` at its end but for the root. Both forms are built on every
    platform, so that the decision is tested everywhere. As the Rust crate's.
    """
    if not windows:
        key = path
        while len(key) > 1 and key.endswith("/"):
            key = key[:-1]
        return key
    key = path.replace("/", "\\").translate(_ASCII_LOWER)
    if key.startswith("\\\\?\\unc\\"):
        key = "\\\\" + key[len("\\\\?\\unc\\") :]
    else:
        for prefix in ("\\\\?\\", "\\??\\"):
            if key.startswith(prefix):
                key = key[len(prefix) :]
                break
    return key.rstrip("\\")


#: Whether the keys of this platform are those of Windows.
_WINDOWS: Final = sys.platform == "win32"


@dataclass(frozen=True, slots=True)
class Guarded:
    """A folder of the system, or an excepted one, as a target is compared with it."""

    shown: str
    """The folder as listed, which a refusal names."""
    key: str
    """The key of its canonical path (of its path as listed, where it cannot be made canonical)."""
    device: int | None
    """Its device, unknown where it cannot be examined."""
    inode: int | None
    """Its identity on that device, unknown where it cannot be examined."""

    def is_(self, key: str, identity: Identity) -> bool:
        """Whether the folder of ``key`` and ``identity`` is this one: the same identity, or key."""
        device, inode = identity
        return (
            device is not None
            and inode is not None
            and (device, inode) == (self.device, self.inode)
        ) or self.key == key


def _canonical(path: str) -> str:
    """The canonical path of ``path``, links resolved, or the path itself where it has none."""
    try:
        return os.path.realpath(path)
    except (OSError, ValueError):
        return path


def _guard(paths: Sequence[str], examine: Examine) -> tuple[Guarded, ...]:
    """The folders ``paths``, each that exists, examined through ``examine`` and made canonical.

    One that is not there is left out; one that cannot be examined is kept
    with its key alone.
    """
    guarded: list[Guarded] = []
    for path in paths:
        try:
            device, inode = examine(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            device, inode = None, None
        guarded.append(Guarded(path, key_of(_canonical(path), windows=_WINDOWS), device, inode))
    return tuple(guarded)


@dataclass(frozen=True, slots=True)
class Protected:
    """The folders of the system and the excepted folders inside them.

    As a removal and a cleaning compare targets and folders with them. As
    the Rust crate's ``Protected``; empty by default, which refuses nothing.
    """

    folders: tuple[Guarded, ...] = ()
    """The folders of the operating system and of installed software."""
    excepted: tuple[Guarded, ...] = ()
    """The folders inside them that stay cleanable."""

    @classmethod
    def seen(cls, folders: Sequence[str], excepted: Sequence[str], examine: Examine) -> Protected:
        """The folders ``folders`` and the excepted folders ``excepted``, as they are found now."""
        return cls(_guard(folders, examine), _guard(excepted, examine))

    @classmethod
    def here(cls) -> Protected:
        """The folders of this platform (see the module docs), as they are found on it now."""
        folders, excepted = _listed()
        return cls.seen(folders, excepted, examine)

    def holding(self, device: int | None, inode: int | None) -> Guarded | None:
        """The folder of the system with this identity, both known, if any.

        What a walk never enters. As the Rust crate's ``holding``.
        """
        if device is None or inode is None:
            return None
        return next(
            (folder for folder in self.folders if (device, inode) == (folder.device, folder.inode)),
            None,
        )

    def refuse(
        self,
        shown: str,
        location: str,
        name: str,
        identity: Identity,
        examine: Examine,
    ) -> None:
        """Refuse the target ``shown`` if it is, or lies inside, one of the folders.

        The target is named ``name`` in its parent, which lies at
        ``location``, and has the identity ``identity``; every folder above
        it is examined through ``examine``, and one that cannot be examined
        refuses it (one that is not there, as a path read back from a folder
        that has since been moved may name, is compared by its path alone:
        no folder of the system is missing). Nothing is examined when there
        are no folders.

        Raises:
            JunkCleanerIOError: ``EINVAL``, with :func:`folder_words` of the
                folder found, or :data:`UNEXAMINED`.
        """
        if not self.folders:
            return
        chain: list[tuple[str, Identity]] = [(os.path.join(location, name), identity)]
        folder = location
        while True:
            try:
                found = examine(folder)
            except FileNotFoundError:
                # No identity: compared by its path alone (no folder of the
                # system is missing).
                found = (None, None)
            except (OSError, ValueError) as error:
                raise JunkCleanerIOError(errno.EINVAL, UNEXAMINED, shown) from error
            chain.append((folder, found))
            above = os.path.dirname(folder)
            if above == folder:
                break
            folder = above
        for path, seen in chain:
            key = key_of(path, windows=_WINDOWS)
            if any(excepted.is_(key, seen) for excepted in self.excepted):
                return
            for guarded in self.folders:
                if guarded.is_(key, seen):
                    raise JunkCleanerIOError(errno.EINVAL, folder_words(guarded.shown), shown)


if sys.platform == "win32":  # pragma: windows only

    def examine(path: str) -> tuple[int | None, int | None]:
        """The identity of the folder at ``path``, following links, as the Windows engine reads it.

        The volume serial number and file identifier of ``FileIdInfo``,
        which ``os.stat`` of Python 3.11 does not give.
        """
        from ._remove_empty import _default_backend  # noqa: PLC0415 - imports this module

        meta = _default_backend().stat_path(path)
        return meta.device, meta.inode

    def _windows_directory() -> str:
        """``GetSystemWindowsDirectoryW``: the folder of Windows, the system's own."""
        from ._windows import native  # noqa: PLC0415 - Windows alone

        return native().windows_directory()

else:  # pragma: not windows

    def examine(path: str) -> tuple[int | None, int | None]:
        """The identity of the folder at ``path``, following links: ``os.stat``'s.

        Its device and inode, as the descriptor backend reads them.
        """
        status = os.stat(path)
        return status.st_dev, status.st_ino

    def _windows_directory() -> str:
        """No folder of Windows off Windows."""
        raise OSError(errno.ENOSYS, "there is no folder of Windows here")


def _listed(
    platform: str = sys.platform,
    windows_directory: Callable[[], str] = _windows_directory,
    environ: Mapping[str, str] = os.environ,
) -> tuple[list[str], list[str]]:
    """The folders of ``platform``, and the excepted folders inside them.

    On macOS :data:`MACOS` and :data:`MACOS_EXCEPTED`; on Linux :data:`LINUX`;
    on Windows :func:`windows_folders`, from ``windows_directory`` and
    ``environ``; elsewhere none.
    """
    if platform == "darwin":
        return list(MACOS), list(MACOS_EXCEPTED)
    if platform.startswith("linux"):
        return list(LINUX), []
    if platform == "win32":
        return windows_folders(windows_directory, environ), []
    return [], []


__all__ = [
    "LINUX",
    "MACOS",
    "MACOS_EXCEPTED",
    "UNEXAMINED",
    "WINDOWS_STANDARD",
    "WINDOWS_VARIABLES",
    "Guarded",
    "Protected",
    "examine",
    "folder_words",
    "key_of",
    "windows_folders",
]
