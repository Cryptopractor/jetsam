# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# remove_empty_dir and check_removable: removal of a directory tree that holds
# nothing but junk, and the check that predicts it. The algorithm mirrors the
# Rust crate jetsam step for step.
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

"""Removal of directory trees that hold nothing but junk.

The algorithm mirrors the Rust crate ``jetsam`` (``src/remove_empty/walk.rs``)
step for step, and is written once for both backends. It has two phases:

1. **Check.** The whole tree is walked and nothing is changed. Every entry
   must be junk:

   - a regular file whose name is junk, or a companion (``._NAME``) or a
     describer (``.DS_Store``), which are junk once everything else in their
     directory is (see below);
   - a directory whose name is a junk directory or a describer
     (``.AppleDouble``, ``@eaDir``), which is entered and removed whole,
     whatever it holds;
   - with ``recursive``, any other directory, entered and judged entry by
     entry; without it, such a directory is refused;

   and anything else is refused: a file that is not junk, a directory listed
   as unsafe (``.Trashes``), a symbolic link, a special file, a mount point.
   The refusals that can be predicted are predicted here too: directories
   this process may not modify, macOS flags, sticky directories, access
   control lists that deny a deletion (of macOS, and of Windows through the
   handle backend), and Windows read-only files and folders. If anything is
   refused, the error names the first offending entry and nothing has been
   removed.
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed: only junk is unlinked, and directories are
   removed with ``rmdir``, which refuses a directory that is not empty. Junk
   that appears meanwhile is removed after a bounded relisting; anything
   else stops the removal.

Nothing that is not junk is ever removed. If the tree changes, or the system
refuses what could not be predicted, after removal has begun, the error is
:class:`~junk_cleaner.exceptions.IncompleteRemovalError`. Entries are taken
depth first in the bytewise order of their names, so the first offending
entry reported is the one the Rust crate reports.

Companions and describers during a removal: a companion ``._NAME`` holds the
metadata of ``NAME``, and a describer (``.DS_Store``, ``.AppleDouble``,
``@eaDir``) holds metadata about the other entries of its directory. In a
tree that does not change, both are junk during a removal: whatever they
describe is in the same directory, where it must itself pass the check or
the whole removal is refused. A tree can change, though, so phase 2 takes
the entries of each directory in three groups, ordinary entries first, then
companions, then describers (bytewise within each), and makes sure of each
group as it goes:

- just before a companion is unlinked, its ``NAME`` is looked for again; if
  it is there and is not junk (it arrived after the check), the companion
  stays and the removal stops (:attr:`NonJunkReason.ACCOMPANIES`);
- before the first describer is removed, the directory is listed again, and
  anything that arrived meanwhile is dealt with first, so a describer goes
  only when nothing it could describe is left.

What remains is the instant between the last look and the removal itself,
which no program can close on a live file system.

Junk directories are removed whole only when met *inside* the tree. Named as
the target itself, a junk directory is judged entry by entry like any other
(``.AppleDouble`` describes the files beside it, which may still exist). A
directory listed as unsafe is refused as the target in any ASCII case of its
name (a case-insensitive volume opens ``.Trashes`` for ``.trashes``), and so
is any directory inside one (:attr:`NonJunkReason.INSIDE_UNSAFE`).

Mount points: the status of every directory is read again from what was
actually opened, and compared with its parent (the device, and on Linux
the mount ID, which tells a bind mount of the same file system apart) and
with the status read before opening (the inode: a directory replaced in
between is refused rather than judged by a name that is no longer its own).
The target is compared with its parent in each phase.

Backends (see :mod:`junk_cleaner._backend`). On POSIX systems every
operation works relative to an open directory descriptor (``dir_fd``) and
never follows a symbolic link, so a directory replaced by a link during a
removal cannot redirect it: the technique the Rust standard library adopted
after CVE-2022-21658. On Windows the same is done through directory handles
(:mod:`junk_cleaner._windows`, through ctypes, as the Rust crate does
through cap-std): every entry is opened by its single name relative to the
handle of its directory, never following a junction, a symbolic link or any
other reparse point, checked, and deleted through a handle to that very
object, so a junk directory swapped for a junction in mid-removal cannot
send the removal outside the tree (finding C2 of the hostile review of 30th
November 2026).

A third, path-based backend (:class:`PathBackend`) is the tests' second
backend on every platform, and the backend of any platform that has
neither. It cannot give that guarantee: every operation resolves its path
afresh. As a stop-gap it verifies, before every listing and every unlink or
rmdir, that each directory from the parent of the target down to the
directory concerned is still the directory it opened (the same device and
file ID, and, below the parent, a real directory, not a link, junction or
other reparse point), and refuses otherwise. **What this does not close**
is the instant between that verification and the operation it guards: a
directory swapped for a junction in that instant still redirects that one
operation, and inside a junk directory, where every regular file is junk
whatever its name, that one operation could delete a file outside the tree
(the tests stage exactly that, as the control of the Windows backend's). On
a file system that reports no file IDs (zero for every file), the identity
part of the verification cannot tell directories apart and only the test
for links remains.
"""

from __future__ import annotations

import enum
import errno
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from typing import Any, Final, Generic

from ._backend import Backend, D, Meta
from ._data import Rule, directories
from ._is_junk import (
    FileKind,
    PathArg,
    Verdict,
    _classify_bytes,
    _classify_directory_bytes,
    _companion_target,
    _disposable_by_name,
    _kind_of,
    _os_path,
)
from .exceptions import (
    ContainsNonJunkError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    PathNotFoundError,
)
from .exceptions import NotADirectoryError as NotADirectory

if sys.platform == "win32":  # pragma: windows only
    # The system calls of the Windows backend exist on Windows alone; the
    # backend itself is portable (it is tested everywhere against a model).
    from ._windows import WindowsBackend, native

#: How many times a directory found not empty at removal, or holding more
#: than describers when its describers are due, is listed again.
MAX_RELISTS: Final = 3

#: The macOS flags that make an entry impossible to remove
#: (UF_IMMUTABLE, UF_APPEND, SF_IMMUTABLE and SF_APPEND).
_BLOCKING_FLAGS: Final = stat.UF_IMMUTABLE | stat.UF_APPEND | stat.SF_IMMUTABLE | stat.SF_APPEND

#: ``_DELETE_OK`` of macOS ``<sys/unistd.h>``: the access mode that asks
#: whether an entry may be deleted, access control lists included.
_DELETE_OK: Final = 0x1000

#: The message of a refusal that an access check predicts.
_DENIED: Final = "the system denies its deletion (an access control list, for example)"
#: The message of a directory replaced between its status and its opening.
_REPLACED: Final = "it was replaced while it was being examined"
#: The message of a target, or a subdirectory, on another file system.
_MOUNTED: Final = "it is the mount point of another file system"


@dataclass(frozen=True, slots=True)
class RemoveOutcome:
    """What a removal removed (or, from :func:`check_removable`, would remove)."""

    directories_removed: int = 0
    """The directories removed, the directory given included."""
    files_removed: int = 0
    """The junk files removed."""

    @property
    def total(self) -> int:
        """The number of entries removed, directories and files together."""
        return self.directories_removed + self.files_removed

    def __str__(self) -> str:
        """Describe the counts in words, such as ``1 directory, 3 files``."""
        directories = "directory" if self.directories_removed == 1 else "directories"
        files = "file" if self.files_removed == 1 else "files"
        return f"{self.directories_removed} {directories}, {self.files_removed} {files}"


def _meta_of(
    status: os.stat_result, platform: str = sys.platform, mount: int | None = None
) -> Meta:
    """Convert a stat result into :class:`Meta`, as the Rust backends do."""
    kind = _kind_of(status)
    windows = platform == "win32"
    if platform == "darwin":
        immutable = bool((getattr(status, "st_flags", 0) or 0) & _BLOCKING_FLAGS)
    elif windows:
        # A read-only Windows file cannot be deleted, nor can a read-only
        # folder (Explorer marks a folder customised with desktop.ini so).
        attributes = getattr(status, "st_file_attributes", 0) or 0
        immutable = kind in (FileKind.REGULAR_FILE, FileKind.DIRECTORY) and bool(
            attributes & stat.FILE_ATTRIBUTE_READONLY
        )
    else:
        # Linux keeps its immutable attribute out of stat; a refusal then
        # surfaces when the removal is attempted.
        immutable = False
    # On Windows only the path backend reads a stat result, and the Rust
    # crate's path backend gets no device, inode or owner from its standard
    # library; None makes the checks that use them pass rather than guess,
    # and keeps both implementations giving the same answers. (The handle
    # backend of Windows reads the volume serial number and the file
    # identifier from its handles; see junk_cleaner._windows.)
    return Meta(
        kind=kind,
        device=None if windows else status.st_dev,
        inode=None if windows else status.st_ino,
        mount=mount,
        owner=None if windows else status.st_uid,
        sticky=not windows and bool(status.st_mode & stat.S_ISVTX),
        immutable=immutable,
    )


def _removal_blocker(directory: Meta, entry: Meta, euid: int | None) -> str | None:
    """Predict whether removing ``entry`` from ``directory`` will be refused, and why.

    This catches the predictable refusals (flags and the sticky bit) before
    anything is removed. It cannot catch every one: the Linux immutable
    attribute, for example, is invisible to stat.
    """
    if entry.immutable:
        return "it is marked read-only, immutable or append-only"
    if directory.immutable:
        return "its directory is marked immutable or append-only"
    # In a sticky directory only the superuser, the directory's owner and the
    # entry's owner may remove the entry; without owners the rule cannot apply.
    if (
        directory.sticky
        and euid is not None
        and directory.owner is not None
        and entry.owner is not None
        and euid not in (0, directory.owner, entry.owner)
    ):
        return "its directory is sticky and it belongs to another user"
    return None


def _differ(first: int | None, second: int | None) -> bool:
    """Whether two values are both known and differ."""
    return first is not None and second is not None and first != second


def _same(first: int | None, second: int | None) -> bool:
    """Whether two values are both known and equal."""
    return first is not None and second is not None and first == second


def _unsafe_by_identity(backend: Backend[D], parent: D, target: Meta) -> Rule | None:
    """Return the unsafe directory rule whose exact name, in ``parent``, finds ``target``.

    A volume may reach one directory under many spellings: a case-insensitive
    one folds Unicode case (``.Trashes`` spelled with a long s, U+017F, in
    place of its s opens ``.Trashes``),
    and Windows resolves 8.3 short names. No comparison of names can foresee
    them all, so the directory each unsafe rule names exactly is compared
    with the target by identity (device and inode), where the platform gives
    one, as the Rust crate does.
    """
    for rule in directories():
        if rule.safe:
            continue
        try:
            meta = backend.stat_at(parent, rule.key)
        except (OSError, ValueError):
            # No such directory beside the target, or none that can be read:
            # it cannot be the target.
            continue
        if (
            meta.kind is FileKind.DIRECTORY
            and _same(meta.device, target.device)
            and _same(meta.inode, target.inode)
        ):
            return rule
    return None


def _crosses(parent: Meta, child: Meta) -> bool:
    """Whether ``child`` lies on another file system than ``parent``.

    Another device, or (a bind mount of the same file system) another mount.
    """
    return _differ(parent.device, child.device) or _differ(parent.mount, child.mount)


#: Whether the platform offers every function the descriptor backend needs.
_USE_FD: Final = (
    {os.open, os.stat, os.unlink, os.rmdir} <= os.supports_dir_fd
    and os.scandir in os.supports_fd
    and os.stat in os.supports_follow_symlinks
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
)
#: Whether os.access can work relative to a directory descriptor.
_ACCESS_AT: Final = os.access in os.supports_dir_fd
#: Whether the deletion of an entry can be asked about relative to a
#: descriptor (macOS only, without following a link), and by path.
_DELETE_AT: Final = (
    sys.platform == "darwin"
    and os.access in os.supports_dir_fd
    and os.access in os.supports_follow_symlinks
)
_DELETE_BY_PATH: Final = sys.platform == "darwin" and os.access in os.supports_follow_symlinks


def _denied() -> PermissionError:  # pragma: not windows
    """The error of a deletion that the system says it will refuse."""
    return PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def _mount_id(
    directory: int, platform: str = sys.platform, fdinfo: str = "/proc/self/fdinfo"
) -> int | None:
    """The mount ID of the open directory ``directory`` on Linux, or None.

    The Rust crate asks ``statx`` for ``STATX_MNT_ID``; Python has no
    ``statx``, and reads the same number from the ``mnt_id`` line of
    ``/proc/self/fdinfo/<fd>`` (Linux 3.15 and later), which describes the
    open descriptor itself, whatever has happened to its name. Other
    systems have no mount ID (their mount points have devices of their
    own), and a kernel or a sandbox that does not say leaves it unknown, in
    which case only the device is compared.
    """
    if platform not in ("linux", "android"):
        return None
    try:
        with open(os.path.join(fdinfo, str(directory)), encoding="ascii") as lines:
            for line in lines:
                key, _, value = line.partition(":")
                if key == "mnt_id":
                    return int(value)
    except (OSError, ValueError):
        return None
    return None


#: Why the descriptor backend refuses to run on Windows (it is never chosen
#: there: see :func:`_default_backend`).
_NO_DESCRIPTORS: Final = "Windows has no directory descriptors; FdBackend is for POSIX systems"


class FdBackend:  # pragma: not windows
    """The POSIX backend: directory descriptors and the ``dir_fd`` functions."""

    def open_dir(self, path: str) -> int:
        """Open a directory by path."""
        # The test of sys.platform is one that mypy follows: checking as
        # Windows, it leaves the POSIX calls unchecked, and the raise below
        # (Windows has no directory descriptors; the handle backend serves
        # it, and this backend is never chosen there) is all it sees.
        if sys.platform != "win32":
            # Only the parent of the target is opened by path, following links as
            # a path through a linked folder should. O_DIRECTORY makes the open
            # fail if a file was swapped in; Python opens descriptors
            # non-inheritable (PEP 446).
            return os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        raise OSError(errno.ENOSYS, _NO_DESCRIPTORS, path)  # pragma: windows only

    def open_dir_at(self, directory: int, name: str) -> int:
        """Open a subdirectory, refusing a symbolic link."""
        # The test of sys.platform is one that mypy follows: checking as
        # Windows, it leaves the POSIX calls unchecked, and the raise below
        # (Windows has no directory descriptors; the handle backend serves
        # it, and this backend is never chosen there) is all it sees.
        if sys.platform != "win32":
            # O_NOFOLLOW makes a symbolic link fail (ELOOP) instead of being
            # followed, and dir_fd resolves the name inside the open directory: a
            # directory swapped for a link mid-removal cannot redirect the removal
            # outside the tree.
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            return os.open(name, flags, dir_fd=directory)
        raise OSError(errno.ENOSYS, _NO_DESCRIPTORS, name)  # pragma: windows only

    def stat_at(self, directory: int, name: str) -> Meta:
        """Read the metadata of an entry without following it."""
        # fstatat without following: a link reports itself, never its target.
        return _meta_of(os.stat(name, dir_fd=directory, follow_symlinks=False))

    def stat_dir(self, directory: int) -> Meta:
        """Read the metadata of an open directory, with its mount on Linux."""
        # The very directory the descriptor holds, whatever its name has become.
        return _meta_of(os.fstat(directory), mount=_mount_id(directory))

    def list(self, directory: int) -> list[str]:
        """List a directory (scandir rewinds the shared position when it closes)."""
        # scandir on a descriptor duplicates it and rewinds the shared position when
        # it closes, so the same directory can be listed again after a refused rmdir.
        with os.scandir(directory) as entries:
            return [entry.name for entry in entries]

    def unlink_at(self, directory: int, name: str) -> None:
        """Remove a file."""
        # unlink never removes a directory, and removes a link rather than its target.
        os.unlink(name, dir_fd=directory)

    def rmdir_at(self, directory: int, name: str) -> None:
        """Remove an empty directory."""
        # rmdir refuses a directory that is not empty: the atomic last line of defence
        # against something that arrived after the directory's entries were dealt with.
        os.rmdir(name, dir_fd=directory)

    def check_writable(self, directory: int) -> None:
        """Raise an OSError if entries of the directory cannot be removed.

        os.access answers only yes or no, where the Rust crate's ``accessat``
        reports why: a refusal on a read-only file system is reported as
        EROFS, as the kernel would, and any other as EACCES.
        """
        # Removing entries needs write and search permission on the directory; where
        # faccessat is missing, the refusal surfaces when the removal is attempted.
        if _ACCESS_AT and not os.access(".", os.W_OK | os.X_OK, dir_fd=directory):
            code = errno.EROFS if _read_only(directory) else errno.EACCES
            raise OSError(code, os.strerror(code))

    def check_deletable(self, directory: int, name: str) -> None:
        """Raise PermissionError if macOS says the entry may not be deleted."""
        # _DELETE_OK asks the very question, access control lists included, and
        # follow_symlinks=False asks about a link itself (AT_SYMLINK_NOFOLLOW).
        # The access control lists of macOS (see _DELETE_AT): measured there.
        if _DELETE_AT and not os.access(  # pragma: macos only
            name, _DELETE_OK, dir_fd=directory, follow_symlinks=False
        ):
            # os.access hides why: an entry that has vanished meanwhile is not a
            # refusal (the Rust crate ignores ENOENT here), anything else is.
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise _denied()

    def effective_uid(self) -> int | None:
        """The effective user of this process (none on Windows, as the handle backend says)."""
        # Assigned in two arms, so that mypy, checking as Windows (which has
        # no os.geteuid), sees only the first and, checking as POSIX, only
        # the second.
        if sys.platform == "win32":  # pragma: windows only
            user = None
        else:  # pragma: not windows
            user = os.geteuid()
        return user

    def close(self, directory: int) -> None:
        """Close a directory descriptor."""
        os.close(directory)


def _read_only(directory: int) -> bool:  # pragma: not windows
    """Whether the file system holding the open ``directory`` is mounted read-only."""
    try:
        # Windows has no statvfs (and never reaches this); written as a test
        # of the platform that mypy follows, so that it checks the rest as POSIX.
        return sys.platform != "win32" and bool(os.fstatvfs(directory).f_flag & os.ST_RDONLY)
    except OSError:
        return False


@dataclass(frozen=True, slots=True)
class _Identity:
    """A directory as the path backend opened it: its path and its identity."""

    path: str
    """The path by which it was opened."""
    device: int
    """The device (volume) that held it (``st_dev``)."""
    inode: int
    """Its file ID on that device (``st_ino``)."""


@dataclass(frozen=True, slots=True)
class _PathDir:
    """An open directory of the path backend: a path, and how it was reached."""

    path: str
    """The path of the directory."""
    anchor: _Identity
    """The directory opened by path, following links (the parent of the target)."""
    chain: tuple[_Identity, ...]
    """Each directory opened by name since, down to this one, never followed."""


def _replaced(identity: _Identity) -> OSError:
    """The error of a directory of the path backend that is no longer the one opened."""
    return OSError(
        None,
        f"the directory '{identity.path}' is no longer the one that was opened: "
        "it was replaced, or swapped for a link, during the removal",
    )


def _verify_identity(identity: _Identity, *, follow: bool) -> None:
    """Raise unless ``identity.path`` is still the very directory that was opened.

    ``follow`` reads the status through links, as the parent of the target
    was opened; otherwise the path must name a real directory itself, not a
    link, a junction or another reparse point.
    """
    path = _os_path(identity.path)
    try:
        status = os.stat(path) if follow else os.lstat(path)
    except OSError as error:
        raise _replaced(identity) from error
    if _kind_of(status) is not FileKind.DIRECTORY or (status.st_dev, status.st_ino) != (
        identity.device,
        identity.inode,
    ):
        raise _replaced(identity)


class PathBackend:
    """The portable backend: paths and the os functions that take them.

    Every entry is examined without following symbolic links and checked
    again just before it is removed, and Windows reparse points (junctions,
    links and placeholders) are never entered. Before every listing and every
    removal, each directory from the parent of the target down is verified
    to be still the one opened (see the module documentation for what this
    does and does not close). On Windows every path is given the verbatim
    form that has no length limit, as the Rust standard library gives it.

    No platform that has directory handles uses it by default: POSIX systems
    use :class:`FdBackend` and Windows the handle-based backend of
    :mod:`junk_cleaner._windows`. It remains the tests' second backend
    everywhere, as the path-based backend of the Rust crate does.
    """

    def open_dir(self, path: str) -> _PathDir:
        """Check that a path is a directory, following links, and record which it is."""
        # "Opening" by path is checking that the path is a directory (following links,
        # as for the parent of the target), and remembering its identity.
        status = os.stat(_os_path(path))
        if not stat.S_ISDIR(status.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        return _PathDir(path, _Identity(path, status.st_dev, status.st_ino), ())

    def open_dir_at(self, directory: _PathDir, name: str) -> _PathDir:
        """Check that an entry is a directory, without following it, and record which it is."""
        path = os.path.join(directory.path, name)
        # lstat: a link (or a Windows junction) is refused rather than entered. A
        # component above this one could be swapped for a link later; the verification
        # before each listing and removal is what notices it.
        status = os.lstat(_os_path(path))
        if _kind_of(status) is not FileKind.DIRECTORY:
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        identity = _Identity(path, status.st_dev, status.st_ino)
        return _PathDir(path, directory.anchor, (*directory.chain, identity))

    def stat_at(self, directory: _PathDir, name: str) -> Meta:
        """Read the metadata of an entry without following it."""
        return _meta_of(os.lstat(_os_path(os.path.join(directory.path, name))))

    def stat_dir(self, directory: _PathDir) -> Meta:
        """Read the metadata of a directory."""
        return _meta_of(os.stat(_os_path(directory.path)))

    def list(self, directory: _PathDir) -> list[str]:
        """List a directory, once it is verified to be the one opened."""
        self._verify(directory)
        return os.listdir(_os_path(directory.path))

    def unlink_at(self, directory: _PathDir, name: str) -> None:
        """Remove a file, once its directory is verified to be the one opened."""
        self._verify(directory)
        os.unlink(_os_path(os.path.join(directory.path, name)))

    def rmdir_at(self, directory: _PathDir, name: str) -> None:
        """Remove an empty directory, once its directory is verified to be the one opened."""
        self._verify(directory)
        os.rmdir(_os_path(os.path.join(directory.path, name)))

    def check_writable(self, directory: _PathDir) -> None:
        """Do nothing: there is no portable way to ask beforehand."""

    def check_deletable(self, directory: _PathDir, name: str) -> None:
        """Raise PermissionError if macOS says the entry may not be deleted (by path)."""
        path = _os_path(os.path.join(directory.path, name))
        # The same question as the descriptor backend asks, relative to the
        # current directory rather than to a descriptor.
        if _DELETE_BY_PATH and not os.access(  # pragma: macos only
            path, _DELETE_OK, follow_symlinks=False
        ):
            # As in the descriptor backend: a vanished entry is not a refusal.
            try:
                os.lstat(path)
            except FileNotFoundError:
                return
            raise _denied()

    def effective_uid(self) -> int | None:
        """No user is known."""
        return None

    def close(self, directory: _PathDir) -> None:
        """Nothing to release."""

    @staticmethod
    def _verify(directory: _PathDir) -> None:
        """Raise unless every directory from the parent of the target down is the one opened."""
        _verify_identity(directory.anchor, follow=True)
        for identity in directory.chain:
            _verify_identity(identity, follow=False)


def _default_backend() -> Backend[Any]:
    """The backend of this platform.

    Windows works through directory handles (:mod:`junk_cleaner._windows`);
    a POSIX system with every ``dir_fd`` function through descriptors; any
    other platform through paths. Each line of this function runs on one
    kind of platform only, and is measured there (see ``exclude_also`` in
    ``pyproject.toml``).
    """
    if sys.platform == "win32":  # pragma: windows only
        backend: Backend[Any] = WindowsBackend(native())
    else:  # pragma: not windows
        backend = FdBackend() if _USE_FD else PathBackend()
    return backend


# --- Resolution of the target ----------------------------------------------------


def _io_error(path: str, error: OSError | ValueError) -> JunkCleanerIOError:
    """Wrap an error of the operating system (or a NUL in a path) for ``path``."""
    if isinstance(error, OSError):
        return JunkCleanerIOError(error.errno, error.strerror, path)
    return JunkCleanerIOError(errno.EINVAL, str(error), path)


def _not_found_or_io(path: str, error: OSError | ValueError) -> JunkCleanerError:
    """A path that does not exist, or runs through a non-directory, does not exist."""
    if isinstance(error, (FileNotFoundError, NotADirectoryError)):
        return PathNotFoundError(path)
    return _io_error(path, error)


def _parts(rest: str) -> list[str]:
    """The components of a path without its drive, split at every separator."""
    separators = os.sep + (os.altsep or "")
    return re.split(f"[{re.escape(separators)}]", rest)


def _split(path: str) -> tuple[str, str] | None:
    """Split a path ending in a normal name into its parent and that name.

    This follows the components of a Rust ``Path``: empty and ``.``
    components are ignored, and a path ending in ``..``, ``.`` or a root has
    no normal last name.
    """
    drive, rest = os.path.splitdrive(path)
    parts = [part for part in _parts(rest) if part not in ("", ".")]
    if not parts or parts[-1] == "..":
        return None
    rooted = rest[:1] in (os.sep, os.altsep or os.sep)
    parent = drive + (os.sep if rooted else "") + os.sep.join(parts[:-1])
    return (parent or "."), parts[-1]


def _resolve(path: str) -> tuple[str, str]:
    """Resolve the path given into the parent and name of the directory to remove.

    A path that ends in ``.``, ``..`` or a root names a directory only
    through another one, so it is made canonical first. Before that, the
    kernel is asked (following links) whether the path names a directory at
    all: ``file/..`` does not, and the answer of ``realpath`` alone differs
    between Python versions (3.11 and 3.12 drop the ``..`` by text, 3.13
    and later refuse it), so asking first makes every version and platform
    say "not found".
    """
    if not path:
        raise PathNotFoundError(path)
    target = _split(path)
    if target is not None:
        return target
    try:
        status = os.stat(_os_path(path))
    except (OSError, ValueError) as error:
        raise _not_found_or_io(path, error) from error
    if not stat.S_ISDIR(status.st_mode):
        raise NotADirectory(path, _kind_of(status))
    try:
        canonical = _canonical(path)
    except (OSError, ValueError) as error:
        raise _not_found_or_io(path, error) from error
    target = _split(canonical)
    if target is None:
        raise JunkCleanerIOError(errno.EINVAL, "the root of a file system cannot be removed", path)
    return target


#: ``F_GETPATH`` of macOS ``<sys/fcntl.h>``: the command that reads the path
#: of an open descriptor back, as the volume stores its names; and the size of
#: the buffer it fills (``MAXPATHLEN``).
_F_GETPATH: Final = 50
_MAXPATHLEN: Final = 1024


def _canonical(directory: str, platform: str = sys.platform) -> str:
    """The canonical path of an existing directory, as the Rust crate's ``fs::canonicalize``.

    Links are resolved and ``.`` and ``..`` removed. On macOS the C library's
    ``realpath``, which the Rust crate calls, also gives every name as the
    volume stores it: ``.Trashes`` for ``.trashes``, and, on a
    case-insensitive volume, for a spelling with the long s (U+017F) in
    place of an s, which such a volume folds into an s. Python's
    :func:`os.path.realpath` keeps the spelling given, so on macOS the path
    is read back from an open descriptor (``F_GETPATH``), which gives the
    same answer as the C library for a directory; elsewhere the two agree
    (glibc keeps the spelling given, and Windows gives the stored names to
    both).

    Raises:
        OSError: The directory cannot be reached or opened.
        ValueError: The path holds a NUL character.
    """
    # The test of sys.platform changes nothing at run time (on Windows the
    # platform is not "darwin" either); it tells mypy, checking as Windows,
    # that the block (fcntl, O_DIRECTORY) is never reached there.
    if sys.platform != "win32" and platform == "darwin":  # pragma: macos only
        # Imported here: fcntl does not exist on Windows. O_EVTONLY opens for
        # event notification only, which needs no permission to read the
        # directory, only to search the path, as realpath needs.
        import fcntl  # noqa: PLC0415

        flags = getattr(os, "O_EVTONLY", os.O_RDONLY) | os.O_DIRECTORY
        descriptor = os.open(directory, flags)
        try:
            stored = fcntl.fcntl(descriptor, _F_GETPATH, bytes(_MAXPATHLEN))
        finally:
            os.close(descriptor)
        return os.fsdecode(stored.split(b"\0", 1)[0])
    return os.path.realpath(directory, strict=True)


def _unsafe_directory_named(name: bytes) -> Rule | None:
    """The unsafe directory rule whose name equals ``name`` without regard to ASCII case.

    The rules compare names exactly, but a case-insensitive volume opens
    ``.Trashes`` when asked for ``.trashes``, so the refusal of an unsafe
    target must fail closed on any spelling.
    """
    folded = name.lower()
    for rule in directories():
        if not rule.safe and rule.key.encode("utf-8").lower() == folded:
            return rule
    return None


def _enclosing_unsafe(parent: str) -> Rule | None:
    """The rule of the first unsafe directory above the target, if any.

    The parent's canonical path names every directory above the target,
    links resolved, as the volume stores the names (see :func:`_canonical`);
    if it cannot be had, the path as given is the best there is.
    """
    try:
        ancestors = _canonical(parent)
    except (OSError, ValueError):
        ancestors = parent
    _drive, rest = os.path.splitdrive(ancestors)
    for component in _parts(rest):
        if component in ("", ".", ".."):
            continue  # Not a name: a root, the current or the parent directory.
        rule = _unsafe_directory_named(os.fsencode(component))
        if rule is not None:
            return rule
    return None


# --- The walk ------------------------------------------------------------------------


class _Phase(enum.Enum):
    """Which phase a walk performs."""

    CHECK = enum.auto()
    """Check everything; change nothing."""
    REMOVE = enum.auto()
    """Remove, checking each entry again as it goes."""


class _Group(enum.IntEnum):
    """The group of an entry in the order of the removal (see the module docs)."""

    ORDINARY = 0
    """Anything that is neither a companion nor a describer."""
    COMPANION = 1
    """A companion file such as ``._NAME``."""
    DESCRIBER = 2
    """A describer such as ``.DS_Store`` or ``.AppleDouble``."""


def _group(name: str) -> _Group:
    """The group of the entry ``name``, by its name alone (as a file or as a directory)."""
    encoded = os.fsencode(name)
    if _classify_directory_bytes(encoded).verdict is Verdict.DESCRIBER:
        return _Group.DESCRIBER
    verdict = _classify_bytes(encoded).verdict
    if verdict is Verdict.COMPANION:
        return _Group.COMPANION
    if verdict is Verdict.DESCRIBER:
        return _Group.DESCRIBER
    return _Group.ORDINARY


@dataclass(slots=True)
class _Counts:
    """Running counts of a walk."""

    directories: int = 0
    """The directories removed (or that would be)."""
    files: int = 0
    """The files removed (or that would be)."""

    def outcome(self) -> RemoveOutcome:
        """The counts as an outcome."""
        return RemoveOutcome(self.directories, self.files)


@dataclass(slots=True)
class _Frame(Generic[D]):
    """One directory being walked."""

    directory: D
    """The open directory."""
    meta: Meta
    """Its metadata, read from what was opened."""
    name: str
    """Its name within its parent."""
    relative: str
    """Its path within the tree (empty for the root of the tree)."""
    entries: list[str]
    """Its entries, in the order of the phase."""
    next: int = 0
    """The index of the next entry to deal with."""
    relists: int = 0
    """How many times it has been listed again."""
    junk: bool = False
    """Whether it is (or lies inside) a junk directory, whose entries are junk by default."""
    gated: bool = False
    """Whether a fresh listing has shown that only describers are left in it."""


def _is_not_empty(error: OSError) -> bool:
    """Whether an error of rmdir means the directory was not empty."""
    return error.errno in (errno.ENOTEMPTY, errno.EEXIST)


def _blocked(path: str, reason: str) -> JunkCleanerIOError:
    """The error for an entry whose removal is predicted to be refused."""
    return JunkCleanerIOError(errno.EACCES, reason, path)


def _deletion_denied(backend: Backend[D], shown: str, directory: D, name: str) -> None:
    """Raise the predicted refusal if the system says ``name`` may not be deleted.

    Only a refusal counts: a system that cannot answer the question is not
    taken to refuse.
    """
    try:
        backend.check_deletable(directory, name)
    except PermissionError as error:
        raise _blocked(shown, _DENIED) from error
    except OSError:
        return


@dataclass
class _Walk(Generic[D]):
    """One run of the algorithm on one tree."""

    backend: Backend[D]
    """The file-system operations."""
    display: str
    """The path as given, from which the paths in errors are built."""
    recursive: bool
    """Whether directories that are not junk directories are entered."""
    euid: int | None = field(default=None)
    """The effective user of the process, for the sticky rule."""

    def _shown(self, relative: str) -> str:
        """The path to show for an entry of the tree."""
        return os.path.join(self.display, relative) if relative else self.display

    def _list_ordered(self, directory: D, phase: _Phase, *, junk: bool) -> list[str]:
        """List a directory in the order of ``phase``.

        Bytewise by name; for the removal of a directory that is not junk as a
        whole, in the three groups of the module docs (bytewise within each).
        """
        names = sorted(self.backend.list(directory), key=os.fsencode)
        if phase is _Phase.REMOVE and not junk:
            # A stable sort keeps the bytewise order within each group.
            names.sort(key=_group)
        return names

    def _visit(
        self, frame: _Frame[D], name: str, phase: _Phase, counts: _Counts
    ) -> _Frame[D] | None:
        """Deal with one entry; return the frame of a subdirectory to enter."""
        relative = os.path.join(frame.relative, name)
        shown = self._shown(relative)
        try:
            meta = self.backend.stat_at(frame.directory, name)
        except FileNotFoundError:
            return None  # Gone since it was listed.
        except OSError as error:
            raise _io_error(shown, error) from error
        if meta.kind is FileKind.REGULAR_FILE:
            self._visit_file(frame, name, meta, shown, phase, counts)
            return None
        if meta.kind is FileKind.DIRECTORY:
            return self._visit_directory(frame, name, meta, relative, phase)
        # Links, pipes, sockets, devices: never junk, even inside a junk
        # directory, where they have no business being.
        raise ContainsNonJunkError(shown, NonJunkReason.NOT_REGULAR, kind=meta.kind)

    def _visit_file(  # noqa: PLR0913, PLR0917 - the state of one step of the walk
        self, frame: _Frame[D], name: str, meta: Meta, shown: str, phase: _Phase, counts: _Counts
    ) -> None:
        """Count or remove a regular file that is junk; refuse one that is not."""
        # Inside a junk directory every file is junk; elsewhere the name
        # decides, and companions and describers count as junk (see the module
        # docstring), a companion being looked at once more just before it is
        # unlinked.
        if not frame.junk:
            verdict = _classify_bytes(os.fsencode(name))
            if (
                verdict.verdict is Verdict.COMPANION
                and phase is _Phase.REMOVE
                and verdict.rule is not None
            ):
                self._accompanied(frame, name, verdict.rule, shown)
            elif verdict.verdict is Verdict.UNSAFE:
                raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=verdict.rule)
            elif verdict.verdict is Verdict.UNLISTED:
                raise ContainsNonJunkError(shown, NonJunkReason.UNLISTED)
        if phase is _Phase.CHECK:
            # Predict the refusals that flags, sticky directories and access
            # control lists cause.
            reason = _removal_blocker(frame.meta, meta, self.euid)
            if reason is not None:
                raise _blocked(shown, reason)
            _deletion_denied(self.backend, shown, frame.directory, name)
            counts.files += 1
            return
        try:
            self.backend.unlink_at(frame.directory, name)
        except FileNotFoundError:
            return  # Removed by someone else meanwhile: not ours to count.
        except OSError as error:
            raise _io_error(shown, error) from error
        counts.files += 1

    def _accompanied(self, frame: _Frame[D], name: str, rule: Rule, shown: str) -> None:
        """Refuse the companion ``name`` if the file it accompanies is there and is not junk.

        Called just before the companion is unlinked: such a file arrived after
        the check, and the companion, which holds its metadata, must stay.
        """
        # A Companion verdict always has a target, so the empty default never
        # decides anything.
        target = _companion_target(rule, os.fsencode(name)) or b""
        try:
            meta = self.backend.stat_at(frame.directory, os.fsdecode(target))
        except FileNotFoundError:
            return  # Gone: the companion accompanies nothing.
        except OSError as error:
            raise _io_error(shown, error) from error
        # A companion of a companion counts with the files that will go;
        # anything else must be disposable by its own name.
        disposable = _disposable_by_name(target, meta.kind) or (
            meta.kind is FileKind.REGULAR_FILE
            and _classify_bytes(target).verdict is Verdict.COMPANION
        )
        if not disposable:
            raise ContainsNonJunkError(shown, NonJunkReason.ACCOMPANIES, rule=rule)

    def _gate(self, frame: _Frame[D]) -> None:
        """List the directory of ``frame`` again before its first describer is removed.

        If only describers are left, the frame is marked gated and they go; if
        anything else arrived meanwhile, it is dealt with first (a bounded
        number of times), and the describers wait for the next look.
        """
        shown = self._shown(frame.relative)
        try:
            entries = self._list_ordered(frame.directory, _Phase.REMOVE, junk=False)
        except OSError as error:
            raise _io_error(shown, error) from error
        if all(_group(name) is _Group.DESCRIBER for name in entries):
            frame.gated = True
        elif frame.relists >= MAX_RELISTS:
            raise JunkCleanerIOError(
                None, "entries kept arriving in it while it was being removed", shown
            )
        else:
            frame.relists += 1
        frame.entries = entries
        frame.next = 0

    def _visit_directory(
        self, frame: _Frame[D], name: str, meta: Meta, relative: str, phase: _Phase
    ) -> _Frame[D] | None:
        """Refuse or open a subdirectory, returning its frame (marked junk if it is)."""
        shown = self._shown(relative)
        # Inside a junk directory every subdirectory is junk too. Elsewhere
        # the directory rules decide; an unlisted directory is entered only by
        # a recursive removal.
        junk = frame.junk
        if not junk:
            verdict = _classify_directory_bytes(os.fsencode(name))
            if verdict.verdict is Verdict.UNSAFE:
                raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=verdict.rule)
            junk = verdict.verdict in (Verdict.JUNK, Verdict.DESCRIBER)
            if not junk and not self.recursive:
                raise ContainsNonJunkError(shown, NonJunkReason.SUBDIRECTORY)
        # Another file system is never entered, junk directory or not.
        if _crosses(frame.meta, meta):
            raise ContainsNonJunkError(shown, NonJunkReason.MOUNT_POINT)
        if phase is _Phase.CHECK:
            reason = _removal_blocker(frame.meta, meta, self.euid)
            if reason is not None:
                raise _blocked(shown, reason)
            _deletion_denied(self.backend, shown, frame.directory, name)
        try:
            child = self.backend.open_dir_at(frame.directory, name)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise _io_error(shown, error) from error
        entered = _Frame(child, meta, name, relative, [], junk=junk)
        try:
            self._enter(frame.meta, entered, phase)
        except BaseException:
            # The frame never reaches the stack, so nothing else would close it.
            self.backend.close(child)
            raise
        return entered

    def _enter(self, parent: Meta, frame: _Frame[D], phase: _Phase) -> None:
        """Make sure of a directory just opened, and list it into ``frame``.

        The status read before opening may be stale: a file system mounted on
        the directory between the two is only seen in the status of what was
        actually opened, so the device (and mount) is compared again, and that
        status is the one the frame keeps. Another directory than the one
        examined (another inode) was put in its place in between, and is
        refused rather than judged by a name that is no longer its own.
        """
        shown = self._shown(frame.relative)
        try:
            opened = self.backend.stat_dir(frame.directory)
        except OSError as error:
            raise _io_error(shown, error) from error
        if _crosses(parent, opened):
            raise ContainsNonJunkError(shown, NonJunkReason.MOUNT_POINT)
        if _differ(frame.meta.inode, opened.inode):
            raise JunkCleanerIOError(None, _REPLACED, shown)
        frame.meta = opened
        try:
            frame.entries = self._list_ordered(frame.directory, phase, junk=frame.junk)
            # A directory with entries to remove must let this process remove
            # them; an empty one needs only its parent to be writable.
            if phase is _Phase.CHECK and frame.entries:
                self.backend.check_writable(frame.directory)
        except OSError as error:
            raise _io_error(shown, error) from error

    def _finish(self, container: D, frame: _Frame[D], counts: _Counts) -> bool:
        """Remove a finished directory from ``container``.

        Returns True if the directory was not empty and has been listed again
        (its frame then stays open), False when it is done with.
        """
        try:
            self.backend.rmdir_at(container, frame.name)
        except FileNotFoundError:
            return False  # Removed by someone else meanwhile.
        except OSError as error:
            if not (_is_not_empty(error) and frame.relists < MAX_RELISTS):
                raise _io_error(self._shown(frame.relative), error) from error
            # Not empty: something arrived after the listing. List again and let
            # the loop deal with the newcomers like any other entry.
            try:
                frame.entries = self._list_ordered(frame.directory, _Phase.REMOVE, junk=frame.junk)
            except OSError as relisting:
                raise _io_error(self._shown(frame.relative), relisting) from relisting
            frame.next = 0
            frame.relists += 1
            # Newcomers may include describers, which must wait for a fresh look
            # once the rest is dealt with.
            frame.gated = False
            return True
        counts.directories += 1
        return False

    def _step(self, stack: list[_Frame[D]], phase: _Phase, counts: _Counts) -> None:
        """Deal with the next entry of the deepest open directory, entering a subdirectory.

        Before the first describer of a directory is removed, the directory is
        listed again instead (see the module docs), and the step ends there.
        """
        frame = stack[-1]
        name = frame.entries[frame.next]
        if (
            phase is _Phase.REMOVE
            and not frame.junk
            and not frame.gated
            and _group(name) is _Group.DESCRIBER
        ):
            self._gate(frame)
            return
        frame.next += 1
        child = self._visit(frame, name, phase, counts)
        if child is not None:
            # The directory stays open beneath the subdirectory just entered.
            stack.append(child)

    def walk(
        self, parent: D, root: D, root_meta: Meta, root_name: str, phase: _Phase
    ) -> RemoveOutcome:
        """Walk the tree in the given phase; return what was (or would be) removed.

        The walk owns ``root``. Every open directory stays on the stack until
        it is finished, so each is closed either when its frame completes or,
        on any error, by the ``finally`` clause. The target is judged entry by
        entry even if its own name is that of a junk directory.
        """
        counts = _Counts()
        stack = [_Frame(root, root_meta, root_name, "", [])]
        try:
            try:
                stack[0].entries = self._list_ordered(root, phase, junk=False)
                if phase is _Phase.CHECK and stack[0].entries:
                    self.backend.check_writable(root)
            except OSError as error:
                raise _io_error(self.display, error) from error
            # Each turn takes the deepest open directory and either deals with its
            # next entry or, when it has none left, removes it. An explicit stack
            # rather than recursion keeps a deep tree off the call stack.
            while stack:
                frame = stack[-1]
                if frame.next < len(frame.entries):
                    self._step(stack, phase, counts)
                    continue
                # Every entry is dealt with: remove the directory itself (when
                # checking, count it). The directory below on the stack, or the
                # parent of the target, is the one that holds it.
                if phase is _Phase.CHECK:
                    counts.directories += 1
                elif self._finish(stack[-2].directory if len(stack) > 1 else parent, frame, counts):
                    continue
                stack.pop()
                self.backend.close(frame.directory)
        except JunkCleanerError as error:
            if phase is _Phase.REMOVE and counts.directories + counts.files > 0:
                raise IncompleteRemovalError(counts.outcome()) from error
            raise
        finally:
            for frame in stack:
                self.backend.close(frame.directory)
        return counts.outcome()


# --- The entry points --------------------------------------------------------------


def _open_target(
    backend: Backend[D], shown: str, parent_path: str, parent: D, name: str
) -> tuple[Meta, Meta]:
    """Read the status of the parent and of the target, refusing a target that must not go.

    Refused: a target that is not a directory (a link to one included),
    one whose name an unsafe directory rule lists in any ASCII case, one
    inside such a directory, and one on another device than its parent.
    Returns the status of the parent and of the target.
    """
    try:
        parent_meta = backend.stat_dir(parent)
    except OSError as error:
        raise _io_error(parent_path, error) from error
    # The target's own status, read without following it: a link to a
    # directory is a link, and is refused as not being a directory.
    try:
        root_meta = backend.stat_at(parent, name)
    except (OSError, ValueError) as error:
        raise _not_found_or_io(shown, error) from error
    if root_meta.kind is not FileKind.DIRECTORY:
        raise NotADirectory(shown, root_meta.kind)
    # A directory listed as unsafe (a volume's .Trashes) is never removed,
    # even when it is the target itself, however its name is spelled.
    rule = _unsafe_directory_named(os.fsencode(name)) or _unsafe_by_identity(
        backend, parent, root_meta
    )
    if rule is not None:
        raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=rule, entry_name=name)
    # Nor is anything inside one: the folders of a volume's Trash hold files
    # that people may still restore.
    enclosing = _enclosing_unsafe(parent_path)
    if enclosing is not None:
        raise ContainsNonJunkError(
            shown, NonJunkReason.INSIDE_UNSAFE, rule=enclosing, entry_name=name
        )
    # A target on another device than its parent is a mount point: rmdir would
    # fail (EBUSY) after its contents were gone, so it is refused up front.
    if _differ(parent_meta.device, root_meta.device):
        raise JunkCleanerIOError(errno.EBUSY, _MOUNTED, shown)
    return parent_meta, root_meta


def _open_root(
    backend: Backend[D], shown: str, parent: D, parent_meta: Meta, name: str
) -> tuple[D, Meta]:
    """Open the directory to remove, never following a link, and read what was opened.

    Called once per phase: between the phases the target could have been
    replaced, and opening it again makes phase 2 work on whatever directory
    is there now, re-checking all of it. A file system mounted on the target
    (seen only in the status of what was opened) is refused before anything
    on it is touched.
    """
    try:
        root = backend.open_dir_at(parent, name)
    except FileNotFoundError as error:
        raise PathNotFoundError(shown) from error
    except OSError as error:
        raise _io_error(shown, error) from error
    try:
        opened = backend.stat_dir(root)
    except OSError as error:
        backend.close(root)
        raise _io_error(shown, error) from error
    if _crosses(parent_meta, opened):
        backend.close(root)
        raise JunkCleanerIOError(errno.EBUSY, _MOUNTED, shown)
    return root, opened


def _run(backend: Backend[D], path: PathArg, recursive: bool, remove: bool) -> RemoveOutcome:  # noqa: FBT001
    """Check the tree at ``path`` and, if ``remove`` is set, remove it."""
    shown = os.fsdecode(os.fspath(path))
    # Find and open the target; every refusal here happens before anything in
    # the tree has been looked at, let alone changed.
    parent_path, name = _resolve(shown)
    try:
        parent = backend.open_dir(parent_path)
    except (OSError, ValueError) as error:
        # A parent that does not exist, or is not a directory, means the target
        # cannot exist either.
        if isinstance(error, (FileNotFoundError, NotADirectoryError)):
            raise PathNotFoundError(shown) from error
        raise _io_error(parent_path, error) from error
    try:
        parent_meta, root_meta = _open_target(backend, shown, parent_path, parent, name)
        walk = _Walk(backend, shown, recursive, backend.effective_uid())
        # Phase 1: the parent must let the directory itself be removed, and then
        # the whole tree is checked.
        try:
            backend.check_writable(parent)
        except OSError as error:
            raise _io_error(parent_path, error) from error
        reason = _removal_blocker(parent_meta, root_meta, walk.euid)
        if reason is not None:
            raise _blocked(shown, reason)
        _deletion_denied(backend, shown, parent, name)
        root, opened = _open_root(backend, shown, parent, parent_meta, name)
        # The directory opened must be the one examined: a directory put in its
        # place in between is refused, not judged by a name that is not its own.
        if _differ(root_meta.inode, opened.inode):
            backend.close(root)
            raise JunkCleanerIOError(None, _REPLACED, shown)
        planned = walk.walk(parent, root, opened, name, _Phase.CHECK)
        if not remove:
            return planned
        # Phase 2: open the directory again (it must still be a directory and not
        # a link, on the parent's file system) and remove, checking every entry
        # again; whatever directory is there now is checked as it goes.
        root, opened = _open_root(backend, shown, parent, parent_meta, name)
        return walk.walk(parent, root, opened, name, _Phase.REMOVE)
    finally:
        backend.close(parent)


def remove_empty_dir(path: PathArg, recursive: bool = False) -> RemoveOutcome:  # noqa: FBT001, FBT002
    """Remove the directory at ``path`` if it holds nothing but junk files.

    Without ``recursive``, the directory may hold only junk files and junk
    directories (``.AppleDouble``, ``@eaDir``, removed whole); any other
    subdirectory, even an empty one, makes it not removable. With
    ``recursive``, every directory of the tree may hold only junk and
    directories that satisfy the same rule. A companion (``._NAME``) and a
    describer (``.DS_Store``) count as junk, since whatever they describe
    must itself be junk for the removal to go ahead; the removal takes them
    last, and looks again before it does. Symbolic links, special files,
    mount points and directories listed as unsafe (``.Trashes``) are never
    junk; ``path`` itself must be a directory, not a link, and may be
    neither an unsafe directory nor inside one.

    Nothing that is not junk is ever removed. A tree that does not change is
    removed all or nothing; see the module documentation for the guarantees.

    Args:
        path: The directory to remove.
        recursive: Whether to descend into subdirectories.

    Returns:
        The counts of the directories and files removed.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotADirectoryError: ``path`` is not a directory.
        ContainsNonJunkError: The tree holds an entry that is not junk; nothing
            was removed.
        JunkCleanerIOError: The system refused an operation, or the check
            predicted it would; nothing was removed.
        IncompleteRemovalError: Removal began and stopped; only junk was
            removed, and ``__cause__`` says why it stopped.
    """
    return _run(_default_backend(), path, recursive, remove=True)


def check_removable(path: PathArg, recursive: bool = False) -> RemoveOutcome:  # noqa: FBT001, FBT002
    """Check whether :func:`remove_empty_dir` would remove ``path``, changing nothing.

    Returns:
        What would be removed.

    Raises:
        As :func:`remove_empty_dir`, except never IncompleteRemovalError.
    """
    return _run(_default_backend(), path, recursive, remove=False)
