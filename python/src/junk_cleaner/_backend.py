# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The file-system operations that the removal algorithm needs, as a protocol,
# and the metadata it reads: the counterpart of src/remove_empty/backend.rs.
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

"""The file-system operations of the removal algorithm.

The algorithm in :mod:`junk_cleaner._remove_empty` is written once against
:class:`Backend`. Three backends implement it: two work through open
directory handles, one for POSIX systems (``FdBackend``, the ``dir_fd``
functions) and one for Windows (``WindowsBackend`` in
:mod:`junk_cleaner._windows`, names opened relative to a handle, never
following a reparse point); the third works through paths
(``PathBackend``, the tests' second backend everywhere, and the backend of
any other platform). The tests add a fourth that injects failures and races.

They live in a module of their own so that the Windows backend, which needs
:class:`Meta`, and the algorithm, which needs the Windows backend, do not
import each other. So do the two errors by which a backend tells the
algorithm *why* it refuses (:class:`HeldOpenError` and
:class:`NamedStreamsError`), and the one message that both the algorithm
and the Windows backend give (:data:`MOVED`), so that each refusal reads
the same whichever of them notices it, and the same as in the Rust crate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Protocol, TypeVar

from ._is_junk import FileKind

#: The message of a directory, or an entry, that has left the place where
#: the removal found it, or that something else has taken the place of:
#: whatever is done next would be done to something that is no longer (or
#: never was) the thing that was judged, so the removal stops. The same
#: words as the Rust crate's.
MOVED: Final = "it was moved or replaced while it was being removed"


class HeldOpenError(OSError):
    """The system will refuse a deletion: another program holds the entry open without sharing it.

    Raised by :meth:`Backend.check_deletable` where the platform can tell
    this refusal apart from a denial of access (Windows: a sharing or a lock
    violation on an open that asks for the right to delete), so that the
    refusal predicted in phase 1 can say why. Raised too by the opening of a
    folder that a backend which pins its folders cannot pin, because another
    program holds it with the right to delete it (see
    :meth:`Backend.pins_folders`). Its ``errno`` is ``errno.EBUSY``: the
    entry is busy, not forbidden (the Rust crate reports it as
    ``ErrorKind::ResourceBusy``).
    """


class NamedStreamsError(OSError):
    """A directory about to be removed carries named data streams, so it is kept.

    Raised by :meth:`Backend.rmdir_at` on Windows, where a folder (not only
    a file) may carry named data streams (``folder:notes.txt``). They are
    not entries, so the walk never sees them, and they may hold data that
    is not junk; removing the folder would remove them with it. The walk
    reports the folder as not junk
    (:attr:`~junk_cleaner.exceptions.NonJunkReason.NAMED_STREAMS`).
    """


@dataclass(frozen=True, slots=True)
class Meta:
    """What the algorithm needs to know about an object, read without following links."""

    kind: FileKind
    """The kind of object."""
    device: int | None
    """The device (file system) that holds it, where the platform says: the
    device number on POSIX, the volume serial number on Windows."""
    inode: int | None
    """Its identity on that device, where the platform says (the inode on POSIX,
    the file identifier on Windows): a directory replaced between its status
    and its opening shows up as another inode."""
    mount: int | None
    """The mount that holds it, where the platform says (the mount ID of Linux,
    read from an open directory): a bind mount of the same file system has the
    same device as its parent, but another mount."""
    owner: int | None
    """The user that owns it, where the platform has owners."""
    sticky: bool
    """Whether it is a directory with the sticky bit (as ``/tmp``)."""
    immutable: bool
    """Whether it is marked so that it cannot be removed: the macOS immutable or
    append-only flags, or the read-only attribute of a Windows file or folder."""


#: The type of an open directory, which each backend chooses: a descriptor, a
#: handle, or a path with what is known about it.
D = TypeVar("D")


class Backend(Protocol[D]):
    """The file-system operations of the algorithm; names are never followed."""

    def pins_folders(self) -> bool:
        """Whether every directory this backend holds open stays where it is while it is held.

        True where no other program can rename, move or delete a directory
        while the backend holds it: the Windows backend opens every folder
        without sharing its deletion, and renaming or deleting a folder
        needs an open that asks for exactly that (SMB servers enforce the
        sharing too). The walk then looks at no chain of directories (see
        :mod:`junk_cleaner._remove_empty`). False for the descriptor backend
        (no open descriptor stops a ``rename``) and the path backend, for
        which the walk looks at the chain before every deletion, relisting
        and removal. As the Rust crate's ``Backend::pins_folders``.
        """

    def open_dir(self, path: str) -> D:
        """Open a directory by path, following links (for the parent only).

        A backend that pins its folders raises :class:`HeldOpenError` where
        another program holds the directory in a way that the pinning cannot
        share (with the right to delete it).
        """

    def open_dir_at(self, directory: D, name: str) -> D:
        """Open the directory ``name`` within ``directory``; fail if it is not one.

        A backend that pins its folders raises :class:`HeldOpenError` as
        :meth:`open_dir` does.
        """

    def stat_at(self, directory: D, name: str) -> Meta:
        """Read the metadata of ``name`` within ``directory``."""

    def stat_dir(self, directory: D) -> Meta:
        """Read the metadata of an open directory."""

    def stat_path(self, path: str) -> Meta:
        """Read the metadata of what ``path`` names, following links.

        Only ever asked of the canonical path of the parent of the target,
        whose identity must be that of the parent the removal opened, where
        the parent's own path cannot be read back (see :meth:`path_of`).
        """

    def path_of(self, directory: D) -> str | None:
        """The path at which the open ``directory`` lies now, as the system reads it back.

        Read from the open handle or descriptor itself, not by resolving a
        path again, so that it names the very directory that was opened,
        whatever a link on the way to it has become since. None where the
        platform cannot say; the algorithm then falls back on the canonical
        path, checked by identity.
        """

    def named_streams(self, directory: D) -> bool:
        """Whether the open ``directory`` itself carries named data streams.

        Only Windows has them on folders; every other backend says False.
        """

    def list(self, directory: D) -> list[str]:
        """List the names in ``directory``, without ``.`` and ``..``."""

    def unlink_at(self, directory: D, name: str, expected: Meta | None = None) -> None:
        """Remove the non-directory ``name`` within ``directory``.

        ``expected`` is the status the algorithm judged: a backend that can
        compare it with what it is about to delete, through the very handle
        that deletes it, refuses another object (the Windows backend).
        """

    def rmdir_at(self, directory: D, name: str, expected: Meta | None = None) -> None:
        """Remove the empty directory ``name`` within ``directory``.

        A directory that is not empty must fail with ``errno.ENOTEMPTY`` (or
        ``errno.EEXIST``, which some systems give), on which the walk lists
        it again. ``expected`` is as for :meth:`unlink_at`. A directory that
        carries named data streams fails with :class:`NamedStreamsError`.
        The walk has given up its own handle on the directory first, which a
        backend that pins its folders needs (see :meth:`pins_folders`).
        """

    def check_writable(self, directory: D) -> None:
        """Raise if entries cannot be added to or removed from ``directory``."""

    def check_deletable(self, directory: D, name: str) -> None:
        """Raise PermissionError if the system would refuse to delete ``name``.

        Only where the platform can say beforehand, beyond what
        :meth:`check_writable` and the flags tell: the access control lists
        of macOS and of Windows, which can deny the deletion of one entry, or
        of every entry of a directory, and, on Windows, another program that
        holds the entry open without sharing its deletion
        (:class:`HeldOpenError`). Never follows a symbolic link in ``name``.
        """

    def effective_uid(self) -> int | None:
        """The effective user of this process, where the platform has users."""

    def close(self, directory: D) -> None:
        """Release an open directory."""
