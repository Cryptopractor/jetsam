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
import each other.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, TypeVar

from ._is_junk import FileKind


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

    def open_dir(self, path: str) -> D:
        """Open a directory by path, following links (for the parent only)."""

    def open_dir_at(self, directory: D, name: str) -> D:
        """Open the directory ``name`` within ``directory``; fail if it is not one."""

    def stat_at(self, directory: D, name: str) -> Meta:
        """Read the metadata of ``name`` within ``directory``."""

    def stat_dir(self, directory: D) -> Meta:
        """Read the metadata of an open directory."""

    def list(self, directory: D) -> list[str]:
        """List the names in ``directory``, without ``.`` and ``..``."""

    def unlink_at(self, directory: D, name: str) -> None:
        """Remove the non-directory ``name`` within ``directory``."""

    def rmdir_at(self, directory: D, name: str) -> None:
        """Remove the empty directory ``name`` within ``directory``.

        A directory that is not empty must fail with ``errno.ENOTEMPTY`` (or
        ``errno.EEXIST``, which some systems give), on which the walk lists
        it again.
        """

    def check_writable(self, directory: D) -> None:
        """Raise if entries cannot be added to or removed from ``directory``."""

    def check_deletable(self, directory: D, name: str) -> None:
        """Raise PermissionError if the system would refuse to delete ``name``.

        Only where the platform can say beforehand, beyond what
        :meth:`check_writable` and the flags tell: the access control lists
        of macOS and of Windows, which can deny the deletion of one entry, or
        of every entry of a directory. Never follows a symbolic link in
        ``name``.
        """

    def effective_uid(self) -> int | None:
        """The effective user of this process, where the platform has users."""

    def close(self, directory: D) -> None:
        """Release an open directory."""
