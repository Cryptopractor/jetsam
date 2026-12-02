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
#: The message with which a cleaning reports a folder that is no longer the
#: one it examined (moved out of its place, or something else put under its
#: name): a cleaning never removes a folder, so the words of :data:`MOVED`,
#: which say that it was being removed, would be wrong (a minor finding of
#: the hostile review of 0.4.0). The same words as the Rust crate's
#: ``MOVED_CLEANING``.
MOVED_CLEANING: Final = "it was moved or replaced while it was being cleaned"
#: The message of a file whose judgement rested on its age (data schema 5:
#: ``.tmp``) or on its content (a ``._NAME`` read off macOS) that has changed
#: since it was examined: one of its times is another, so it is young again,
#: and stays. The Windows backend, which deletes through a handle, sees it
#: there; every other backend in the look that the walk takes at the file
#: immediately before its unlink (finding U1 of the hostile review of 0.4.0).
#: The same words as the Rust crate's ``CHANGED``.
CHANGED: Final = "it was changed while it was being removed, and is young again"
#: The message of a file judged by its age or its contents of which no time is
#: known, by the walk or through the handle that would delete it: it cannot be
#: shown unchanged since it was judged, and stays (finding F7 of the review of
#: 0.4.0: it fails closed). The same words as the Rust crate's ``UNTIMED``.
UNTIMED: Final = (
    "its times are not known, so it cannot be shown unchanged since it was judged, and it stays"
)
#: The message of a file judged by its age or its contents of which no
#: identity (device and inode) is known, at its judgement or at the look that
#: the walk takes at it immediately before its unlink: it cannot be shown to be
#: the file that was judged, and stays (it fails closed, as :data:`UNTIMED`
#: does for its times). A file judged by its name alone is deleted without
#: one, as before. Only a backend that neither pins its folders nor reads
#: identities can see it: the path backend, off POSIX. The same words as the
#: Rust crate's ``UNIDENTIFIED``.
UNIDENTIFIED: Final = (
    "its identity is not known, so it cannot be shown to be the file that was judged, and it stays"
)

# --- The reasons of the refusals ----------------------------------------------------
#
# Each is the whole reason that a refusal gives, in the same words as the
# Rust crate's (src/remove_empty/backend.rs), so that the two libraries say
# the same thing about the same entry; beside each, the errno with which the
# walk reports it (the Rust crate's ErrorKind in the comment).

#: The system denies the deletion: an access control list (macOS, Windows),
#: or a folder's ``FILE_DELETE_CHILD`` withheld. ``EACCES``
#: (``PermissionDenied``).
DENIED: Final = "the system denies its deletion (an access control list, for example)"
#: A flag forbids the change: a read-only file or folder of Windows, or the
#: immutable or append-only flags of macOS. ``EACCES`` (``PermissionDenied``).
READ_ONLY: Final = "it is marked read-only, immutable or append-only"
#: Another program holds the entry open in a way that the removal's own
#: open cannot share: with the right to delete it, or without sharing its
#: deletion (the deletion's open), or without sharing its reading (the
#: open that holds a folder to list it). A console holds its current
#: folder without sharing its deletion. ``EBUSY`` (``ResourceBusy``).
IN_USE: Final = (
    "another program holds it open in a way that the removal cannot share "
    "(a console's current folder, for example)"
)
#: Another program holds the entry with an opportunistic lock (or the lease
#: of a network client) that the deletion had to break, and did not let go
#: of it within the bound the removal waits for (about a tenth of a
#: second): the wait was cancelled, and the system confirmed that the entry
#: was not marked for deletion. ``EBUSY`` (``ResourceBusy``).
WAITED: Final = (
    "another program holds it open and did not let go of it when asked (an opportunistic lock)"
)
#: The system did not answer a request to delete the entry (or to mark it,
#: in the check) within a second, and its wait could not be cancelled: the
#: request may yet take effect. A mark of the check that takes effect so is
#: cleared by the thread that was left with it, before it closes the check's
#: handle; only if the process ended first would the entry go.
#: ``ETIMEDOUT`` (``TimedOut``).
UNANSWERED: Final = (
    "the system did not answer the request to delete it, and its wait could not be "
    "cancelled: it may yet be deleted"
)
#: The system did not answer the reading of a file's content (a ``._NAME`` read
#: off macOS: the owner's decision 14 of 2nd December 2026) within the limits of
#: a deletion's wait, and its wait could not be cancelled: it was left to the
#: thread that made it. A reading changes nothing; the file is kept, as any file
#: that cannot be read with certainty is. ``ETIMEDOUT`` (``TimedOut``).
UNREAD: Final = "the system did not answer the reading of it, and its wait could not be cancelled"
#: On a volume where a deletion takes effect only once every handle to the
#: entry has closed (FAT, exFAT, a network share), another program holds the
#: entry open: deleted, it would stay, marked, until that program closed it,
#: and its folder could not be removed meanwhile. ``EBUSY``
#: (``ResourceBusy``).
LINGERING: Final = (
    "another program holds it open, and on this volume it would stay, marked for "
    "deletion, until that program closed it"
)
#: Another program has marked the entry for deletion, and still holds it
#: open: its name stays, and its folder cannot go until that program closes
#: it. ``EBUSY`` (``ResourceBusy``) where the check refuses it; everywhere
#: else the entry has gone (see :class:`BeingDeletedError`).
BEING_DELETED: Final = "another program is deleting it and still holds it open"
#: A running program has the file loaded as an image (an executable or a
#: library that it runs), which Windows never lets anyone delete.
#: ``ETXTBSY`` (``ExecutableFileBusy``).
LOADED: Final = "a running program has it loaded"
#: The medium is write-protected. ``EROFS`` (``ReadOnlyFilesystem``).
WRITE_PROTECTED: Final = "it lies on a write-protected medium"
#: The network share denies the deletion. ``EACCES`` (``PermissionDenied``).
SHARE_DENIED: Final = "the network share denies its deletion (a read-only share, for example)"


class RefusalError(OSError):
    """The system will refuse a deletion, for the reason that ``strerror`` gives.

    Raised by :meth:`Backend.check_deletable` where the platform says why
    (Windows: a denial, another program's handle, its opportunistic lock, a
    mapped image, a write-protected medium, a read-only share, an entry that
    would linger), with the ``errno`` beside each reason of this module, so
    that the refusal predicted in phase 1 says why in the Rust crate's words.
    The walk reports it with its ``errno`` and ``strerror`` as they are (the
    Rust crate's ``Refusal``).
    """

    def __init__(self, number: int, reason: str, filename: str | None = None) -> None:
        """The refusal of ``filename`` with the ``errno`` ``number``, for ``reason``."""
        super().__init__(number, reason, filename)
        self.number = number
        """The ``errno`` of the refusal (never None, unlike ``OSError.errno``)."""
        self.reason = reason
        """Its reason (never None, unlike ``OSError.strerror``)."""


class HeldOpenError(RefusalError):
    """The system will refuse a deletion, or a folder's pinning: another program holds the entry.

    Raised by :meth:`Backend.check_deletable` (Windows: a sharing or a lock
    violation on an open that asks for the right to delete), and by the
    opening of a folder that a backend which pins its folders cannot pin,
    because another program holds it with the right to delete it, or
    without sharing its reading (see :meth:`Backend.pins_folders`). Its
    ``errno`` is ``errno.EBUSY``: the entry is busy, not forbidden (the Rust
    crate reports it as ``ErrorKind::ResourceBusy``), and its ``strerror``
    is :data:`IN_USE`.
    """


class BeingDeletedError(FileNotFoundError):
    """Another program has marked the entry for deletion and still holds it open.

    A :class:`FileNotFoundError`, so that every operation of the walk takes
    the entry for one that has gone, and never counts it as removed by this
    removal; but the check, which must foresee that its folder cannot go
    while it stays, refuses it, with the reason :data:`BEING_DELETED`
    (finding TP2 of the final review of the Windows engines; the Rust
    crate's ``being_deleted``).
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
    newest: int | None = None
    """The newest of its modification, change and creation times, in nanoseconds since
    the Unix epoch, where the platform gives them, never its access time: what a deletion
    bound to the file compares (any change keeps it), and the time from which its age is
    reckoned where Windows' list of pending reboot operations cannot be read (see the age
    of files in :mod:`junk_cleaner._is_junk`). None where none is known."""
    modified: int | None = None
    """Its modification time, in nanoseconds since the Unix epoch, where the platform gives
    it: the time from which its age is reckoned (the owner's decision 15 of 2nd December
    2026). None where it is not known: the file is then young."""


@dataclass(frozen=True, slots=True)
class Excerpt:
    """Bytes read from a regular file through a handle or descriptor relative to its folder.

    With what that very handle or descriptor says of the file (see
    :meth:`Backend.read_at`). As the Rust crate's ``Excerpt``.
    """

    data: bytes
    """The bytes read, as many as were asked for unless the file ends first."""
    size: int
    """The size of the file, in bytes."""
    device: int | None
    """The device (volume) that holds the file read, where the backend says, so that
    the caller can hold it to the file it examined."""
    inode: int | None
    """The identity of the file read on that device, where the backend says."""
    newest: int | None
    """The newest of its modification, change and creation times (nanoseconds since the
    Unix epoch), as the handle read them, so that the caller can tell a file changed
    since it was examined."""


#: The type of an open directory, which each backend chooses: a descriptor, a
#: handle, or a path with what is known about it.
D = TypeVar("D")


class Backend(Protocol[D]):
    """The file-system operations of the algorithm; names are never followed."""

    def pins_folders(self) -> bool:
        r"""Whether every directory this backend holds open stays where it is while it is held.

        True where no other program can rename, move or delete a directory
        while the backend holds it: the Windows backend opens every folder
        without sharing its deletion, and renaming or deleting a folder
        needs an open that asks for exactly that. Windows enforces that
        sharing against every program of the computer, and a Windows server
        against every client of a share (verified through
        ``\\localhost\C$``); a server that enforces the sharing of its own
        clients only (Samba, against the programs of the server itself or
        its NFS clients) pins nothing against those. The walk then looks at
        no chain of directories (see :mod:`junk_cleaner._remove_empty`).
        False for the descriptor backend (no open descriptor stops a
        ``rename``) and the path backend, for which the walk looks at the
        chain before every deletion, relisting and removal. As the Rust
        crate's ``Backend::pins_folders``.
        """

    def open_dir(self, path: str) -> D:
        """Open a directory by path, following links (for the parent only).

        A backend that pins its folders raises :class:`HeldOpenError` where
        another program holds the directory in a way that the pinning cannot
        share (with the right to delete it, or without sharing its reading).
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

        Only ever asked of a path of the parent of the target: its canonical
        path, whose identity must be that of the parent the removal opened,
        where the parent's own path cannot be read back (see
        :meth:`path_of`), and, on a backend that does not pin its folders,
        the path at which the parent was located, to make sure that it still
        lies there (see :mod:`junk_cleaner._remove_empty`).
        """

    def path_of(self, directory: D) -> str | None:
        """The path at which the open ``directory`` lies now, as the system reads it back.

        Read from the open handle or descriptor itself, not by resolving a
        path again, so that it names the very directory that was opened,
        whatever a link on the way to it has become since. None where the
        platform cannot say, never an error; the algorithm then falls back on
        the canonical path, checked by identity, as the Rust crate's
        ``dir_path`` does.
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

    def unlink_aged(
        self, directory: D, name: str, expected: Meta | None, newest: int | None
    ) -> None:
        """Remove the non-directory ``name`` within ``directory``, judged junk by its age.

        As :meth:`unlink_at`, when the walk judged the file junk by its age
        (data schema 5: ``.tmp``), whose newest time it found to be
        ``newest``: the file must not have changed since. A backend that
        deletes through a handle to the object (Windows) reads the file's
        times through that very handle and refuses, with :data:`CHANGED`, a
        file whose newest time is another; every other backend examined the
        name just before, and deletes as :meth:`unlink_at` does. As the Rust
        crate's ``unlink_aged``.
        """

    def read_at(self, directory: D, name: str, offset: int, length: int) -> Excerpt:
        """Read up to ``length`` bytes of the file ``name`` in ``directory``, from ``offset``.

        Through a handle or descriptor opened relative to ``directory`` that
        never follows a link and fails on anything but a regular file, and
        returns them with what that handle says of the file (see
        :class:`Excerpt`). Used to read the content of a companion ``._NAME``
        off macOS (the owner's decision 14 of 2nd December 2026: it is junk
        there only if it holds no resource fork with content). Changes
        nothing; the time it was last read may change, which no judgement
        looks at. As the Rust crate's ``read_at``.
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
        """Raise if the system would refuse to delete ``name``.

        Only where the platform can say beforehand, beyond what
        :meth:`check_writable` and the flags tell: a
        :class:`PermissionError` where the access control lists of macOS
        deny the deletion of one entry, or of every entry of a directory; a
        :class:`RefusalError` that says why where Windows refuses (a denial,
        another program's handle, its opportunistic lock, a mapped image, a
        write-protected medium, a read-only share, an entry that would
        linger); a :class:`BeingDeletedError` for an entry that another
        program is deleting. Never follows a symbolic link in ``name``.
        """

    def check_deletable_bound(self, directory: D, name: str) -> None:
        """Raise if the system would refuse the deletion of ``name`` bound to the file as judged.

        As :meth:`check_deletable`, for a file that :meth:`unlink_aged` will
        delete (judged by its age, or a companion by its content). A backend
        whose deletion then shares neither writing nor deletion (Windows:
        finding T1 of the review of 0.4.0) predicts it so, a file that
        another program holds open for writing refused as in use; every
        other backend asks as :meth:`check_deletable` asks. As the Rust
        crate's ``check_deletable_bound``.
        """

    def effective_uid(self) -> int | None:
        """The effective user of this process, where the platform has users."""

    def close(self, directory: D) -> None:
        """Release an open directory."""
