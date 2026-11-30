# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The Windows backend of the removal, through ctypes: every operation opens
# its entry relative to an open directory handle and never follows a
# junction, a symbolic link or any other reparse point, so a tree that
# changes during a removal cannot redirect it outside itself. The
# counterpart of src/remove_empty/windows.rs.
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

r"""The Windows backend: directory handles and relative opens, through ctypes.

The threat
----------

A removal walks a tree twice (see :mod:`junk_cleaner._remove_empty`): it
checks every entry, then removes every entry, checking it again. Between
any two of its operations, anyone who may write to the tree can change it.
Inside a junk folder such as ``@eaDir``, every regular file is junk whatever
its name, so if such a folder could be swapped for a junction (which on
Windows needs no privilege at all) after it was opened, and later operations
went *through* the junction, they would delete files of any name in any
folder that the user running the removal may write to. That is what a
backend that resolves a path afresh for every operation does (finding C2 of
the hostile review of 30th November 2026, the class of CVE-2022-21658); the
path backend's verification of each directory before each operation narrows
the window, but cannot close it.

How it is met
-------------

This backend never resolves a path inside the tree. The parent of the
target is opened once by path (``CreateFileW``, following links, as a path
through a linked folder still names that folder); from then on, every entry
is opened by its single name **relative to the handle of the directory that
holds it** (``NtOpenFile`` with that handle as the ``RootDirectory`` of the
object attributes), never following a reparse point
(``FILE_OPEN_REPARSE_POINT``). A handle stays bound to the object it was
opened on, wherever that object is moved or renamed afterwards, so:

- an entry swapped for a junction or a link *before* it is opened is opened
  itself, never followed, and is then refused: it is reported as a symbolic
  link or a reparse point, no directory handle is ever kept on it, and
  nothing is deleted through it;
- a directory swapped for a junction *after* it was opened makes no
  difference to anything inside it: its handle still names the original
  directory, and every later operation within it (listing, examining,
  opening, deleting) happens there, never at the junction's target.

The listing, too, goes through the handle (``GetFileInformationByHandleEx``
with the directory classes), not through a path, as cap-std's does in the
Rust crate.

Deleting the object that was checked
------------------------------------

Python can ask for the deletion of an open object explicitly, through
``SetFileInformationByHandle``, rather than at the close of a handle opened
with ``FILE_FLAG_DELETE_ON_CLOSE`` as the Rust crate must (it forbids
unsafe code, and safe Rust has no other way). So a deletion is three steps,
and nothing is deleted until the last of them:

1. the entry is opened by name, relative to its directory, *without* the
   right to delete it, and what was opened is examined: a plain file for
   ``unlink_at``, a plain directory for ``rmdir_at`` (a junction, a link, a
   placeholder or any other reparse point is refused, and goes nowhere, not
   even as a link: a link is never junk);
2. that very object is opened again, with ``DELETE`` access, relative to
   the handle of step 1 under the **empty name**. An open relative to a
   handle under an empty name resolves no name at all: it opens the object
   the handle holds (the open that ``ReOpenFile`` makes). The new handle is examined
   in turn, and must hold the same kind of object with the same identity
   (volume serial number and file identifier) as step 1's: a reparse point
   set on the object in between, or any other surprise, is refused before
   anything is asked of it. The access check of this open is the one an
   open by name makes, the parent's ``FILE_DELETE_CHILD`` included
   (verified on Windows 11: a file whose own list denies ``DELETE`` is
   reopened for deletion when its folder grants ``FILE_DELETE_CHILD``, and
   refused when the folder denies it too);
3. the deletion is asked for on that handle: ``FileDispositionInfoEx`` with
   ``FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS``,
   and, where the file system does not know the class or the flag (FAT,
   exFAT, older releases of Windows: ``ERROR_INVALID_PARAMETER``,
   ``ERROR_NOT_SUPPORTED``, ``ERROR_INVALID_FUNCTION`` or
   ``ERROR_INVALID_LEVEL``), the classic ``FileDispositionInfo``.
   ``FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`` is never passed: a
   read-only file or folder refuses its deletion (``ERROR_ACCESS_DENIED``),
   which the check predicts through :attr:`Meta.immutable`.

So the object deleted is exactly the one that was checked, even if its name
was meanwhile given to something else.

**POSIX semantics, and why.** With the classic disposition an object is
deleted only when the last handle to it closes: a junk file that another
program (an antivirus scanner, the indexer) holds open lingers, marked for
deletion, its name still taken, and its folder cannot be removed, so the
removal stops part-way. With POSIX semantics the name leaves the folder the
moment the deleting handle closes, whatever other handles remain (NTFS
keeps the object, nameless, until they close). Verified on Windows 11 ARM64
on NTFS: a file deleted so while another handle to it stays open is gone
from its folder at once, and so is a directory while the walk's own handle
to it stays open; with the classic disposition the same file stays listed,
and opening it fails with ``STATUS_DELETE_PENDING``. Both refuse a directory
that is not empty (``ERROR_DIR_NOT_EMPTY``) and a read-only object
(``ERROR_ACCESS_DENIED``).

A directory that is not empty is never deleted: the disposition is refused
at once, with ``ERROR_DIR_NOT_EMPTY``, reported as ``errno.ENOTEMPTY``, on
which the walk lists the directory again. As a last line of defence,
``rmdir_at`` looks at the name once more after the deletion: if the very
directory it deleted (the same identity) is still there, not marked for
deletion, it reports ``errno.ENOTEMPTY`` too.

The flags, and why each is there
--------------------------------

Every access below is asked for with ``SYNCHRONIZE``, and every relative
open (all but ``open_dir``) with ``FILE_OPEN_REPARSE_POINT`` and
``FILE_SYNCHRONOUS_IO_NONALERT``, sharing reading, writing and deletion:

==================  ======================  ===================================
Operation           Access                  Options
==================  ======================  ===================================
``open_dir``        list, read attributes   by path (``CreateFileW``),
                                            ``FILE_FLAG_BACKUP_SEMANTICS``,
                                            following links
``open_dir_at``     list, read attributes   ``FILE_DIRECTORY_FILE``
``stat_at``         read attributes         none
``unlink_at``, 1    read attributes         ``FILE_NON_DIRECTORY_FILE``
``unlink_at``, 2    ``DELETE``, read attr.  ``FILE_NON_DIRECTORY_FILE``, the
                                            empty name, relative to step 1
``rmdir_at``, 1     read attributes         ``FILE_DIRECTORY_FILE``
``rmdir_at``, 2     ``DELETE``, read attr.  ``FILE_DIRECTORY_FILE``, the empty
                                            name, relative to step 1
``check_deletable`` ``DELETE``, read attr.  none
==================  ======================  ===================================

- ``FILE_OPEN_REPARSE_POINT``: a reparse point (junction, symbolic link,
  volume mount point, cloud placeholder, deduplicated file) is opened
  itself, never followed or recalled.
- ``FILE_DIRECTORY_FILE`` and ``FILE_NON_DIRECTORY_FILE``: an object of the
  wrong kind fails the open itself (``STATUS_NOT_A_DIRECTORY``, reported as
  ``NotADirectoryError``; ``STATUS_FILE_IS_A_DIRECTORY``, reported as
  ``IsADirectoryError``, as the POSIX ``unlinkat`` reports ``EISDIR``), so
  no file is ever opened with ``FILE_LIST_DIRECTORY`` (which for a file is
  the right to read its data, and would draw an antivirus scan) and no
  directory is ever unlinked. A directory link or junction is a directory
  to both.
- ``FILE_READ_ATTRIBUTES`` alone for examining: no data access, so no
  sharing conflict with any other program, and no scan.
- Sharing of reading, writing **and deletion**, on every open, the directory
  handles included: a removal never stops another program from reading,
  writing, renaming or deleting anything, and the walk holds each
  directory's handle open while it deletes that directory, which a handle
  that withheld ``FILE_SHARE_DELETE`` would forbid.
- ``SYNCHRONIZE`` with ``FILE_SYNCHRONOUS_IO_NONALERT``: synchronous I/O,
  which listing a directory through its handle needs.
- ``OBJ_CASE_INSENSITIVE``: names are resolved as ``CreateFileW`` resolves
  them (it sets the same flag), so the object this backend examines under a
  name is the one ``os.lstat`` reaches under it. The names opened are those
  the listing returned, exactly as stored.
- No ``FILE_OPEN_FOR_BACKUP_INTENT`` on relative opens: with the backup
  or restore privilege enabled it would grant what the access control lists
  deny, and ``check_deletable`` must ask the same question the deletion
  asks. Only the parent of the target, which is merely listed, is opened
  with ``FILE_FLAG_BACKUP_SEMANTICS`` (which ``CreateFileW`` needs to open
  a directory at all).
- ``check_deletable`` asks for exactly the access that the deletion asks
  for, and closes the handle at once: if the system denies ``DELETE`` now
  (by the entry's access control list and ``FILE_DELETE_CHILD`` on its
  directory, which it weighs together), it will deny the deletion. A
  denial of access (``STATUS_ACCESS_DENIED``, or any status that Windows
  reports as access denied) counts as such a refusal; a sharing violation,
  an entry being deleted by someone else or one that has gone are not
  refusals that can be predicted.

Errors
------

``NtOpenFile`` reports an ``NTSTATUS``, which ``RtlNtStatusToDosError``
turns into a Windows error code; the Win32 functions report one through
``GetLastError``. Both become :class:`OSError` as CPython's own functions
make them (``OSError(errno, message, filename, winerror)``, so ``errno``,
``winerror`` and the subclass are CPython's), except for three statuses
whose meaning the code alone would lose: ``STATUS_DELETE_PENDING`` (an
entry that someone is deleting: reported as :class:`FileNotFoundError`, an
entry that has gone, never as junk that this removal removed, and the walk
skips it; if it lingers, its directory refuses its own removal),
``STATUS_FILE_IS_A_DIRECTORY`` (:class:`IsADirectoryError`) and
``STATUS_SHARING_VIOLATION`` (``errno.EBUSY``, not a refusal of access).

What remains
------------

- **The last instant.** Between the moment the removal last looks at an
  entry by name and the moment it opens it for step 1, someone may put
  another plain file (or empty directory) under the same name, in the same
  directory; that one is then checked and deleted. It lies in the tree,
  under a name the removal judged junk, which anyone able to put it there
  could have deleted as well. This is the instant that remains on Unix, and
  no program can close it on a live file system.
- **Network shares.** Over SMB, the redirector sends the server a path built
  from the directory handle's own path and the name; the server, not this
  process, resolves it.

Where it differs from the Rust crate
------------------------------------

The Rust crate (cap-std, safe Rust) deletes through ``FILE_FLAG_DELETE_ON_CLOSE``
(classic semantics), lists a directory by its path, cannot open names whose
stem is a DOS device name (``aux.temp``) and refuses trees holding one, and
reads an entry being deleted by someone else as access denied. This backend
deletes with POSIX semantics where the file system has them, lists through
the handle, opens such names exactly (an open relative to a handle knows no
DOS devices), and reads an entry being deleted as one that has gone. Its
identities are those that ``os.stat`` gives on Windows (the 64-bit volume
serial number and the 128-bit file identifier of ``FileIdInfo``, falling
back to the 32-bit serial number and 64-bit file index of
``GetFileInformationByHandle``), where cap-std gives the latter.

Portability, and how it is tested
---------------------------------

Everything above is portable Python, written against :class:`_Native`, a
protocol with one method for each system call; it runs, and is tested to
the last branch, on every platform, against a model of the Windows system
in the tests. Only :class:`_System`, which makes those calls through
ctypes, and :func:`native`, which builds it, exist on Windows alone; they
are measured on Windows, where the whole backend runs against the real
system (see ``exclude_also`` in ``pyproject.toml``).
"""

from __future__ import annotations

import errno
import struct
import sys
from dataclasses import dataclass
from typing import Final, NewType, Protocol

from ._backend import Meta
from ._is_junk import _NAME_SURROGATE, FileKind, _os_path

#: A Windows handle, as an integer.
Handle = NewType("Handle", int)

# --- Constants of the Windows SDK ----------------------------------------------
#
# Written out with the values of the Windows SDK (winnt.h, winternl.h,
# ntifs.h, fileapi.h, minwinbase.h, winerror.h, ntstatus.h), so that the
# portable part of the backend needs no Windows header and no Windows module.

#: ``FILE_LIST_DIRECTORY``: the right to list a directory (for a file, the
#: right to read its data, which is why files are never opened with it).
_FILE_LIST_DIRECTORY: Final = 0x0000_0001
#: ``FILE_READ_ATTRIBUTES``: the right to read an object's attributes.
_FILE_READ_ATTRIBUTES: Final = 0x0000_0080
#: ``DELETE``: the right to delete an object.
_DELETE: Final = 0x0001_0000
#: ``SYNCHRONIZE``: the right that synchronous I/O needs.
_SYNCHRONIZE: Final = 0x0010_0000
#: The access with which a directory is held open: listing its entries and
#: reading its attributes and identity.
_DIRECTORY_ACCESS: Final = _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES
#: The access with which an object about to be deleted is reopened.
_DELETE_ACCESS: Final = _DELETE | _FILE_READ_ATTRIBUTES

#: ``FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE``: the sharing of
#: every open (see the module docs).
_SHARE_ALL: Final = 0x0000_0001 | 0x0000_0002 | 0x0000_0004

#: The open options of ``NtOpenFile``: the object must be a directory...
_FILE_DIRECTORY_FILE: Final = 0x0000_0001
#: ...all I/O on the handle is synchronous and not alertable...
_FILE_SYNCHRONOUS_IO_NONALERT: Final = 0x0000_0020
#: ...the object must not be a directory...
_FILE_NON_DIRECTORY_FILE: Final = 0x0000_0040
#: ...and a reparse point is opened itself, never followed.
_FILE_OPEN_REPARSE_POINT: Final = 0x0020_0000

#: ``OBJ_CASE_INSENSITIVE``: names are matched as Win32 matches them.
_OBJ_CASE_INSENSITIVE: Final = 0x0000_0040
#: ``OPEN_EXISTING`` of ``CreateFileW``: open, never create.
_OPEN_EXISTING: Final = 3
#: ``FILE_FLAG_BACKUP_SEMANTICS`` of ``CreateFileW``: what lets it open a
#: directory at all.
_FILE_FLAG_BACKUP_SEMANTICS: Final = 0x0200_0000

#: The attributes of a file this backend reads.
_FILE_ATTRIBUTE_READONLY: Final = 0x0000_0001
_FILE_ATTRIBUTE_DIRECTORY: Final = 0x0000_0010
_FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x0000_0400

#: The types ``GetFileType`` reports: a file on a disk, a character device
#: (a console, ``NUL``) and a pipe; anything else is unknown.
_FILE_TYPE_DISK: Final = 1
_FILE_TYPE_CHAR: Final = 2
_FILE_TYPE_PIPE: Final = 3

#: The classes of ``FILE_INFO_BY_HANDLE_CLASS`` this backend uses.
_FILE_DISPOSITION_INFO: Final = 4
_FILE_ATTRIBUTE_TAG_INFO: Final = 9
_FILE_ID_BOTH_DIRECTORY_INFO: Final = 10
_FILE_ID_BOTH_DIRECTORY_RESTART_INFO: Final = 11
_FILE_FULL_DIRECTORY_INFO: Final = 14
_FILE_FULL_DIRECTORY_RESTART_INFO: Final = 15
_FILE_ID_INFO: Final = 18
_FILE_DISPOSITION_INFO_EX: Final = 21

#: The flags of ``FILE_DISPOSITION_INFO_EX``: delete, with POSIX semantics.
#: ``FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE`` (0x10) is never used.
_FILE_DISPOSITION_FLAG_DELETE: Final = 0x0000_0001
_FILE_DISPOSITION_FLAG_POSIX_SEMANTICS: Final = 0x0000_0002

#: Windows error codes this backend decides on.
_ERROR_INVALID_FUNCTION: Final = 1
_ERROR_FILE_NOT_FOUND: Final = 2
_ERROR_NO_MORE_FILES: Final = 18
_ERROR_NOT_SUPPORTED: Final = 50
_ERROR_INVALID_PARAMETER: Final = 87
_ERROR_INVALID_LEVEL: Final = 124
#: ``ERROR_FILENAME_EXCED_RANGE``: a name longer than the system takes.
_ERROR_FILENAME_EXCED_RANGE: Final = 206

#: The codes with which a file system says that it does not know an
#: information class or a flag: the cue to fall back to an older one.
_UNSUPPORTED: Final = frozenset(
    {_ERROR_INVALID_FUNCTION, _ERROR_NOT_SUPPORTED, _ERROR_INVALID_PARAMETER, _ERROR_INVALID_LEVEL}
)

#: ``NTSTATUS`` codes whose meaning their Windows error code would lose (each
#: becomes ``ERROR_ACCESS_DENIED`` or ``ERROR_SHARING_VIOLATION``), with the
#: ``errno`` that keeps it (see "Errors" in the module docs).
_STATUS_DELETE_PENDING: Final = 0xC000_0056
_STATUS_FILE_IS_A_DIRECTORY: Final = 0xC000_00BA
_STATUS_SHARING_VIOLATION: Final = 0xC000_0043
_STATUS_ERRNO: Final = {
    _STATUS_DELETE_PENDING: errno.ENOENT,
    _STATUS_FILE_IS_A_DIRECTORY: errno.EISDIR,
    _STATUS_SHARING_VIOLATION: errno.EBUSY,
}

#: The ``errno`` that CPython gives each Windows error code this backend
#: meets (``winerror_to_errno`` of CPython's ``PC/errmap.h``), so that an
#: error built here has the same ``errno`` everywhere: on Windows CPython
#: derives it from the code itself; elsewhere (the tests) this table does.
#: Any other code is ``errno.EINVAL``, as in CPython.
_DOS_ERRNO: Final = {
    _ERROR_FILE_NOT_FOUND: errno.ENOENT,
    3: errno.ENOENT,  # ERROR_PATH_NOT_FOUND
    5: errno.EACCES,  # ERROR_ACCESS_DENIED
    6: errno.EBADF,  # ERROR_INVALID_HANDLE
    _ERROR_NO_MORE_FILES: errno.ENOENT,
    32: errno.EACCES,  # ERROR_SHARING_VIOLATION
    145: errno.ENOTEMPTY,  # ERROR_DIR_NOT_EMPTY
    267: errno.ENOTDIR,  # ERROR_DIRECTORY
}

#: The longest name, in bytes of UTF-16, that a ``UNICODE_STRING`` can hold.
_MAX_NAME_BYTES: Final = 0xFFFE

# --- Layouts of the structures the system fills ---------------------------------
#
# Read with struct, little-endian (every Windows architecture is), at the
# offsets of the Windows SDK, so that they can be read and tested anywhere.

#: ``FILE_ATTRIBUTE_TAG_INFO``: the attributes and the reparse tag.
_ATTRIBUTE_TAG: Final = struct.Struct("<II")
#: ``FILE_ID_INFO``: the 64-bit volume serial number and the 128-bit file ID.
_ID_INFO: Final = struct.Struct("<Q16s")
#: ``BY_HANDLE_FILE_INFORMATION``: the attributes, three times (skipped), the
#: 32-bit volume serial number, the size (high, low), the number of links and
#: the file index (high, low).
_BY_HANDLE: Final = struct.Struct("<I24xIIIIII")
#: The head of every entry of a directory listing: the offset of the next
#: entry (0 for the last) and, at offset 60 in both classes used, the length
#: of the name in bytes.
_DIRECTORY_ENTRY: Final = struct.Struct("<I56xI")
#: Where the name begins in a ``FILE_ID_BOTH_DIR_INFO`` (after the short name
#: and the 64-bit file ID) and in a ``FILE_FULL_DIR_INFO``.
_ID_BOTH_NAME_OFFSET: Final = 104
_FULL_NAME_OFFSET: Final = 68
#: The classes of a listing, in the order they are tried: the class that
#: restarts the listing, the class that continues it, and where the name is.
_LISTING_CLASSES: Final = (
    (_FILE_ID_BOTH_DIRECTORY_RESTART_INFO, _FILE_ID_BOTH_DIRECTORY_INFO, _ID_BOTH_NAME_OFFSET),
    (_FILE_FULL_DIRECTORY_RESTART_INFO, _FILE_FULL_DIRECTORY_INFO, _FULL_NAME_OFFSET),
)
#: The size of the buffer of each call of a listing: 64 KiB, the most that
#: some network redirectors accept in one call (larger buffers are refused).
_LISTING_SIZE: Final = 64 * 1024

#: The messages of the refusals this backend makes itself.
_NOT_SINGLE: Final = (
    'not a single name: it is empty, "." or "..", or it holds a separator, '
    "a colon or a NUL character, or it is too long"
)
_NOT_PLAIN: Final = (
    "it is not a plain {}: it is a junction, a link or another reparse point, "
    "which is never entered or removed"
)
_CHANGED: Final = "it changed between its examination and its deletion"
_NOT_EMPTY: Final = "it was not empty when it was to be deleted"


# --- Errors ---------------------------------------------------------------------


class _SystemError(OSError):
    """A system call of the backend that failed, as the system reported it.

    The backend turns it into the :class:`OSError` that CPython would raise
    (see :func:`_os_error`) before it leaves the backend; it is an
    :class:`OSError` itself only so that, should one ever escape, the walk
    would still take it for an error of the system and stop.
    """

    def __init__(self, code: int, text: str, status: int | None = None) -> None:
        """Record the Windows error ``code``, its ``text`` and the ``NTSTATUS``, if any."""
        super().__init__(None, text)
        self.code = code
        """The Windows error code (``GetLastError``, or ``RtlNtStatusToDosError``)."""
        self.text = text
        """The system's description of the code."""
        self.status = status
        """The ``NTSTATUS`` of a native call (unsigned), or None for a Win32 call."""


def _os_error(failure: _SystemError, filename: str | None) -> OSError:
    """The :class:`OSError` for ``failure``, as CPython would raise it, about ``filename``.

    Three statuses keep their own meaning through the ``errno`` of
    ``_STATUS_ERRNO``; every other failure is built as CPython builds the
    errors of its own Windows functions, from the Windows error code.
    """
    text = failure.text
    if failure.status is not None:
        text = f"{text} (NTSTATUS 0x{failure.status:08X})"
        kept = _STATUS_ERRNO.get(failure.status)
        if kept is not None:
            return OSError(kept, text, filename)
    return OSError(_DOS_ERRNO.get(failure.code, errno.EINVAL), text, filename, failure.code)


def _single_name(name: str) -> str:
    r"""Return ``name``, checked to be one name that an open relative to a directory keeps there.

    Refused (``errno.EINVAL``): the empty name, ``.`` and ``..``, and any
    name holding a separator (``\`` or ``/``), a colon (which would name an
    alternate data stream of another entry) or a NUL character, or too long
    for the system to take. Names that a directory's own listing returns
    never hold any of these; names that are not valid UTF-16 (unpaired
    surrogates) are kept exactly.
    """
    if (
        name in ("", ".", "..")
        or any(character in name for character in "\\/:\0")
        or len(name.encode("utf-16-le", "surrogatepass")) > _MAX_NAME_BYTES
    ):
        raise OSError(errno.EINVAL, _NOT_SINGLE, name)
    return name


# --- Kinds and metadata -----------------------------------------------------------

#: The kinds of the objects that are not files on a disk, by ``GetFileType``.
_OTHER_TYPES: Final = {_FILE_TYPE_CHAR: FileKind.CHAR_DEVICE, _FILE_TYPE_PIPE: FileKind.FIFO}


def _kind(attributes: int, tag: int, file_type: int) -> FileKind:
    """The kind of an object, from its attributes, its reparse tag and its type.

    Decided as :func:`junk_cleaner._is_junk._kind_of` decides it from
    ``os.lstat`` of the same object, and as the Rust crate's ``FileKind::of``
    does for a reparse point: a reparse point whose tag is a name surrogate
    (a symbolic link, a junction, a volume mount point) is a symbolic link;
    any other reparse point (a cloud placeholder, a deduplicated file) is a
    reparse point; then an object that is not on a disk is a character
    device, a pipe or something else; then a directory, then a regular file.
    """
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        return FileKind.SYMLINK if tag & _NAME_SURROGATE else FileKind.REPARSE_POINT
    if file_type != _FILE_TYPE_DISK:
        return _OTHER_TYPES.get(file_type, FileKind.OTHER)
    if attributes & _FILE_ATTRIBUTE_DIRECTORY:
        return FileKind.DIRECTORY
    return FileKind.REGULAR_FILE


def _is_directory(attributes: int, tag: int) -> bool:
    """Whether an object opened by path, links followed, is a directory to open.

    As the Rust standard library's ``is_dir``: a directory that is not a
    name surrogate. A folder that is another kind of reparse point (the root
    of a OneDrive folder, a cloud placeholder) is a directory here: only the
    parent of the target is opened by path, and a parent is only listed.
    """
    surrogate = attributes & _FILE_ATTRIBUTE_REPARSE_POINT and tag & _NAME_SURROGATE
    return bool(attributes & _FILE_ATTRIBUTE_DIRECTORY) and not surrogate


@dataclass(frozen=True, slots=True)
class _Examined:
    """What the backend reads of an open object."""

    kind: FileKind
    """Its kind (see :func:`_kind`)."""
    attributes: int
    """Its attributes (``FILE_ATTRIBUTE_*``)."""
    device: int
    """The serial number of its volume."""
    inode: int
    """Its file identifier on that volume."""


def _entry_meta(examined: _Examined) -> Meta:
    """The :class:`Meta` of an object examined as an entry of its directory.

    Its own removal is judged by it. A read-only file or folder cannot be
    deleted (the disposition is refused), so the attribute makes it
    immutable and the check predicts the refusal. Windows has no owners in
    the POSIX sense, no sticky bit and no mount identity apart from the
    volume (a volume mounted on a folder is a reparse point, which is never
    entered).
    """
    return Meta(
        kind=examined.kind,
        device=examined.device,
        inode=examined.inode,
        mount=None,
        owner=None,
        sticky=False,
        immutable=examined.kind in (FileKind.REGULAR_FILE, FileKind.DIRECTORY)
        and bool(examined.attributes & _FILE_ATTRIBUTE_READONLY),
    )


def _directory_meta(examined: _Examined) -> Meta:
    """The :class:`Meta` of an open directory, whose entries are judged by it.

    Here the read-only attribute is not immutability: Windows does not
    honour it on a folder for the folder's contents, and Explorer sets it on
    every customised folder (Documents, Pictures, a folder with a
    ``desktop.ini``) as a mere marker. A folder so marked lets its entries be
    removed; only its own removal is refused, which :func:`_entry_meta`
    reports. As the Rust crate's ``directory_meta``.
    """
    meta = _entry_meta(examined)
    return Meta(
        kind=meta.kind,
        device=meta.device,
        inode=meta.inode,
        mount=meta.mount,
        owner=meta.owner,
        sticky=meta.sticky,
        immutable=False,
    )


# --- Listings ---------------------------------------------------------------------


def _malformed() -> OSError:
    """The error for a listing that the system returned but that cannot be read."""
    return OSError(errno.EIO, "the system returned a directory listing that cannot be read")


def _names(raw: bytes, name_offset: int) -> list[str]:
    """The names of one buffer of a listing whose entries hold their names at ``name_offset``.

    The entries are chained by the offset of the next one, 0 ending the
    chain; each name is UTF-16, decoded exactly (an unpaired surrogate is
    kept as it is, so that the name opens the same entry again). ``.`` and
    ``..`` are left out. A chain or a name that runs past the buffer is an
    error, never a guess.
    """
    names: list[str] = []
    offset = 0
    while True:
        if offset + _DIRECTORY_ENTRY.size > len(raw):
            raise _malformed()
        following, length = _DIRECTORY_ENTRY.unpack_from(raw, offset)
        start = offset + name_offset
        if start + length > len(raw) or length % 2:
            raise _malformed()
        name = raw[start : start + length].decode("utf-16-le", "surrogatepass")
        if name not in (".", ".."):
            names.append(name)
        if following == 0:
            return names
        offset += following


# --- The system ---------------------------------------------------------------------


class _Native(Protocol):
    """The system calls of the backend, one method for each.

    Every method raises :class:`_SystemError` when its call fails; nothing
    else is decided here.
    """

    def open_at(self, root: Handle, name: str, access: int, options: int) -> Handle:
        """``NtOpenFile``: open ``name`` relative to ``root`` (the empty name: its own object)."""

    def open_path(self, path: str, access: int, flags: int) -> Handle:
        """``CreateFileW``: open an existing object by path, following links."""

    def query(self, handle: Handle, info_class: int, size: int) -> bytes:
        """``GetFileInformationByHandleEx``: the ``size`` bytes of ``info_class``."""

    def query_classic(self, handle: Handle) -> bytes:
        """``GetFileInformationByHandle``: the bytes of a ``BY_HANDLE_FILE_INFORMATION``."""

    def file_type(self, handle: Handle) -> int:
        """``GetFileType``: the type of the object (0 when it cannot be told)."""

    def set_information(self, handle: Handle, info_class: int, payload: bytes) -> None:
        """``SetFileInformationByHandle``: set ``info_class`` to ``payload``."""

    def close(self, handle: Handle) -> None:
        """``CloseHandle``."""


# --- The backend ------------------------------------------------------------------


class WindowsBackend:
    """The backend that works through open directory handles on Windows.

    Written against :class:`_Native`; on Windows, :func:`native` gives the
    system itself. See the module documentation for the method and its
    guarantees.
    """

    def __init__(self, native: _Native) -> None:
        """Use the system calls of ``native``."""
        self._native = native

    # --- Calls, with their failures turned into the errors of CPython ----------

    def _open(self, root: Handle, name: str, access: int, options: int, shown: str) -> Handle:
        """Open ``name`` relative to ``root`` (see the flags in the module docs)."""
        try:
            return self._native.open_at(
                root,
                name,
                access | _SYNCHRONIZE,
                options | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT,
            )
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _query(self, handle: Handle, info_class: int, size: int, shown: str | None) -> bytes:
        """Read ``size`` bytes of ``info_class`` about the object of ``handle``."""
        try:
            return self._native.query(handle, info_class, size)
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _identity(self, handle: Handle, shown: str | None) -> tuple[int, int]:
        """The volume serial number and the file identifier of the object of ``handle``.

        ``FileIdInfo`` gives the 128-bit identifier that ReFS needs (its
        64-bit file index need not be unique) and that ``os.stat`` gives; a
        file system that does not know the class gives the 64-bit index of
        ``GetFileInformationByHandle`` instead.
        """
        try:
            serial, file_id = _ID_INFO.unpack(
                self._native.query(handle, _FILE_ID_INFO, _ID_INFO.size)
            )
        except _SystemError as failure:
            if failure.code not in _UNSUPPORTED:
                raise _os_error(failure, shown) from None
        else:
            return serial, int.from_bytes(file_id, "little")
        try:
            raw = self._native.query_classic(handle)
        except _SystemError as failure:
            raise _os_error(failure, shown) from None
        _attributes, serial, _high_size, _low_size, _links, high, low = _BY_HANDLE.unpack(raw)
        return serial, (high << 32) | low

    def _kind_of(self, handle: Handle, shown: str | None) -> tuple[FileKind, int]:
        """The kind and the attributes of the object of ``handle``.

        A type that ``GetFileType`` cannot tell (0) is no file on a disk:
        never junk, never entered.
        """
        raw = self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, shown)
        attributes, tag = _ATTRIBUTE_TAG.unpack(raw)
        return _kind(attributes, tag, self._native.file_type(handle)), attributes

    def _examine(self, handle: Handle, shown: str | None) -> _Examined:
        """Everything the backend reads of the object of ``handle``."""
        kind, attributes = self._kind_of(handle, shown)
        device, inode = self._identity(handle, shown)
        return _Examined(kind, attributes, device, inode)

    # --- Deletion -------------------------------------------------------------

    def _dispose(self, handle: Handle, shown: str) -> None:
        """Ask for the deletion of the object of ``handle``: POSIX semantics, else classic."""
        try:
            self._native.set_information(
                handle,
                _FILE_DISPOSITION_INFO_EX,
                struct.pack(
                    "<I", _FILE_DISPOSITION_FLAG_DELETE | _FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                ),
            )
        except _SystemError as failure:
            if failure.code not in _UNSUPPORTED:
                raise _os_error(failure, shown) from None
        else:
            return
        # The file system knows neither the class nor POSIX semantics: the
        # classic disposition (a BOOLEAN DeleteFile), which takes effect when
        # the last handle to the object closes.
        try:
            self._native.set_information(handle, _FILE_DISPOSITION_INFO, struct.pack("<B", 1))
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _delete(self, checked: Handle, shown: str, kind: FileKind, options: int) -> tuple[int, int]:
        """Delete the object that ``checked`` holds, once it is known to be a plain ``kind``.

        Steps 1 to 3 of "Deleting the object that was checked" in the module
        docs: ``checked`` was opened without the right to delete; the object
        is reopened under the empty name with it, examined again, and only
        then deleted. Returns the identity of the object deleted.
        """
        before = self._examine(checked, shown)
        if before.kind is not kind:
            raise OSError(None, _NOT_PLAIN.format(kind), shown)
        deleting = self._open(checked, "", _DELETE_ACCESS, options, shown)
        try:
            after = self._examine(deleting, shown)
            if after.kind is not kind or (after.device, after.inode) != (
                before.device,
                before.inode,
            ):
                raise OSError(None, _CHANGED, shown)
            self._dispose(deleting, shown)
        finally:
            self._native.close(deleting)
        return before.device, before.inode

    # --- The operations of the backend ----------------------------------------

    def open_dir(self, path: str) -> Handle:
        """Open a directory by path, following links (only ever the parent of the target)."""
        # A NUL would end the path early, in the system's eyes, and open
        # another folder; the os functions refuse it alike.
        if "\0" in path:
            raise ValueError("embedded null character in path")
        try:
            handle = self._native.open_path(
                _os_path(path), _DIRECTORY_ACCESS | _SYNCHRONIZE, _FILE_FLAG_BACKUP_SEMANTICS
            )
        except _SystemError as failure:
            raise _os_error(failure, path) from None
        try:
            attributes, tag = _ATTRIBUTE_TAG.unpack(
                self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, path)
            )
        except BaseException:
            # Nothing else would close it: it never reaches the walk.
            self._native.close(handle)
            raise
        if not _is_directory(attributes, tag):
            self._native.close(handle)
            raise NotADirectoryError(errno.ENOTDIR, "it is not a directory", path)
        return handle

    def open_dir_at(self, directory: Handle, name: str) -> Handle:
        """Open a subdirectory relative to its directory, never following it.

        Only a plain directory is ever entered: a file fails the open itself,
        and a junction, a directory link or any other reparse point is closed
        again at once.
        """
        handle = self._open(
            directory, _single_name(name), _DIRECTORY_ACCESS, _FILE_DIRECTORY_FILE, name
        )
        try:
            kind, _attributes = self._kind_of(handle, name)
        except BaseException:
            # Nothing else would close it: it never reaches the walk.
            self._native.close(handle)
            raise
        if kind is not FileKind.DIRECTORY:
            self._native.close(handle)
            raise NotADirectoryError(errno.ENOTDIR, _NOT_PLAIN.format("directory"), name)
        return handle

    def stat_at(self, directory: Handle, name: str) -> Meta:
        """Read the metadata of an entry, opened for its attributes alone, never followed."""
        handle = self._open(directory, _single_name(name), _FILE_READ_ATTRIBUTES, 0, name)
        try:
            return _entry_meta(self._examine(handle, name))
        finally:
            self._native.close(handle)

    def stat_dir(self, directory: Handle) -> Meta:
        """Read the metadata of an open directory: the very one its handle holds."""
        return _directory_meta(self._examine(directory, None))

    def list(self, directory: Handle) -> list[str]:
        """List a directory through its handle, from its first entry on every call.

        The class that restarts the listing is asked first, then the class
        that continues it, until the system has no more entries. A file
        system that lacks the ``FileIdBothDirectory`` classes is listed with
        the ``FileFullDirectory`` ones.
        """
        for restart, following, name_offset in _LISTING_CLASSES:
            try:
                first = self._native.query(directory, restart, _LISTING_SIZE)
            except _SystemError as failure:
                if failure.code in _UNSUPPORTED:
                    continue
                if failure.code in (_ERROR_NO_MORE_FILES, _ERROR_FILE_NOT_FOUND):
                    # An empty directory without "." and ".." (the root of
                    # a FAT volume): nothing at all to list.
                    return []
                raise _os_error(failure, None) from None
            names = _names(first, name_offset)
            while True:
                try:
                    more = self._native.query(directory, following, _LISTING_SIZE)
                except _SystemError as failure:
                    if failure.code == _ERROR_NO_MORE_FILES:
                        return names
                    raise _os_error(failure, None) from None
                names.extend(_names(more, name_offset))
        raise OSError(errno.EINVAL, "the file system offers no way to list a directory by handle")

    def unlink_at(self, directory: Handle, name: str) -> None:
        """Remove a plain file: opened, checked and deleted through a handle to it."""
        checked = self._open(
            directory, _single_name(name), _FILE_READ_ATTRIBUTES, _FILE_NON_DIRECTORY_FILE, name
        )
        try:
            self._delete(checked, name, FileKind.REGULAR_FILE, _FILE_NON_DIRECTORY_FILE)
        finally:
            self._native.close(checked)

    def rmdir_at(self, directory: Handle, name: str) -> None:
        """Remove an empty plain directory: opened, checked and deleted through a handle to it.

        A directory that is not empty is refused by the system with
        ``ERROR_DIR_NOT_EMPTY`` (``errno.ENOTEMPTY``); should the very
        directory deleted still be there afterwards, unmarked, the same is
        reported (see the module docs).
        """
        checked = self._open(
            directory, _single_name(name), _FILE_READ_ATTRIBUTES, _FILE_DIRECTORY_FILE, name
        )
        try:
            identity = self._delete(checked, name, FileKind.DIRECTORY, _FILE_DIRECTORY_FILE)
        finally:
            self._native.close(checked)
        try:
            now = self.stat_at(directory, name)
        except FileNotFoundError:
            return  # Gone, or marked for deletion until the walk's handle closes.
        if (now.device, now.inode) == identity:
            raise OSError(errno.ENOTEMPTY, _NOT_EMPTY, name)
        # Something else has taken the name; the directory that was checked went.

    def check_writable(self, directory: Handle) -> None:
        """Do nothing: Windows decides each deletion by the entry (see check_deletable)."""

    def check_deletable(self, directory: Handle, name: str) -> None:
        """Raise PermissionError if the system denies the deletion of ``name`` now.

        The deletion's own access is asked for and released at once: a
        denial now is a denial then. Anything else (the entry has gone,
        someone else is deleting it, another program holds it without
        sharing its deletion, a name that cannot be opened) is not a refusal
        that can be predicted, and surfaces, if it lasts, when the removal
        is attempted.
        """
        try:
            handle = self._open(directory, _single_name(name), _DELETE_ACCESS, 0, name)
        except OSError as error:
            if isinstance(error, PermissionError):
                raise
            return
        self._native.close(handle)

    def effective_uid(self) -> int | None:
        """No user number: Windows has security identifiers, and no sticky directories."""
        return None

    def close(self, directory: Handle) -> None:
        """Close a directory handle."""
        self._native.close(directory)


# --- The system itself (Windows only) --------------------------------------------

if sys.platform == "win32":  # pragma: windows only
    import ctypes
    import functools

    #: ``INVALID_HANDLE_VALUE``, as ctypes returns it for a ``HANDLE``.
    _INVALID_HANDLE_VALUE: Final = ctypes.c_void_p(-1).value

    class _UnicodeString(ctypes.Structure):
        """``UNICODE_STRING``: a counted UTF-16 string, its lengths in bytes."""

        _fields_ = (
            ("Length", ctypes.c_uint16),
            ("MaximumLength", ctypes.c_uint16),
            ("Buffer", ctypes.c_void_p),
        )

    class _ObjectAttributes(ctypes.Structure):
        """``OBJECT_ATTRIBUTES``: the name ``NtOpenFile`` opens, and relative to what."""

        _fields_ = (
            ("Length", ctypes.c_uint32),
            ("RootDirectory", ctypes.c_void_p),
            ("ObjectName", ctypes.c_void_p),
            ("Attributes", ctypes.c_uint32),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        )

    class _IoStatusBlock(ctypes.Structure):
        """``IO_STATUS_BLOCK``, which ``NtOpenFile`` fills and the backend never reads."""

        _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t))

    class _System:
        """The system calls of the backend, through ctypes: one method, one call."""

        def __init__(self) -> None:
            """Bind the functions of ntdll and kernel32, with their exact signatures.

            The DLLs are loaded as private instances: the signatures set here
            would otherwise apply to every user of ``ctypes.windll`` in the
            process. kernel32's functions keep their last error for
            :func:`ctypes.get_last_error`, read right after each call.
            """
            ntdll = ctypes.WinDLL("ntdll")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
            self._nt_open_file = ntdll.NtOpenFile
            self._nt_open_file.argtypes = (pointer, u32, pointer, pointer, u32, u32)
            self._nt_open_file.restype = ctypes.c_int32
            self._to_dos_error = ntdll.RtlNtStatusToDosError
            self._to_dos_error.argtypes = (ctypes.c_int32,)
            self._to_dos_error.restype = u32
            self._create_file = kernel32.CreateFileW
            self._create_file.argtypes = (ctypes.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
            self._create_file.restype = pointer
            self._get_information_ex = kernel32.GetFileInformationByHandleEx
            self._get_information_ex.argtypes = (pointer, ctypes.c_int, pointer, u32)
            self._get_information_ex.restype = ctypes.c_int
            self._get_information = kernel32.GetFileInformationByHandle
            self._get_information.argtypes = (pointer, pointer)
            self._get_information.restype = ctypes.c_int
            self._get_file_type = kernel32.GetFileType
            self._get_file_type.argtypes = (pointer,)
            self._get_file_type.restype = u32
            self._set_information = kernel32.SetFileInformationByHandle
            self._set_information.argtypes = (pointer, ctypes.c_int, pointer, u32)
            self._set_information.restype = ctypes.c_int
            self._close_handle = kernel32.CloseHandle
            self._close_handle.argtypes = (pointer,)
            self._close_handle.restype = ctypes.c_int

        @staticmethod
        def _failure(code: int, status: int | None = None) -> _SystemError:
            """The failure with the Windows error ``code``, described by the system."""
            return _SystemError(code, ctypes.FormatError(code).strip(), status)

        def _last_failure(self) -> _SystemError:
            """The failure of the kernel32 call just made."""
            return self._failure(ctypes.get_last_error())

        def open_at(self, root: Handle, name: str, access: int, options: int) -> Handle:
            """``NtOpenFile``, relative to ``root``, the name passed exactly as UTF-16."""
            encoded = name.encode("utf-16-le", "surrogatepass")
            if len(encoded) > _MAX_NAME_BYTES:
                raise self._failure(_ERROR_FILENAME_EXCED_RANGE)
            # The name is counted, not terminated; its buffer, the string and
            # the attributes live in this frame until the call returns.
            characters = ctypes.create_string_buffer(encoded, len(encoded) + 2)
            text = _UnicodeString(
                len(encoded), len(encoded), ctypes.addressof(characters) if encoded else None
            )
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                root,
                ctypes.addressof(text),
                _OBJ_CASE_INSENSITIVE,
                None,
                None,
            )
            status_block = _IoStatusBlock()
            opened = ctypes.c_void_p()
            status = int(
                self._nt_open_file(
                    ctypes.addressof(opened),
                    access,
                    ctypes.addressof(attributes),
                    ctypes.addressof(status_block),
                    _SHARE_ALL,
                    options,
                )
            )
            # NT_SUCCESS: a negative NTSTATUS is an error or a warning.
            if status < 0:
                raise self._failure(int(self._to_dos_error(status)), status & 0xFFFF_FFFF)
            return Handle(opened.value or 0)

        def open_path(self, path: str, access: int, flags: int) -> Handle:
            """``CreateFileW`` with ``OPEN_EXISTING`` and the sharing of every open."""
            opened = self._create_file(path, access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
            if opened is None or opened == _INVALID_HANDLE_VALUE:
                raise self._last_failure()
            return Handle(int(opened))

        def query(self, handle: Handle, info_class: int, size: int) -> bytes:
            """``GetFileInformationByHandleEx`` into a buffer of ``size`` bytes."""
            buffer = ctypes.create_string_buffer(size)
            if not self._get_information_ex(handle, info_class, ctypes.addressof(buffer), size):
                raise self._last_failure()
            return buffer.raw

        def query_classic(self, handle: Handle) -> bytes:
            """``GetFileInformationByHandle`` into a ``BY_HANDLE_FILE_INFORMATION``."""
            buffer = ctypes.create_string_buffer(_BY_HANDLE.size)
            if not self._get_information(handle, ctypes.addressof(buffer)):
                raise self._last_failure()
            return buffer.raw

        def file_type(self, handle: Handle) -> int:
            """``GetFileType`` (``FILE_TYPE_UNKNOWN``, 0, when it cannot tell)."""
            return int(self._get_file_type(handle))

        def set_information(self, handle: Handle, info_class: int, payload: bytes) -> None:
            """``SetFileInformationByHandle`` with ``payload`` as the structure."""
            buffer = ctypes.create_string_buffer(payload, len(payload))
            if not self._set_information(
                handle, info_class, ctypes.addressof(buffer), len(payload)
            ):
                raise self._last_failure()

        def close(self, handle: Handle) -> None:
            """``CloseHandle``."""
            if not self._close_handle(handle):
                raise self._last_failure()

    @functools.cache
    def native() -> _Native:
        """The system calls of this process, bound once and shared by every backend."""
        return _System()
