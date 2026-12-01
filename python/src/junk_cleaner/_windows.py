# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The Windows backend of the removal, through ctypes: every operation opens
# its entry relative to an open directory handle and never follows a
# junction, a symbolic link or any other reparse point, so a tree that
# changes during a removal cannot redirect it outside itself; and an entry
# is examined and deleted through one handle that no one else can use to
# rename or delete it. The counterpart of src/remove_empty/windows.rs.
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
the window, but cannot close it. The review of the Windows engines that
followed found more: an entry renamed out of the tree, in the instant
between its examination and its deletion, was deleted where it went (RA4);
a junk folder moved out of the tree was listed again, and emptied, where it
lay (RA2); and over a network share the server, not this process, resolves
each name, so a junction swapped in on the server still redirected it.

How it is met
-------------

This backend never resolves a path inside the tree. The parent of the
target is opened once by path (``NtOpenFile`` on the NT form of the path,
following links, as a path through a linked folder still names that
folder); from then on, every entry is opened by its single name **relative
to the handle of the directory that holds it** (``NtOpenFile`` with that
handle as the ``RootDirectory`` of the object attributes), never following a
reparse point (``FILE_OPEN_REPARSE_POINT``). A handle stays bound to the
object it was opened on, wherever that object is moved or renamed
afterwards, so:

- an entry swapped for a junction or a link *before* it is opened is opened
  itself, never followed, and is then refused: it is reported as a symbolic
  link or a reparse point, no directory handle is ever kept on it, and
  nothing is deleted through it;
- a directory swapped for a junction *after* it was opened makes no
  difference to anything inside it: its handle still names the original
  directory, and every later operation within it (listing, examining,
  opening, deleting) happens there, never at the junction's target.

Pinned folders
--------------

Every folder the walk holds (the parent of the target, opened by path, the
target and every folder it enters) is opened sharing reading and writing
but **not deletion**. Renaming, moving or deleting a folder needs an open
that asks for ``DELETE``, which that sharing refuses, so while the walk
holds a folder no other program can take it out of its place (the open
fails with a sharing violation); SMB servers enforce sharing too, so this
holds on a network share. So no folder the walk works in can leave the
tree in mid-removal (finding RA2), and the walk looks at no chain of
folders (:meth:`WindowsBackend.pins_folders`; see
:mod:`junk_cleaner._remove_empty`). The walk gives a folder's handle up
just before the folder's removal, which opens it afresh with ``DELETE``
(it would otherwise meet that very sharing); the removal then holds the
name to the identity of the folder walked, so a folder moved in that
instant, and another put in its place, is never deleted.

A side effect, intended: during a removal, other programs cannot rename,
move or delete the folders being worked in, nor the parent of the target;
they get a sharing violation until the walk lets each go. A folder that
another program already holds with the right to delete it cannot be
pinned (the walk's open meets that program's access): it is refused as
held open by another program (:class:`~junk_cleaner._backend.HeldOpenError`),
the same refusal the check predicts for an entry held without shared
deletion.

The listing, too, goes through the handle (``GetFileInformationByHandleEx``
with the directory classes), not through a path: a listing by path, as
cap-std's in the Rust crate, applies Win32's rewriting of names (a folder
``album.`` would be listed as its sibling ``album``) and resolves the path
again.

Deleting the object that was checked, through one handle
--------------------------------------------------------

An entry is deleted through **one handle**, opened, examined and deleted
before it is closed:

1. the entry is opened by name, relative to its directory, with ``DELETE``
   and ``FILE_READ_ATTRIBUTES`` access, sharing reading and writing **but not
   deletion**. While that handle is open, no other program can open the
   entry to rename or delete it (the open fails with a sharing violation),
   and NTFS refuses to rename any folder above an entry that is open
   (verified on Windows 11: both fail while the handle is held);
2. through that handle the entry is examined: it must be a plain file for
   ``unlink_at`` or a plain directory for ``rmdir_at`` (a junction, a link,
   a placeholder or any other reparse point is refused, and goes nowhere,
   not even as a link: a link is never junk), with the identity (volume
   serial number and file identifier) of the status the walk judged, and
   it must not be marked for deletion already (another program's deletion,
   never counted as this removal's). A folder that carries named data
   streams is refused (:class:`~junk_cleaner._backend.NamedStreamsError`).
   The folders above it need no look: the walk holds each, pinned (see
   "Pinned folders");
3. the deletion is asked for through that same handle
   (``NtSetInformationFile``, which reports the ``NTSTATUS`` itself):
   ``FileDispositionInformationEx`` with ``FILE_DISPOSITION_DELETE |
   FILE_DISPOSITION_POSIX_SEMANTICS``, and, only where the file system does
   not know the class or the flag (FAT, exFAT, network redirectors, older
   releases of Windows: ``ERROR_INVALID_PARAMETER``, ``ERROR_NOT_SUPPORTED``,
   ``ERROR_INVALID_FUNCTION`` or ``ERROR_INVALID_LEVEL``), the classic
   ``FileDispositionInformation``; never after a denial of access or a
   sharing violation. ``FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`` is
   never passed: a read-only file or folder refuses its deletion
   (``STATUS_CANNOT_DELETE``), which the check predicts through
   :attr:`Meta.immutable`. For a directory, success is then proven, never
   assumed: ``FileStandardInfo`` read through the handle must show the
   deletion pending, or the directory is reported as not empty; and once
   the handle is closed, the name is looked at again (the very directory
   still there, unmarked, is not empty either; a denial of access is never
   taken for success).

So the object deleted is exactly the one that was checked, at the place
where it was checked: it cannot be renamed away, and nothing else can take
its name, between its examination and its deletion. (Before this design, an
entry was examined through one handle and deleted through a second one
opened under the empty name, which reached the object wherever it had been
renamed to, even outside the tree, finding RA4.)

**POSIX semantics, and why.** With the classic disposition an object is
deleted only when the last handle to it closes: a junk file that another
program (an antivirus scanner, the indexer) holds open lingers, marked for
deletion, its name still taken, and its folder cannot be removed, so the
removal stops part-way. With POSIX semantics the name leaves the folder the
moment the deleting handle closes, whatever other handles remain (NTFS
keeps the object, nameless, until they close). Verified on Windows 11 ARM64
on NTFS: a file deleted so while another handle to it (sharing deletion)
stays open is gone from its folder at once, and so is a directory; with the
classic disposition the same file stays listed,
and opening it fails with ``STATUS_DELETE_PENDING``. Both refuse a
directory that is not empty (``STATUS_DIRECTORY_NOT_EMPTY``, reported as
``errno.ENOTEMPTY``, on which the walk lists the directory again) and a
read-only object.

**Entries deleted by someone else.** An entry that another program deletes
first is gone: the open by name finds nothing, or a name whose deletion is
pending (``STATUS_DELETE_PENDING``), or, should the object be deleted under
the handle by some file system that allows it, the disposition meets
``STATUS_FILE_DELETED``; each is reported as :class:`FileNotFoundError`, an
entry that has gone, which the walk skips and never counts as removed by
this removal. (Before this design, ``STATUS_FILE_DELETED`` reached the walk
as a denial of access, through ``SetFileInformationByHandle``, which keeps
only the Win32 code, and stopped it: finding PC1.)

The flags, and why each is there
--------------------------------

==================  ========================  =====================  ============================
Operation           Access                    Sharing                Options
==================  ========================  =====================  ============================
``open_dir``        list, read attributes,    read, write            by path, following links;
                    ``SYNCHRONIZE``                                  directory, synchronous I/O
``open_dir_at``     list, read attributes,    read, write            directory, synchronous I/O
                    ``SYNCHRONIZE``
``stat_at``         read attributes           read, write, delete    none
``stat_path``       read attributes           read, write, delete    by path, following links
``unlink_at``       ``DELETE``, read attr.    read, write            not a directory,
                                                                     complete if oplocked
``rmdir_at``        ``DELETE``, read attr.    read, write            directory, complete if
                                                                     oplocked
``check_deletable`` ``DELETE``, read attr.    read, write            complete if oplocked
==================  ========================  =====================  ============================

Every relative open (all but ``open_dir`` and ``stat_path``) adds
``FILE_OPEN_REPARSE_POINT``.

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
  sharing conflict with any other program, no scan, and no oplock broken
  (measured: an open for attributes alone never waits on one).
- ``SYNCHRONIZE`` and ``FILE_SYNCHRONOUS_IO_NONALERT`` **only on the handles
  that are listed**: listing a directory through its handle is the one
  operation that needs synchronous I/O. Queries and the disposition do not
  (the system completes them before returning, on any handle), and
  ``SYNCHRONIZE`` is a right that only the entry's own access control list
  can grant, where ``FILE_READ_ATTRIBUTES`` is granted by the folder's
  ``FILE_LIST_DIRECTORY`` and ``DELETE`` by its ``FILE_DELETE_CHILD``. So a
  junk file whose own list grants this user nothing, in a folder that
  grants the user full control, is examined and deleted, as
  ``DeleteFileW`` (Explorer, ``del``) deletes it (finding PC3: asking for
  ``SYNCHRONIZE`` on every open refused such files).
- Sharing reading, writing **and deletion** on every open that only
  examines: a look never stops another program from reading, writing,
  renaming or deleting anything.
- Sharing reading and writing **but not deletion** on the deletion's own
  handle, and on ``check_deletable``'s, which asks exactly what the
  deletion asks: while it is held, the entry can be neither renamed nor
  deleted by anyone else (finding RA4). The same on every folder the walk
  holds, which pins it (see "Pinned folders"); the walk gives a folder's
  handle up before the folder's own deletion.
- ``FILE_COMPLETE_IF_OPLOCKED`` on every open that asks for ``DELETE``, and
  a short retry of such an open while another program holds the entry:
  such an open breaks an opportunistic lock that another program holds on
  the entry (a batch, or a read-handle one), and without the flag it waits
  for that program to acknowledge the break, for as long as the program
  likes (finding RS3: a writer of the tree could stall a check or a removal
  indefinitely). With the flag the open completes at once
  (``STATUS_OPLOCK_BREAK_IN_PROGRESS``, a success), and the disposition
  through it completes at once too, while the break proceeds, so a holder
  that shares deletion sees its file removed promptly. Against a holder
  that does not share deletion, the open then fails at once with a sharing
  violation, even where the holder would close its handle a fraction of a
  millisecond after the break (the search indexer steps aside exactly so),
  where the plain open would have waited for it. So an open that asks for
  ``DELETE`` and meets a sharing or a lock violation is tried again, up to
  five times, 20 milliseconds apart (:func:`_retrying`): a holder that
  steps aside on the break is waited for, and one that keeps its handle is
  refused within about 100 milliseconds, as held open by another program
  (in the check, a predicted refusal, nothing removed). Folders take only
  read oplocks on NTFS, which never make an open wait, and the opens that
  only examine or list break no oplock (measured: they never wait). The
  Rust crate does the same.
- ``OBJ_CASE_INSENSITIVE``: names are resolved as ``CreateFileW`` resolves
  them (it sets the same flag), so the object this backend examines under a
  name is the one ``os.lstat`` reaches under it. The names opened are those
  the listing returned, exactly as stored.
- No ``FILE_OPEN_FOR_BACKUP_INTENT``: with the backup or restore privilege
  enabled it would grant what the access control lists deny, and
  ``check_deletable`` must ask the same question the deletion asks.
  ``NtOpenFile`` opens a directory by path without it, as ``CreateFileW``
  cannot.
- ``check_deletable`` asks for exactly the access, the sharing and the
  options that the deletion asks for, and closes the handle at once: if the
  system refuses now, it will refuse the deletion. A denial of access
  (``STATUS_ACCESS_DENIED``, or any status that Windows reports as access
  denied: the entry's access control list and ``FILE_DELETE_CHILD`` on its
  directory, which it weighs together) is one such refusal; a sharing or a
  lock violation (another program holds the entry open without sharing its
  deletion: a console whose current folder it is, a program that opened a
  file with CPython's ``open``) is another, reported as
  :class:`~junk_cleaner._backend.HeldOpenError` (finding PC2: it used to be
  discarded, so that a tree that never changed was removed half-way). An
  entry being deleted by someone else, or one that has gone, is no refusal
  that can be predicted.

Remote volumes
--------------

Over a network share (SMB, the Parallels share), an open relative to a
directory handle is sent to the server as a path, built from the handle's
own path and the name; the server resolves it, through whatever junction is
there at that moment (the parity check of the review staged finding C2
through ``\\localhost\C$``, and the victim's files were deleted). A volume is
remote when its device has ``FILE_REMOTE_DEVICE`` among its characteristics
(``FileFsDeviceInformation``; ``FileRemoteProtocolInfo`` is not answered by
every redirector). On a remote volume, each entry opened by a name that the
directory's own listing returned must have the file identifier that the
listing gave for that name (``FileIdBothDirectoryInfo``'s ``FileId``,
compared with the 64-bit file index of the handle opened); otherwise it is
refused as moved or replaced (the identifiers of a listing are kept with
the directory for a remote volume alone). A remote directory whose listing gives no
file identifiers (the ``FileFullDirectory`` fallback, which the Parallels
share forces, as it refuses the classes with identifiers) is refused
outright: what a name opens there could not be verified. Names that no
listing returned (the target, the file a companion accompanies) rely on the
identity comparisons that the walk makes anyway. Local volumes need none of
this: the kernel binds a relative open to the handle.

Errors
------

``NtOpenFile``, ``NtSetInformationFile`` and ``NtQueryVolumeInformationFile``
report an ``NTSTATUS``, which ``RtlNtStatusToDosError`` turns into a Windows
error code; the Win32 functions report one through ``GetLastError``. Both
become :class:`OSError` as CPython's own functions make them
(``OSError(errno, message, filename, winerror)``, so ``errno``,
``winerror`` and the subclass are CPython's), except for four statuses
whose meaning the code alone would lose: ``STATUS_DELETE_PENDING`` and
``STATUS_FILE_DELETED`` (an entry that someone is deleting or has deleted:
reported as :class:`FileNotFoundError`, an entry that has gone, never as
junk that this removal removed, and the walk skips it; if it lingers, its
directory refuses its own removal), ``STATUS_FILE_IS_A_DIRECTORY``
(:class:`IsADirectoryError`) and ``STATUS_SHARING_VIOLATION``
(``errno.EBUSY``, not a refusal of access).

Interrupts
----------

A ``KeyboardInterrupt`` (Ctrl+C) is delivered by CPython right after a call
into C returns, or as a Python function is entered: so it can arrive just
after ``NtOpenFile`` has opened a handle and before anything holds it. No
handle may leak so (finding PC4: in a long-lived interpreter, a leaked
handle with ``DELETE`` access, or one on a folder, keeps a deletion pending
or a folder from being renamed). So: ``NtOpenFile`` writes the handle into
an out-parameter, and whatever is raised between the call and the return of
the handle closes it (both opens, relative and by path, go through
``NtOpenFile``; ``CreateFileW`` returns its handle, which an interrupt
would lose); every method that opens a handle holds it in ``try`` from the
very next instruction; the walk does the same with every directory it
opens; and the handles are closed by ``CloseHandle`` called directly, with
no Python function between the caller and the system, so that no interrupt
can arrive between the decision to close a handle and its closing.

What remains
------------

- **The last instant.** The walk looks at an entry by name, then the
  deletion opens it by name. In between, someone may rename the entry away
  (the open then finds nothing, or another object, and the identity
  comparison refuses that) or delete it (the open finds nothing): either
  way nothing outside the tree is touched. Once the deletion's handle is
  open, nothing can change the entry's place or name until it is deleted.
  What the entry *holds* is never examined, by design (names alone
  decide), so a program that rewrites a junk file under its junk name, in
  the tree, has it deleted, as anyone able to write it could have deleted
  it.
- **Network shares.** Over SMB and other redirectors, the server resolves
  names; see "Remote volumes". The pinning of folders holds there as far
  as the server enforces the sharing of the handles it opens for the walk
  (SMB servers do). Mount points cannot be told apart on a share whose
  objects all report the volume serial number 0 (the Parallels share);
  removals there are refused anyway, as above.
- **An interrupt at the very entry of a function of the caller's own** that
  closes a handle (a test's wrapper, not this backend) can still leave that
  handle open: Python offers no way to make a call atomic with respect to
  ``KeyboardInterrupt``.

Where it differs from the Rust crate
------------------------------------

After the review of the Windows engines, the Rust crate's engine calls the
system itself, through one audited module (``windows/system.rs``), with
the design of this backend: names opened relative to handles, listings
through handles, deletion through one handle that shares no deletion,
dispositions through ``NtSetInformationFile``, the proof of a folder's
deletion, the identities of ``FileIdInfo``, the refusal of named streams,
the verification of names on remote volumes, pinned folders, and
``FILE_COMPLETE_IF_OPLOCKED`` with its short retry. Where the two still
differ:

- The in-use refusal: ``errno.EBUSY`` here, ``ErrorKind::ResourceBusy``
  there; the same words.

``os.stat`` gives the same identities as this backend from Python 3.12 on;
Python 3.11's gives the 32-bit serial number and the 64-bit file index,
which this backend never compares with its own (finding PC5).

Portability, and how it is tested
---------------------------------

Everything above is portable Python, written against :class:`_Native`, a
protocol with one method for each system call; it runs, and is tested to
the last branch, on every platform, against a model of the Windows system
in the tests. Only :class:`_System`, which makes those calls through
ctypes, and :func:`native` and :func:`full_path_name`, which use it, exist
on Windows alone; they are measured on Windows, where the whole backend
runs against the real system (see ``tests/coverage_platforms.py``).
"""

from __future__ import annotations

import errno
import struct
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, NewType, Protocol

from ._backend import MOVED, HeldOpenError, Meta, NamedStreamsError
from ._is_junk import _NAME_SURROGATE, FileKind, _os_path

#: A Windows handle, as an integer.
Handle = NewType("Handle", int)

# --- Constants of the Windows SDK ----------------------------------------------
#
# Written out with the values of the Windows SDK (winnt.h, winternl.h,
# ntifs.h, wdm.h, fileapi.h, minwinbase.h, winerror.h, ntstatus.h), so that
# the portable part of the backend needs no Windows header and no Windows
# module.

#: ``FILE_LIST_DIRECTORY``: the right to list a directory (for a file, the
#: right to read its data, which is why files are never opened with it).
_FILE_LIST_DIRECTORY: Final = 0x0000_0001
#: ``FILE_READ_ATTRIBUTES``: the right to read an object's attributes.
_FILE_READ_ATTRIBUTES: Final = 0x0000_0080
#: ``DELETE``: the right to delete (or rename) an object.
_DELETE: Final = 0x0001_0000
#: ``SYNCHRONIZE``: the right that synchronous I/O needs; asked for only on
#: the handles that are listed (see the module docs).
_SYNCHRONIZE: Final = 0x0010_0000
#: The access with which a directory is held open to be listed: listing its
#: entries, reading its attributes and identity, and synchronous I/O.
_DIRECTORY_ACCESS: Final = _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
#: The access with which an entry is opened to be examined and deleted.
_DELETE_ACCESS: Final = _DELETE | _FILE_READ_ATTRIBUTES

#: ``FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE``: the sharing of
#: every open that only examines or lists.
_SHARE_ALL: Final = 0x0000_0001 | 0x0000_0002 | 0x0000_0004
#: ``FILE_SHARE_READ | FILE_SHARE_WRITE``: the sharing of the deletion's own
#: handle, which no one else may use to rename or delete the entry.
_SHARE_KEEP: Final = 0x0000_0001 | 0x0000_0002

#: The open options of ``NtOpenFile``: the object must be a directory...
_FILE_DIRECTORY_FILE: Final = 0x0000_0001
#: ...all I/O on the handle is synchronous and not alertable...
_FILE_SYNCHRONOUS_IO_NONALERT: Final = 0x0000_0020
#: ...the object must not be a directory...
_FILE_NON_DIRECTORY_FILE: Final = 0x0000_0040
#: ...an open that breaks an oplock completes at once rather than waiting...
_FILE_COMPLETE_IF_OPLOCKED: Final = 0x0000_0100
#: ...and a reparse point is opened itself, never followed.
_FILE_OPEN_REPARSE_POINT: Final = 0x0020_0000
#: The options of a handle that is listed: a directory, with synchronous I/O.
_LISTED: Final = _FILE_DIRECTORY_FILE | _FILE_SYNCHRONOUS_IO_NONALERT

#: ``OBJ_CASE_INSENSITIVE``: names are matched as Win32 matches them.
_OBJ_CASE_INSENSITIVE: Final = 0x0000_0040

#: The attributes of a file this backend reads.
_FILE_ATTRIBUTE_READONLY: Final = 0x0000_0001
_FILE_ATTRIBUTE_DIRECTORY: Final = 0x0000_0010
_FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x0000_0400

#: The types ``GetFileType`` reports: a file on a disk, a character device
#: (a console, ``NUL``) and a pipe; anything else is unknown.
_FILE_TYPE_DISK: Final = 1
_FILE_TYPE_CHAR: Final = 2
_FILE_TYPE_PIPE: Final = 3

#: The classes of ``FILE_INFO_BY_HANDLE_CLASS`` this backend reads.
_FILE_STANDARD_INFO: Final = 1
_FILE_STREAM_INFO: Final = 7
_FILE_ATTRIBUTE_TAG_INFO: Final = 9
_FILE_ID_BOTH_DIRECTORY_INFO: Final = 10
_FILE_ID_BOTH_DIRECTORY_RESTART_INFO: Final = 11
_FILE_FULL_DIRECTORY_INFO: Final = 14
_FILE_FULL_DIRECTORY_RESTART_INFO: Final = 15
_FILE_ID_INFO: Final = 18

#: The classes of ``FILE_INFORMATION_CLASS`` (the native classes, which
#: ``NtSetInformationFile`` takes) of a disposition: the classic one and the
#: extended one, which knows POSIX semantics.
_FILE_DISPOSITION_INFORMATION: Final = 13
_FILE_DISPOSITION_INFORMATION_EX: Final = 64

#: The flags of ``FILE_DISPOSITION_INFORMATION_EX``: delete, with POSIX
#: semantics. ``FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`` (0x10) is never
#: used.
_FILE_DISPOSITION_DELETE: Final = 0x0000_0001
_FILE_DISPOSITION_POSIX_SEMANTICS: Final = 0x0000_0002

#: ``FileFsDeviceInformation`` of ``FS_INFORMATION_CLASS``, and the
#: characteristic of a device that a network redirector serves.
_FILE_FS_DEVICE_INFORMATION: Final = 4
_FILE_REMOTE_DEVICE: Final = 0x0000_0010

#: Windows error codes this backend decides on.
_ERROR_INVALID_FUNCTION: Final = 1
_ERROR_FILE_NOT_FOUND: Final = 2
_ERROR_NO_MORE_FILES: Final = 18
_ERROR_SHARING_VIOLATION: Final = 32
_ERROR_LOCK_VIOLATION: Final = 33
#: ``ERROR_HANDLE_EOF``: what ``FileStreamInfo`` reports for an object that
#: has no data stream at all (a folder without named streams).
_ERROR_HANDLE_EOF: Final = 38
_ERROR_NOT_SUPPORTED: Final = 50
_ERROR_INVALID_PARAMETER: Final = 87
_ERROR_INVALID_LEVEL: Final = 124
#: ``ERROR_FILENAME_EXCED_RANGE``: a name longer than the system takes.
_ERROR_FILENAME_EXCED_RANGE: Final = 206
#: ``ERROR_MORE_DATA``: more streams than the buffer holds.
_ERROR_MORE_DATA: Final = 234

#: The codes with which a file system says that it does not know an
#: information class or a flag: the cue to fall back to an older one.
_UNSUPPORTED: Final = frozenset(
    {_ERROR_INVALID_FUNCTION, _ERROR_NOT_SUPPORTED, _ERROR_INVALID_PARAMETER, _ERROR_INVALID_LEVEL}
)

#: The codes of an open refused because another program holds the entry
#: open in a way that excludes the deletion: a sharing violation, or a lock
#: violation (``STATUS_FILE_LOCK_CONFLICT``, ``STATUS_LOCK_NOT_GRANTED``).
_HELD_OPEN: Final = frozenset({_ERROR_SHARING_VIOLATION, _ERROR_LOCK_VIOLATION})

#: ``NTSTATUS`` codes whose meaning their Windows error code would lose (each
#: becomes ``ERROR_ACCESS_DENIED`` or ``ERROR_SHARING_VIOLATION``), with the
#: ``errno`` that keeps it (see "Errors" in the module docs).
_STATUS_DELETE_PENDING: Final = 0xC000_0056
_STATUS_FILE_DELETED: Final = 0xC000_0123
_STATUS_FILE_IS_A_DIRECTORY: Final = 0xC000_00BA
_STATUS_SHARING_VIOLATION: Final = 0xC000_0043
_STATUS_ERRNO: Final = {
    _STATUS_DELETE_PENDING: errno.ENOENT,
    _STATUS_FILE_DELETED: errno.ENOENT,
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
    _ERROR_SHARING_VIOLATION: errno.EACCES,
    _ERROR_LOCK_VIOLATION: errno.EACCES,
    145: errno.ENOTEMPTY,  # ERROR_DIR_NOT_EMPTY
    _ERROR_FILENAME_EXCED_RANGE: errno.ENOENT,
    267: errno.ENOTDIR,  # ERROR_DIRECTORY
}

#: The longest name, in bytes of UTF-16, that a ``UNICODE_STRING`` can hold.
_MAX_NAME_BYTES: Final = 0xFFFE

#: How many further attempts an open that asks for ``DELETE`` makes after it
#: was refused with a sharing or a lock violation (see :func:`_retrying`).
_HELD_OPEN_RETRIES: Final = 5
#: How long, in seconds, an open that asks for ``DELETE`` waits before each
#: further attempt (see :func:`_retrying`): with :data:`_HELD_OPEN_RETRIES`,
#: about 100 milliseconds in all.
_HELD_OPEN_PAUSE: Final = 0.020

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
#: ``FILE_STANDARD_INFO``: the sizes allocated and used (skipped), the number
#: of links, whether a deletion is pending, and whether it is a directory.
_STANDARD: Final = struct.Struct("<16xIBB2x")
#: The head of an entry of ``FILE_STREAM_INFO``: the offset of the next entry
#: (0 for the last) and the length of the name in bytes; the size and the
#: allocation (skipped) follow, then the name.
_STREAM_ENTRY: Final = struct.Struct("<II16x")
#: The name of the unnamed data stream, the only stream that is no more than
#: the file itself.
_UNNAMED_STREAM: Final = "::$DATA"
#: The size of the buffer of ``FileStreamInfo``: enough for a hundred named
#: streams; more report ``ERROR_MORE_DATA``, which is answer enough.
_STREAMS_SIZE: Final = 16 * 1024
#: ``FILE_FS_DEVICE_INFORMATION``: the type of the device and its
#: characteristics.
_DEVICE: Final = struct.Struct("<II")
#: The head of every entry of a directory listing: the offset of the next
#: entry (0 for the last) and, at offset 60 in both classes used, the length
#: of the name in bytes.
_DIRECTORY_ENTRY: Final = struct.Struct("<I56xI")
#: The file identifier of a ``FILE_ID_BOTH_DIR_INFO``: 64 bits at offset 96.
_FILE_ID: Final = struct.Struct("<Q")
_ID_BOTH_FILE_ID_OFFSET: Final = 96
#: Where the name begins in a ``FILE_ID_BOTH_DIR_INFO`` (after the short name
#: and the 64-bit file ID) and in a ``FILE_FULL_DIR_INFO``.
_ID_BOTH_NAME_OFFSET: Final = 104
_FULL_NAME_OFFSET: Final = 68
#: The classes of a listing, in the order they are tried: the class that
#: restarts the listing, the class that continues it, where the name is, and
#: where the file identifier is (None: the class gives none).
_LISTING_CLASSES: Final = (
    (
        _FILE_ID_BOTH_DIRECTORY_RESTART_INFO,
        _FILE_ID_BOTH_DIRECTORY_INFO,
        _ID_BOTH_NAME_OFFSET,
        _ID_BOTH_FILE_ID_OFFSET,
    ),
    (_FILE_FULL_DIRECTORY_RESTART_INFO, _FILE_FULL_DIRECTORY_INFO, _FULL_NAME_OFFSET, None),
)
#: The size of the buffer of each call of a listing: 64 KiB, the most that
#: some network redirectors accept in one call (larger buffers are refused).
_LISTING_SIZE: Final = 64 * 1024

#: The messages of the refusals this backend makes itself: the same words as
#: the Rust crate's for the same events.
_NOT_SINGLE: Final = (
    'not a single name: it is empty, "." or "..", or it holds a separator, '
    "a colon or a NUL character, or it is too long"
)
_NOT_PLAIN_DIRECTORY: Final = (
    "it is not a plain directory: it is a junction, a link or another reparse point, "
    "which is never entered or removed"
)
_NOT_PLAIN_FILE: Final = (
    "it is not a plain file: it is a junction, a link or another reparse point, "
    "which is never entered or removed"
)
_NOT_DIRECTORY: Final = "it is not a directory"
_NOT_EMPTY: Final = "it was not empty when it was to be deleted"
#: A folder's disposition accepted, and no deletion marked pending: what
#: happened, which is not known to be that the folder was not empty.
_UNMARKED: Final = "the system accepted its deletion, but did not mark it for deletion"
_PENDING: Final = "it is being deleted, or has been, by another program"
_STREAMS: Final = (
    "it carries named data streams, which are not entries and may hold data that is not junk"
)
#: The words of the statuses whose Windows error code describes them as
#: "access denied", which they are not: those of the Rust crate for the same
#: statuses (``windows_info::Failure::into_error``). A sharing violation
#: keeps the system's own description, which is right.
_STATUS_TEXT: Final = {
    _STATUS_DELETE_PENDING: _PENDING,
    _STATUS_FILE_DELETED: _PENDING,
    _STATUS_FILE_IS_A_DIRECTORY: "it is a directory",
}
#: The refusal of a remote directory whose listing identifies no entries.
_UNIDENTIFIED: Final = (
    "it lies on a network share that does not identify its entries, "
    "so what a name opens cannot be verified"
)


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

    Four statuses keep their own meaning through the ``errno`` of
    ``_STATUS_ERRNO``, three of them with the words of ``_STATUS_TEXT`` (the
    Rust crate's), which the system's description of their Windows error
    code ("access is denied") would belie; every other failure is built as
    CPython builds the errors of its own Windows functions, from the Windows
    error code.
    """
    text = failure.text
    if failure.status is not None:
        text = f"{text} (NTSTATUS 0x{failure.status:08X})"
        kept = _STATUS_ERRNO.get(failure.status)
        if kept is not None:
            return OSError(kept, _STATUS_TEXT.get(failure.status, text), filename)
    return OSError(_DOS_ERRNO.get(failure.code, errno.EINVAL), text, filename, failure.code)


def _retrying(access: int, open_: Callable[[], Handle], pause: Callable[[float], None]) -> Handle:
    """Open through ``open_``, retrying a ``DELETE`` open while another program holds the entry.

    After a sharing or a lock violation, an open whose ``access`` asks for
    ``DELETE`` is tried again, up to :data:`_HELD_OPEN_RETRIES` more times,
    each after ``pause`` has waited :data:`_HELD_OPEN_PAUSE` seconds (about
    100 milliseconds in all); then the refusal stands (the last
    :class:`_SystemError` is raised). Any other outcome, and every outcome
    of an open that does not ask for ``DELETE``, is returned or raised at
    once. As the Rust crate's ``windows_info::retrying``.

    Why: with ``FILE_COMPLETE_IF_OPLOCKED``, an open that breaks the
    opportunistic lock of a program that shares no deletion fails at once
    with a sharing violation, even when that program would close its handle
    a fraction of a millisecond after the break (see the module docs);
    ``pause`` is the thread's sleep, a parameter so that the tests do not
    sleep.
    """
    retries = _HELD_OPEN_RETRIES if access & _DELETE else 0
    for _attempt in range(retries):
        try:
            return open_()
        except _SystemError as failure:
            if failure.code not in _HELD_OPEN:
                raise
        pause(_HELD_OPEN_PAUSE)
    return open_()


def _not_plain(wanted: FileKind, found: FileKind, name: str) -> OSError:
    """The refusal of an object opened to be deleted as a ``wanted`` that is a ``found`` instead.

    As the Rust crate's ``windows_info::verified``: a file met where a
    directory is wanted is not a directory; anything else met where a
    directory is wanted (a junction, a directory link, another reparse
    point) is not a plain directory; and anything met where a file is
    wanted is not a plain file. (The opens of the deletion refuse an object
    of the other kind themselves, so only reparse points get this far.)
    """
    if wanted is FileKind.DIRECTORY and found is FileKind.REGULAR_FILE:
        return NotADirectoryError(errno.ENOTDIR, _NOT_DIRECTORY, name)
    if wanted is FileKind.DIRECTORY:
        return OSError(None, _NOT_PLAIN_DIRECTORY, name)
    return OSError(None, _NOT_PLAIN_FILE, name)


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


def _listable(attributes: int, tag: int, path: str) -> None:
    """Refuse an object opened by path that is no directory to list (see :func:`_is_directory`)."""
    if not _is_directory(attributes, tag):
        raise NotADirectoryError(errno.ENOTDIR, "it is not a directory", path)


def _plain_directory(kind: FileKind, name: str) -> None:
    """Refuse an entry opened as a directory that is no plain one (a junction, a link...).

    A file never gets this far: the open itself refuses it, as
    ``FILE_DIRECTORY_FILE`` asks. The words are those of the deletion's
    refusal of the same object, and of the Rust crate's ``not_entered``.
    """
    if kind is not FileKind.DIRECTORY:
        raise NotADirectoryError(errno.ENOTDIR, _NOT_PLAIN_DIRECTORY, name)


def _pinned_error(failure: _SystemError, shown: str) -> OSError:
    """The error of the open of a folder that the walk was to hold, pinned (see "Pinned folders").

    A sharing or a lock violation means that another program holds the
    folder in a way that the pinning cannot share (with the right to
    delete it): :class:`~junk_cleaner._backend.HeldOpenError`, which the
    walk reports as held open by another program. Anything else is the
    error CPython would raise (see :func:`_os_error`). As the Rust crate's
    ``windows_info::pinned``.
    """
    if failure.code in _HELD_OPEN:
        return HeldOpenError(errno.EBUSY, failure.text, shown)
    return _os_error(failure, shown)


def _another(expected: Meta | None, examined: _Examined) -> bool:
    """Whether ``examined`` is known not to be the object whose status ``expected`` is.

    Only a status with an identity can say so: a status read by another
    backend, or none at all, compares with nothing.
    """
    if expected is None or expected.device is None or expected.inode is None:
        return False
    return (expected.device, expected.inode) != (examined.device, examined.inode)


# --- Listings and streams -----------------------------------------------------------


def _malformed(what: str) -> OSError:
    """The error for an answer of the system (``what`` it describes) that cannot be read."""
    return OSError(errno.EIO, f"the system returned {what} that cannot be read")


def _entries(raw: bytes, name_offset: int, id_offset: int | None) -> list[tuple[str, int]]:
    """The names and file identifiers of one buffer of a listing.

    The entries are chained by the offset of the next one, 0 ending the
    chain; each name, at ``name_offset``, is UTF-16, decoded exactly (an
    unpaired surrogate is kept as it is, so that the name opens the same
    entry again); each identifier, at ``id_offset``, is 64 bits, and 0 where
    the class gives none (``id_offset`` None) or the file system gave none.
    ``.`` and ``..`` are left out. A chain or a name that runs past the
    buffer is an error, never a guess.
    """
    found: list[tuple[str, int]] = []
    offset = 0
    while True:
        if offset + max(_DIRECTORY_ENTRY.size, name_offset) > len(raw):
            raise _malformed("a directory listing")
        following, length = _DIRECTORY_ENTRY.unpack_from(raw, offset)
        start = offset + name_offset
        if start + length > len(raw) or length % 2:
            raise _malformed("a directory listing")
        name = raw[start : start + length].decode("utf-16-le", "surrogatepass")
        identifier = 0
        if id_offset is not None:
            (identifier,) = _FILE_ID.unpack_from(raw, offset + id_offset)
        if name not in (".", ".."):
            found.append((name, identifier))
        if following == 0:
            return found
        offset += following


def _named_streams(raw: bytes) -> list[str]:
    """The named data streams in a buffer of ``FILE_STREAM_INFO``.

    The unnamed stream (``::$DATA``, the file's own data, which a folder
    does not have) is no named stream; nor is an empty name, which no
    stream has (a buffer the system left untouched holds one). Everything
    else is: a stream of any other type is not something to remove
    unseen either. A chain or a name that runs past the buffer is an error.
    """
    names: list[str] = []
    offset = 0
    while True:
        start = offset + _STREAM_ENTRY.size
        if start > len(raw):
            raise _malformed("a list of streams")
        following, length = _STREAM_ENTRY.unpack_from(raw, offset)
        if start + length > len(raw) or length % 2:
            raise _malformed("a list of streams")
        name = raw[start : start + length].decode("utf-16-le", "surrogatepass")
        if name not in ("", _UNNAMED_STREAM):
            names.append(name)
        if following == 0:
            return names
        offset += following


# --- The system ---------------------------------------------------------------------


class _Native(Protocol):
    """The system calls of the backend, one method for each.

    Every method raises :class:`_SystemError` when its call fails; nothing
    else is decided here. Handles are taken as plain integers, which a
    :class:`_Directory` is too.
    """

    def open_at(self, root: int, name: str, access: int, share: int, options: int) -> Handle:
        """``NtOpenFile``: open ``name`` relative to ``root`` (never the empty name here)."""

    def open_path(self, path: str, access: int, share: int, options: int) -> Handle:
        """``NtOpenFile`` on the NT form of ``path``: open an existing object, following links."""

    def query(self, handle: int, info_class: int, size: int) -> bytes:
        """``GetFileInformationByHandleEx``: the ``size`` bytes of ``info_class``."""

    def query_classic(self, handle: int) -> bytes:
        """``GetFileInformationByHandle``: the bytes of a ``BY_HANDLE_FILE_INFORMATION``."""

    def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
        """``NtQueryVolumeInformationFile``: the ``size`` bytes of ``info_class``."""

    def file_type(self, handle: int) -> int:
        """``GetFileType``: the type of the object (0 when it cannot be told)."""

    def final_path(self, handle: int) -> str:
        """``GetFinalPathNameByHandleW``: the path at which the object lies now."""

    def set_information(self, handle: int, info_class: int, payload: bytes) -> None:
        """``NtSetInformationFile``: set the native ``info_class`` to ``payload``."""

    def close(self, handle: int) -> None:
        """``CloseHandle``."""


class _Directory(int):
    """An open directory of this backend: its handle, with what is known of its folder.

    An integer, so that it is the handle itself to every system call, and
    so that closing it needs no Python function of this module between the
    caller and ``CloseHandle`` (see "Interrupts" in the module docs).
    """

    remote: bool
    """Whether the folder lies on a remote volume (see "Remote volumes")."""
    listed: dict[str, int] | None
    """The file identifier of each name of its latest listing, or None before
    any listing, or when the listing gave no identifiers."""

    def __new__(cls, handle: int, *, remote: bool) -> _Directory:
        """The directory of ``handle``, not listed yet, on a remote volume or not."""
        directory = super().__new__(cls, handle)
        directory.remote = remote
        directory.listed = None
        return directory


# --- The backend ------------------------------------------------------------------


class WindowsBackend:
    """The backend that works through open directory handles on Windows.

    Written against :class:`_Native`; on Windows, :func:`native` gives the
    system itself. See the module documentation for the method and its
    guarantees.
    """

    close: Callable[[int], None]
    """Close a directory handle: the system's own ``CloseHandle``, called
    directly, so that no interrupt can come between a caller's decision to
    close a handle and its closing (see "Interrupts" in the module docs)."""

    def __init__(self, native: _Native, pause: Callable[[float], None] = time.sleep) -> None:
        """Use the system calls of ``native``, and ``pause`` to wait between retried opens.

        ``pause`` waits the seconds it is given before an open that asks for
        ``DELETE`` is tried again (see :func:`_retrying`): the thread's own
        sleep, unless the tests give another, so that they do not sleep.
        """
        self._native = native
        self._pause = pause
        self.close = native.close

    def pins_folders(self) -> bool:
        """Yes: every folder this backend holds is opened sharing no deletion ("Pinned folders").

        Nobody can rename, move or delete it while it is held, so the walk
        looks at no chain of folders.
        """
        return True

    # --- Calls, with their failures turned into the errors of CPython ----------

    def _open(  # noqa: PLR0913, PLR0917 - the arguments of NtOpenFile, and a name to show
        self, root: int, name: str, access: int, share: int, options: int, shown: str
    ) -> Handle:
        """Open ``name`` relative to ``root``, never following it (see the module docs)."""
        try:
            return self._native.open_at(
                root, name, access, share, options | _FILE_OPEN_REPARSE_POINT
            )
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _query(self, handle: int, info_class: int, size: int, shown: str | None) -> bytes:
        """Read ``size`` bytes of ``info_class`` about the object of ``handle``."""
        try:
            return self._native.query(handle, info_class, size)
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _index(self, handle: int, shown: str | None) -> tuple[int, int]:
        """The 32-bit volume serial number and the 64-bit file index of the object of ``handle``."""
        try:
            raw = self._native.query_classic(handle)
        except _SystemError as failure:
            raise _os_error(failure, shown) from None
        _attributes, serial, _high_size, _low_size, _links, high, low = _BY_HANDLE.unpack(raw)
        return serial, (high << 32) | low

    def _identity(self, handle: int, shown: str | None) -> tuple[int, int]:
        """The volume serial number and the file identifier of the object of ``handle``.

        ``FileIdInfo`` gives the 128-bit identifier that ReFS needs (its
        64-bit file index need not be unique); a file system that does not
        know the class gives the 64-bit index of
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
        return self._index(handle, shown)

    def _kind_of(self, handle: int, shown: str | None) -> tuple[FileKind, int]:
        """The kind and the attributes of the object of ``handle``.

        A type that ``GetFileType`` cannot tell (0) is no file on a disk:
        never junk, never entered.
        """
        raw = self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, shown)
        attributes, tag = _ATTRIBUTE_TAG.unpack(raw)
        return _kind(attributes, tag, self._native.file_type(handle)), attributes

    def _examine(self, handle: int, shown: str | None) -> _Examined:
        """Everything the backend reads of the object of ``handle``."""
        kind, attributes = self._kind_of(handle, shown)
        device, inode = self._identity(handle, shown)
        return _Examined(kind, attributes, device, inode)

    def _pending(self, handle: int, shown: str) -> bool:
        """Whether the object of ``handle`` is marked for deletion, or has no name left.

        ``FileStandardInfo``: its deletion pending (by anyone's disposition,
        this removal's included), or no link left (a deleted object that a
        handle keeps alive).
        """
        links, pending, _directory = _STANDARD.unpack(
            self._query(handle, _FILE_STANDARD_INFO, _STANDARD.size, shown)
        )
        return bool(pending) or links == 0

    def _carries_streams(self, handle: int, shown: str | None) -> bool:
        """Whether the object of ``handle`` has named data streams.

        ``FileStreamInfo``: no data stream at all (``ERROR_HANDLE_EOF``, a
        plain folder) is none; more streams than the buffer holds
        (``ERROR_MORE_DATA``) are named ones; a file system that knows no
        streams (FAT, exFAT, some redirectors: an unsupported class) has
        none that anything could hold.
        """
        try:
            raw = self._native.query(handle, _FILE_STREAM_INFO, _STREAMS_SIZE)
        except _SystemError as failure:
            if failure.code == _ERROR_HANDLE_EOF or failure.code in _UNSUPPORTED:
                return False
            if failure.code == _ERROR_MORE_DATA:
                return True
            raise _os_error(failure, shown) from None
        return bool(_named_streams(raw))

    def _remote(self, handle: int, shown: str) -> bool:
        """Whether the object of ``handle`` lies on a remote volume (``FILE_REMOTE_DEVICE``)."""
        try:
            raw = self._native.query_volume(handle, _FILE_FS_DEVICE_INFORMATION, _DEVICE.size)
        except _SystemError as failure:
            raise _os_error(failure, shown) from None
        _device_type, characteristics = _DEVICE.unpack(raw)
        return bool(characteristics & _FILE_REMOTE_DEVICE)

    def _verify_listed(self, directory: _Directory, name: str, handle: int) -> None:
        """On a remote volume, refuse what ``name`` opened unless the listing identified it so.

        The server resolved the name; the object it opened must be the one
        the directory's own listing gave for that name (see "Remote volumes"
        in the module docs). A name that no listing returned is not
        compared here.
        """
        if not directory.remote or directory.listed is None:
            return
        listed = directory.listed.get(name)
        if listed is None:
            return
        _serial, index = self._index(handle, name)
        if index != listed:
            raise OSError(None, MOVED, name)

    # --- Deletion -------------------------------------------------------------

    def _dispose(self, handle: int, shown: str) -> None:
        """Ask for the deletion of the object of ``handle``: POSIX semantics, else classic.

        Through ``NtSetInformationFile``, which keeps the ``NTSTATUS``: an
        object that someone else deleted under the handle reports
        ``STATUS_FILE_DELETED``, which :func:`_os_error` reads as gone.
        """
        try:
            self._native.set_information(
                handle,
                _FILE_DISPOSITION_INFORMATION_EX,
                struct.pack("<I", _FILE_DISPOSITION_DELETE | _FILE_DISPOSITION_POSIX_SEMANTICS),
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
            self._native.set_information(
                handle, _FILE_DISPOSITION_INFORMATION, struct.pack("<B", 1)
            )
        except _SystemError as failure:
            raise _os_error(failure, shown) from None

    def _open_for_deletion(self, directory: int, name: str, options: int) -> Handle:
        """Open ``name`` relative to ``directory`` as its deletion does, and as the check asks.

        ``DELETE`` and ``FILE_READ_ATTRIBUTES``, sharing no deletion, never
        following a reparse point, completing at once if it breaks an oplock,
        and tried again for about 100 milliseconds while another program
        holds the entry (see :func:`_retrying`). Raises the last
        :class:`_SystemError`, which each caller reads in its own way.
        """
        return _retrying(
            _DELETE_ACCESS,
            lambda: self._native.open_at(
                directory,
                name,
                _DELETE_ACCESS,
                _SHARE_KEEP,
                options | _FILE_OPEN_REPARSE_POINT | _FILE_COMPLETE_IF_OPLOCKED,
            ),
            self._pause,
        )

    def _delete(
        self,
        directory: _Directory,
        name: str,
        kind: FileKind,
        options: int,
        expected: Meta | None,
    ) -> tuple[int, int]:
        """Open ``name`` once, examine it, and delete it through that one handle.

        The steps of "Deleting the object that was checked, through one
        handle" in the module docs: the handle shares no deletion, so the
        entry stays what and where it is until the handle closes. Returns
        the identity of the object deleted.
        """
        try:
            handle = self._open_for_deletion(directory, _single_name(name), options)
        except _SystemError as failure:
            raise _os_error(failure, name) from None
        try:
            examined = self._examine(handle, name)
            if examined.kind is not kind:
                raise _not_plain(kind, examined.kind, name)
            # On a remote volume, first what the server opened for the name
            # (decision 6), then, everywhere, whether it is what was judged.
            self._verify_listed(directory, name, handle)
            if _another(expected, examined):
                raise OSError(None, MOVED, name)
            if self._pending(handle, name):
                # Someone else's deletion: gone, and never counted as ours.
                raise FileNotFoundError(errno.ENOENT, _PENDING, name)
            if kind is FileKind.DIRECTORY and self._carries_streams(handle, name):
                raise NamedStreamsError(None, _STREAMS, name)
            self._dispose(handle, name)
            if kind is FileKind.DIRECTORY and not self._pending(handle, name):
                # Accepted and not carried out: the directory stays, and says
                # so (taken for one not empty, so that the walk looks again).
                raise OSError(errno.ENOTEMPTY, _UNMARKED, name)
        finally:
            self._native.close(handle)
        return examined.device, examined.inode

    # --- The operations of the backend ----------------------------------------

    def open_dir(self, path: str) -> _Directory:
        """Open a directory by path, following links (only ever the parent of the target).

        Pinned, as every folder the walk holds (see "Pinned folders").
        """
        # A NUL would end the path early, in the system's eyes, and open
        # another folder; the os functions refuse it alike.
        if "\0" in path:
            raise ValueError("embedded null character in path")
        try:
            handle = self._native.open_path(_os_path(path), _DIRECTORY_ACCESS, _SHARE_KEEP, _LISTED)
        except _SystemError as failure:
            raise _pinned_error(failure, path) from None
        # From here on nothing else would close it: it is closed on any
        # failure, an interrupt included, until it is returned.
        try:
            attributes, tag = _ATTRIBUTE_TAG.unpack(
                self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, path)
            )
            _listable(attributes, tag, path)
            return _Directory(handle, remote=self._remote(handle, path))
        except BaseException:
            self._native.close(handle)
            raise

    def open_dir_at(self, directory: _Directory, name: str) -> _Directory:
        """Open a subdirectory relative to its directory, never following it.

        Only a plain directory is ever entered: a file fails the open itself,
        and a junction, a directory link or any other reparse point is closed
        again at once. It lies on the volume of its directory (a volume
        mounted on a folder is a reparse point, never entered). Pinned:
        shared for reading and writing, not for deletion, so that nobody can
        move it while it is walked (see "Pinned folders").
        """
        try:
            handle = self._native.open_at(
                directory,
                _single_name(name),
                _DIRECTORY_ACCESS,
                _SHARE_KEEP,
                _LISTED | _FILE_OPEN_REPARSE_POINT,
            )
        except _SystemError as failure:
            raise _pinned_error(failure, name) from None
        try:
            kind, _attributes = self._kind_of(handle, name)
            _plain_directory(kind, name)
            self._verify_listed(directory, name, handle)
            return _Directory(handle, remote=directory.remote)
        except BaseException:
            self._native.close(handle)
            raise

    def stat_at(self, directory: _Directory, name: str) -> Meta:
        """Read the metadata of an entry, opened for its attributes alone, never followed."""
        handle = self._open(
            directory, _single_name(name), _FILE_READ_ATTRIBUTES, _SHARE_ALL, 0, name
        )
        try:
            meta = _entry_meta(self._examine(handle, name))
            self._verify_listed(directory, name, handle)
            return meta
        finally:
            self._native.close(handle)

    def stat_dir(self, directory: _Directory) -> Meta:
        """Read the metadata of an open directory: the very one its handle holds."""
        return _directory_meta(self._examine(directory, None))

    def stat_path(self, path: str) -> Meta:
        """Read the metadata of what ``path`` names, links followed, through a handle on it."""
        if "\0" in path:
            raise ValueError("embedded null character in path")
        try:
            handle = self._native.open_path(_os_path(path), _FILE_READ_ATTRIBUTES, _SHARE_ALL, 0)
        except _SystemError as failure:
            raise _os_error(failure, path) from None
        try:
            return _entry_meta(self._examine(handle, path))
        finally:
            self._native.close(handle)

    def path_of(self, directory: _Directory) -> str | None:
        r"""The path at which the open directory lies now (``GetFinalPathNameByHandleW``).

        In its verbatim form (``\\?\C:\...``, ``\\?\UNC\server\share\...``).
        None if the system cannot give one (a volume without a drive letter
        or a path of its own), which the caller falls back from.
        """
        try:
            return self._native.final_path(directory)
        except _SystemError:
            return None

    def named_streams(self, directory: _Directory) -> bool:
        """Whether the open directory carries named data streams (``FileStreamInfo``)."""
        return self._carries_streams(directory, None)

    def list(self, directory: _Directory) -> list[str]:
        """List a directory through its handle, from its first entry on every call.

        The class that restarts the listing is asked first, then the class
        that continues it, until the system has no more entries. A file
        system that lacks the ``FileIdBothDirectory`` classes is listed with
        the ``FileFullDirectory`` ones, which identify no entries: on a
        remote volume that is refused (see "Remote volumes" in the module
        docs). The identifiers of the listing are kept with the directory.
        """
        for restart, following, name_offset, id_offset in _LISTING_CLASSES:
            try:
                first = self._native.query(directory, restart, _LISTING_SIZE)
            except _SystemError as failure:
                if failure.code in _UNSUPPORTED:
                    continue
                if failure.code not in (_ERROR_NO_MORE_FILES, _ERROR_FILE_NOT_FOUND):
                    raise _os_error(failure, None) from None
                # An empty directory without "." and ".." (the root of a FAT
                # volume): nothing at all to list.
                found: list[tuple[str, int]] = []
            else:
                found = _entries(first, name_offset, id_offset)
                while True:
                    try:
                        more = self._native.query(directory, following, _LISTING_SIZE)
                    except _SystemError as failure:
                        if failure.code == _ERROR_NO_MORE_FILES:
                            break
                        raise _os_error(failure, None) from None
                    found.extend(_entries(more, name_offset, id_offset))
            identified = id_offset is not None and all(identifier for _name, identifier in found)
            if directory.remote and not identified:
                raise OSError(None, _UNIDENTIFIED)
            # Kept for a remote volume alone, the only one that needs them.
            directory.listed = dict(found) if identified and directory.remote else None
            return [name for name, _identifier in found]
        raise OSError(
            errno.EINVAL, "the file system offers no way to list a directory through its handle"
        )

    def unlink_at(self, directory: _Directory, name: str, expected: Meta | None = None) -> None:
        """Remove a plain file: opened, examined and deleted through one handle to it."""
        self._delete(directory, name, FileKind.REGULAR_FILE, _FILE_NON_DIRECTORY_FILE, expected)

    def rmdir_at(self, directory: _Directory, name: str, expected: Meta | None = None) -> None:
        """Remove an empty plain directory: opened, examined and deleted through one handle to it.

        A directory that is not empty is refused by the system with
        ``STATUS_DIRECTORY_NOT_EMPTY`` (``errno.ENOTEMPTY``); one whose
        deletion the system accepted and did not mark pending is reported
        alike; one that carries named data streams is kept
        (:class:`~junk_cleaner._backend.NamedStreamsError`).

        Once the handle is closed, the name is looked at again, as the Rust
        crate does: should the very directory deleted be there still, not
        marked for deletion (a classic deletion cancelled meanwhile by a
        program holding it), it is reported as not empty. Only "gone" (or
        "being deleted", until the walk's own handle closes) or another
        object under the name counts as success; any failure of the look,
        a denial of access included, is an error.
        """
        identity = self._delete(directory, name, FileKind.DIRECTORY, _FILE_DIRECTORY_FILE, expected)
        try:
            handle = self._open(directory, name, _FILE_READ_ATTRIBUTES, _SHARE_ALL, 0, name)
        except FileNotFoundError:
            return
        try:
            now = self._examine(handle, name)
        finally:
            self._native.close(handle)
        if (now.device, now.inode) == identity:
            raise OSError(errno.ENOTEMPTY, _NOT_EMPTY, name)
        # Something else has taken the name; the directory deleted went.

    def check_writable(self, directory: _Directory) -> None:
        """Do nothing: Windows decides each deletion by the entry (see check_deletable)."""

    def check_deletable(self, directory: _Directory, name: str) -> None:
        """Raise PermissionError if the system refuses the deletion of ``name`` now.

        The deletion's own open (access, sharing and options) is made and
        released at once: a refusal now is a refusal then. A denial of
        access is a :class:`PermissionError`; another program that holds
        the entry open without sharing its deletion is a
        :class:`~junk_cleaner._backend.HeldOpenError`. Anything else (the
        entry has gone, someone else is deleting it, a name that cannot be
        opened) is not a refusal that can be predicted, and surfaces, if it
        lasts, when the removal is attempted.
        """
        try:
            checked = _single_name(name)
        except OSError:
            return
        try:
            handle = self._open_for_deletion(directory, checked, 0)
        except _SystemError as failure:
            if failure.code in _HELD_OPEN:
                raise HeldOpenError(errno.EBUSY, failure.text, name) from None
            error = _os_error(failure, name)
            if isinstance(error, PermissionError):
                raise error from None
            return
        self._native.close(handle)

    def effective_uid(self) -> int | None:
        """No user number: Windows has security identifiers, and no sticky directories."""
        return None


# --- The system itself (Windows only) --------------------------------------------

if sys.platform == "win32":  # pragma: windows only
    import ctypes
    import functools
    from typing import Any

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
        """``IO_STATUS_BLOCK``, which the native calls fill and the backend never reads."""

        _fields_ = (("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t))

    class _System:
        """The system calls of the backend, through ctypes: one method, one call.

        ``close`` is ``CloseHandle`` itself, with a check of its result run
        after it, so that closing a handle passes through no Python function
        before the system has closed it (see "Interrupts" in the module docs).
        """

        def __init__(self) -> None:
            """Bind the functions of ntdll and kernel32, with their exact signatures.

            The DLLs are loaded as private instances: the signatures set here
            would otherwise apply to every user of ``ctypes.windll`` in the
            process. kernel32's functions keep their last error for
            :func:`ctypes.get_last_error`, read right after each call.
            """
            ntdll = ctypes.WinDLL("ntdll")
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            pointer, u32, status = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32
            self._nt_open_file = ntdll.NtOpenFile
            self._nt_open_file.argtypes = (pointer, u32, pointer, pointer, u32, u32)
            self._nt_open_file.restype = status
            self._nt_set_information = ntdll.NtSetInformationFile
            self._nt_set_information.argtypes = (pointer, pointer, pointer, u32, ctypes.c_int)
            self._nt_set_information.restype = status
            self._nt_query_volume = ntdll.NtQueryVolumeInformationFile
            self._nt_query_volume.argtypes = (pointer, pointer, pointer, u32, ctypes.c_int)
            self._nt_query_volume.restype = status
            self._to_dos_error = ntdll.RtlNtStatusToDosError
            self._to_dos_error.argtypes = (status,)
            self._to_dos_error.restype = u32
            self._to_nt_path = ntdll.RtlDosPathNameToNtPathName_U_WithStatus
            self._to_nt_path.argtypes = (ctypes.c_wchar_p, pointer, pointer, pointer)
            self._to_nt_path.restype = status
            self._free_string = ntdll.RtlFreeUnicodeString
            self._free_string.argtypes = (pointer,)
            self._free_string.restype = None
            self._get_information_ex = kernel32.GetFileInformationByHandleEx
            self._get_information_ex.argtypes = (pointer, ctypes.c_int, pointer, u32)
            self._get_information_ex.restype = ctypes.c_int
            self._get_information = kernel32.GetFileInformationByHandle
            self._get_information.argtypes = (pointer, pointer)
            self._get_information.restype = ctypes.c_int
            self._get_file_type = kernel32.GetFileType
            self._get_file_type.argtypes = (pointer,)
            self._get_file_type.restype = u32
            self._get_final_path = kernel32.GetFinalPathNameByHandleW
            self._get_final_path.argtypes = (pointer, ctypes.c_wchar_p, u32, u32)
            self._get_final_path.restype = u32
            self._close_handle = kernel32.CloseHandle
            self._close_handle.argtypes = (pointer,)
            self._close_handle.restype = ctypes.c_int
            self._close_handle.errcheck = self._closed
            self.close = self._close_handle

        @staticmethod
        def _failure(code: int, status: int | None = None) -> _SystemError:
            """The failure with the Windows error ``code``, described by the system."""
            return _SystemError(code, ctypes.FormatError(code).strip(), status)

        def _status_failure(self, status: int) -> _SystemError:
            """The failure of a native call that returned the (negative) ``status``."""
            return self._failure(int(self._to_dos_error(status)), status & 0xFFFF_FFFF)

        def _last_failure(self) -> _SystemError:
            """The failure of the kernel32 call just made."""
            return self._failure(ctypes.get_last_error())

        # The signature of ctypes' errcheck, whose arguments typeshed types
        # loosely; the result is CloseHandle's BOOL, as an int.
        def _closed(self, result: Any, _function: Any, _arguments: Any) -> Any:  # noqa: ANN401
            """Check the result of ``CloseHandle``, which has closed the handle by now."""
            if not result:
                raise self._last_failure()
            return result

        def _nt_open(  # noqa: PLR0913, PLR0917 - the arguments of NtOpenFile
            self,
            opened: ctypes.c_void_p,
            root: int | None,
            name: _UnicodeString,
            access: int,
            share: int,
            options: int,
        ) -> None:
            """``NtOpenFile`` of ``name`` (relative to ``root``) into ``opened``.

            The system writes the handle into ``opened`` when it succeeds;
            the caller holds ``opened`` and closes the handle on anything
            raised before it is returned.
            """
            attributes = _ObjectAttributes(
                ctypes.sizeof(_ObjectAttributes),
                root,
                ctypes.addressof(name),
                _OBJ_CASE_INSENSITIVE,
                None,
                None,
            )
            status_block = _IoStatusBlock()
            status = int(
                self._nt_open_file(
                    ctypes.addressof(opened),
                    access,
                    ctypes.addressof(attributes),
                    ctypes.addressof(status_block),
                    share,
                    options,
                )
            )
            # NT_SUCCESS: a negative NTSTATUS is an error; a positive one
            # (STATUS_OPLOCK_BREAK_IN_PROGRESS) is a success.
            if status < 0:
                raise self._status_failure(status)

        def open_at(self, root: int, name: str, access: int, share: int, options: int) -> Handle:
            """``NtOpenFile``, relative to ``root``, the name passed exactly as UTF-16."""
            encoded = name.encode("utf-16-le", "surrogatepass")
            if len(encoded) > _MAX_NAME_BYTES:
                raise self._failure(_ERROR_FILENAME_EXCED_RANGE)
            # The name is counted, not terminated; its buffer and the string
            # live in this frame until the call returns.
            characters = ctypes.create_string_buffer(encoded, len(encoded) + 2)
            text = _UnicodeString(
                len(encoded), len(encoded), ctypes.addressof(characters) if encoded else None
            )
            opened = ctypes.c_void_p()
            try:
                self._nt_open(opened, root, text, access, share, options)
                return Handle(opened.value or 0)
            except BaseException:
                # An interrupt delivered as NtOpenFile returns, or anything
                # else raised once it has opened the handle: nothing else
                # would ever close it.
                if opened.value:
                    self._close_handle(opened.value)
                raise

        def open_path(self, path: str, access: int, share: int, options: int) -> Handle:
            """``NtOpenFile`` on the NT form of ``path``, following links.

            The NT form is ``RtlDosPathNameToNtPathName_U_WithStatus``'s,
            which applies Win32's rules to the path, as
            ``CreateFileW`` would; its buffer, from the process heap, is
            freed before the handle is returned, and the handle is closed if
            anything is raised before it is.
            """
            name = _UnicodeString()
            opened = ctypes.c_void_p()
            try:
                try:
                    status = int(self._to_nt_path(path, ctypes.addressof(name), None, None))
                    if status < 0:
                        raise self._status_failure(status)
                    self._nt_open(opened, None, name, access, share, options)
                finally:
                    # RtlFreeUnicodeString frees the buffer, if the conversion
                    # allocated one, and zeroes the string; given a string
                    # still zero (a failed conversion) it does nothing
                    # (verified on Windows 11). Called directly, a single call
                    # into the system, so that nothing can come between.
                    self._free_string(ctypes.addressof(name))
                return Handle(opened.value or 0)
            except BaseException:
                if opened.value:
                    self._close_handle(opened.value)
                raise

        def query(self, handle: int, info_class: int, size: int) -> bytes:
            """``GetFileInformationByHandleEx`` into a buffer of ``size`` bytes."""
            buffer = ctypes.create_string_buffer(size)
            if not self._get_information_ex(handle, info_class, ctypes.addressof(buffer), size):
                raise self._last_failure()
            return buffer.raw

        def query_classic(self, handle: int) -> bytes:
            """``GetFileInformationByHandle`` into a ``BY_HANDLE_FILE_INFORMATION``."""
            buffer = ctypes.create_string_buffer(_BY_HANDLE.size)
            if not self._get_information(handle, ctypes.addressof(buffer)):
                raise self._last_failure()
            return buffer.raw

        def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
            """``NtQueryVolumeInformationFile`` into a buffer of ``size`` bytes."""
            buffer = ctypes.create_string_buffer(size)
            status_block = _IoStatusBlock()
            status = int(
                self._nt_query_volume(
                    handle,
                    ctypes.addressof(status_block),
                    ctypes.addressof(buffer),
                    size,
                    info_class,
                )
            )
            if status < 0:
                raise self._status_failure(status)
            return buffer.raw

        def file_type(self, handle: int) -> int:
            """``GetFileType`` (``FILE_TYPE_UNKNOWN``, 0, when it cannot tell)."""
            return int(self._get_file_type(handle))

        def final_path(self, handle: int) -> str:
            """``GetFinalPathNameByHandleW``, normalised, with the volume's DOS name."""
            size = 512
            while True:
                buffer = ctypes.create_unicode_buffer(size)
                length = int(self._get_final_path(handle, buffer, size, 0))
                if length == 0:
                    raise self._last_failure()
                if length < size:
                    return ctypes.wstring_at(ctypes.addressof(buffer), length)
                # Too small: the length returned is the size needed.
                size = length + 1

        def set_information(self, handle: int, info_class: int, payload: bytes) -> None:
            """``NtSetInformationFile`` with ``payload`` as the structure of the native class."""
            buffer = ctypes.create_string_buffer(payload, len(payload))
            status_block = _IoStatusBlock()
            status = int(
                self._nt_set_information(
                    handle,
                    ctypes.addressof(status_block),
                    ctypes.addressof(buffer),
                    len(payload),
                    info_class,
                )
            )
            if status < 0:
                raise self._status_failure(status)

    @functools.cache
    def native() -> _Native:
        """The system calls of this process, bound once and shared by every backend."""
        return _System()

    @functools.cache
    def _full_path_function() -> Callable[..., int]:
        """``GetFullPathNameW`` of a private instance of kernel32, bound once."""
        function = ctypes.WinDLL("kernel32", use_last_error=True).GetFullPathNameW
        function.argtypes = (ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_void_p)
        function.restype = ctypes.c_uint32
        return function

    def full_path_name(path: str) -> str:
        """``GetFullPathNameW``: ``path`` as Win32 resolves it.

        Absolute, ``.`` and ``..`` resolved by text, separators made
        backslashes, and the trailing dots and spaces that Win32 strips from
        a path's names stripped (all of them from the last name, a single
        dot from the others). Raises OSError, as CPython would, on failure.
        """
        function = _full_path_function()
        size = 512
        while True:
            buffer = ctypes.create_unicode_buffer(size)
            length = int(function(path, size, buffer, None))
            if length == 0:
                raise ctypes.WinError(ctypes.get_last_error())
            if length < size:
                return ctypes.wstring_at(ctypes.addressof(buffer), length)
            # Too small: the length returned is the size needed, with the NUL.
            size = length
