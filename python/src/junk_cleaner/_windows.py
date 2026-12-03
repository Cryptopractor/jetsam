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
fails with a sharing violation). Windows enforces that sharing against
every program of the computer, and a Windows server against every client of
a share (verified through ``\\localhost\C$``); a server that enforces it
among its own clients only (Samba, against the programs of the server
itself or its NFS clients) pins nothing against those, which the README
states. So no folder the walk works in can leave the tree in mid-removal
(finding RA2), and the walk looks at no chain of folders
(:meth:`WindowsBackend.pins_folders`; see :mod:`junk_cleaner._remove_empty`).
The walk gives a folder's handle up just before the folder's removal, which
opens it afresh with ``DELETE`` (it would otherwise meet that very
sharing); the removal then holds the name to the identity of the folder
walked, so a folder moved in that instant, and another put in its place,
is never deleted.

A side effect, intended: during a removal, other programs cannot rename,
move or delete the folders being worked in, nor the parent of the target;
they get a sharing violation until the walk lets each go. A folder that
another program already holds with the right to delete it (whether or not
that program shares its deletion), or without sharing its reading, cannot
be pinned (the walk's open meets that program's handle): it is refused as
held open by another program
(:class:`~junk_cleaner._backend.HeldOpenError`, with the words of
:data:`~junk_cleaner._backend.IN_USE`), the refusal that the check predicts
for an entry so held (findings RW-7 and PW6 of the final review: the words
given before said "without sharing its deletion", which was wrong for a
holder that shares it).

The listing, too, goes through the handle (``GetFileInformationByHandleEx``
with the directory classes), not through a path: a listing by path, as
cap-std's was in the Rust crate before it called the system itself, applies
Win32's rewriting of names (a folder ``album.`` would be listed as its
sibling ``album``) and resolves the path again.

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
   FILE_DISPOSITION_POSIX_SEMANTICS``, or the classic
   ``FileDispositionInformation`` on a volume known not to have POSIX
   semantics (see :func:`_classic`: a network share, FAT, exFAT) and where
   the file system turns out not to know the class or the flag
   (``ERROR_INVALID_PARAMETER``, ``ERROR_NOT_SUPPORTED``,
   ``ERROR_INVALID_FUNCTION`` or ``ERROR_INVALID_LEVEL``); never after a
   denial of access or a sharing violation.
   ``FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`` is never passed: a
   read-only file or folder refuses its deletion (``STATUS_CANNOT_DELETE``),
   which the check predicts by its attributes. A file that a running
   program has loaded as an image refuses it with the same status; the
   attributes, read through the deleting handle, tell the two apart, and
   the image is reported as such (:data:`~junk_cleaner._backend.LOADED`,
   ``ETXTBSY``; :meth:`WindowsBackend._refused`). The check cannot predict
   it (see "The check"), so the removal stops there, part-way, having
   removed only junk. The call is made on the waiter's thread, and
   cancelled if another program's opportunistic lock holds it for longer
   than the limits of the volume allow (about a tenth of a second locally,
   five seconds on a remote volume; see "Opportunistic locks");
4. for a directory, success is then proven, never assumed:
   ``FileStandardInfo`` read through the handle must show the deletion
   pending, or the directory is reported as not empty (``errno.ENOTEMPTY``,
   on which the walk lists it again). Once the handle is closed, the name is
   looked at once more (and a file's too, where the disposition was
   classic; see :meth:`WindowsBackend._after_removal`): the very entry still
   there, unmarked, was kept, and is reported as such; still there and
   marked, another program holds it, and it goes when that program closes
   it, so it is not counted
   (:class:`~junk_cleaner._backend.BeingDeletedError`; finding RW-2 of the
   final review: only a deletion that has taken effect is counted); a denial
   of access proves nothing, and is reported as it is.

So the object deleted is exactly the one that was checked, at the place
where it was checked: it cannot be renamed away, and nothing else can take
its name, between its examination and its deletion. (Before this design, an
entry was examined through one handle and deleted through a second one
opened under the empty name, which reached the object wherever it had been
renamed to, even outside the tree, finding RA4.)

**POSIX semantics, and why.** With the classic disposition an object is
deleted only when the last handle to it closes: a junk file that another
program (an antivirus scanner, the indexer) holds open, sharing its
deletion, would linger, marked for deletion, its name still taken, and its
folder could not be removed. With POSIX semantics the name leaves the folder
the moment the deleting handle closes, whatever other handles remain (NTFS
keeps the object, nameless, until they close). Verified on Windows 11 ARM64
on NTFS: a file deleted so while another handle to it (sharing deletion)
stays open is gone from its folder at once, and so is a directory; with the
classic disposition the same file stays listed, and opening it fails with
``STATUS_DELETE_PENDING``. Where the volume has no POSIX semantics (a
network share, whose redirector refuses them, FAT, exFAT), the check
foresees the lingering instead (see "The check"). Both refuse a directory
that is not empty (``STATUS_DIRECTORY_NOT_EMPTY``, reported as
``errno.ENOTEMPTY``, on which the walk lists the directory again) and a
read-only object.

**Entries deleted by someone else.** An entry that another program deletes
first is gone: the open by name finds nothing, or, should the object be
deleted under the handle by some file system that allows it, the
disposition meets ``STATUS_FILE_DELETED``; each is reported as
:class:`FileNotFoundError`, an entry that has gone, which the walk skips and
never counts as removed by this removal. (Before this design,
``STATUS_FILE_DELETED`` reached the walk as a denial of access, through
``SetFileInformationByHandle``, which keeps only the Win32 code, and stopped
it: finding PC1.) An entry that another program has marked for deletion,
and still holds (``STATUS_DELETE_PENDING``), stays in its folder until that
program closes it: it is gone for every operation
(:class:`~junk_cleaner._backend.BeingDeletedError`, a
:class:`FileNotFoundError`), but the check refuses it, since its folder
cannot go while it stays (finding TP2 of the final review).

The check, and what it foresees
-------------------------------

:meth:`WindowsBackend.check_deletable` asks what the deletion will ask, and
**changes nothing at all**: it opens, reads and closes, and never asks the
system to delete, to mark or to write anything (the owner's decision of 1st
December 2026; the tests record every system call that the check makes,
against the model and against the real system, and find nothing but opens,
queries, listings and closes). So a dry run, which is the check alone,
changes nothing, whatever happens to it: interrupted, killed, or cut off
from a network share in mid-check.

1. It opens the entry with the deletion's own access, sharing and options,
   retried as the deletion's open is, and closes it again at once: a
   failure that foretells a refusal (a denial of access, by the entry's
   list and its folder's ``FILE_DELETE_CHILD``, which Windows weighs
   together; a write-protected medium; a read-only share; a sharing or lock
   violation: another program's handle, which a console holds on its
   current folder) is a predicted refusal, decided on the Windows code
   itself, from the one list that the Rust crate shares (:data:`_FORESEEN`,
   its ``windows_info::foreseen``; findings RA7, RS2 and TP4).
2. On a volume where a deletion takes effect only once every handle has
   closed, it opens a file once more, sharing nothing
   (:meth:`WindowsBackend._lingering`): another program that holds the file
   with access to its data, or the right to delete it, would make it
   linger, marked, and its folder could not go; that is refused too
   (:data:`~junk_cleaner._backend.LINGERING`; finding RW-2). A program that
   holds the file for its attributes alone takes no part in sharing, and
   cannot be seen so.

A read-only entry is foreseen by its attributes, before any of this. An
entry being deleted by someone else is refused as such (see above); one
that has gone, or a name that cannot be opened, is no refusal that can be
predicted. On a remote volume, what the server opens for a name must be
what the listing identified (see "Remote volumes"), or nothing more is
asked of it: the removal refuses it when it gets there.

**What no open can tell, and the check therefore does not foresee:** a file
that a running program has loaded as an image (finding RW-3 of the final
review: an installer that runs what it extracted into a folder of temporary
files), and another program's opportunistic lock that the deletion would
have to break and that the program does not let go of (findings RW-1 and
PW1). Only a disposition meets either. The check used to make one, marking
each entry for deletion and clearing the mark at once, until the focused
review of 1st December 2026 showed what that cost: over a network share a
session lost between the mark and its clearing made the server delete the
marked file, and the check then waited for ever on a dead handle (R1); a
mark abandoned to its thread was left in effect when the program ended at
once (R2); and an interrupt in the Rust program deleted the entry being
checked (R3). A dry run deleted junk. So the owner decided that the check
makes no disposition at all, and the removal meets both instead: the
disposition is refused (:data:`~junk_cleaner._backend.LOADED`), or waits
until it is cancelled (:data:`~junk_cleaner._backend.WAITED`), and the
removal stops part-way, having removed only junk. The README states it
among the known limitations.

The flags, and why each is there
--------------------------------

==================  ========================  =====================  ============================
Operation           Access                    Sharing                Options
==================  ========================  =====================  ============================
``open_dir``        list, read attributes,    read, write            by path, following links;
                    ``SYNCHRONIZE``                                  directory, synchronous I/O,
                                                                     complete if oplocked
``open_dir_at``     list, read attributes,    read, write            directory, synchronous I/O,
                    ``SYNCHRONIZE``                                  complete if oplocked
``stat_at``         read attributes           read, write, delete    none
``read_at``         read data, read attr.,    read, write, delete    not a directory,
                    ``SYNCHRONIZE``                                  synchronous I/O
``stat_path``       read attributes           read, write, delete    by path, following links
``unlink_at``       ``DELETE``, read attr.    read, write            not a directory,
                                                                     complete if oplocked
``rmdir_at``        ``DELETE``, read attr.    read, write            directory, complete if
                                                                     oplocked
``check_deletable`` ``DELETE``, read attr.    read, write; then      complete if oplocked; then
                                              none, for a file on    not a directory too
                                              a classic volume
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
  the right to read its data, and would draw an antivirus scan) but by
  ``read_at``, and no directory is ever unlinked. A directory link or
  junction is a directory to both.
- ``FILE_READ_DATA`` on ``read_at`` alone, which reads a companion
  ``._NAME`` off macOS (the owner's decision 14 of 2nd December 2026: it is
  junk there only if it holds no resource fork with content). It shares
  everything, as every look does, and is synchronous, so that each read
  waits for its bytes. Unlike an open for attributes alone, an open for
  data may break another program's opportunistic lock, and waits until
  that program acknowledges the break (no ``FILE_COMPLETE_IF_OPLOCKED``,
  as the Rust crate's ``read_at`` asks none); the read is a look, and a
  failure of any kind keeps the companion.
- ``FILE_READ_ATTRIBUTES`` alone for examining: no data access, so no
  sharing conflict with any other program, no scan, and no oplock broken
  (measured: an open for attributes alone never waits on one).
- ``SYNCHRONIZE`` and ``FILE_SYNCHRONOUS_IO_NONALERT`` **only on the handles
  that are listed or read**: listing a directory through its handle, and
  reading a file's data, are the operations that need synchronous I/O.
  Queries and the disposition do not (the system completes them before
  returning, on any handle), and
  ``SYNCHRONIZE`` is a right that only the entry's own access control list
  can grant, where ``FILE_READ_ATTRIBUTES`` is granted by the folder's
  ``FILE_LIST_DIRECTORY`` and ``DELETE`` by its ``FILE_DELETE_CHILD``. So a
  junk file whose own list grants this user nothing, in a folder that
  grants the user full control, is examined and deleted, as
  ``DeleteFileW`` (Explorer, ``del``) deletes it (finding PC3: asking for
  ``SYNCHRONIZE`` on every open refused such files). That the deleting
  handle is not synchronous matters too: a call on it waits on no lock of
  the handle's own, so a cancellation reaches the call itself.
- Sharing reading, writing **and deletion** on every open that only
  examines: a look never stops another program from reading, writing,
  renaming or deleting anything.
- Sharing reading and writing **but not deletion** on the deletion's own
  handle, and on ``check_deletable``'s, which asks exactly what the
  deletion asks: while it is held, the entry can be neither renamed nor
  deleted by anyone else (finding RA4). The same on every folder the walk
  holds, which pins it (see "Pinned folders"); the walk gives a folder's
  handle up before the folder's own deletion. The check's last look at a
  file on a classic volume shares nothing at all (see "The check").
- ``FILE_COMPLETE_IF_OPLOCKED`` on every open that shares no deletion (the
  check's, the deletion's, and every open that holds a folder, the parent
  of the target included: finding PW2 of the final review), and a short
  retry of such an open while another program holds the entry (see
  "Opportunistic locks").
- ``OBJ_CASE_INSENSITIVE``: names are resolved as ``CreateFileW`` resolves
  them (it sets the same flag), so the object this backend examines under a
  name is the one ``os.lstat`` reaches under it. The names opened are those
  the listing returned, exactly as stored.
- No ``FILE_OPEN_FOR_BACKUP_INTENT``: with the backup or restore privilege
  enabled it would grant what the access control lists deny, and
  ``check_deletable`` must ask the same question the deletion asks.
  ``NtOpenFile`` opens a directory by path without it, as ``CreateFileW``
  cannot.

Opportunistic locks
-------------------

An open that conflicts with another program's handle breaks that program's
batch or handle oplock (a read-handle oplock is the modern one, which any
reader of a file, or lister of a folder, may take, and which the SMB server
takes for its clients' leases); without ``FILE_COMPLETE_IF_OPLOCKED`` it
would wait until that program acknowledges the break or closes its handle,
and a local break has no timeout, so any program that may read one junk
file of the tree could hold a check or a removal for as long as it wished
(finding RS3, and PW2 of the final review for the opens that hold folders).
Every open that shares no deletion therefore passes the flag: it completes
at once (``STATUS_OPLOCK_BREAK_IN_PROGRESS``, a success), or fails at once
with the sharing violation that the break was for, even where that holder
would close its handle a fraction of a millisecond after the break (the
search indexer steps aside exactly so), where the plain open would have
waited for it. So such an open that meets a sharing or a lock violation is
tried again, up to five times, 20 milliseconds apart (:func:`_retrying`): a
holder that steps aside on the break is waited for, and one that keeps its
handle is refused within about 100 milliseconds, as held open by another
program (in the check, a predicted refusal, nothing removed).

The disposition itself also breaks a read-handle or write-caching oplock and
waits for its acknowledgement, and ``NtSetInformationFile`` has no flag to
complete at once (findings RW-1 and PW1 of the final review: a reader of one
junk file, or a lister of one junk folder, stalled a removal part-way, for as
long as it pleased, and Ctrl+C could not be delivered, the walk's thread
being inside a foreign call). So every disposition is made on a thread of its
own (:class:`_Waiter`, one for the process), which the walk's thread waits
for, in slices of a hundredth of a second (so that an interrupt is delivered
at once), then cancels (``CancelSynchronousIo``, through
:meth:`_Native.cancel`) again and again until the call returns, within the
limits of the volume: on a local volume, a tenth of a second, then a
cancellation every hundredth (:data:`_LIMITS`); on a remote volume, where
every call is a round trip to a server that load can slow, five seconds,
then a cancellation every tenth (:data:`_REMOTE_LIMITS`; finding R2 of the
focused review of 1st December 2026: under the local limits a slow server
was taken for another program's lock, or for a wait that could not be
cancelled). The call's own answer decides: done, it is done; cancelled
(``STATUS_CANCELLED``), the system is asked whether the entry is marked for
deletion (``FileStandardInfo``), and it is either done (the cancellation came
too late) or refused as held open by another program that did not let go
(:data:`~junk_cleaner._backend.WAITED`), never counted, never taken for
deleted. A cancellation that reaches no wait cancels nothing, and since the
walk sends no other call before it has this one's answer, none can reach a
later call. A wait that a second of cancelling does not end (ten seconds on a
remote volume; none has been seen on a local volume) is abandoned to its
thread, which closes the handle once the system answers (:class:`_Held`);
the entry is reported as
unanswered (:data:`~junk_cleaner._backend.UNANSWERED`): it may yet be
deleted, and the removal stops there. That thread is never used again; the
next call starts another. The time spent inside a cancellation is not
counted towards that bound: over a network share a cancellation returns only
once the server has answered the call, which a program on the server that
holds the file can delay for as long as it holds it, and the removal then
waits as long (a limit of the system that the README states). The check
makes no disposition, and meets no such lock. The opens that only examine
(attributes alone, sharing everything) conflict with no handle and break no
oplock that they could wait for (measured: they never wait), and the queries
and listings break none.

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
the directory for a remote volume alone). A remote directory whose listing
gives no file identifiers (the ``FileFullDirectory`` fallback, which the
Parallels share forces, as it refuses the classes with identifiers), or
gives only zeros (a file system without 64-bit identifiers; finding TP3 of
the final review), is refused outright: what a name opens there could not be
verified. The identifiers compared are the 64-bit ones of the listing class:
on a share served from ReFS, whose 64-bit identifiers need not be unique,
two objects could share one (finding PW9 of the final review, which no ReFS
share at hand could settle; the README states it). Names that no listing
returned (the target, the file a companion accompanies) rely on the identity
comparisons that the walk makes anyway. Local volumes need none of this: the
kernel binds a relative open to the handle.

Errors
------

``NtOpenFile``, ``NtSetInformationFile`` and ``NtQueryVolumeInformationFile``
report an ``NTSTATUS``, which ``RtlNtStatusToDosError`` turns into a Windows
error code; the Win32 functions report one through ``GetLastError``. Both
become :class:`OSError` as CPython's own functions make them
(``OSError(errno, message, filename, winerror)``, so ``errno``,
``winerror`` and the subclass are CPython's), except for four statuses
whose meaning the code alone would lose: ``STATUS_DELETE_PENDING`` (an entry
that someone is deleting and still holds:
:class:`~junk_cleaner._backend.BeingDeletedError`, gone for every operation,
refused by the check), ``STATUS_FILE_DELETED`` (an entry that someone has
deleted: :class:`FileNotFoundError`, an entry that has gone, never counted
as removed by this removal), ``STATUS_FILE_IS_A_DIRECTORY``
(:class:`IsADirectoryError`) and ``STATUS_SHARING_VIOLATION``
(``errno.EBUSY``, not a refusal of access). The refusals that the check
foresees, and those of the waiter, are
:class:`~junk_cleaner._backend.RefusalError`, with the words of the Rust
crate, which the walk reports as they are.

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
would lose; so does ``OpenThread``, and the waiter's thread is opened for
its cancellation with ``NtOpenThread`` instead); every method that opens a
handle holds it in ``try`` from the very next instruction (the holder of a
deletion's handle, :class:`_Held`, is built inside that block); the walk
does the same with every directory it opens; and the handles are closed by
``CloseHandle`` called directly, with no Python function between the caller
and the system, so that no interrupt can arrive between the decision to
close a handle and its closing.

An interrupt only ever reaches the walk's own thread, never the waiter's.
While a call is with the waiter, an interrupt settles the call before it is
raised further (:meth:`_Waiter.run`): a call not taken yet is withdrawn, and
one under way is cancelled until it answers (a further interrupt meanwhile
is let pass, and the settling goes on), so that no handle is closed while a
call may still use it (the number of a closed handle can be given to another
object at once). Should a further interrupt end the settling itself early
(Python offers no way to keep one out of every instruction), the walk leaves
the call to the waiter's thread, retires that waiter, and hands it the
handle, which it closes once the call is over (:class:`_Held`; finding PY-W2
of the focused review of 1st December 2026: the walk closed the handle while
the call still used it). The decision to close a handle or to hand it over
is taken on plain attributes, and made by one call into C, so that no
interrupt can come between the two. The walk waits for the waiter through
no lock protocol written in Python (no ``threading.Event``, no
``Condition``), only by taking a lock of ``_thread`` with a timeout, one call
into C (finding PY-W1: one Ctrl+C inside an ``Event``'s Python code left its
lock held, and the walk and the waiter waited on each other for ever, under
Python 3.11 to 3.14 alike); see :class:`_Waiter`. The check makes no call
that could wait, so an interrupt there meets only opens, queries and closes.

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
- **Loaded images, and locks that are not let go of.** The check cannot
  foresee a junk file that a running program has loaded as an image, nor
  another program's opportunistic lock that the deletion would have to
  break, since only a disposition meets either and the check makes none
  (see "The check"). The removal meets them, and stops part-way, having
  removed only junk, with the refusal :data:`~junk_cleaner._backend.LOADED`
  or :data:`~junk_cleaner._backend.WAITED`.
- **Interrupts in quick succession.** Python offers no way to keep an
  interrupt out of every instruction. The walk keeps every interrupt that
  reaches it while it waits for a call, and the settling that follows an
  interrupt lets a further one pass and goes on; but a few instructions
  (the entry of the settling, and the instruction at which it turns back
  after letting one pass) stand outside every guard. A second interrupt
  delivered at one of them, right after a first, ends the settling early:
  the call under way is then left to the waiter's thread, which closes its
  handle once the call is over, so nothing is closed under it, but a
  disposition already under way may still take effect, and one not yet
  taken is made no more. A Ctrl+C pressed once, or again a human interval
  later, is always kept.
- **An idle thread, rarely.** An interrupt delivered while the waiter's
  thread is being started (at the first deletion of the process, or the
  first after a waiter was retired) can leave that thread running, idle, for
  the life of the process, with nothing to do and nothing held.
- **Network shares.** Over SMB and other redirectors, the server resolves
  names; see "Remote volumes". The pinning of folders holds there as far
  as the server enforces the sharing of the handles it opens for the walk
  (a Windows server does, against every client; Samba, among its own
  clients only). Mount points cannot be told apart on a share whose
  objects all report the volume serial number 0 (the Parallels share);
  removals there are refused anyway, as above. A deletion that waits on a
  program of the server that holds the file cannot be cancelled before the
  server answers (see "Opportunistic locks").
- **An interrupt at the very entry of a function of the caller's own** that
  closes a handle (a test's wrapper, not this backend) can still leave that
  handle open: Python offers no way to make a call atomic with respect to
  ``KeyboardInterrupt``.

Where it differs from the Rust crate
------------------------------------

After the review of the Windows engines, and the final review that followed,
the Rust crate's engine calls the system itself, through one audited module
(``windows/system.rs``), with the design of this backend: names opened
relative to handles, listings through handles, deletion through one handle
that shares no deletion, dispositions through ``NtSetInformationFile`` on a
thread that cancels them within the limits of the volume, a check that
changes nothing, the foreseeing of lingering files on classic volumes, the
proof of a folder's deletion and the look after every removal, the
identities of ``FileIdInfo``, the refusal of named streams, the
verification of names on remote volumes, pinned folders,
``FILE_COMPLETE_IF_OPLOCKED`` with its short retry, and the one list of the
Windows codes that foretell a refusal. The same words in every refusal.
Where the two still differ:

- The kind of each refusal: an ``errno`` here, an ``io::ErrorKind`` there,
  one for the other (``EBUSY`` for ``ResourceBusy``, ``EACCES`` for
  ``PermissionDenied``, ``EROFS`` for ``ReadOnlyFilesystem``, ``ETIMEDOUT``
  for ``TimedOut``, ``ETXTBSY`` for ``ExecutableFileBusy``).
- The parent of the target is opened here with ``NtOpenFile`` on the NT
  form of its path (``RtlDosPathNameToNtPathName_U_WithStatus``, Win32's
  rules); the Rust crate finds it with ``CreateFileW``, through the
  standard library, for its attributes alone, then opens it again through
  that handle with ``NtOpenFile``. Both open it pinned, completing at once
  on an oplock.
- A call that the walk leaves to the waiter's thread (abandoned, or after an
  interrupt that the settling could not keep) has its handle handed to that
  thread here, which closes it once the call is over (:class:`_Held`:
  Python's integers cannot be shared); there the thread shares the handle,
  and lets go of its share when the call returns.
- An interrupt (Ctrl+C) settles a call with the waiter before it is
  raised; a Rust program knows no such interrupt (Ctrl+C ends the process,
  and the system ends the call with it). A disposition is made only in the
  removal, so either way a dry run is ended having changed nothing.

``os.stat`` gives the same identities as this backend from Python 3.12 on;
Python 3.11's gives the 32-bit serial number and the 64-bit file index,
which this backend never compares with its own (finding PC5).

Portability, and how it is tested
---------------------------------

Everything above is portable Python, written against :class:`_Native`, a
protocol with one method for each system call; it runs, and is tested to
the last branch, on every platform, against a model of the Windows system
in the tests (the waiter included: the model's calls wait on an oplock until
they are cancelled, or until the test releases them). Only :class:`_System`,
which makes those calls through ctypes, and :func:`native` and
:func:`full_path_name`, which use it, exist on Windows alone; they are
measured on Windows, where the whole backend runs against the real system
(see ``tests/coverage_platforms.py``).
"""

from __future__ import annotations

import _thread
import errno
import ntpath
import queue
import re
import struct
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final, Literal, NewType, Protocol, TypeAlias, TypeVar

from ._backend import (
    BEING_DELETED,
    CHANGED,
    DENIED,
    IN_USE,
    LINGERING,
    LOADED,
    MOVED,
    READ_ONLY,
    SHARE_DENIED,
    UNANSWERED,
    UNREAD,
    UNTIMED,
    WAITED,
    WRITE_PROTECTED,
    BeingDeletedError,
    Excerpt,
    HeldOpenError,
    Meta,
    NamedStreamsError,
    RefusalError,
)
from ._is_junk import _NAME_SURROGATE, FileKind, _newest, _os_path
from ._pending import _fold

#: A Windows handle, as an integer.
Handle = NewType("Handle", int)

# --- Constants of the Windows SDK ----------------------------------------------
#
# Written out with the values of the Windows SDK (winnt.h, winternl.h,
# ntifs.h, wdm.h, fileapi.h, minwinbase.h, winerror.h, ntstatus.h), so that
# the portable part of the backend needs no Windows header and no Windows
# module.

#: ``FILE_LIST_DIRECTORY``: the right to list a directory (for a file, the
#: right to read its data, which is why files are opened with it only to be
#: read, by ``read_at``).
_FILE_LIST_DIRECTORY: Final = 0x0000_0001
#: ``FILE_READ_DATA``: the right to read a file's content, the same bit (with
#: which a companion ``._NAME`` is read off macOS: the owner's decision 14).
_FILE_READ_DATA: Final = 0x0000_0001
#: ``FILE_READ_ATTRIBUTES``: the right to read an object's attributes.
_FILE_READ_ATTRIBUTES: Final = 0x0000_0080
#: ``DELETE``: the right to delete (or rename) an object.
_DELETE: Final = 0x0001_0000
#: ``SYNCHRONIZE``: the right that synchronous I/O needs; asked for only on
#: the handles that are listed or read (see the module docs).
_SYNCHRONIZE: Final = 0x0010_0000
#: The access with which a directory is held open to be listed: listing its
#: entries, reading its attributes and identity, and synchronous I/O.
_DIRECTORY_ACCESS: Final = _FILE_LIST_DIRECTORY | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
#: The access with which an entry is opened to be examined and deleted.
_DELETE_ACCESS: Final = _DELETE | _FILE_READ_ATTRIBUTES
#: The access with which a file's content is read: its data and its
#: attributes, and synchronisation, which a synchronous read needs.
_READING_ACCESS: Final = _FILE_READ_DATA | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE

#: ``FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE``: the sharing of
#: every open that only examines or lists.
_SHARE_ALL: Final = 0x0000_0001 | 0x0000_0002 | 0x0000_0004
#: ``FILE_SHARE_READ | FILE_SHARE_WRITE``: the sharing of the deletion's own
#: handle, which no one else may use to rename or delete the entry.
_SHARE_KEEP: Final = 0x0000_0001 | 0x0000_0002
#: The sharing of a deletion bound to the file as it was judged, by its age or its
#: content (:meth:`WindowsBackend.unlink_aged`): reading alone, neither writing nor
#: deletion, so that a file that any program holds open for writing (whose last
#: write time FAT, exFAT, ReFS and NTFS before Windows 10 1809 update only when
#: the writing handle closes: MS-FSA 2.1.4.17, note 43) is refused as in use, and
#: kept (finding T1 of the review of 0.4.0).
_SHARE_READ: Final = 0x0000_0001
#: ``FILE_SHARE_DELETE``: the sharing whose absence makes an open one that
#: another program's handle can conflict with (see :func:`_retrying`).
_FILE_SHARE_DELETE: Final = 0x0000_0004
#: No sharing at all: the check's last open of a file on a volume where a
#: deletion takes effect only once every handle has closed, which fails if
#: any other program holds the file with access to its data or the right to
#: delete it (see "The check" in the module docs).
_SHARE_NONE: Final = 0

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
#: The options with which a file's content is read: not a directory, with
#: synchronous I/O.
_READ: Final = _FILE_NON_DIRECTORY_FILE | _FILE_SYNCHRONOUS_IO_NONALERT | _FILE_COMPLETE_IF_OPLOCKED
#: The options of the check's last open of a file on a classic volume (see
#: :meth:`WindowsBackend._lingering`): not a directory, never followed, and
#: completing at once on an oplock.
_PROBED: Final = _FILE_NON_DIRECTORY_FILE | _FILE_OPEN_REPARSE_POINT | _FILE_COMPLETE_IF_OPLOCKED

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
_FILE_BASIC_INFO: Final = 0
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
#: ``FileFsAttributeInformation``: the attributes of a volume's file system,
#: then its name; ``FILE_SUPPORTS_POSIX_UNLINK_RENAME`` says that it knows
#: POSIX deletion (NTFS, ReFS; not FAT nor exFAT; a network redirector never
#: reports it, and refuses the POSIX disposition whatever the server's file
#: system). The buffer is far larger than any name, which a smaller one would
#: make the call fail on (``STATUS_BUFFER_OVERFLOW``).
_FILE_FS_ATTRIBUTE_INFORMATION: Final = 5
_FILE_SUPPORTS_POSIX_UNLINK_RENAME: Final = 0x0000_0400
_VOLUME_ATTRIBUTES_SIZE: Final = 512

#: Windows error codes this backend decides on.
_ERROR_INVALID_FUNCTION: Final = 1
_ERROR_FILE_NOT_FOUND: Final = 2
_ERROR_ACCESS_DENIED: Final = 5
_ERROR_NO_MORE_FILES: Final = 18
#: ``ERROR_WRITE_PROTECT``: a write-protected medium
#: (``STATUS_MEDIA_WRITE_PROTECTED``).
_ERROR_WRITE_PROTECT: Final = 19
_ERROR_SHARING_VIOLATION: Final = 32
_ERROR_LOCK_VIOLATION: Final = 33
#: ``ERROR_NETWORK_ACCESS_DENIED``: a network share denies the access.
_ERROR_NETWORK_ACCESS_DENIED: Final = 65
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
#: ``ERROR_OPERATION_ABORTED``: a synchronous call that ``CancelSynchronousIo`` ended
#: (a reading that waited on another program's opportunistic lock).
_ERROR_OPERATION_ABORTED: Final = 995
#: ``ERROR_INSUFFICIENT_BUFFER``: an answer larger than the buffer given
#: (``QueryDosDeviceW``).
_ERROR_INSUFFICIENT_BUFFER: Final = 122
#: Where Windows keeps its lists of operations pending at the next restart: the key
#: under ``HKEY_LOCAL_MACHINE``, and the two values that the session manager reads,
#: both of which ``MoveFileEx`` writes (finding R2 of the review of 0.4.0).
_SESSION_MANAGER: Final = r"SYSTEM\CurrentControlSet\Control\Session Manager"
_PENDING_OPERATIONS: Final = ("PendingFileRenameOperations", "PendingFileRenameOperations2")
#: The first size, in bytes, at which a value is asked for; how many times it is
#: asked for at most, as it grows; and the largest size read (64 MiB): a value
#: larger than that is a list that cannot be read (finding R3 of the review of
#: 0.4.0), as the Rust crate's ``windows_info::pending_value``.
_VALUE_FIRST: Final = 4096
_VALUE_ASKS: Final = 8
_VALUE_CAP: Final = 64 * 1024 * 1024
#: The first size, in UTF-16 units, at which the DOS devices are asked for, and the
#: largest (4 Mi units, 8 MiB): ``QueryDosDeviceW`` says only that its answer did
#: not fit, so the size is doubled up to it.
_DEVICES_FIRST: Final = 16 * 1024
_DEVICES_CAP: Final = 4 * 1024 * 1024
#: A drive's DOS device (``C:``).
_DRIVE: Final = re.compile(r"[A-Za-z]:")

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
#: ``STATUS_DELETE_PENDING`` is :class:`~junk_cleaner._backend.BeingDeletedError`
#: of its own (see :func:`_os_error`).
_STATUS_DELETE_PENDING: Final = 0xC000_0056
_STATUS_FILE_DELETED: Final = 0xC000_0123
_STATUS_FILE_IS_A_DIRECTORY: Final = 0xC000_00BA
_STATUS_SHARING_VIOLATION: Final = 0xC000_0043
_STATUS_ERRNO: Final = {
    _STATUS_FILE_DELETED: errno.ENOENT,
    _STATUS_FILE_IS_A_DIRECTORY: errno.EISDIR,
    _STATUS_SHARING_VIOLATION: errno.EBUSY,
}
#: ``STATUS_CANCELLED``: a call cancelled (``CancelSynchronousIo``) while it
#: waited, here on another program's opportunistic lock.
_STATUS_CANCELLED: Final = 0xC000_0120
#: ``STATUS_CANNOT_DELETE``: a read-only object, or one that a running
#: program has mapped as its image; its code, ``ERROR_ACCESS_DENIED``, hides
#: both.
_STATUS_CANNOT_DELETE: Final = 0xC000_0121

#: The Windows codes of a name that the system refused (``ERROR_BAD_PATHNAME``
#: and ``ERROR_FILENAME_EXCED_RANGE``), which CPython reads as "not found",
#: and which the walk would then take for an entry that has gone, and skip,
#: unexamined: here an error (``errno.EINVAL``), as the Rust crate's
#: ``InvalidFilename`` is (finding PW3 of the final review). Built without
#: the code, from which CPython would derive ``ENOENT`` again.
_REJECTED_NAMES: Final = frozenset({161, _ERROR_FILENAME_EXCED_RANGE})

#: The ``errno`` that CPython gives each Windows error code this backend
#: meets (``winerror_to_errno`` of CPython's ``PC/errmap.h``), so that an
#: error built here has the same ``errno`` everywhere: on Windows CPython
#: derives it from the code itself; elsewhere (the tests) this table does.
#: Any other code is ``errno.EINVAL``, as in CPython.
_DOS_ERRNO: Final = {
    _ERROR_FILE_NOT_FOUND: errno.ENOENT,
    3: errno.ENOENT,  # ERROR_PATH_NOT_FOUND
    _ERROR_ACCESS_DENIED: errno.EACCES,
    6: errno.EBADF,  # ERROR_INVALID_HANDLE
    _ERROR_NO_MORE_FILES: errno.ENOENT,
    _ERROR_WRITE_PROTECT: errno.EACCES,
    _ERROR_SHARING_VIOLATION: errno.EACCES,
    _ERROR_LOCK_VIOLATION: errno.EACCES,
    _ERROR_NETWORK_ACCESS_DENIED: errno.EACCES,
    145: errno.ENOTEMPTY,  # ERROR_DIR_NOT_EMPTY
    _ERROR_FILENAME_EXCED_RANGE: errno.ENOENT,
    267: errno.ENOTDIR,  # ERROR_DIRECTORY
}

#: The one list of the Windows codes on which the check foresees a refusal,
#: each with its ``errno`` and its words: the same list as the Rust crate's
#: (``windows_info::foreseen``), decided on the Windows code itself, never
#: on the ``errno`` that CPython derives from it, which makes a refusal of
#: many codes that foretell nothing (a device that is not ready, a general
#: failure; finding TP4 of the final review). Every other code foretells
#: nothing, and the removal meets whatever it then meets.
_FORESEEN: Final = {
    _ERROR_ACCESS_DENIED: (errno.EACCES, DENIED),
    _ERROR_WRITE_PROTECT: (errno.EROFS, WRITE_PROTECTED),
    _ERROR_NETWORK_ACCESS_DENIED: (errno.EACCES, SHARE_DENIED),
    _ERROR_SHARING_VIOLATION: (errno.EBUSY, IN_USE),
    _ERROR_LOCK_VIOLATION: (errno.EBUSY, IN_USE),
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

#: ``THREAD_TERMINATE``: the right on a thread that ``CancelSynchronousIo``
#: needs (see :meth:`_Native.cancel`).
_THREAD_TERMINATE: Final = 0x0000_0001

# --- Layouts of the structures the system fills ---------------------------------
#
# Read with struct, little-endian (every Windows architecture is), at the
# offsets of the Windows SDK, so that they can be read and tested anywhere.

#: ``FILE_ATTRIBUTE_TAG_INFO``: the attributes and the reparse tag.
_ATTRIBUTE_TAG: Final = struct.Struct("<II")
#: ``FILE_BASIC_INFO``: the creation, last access, last write and change
#: times (``FILETIME``, signed 64-bit) and the attributes, padded to eight
#: bytes (40 bytes in all).
_BASIC: Final = struct.Struct("<qqqqI4x")
#: The number of 100-nanosecond intervals of a ``FILETIME`` between 1st
#: January 1601, its epoch, and 1st January 1970, the Unix epoch.
_FILETIME_UNIX_EPOCH: Final = 116_444_736_000_000_000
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
#: The head of ``FILE_FS_ATTRIBUTE_INFORMATION``: the attributes of the file
#: system (its maximum name length and its name follow, unread).
_FLAGS: Final = struct.Struct("<I")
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
#: A file whose deletion the system accepted, still there, unmarked, once
#: the deleting handle closed (the Rust crate's ``windows_info::KEPT``).
_KEPT: Final = "the system accepted its deletion, and it is still there"
#: An entry that someone else deleted while it was open.
_DELETED: Final = "it has been deleted by another program"
_STREAMS: Final = (
    "it carries named data streams, which are not entries and may hold data that is not junk"
)
#: The words of the statuses whose Windows error code describes them as
#: "access denied", which they are not: those of the Rust crate for the same
#: statuses (``windows_info::Failure::into_error``). A sharing violation
#: keeps the system's own description, which is right.
_STATUS_TEXT: Final = {
    _STATUS_FILE_DELETED: _DELETED,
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

    An entry that another program has marked for deletion, and still holds
    open (``STATUS_DELETE_PENDING``), is a
    :class:`~junk_cleaner._backend.BeingDeletedError`: gone for every
    operation, but refused by the check (finding TP2 of the final review).
    Three statuses keep their own meaning through the ``errno`` of
    ``_STATUS_ERRNO``, two of them with the words of ``_STATUS_TEXT`` (the
    Rust crate's), which the system's description of their Windows error
    code ("access is denied") would belie; a name that the system refused
    (:data:`_REJECTED_NAMES`) is ``errno.EINVAL``, never "not found"; every
    other failure is built as CPython builds the errors of its own Windows
    functions, from the Windows error code.
    """
    text = failure.text
    if failure.status is not None:
        if failure.status == _STATUS_DELETE_PENDING:
            return BeingDeletedError(errno.ENOENT, BEING_DELETED, filename)
        text = f"{text} (NTSTATUS 0x{failure.status:08X})"
        kept = _STATUS_ERRNO.get(failure.status)
        if kept is not None:
            return OSError(kept, _STATUS_TEXT.get(failure.status, text), filename)
    if failure.code in _REJECTED_NAMES:
        return OSError(errno.EINVAL, text, filename)
    return OSError(_DOS_ERRNO.get(failure.code, errno.EINVAL), text, filename, failure.code)


def _deletion_check(failure: _SystemError, name: str) -> OSError | None:
    """The refusal that a failure of the check's open foretells; None if none.

    An entry that another program is deleting is refused as such (its
    folder cannot go while it stays); an entry deleted under the handle, or
    a directory met where a file was asked for, foretells nothing, whatever
    its code says; every other failure is read from the one list of
    :data:`_FORESEEN`, by its Windows code. As the Rust crate's
    ``windows_info::deletion_check``.
    """
    error = _os_error(failure, name)
    if isinstance(error, BeingDeletedError):
        return error
    if failure.status in _STATUS_TEXT:
        return None
    found = _FORESEEN.get(failure.code)
    if found is None:
        return None
    number, reason = found
    if number == errno.EBUSY:
        return HeldOpenError(number, reason, name)
    return RefusalError(number, reason, name)


def _retrying(options: int, open_: Callable[[], Handle], pause: Callable[[float], None]) -> Handle:
    """Open through ``open_``, retrying an open that completes at once on an oplock while held.

    After a sharing or a lock violation, an open whose ``options`` carry
    ``FILE_COMPLETE_IF_OPLOCKED`` (every open that shares no deletion: the
    check's, the deletion's, a folder's pin, the check's last look; and the
    reading of a companion's content, which shares everything) is tried
    again, up to :data:`_HELD_OPEN_RETRIES` more times, each after ``pause``
    has waited :data:`_HELD_OPEN_PAUSE` seconds (about 100 milliseconds in
    all); then the refusal stands (the last :class:`_SystemError` is
    raised). Any other outcome, and every outcome of an open that would wait
    on an oplock (one for attributes alone, which never does), is returned
    or raised at once. As the Rust crate's ``windows_info::retrying``.

    Why: with ``FILE_COMPLETE_IF_OPLOCKED``, an open that breaks the
    opportunistic lock of a program that holds the entry fails at once with
    a sharing violation, even when that program would close its handle a
    fraction of a millisecond after the break (see the module docs);
    ``pause`` is the thread's sleep, a parameter so that the tests do not
    sleep.
    """
    retries = _HELD_OPEN_RETRIES if options & _FILE_COMPLETE_IF_OPLOCKED else 0
    for _attempt in range(retries):
        try:
            return open_()
        except _SystemError as failure:
            if failure.code not in _HELD_OPEN:
                raise
        pause(_HELD_OPEN_PAUSE)
    return open_()


@dataclass(frozen=True, slots=True)
class _ValueRead:
    """A value of the registry read whole: the bytes it holds."""

    data: bytes
    """Its bytes, as many as ``RegGetValueW`` wrote."""


@dataclass(frozen=True, slots=True)
class _ValueNeeds:
    """A value of the registry that did not fit: the size, in bytes, that it needs now."""

    size: int
    """What ``RegGetValueW`` wrote into ``pcbData`` with ``ERROR_MORE_DATA``."""


#: Asks for a value of the key of the session manager, by its name, into a buffer of
#: the size given in bytes; raises :class:`_SystemError` on any other failure.
_ValueAsk: TypeAlias = Callable[[str, int], _ValueRead | _ValueNeeds]


def _value_text(ask: _ValueAsk, name: str) -> str | None:
    """The text of the value ``name``, read at the size the system reports; None where absent.

    Asked for at :data:`_VALUE_FIRST` bytes, then, while it does not fit, at
    the size that the system says it needs (``pcbData`` with
    ``ERROR_MORE_DATA``), or at twice the size asked if that is no more (a
    value that grew meanwhile), :data:`_VALUE_ASKS` times at most, never at
    more than :data:`_VALUE_CAP` (the second review of 0.4.0: the doubling
    was unbounded). Absent (``ERROR_FILE_NOT_FOUND``): None. Raises
    :class:`OSError` where it cannot be read: another failure, a value
    larger than :data:`_VALUE_CAP`, one that keeps growing, or a buffer that
    cannot be made (``MemoryError``, or ``OverflowError`` where a size would
    not fit the call's 32 bits). The bytes are read as UTF-16 with every
    unit kept, a lone surrogate included (an odd last byte is no unit). As
    the Rust crate's ``windows_info::pending_value``.
    """
    capacity = _VALUE_FIRST
    for _ in range(_VALUE_ASKS):
        try:
            answer = ask(name, capacity)
        except _SystemError as failure:
            if failure.code == _ERROR_FILE_NOT_FOUND:
                return None
            raise OSError(None, f"{name} cannot be read: {failure.text}") from failure
        except (MemoryError, OverflowError) as failure:
            raise OSError(None, f"{name} cannot be read into {capacity} bytes") from failure
        if isinstance(answer, _ValueRead):
            whole = len(answer.data) - len(answer.data) % 2
            return answer.data[:whole].decode("utf-16-le", "surrogatepass")
        if answer.size > _VALUE_CAP:
            raise OSError(None, f"{name} is larger than {_VALUE_CAP} bytes")
        capacity = min(answer.size if answer.size > capacity else capacity * 2, _VALUE_CAP)
    raise OSError(None, f"{name} kept growing as it was read")


def _reboot_list(ask: _ValueAsk) -> list[str] | None:
    """The strings of Windows' lists of operations pending at the next restart.

    Both values that the session manager reads (:data:`_PENDING_OPERATIONS`),
    each read through ``ask`` at the size the system reports (see
    :func:`_value_text`), and merged: the strings of the first, then those of
    the second. A value that is absent adds nothing; one that cannot be read
    makes the whole list unreadable (None), on which every age of the call
    is reckoned from the newest of a file's times and the unsafe option's
    overridable rules are suspended (it fails closed). As the Rust crate's
    ``windows_info::merged`` of the two values that
    ``windows_info::pending_value`` reads.
    """
    strings: list[str] = []
    for name in _PENDING_OPERATIONS:
        try:
            text = _value_text(ask, name)
        except OSError:
            return None
        if text is not None:
            strings.extend(text.split("\0"))
    return strings


#: Asks ``QueryDosDeviceW`` for the targets of a DOS device (None: the names of
#: every one) into a buffer of the units given: the text it stored, its NULs
#: included; raises :class:`_SystemError` on failure.
_DeviceAsk: TypeAlias = Callable[[str | None, int], str]


def _dos_query(ask: _DeviceAsk, name: str | None) -> list[str]:
    """The strings that ``QueryDosDeviceW`` answers for ``name`` (None: every device's name).

    Asked at :data:`_DEVICES_FIRST` units, and at twice the size while the
    answer does not fit (``ERROR_INSUFFICIENT_BUFFER``), up to
    :data:`_DEVICES_CAP`. The empty strings (the terminators) are dropped.
    Raises :class:`OSError` where it cannot be had. As the Rust crate's
    ``windows_info::device_answer``.
    """
    capacity = _DEVICES_FIRST
    while True:
        try:
            text = ask(name, capacity)
        except _SystemError as failure:
            if failure.code == _ERROR_INSUFFICIENT_BUFFER and capacity < _DEVICES_CAP:
                capacity *= 2
                continue
            raise OSError(None, f"the DOS devices cannot be read: {failure.text}") from failure
        return [string for string in text.split("\0") if string]


def _dos_devices(ask: _DeviceAsk) -> list[tuple[str, str]]:
    r"""Each device of the system and every DOS name that stands for it, a drive or a volume.

    One rule in both languages (the second review of 0.4.0): every name
    that ``QueryDosDeviceW`` lists that is a drive (``C:``) or begins as a
    volume's (``Volume{``), the drives sorted by their letter in upper case,
    then the volumes' names in the order of their text, whatever the order
    of the listing; each asked for its targets, the first of which, the one
    in force, is the device it names now, keyed as NTFS compares names and
    without a trailing backslash (``\Device\HarddiskVolume11\`` is
    ``\Device\HarddiskVolume11``; see :func:`~junk_cleaner._pending._fold`).
    Every name is kept, as many to one device as stand for it, a volume's
    name not well formed among them (an entry through its device is then
    one that cannot be read: see
    :func:`~junk_cleaner._pending._device_path`). A name that cannot be
    asked about any more (removed meanwhile) is passed over. Raises
    :class:`OSError` where the names cannot be listed. As the Rust crate's
    ``windows_info::device_map``.
    """
    names = _dos_query(ask, None)
    drives = sorted((name for name in names if _DRIVE.fullmatch(name)), key=str.upper)
    volumes = sorted(name for name in names if name.startswith("Volume{"))
    devices: list[tuple[str, str]] = []
    for name in drives + volumes:
        try:
            targets = _dos_query(ask, name)
        except OSError:
            continue
        if targets:
            devices.append((_fold(targets[0].rstrip("\\")), name))
    return devices


def _windows_roots(windows_directory: Callable[[], str], environ: Mapping[str, str]) -> list[str]:
    r"""The roots of the system on Windows, as the system reports them.

    The root of the drive of the folder of Windows (``windows_directory``:
    ``GetSystemWindowsDirectoryW``, ``C:\Windows`` making ``C:\``), if it
    can be had, and that of the drive that the variable ``SystemDrive``
    names, if it is set: never a letter written here. A cleaning refuses
    them (see :mod:`junk_cleaner._clean_dir`). As the Rust crate's
    ``system_roots``.
    """
    roots: list[str] = []
    try:
        folder = windows_directory()
    except OSError:
        folder = ""
    drive = ntpath.splitdrive(folder)[0]
    if drive:
        roots.append(drive + "\\")
    named = environ.get("SystemDrive")
    if named:
        roots.append(named + "\\")
    return roots


def _classic(remote: bool, attributes: bytes | None) -> bool:  # noqa: FBT001 - a decision on two facts
    """Whether a deletion on a volume takes effect only once every handle has closed.

    True on a network share (``remote``), whose redirector refuses the
    POSIX disposition whatever its server's file system, and on a volume
    whose ``FileFsAttributeInformation`` (``attributes``, None where it did
    not answer) lacks ``FILE_SUPPORTS_POSIX_UNLINK_RENAME`` (FAT, exFAT); a
    volume that does not answer is taken to be classic. As the Rust crate's
    ``windows_info::classic`` (finding RW-2 of the final review).
    """
    if remote or attributes is None or len(attributes) < _FLAGS.size:
        return True
    (flags,) = _FLAGS.unpack_from(attributes)
    return not flags & _FILE_SUPPORTS_POSIX_UNLINK_RENAME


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
    ``os.lstat`` of the same object, and in the order of the Rust crate's
    ``windows_kind`` (finding TP11 of the final review: the two decided the
    directory and the type in opposite orders): a reparse point whose tag is
    a name surrogate (a symbolic link, a junction, a volume mount point) is a
    symbolic link; any other reparse point (a cloud placeholder, a
    deduplicated file) is a reparse point; then a directory; then a file on
    a disk is a regular file; and what is none of these is a character
    device, a pipe or something else, by its type.
    """
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        return FileKind.SYMLINK if tag & _NAME_SURROGATE else FileKind.REPARSE_POINT
    if attributes & _FILE_ATTRIBUTE_DIRECTORY:
        return FileKind.DIRECTORY
    if file_type == _FILE_TYPE_DISK:
        return FileKind.REGULAR_FILE
    return _OTHER_TYPES.get(file_type, FileKind.OTHER)


def _is_directory(attributes: int, tag: int) -> bool:
    """Whether an object opened by path, links followed, is a directory to open.

    As the Rust standard library's ``is_dir``: a directory that is not a
    name surrogate. A folder that is another kind of reparse point (the root
    of a OneDrive folder, a cloud placeholder) is a directory here: only the
    parent of the target is opened by path, and a parent is only listed.
    """
    surrogate = attributes & _FILE_ATTRIBUTE_REPARSE_POINT and tag & _NAME_SURROGATE
    return bool(attributes & _FILE_ATTRIBUTE_DIRECTORY) and not surrogate


def _file_time(value: int) -> int | None:
    """The time that a ``FILETIME`` value names, in nanoseconds since the Unix epoch.

    A ``FILETIME`` counts 100-nanosecond intervals since 1st January 1601.
    0 names no time (a file system that keeps none reports it: FAT keeps no
    change time), and neither does a negative value. As the Rust crate's
    ``windows_info::file_time``.
    """
    if value <= 0:
        return None
    return (value - _FILETIME_UNIX_EPOCH) * 100


def _basic_newest(raw: bytes) -> int | None:
    """The newest of the creation, last write and change times of a ``FILE_BASIC_INFO``.

    In nanoseconds since the Unix epoch: the time from which a file's age is
    reckoned (data schema 5). The last access time is never looked at (see
    the age of files in :mod:`junk_cleaner._is_junk`). None if the file
    system keeps none of them. As the Rust crate's
    ``windows_info::basic_newest``.
    """
    created, _accessed, written, changed, _attributes = _BASIC.unpack(raw)
    return _newest([_file_time(created), _file_time(written), _file_time(changed)])


def _basic_modified(raw: bytes) -> int | None:
    """The last write time of a ``FILE_BASIC_INFO``, in nanoseconds since the Unix epoch.

    The time from which a file's age is reckoned (the owner's decision 15 of
    2nd December 2026); None where the file system keeps none. As the Rust
    crate's ``windows_info::basic_modified``.
    """
    _created, _accessed, written, _changed, _attributes = _BASIC.unpack(raw)
    return _file_time(written)


def _unchanged(examined: int | None, newest: int | None) -> str | None:
    """Why a file, its newest time read through its deleting handle ``examined``, stays, if it does.

    It must still be ``newest``, the time the walk judged it by: another
    time means that it was changed since, and is young again
    (:data:`~junk_cleaner._backend.CHANGED`); where either is unknown, the
    file cannot be shown unchanged, and is kept in words of its own
    (:data:`~junk_cleaner._backend.UNTIMED`; finding F7 of the review of
    0.4.0: it fails closed). None where it is unchanged. As the Rust crate's
    ``windows_info::unchanged``.
    """
    if examined is None or newest is None:
        return UNTIMED
    return None if examined == newest else CHANGED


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
    newest: int | None = None
    """The newest of its creation, last write and change times (see :func:`_basic_newest`)."""
    modified: int | None = None
    """Its last write time (see :func:`_basic_modified`)."""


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
        newest=examined.newest,
        modified=examined.modified,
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
        newest=meta.newest,
        modified=meta.modified,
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
    folder in a way that the pinning cannot share (with the right to delete
    it, whether or not it shares its deletion, or without sharing its
    reading; findings RW-7 and PW6 of the final review):
    :class:`~junk_cleaner._backend.HeldOpenError`, with the words
    :data:`~junk_cleaner._backend.IN_USE`, which the walk reports as they
    are. Anything else is the error CPython would raise (see
    :func:`_os_error`). As the Rust crate's ``windows_info::pinned``.
    """
    if failure.code in _HELD_OPEN:
        return HeldOpenError(errno.EBUSY, IN_USE, shown)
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

    def read(self, handle: int, offset: int, size: int) -> bytes:
        """``ReadFile`` of up to ``size`` bytes from ``offset``, on a synchronous handle.

        Fewer bytes where the file ends first; past its end the system
        answers ``ERROR_HANDLE_EOF``, raised as every other failure.
        """

    def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
        """``NtQueryVolumeInformationFile``: the ``size`` bytes of ``info_class``."""

    def file_type(self, handle: int) -> int:
        """``GetFileType``: the type of the object (0 when it cannot be told)."""

    def final_path(self, handle: int) -> str:
        """``GetFinalPathNameByHandleW``: the path at which the object lies now."""

    def set_information(self, handle: int, info_class: int, payload: bytes) -> None:
        """``NtSetInformationFile``: set the native ``info_class`` to ``payload``."""

    def cancel(self, thread: int) -> None:
        """``CancelSynchronousIo`` of the thread whose native identifier is ``thread``.

        Cancels the call that thread is waiting in, if it waits at a point
        that can be cancelled (another program's opportunistic lock is one);
        whether anything was cancelled is of no consequence, and no failure
        is raised (see :class:`_Waiter`).
        """

    def windows_directory(self) -> str:
        """``GetSystemWindowsDirectoryW``: the folder of Windows (the system's, not a session's)."""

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
    classic: bool
    """Whether a deletion on its volume takes effect only once every handle to
    the object has closed (a network share, FAT, exFAT: see :func:`_classic`);
    read once for the parent of the target, and handed down, since the whole
    tree lies on its volume."""
    listed: dict[str, int] | None
    """The file identifier of each name of its latest listing, or None before
    any listing, or when the listing gave no identifiers."""
    abandoned: list[int]
    """How many calls of the walk have been abandoned (see :data:`_ABANDONED_LIMIT`):
    one count, shared by the parent of the target and every folder opened below
    it, in a list so that each holds the same."""

    def __new__(
        cls, handle: int, *, remote: bool, classic: bool, abandoned: list[int] | None = None
    ) -> _Directory:
        """The directory of ``handle``, not listed yet, remote or not, classic or not.

        ``abandoned`` is the count of its walk (a new one, for the parent of
        a target).
        """
        directory = super().__new__(cls, handle)
        directory.remote = remote
        directory.classic = classic
        directory.listed = None
        directory.abandoned = [0] if abandoned is None else abandoned
        return directory


# --- Calls that may wait on another program -----------------------------------------


@dataclass(frozen=True, slots=True)
class _Limits:
    """How long a call that may wait on another program is waited for, and how it is cancelled."""

    wait: float = 0.100
    """How long, in seconds, the call is waited for before it is cancelled for the first time."""
    pause: float = 0.010
    """How long the call is given to answer after each attempt to cancel it."""
    give_up: float = 1.0
    """How long, in all, the call may go on without answering in the pauses that follow its
    cancellations before it is abandoned to its thread. Only those pauses count, never the
    time spent inside a cancellation: over a network share ``CancelSynchronousIo`` returns
    only once the server has answered the call it cancels (2.9 to 20 seconds, measured), so a
    clock started at the first cancellation would abandon a call that had just answered
    (finding R2 of the focused review of 1st December 2026). The pauses are timed as they
    really last (on Windows a short timed wait lasts at least a tick of its clock, about
    15.6 milliseconds), so a call is abandoned after at most ``give_up / pause``
    cancellations that each returned, fewer where the pauses run long."""


#: The limits of a removal on a local volume (findings RW-1, PW1 and PW2 of the
#: final review; the owner's decision of 1st December 2026): a call that waits
#: on another program's opportunistic lock is waited for about a tenth of a
#: second, then cancelled every hundredth of a second until it answers, and
#: abandoned only if a second of the pauses that follow its cancellations (a
#: hundred cancellations at most) does not end it. The Rust crate's
#: ``windows_info::LIMITS``.
_LIMITS: Final = _Limits()

#: The limits of a removal on a network share (finding R2 of the focused review
#: of 1st December 2026): every call there is a round trip to a server, which
#: load can stretch far beyond a tenth of a second (a disposition that nothing
#: held answered after 0.114 seconds on a loaded guest, and one cancelled at 0.1
#: seconds after 0.511 seconds, having taken effect), and under the local limits
#: such slowness was taken for another program's lock
#: (:data:`~junk_cleaner._backend.WAITED`) or for a wait that could not be
#: cancelled (:data:`~junk_cleaner._backend.UNANSWERED`). Five seconds before
#: the first cancellation, then one every tenth of a second (each is a round
#: trip too), abandoned after ten seconds of pauses. Windows' own server answers
#: a cancellation only once a program of the server that holds the file has let
#: go, and the walk's thread waits inside the cancellation until then (a limit
#: of the system that the README states). The Rust crate's
#: ``windows_info::REMOTE_LIMITS``.
_REMOTE_LIMITS: Final = _Limits(wait=5.0, pause=0.100, give_up=10.0)

#: The longest the walk's thread waits for a call in one piece, in seconds: on
#: Windows up to Python 3.13 a thread blocked in ``Lock.acquire`` is not woken
#: by Ctrl+C, so the walk waits in slices this short, and an interrupt is
#: delivered within a hundredth of a second whatever the limits.
_SLICE: Final = 0.010

#: How many calls of one walk may be abandoned (another program's opportunistic
#: lock held them, and no cancellation ended them) before every further reading
#: and deletion of that walk that needs a waiter is refused at once as
#: :data:`~junk_cleaner._backend.WAITED`, rather than start yet another thread
#: that may stay stuck (finding F16 of the review of 0.4.0). As the Rust crate's
#: ``windows_info::ABANDONED_LIMIT``.
_ABANDONED_LIMIT: Final = 3


def _within_budget(abandoned: int) -> bool:
    """Whether a walk that has abandoned ``abandoned`` calls may make another through a waiter.

    As the Rust crate's ``windows_info::within_budget``.
    """
    return abandoned < _ABANDONED_LIMIT


class _Held:
    """The handle of a deletion, and the latest call made through it on the waiter's thread.

    The walk closes the handle itself only once that call is over (or if no
    call was ever handed to the waiter); otherwise it hands the handle to the
    waiter's thread, which closes it once the call is over, so that no
    handle is ever closed while a call may still use it (the number of a
    closed handle can be given to another object at once), whatever
    interrupts the walk, and however often (finding PY-W2 of the focused
    review of 1st December 2026: after a second interrupt the walk closed a
    handle on which the waiter was still making a call). The Rust crate
    shares the handle with the thread instead, which Python's plain integers
    cannot do.
    """

    __slots__ = ("call", "close", "handle")

    def __init__(self, handle: int, close: Callable[[int], None]) -> None:
        """Hold ``handle``, which ``close`` (``CloseHandle``) closes."""
        self.handle = handle
        """The handle."""
        self.close = close
        """``CloseHandle``, with which the waiter's thread closes a handle handed to it."""
        self.call: _Call | None = None
        """The latest call made through the handle on the waiter's thread, if any."""


#: What :func:`_holding` returns: whatever its action returns.
_T = TypeVar("_T")


class _Lockable(Protocol):
    """What :func:`_holding` needs of a lock (a reentrant one, in the package)."""

    def acquire(self) -> bool:
        """Take the lock, waiting for it."""

    def release(self) -> None:
        """Give the lock back; RuntimeError if this thread does not hold it."""


def _holding(lock: _Lockable, action: Callable[[], _T]) -> _T:
    """Run ``action`` holding ``lock``, which is given back whatever interrupts, wherever.

    A ``with`` statement is not proof against an interrupt. Where the lock's
    ``__enter__`` or ``__exit__`` is Python code (``threading.Condition``,
    and so ``threading.Event``, which waits through one), an interrupt can
    arrive inside ``__enter__`` once the lock is taken, or at the entry of
    ``__exit__``, in every version of Python, and the lock then stays held
    for ever (finding PY-W1 of the focused review of 1st December 2026: one
    Ctrl+C there deadlocked the walk and the waiter, under Python 3.11 to
    3.14 alike); where both are C (the locks of ``_thread``), Python 3.14 has
    the statement call ``__enter__`` as an ordinary call, at whose return an
    interrupt can arrive before the block that gives the lock back has begun
    (the package's interrupt test found it so, as a hang). Here the lock, a
    reentrant lock of ``_thread``, is taken inside the ``try`` whose
    ``finally`` gives it back. A reentrant lock tells whether this thread
    holds it: giving back one that it does not hold (the interrupt came
    while the lock was being taken, before it was) raises RuntimeError,
    which is the sign that there is nothing to give back. Only the walk's
    thread needs this (Python delivers a KeyboardInterrupt to the main
    thread alone); the waiter's thread uses ``with``. The walk's thread
    waits for a call through no lock protocol of Python at all (see
    :class:`_Waiter`).
    """
    try:
        lock.acquire()
        return action()
    finally:
        # Not contextlib.suppress: a with statement is exactly what an
        # interrupt can cut short before its block (the release) begins.
        try:  # noqa: SIM105
            lock.release()
        except RuntimeError:
            pass  # Not held: the interrupt came before the lock was taken.


class _Call:
    """One call handed to a waiter's thread, and what became of it.

    Its state moves, under its lock, from ``waiting`` to ``running`` (the
    thread took it) and to ``done``; or from ``waiting`` to ``withdrawn``
    (the walk took it back before the thread did, after an interrupt, or
    the thread found that the walk had left it before it was taken). It is
    ``over`` once it is done or withdrawn: the thread will never use its
    handle again for it. The walk may leave a call that is not over (it
    abandoned it, or an interrupt that the settling could not keep took the
    walk away): the call is then ``left``, and the walk hands the handle to
    the thread, which closes it once the call is over (see :class:`_Held`).
    """

    __slots__ = (
        "answer",
        "finished",
        "function",
        "hand_over",
        "held",
        "left",
        "lock",
        "over",
        "raised",
        "state",
    )

    def __init__(self, function: Callable[[], _SystemError | None], held: _Held) -> None:
        """A call of ``function`` through the handle of ``held``."""
        self.function = function
        """The call: it returns its failure, or None when it succeeded."""
        self.held = held
        """The handle that the call uses."""
        self.lock = _thread.RLock()
        """What settles the state between the walk's thread and the waiter's: a reentrant
        lock of ``_thread`` itself, made and taken without any Python code of ``threading``
        on the walk's thread (see :func:`_holding`)."""
        self.finished = _thread.allocate_lock()
        """Taken from the start, and given back by the waiter's thread once the call is done:
        the walk waits for it by taking it with a timeout, one call into C, which no interrupt
        can leave half done (finding PY-W1: a ``threading.Event`` waits through the Python
        code of a ``Condition``, which an interrupt could leave holding its lock for ever)."""
        self.finished.acquire()
        self.state = "waiting"
        """Where the call stands (see the class docs)."""
        self.over = False
        """Whether the call is done or withdrawn: its handle is no longer the thread's to use."""
        self.left = False
        """Whether the walk left the call before it was over (see the class docs)."""
        self.hand_over: Callable[[_Held | _Call], None] | None = None
        """The ``put`` of the queue of the waiter that the call is handed to, once it is: what
        hands that waiter the handle to close, should the walk leave the call."""
        self.answer: _SystemError | None = None
        """The failure that the call returned, or None."""
        self.raised: BaseException | None = None
        """Whatever the call raised instead of returning, which the walk raises."""


def _answered(call: _Call, timeout: float) -> bool:
    """Whether ``call`` is over, waiting for it for ``timeout`` seconds at most.

    The waiter's thread sets ``over`` before it gives ``finished`` back, and
    the walk takes ``finished`` only while ``over`` is not set: so a call
    whose ``finished`` the walk has already taken (an interrupt having come
    as the taking returned) is seen over by its flag, and never waited for
    again. Both are a plain attribute and one call into C (finding PY-W1).
    """
    return call.over or call.finished.acquire(True, max(timeout, 0.0))


class _Waiter:
    """A thread that makes, one at a time, the calls that may wait on another program.

    The Rust crate's ``windows_info::Waiter``, with the same limits and the
    same settlement: a call such as ``NtSetInformationFile`` that breaks
    another program's opportunistic lock waits until that program
    acknowledges the break, and a local break has no timeout (findings RW-1
    and PW1 of the final review: a reader of one junk file, or a lister of
    one junk folder, stalled a removal part-way, and Ctrl+C could not be
    delivered, the walk's thread being inside a foreign call). The call is
    made on this thread; the walk's thread waits for it in slices of
    :data:`_SLICE` (so that an interrupt is delivered within a hundredth of
    a second), cancels it after :attr:`_Limits.wait`
    (``CancelSynchronousIo``, through the ``cancel`` it is given) every
    :attr:`_Limits.pause` until it answers, and abandons it once it has gone
    without answering through pauses that add up to :attr:`_Limits.give_up`.
    Only the removal's dispositions are made here: the check makes no call
    that could change anything (the owner's decision of 1st December 2026).

    How the race between the call's own completion and its cancellation is
    settled: the walk's thread keeps cancelling until the call answers, and
    takes whatever it answers; a cancellation that reaches no wait cancels
    nothing, and since the walk sends no other call before it has this one's
    answer, none can reach a later call. What a cancelled call did is then
    read from the system, never assumed.

    How the walk's thread waits (finding PY-W1 of the focused review of 1st
    December 2026): through no ``threading.Event``, ``Condition`` or other
    lock protocol written in Python, whose code an interrupt can cut in two
    (one Ctrl+C there left an Event's lock held, and the walk and this
    thread waited on each other for ever, under Python 3.11 to 3.14 alike).
    It takes, with a timeout, a lock of ``_thread`` that this thread gives
    back once the call is done (:func:`_answered`): one call into C, after
    which an interrupt can only leave the walk holding a lock that nobody
    else needs. Even the thread's start waits on no ``Event`` of the walk's
    thread: ``threading.Thread.start`` waits on one until the new thread
    runs, so it is called on a thread of ``_thread``'s own, which does
    nothing else, and the walk's thread waits for this one to say that it
    runs by taking a lock of ``_thread`` (the thread itself is a
    ``threading.Thread``, which coverage and debuggers follow, as they do
    not follow a thread of ``_thread``).

    An interrupt (Ctrl+C) in the walk's thread while a call is with the
    thread settles the call before it is raised further: a call not taken
    yet is withdrawn, and one under way is cancelled until it answers, so
    that no handle is closed while a call may still use it. Should a further
    interrupt end the settling early (Python offers no way to keep one out of
    every instruction), the walk leaves the call, retires the waiter, and
    hands the handle to this thread, which closes it once the call is over
    (see :class:`_Held`).
    """

    def __init__(self, starting: float = 10.0) -> None:
        """Start the thread, which never keeps the interpreter from exiting.

        ``starting`` is how long, in seconds, the thread is waited for to
        run: one that does not (the system could start no further thread)
        fails the call that needed it, as ``OSError`` (``EAGAIN``).
        """
        self._calls: queue.SimpleQueue[_Held | _Call] = queue.SimpleQueue()
        self.native_id = 0
        """The native identifier of the thread, which ``cancel`` is given; set by the thread."""
        self.retired = False
        """Whether the walk left a call with the thread, which is then never used again."""
        started = _thread.allocate_lock()
        started.acquire()
        thread = threading.Thread(
            target=self._serve, args=(started,), name="junk_cleaner waiter", daemon=True
        )
        # Started by a thread of _thread's own, which waits on the Event of
        # threading.Thread.start in the walk's stead (see the class docs).
        _thread.start_new_thread(thread.start, ())
        # Taken again once the thread runs and has given the lock back: one
        # call into C, as every wait of the walk's thread.
        if not started.acquire(True, starting):
            raise OSError(errno.EAGAIN, "the thread that makes the deletions did not start")

    def _serve(self, started: _thread.LockType) -> None:
        """Make the calls, one at a time, for as long as the process lives (or until retired).

        Besides calls, the queue brings the handle that a walk handed over
        when it left a call (a :class:`_Held`): it is closed here, its call
        being over by then (the queue keeps the order in which they were
        sent), and the waiter, which the walk retired before it handed the
        handle over, ends, nothing more being sent to it.
        """
        self.native_id = threading.get_native_id()
        started.release()
        while True:
            job = self._calls.get()
            if isinstance(job, _Held):
                # A handle is handed over only by a walk that left its call,
                # and the walk retires the waiter before (see _with_waiter
                # and _Waiter._abandon, whose stores no interrupt can come
                # between): nothing more is sent here, and the thread ends.
                job.close(job.handle)
                return
            call = job
            with call.lock:
                if call.state == "withdrawn" or call.left:
                    # Taken back by the walk, or left by it before this
                    # thread took it: never made.
                    call.state = "withdrawn"
                    call.over = True
                    continue
                call.state = "running"
            try:
                call.answer = call.function()
            except BaseException as raised:  # noqa: BLE001 - handed to the walk, which raises it
                call.raised = raised
            with call.lock:
                call.state = "done"
                call.over = True
            call.finished.release()

    def run(self, call: _Call, limits: _Limits, cancel: Callable[[int], None]) -> bool:
        """Make ``call`` on the thread; True once it has answered, False if it was abandoned.

        Waits for it for ``limits.wait``, then cancels it every
        ``limits.pause`` until it answers or has gone without answering
        through pauses that add up to ``limits.give_up``, when it is
        abandoned to the thread (see :class:`_Held`). Whatever interrupts
        the wait settles the call first, and is then raised.
        """
        try:
            self._calls.put(call)
            return self._waited(call, limits, cancel)
        except BaseException:
            self._settle(call, limits, cancel)
            raise

    @staticmethod
    def _within(call: _Call, seconds: float) -> bool:
        """Whether ``call`` is over within ``seconds``, waited for in slices of :data:`_SLICE`.

        Timed with ``time.perf_counter``, which Windows advances finely, not
        ``time.monotonic``, which it advances in steps of about 15.6
        milliseconds, longer than the pauses being timed.
        """
        deadline = time.perf_counter() + seconds
        while not _answered(call, min(deadline - time.perf_counter(), _SLICE)):
            if time.perf_counter() >= deadline:
                return False
        return True

    def _waited(self, call: _Call, limits: _Limits, cancel: Callable[[int], None]) -> bool:
        """Wait for ``call`` for ``limits.wait``, then cancel it."""
        return self._within(call, limits.wait) or self._cancelled(call, limits, cancel)

    def _cancelled(self, call: _Call, limits: _Limits, cancel: Callable[[int], None]) -> bool:
        """Cancel ``call`` again and again until it answers (True), or abandon it (False).

        Abandoned once it has gone without answering through pauses that add
        up to ``limits.give_up`` (the time inside ``cancel`` is not counted:
        see :attr:`_Limits.give_up`), unless it answered in that very
        instant. Further interrupts meanwhile are kept, and the first is
        raised once the call has answered, or been abandoned.
        """
        kept = self._cancelling(call, limits, cancel, [0.0])
        if kept is not None:
            raise kept
        return not call.left

    def _cancelling(
        self,
        call: _Call,
        limits: _Limits,
        cancel: Callable[[int], None],
        unanswered: list[float],
    ) -> BaseException | None:
        """Cancel ``call`` until it is settled; the first interrupt meanwhile, kept, or None.

        ``unanswered`` holds the pauses spent so far (see :meth:`_cancelled`).
        The turns are taken in a function of their own, which holds no
        ``try``, called inside this one's, and an interrupt takes them up
        again in a call of this function, which keeps any further one: no
        loop runs inside a ``try``, whose backward jump CPython 3.13 and 3.14
        can leave out of the exception table, so that an interrupt there
        would leave the call unsettled (as the walks of
        :mod:`junk_cleaner._remove_empty` take their turns).
        """
        try:
            self._cancel_turns(call, limits, cancel, unanswered)
        except BaseException as interrupt:  # noqa: BLE001 - kept, and raised once settled
            self._cancelling(call, limits, cancel, unanswered)
            return interrupt
        return None

    def _cancel_turns(
        self,
        call: _Call,
        limits: _Limits,
        cancel: Callable[[int], None],
        unanswered: list[float],
    ) -> None:
        """Cancel ``call``, pausing between, until it answers or is abandoned (no ``try``)."""
        while not (call.over or call.left):
            if unanswered[0] >= limits.give_up:
                self._abandon(call)
                return
            cancel(self.native_id)
            # The pause as it really lasted (a timed wait on Windows lasts at
            # least a tick of its clock, about 15.6 milliseconds), never the
            # time inside the cancellation.
            began = time.perf_counter()
            if not self._within(call, limits.pause):
                unanswered[0] += time.perf_counter() - began

    def _abandon(self, call: _Call) -> None:
        """Leave ``call`` to the thread, unless it is over; retire the waiter.

        The walk then hands the call's handle to the thread, which closes it
        once the call is over (see :class:`_Held`). A call that answers in
        the very instant it is left is reported as abandoned all the same:
        it may well have taken effect, which is what that report says.
        """
        if not call.over:
            call.left = True
            self.retired = True

    def _settle(self, call: _Call, limits: _Limits, cancel: Callable[[int], None]) -> None:
        """Settle ``call`` after an interrupt: withdraw it if not taken, else see it end.

        Settled means withdrawn, done or left (abandoned); until it is, a
        further interrupt is let pass, and the settling goes on, so that the
        interrupt raised afterwards never leaves a call running on a handle
        that the walk is about to close. Should a further interrupt end the
        settling itself early, the walk leaves the call instead (see
        :func:`_with_waiter`), and no handle is closed under it all the same.
        """

        def withdrawn() -> bool:
            """Withdraw the call if it has not been taken; whether it is settled now."""
            if call.state == "waiting":
                call.state = "withdrawn"
                call.over = True
            return call.over or call.left

        # No loop inside the try (see _cancelling): an interrupt within takes
        # the settling up again in a call of this method, and is let pass.
        try:
            if not _holding(call.lock, withdrawn):
                self._cancelled(call, limits, cancel)
        except BaseException:  # noqa: BLE001 - an interrupt within: settle all the same
            self._settle(call, limits, cancel)


#: The waiter of the process, started at the first call that needs one, and the lock
#: (a reentrant lock of ``_thread``, taken through :func:`_holding`) that hands it to
#: one walk at a time (two removals in two threads take turns). It makes the
#: dispositions of the removals; the check makes no call that could wait.
_WAITERS: list[_Waiter] = []
_WAITERS_LOCK: Final = _thread.RLock()
#: The waiter that makes the readings of a companion's content (see
#: :meth:`WindowsBackend.read_at`), which may wait on another program's oplock as a
#: disposition may, and its lock: a waiter of its own, as the Rust crate's ``READER``.
#: A reading changes nothing, so the check uses it too.
_READERS: list[_Waiter] = []
_READERS_LOCK: Final = _thread.RLock()


def _with_waiter(
    call: _Call,
    limits: _Limits,
    cancel: Callable[[int], None],
    *,
    waiters: list[_Waiter] = _WAITERS,
    lock: _Lockable = _WAITERS_LOCK,
) -> bool:
    """Make ``call`` through the waiter of the process, starting one if there is none.

    A waiter with which the walk left a call is never used again (see
    :attr:`_Waiter.retired`). True once the call has answered, False if it
    was abandoned. The lock is held for the whole call, so that no other
    walk's cancellation can reach the waiter's thread meanwhile. A call that
    is not over when the walk leaves it here (an interrupt that the settling
    could not keep) is left to the thread, whose waiter is retired.
    """

    def through_the_waiter() -> bool:
        """Make the call through the waiter, retiring it if the call was left."""
        if not waiters:
            waiters.append(_Waiter())
        waiter = waiters[0]
        call.hand_over = waiter._calls.put
        try:
            return waiter.run(call, limits, cancel)
        finally:
            if not call.over:
                call.left = True
                waiter.retired = True
            if waiter.retired:
                waiters.clear()

    return _holding(lock, through_the_waiter)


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

    def __init__(
        self,
        native: _Native,
        pause: Callable[[float], None] = time.sleep,
        limits: _Limits = _LIMITS,
        remote_limits: _Limits = _REMOTE_LIMITS,
    ) -> None:
        """Use the system calls of ``native``, ``pause`` between retried opens, and the limits.

        ``pause`` waits the seconds it is given before an open that shares no
        deletion is tried again (see :func:`_retrying`): the thread's own
        sleep, unless the tests give another, so that they do not sleep.
        ``limits`` bound the calls that may wait on another program (see
        :class:`_Waiter`) on a local volume, and ``remote_limits`` on a
        remote one: the removal's own (:data:`_LIMITS` and
        :data:`_REMOTE_LIMITS`), unless the tests give shorter ones.
        """
        self._native = native
        self._pause = pause
        self._limits = limits
        self._remote_limits = remote_limits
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

    def _size_of(self, handle: int) -> int:
        """The size in bytes of the file of ``handle``, as ``GetFileInformationByHandle`` gives it.

        As the Rust standard library's ``metadata().len()`` reads it. Raises
        the system's :class:`_SystemError`: it runs on the readers' thread.
        """
        raw = self._native.query_classic(handle)
        _attributes, _serial, high, low, _links, _index_high, _index_low = _BY_HANDLE.unpack(raw)
        size: int = (high << 32) | low
        return size

    def _read_through(self, handle: int, offset: int, length: int) -> bytes:
        """Up to ``length`` bytes of the file of ``handle`` from ``offset``, fewer where it ends.

        Each read is repeated until the bytes asked for are read or the file
        ends: a read of nothing, or ``ERROR_HANDLE_EOF``, which a positioned
        read past the end of a file answers (the Rust standard library's
        ``seek_read`` reads it as the end too). Raises the system's
        :class:`_SystemError`: it runs on the readers' thread.
        """
        chunks: list[bytes] = []
        at, wanted = offset, length
        while wanted > 0:
            try:
                chunk = self._native.read(handle, at, wanted)
            except _SystemError as failure:
                if failure.code != _ERROR_HANDLE_EOF:
                    raise
                chunk = b""
            if not chunk:
                break
            chunks.append(chunk)
            at, wanted = at + len(chunk), wanted - len(chunk)
        return b"".join(chunks)

    def _kind_of(self, handle: int, shown: str | None) -> tuple[FileKind, int]:
        """The kind and the attributes of the object of ``handle``.

        A type that ``GetFileType`` cannot tell (0) is no file on a disk:
        never junk, never entered.
        """
        raw = self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, shown)
        attributes, tag = _ATTRIBUTE_TAG.unpack(raw)
        return _kind(attributes, tag, self._native.file_type(handle)), attributes

    def _examine(self, handle: int, shown: str | None) -> _Examined:
        """Everything the backend reads of the object of ``handle``.

        Its kind and attributes, its identity, and its times, from which a
        file's age is reckoned (data schema 5): the creation, last write and
        change times of ``FileBasicInfo``, which every file system and
        redirector answers; never the last access time.
        """
        kind, attributes = self._kind_of(handle, shown)
        device, inode = self._identity(handle, shown)
        basic = self._query(handle, _FILE_BASIC_INFO, _BASIC.size, shown)
        return _Examined(
            kind, attributes, device, inode, _basic_newest(basic), _basic_modified(basic)
        )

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

    def _volume_attributes(self, handle: int) -> bytes | None:
        """``FileFsAttributeInformation`` of the volume of ``handle``, or None if not answered."""
        try:
            return self._native.query_volume(
                handle, _FILE_FS_ATTRIBUTE_INFORMATION, _VOLUME_ATTRIBUTES_SIZE
            )
        except _SystemError:
            return None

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

    def _waited(
        self, held: _Held, info_class: int, payload: bytes, *, remote: bool
    ) -> _SystemError | Literal[False] | None:
        """Set ``info_class`` of the object of ``held`` to ``payload``, through the waiter.

        ``NtSetInformationFile`` is made on the waiter's thread (see
        :class:`_Waiter`), which cancels it after the limits of the volume
        (``remote`` or not) if another program's opportunistic lock holds
        it. Returns the failure the call answered (``STATUS_CANCELLED``
        included), None if it succeeded, or False if it was abandoned (the
        handle is then handed to the thread: see :class:`_Held`); raises
        whatever the call raised.
        """
        native = self._native

        def call() -> _SystemError | None:
            """The call itself, its failure returned rather than raised."""
            try:
                native.set_information(held.handle, info_class, payload)
            except _SystemError as failure:
                return failure
            return None

        # The holder knows its latest call from the instant the call exists,
        # so that whatever interrupts the walk from then on, its handle is
        # closed only once that call is over (see _Held and _delete).
        made = _Call(call, held)
        held.call = made
        limits = self._remote_limits if remote else self._limits
        if not _with_waiter(made, limits, native.cancel):
            return False
        if made.raised is not None:
            raise made.raised
        return made.answer

    def _settled(  # noqa: PLR0913 - the call, and the volume and the walk it is made for
        self,
        held: _Held,
        info_class: int,
        payload: bytes,
        shown: str,
        *,
        remote: bool,
        abandoned: list[int],
    ) -> _SystemError | None:
        """Set ``info_class`` through the waiter, and settle a cancellation or an abandonment.

        As the Rust crate's ``windows_info::settled``: the call's own outcome
        stands (its failure is returned), but a cancelled call is judged by
        what the system says of the object (marked: it took effect, None; not
        marked: :data:`~junk_cleaner._backend.WAITED`, raised as a
        :class:`~junk_cleaner._backend.RefusalError`, never counted, never
        taken for deleted; a reading that fails, its own error, the entry not
        counted: finding R4 of the focused review of 1st December 2026, which
        feared that a cancelled call might have taken effect all the same,
        ruled out, since a call that Windows cancels is one that it did not
        carry out), and an abandoned one is unanswered
        (:data:`~junk_cleaner._backend.UNANSWERED`, ``ETIMEDOUT``): it may
        yet take effect, and counts against the walk's budget
        (``abandoned``): once that is spent, no call is made, and the
        deletion is refused as :data:`~junk_cleaner._backend.WAITED` (see
        :data:`_ABANDONED_LIMIT`).
        """
        if not _within_budget(abandoned[0]):
            raise RefusalError(errno.EBUSY, WAITED, shown)
        outcome = self._waited(held, info_class, payload, remote=remote)
        if outcome is False:
            abandoned[0] += 1
            raise RefusalError(errno.ETIMEDOUT, UNANSWERED, shown)
        if isinstance(outcome, _SystemError) and outcome.status == _STATUS_CANCELLED:
            if self._pending(held.handle, shown):
                return None
            raise RefusalError(errno.EBUSY, WAITED, shown)
        return outcome if isinstance(outcome, _SystemError) else None

    def _refused(self, held: _Held, failure: _SystemError, shown: str) -> OSError:
        """The error of a disposition of the object of ``held`` that the system refused.

        ``STATUS_CANNOT_DELETE`` stands for two refusals that its Windows
        code (``ERROR_ACCESS_DENIED``) would hide alike: a read-only object,
        and a file that a running program has mapped as an image, which no
        one may delete while it is loaded. The attributes, read through the
        deleting handle, tell them apart: read-only,
        :data:`~junk_cleaner._backend.READ_ONLY` (``EACCES``); otherwise
        :data:`~junk_cleaner._backend.LOADED` (``ETXTBSY``). A reading that
        fails raises its own error. Every other failure is as
        :func:`_os_error` makes it. The check, which asks the system to
        delete nothing, cannot foresee a loaded image (the owner's decision
        of 1st December 2026): the removal meets it here, and stops
        part-way, having removed only junk. As the Rust crate's
        ``windows_info::cannot_delete``.
        """
        if failure.status != _STATUS_CANNOT_DELETE:
            return _os_error(failure, shown)
        _kind, attributes = self._kind_of(held.handle, shown)
        if attributes & _FILE_ATTRIBUTE_READONLY:
            return RefusalError(errno.EACCES, READ_ONLY, shown)
        return RefusalError(errno.ETXTBSY, LOADED, shown)

    def _dispose(
        self, held: _Held, shown: str, *, classic: bool, remote: bool, abandoned: list[int]
    ) -> bool:
        """Ask for the deletion of the object of ``held``; True if the disposition was classic.

        Through ``NtSetInformationFile``, which keeps the ``NTSTATUS`` (an
        object that someone else deleted under the handle reports
        ``STATUS_FILE_DELETED``, which :func:`_os_error` reads as gone), on
        the waiter's thread, within the limits of the volume (``remote`` or
        not; see :meth:`_settled`). POSIX semantics first, unless the volume
        is known to be ``classic`` (see :func:`_classic`), and the classic
        disposition where the file system does not know them. A read-only
        object, or a file that a running program has loaded, is refused (see
        :meth:`_refused`). ``abandoned`` is the walk's count of abandoned
        calls (see :meth:`_settled`). As the Rust crate's
        ``windows_info::dispose``.
        """
        if not classic:
            failure = self._settled(
                held,
                _FILE_DISPOSITION_INFORMATION_EX,
                struct.pack("<I", _FILE_DISPOSITION_DELETE | _FILE_DISPOSITION_POSIX_SEMANTICS),
                shown,
                remote=remote,
                abandoned=abandoned,
            )
            if failure is None:
                return False
            if failure.code not in _UNSUPPORTED:
                raise self._refused(held, failure, shown)
        # The file system knows neither the class nor POSIX semantics: the
        # classic disposition (a BOOLEAN DeleteFile), which takes effect when
        # the last handle to the object closes.
        failure = self._settled(
            held,
            _FILE_DISPOSITION_INFORMATION,
            struct.pack("<B", 1),
            shown,
            remote=remote,
            abandoned=abandoned,
        )
        if failure is not None:
            raise self._refused(held, failure, shown)
        return True

    def _open_for_deletion(
        self, directory: int, name: str, options: int, share: int = _SHARE_KEEP
    ) -> Handle:
        """Open ``name`` relative to ``directory`` as its deletion does, and as the check asks.

        ``DELETE`` and ``FILE_READ_ATTRIBUTES``, sharing no deletion (and,
        for a deletion bound to the file as it was judged, no writing
        either: ``share`` is then :data:`_SHARE_READ`), never following a
        reparse point, completing at once if it breaks an oplock, and tried
        again for about 100 milliseconds while another program holds the
        entry (see :func:`_retrying`). Raises the last :class:`_SystemError`,
        which each caller reads in its own way.
        """
        opened = options | _FILE_OPEN_REPARSE_POINT | _FILE_COMPLETE_IF_OPLOCKED
        return _retrying(
            opened,
            lambda: self._native.open_at(directory, name, _DELETE_ACCESS, share, opened),
            self._pause,
        )

    def _delete(  # noqa: PLR0913 - the object, how it is opened, and what it must still be
        self,
        directory: _Directory,
        name: str,
        kind: FileKind,
        options: int,
        expected: Meta | None,
        *,
        bound: bool = False,
        newest: int | None = None,
    ) -> tuple[tuple[int, int], bool]:
        """Open ``name`` once, examine it, and delete it through that one handle.

        The steps of "Deleting the object that was checked, through one
        handle" in the module docs: the handle shares no deletion, so the
        entry stays what and where it is until the handle closes. A deletion
        ``bound`` to the file as it was judged (by its age, or its content)
        shares no writing either (:data:`_SHARE_READ`: a file that another
        program holds open for writing is refused as in use), and its newest
        time, read through that handle, must still be ``newest``, the time
        the walk judged: where either is unknown, the file cannot be shown
        unchanged, and it is kept (finding F7 of the review of 0.4.0: it
        fails closed). Returns the identity of the object deleted, and
        whether its disposition was classic (it then goes once every handle
        to it has closed).
        """
        share = _SHARE_READ if bound else _SHARE_KEEP
        try:
            handle = self._open_for_deletion(directory, _single_name(name), options, share)
        except _SystemError as failure:
            # A bound deletion refused by another program's handle (one that
            # writes the file) is refused as in use, in the words the check
            # foresees it in (the Rust crate's windows_info::pinned).
            if bound:
                raise _pinned_error(failure, name) from None
            raise _os_error(failure, name) from None
        # Held from the next instruction on: the holder is built inside the
        # block, since an interrupt may arrive as its construction begins.
        held: _Held | None = None
        try:
            held = _Held(handle, self._native.close)
            examined = self._examine(handle, name)
            if examined.kind is not kind:
                raise _not_plain(kind, examined.kind, name)
            # On a remote volume, first what the server opened for the name
            # (decision 6), then, everywhere, whether it is what was judged.
            self._verify_listed(directory, name, handle)
            if _another(expected, examined):
                raise OSError(None, MOVED, name)
            # A file judged by its age that has changed since is young again,
            # and one whose times cannot be compared is kept (the Rust crate's
            # windows_info::unchanged).
            if bound and (stays := _unchanged(examined.newest, newest)) is not None:
                raise OSError(None, stays, name)
            if self._pending(handle, name):
                # Someone else's deletion: gone, and never counted as ours.
                raise BeingDeletedError(errno.ENOENT, BEING_DELETED, name)
            if kind is FileKind.DIRECTORY and self._carries_streams(handle, name):
                raise NamedStreamsError(None, _STREAMS, name)
            classic = self._dispose(
                held,
                name,
                classic=directory.classic,
                remote=directory.remote,
                abandoned=directory.abandoned,
            )
            if kind is FileKind.DIRECTORY and not self._pending(handle, name):
                # Accepted and not carried out: the directory stays, and says
                # so (taken for one not empty, so that the walk looks again).
                raise OSError(errno.ENOTEMPTY, _UNMARKED, name)
            return (examined.device, examined.inode), classic
        finally:
            # Closed here, inline, by one call into C, decided on attributes
            # alone (a call to a function of the package would be an instant
            # at which an interrupt could leave it open; finding PC4). Closed
            # by the walk if no call was ever handed to the waiter's thread
            # through it, or if the latest one is over and the walk did not
            # leave it; otherwise handed to that thread, which closes it once
            # the call is over (the call was abandoned, or an interrupt that
            # the settling could not keep took the walk away from it: finding
            # PY-W2 of the focused review of 1st December 2026), so that the
            # handle is never closed while a call may still use it.
            if (
                held is None
                or held.call is None
                or held.call.hand_over is None
                or (held.call.over and not held.call.left)
            ):
                self._native.close(handle)
            else:
                held.call.hand_over(held)

    def _after_removal(
        self, directory: _Directory, name: str, identity: tuple[int, int], *, folder: bool
    ) -> None:
        """Look at the name of an entry deleted, once its deleting handle has closed.

        As the Rust crate's ``windows_info::after_removal``: nothing under the
        name, or another object, is success; the entry still marked for
        deletion (another program holds it, and it goes when that program
        closes it) is not counted
        (:class:`~junk_cleaner._backend.BeingDeletedError`, which the walk
        takes for an entry that has gone); the very entry still there,
        unmarked, was kept (a folder is reported as not empty, so that the
        walk looks again; a file as kept); any failure of the look, a denial
        of access included, is an error.
        """
        try:
            handle = self._open(directory, name, _FILE_READ_ATTRIBUTES, _SHARE_ALL, 0, name)
        except BeingDeletedError:
            raise
        except FileNotFoundError:
            return
        try:
            now = self._examine(handle, name)
        finally:
            self._native.close(handle)
        if (now.device, now.inode) == identity:
            if folder:
                raise OSError(errno.ENOTEMPTY, _NOT_EMPTY, name)
            raise OSError(None, _KEPT, name)
        # Something else has taken the name; the entry deleted went.

    # --- The operations of the backend ----------------------------------------

    def open_dir(self, path: str) -> _Directory:
        """Open a directory by path, following links (only ever the parent of the target).

        Pinned, as every folder the walk holds (see "Pinned folders"), and
        completing at once on another program's opportunistic lock, tried
        again briefly while another program holds it (finding PW2 of the
        final review: this open waited, for as long as such a program
        pleased, on its read-handle oplock). Whether its volume is remote, and
        whether a deletion on it is classic, is read here once.
        """
        # A NUL would end the path early, in the system's eyes, and open
        # another folder; the os functions refuse it alike.
        if "\0" in path:
            raise ValueError("embedded null character in path")
        os_path = _os_path(path)
        try:
            pinned = _LISTED | _FILE_COMPLETE_IF_OPLOCKED
            handle = _retrying(
                pinned,
                lambda: self._native.open_path(os_path, _DIRECTORY_ACCESS, _SHARE_KEEP, pinned),
                self._pause,
            )
        except _SystemError as failure:
            raise _pinned_error(failure, path) from None
        # From here on nothing else would close it: it is closed on any
        # failure, an interrupt included, until it is returned.
        try:
            attributes, tag = _ATTRIBUTE_TAG.unpack(
                self._query(handle, _FILE_ATTRIBUTE_TAG_INFO, _ATTRIBUTE_TAG.size, path)
            )
            _listable(attributes, tag, path)
            remote = self._remote(handle, path)
            return _Directory(
                handle, remote=remote, classic=_classic(remote, self._volume_attributes(handle))
            )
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
        move it while it is walked (see "Pinned folders"), completing at once
        on an oplock, and tried again briefly while another program holds it.
        """
        checked = _single_name(name)
        try:
            pinned = _LISTED | _FILE_OPEN_REPARSE_POINT | _FILE_COMPLETE_IF_OPLOCKED
            handle = _retrying(
                pinned,
                lambda: self._native.open_at(
                    directory, checked, _DIRECTORY_ACCESS, _SHARE_KEEP, pinned
                ),
                self._pause,
            )
        except _SystemError as failure:
            raise _pinned_error(failure, name) from None
        try:
            kind, _attributes = self._kind_of(handle, name)
            _plain_directory(kind, name)
            self._verify_listed(directory, name, handle)
            return _Directory(
                handle,
                remote=directory.remote,
                classic=directory.classic,
                abandoned=directory.abandoned,
            )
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

    def read_at(self, directory: _Directory, name: str, offset: int, length: int) -> Excerpt:
        """Read part of a plain file relative to its folder's handle: a look, not a hold.

        Opened relative to the folder's handle, never following a reparse
        point, a plain file alone, synchronous, sharing everything; on a
        remote volume it must be the object the listing gave for the name.
        An open for the data can break another program's opportunistic lock,
        so it completes at once on one, and is tried again briefly while
        that program holds the file (see :func:`_retrying`); the reading
        itself, the size from ``GetFileInformationByHandle`` and the bytes,
        is made on the readers' waiter, and cancelled within the limits of a
        deletion (the owner's decision of 1st December 2026): a reading
        cancelled so is refused as :data:`~junk_cleaner._backend.WAITED`, and
        one that its cancellation does not end as
        :data:`~junk_cleaner._backend.UNREAD`; the file is then kept. The
        identity and the times come from the same handle, as the Rust
        crate's ``read_at`` reads them.
        """
        checked = _single_name(name)
        opened = _READ | _FILE_OPEN_REPARSE_POINT
        try:
            handle = _retrying(
                opened,
                lambda: self._native.open_at(
                    directory, checked, _READING_ACCESS, _SHARE_ALL, opened
                ),
                self._pause,
            )
        except _SystemError as failure:
            raise _os_error(failure, name) from None
        # Held from the next instruction on: the holder is built inside the
        # block, since an interrupt may arrive as its construction begins.
        held: _Held | None = None
        try:
            held = _Held(handle, self._native.close)
            self._verify_listed(directory, name, handle)
            examined = self._examine(handle, name)
            if examined.kind is not FileKind.REGULAR_FILE:
                raise _not_plain(FileKind.REGULAR_FILE, examined.kind, name)
            data, size = self._read_bounded(
                held, offset, length, name, remote=directory.remote, abandoned=directory.abandoned
            )
        finally:
            # As for a deletion (see _delete): closed here unless a reading
            # under way through it was left to the readers' thread, which
            # closes it once that reading is over.
            if (
                held is None
                or held.call is None
                or held.call.hand_over is None
                or (held.call.over and not held.call.left)
            ):
                self._native.close(handle)
            else:
                held.call.hand_over(held)
        return Excerpt(data, size, examined.device, examined.inode, examined.newest)

    def _read_bounded(  # noqa: PLR0913 - the reading, and the volume and walk it is for
        self,
        held: _Held,
        offset: int,
        length: int,
        shown: str,
        *,
        remote: bool,
        abandoned: list[int],
    ) -> tuple[bytes, int]:
        """The size of the file of ``held``, and up to ``length`` bytes of it from ``offset``.

        Read on the readers' waiter (see :meth:`read_at`), within the limits
        of the volume (``remote`` or not), within the walk's budget of
        abandoned calls (``abandoned``: see :data:`_ABANDONED_LIMIT`).
        """
        native = self._native
        read: list[tuple[bytes, int]] = []

        def call() -> _SystemError | None:
            """The reading itself, its failure returned rather than raised."""
            try:
                size = self._size_of(held.handle)
                data = self._read_through(held.handle, offset, length)
            except _SystemError as failure:
                return failure
            read.append((data, size))
            return None

        if not _within_budget(abandoned[0]):
            raise RefusalError(errno.EBUSY, WAITED, shown)
        made = _Call(call, held)
        held.call = made
        limits = self._remote_limits if remote else self._limits
        if not _with_waiter(made, limits, native.cancel, waiters=_READERS, lock=_READERS_LOCK):
            abandoned[0] += 1
            raise RefusalError(errno.ETIMEDOUT, UNREAD, shown)
        if made.raised is not None:
            raise made.raised
        failure = made.answer
        if failure is not None:
            if failure.code == _ERROR_OPERATION_ABORTED or failure.status == _STATUS_CANCELLED:
                raise RefusalError(errno.EBUSY, WAITED, shown)
            raise _os_error(failure, shown)
        return read[0]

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
        """Remove a plain file: opened, examined and deleted through one handle to it.

        Where the disposition was classic, the name is looked at once the
        handle has closed: a file that another program still holds is not
        counted (it goes when that program closes it; see
        :meth:`_after_removal`), as only a deletion that has taken effect is
        (finding RW-2 of the final review).
        """
        identity, classic = self._delete(
            directory, name, FileKind.REGULAR_FILE, _FILE_NON_DIRECTORY_FILE, expected
        )
        if classic:
            self._after_removal(directory, name, identity, folder=False)

    def unlink_aged(
        self, directory: _Directory, name: str, expected: Meta | None, newest: int | None
    ) -> None:
        """Remove a plain file judged junk by its age, unless it has changed since.

        As :meth:`unlink_at`, and, through the very handle that deletes it,
        the file's times are read again: one written to, or otherwise
        changed, since the walk judged it by its age is young again, and
        stays (:data:`~junk_cleaner._backend.CHANGED`; data schema 5, the
        owner's decision 9 of 2nd December 2026), as does one whose times
        cannot be compared; and the file is opened sharing reading alone, so
        that one that another program holds open for writing is refused as
        in use, and kept (see :data:`_SHARE_READ`). As the Rust crate's
        ``unlink_aged`` of its Windows backend.
        """
        identity, classic = self._delete(
            directory,
            name,
            FileKind.REGULAR_FILE,
            _FILE_NON_DIRECTORY_FILE,
            expected,
            bound=True,
            newest=newest,
        )
        if classic:
            self._after_removal(directory, name, identity, folder=False)

    def rmdir_at(self, directory: _Directory, name: str, expected: Meta | None = None) -> None:
        """Remove an empty plain directory: opened, examined and deleted through one handle to it.

        A directory that is not empty is refused by the system with
        ``STATUS_DIRECTORY_NOT_EMPTY`` (``errno.ENOTEMPTY``); one whose
        deletion the system accepted and did not mark pending is reported
        alike; one that carries named data streams is kept
        (:class:`~junk_cleaner._backend.NamedStreamsError`).

        Once the handle is closed, the name is looked at again, as the Rust
        crate does (see :meth:`_after_removal`): should the very directory
        deleted be there still, not marked for deletion (a classic deletion
        cancelled meanwhile by a program holding it), it is reported as not
        empty; still marked, another program holds it, and it is not counted.
        """
        identity, _classic = self._delete(
            directory, name, FileKind.DIRECTORY, _FILE_DIRECTORY_FILE, expected
        )
        self._after_removal(directory, name, identity, folder=True)

    def check_writable(self, directory: _Directory) -> None:
        """Do nothing: Windows decides each deletion by the entry (see check_deletable)."""

    def check_deletable(self, directory: _Directory, name: str) -> None:
        """Raise if the system will refuse the deletion of ``name`` (see "The check").

        Changes nothing at all: it opens, reads and closes, and never asks
        the system to delete, mark or write anything (the owner's decision
        of 1st December 2026). The deletion's own open (access, sharing and
        options) is made, and closed again at once: a failure that foretells
        a refusal (:func:`_deletion_check`) is that refusal. On a remote
        volume, what the server opened must be the entry the listing
        identified, or nothing more is asked of it. On a classic volume, a
        file is opened once more, sharing nothing (see :meth:`_lingering`).
        Anything else (the entry has gone, a name that cannot be opened) is
        not a refusal that can be predicted, and surfaces, if it lasts, when
        the removal is attempted; so does what only an attempt to delete
        could learn (a file that a running program has loaded, another
        program's opportunistic lock that the deletion would have to break).
        """
        try:
            checked = _single_name(name)
        except OSError:
            return
        if self._opened_as_the_deletion_opens(directory, checked, name) and directory.classic:
            self._lingering(directory, checked, name)

    def check_deletable_bound(self, directory: _Directory, name: str) -> None:
        """Raise if the system will refuse the deletion of ``name`` bound to the file as judged.

        As :meth:`check_deletable`, its first open sharing reading alone, as
        :meth:`unlink_aged` opens (see :data:`_SHARE_READ`): a file that
        another program holds open for writing is refused as in use. As the
        Rust crate's ``check_deletable_bound``.
        """
        try:
            checked = _single_name(name)
        except OSError:
            return
        opened = self._opened_as_the_deletion_opens(directory, checked, name, _SHARE_READ)
        if opened and directory.classic:
            self._lingering(directory, checked, name)

    def _opened_as_the_deletion_opens(
        self, directory: _Directory, name: str, shown: str, share: int = _SHARE_KEEP
    ) -> bool:
        """The first part of the check: the deletion's own open, closed again at once.

        Returns whether the entry was opened as the deletion opens it (False
        if it could not be, for a reason that foretells nothing, or if the
        server opened another object than the listing identified for the
        name); raises the refusal foreseen. Nothing is asked through the
        handle but the identifier that a remote volume's listing is held to.
        The handle is closed before this returns, so that the check's last
        look (see :meth:`_lingering`) meets no handle of its own.
        """
        try:
            handle = self._open_for_deletion(directory, name, 0, share)
        except _SystemError as failure:
            refusal = _deletion_check(failure, shown)
            if refusal is not None:
                raise refusal from None
            return False
        # Held from the next instruction on, and closed inline.
        try:
            self._verify_listed(directory, shown, handle)
        except OSError:
            # The server reached another object: nothing is asked of it, and
            # the removal refuses it when it gets there.
            return False
        else:
            return True
        finally:
            self._native.close(handle)

    def _lingering(self, directory: _Directory, name: str, shown: str) -> None:
        """Refuse a file that another program holds open, on a classic volume.

        The check's last open, with the deletion's access and no sharing at
        all, retried briefly as every open that shares no deletion is: a
        sharing violation means another program holds the file with access
        to its data, or the right to delete it, and the file would stay,
        marked, until that program closed it, its folder with it
        (:data:`~junk_cleaner._backend.LINGERING`; finding RW-2 of the final
        review). A folder (this look is for files), or anything else, is no
        refusal; nor is a program that holds the file for its attributes
        alone, which takes no part in sharing. As the Rust crate's
        ``windows_info::lingering``.
        """
        try:
            handle = _retrying(
                _PROBED,
                lambda: self._native.open_at(
                    directory,
                    name,
                    _DELETE_ACCESS,
                    _SHARE_NONE,
                    _PROBED,
                ),
                self._pause,
            )
        except _SystemError as failure:
            if failure.code in _HELD_OPEN:
                raise RefusalError(errno.EBUSY, LINGERING, shown) from None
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

    class _Overlapped(ctypes.Structure):
        """``OVERLAPPED``: here, the offset from which a synchronous ``ReadFile`` reads."""

        _fields_ = (
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", ctypes.c_void_p),
        )

    class _ClientId(ctypes.Structure):
        """``CLIENT_ID``: a process and a thread, by their identifiers (``NtOpenThread``)."""

        _fields_ = (("UniqueProcess", ctypes.c_void_p), ("UniqueThread", ctypes.c_void_p))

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
            self._read_file = kernel32.ReadFile
            self._read_file.argtypes = (pointer, pointer, u32, pointer, pointer)
            self._read_file.restype = ctypes.c_int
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
            self._nt_open_thread = ntdll.NtOpenThread
            self._nt_open_thread.argtypes = (pointer, u32, pointer, pointer)
            self._nt_open_thread.restype = status
            self._cancel_io = kernel32.CancelSynchronousIo
            self._cancel_io.argtypes = (pointer,)
            self._cancel_io.restype = ctypes.c_int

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
            # The address is taken before anything can need freeing: the
            # finally clause below then makes one foreign call and nothing
            # else, so that no interrupt can come between the decision to
            # free the string and its freeing (finding PW7 of the final
            # review: CPython delivers an interrupt as a builtin returns,
            # and the address was taken there, inside the clause).
            address = ctypes.addressof(name)
            opened = ctypes.c_void_p()
            try:
                try:
                    status = int(self._to_nt_path(path, address, None, None))
                    if status < 0:
                        raise self._status_failure(status)
                    self._nt_open(opened, None, name, access, share, options)
                finally:
                    # RtlFreeUnicodeString frees the buffer, if the conversion
                    # allocated one, and zeroes the string; given a string
                    # still zero (a failed conversion) it does nothing
                    # (verified on Windows 11). Called directly, a single call
                    # into the system, so that nothing can come between.
                    self._free_string(address)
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

        def read(self, handle: int, offset: int, size: int) -> bytes:
            """``ReadFile`` into a buffer of ``size`` bytes, from the offset of an ``OVERLAPPED``.

            On a handle opened for synchronous I/O, ``ReadFile`` reads from
            the offset that the ``OVERLAPPED`` gives and returns once the
            bytes are read; past the end of the file it fails with
            ``ERROR_HANDLE_EOF``, which is raised as every other failure.
            """
            buffer = ctypes.create_string_buffer(size)
            count = ctypes.c_uint32()
            overlapped = _Overlapped(0, 0, offset & 0xFFFF_FFFF, offset >> 32, None)
            if not self._read_file(
                handle,
                ctypes.addressof(buffer),
                size,
                ctypes.addressof(count),
                ctypes.addressof(overlapped),
            ):
                raise self._last_failure()
            return buffer.raw[: count.value]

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

        def cancel(self, thread: int) -> None:
            """``CancelSynchronousIo`` of the thread whose native identifier is ``thread``.

            The thread is opened for ``THREAD_TERMINATE``, the right the call
            needs, and closed again; a thread that has ended (it cannot be
            opened) has nothing to cancel. Whether anything was cancelled is
            of no consequence (``ERROR_NOT_FOUND`` when the thread waits on
            nothing): the waiter cancels again until the call answers.

            Opened by ``NtOpenThread``, which writes the handle into memory
            that this frame holds, as ``open_at`` does, rather than by
            ``OpenThread``, which returns it: an interrupt delivered as the
            call returns (where CPython delivers one) would otherwise lose
            the handle before anything held it.
            """
            opened = ctypes.c_void_p()
            attributes = _ObjectAttributes(ctypes.sizeof(_ObjectAttributes))
            client = _ClientId(None, thread)
            try:
                status = int(
                    self._nt_open_thread(
                        ctypes.addressof(opened),
                        _THREAD_TERMINATE,
                        ctypes.addressof(attributes),
                        ctypes.addressof(client),
                    )
                )
                if status >= 0:
                    self._cancel_io(opened.value)
            finally:
                if opened.value:
                    self._close_handle(opened.value)

        def windows_directory(self) -> str:
            """``GetSystemWindowsDirectoryW``: the folder of Windows, the system's own."""
            function = _windows_directory_function()
            size = 512
            while True:
                buffer = ctypes.create_unicode_buffer(size)
                length = int(function(buffer, size))
                if length == 0:
                    raise self._last_failure()
                if length < size:
                    return ctypes.wstring_at(ctypes.addressof(buffer), length)
                # Too small: the length returned is the size needed, with the NUL.
                size = length

    @functools.cache
    def _windows_directory_function() -> Callable[..., int]:
        """``GetSystemWindowsDirectoryW`` of a private instance of kernel32, bound once."""
        function = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemWindowsDirectoryW
        function.argtypes = (ctypes.c_wchar_p, ctypes.c_uint32)
        function.restype = ctypes.c_uint32
        return function

    #: ``HKEY_LOCAL_MACHINE`` (``(HKEY)(ULONG_PTR)(LONG)0x80000002``: sign-extended,
    #: as the SDK defines it), and the flag of ``RegGetValueW`` that accepts a
    #: ``REG_MULTI_SZ`` alone.
    _HKEY_LOCAL_MACHINE: Final = ctypes.c_void_p(ctypes.c_long(0x8000_0002).value)
    _RRF_RT_REG_MULTI_SZ: Final = 0x0000_0020

    @functools.cache
    def _registry_function() -> Callable[..., int]:
        """``RegGetValueW`` of a private instance of advapi32, bound once."""
        function = ctypes.WinDLL("advapi32").RegGetValueW
        pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
        function.argtypes = (
            pointer,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            u32,
            pointer,
            pointer,
            ctypes.POINTER(u32),
        )
        function.restype = ctypes.c_int32
        return function

    def _registry_value(name: str, capacity: int) -> _ValueRead | _ValueNeeds:
        """``RegGetValueW`` of the value ``name`` of the session manager, as a multi-string.

        Into a buffer of ``capacity`` bytes, owned by this frame: the bytes
        the call wrote, or, with ``ERROR_MORE_DATA``, the size it says the
        value needs now; any other status is raised as a
        :class:`_SystemError`. Read through ctypes rather than ``winreg``,
        so that both languages read both values at the size the system
        reports, keep every UTF-16 unit, and read nothing beyond the value
        (``winreg`` of Python 3.11 and 3.12 may parse a multi-string past
        its end: finding F12 of the review of 0.4.0). As the Rust crate's
        ``system::session_value``.
        """
        buffer = ctypes.create_string_buffer(capacity)
        size = ctypes.c_uint32(capacity)
        status = int(
            _registry_function()(
                _HKEY_LOCAL_MACHINE,
                _SESSION_MANAGER,
                name,
                _RRF_RT_REG_MULTI_SZ,
                None,
                buffer,
                ctypes.byref(size),
            )
        )
        if status == _ERROR_MORE_DATA:
            return _ValueNeeds(size.value)
        if status != 0:
            raise _SystemError(status, ctypes.FormatError(status).strip())
        return _ValueRead(buffer.raw[: size.value])

    @functools.cache
    def _dos_device_function() -> Callable[..., int]:
        """``QueryDosDeviceW`` of a private instance of kernel32, bound once."""
        function = ctypes.WinDLL("kernel32", use_last_error=True).QueryDosDeviceW
        function.argtypes = (ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32)
        function.restype = ctypes.c_uint32
        return function

    def _query_dos_device(name: str | None, capacity: int) -> str:
        """``QueryDosDeviceW`` of ``name`` (None: every DOS device's name), into ``capacity`` units.

        The text that the call stored, its NULs included; a failure
        (``ERROR_INSUFFICIENT_BUFFER`` where it did not fit) is raised as a
        :class:`_SystemError`. As the Rust crate's
        ``system::query_dos_device``.
        """
        buffer = ctypes.create_unicode_buffer(capacity)
        stored = int(_dos_device_function()(name, buffer, capacity))
        if stored == 0:
            code = ctypes.get_last_error()
            raise _SystemError(code, ctypes.FormatError(code).strip())
        return ctypes.wstring_at(ctypes.addressof(buffer), stored)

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
