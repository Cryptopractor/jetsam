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

r"""Removal of directory trees that hold nothing but junk.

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
   - with ``unsafe``, a regular file whose name only overridable unsafe
     rules match (``report.bak``); a folder is never affected by it;

   and anything else is refused: a file that is not junk, a directory listed
   as unsafe (``.Trashes``), a symbolic link, a special file, a mount point,
   and, on Windows, a directory that carries named data streams
   (:attr:`NonJunkReason.NAMED_STREAMS`: they are not entries, and may hold
   what is not junk). The refusals that can be predicted are predicted here
   too, each saying why, in the words of the Rust crate: directories this
   process may not modify, macOS flags, sticky directories, access control
   lists that deny a deletion (of macOS, and of Windows through the handle
   backend), Windows read-only files and folders, a write-protected medium
   and a read-only network share, and, on Windows, an entry that another
   program holds open in a way that the removal cannot share (a console's
   current folder; the refusal's ``errno`` is ``EBUSY``), one that another
   program is deleting and still holds, one that a running program has
   loaded, one that another program's opportunistic lock would hold, and,
   on a volume where a deletion waits for every handle to close, one that
   another program holds open (see :mod:`junk_cleaner._windows`, "The
   check"). If anything is refused, the error names the first offending
   entry and nothing has been removed.
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed: only junk is unlinked, and directories are
   removed with ``rmdir``, which refuses a directory that is not empty. Junk
   that appears meanwhile is removed after a bounded relisting; anything
   else stops the removal.

Every directory the walk works in must stay where the removal found it
(finding RA2 of the review of the Windows engines: a junk folder moved out
of the tree was listed again, through its handle, and emptied where it then
lay, documents written there afterwards included). Two kinds of backend
meet this in two ways (:meth:`~junk_cleaner._backend.Backend.pins_folders`),
as the Rust crate's do:

- **A backend that pins its folders** (Windows) holds every folder the walk
  works in (the parent of the target, the target and every directory it
  has entered) through a handle that shares no deletion: no other program
  can rename, move or delete any of them while it is held, so none can
  leave its place, and the walk looks at no chain. A folder that another
  program already holds with the right to delete it (whether or not that
  program shares its deletion), or without sharing its reading, cannot be
  pinned, and is refused as held open by another program (the refusal the
  check predicts for an entry so held; findings RW-7 and PW6 of the final
  review). Windows enforces the sharing against every program of the
  computer, and a Windows server against every client of a share; a server
  that enforces it among its own clients only (Samba) pins nothing against
  the programs of the server itself.
- **Any other backend** (the descriptor backend, whose ``rename`` no open
  descriptor can refuse, and the path backend) has the walk look at the
  whole chain, before an entry is deleted, before a directory is listed
  again (after a refused ``rmdir``, or before each of its describers), and
  before a directory is removed. The parent of the target is looked at
  first, by the path at which it was located (see :func:`_parent_location`;
  findings WALK-5 and TP9 of the final review: it was never looked at, and
  a parent moved into a Trash had the tree emptied there): what that path
  names must be a directory with the parent's identity. Then what holds
  each name, from the target down, must be a directory with the identity
  that the directory's own handle reported when it was opened; anything
  else there stops the removal ("it was moved or replaced while it was
  being removed"). A directory whose name nothing holds any more when it is
  itself to be removed is done with, as one that ``rmdir`` finds gone.
  Backends that report no identity compare the kind alone. The whole chain
  is looked at, because a folder moved out of the tree before the walk
  entered one of its subfolders would otherwise have the subfolder emptied
  where it lies. The cost is one look by path and one look by name per
  level of the chain for each deletion, relisting and removal (half a
  million for fifty thousand files ten levels deep); pinning makes the move
  impossible instead, cheaper and stronger, where the system offers it.

Every backend gives up a directory's own handle just before the directory
is removed (a backend that pins would otherwise meet its own sharing), and,
should the directory turn out not to be empty, opens it again by name to
list it anew: what opens must be the directory walked (its identity), or
the removal stops ("it was moved or replaced while it was being removed").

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
group as it goes. A companion is grouped by what its name is (the companion
pattern ``._*`` matches it), whatever its verdict, so that ``._x.tmp``, whose
own unsafe rule (``.tmp``) classifies it, is judged after the ``x.tmp`` it
accompanies too (the second hostile review of 0.4.0 found it grouped by its
verdict, as an ordinary entry, and removed first):

- just before a companion is unlinked, its ``NAME`` is looked for again,
  and judged by the name its folder stores (on a case-insensitive volume,
  ``._Thumbs.db`` finds a ``THUMBS.DB``, which is not junk; finding WALK-6
  of the final review; the folder's names listed once for all its
  companions, finding Q1 of the hostile review of 0.4.0); if it is there
  and is not junk (it arrived after the check), or is a file or a folder on
  the list of reboot operations of Windows, the companion stays and the
  removal stops (:attr:`NonJunkReason.ACCOMPANIES`), unless the removal
  judges for a platform other than macOS, the companion's quiet period has
  passed, and reading the ``._NAME`` shows, with certainty, that it holds
  no resource fork with content (the owner's decision 14 of 2nd December
  2026; never for a listed file or folder, finding L1): it is read through a
  descriptor or handle opened relative to its folder (``Backend.read_at``),
  what is read must be the file examined, unchanged since, and its deletion
  is bound to it (``unlink_aged``), so that a companion changed after its
  reading is not deleted unseen. A companion that goes by its name alone,
  what it accompanies gone or junk, is judged as any name is, and its
  deletion is not bound to its times. Inside a junk folder, where every
  file is junk and nothing is grouped, a companion (by its name) is looked
  at so too, for a file or a folder on the list alone (the second hostile
  review of 0.4.0 found the companion of a listed file deleted there);
- before each describer is removed, the directory is listed again, and
  anything that arrived meanwhile is dealt with first, so a describer goes
  only when nothing it could describe is left (finding WALK-2 of the final
  review: one look before the first describer let the rest go on its
  word).

What remains is the instant between the last look and the removal itself,
which no program can close on a live file system.

The look at each file before its unlink: in the removal, every directory
from the parent of the target down is looked at before anything of a file is
read or deleted, so that the content of a ``._NAME`` is read only in a
folder still in its place. Then, on a backend that does not pin its folders
(POSIX, and the path backend), the file's status is taken again immediately
before its unlink, relative to its folder's descriptor and without
following anything, and compared with the status it was judged by: what
holds the name must still be a regular file of the same identity (device and
inode), and, for a file judged by its age (``.tmp``) or by its content (a
``._NAME`` read off macOS), its modification time and the newest of its
times must be the same; anything else keeps the file, and the removal stops
("it was moved or replaced while it was being removed", or "it was changed
while it was being removed, and is young again"; finding U1 of the hostile
review of 0.4.0). Such a file of which no identity is known, at its
judgement or at that look (the path backend reads none on Windows), cannot
be shown to be the file judged, and is kept too ("its identity is not known,
so it cannot be shown to be the file that was judged, and it stays"): it
fails closed. A file judged by its name alone is still deleted without an
identity, which changes nothing of its judgement. What remains is the
interval between that look
(``fstatat``) and the unlink (``unlinkat``), two consecutive system calls on
the same folder's descriptor: POSIX has no call that unlinks a name only if
it still names a given file, so a process that can write to the folder and
renames another file over the name in that interval has that file unlinked
in its place. The Windows backend binds each deletion to the very file
through a handle instead. As the Rust crate's.

Junk directories are removed whole only when met *inside* the tree, whatever
their entries are called (a folder named like an unsafe one inside
``__pycache__`` goes with it: the owner's decision of 2nd December 2026).
Named as the target itself, a junk directory is judged entry by entry like
any other (``.AppleDouble`` describes the files beside it, which may still
exist). Every folder is judged by the one judgement of folder names
(:func:`~junk_cleaner._is_junk._classify_directory_bytes`): an exact rule
decides alone; otherwise an unsafe rule whose name equals the folder's
without regard to ASCII case, or an unsafe directory pattern that matches
it so, refuses it, so a directory listed as unsafe is refused in any ASCII
case of its name (a case-insensitive volume opens ``.Trashes`` for
``.trashes``) wherever it is met: inside the tree, with or without
``recursive``; as the target; and above the target, so that any directory
inside one is refused too (:attr:`NonJunkReason.INSIDE_UNSAFE`). The target
alone is also compared by identity with the directory that each unsafe rule
names exactly (:func:`_unsafe_by_identity`). Inside is
decided where the parent that was opened lies, as the system reads its path
back from the open handle or descriptor (finding RA5: deciding on a second
resolution of the path given let a toggled junction, a path too long to be
made canonical or an 8.3 short name run a removal inside ``$RECYCLE.BIN``);
for a backend that does not pin its folders, that path must name the parent
opened. Where the system cannot say (``F_GETPATH`` failing included), or
that path does not name the parent, the canonical path serves, once it is
shown to name the parent opened; where neither can be had, the target is
refused, never judged by the path as typed (see :func:`_parent_location`).

On Windows, the path given is first named as Win32 names it (trailing dots
and spaces stripped, as ``GetFullPathNameW`` strips them), unless it is a
verbatim path (``\\?\``) or a path in the form of the NT namespace
(``\??\``), whose names are taken exactly, as the Rust crate takes them;
names inside the tree are always exact (see :func:`_as_win32_names`).

Interrupts: CPython delivers a pending interrupt (a ``KeyboardInterrupt``,
or whatever a signal handler raises) at three kinds of instant alone: the
entry of a Python function, the return of a call into C (a construction,
which C runs, included), and a backward jump; never as a Python function
returns into its Python caller, nor between any two other instructions
(measured on CPython 3.11 to 3.14). On that ground, every directory that a
removal or a cleaning opens is closed exactly once, whatever single
interrupt arrives, wherever it arrives (finding PC4, and the findings of
the hostile review of 0.4.0):

- **The opening** hands the directory over with no instant of an interrupt
  between the system and its holder. The descriptor backend has
  ``os.open`` called from C, which stores the descriptor before control
  comes back to Python (see :func:`_opened`); the Windows backend receives
  each handle through an out-parameter that it guards (see
  :mod:`junk_cleaner._windows`). The directory is returned into the walk,
  which holds it, from the instruction that follows, by a ``try`` that
  closes it on anything raised, until a frame on the stack of the walk
  holds it (in a cleaning, the frame of a folder just entered is held by
  the walk's ``step``, which its clean-up reads too, until the stack holds
  it).
- **The closing** gives the directory up in the instruction before the
  backend's ``close`` closes it (``_Frame.held``), and ``close`` is a
  function of C called directly (``os.close``, ``CloseHandle``), never a
  Python function, nor reached through a property, whose entry is an
  instant of an interrupt: whoever closes a directory, its frame either
  still holds it, open, or has given it up, closed. A finished directory is
  closed while its frame is still on the stack, which the frame leaves
  afterwards; a frame that gives up its directory's handle for the
  directory's removal does so in the same way, and one that opens it again
  holds the new handle by a ``try`` until it is marked held.
- **The clean-up** at the end of a walk closes every directory still held,
  and keeps an interrupt that arrives meanwhile, taking the closing up
  again where it stopped, until all are closed (see :func:`_close_frames`);
  then it raises that interrupt.
- **No loop runs inside a guard.** CPython 3.13 and 3.14 can leave the
  backward jump of a loop inside a ``try`` (or a ``with``) out of the
  ranges of the exception table, and an interrupt delivered there leaves
  the function without running its ``finally`` clause, its handlers or the
  exit of its ``with`` (measured with real signals: the clean-up of the
  cleaning's walk was skipped so, and the folders it held stayed open). So
  the turns of each walk are taken in a function of its own, which holds no
  ``try`` and is called inside the walk's (see :meth:`_Walk._turns`), since
  an exception that leaves a call always meets the ``try`` around the call;
  and the tests hold every ``try`` and ``with`` of the modules that hold
  directories to it.

What remains:

- **Interrupts in quick succession.** Python offers no way to keep an
  interrupt out of every instruction: a second interrupt that arrives at
  the very instant at which the clean-up turns back to take the closing up
  again, after keeping a first, ends it, and the directories that it had
  not yet closed stay open (as do those of a ``try`` interrupted again
  while it closes what it holds).
- **A frame-evaluation hook** (PEP 523, which some debuggers install) has
  CPython call every Python function through C, so that the return of one
  into its Python caller becomes an instant of an interrupt too: a
  directory that an opening hands back can then be lost as it is returned.
- **A backend whose ``close`` is a Python function** (none of the
  package's; a test's wrapper) leaves the instant of its entry, at which
  the frame has given the directory up and the closing has not begun.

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
through its own bindings): every entry is opened by its single name relative to the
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
import functools
import os
import re
import stat
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Generic

from ._backend import (
    BEING_DELETED,
    CHANGED,
    DENIED,
    MOVED,
    MOVED_CLEANING,
    UNIDENTIFIED,
    Backend,
    BeingDeletedError,
    D,
    Excerpt,
    Meta,
    NamedStreamsError,
    RefusalError,
)
from ._data import Platform, Rule, directories
from ._is_junk import (
    UNENCODABLE,
    FileKind,
    PathArg,
    Verdict,
    _classify_aged,
    _classify_bytes,
    _classify_directory_bytes,
    _companion_rule,
    _companion_target,
    _disposable_by_name,
    _fork_checked,
    _fork_is_empty,
    _Judge,
    _junk_by_age,
    _kind_of,
    _modified_of_status,
    _newest_of_status,
    _os_path,
    _quiet,
    _read_span,
    _refusal_for,
    _regular,
    _unsafe_directory_rule,
)
from ._pending import _NO_PENDING, UNKNOWN, AgeBy, Identity, _Pending, _prepare
from ._system_folders import DATA_VOLUME, Protected, examine, folder_words, installation_words
from .exceptions import (
    ContainsNonJunkError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    PathNotFoundError,
    _reraise_foreign,
)
from .exceptions import NotADirectoryError as NotADirectory

if sys.platform == "win32":  # pragma: windows only
    # The system calls of the Windows backend exist on Windows alone; the
    # backend itself is portable (it is tested everywhere against a model).
    from ._windows import WindowsBackend, _reboot_list, _registry_value, full_path_name, native

#: How many times a directory found not empty at removal, or holding more
#: than describers when its describers are due, is listed again.
MAX_RELISTS: Final = 3

#: The macOS flags that make an entry impossible to remove
#: (UF_IMMUTABLE, UF_APPEND, SF_IMMUTABLE and SF_APPEND).
_BLOCKING_FLAGS: Final = stat.UF_IMMUTABLE | stat.UF_APPEND | stat.SF_IMMUTABLE | stat.SF_APPEND

#: ``_DELETE_OK`` of macOS ``<sys/unistd.h>``: the access mode that asks
#: whether an entry may be deleted, access control lists included.
_DELETE_OK: Final = 0x1000

#: The message of a refusal that an access check predicts (the reasons of the
#: refusals live in :mod:`junk_cleaner._backend`, shared with the Windows
#: backend, as the Rust crate's live in its ``backend.rs``).
_DENIED: Final = DENIED
#: The message of a directory replaced between its status and its opening.
_REPLACED: Final = "it was replaced while it was being examined"
#: The message of a directory that has left its place, or been replaced,
#: during the removal (finding RA2), and of a parent that is not the
#: directory its path names (finding RA5).
_MOVED: Final = MOVED
#: The message of a target whose parent's place cannot be read back or
#: confirmed (finding RA5): the refusal of an unsafe ancestor cannot fail
#: open.
_UNLOCATED: Final = (
    "the folder that holds it cannot be located, so it cannot be shown to lie "
    "outside the folders listed as not safe to delete"
)
#: The message of a target, or a subdirectory, on another file system.
_MOUNTED: Final = "it is the mount point of another file system"
#: The refusal of the root of a file system as the directory to remove.
_ROOT_REMOVED: Final = "the root of a file system cannot be removed"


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
        # The times of the status: the newest of the modification, change
        # and birth times (on Windows of the modification and creation times
        # alone, the same whether os.stat, os.lstat or os.fstat read the
        # status), which a deletion bound to the file and a reading of a
        # companion compare, and the modification time, from which its age
        # is reckoned (see junk_cleaner._is_junk), as the Rust backends read
        # them.
        newest=_newest_of_status(status, windows=windows),
        modified=_modified_of_status(status),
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
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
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


def _denied() -> PermissionError:  # pragma: macos only
    """The error of a deletion that the system says it will refuse."""
    return PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def _deletable_at(directory: int, name: str) -> None:  # pragma: macos only
    """Raise PermissionError if macOS says the entry ``name`` of ``directory`` may not be deleted.

    ``_DELETE_OK`` asks the very question, access control lists included,
    and ``follow_symlinks=False`` asks about a link itself
    (``AT_SYMLINK_NOFOLLOW``). ``os.access`` hides why: an entry that has
    vanished meanwhile is not a refusal (the Rust crate ignores ENOENT
    here), anything else is.
    """
    if not os.access(name, _DELETE_OK, dir_fd=directory, follow_symlinks=False):
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise _denied()


def _deletable_by_path(path: str) -> None:  # pragma: macos only
    """Raise PermissionError if macOS says the entry at ``path`` may not be deleted.

    The question of :func:`_deletable_at`, asked by path, relative to the
    current directory rather than to a descriptor.
    """
    if not os.access(path, _DELETE_OK, follow_symlinks=False):
        # As for the descriptor backend: a vanished entry is not a refusal.
        try:
            os.lstat(path)
        except FileNotFoundError:
            return
        raise _denied()


def _nothing_to_ask(*_arguments: object) -> None:  # pragma: not macos
    """Nothing: elsewhere than on macOS, no system answers the question of a deletion beforehand.

    Linux keeps its immutable attribute out of ``stat``, and has no access
    control lists that deny one deletion; Windows is asked by its own
    backend. A refusal there surfaces when the removal is attempted.
    """


#: How each backend asks whether an entry may be deleted: the platform's
#: question, chosen once (a choice made here, and not in a condition that
#: every platform evaluates, so that each line of it runs on the platforms
#: its marker names, and is measured there; finding TP13 of the final
#: review).
_ASK_DELETABLE_AT: Final[Callable[[int, str], None]] = (
    _deletable_at if _DELETE_AT else _nothing_to_ask
)
_ASK_DELETABLE_BY_PATH: Final[Callable[[str], None]] = (
    _deletable_by_path if _DELETE_BY_PATH else _nothing_to_ask
)


#: The line of ``/proc/self/fdinfo/<fd>`` that gives the mount ID (Linux).
_MOUNT_ID_LINE: Final = re.compile(r"^mnt_id:[ \t]*([0-9]+)[ \t]*$", re.MULTILINE)


def _mount_id(
    directory: int, platform: str = sys.platform, fdinfo: str = "/proc/self/fdinfo"
) -> int | None:
    """The mount ID of the open directory ``directory`` on Linux, or None.

    The Rust crate asks ``statx`` for ``STATX_MNT_ID`` (Linux 5.8 and
    later), and where the kernel does not give it there, reads the
    ``mnt_id`` line of ``/proc/self/fdinfo/<fd>`` as this does; Python has
    no ``statx``, and reads that line alone (Linux 3.15 and later), which
    describes the open descriptor itself, whatever has happened to its
    name. Other systems have no mount ID (their mount points have devices
    of their own), and a kernel or a sandbox that does not say leaves it
    unknown, in which case only the device is compared, in both libraries.
    """
    if platform not in ("linux", "android"):
        return None
    try:
        # Read whole, and searched without a loop: CPython 3.13 and 3.14 can
        # leave the backward jump of a loop inside a ``with`` (or a ``try``)
        # out of the ranges of the exception table, so that an interrupt
        # there would leave the file open (see _Walk._turns).
        with open(os.path.join(fdinfo, str(directory)), encoding="ascii") as lines:
            text = lines.read()
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return None
    found = _MOUNT_ID_LINE.search(text)
    return None if found is None else int(found.group(1))


def _opened(path: str, flags: int, directory: int | None = None) -> int:
    """Open ``path`` with ``flags`` (relative to ``directory``, where given); return its descriptor.

    No interrupt can lose the descriptor (finding of the hostile review of
    0.4.0). CPython delivers a pending interrupt as a call into C returns:
    ``os.open`` called from Python hands its descriptor back at exactly such
    an instant, and an interrupt there loses it before anything holds it
    (under a stress of real signals, about one interrupted walk in ten lost
    one so: the time of a walk is mostly spent in its system calls). Here
    ``os.open`` is called from C: ``list.extend`` draws the descriptor from
    ``map``, which calls ``os.open`` through ``functools.partial``, and
    stores it in ``holder`` before control comes back to Python, with no
    instant of an interrupt between the system call and the store. From
    then on a ``try`` holds ``holder``, and closes the descriptor on
    anything raised; and the descriptor is returned into a Python caller,
    which is no instant of an interrupt either (see "Interrupts" in the
    module docs), where the caller holds it in a ``try`` from the
    instruction that follows. The Windows backend's opens do the same with
    an out-parameter (see :mod:`junk_cleaner._windows`).

    Raises:
        OSError: The system refused the opening, as ``os.open`` raises it.
    """
    holder: list[int] = []
    try:
        holder.extend(map(functools.partial(os.open, dir_fd=directory), (path,), (flags,)))
        return holder[0]
    except BaseException:
        for descriptor in holder:
            os.close(descriptor)
        raise


#: Why the descriptor backend refuses to run on Windows (it is never chosen
#: there: see :func:`_default_backend`).
_NO_DESCRIPTORS: Final = "Windows has no directory descriptors; FdBackend is for POSIX systems"

#: ``O_SEARCH`` of macOS ``<sys/fcntl.h>``: ``O_EXEC | O_DIRECTORY``
#: (``0x40000000 | 0x00100000``), the value that the Rust crate passes. The os
#: module names the flag only where Python was built against a macOS that
#: defines it: a build that is not (the Python 3.11 of the continuous
#: integration's macOS runners, where MacPorts' 3.11 names both flags) names
#: neither, and a folder that may be searched but not read was then refused
#: there alone.
_DARWIN_O_SEARCH: Final = 0x4010_0000

#: The flag with which a folder that may be searched but not read is opened
#: for search alone: ``O_SEARCH`` (macOS: the os module's, or its value where
#: the module does not name it), else ``O_PATH`` (Linux); 0 where the system
#: has neither, and such a folder is refused as before. Its descriptor serves
#: the ``dir_fd`` calls, ``fstat`` and the reading back of its path, which are
#: all that the parent of a target needs; it is never listed.
_SEARCH_ONLY: Final = (
    getattr(os, "O_SEARCH", 0)
    or getattr(os, "O_PATH", 0)
    or (_DARWIN_O_SEARCH if sys.platform == "darwin" else 0)
)


class FdBackend:  # pragma: not windows
    """The POSIX backend: directory descriptors and the ``dir_fd`` functions."""

    def pins_folders(self) -> bool:
        """No: no open descriptor stops another process from moving a directory.

        ``rename`` knows nothing of open descriptors, so the walk looks at
        the chain of directories instead (see the module docs).
        """
        return False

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
            # non-inheritable (PEP 446), and opened so that no interrupt can
            # lose the descriptor (see _opened). A folder that may be searched
            # but not read (mode 111) is opened for search alone where the
            # system allows it (O_SEARCH of macOS, O_PATH of Linux): the parent
            # of a target is never listed, only searched (a minor finding of
            # the hostile review of 0.4.0), as the Rust crate opens it.
            try:
                return _opened(path, os.O_RDONLY | os.O_DIRECTORY)
            except PermissionError:
                if not _SEARCH_ONLY:
                    raise  # pragma: no cover - a POSIX system with neither flag
                return _opened(path, _SEARCH_ONLY | os.O_DIRECTORY)
        # Never run anywhere: the class is never built on Windows, and this
        # is the only line that mypy, checking as Windows, sees.
        raise OSError(errno.ENOSYS, _NO_DESCRIPTORS, path)  # pragma: no cover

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
            # outside the tree. Opened so that no interrupt can lose the
            # descriptor (see _opened).
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            return _opened(name, flags, directory)
        # Never run anywhere: the class is never built on Windows, and this
        # is the only line that mypy, checking as Windows, sees.
        raise OSError(errno.ENOSYS, _NO_DESCRIPTORS, name)  # pragma: no cover

    def stat_at(self, directory: int, name: str) -> Meta:
        """Read the metadata of an entry without following it."""
        # fstatat without following: a link reports itself, never its target.
        return _meta_of(os.stat(name, dir_fd=directory, follow_symlinks=False))

    def stat_dir(self, directory: int) -> Meta:
        """Read the metadata of an open directory, with its mount on Linux."""
        # The very directory the descriptor holds, whatever its name has become.
        return _meta_of(os.fstat(directory), mount=_mount_id(directory))

    def stat_path(self, path: str) -> Meta:
        """Read the metadata of what ``path`` names, following links."""
        return _meta_of(os.stat(path))

    def path_of(self, directory: int) -> str | None:
        """The path of the open directory, read back from its descriptor (macOS, Linux)."""
        return _descriptor_path(directory)

    def named_streams(self, directory: int) -> bool:
        """None: POSIX folders have extended attributes, not data streams, and keep them."""
        del directory  # Asked of every backend; POSIX has nothing to say.
        return False

    def list(self, directory: int) -> list[str]:
        """List a directory (scandir rewinds the shared position when it closes)."""
        # scandir on a descriptor duplicates it and rewinds the shared position when
        # it closes, so the same directory can be listed again after a refused rmdir.
        with os.scandir(directory) as entries:
            return [entry.name for entry in entries]

    def unlink_at(self, directory: int, name: str, expected: Meta | None = None) -> None:
        """Remove a file (the walk has just looked at where its directory is)."""
        # POSIX has no way to unlink only a given inode: the walk's own look,
        # just before this, at the file and at the chain of its directories,
        # is the identity check.
        del expected
        # unlink never removes a directory, and removes a link rather than its target.
        os.unlink(name, dir_fd=directory)

    def unlink_aged(
        self, directory: int, name: str, expected: Meta | None, newest: int | None
    ) -> None:
        """Remove a file judged junk by its age: the walk examined it just before, by name.

        A descriptor cannot be bound to the object a name holds, so the
        walk's own look, just before this, at the file and its age is the
        check (the last instant of the README), as the Rust crate's default
        ``unlink_aged``.
        """
        del newest
        self.unlink_at(directory, name, expected)

    def read_at(self, directory: int, name: str, offset: int, length: int) -> Excerpt:
        """Read part of a regular file relative to its folder's descriptor, never followed.

        ``O_NOFOLLOW`` refuses a link, ``O_NONBLOCK`` never waits on a pipe
        put in the file's place, and what opens must then be a regular file,
        which ``fstat`` tells. The identity and the times come from that
        status, and the size from the descriptor once the bytes are read,
        as the Rust crate's ``read_at`` reads them.
        """
        # The test of sys.platform is one that mypy follows (see open_dir).
        if sys.platform != "win32":
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = _opened(name, flags, directory)
            try:
                status = os.fstat(descriptor)
                _regular(status, name)
                meta = _meta_of(status)
                data = _read_span(descriptor, offset, length)
                size = os.fstat(descriptor).st_size
            finally:
                os.close(descriptor)
            return Excerpt(data, size, meta.device, meta.inode, meta.newest)
        # Never run anywhere: the class is never built on Windows, and this
        # is the only line that mypy, checking as Windows, sees.
        raise OSError(errno.ENOSYS, _NO_DESCRIPTORS, name)  # pragma: no cover

    def rmdir_at(self, directory: int, name: str, expected: Meta | None = None) -> None:
        """Remove an empty directory."""
        # The walk has compared what holds the name with the directory it
        # walked just before (see _Walk._finish); rmdir cannot be told which.
        del expected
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
        """Raise PermissionError if macOS says the entry may not be deleted (``_deletable_at``)."""
        _ASK_DELETABLE_AT(directory, name)

    def check_deletable_bound(self, directory: int, name: str) -> None:
        """As :meth:`check_deletable`: a deletion bound to a file asks nothing more here."""
        self.check_deletable(directory, name)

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

    close: Final[Callable[[int], None]] = os.close
    """Close a directory descriptor: ``os.close`` itself, a function of C called
    directly, with no Python function between the walk and the system, so that
    no interrupt can come between a caller's decision to close a descriptor and
    its closing (see "Interrupts" in the module docs; findings of the hostile
    review of 0.4.0: an interrupt at the entry of a Python ``close`` left the
    descriptor open, its frame having given it up)."""


def _descriptor_path(  # pragma: not windows
    directory: int, platform: str = sys.platform, fd_folder: str = "/proc/self/fd"
) -> str | None:
    """The path at which the open ``directory`` lies now, read back from its descriptor.

    macOS reads it with ``F_GETPATH`` (as the volume stores its names); Linux
    from the link ``/proc/self/fd/<fd>``, which the kernel keeps on the open
    descriptor itself, whatever has happened to the path it was opened by.
    Elsewhere, or where ``/proc`` is not there, or for a directory that has
    been deleted (the kernel then adds `` (deleted)``), or where
    ``F_GETPATH`` fails, None: the caller falls back on the canonical path,
    checked by identity, as the Rust crate does (finding WALK-7 of the final
    review: a failure of ``F_GETPATH`` refused the removal here, and fell
    back there).
    """
    if platform == "darwin":
        return _getpath_or_none(directory)  # pragma: macos only
    if platform not in ("linux", "android"):
        return None
    try:
        path = os.readlink(os.path.join(fd_folder, str(directory)))
    except OSError as caught:
        _reraise_foreign(caught)
        return None
    if not path.startswith("/") or path.endswith(" (deleted)"):
        return None
    return path


def _read_only(directory: int) -> bool:  # pragma: not windows
    """Whether the file system holding the open ``directory`` is mounted read-only."""
    try:
        # Windows has no statvfs (and never reaches this); written as a test
        # of the platform that mypy follows, so that it checks the rest as POSIX.
        return sys.platform != "win32" and bool(os.fstatvfs(directory).f_flag & os.ST_RDONLY)
    except OSError as caught:
        _reraise_foreign(caught)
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


#: How the path backend opens a file to read it: following a link, as the
#: Rust crate's ``File::open`` does (the caller compares identities), never
#: waiting on a pipe where the system can be told so (``O_NONBLOCK``, POSIX),
#: and in binary mode (``O_BINARY``, Windows).
_READ_FOLLOWING: Final[int] = (
    os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
)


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

    def pins_folders(self) -> bool:
        """No: a path holds nothing open, so nothing stops a directory from leaving its place."""
        return False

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

    def stat_path(self, path: str) -> Meta:
        """Read the metadata of what ``path`` names, following links."""
        return _meta_of(os.stat(_os_path(path)))

    def path_of(self, directory: _PathDir) -> str | None:
        """None: a path is all this backend has, and it is no reading of the system's."""
        del directory  # The canonical path, checked by identity, serves instead.
        return None

    def named_streams(self, directory: _PathDir) -> bool:
        """None that this backend could see: it is never the backend of Windows by default."""
        del directory
        return False

    def list(self, directory: _PathDir) -> list[str]:
        """List a directory, once it is verified to be the one opened."""
        self._verify(directory)
        return os.listdir(_os_path(directory.path))

    def unlink_at(self, directory: _PathDir, name: str, expected: Meta | None = None) -> None:
        """Remove a file, once its directory is verified to be the one opened."""
        del expected  # An unlink by path cannot be told which object to remove.
        self._verify(directory)
        os.unlink(_os_path(os.path.join(directory.path, name)))

    def unlink_aged(
        self, directory: _PathDir, name: str, expected: Meta | None, newest: int | None
    ) -> None:
        """Remove a file judged junk by its age, as :meth:`unlink_at` does.

        A path cannot be bound to an object, nor to its times: the walk
        examined the name just before, as the Rust crate's default
        ``unlink_aged``.
        """
        del newest
        self.unlink_at(directory, name, expected)

    def read_at(self, directory: _PathDir, name: str, offset: int, length: int) -> Excerpt:
        """Read part of a regular file by its path: the stop-gap of this backend.

        The path is opened as it lies (a link followed, as the Rust crate's
        ``File::open`` follows it, never waiting on a pipe where the system
        can be told so); the status is read from the open file, anything but
        a regular file is refused, and the caller compares the identity
        returned with the status it examined, so that a link put in the
        file's place is not read as the file.
        """
        descriptor = _opened(_os_path(os.path.join(directory.path, name)), _READ_FOLLOWING)
        try:
            status = os.fstat(descriptor)
            _regular(status, name)
            meta = _meta_of(status)
            data = _read_span(descriptor, offset, length)
        finally:
            os.close(descriptor)
        return Excerpt(data, status.st_size, meta.device, meta.inode, meta.newest)

    def rmdir_at(self, directory: _PathDir, name: str, expected: Meta | None = None) -> None:
        """Remove an empty directory, once its directory is verified to be the one opened."""
        del expected
        self._verify(directory)
        os.rmdir(_os_path(os.path.join(directory.path, name)))

    def check_writable(self, directory: _PathDir) -> None:
        """Raise an OSError if entries of the directory cannot be removed, where POSIX can tell.

        On POSIX the question is asked by path, as the descriptor backend asks
        it through its descriptor: write and search permission on the folder
        (refused as ``EACCES``). Elsewhere there is no portable way to ask
        beforehand, and a refusal shows up when the removal is attempted. As
        the Rust crate's path-based backend.
        """
        if os.name == "posix" and not os.access(_os_path(directory.path), os.W_OK | os.X_OK):
            # Never on Windows, where nothing is asked beforehand.
            raise OSError(  # pragma: not windows
                errno.EACCES, os.strerror(errno.EACCES), directory.path
            )

    def check_deletable(self, directory: _PathDir, name: str) -> None:
        """Raise PermissionError if macOS says the entry may not be deleted, asked by path."""
        _ASK_DELETABLE_BY_PATH(_os_path(os.path.join(directory.path, name)))

    def check_deletable_bound(self, directory: _PathDir, name: str) -> None:
        """As :meth:`check_deletable`: a deletion bound to a file asks nothing more here."""
        self.check_deletable(directory, name)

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
    other platform through paths. Each arm of this function runs on one kind
    of platform only, and is measured there, as its marker says (see
    ``tests/coverage_platforms.py``).
    """
    if sys.platform == "win32":  # pragma: windows only
        backend: Backend[Any] = WindowsBackend(native())
    else:  # pragma: not windows
        backend = FdBackend() if _USE_FD else PathBackend()
    return backend


# --- Resolution of the target ----------------------------------------------------


def _holds_windows(backend: Backend[D], directory: D, entries: Sequence[str]) -> bool:
    """Whether the folder ``directory``, whose entries are listed, is the root of an installation.

    Of Windows (see :mod:`junk_cleaner._system_folders`): one of its entries
    named ``Windows``, in any ASCII case, is a folder that holds a folder
    named ``System32``, in any ASCII case. Nothing is asked of the system but
    where an entry is named ``Windows``: then that folder is opened and
    listed, and a ``System32`` in it looked at. A ``Windows`` that cannot be
    opened or listed for another reason than not being a folder counts (it
    fails closed). As the Rust crate's ``holds_windows``.

    No loop runs inside a ``try`` here, as in the walks, whose turns are
    functions of their own: each look is one too, so that an interrupt can
    never leave a ``finally`` unrun (see the test of unguarded jumps).
    """
    return any(
        _is_windows(backend, directory, name)
        for name in entries
        if os.fsencode(name).lower() == b"windows"
    )


def _is_windows(backend: Backend[D], directory: D, name: str) -> bool:
    """Whether the entry ``name`` of ``directory`` is a folder that holds a ``System32``.

    In any ASCII case; one that cannot be opened for another reason than
    not being a folder counts (it fails closed). The folder opened is closed.
    """
    try:
        windows = backend.open_dir_at(directory, name)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as caught:
        _reraise_foreign(caught)
        return True
    try:
        return _holds_system32(backend, windows)
    finally:
        backend.close(windows)


def _holds_system32(backend: Backend[D], windows: D) -> bool:
    """Whether the folder ``windows`` holds a folder named ``System32``, in any ASCII case.

    One that cannot be listed counts (it fails closed).
    """
    try:
        names = backend.list(windows)
    except OSError as caught:
        _reraise_foreign(caught)
        return True
    return any(
        _is_folder_at(backend, windows, name)
        for name in names
        if os.fsencode(name).lower() == b"system32"
    )


def _is_folder_at(backend: Backend[D], directory: D, name: str) -> bool:
    """Whether the entry ``name`` of ``directory`` is a folder.

    One that cannot be looked at for another reason than its absence counts
    (it fails closed).
    """
    try:
        return backend.stat_at(directory, name).kind is FileKind.DIRECTORY
    except FileNotFoundError:
        return False
    except OSError as caught:
        _reraise_foreign(caught)
        return True


def _io_error(path: str, error: OSError | ValueError) -> JunkCleanerIOError:
    """Wrap an error of the operating system (or a NUL in a path) for ``path``.

    One that a signal handler raised propagates as it is (see
    :func:`~junk_cleaner.exceptions._foreign`).
    """
    _reraise_foreign(error)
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


#: The prefixes of a Windows path that Win32 takes exactly, name for name:
#: the verbatim prefix, and the NT form (see :mod:`junk_cleaner._is_junk`).
_EXACT_PREFIXES: Final = ("\\\\?\\", "\\??\\")


def _as_win32_names(path: str, full_path: Callable[[str], str]) -> str:
    r"""The target given, named as Win32 names it (shared decision 5 of the review).

    The handle backend opens the target's last name exactly, relative to
    the parent, where every Win32 program (``os.path``, Explorer, ``rmdir``)
    strips the trailing dots and spaces of names first: ``C:\x\bar.`` is the
    folder ``bar`` to them, and would be "not found", or another folder named
    ``bar.``, to the removal (finding PC6). So the whole path is first made
    what Win32 makes of it, every name included, the parent's too
    (``full_path``: ``GetFullPathNameW``); a verbatim path (``\\?\``), in
    which Win32 itself takes every name exactly, is taken exactly. Inside
    the tree, names are always exact: they come from listings. A path that
    holds a NUL is left for the call that refuses it.
    """
    if path.startswith(_EXACT_PREFIXES) or "\0" in path:
        return path
    return full_path(path)


def _resolve(path: str) -> tuple[str, str]:
    """Resolve the path given into the parent and name of the directory to remove.

    The root of a file system is refused, in words of its own, since a
    removal opens its target through its parent, which a root does not have
    (see :func:`_resolve_target`). A link in the last name is the target,
    with a trailing separator too, and is refused as a link.
    """
    target = _resolve_target(path)
    if isinstance(target, str):
        raise JunkCleanerIOError(errno.EINVAL, _ROOT_REMOVED, path)
    return target


def _path_error(
    path: str, error: OSError | ValueError, target: tuple[str, str] | None
) -> JunkCleanerError:
    """The error of the path ``path`` that could not be examined (``error``).

    ``target`` is its parent and last name, where it has them (only a link
    given with a trailing separator, ``link/`` or ``link/.``, is examined
    so): a link to something other than a directory is not a directory, of
    the kind of what it leads to, as the link is without the separator (the
    second review of 0.4.0: it was reported as not found), whether the
    system answered for the path with the separator that it is not a
    directory (``ENOTDIR``) or, as some releases of macOS may, that it is not
    there (``ENOENT``); anything else as :func:`_not_found_or_io` reports
    it. As the Rust crate's ``path_error``.
    """
    through_a_file = isinstance(error, (NotADirectoryError, FileNotFoundError))
    if through_a_file and target is not None:
        try:
            led_to = os.stat(_os_path(os.path.join(*target)))
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            led_to = None
        if led_to is not None and not stat.S_ISDIR(led_to.st_mode):
            return NotADirectory(path, _kind_of(led_to))
    return _not_found_or_io(path, error)


def _encodable(shown: str) -> None:
    """Refuse a path that the file system cannot be asked about, in one wording.

    A ``str`` holding a lone surrogate, which no name of POSIX can hold, is
    refused naming the path given (``EINVAL``, "the path cannot be encoded
    as the file system stores names"), as :func:`~junk_cleaner.classify`
    refuses it, never in a codec's words naming a part of it (the second
    review of 0.4.0). Windows encodes every ``str`` (PEP 529).

    Raises:
        JunkCleanerIOError: The path cannot be encoded.
    """
    try:
        os.fsencode(shown)
    except UnicodeEncodeError as error:  # pragma: not windows
        raise JunkCleanerIOError(errno.EINVAL, UNENCODABLE, shown) from error


def _goes_through(path: str) -> bool:
    r"""Whether ``path`` goes through its last name: it ends in a separator, or in ``/.``.

    After which POSIX resolves a link in the last name to what it leads to.
    The separators are the platform's (``/``, and on Windows ``\`` too). As
    the Rust crate's ``goes_through``.
    """
    separators = (os.sep, os.altsep or os.sep)
    return path.endswith(separators) or (path.endswith(".") and path[-2:-1] in separators)


def _is_link(path: str) -> bool:
    """Whether ``path`` names a symbolic link (or on Windows any name surrogate), unfollowed."""
    try:
        return _kind_of(os.lstat(_os_path(path))) is FileKind.SYMLINK
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return False


def _resolve_target(path: str, *, through_links: bool = False) -> tuple[str, str] | str:
    r"""Resolve the path given into the parent and name of the directory to work on.

    The directory to remove, or to clean: its parent and its name, or, for
    the root of a file system, which has no parent (``/``; on Windows a
    drive's root, ``E:\``, a share's, ``\\server\share\``, or a
    volume's), its canonical path alone. As the Rust crate's
    ``resolve_target``.

    On Windows the path is first named as Win32 names it (see
    :func:`_as_win32_names`). A path that ends in ``.``, ``..`` or a root
    names a directory only through another one, so it is made canonical
    first. Before that, the kernel is asked (following links) whether the
    path names a directory at all: ``file/..`` does not, and the answer of
    ``realpath`` alone differs between Python versions (3.11 and 3.12 drop
    the ``..`` by text, 3.13 and later refuse it), so asking first makes
    every version and platform say "not found".

    The last name is not followed if it is a symbolic link (a link is not a
    directory). A path that ends in a separator, or in ``/.``, after a link
    (``link/``, ``link/.``) names the link itself for a removal, exactly as
    without the separator, which the removal then refuses as a link (the
    owner's decision of 2nd December 2026, fail safe: as POSIX resolves it,
    the removal would take the directory that the link leads to and leave
    the link dangling, where 0.3.1 refused it); with ``through_links`` (a
    cleaning, which removes no folder), it names, as POSIX resolves it, the
    directory that the link leads to, which is then made canonical like the
    paths above, and judged by its own name, path and identity as any
    target, the link staying (a minor finding of the hostile review of
    0.4.0). Whether the path goes through its last name is read from the path
    as given, before Win32 names it (which makes ``link`` of ``link\.``). As
    the Rust crate's ``Trailing``.
    """
    if not path:
        raise PathNotFoundError(path)
    # Read from the path as given: Win32 makes "link" of "link\.", which goes
    # through all the same, as it does on POSIX (as the Rust crate's).
    through = through_links and _goes_through(path)
    if sys.platform == "win32":  # pragma: windows only
        # Every name of the path as Win32 takes it (see _as_win32_names).
        try:
            path = _as_win32_names(path, full_path_name)
        except OSError as error:
            raise _not_found_or_io(path, error) from error
    target = _split(path)
    if target is not None and not (through and _is_link(os.path.join(*target))):
        return target
    try:
        status = os.stat(_os_path(path))
    except (OSError, ValueError) as error:
        raise _path_error(path, error, target) from error
    if not stat.S_ISDIR(status.st_mode):
        raise NotADirectory(path, _kind_of(status))
    try:
        canonical = _canonical(path)
    except (OSError, ValueError) as error:
        raise _not_found_or_io(path, error) from error
    target = _split(canonical)
    return canonical if target is None else target


#: ``F_GETPATH`` of macOS ``<sys/fcntl.h>``: the command that reads the path
#: of an open descriptor back, as the volume stores its names; and the size of
#: the buffer it fills (``MAXPATHLEN``).
_F_GETPATH: Final = 50
_MAXPATHLEN: Final = 1024
#: Why ``F_GETPATH`` gives no path for a directory that lies deeper than its
#: buffer can hold: macOS answers ENOSPC ("No space left on device"), which
#: would read as a full disk (finding of the hostile review of 0.4.0), so the
#: error is ENAMETOOLONG, with these words.
_TOO_LONG: Final = (
    "its path is longer than macOS can report "
    "(MAXPATHLEN: 1,024 bytes, the terminating NUL included)"
)


def _canonical(directory: str, platform: str = sys.platform) -> str:
    """The canonical path of an existing directory, as the Rust crate's ``fs::canonicalize``.

    Links are resolved and ``.`` and ``..`` removed. On macOS the C library's
    ``realpath``, which the Rust crate calls, also gives every name as the
    volume stores it: ``.Trashes`` for ``.trashes``, and, on a
    case-insensitive volume, for a spelling with the long s (U+017F) in
    place of an s, which such a volume folds into an s. Python's
    :func:`os.path.realpath` keeps the spelling given, so on macOS the path
    is read back from an open descriptor (``F_GETPATH``, see
    :func:`_canonical_darwin`), which gives the same answer as the C library
    for a directory; elsewhere the two agree (glibc keeps the spelling
    given, and Windows gives the stored names to both).

    Raises:
        OSError: The directory cannot be reached or opened; on macOS,
            ENAMETOOLONG for one whose path is longer than ``MAXPATHLEN``
            (see :func:`_f_getpath`), where the C library's ``realpath``,
            and so the Rust crate, fails too (with ERANGE, "Result too
            large", for a path reached from a current folder that lies that
            deep).
        ValueError: The path holds a NUL character.
    """
    if platform == "darwin":
        return _canonical_darwin(directory)  # pragma: macos only
    return os.path.realpath(directory, strict=True)


def _canonical_darwin(directory: str) -> str:  # pragma: macos only
    """The canonical path of an existing directory on macOS, read back by ``F_GETPATH``.

    O_EVTONLY opens for event notification only, which needs no permission
    to read the directory, only to search the path, as ``realpath`` needs.
    """
    # The test of sys.platform is one that mypy follows: checking as
    # Windows, it leaves the block unchecked (O_DIRECTORY does not exist
    # there), and the raise below, which is never reached, is all it sees.
    if sys.platform != "win32":
        flags = getattr(os, "O_EVTONLY", os.O_RDONLY) | os.O_DIRECTORY
        descriptor = _opened(directory, flags)
        try:
            read_back = _f_getpath(descriptor)
        finally:
            os.close(descriptor)
        try:
            resolved = os.path.realpath(directory, strict=True)
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            # No current folder to resolve a relative path from: the path
            # read back stands.
            return read_back
        return _as_realpath_names(read_back, resolved)
    raise OSError(errno.ENOSYS, "F_GETPATH is macOS's")  # pragma: no cover


def _as_realpath_names(read_back: str, resolved: str) -> str:
    """The path that ``F_GETPATH`` read back, ``read_back``, as the C library's realpath has it.

    ``F_GETPATH`` gives a folder of the data volume of macOS by the path
    through which the system's firmlinks show it (``/Users`` for
    ``/System/Volumes/Data/Users``, and ``/`` for the data volume's root),
    where ``realpath``, and so the Rust crate, keeps the data volume's own
    path: ``resolved``, the path resolved by text and links alone
    (:func:`os.path.realpath`, in any case), says which, so that the two
    libraries agree (the second review of 0.4.0:
    ``/System/Volumes/Data/Users/..`` was refused as ``/`` here, and as the
    data volume by the Rust crate). Pure, so that it is tested on every
    platform.
    """
    data = DATA_VOLUME.lower()
    under = resolved.lower()
    on_data = under == data or under.startswith(data + "/")
    shown_so = read_back.lower() == data or read_back.lower().startswith(data + "/")
    if not on_data or shown_so:
        return read_back
    return DATA_VOLUME if read_back == "/" else DATA_VOLUME + read_back


def _getpath_or_none(descriptor: int) -> str | None:  # pragma: macos only
    """The path of the open ``descriptor`` by ``F_GETPATH``, or None where it cannot be read."""
    try:
        return _f_getpath(descriptor)
    except OSError as caught:
        _reraise_foreign(caught)
        return None


def _f_getpath(descriptor: int) -> str:  # pragma: macos only
    """The path of the open ``descriptor``, as the volume stores its names (macOS ``F_GETPATH``).

    Raises:
        OSError: The path cannot be read back: ENAMETOOLONG, in words of
            its own (:data:`_TOO_LONG`), for a directory whose path does not
            fit in ``MAXPATHLEN`` bytes, which macOS reports as ENOSPC; any
            other failure as the system reports it.
    """
    # The test of sys.platform is one that mypy follows: checking as
    # Windows, it leaves the call unchecked (fcntl does not exist there),
    # and the raise below, which is never reached, is all it sees.
    if sys.platform != "win32":
        # Imported here: fcntl does not exist on Windows.
        import fcntl  # noqa: PLC0415

        try:
            stored = fcntl.fcntl(descriptor, _F_GETPATH, bytes(_MAXPATHLEN))
        except OSError as error:
            if error.errno != errno.ENOSPC:
                raise
            # The kernel's way of saying that the path does not fit in the
            # buffer, never that a disk is full: said as what it is, without
            # the ENOSPC behind it, which would mislead in a traceback.
            raise OSError(errno.ENAMETOOLONG, _TOO_LONG) from None
        return os.fsdecode(stored.split(b"\0", 1)[0])
    # Never run anywhere: macOS alone calls this, and this is the only line
    # that mypy, checking as Windows, sees.
    raise OSError(errno.ENOSYS, "F_GETPATH is macOS's")  # pragma: no cover


def _without_verbatim(path: str) -> str:
    r"""A Windows path read back from the system, without its verbatim prefix.

    ``\\?\C:\x`` is ``C:\x`` and ``\\?\UNC\server\share\x`` is
    ``\\server\share\x``, so that the drive or the share is told apart from
    the names. Only the prefix goes: the names are compared as they are.
    Any other path (every POSIX path, which begins with ``/``) is left as it
    is.
    """
    for prefix in _EXACT_PREFIXES:
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            return "\\\\" + rest[4:] if rest[:4].upper() == "UNC\\" else rest
    return path


def _enclosing_unsafe(location: str) -> Rule | None:
    """The rule of the first unsafe directory in ``location``, if any.

    ``location`` is where the parent of the target lies, as
    :func:`_parent_location` establishes it: every directory above the
    target, links resolved, as the system names them now. Each name is
    judged as a folder met inside a tree is (:func:`_unsafe_directory_rule`:
    an exact rule, else an unsafe name in any ASCII case, else an unsafe
    directory pattern).
    """
    _drive, rest = os.path.splitdrive(_without_verbatim(location))
    for component in _parts(rest):
        if component in ("", ".", ".."):
            continue  # Not a name: a root, the current or the parent directory.
        rule = _unsafe_directory_rule(os.fsencode(component))
        if rule is not None:
            return rule
    return None


def _parent_location(
    backend: Backend[D], parent_path: str, parent: D, parent_meta: Meta, shown: str
) -> str:
    """Where the parent that was opened lies now: the path on which "inside unsafe" is decided.

    The path is read back from the open parent itself (see
    :meth:`~junk_cleaner._backend.Backend.path_of`), so that it names the
    very directory the walk will work in, whatever the path given leads to
    now (finding RA5: a junction toggled between two resolutions of the path
    let a removal run inside ``$RECYCLE.BIN``; a path too long for the
    canonicalisation, or one through a short 8.3 name, let the refusal fall
    back on the path as typed, and fail open). For a backend that does not
    pin its folders, that path must name the very directory opened (its
    status, by that path, must have the parent's identity), since the walk
    looks at the parent there before every deletion (see :class:`_Place`).
    Where the system cannot say (the path backend; Linux without
    ``/proc``; ``F_GETPATH`` failing), or that path does not name the
    parent, the canonical path of the parent, in its form without a length
    limit, serves, once the status it names (read after the parent was
    opened) has the parent's identity; a backend that reports no identity
    cannot compare, and the canonical path serves as it is. The Rust crate's
    ``located`` decides the same way at the same points (finding WALK-7 of
    the final review).

    What remains, where the identity is compared: a parent swapped away and
    back between its opening and that status, which leaves the identity
    unchanged.

    Raises:
        JunkCleanerIOError: Neither can be had (never falling back on the
            path given), or the canonical path names another directory. On
            macOS a parent whose path is longer than ``MAXPATHLEN`` (1,024
            bytes, the terminating NUL included) can be had neither way,
            and is refused so, the cause saying why (ENAMETOOLONG, in words
            of its own: see :func:`_f_getpath`), as the Rust crate refuses
            it.
    """
    located = backend.path_of(parent)
    if located is not None and (
        backend.pins_folders() or _names_parent(backend, located, parent_meta)
    ):
        return located
    try:
        canonical = _canonical(_os_path(parent_path))
        named = backend.stat_path(canonical)
    except (OSError, ValueError) as error:
        raise _unlocated(shown, error) from error
    if _differ(named.device, parent_meta.device) or _differ(named.inode, parent_meta.inode):
        raise JunkCleanerIOError(None, _MOVED, shown)
    return canonical


def _unlocated(
    shown: str, error: OSError | ValueError, platform: str = sys.platform
) -> JunkCleanerIOError:
    """The refusal of the target ``shown`` whose parent could not be located, ``error`` saying why.

    On macOS (``platform``) a parent too deep for the system to report its
    path (``ENAMETOOLONG``, which :func:`_f_getpath` gives for it) is said
    so, with ``errno`` ``ENAMETOOLONG`` and the words of :data:`_TOO_LONG`,
    as the Rust crate says it (the second review of 0.4.0: a target named
    relative to such a folder was refused in the words of
    :data:`_UNLOCATED`, its cause the only trace); any other failure, and
    any failure elsewhere, in the words of :data:`_UNLOCATED`. Pure, so that
    it is tested on every platform.
    """
    _reraise_foreign(error)
    too_long = isinstance(error, OSError) and error.errno == errno.ENAMETOOLONG
    if too_long and platform == "darwin":
        return JunkCleanerIOError(errno.ENAMETOOLONG, _TOO_LONG, shown)
    return JunkCleanerIOError(None, _UNLOCATED, shown)


def _names_parent(backend: Backend[D], path: str, parent_meta: Meta) -> bool:
    """Whether ``path`` names the parent of the target, whose status is ``parent_meta``."""
    try:
        named = backend.stat_path(path)
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return False
    return (
        named.kind is FileKind.DIRECTORY
        and not _differ(named.device, parent_meta.device)
        and not _differ(named.inode, parent_meta.inode)
    )


@dataclass(frozen=True, slots=True)
class _Place:
    """Where the parent of the target lies: the path at which it was located, and its identity.

    For a backend that does not pin its folders, the walk looks at the
    parent there before every deletion, relisting and removal, with the rest
    of the chain (see :meth:`_Walk._require_in_place`): the parent, or any
    folder above it, moved during the removal (into a Trash, say) makes that
    path name another directory, or none, and the removal stops before it
    empties anything where the tree then lies (findings WALK-5 and TP9 of
    the final review: the parent was never looked at). As the Rust crate's
    ``Place``.
    """

    path: str
    """The path at which the parent was located (see :func:`_parent_location`)."""
    device: int | None
    """The parent's device, read from its own handle."""
    inode: int | None
    """The parent's identity on that device, read from its own handle."""
    shown: str
    """The parent as the errors show it: the path given for it."""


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


def _group(name: str, host: Platform | None) -> _Group:
    """The group of the entry ``name``, by what its name is (as a file or as a directory).

    Judged for ``host``, the platform the removal is made for: off macOS a
    ``.DS_Store`` is plain junk, and so an ordinary entry; a name that the
    companion pattern ``._*`` matches is a companion everywhere (off macOS it
    is read before it is kept: the owner's decision 14), whatever its verdict
    (:func:`~junk_cleaner._is_junk._companion_rule`): the second hostile
    review of 0.4.0 found ``._x.tmp``, which its own unsafe rule (``.tmp``)
    classifies, grouped as an ordinary entry by its verdict, and so judged
    and removed before the ``x.tmp`` it accompanies. As the Rust crate's
    ``group``.
    """
    encoded = os.fsencode(name)
    if _classify_directory_bytes(encoded, host).verdict is Verdict.DESCRIBER:
        return _Group.DESCRIBER
    # A describer or a companion by its classification (.DS_Store on macOS;
    # ._x), and then a companion by its name alone, whatever its own rules
    # say of it (._x.tmp).
    verdict = _classify_bytes(encoded, host).verdict
    if verdict is Verdict.DESCRIBER:
        return _Group.DESCRIBER
    if verdict is Verdict.COMPANION or _companion_rule(encoded) is not None:
        return _Group.COMPANION
    return _Group.ORDINARY


class _Settled(enum.Enum):
    """How the look at what a companion accompanies settles it, just before its unlink.

    In the removal (see :meth:`_Walk._accompanied`). As the Rust crate's
    ``Settled``.
    """

    BY_NAME = enum.auto()
    """It goes by its name alone, what it accompanies gone or junk; its deletion is not bound."""
    BY_CONTENT = enum.auto()
    """It goes by its content, read off macOS; its deletion is bound to it as it was read."""
    KEPT = enum.auto()
    """It stays, and the removal stops: what it accompanies stays, or is on the list."""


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
    held: bool = True
    """Whether ``directory`` is open, held by this frame: it is given up just before the
    directory's removal, and held again if the directory is opened anew to be listed; and
    it is given up in the instruction before the directory is closed, whoever closes it,
    so that it is never closed twice (see "Interrupts" in the module docs)."""
    names: set[str] | None = None
    """The names the directory stores, listed once, the first time a companion of it needs
    them (see :meth:`_Walk._stored`), and forgotten whenever the directory is listed again
    (finding Q1 of the hostile review of 0.4.0: each companion listed its folder again)."""


def _close_frames(close: Callable[[D], None], frames: Iterable[_Frame[D]]) -> None:
    """Close the directory of every frame of ``frames`` that still holds one.

    Each frame gives its directory up in the instruction before ``close``
    closes it, and ``close`` is the backend's own, a function of C
    (``os.close``, ``CloseHandle``), so that nothing between the two is an
    instant at which CPython delivers an interrupt: whatever interrupts
    this, every frame either still holds its directory, open, or has given
    it up, closed. Called again after an interrupt, it closes what is still
    held, and nothing twice; the clean-up of a walk calls it until it ends
    (see "Interrupts" in the module docs).
    """
    for frame in frames:
        if frame.held:
            frame.held = False
            close(frame.directory)


def _is_not_empty(error: OSError) -> bool:
    """Whether an error of rmdir means the directory was not empty."""
    return error.errno in (errno.ENOTEMPTY, errno.EEXIST)


def _blocked(path: str, reason: str, code: int = errno.EACCES) -> JunkCleanerIOError:
    """The error for an entry whose removal is predicted to be refused.

    ``errno.EACCES`` for a refusal of the system's rules (flags, access
    control lists), ``errno.EBUSY`` for one caused by another program that
    holds the entry open.
    """
    return JunkCleanerIOError(code, reason, path)


def _opening_error(path: str, error: OSError | ValueError) -> JunkCleanerIOError:
    """The error for a directory (shown as ``path``) that could not be opened.

    A backend that pins its folders opens each without sharing its
    deletion, so another program that holds the folder with the right to
    delete it, or without sharing its reading, makes the open fail
    (:class:`~junk_cleaner._backend.HeldOpenError`, a refusal): the refusal
    that another program's handle causes, with its own reason, as the check
    predicts it for an entry, in either phase. Anything else is reported as
    it came: a busy device of POSIX (``EBUSY``, which a FUSE file system may
    return) is no program's handle. As the Rust crate's ``opening_error``.
    """
    if isinstance(error, RefusalError):
        return _blocked(path, error.reason, error.number)
    return _io_error(path, error)


def _deletion_denied(
    backend: Backend[D], shown: str, directory: D, name: str, *, bound: bool = False
) -> None:
    """Raise the predicted refusal if the system says ``name`` may not be deleted.

    ``bound``: the deletion is bound to the file as it was judged, by its
    age or its content (``unlink_aged``), and so is predicted as it will be
    made (:meth:`~junk_cleaner._backend.Backend.check_deletable_bound`).

    Each refusal says why: the refusal that the backend says why it
    foresees (:class:`~junk_cleaner._backend.RefusalError`, Windows), in its
    own words and with its own ``errno``; an entry that another program is
    deleting (its folder cannot go while it stays); or a plain denial of
    access (the access control lists of macOS). Only a refusal counts: a
    system that cannot answer the question is not taken to refuse. As the
    Rust crate's ``deletion_denied``.
    """
    try:
        if bound:
            backend.check_deletable_bound(directory, name)
        else:
            backend.check_deletable(directory, name)
    except RefusalError as error:
        raise _blocked(shown, error.reason, error.number) from error
    except BeingDeletedError as error:
        raise _blocked(shown, BEING_DELETED, errno.EBUSY) from error
    except PermissionError as error:
        raise _blocked(shown, _DENIED) from error
    except OSError as caught:
        _reraise_foreign(caught)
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
    place: _Place
    """Where the parent of the target lies, looked at with the rest of the chain
    by a backend that does not pin its folders (see :class:`_Place`)."""
    euid: int | None = field(default=None)
    """The effective user of the process, for the sticky rule."""
    judge: _Judge = field(default_factory=_Judge.here)
    """How the removal judges names: its unsafe option, and the platform it judges for.

    By default, nothing unsafe allowed, on the platform the package runs on.
    """
    pending: _Pending = field(default=_NO_PENDING)
    """The files that Windows renames or deletes at its next start, which are never junk
    (see :mod:`junk_cleaner._pending`); empty elsewhere."""
    cleaning: bool = False
    """Whether this walk is a cleaning's, which removes no folder, and so reports a folder
    that left its place in words of its own (:data:`~junk_cleaner._backend.MOVED_CLEANING`)."""
    protected: Protected = field(default_factory=Protected)
    """The folders of the operating system and of installed software, none of which the walk
    enters (see :mod:`junk_cleaner._system_folders`); none by default."""
    at: str = ""
    """Where the target lies (its parent's path joined with its name, or a root): a folder met
    in the walk lies at this joined with its path relative to the target, by which a share that
    a FUSE client shows is told (see :meth:`~junk_cleaner._system_folders.Protected.entered`);
    nowhere known by default."""

    @property
    def _moved(self) -> str:
        """The words with which this walk reports a folder that has left its place.

        "it was moved or replaced while it was being removed" for a removal,
        "while it was being cleaned" for a cleaning, which removes no folder.
        As the Rust crate's ``moved_words``.
        """
        return MOVED_CLEANING if self.cleaning else MOVED

    def _shown(self, relative: str) -> str:
        """The path to show for an entry of the tree."""
        return os.path.join(self.display, relative) if relative else self.display

    def _stored(self, frame: _Frame[D], name: str) -> bool:
        """Whether the directory of ``frame`` stores an entry named exactly ``name``.

        From its names, listed through the backend the first time a
        companion of it asks, and kept for every other (see
        :attr:`_Frame.names`). A case-insensitive volume finds ``photo.JPG``
        when asked for ``photo.jpg``, and the rules compare names exactly,
        so a verdict must rest on the name the folder stores, never on the
        spelling that found it. Raises the :class:`OSError` of a listing
        that fails, which is asked again the next time. As the Rust crate's
        ``Walk::stored``.
        """
        if frame.names is None:
            frame.names = set(self.backend.list(frame.directory))
        return name in frame.names

    def _unchanged(self, frame: _Frame[D], name: str, meta: Meta, *, bound: bool) -> bool:
        """Take the status of the regular file ``name`` again, immediately before its unlink.

        Compared with ``meta``, the status it was judged by (finding U1 of the
        hostile review of 0.4.0; see the module docs): what holds the name
        must be a regular file of the same identity, and, where its judgement
        rested on its times (``bound``: its age, or its content), with the
        same modification time and the same newest time, and an identity
        known both then and now (one unknown cannot show that the file is
        the one judged, so the file is kept: it fails closed). True if so;
        False if nothing holds the name any more (it is gone, and nothing is
        deleted); an :class:`OSError` otherwise, the file kept
        (:data:`~junk_cleaner._backend.MOVED` for another object,
        :data:`~junk_cleaner._backend.CHANGED` for a time that changed,
        :data:`~junk_cleaner._backend.UNIDENTIFIED` for an identity unknown,
        or the failure to look). A file judged by its name alone needs no
        identity, and is deleted without one, as before: what holds its name
        is judged by that name too. Asked only where the backend does not pin
        its folders, whose deletions it binds to the object itself. As the
        Rust crate's ``Walk::unchanged``.
        """
        try:
            now = self.backend.stat_at(frame.directory, name)
        except FileNotFoundError:
            return False
        if (
            now.kind is not FileKind.REGULAR_FILE
            or _differ(now.device, meta.device)
            or _differ(now.inode, meta.inode)
        ):
            raise OSError(None, MOVED, name)
        if bound:
            # A time that differs says what happened, so it is told first.
            if now.modified != meta.modified or now.newest != meta.newest:
                raise OSError(None, CHANGED, name)
            # Without an identity, then or now, nothing shows that the file
            # is the one judged: it stays.
            if None in (meta.device, meta.inode, now.device, now.inode):
                raise OSError(None, UNIDENTIFIED, name)
        return True

    def _list_ordered(self, directory: D, phase: _Phase, *, junk: bool) -> list[str]:
        """List a directory in the order of ``phase``.

        Bytewise by name; for the removal of a directory that is not junk as a
        whole, in the three groups of the module docs (bytewise within each).
        """
        names = sorted(self.backend.list(directory), key=os.fsencode)
        if phase is _Phase.REMOVE and not junk:
            # A stable sort keeps the bytewise order within each group.
            names.sort(key=lambda name: _group(name, self.judge.host))
        return names

    def _in_place(self, container: D, frame: _Frame[D]) -> bool:
        """Whether the directory of ``frame`` still holds its name in ``container``.

        What holds the name must be a directory with the identity that the
        frame's own handle reported when it was opened (finding RA2: a
        directory moved out of the tree, and another put in its place, must
        never be listed again, emptied or removed where it now lies).
        Returns False if nothing holds the name any more; raises if anything
        else holds it. A backend that reports no identity compares only the
        kind.
        """
        try:
            now = self.backend.stat_at(container, frame.name)
        except FileNotFoundError:
            return False
        except OSError as error:
            raise _io_error(self._shown(frame.relative), error) from error
        if (
            now.kind is not FileKind.DIRECTORY
            or _differ(now.device, frame.meta.device)
            or _differ(now.inode, frame.meta.inode)
        ):
            raise JunkCleanerIOError(None, self._moved, self._shown(frame.relative))
        return True

    def _parent_in_place(self) -> None:
        """Raise unless the parent of the target still lies where it was located.

        What :attr:`_Place.path` names now must be a directory with the
        parent's identity, or the removal stops, naming the parent ("it was
        moved or replaced while it was being removed"); a failure to look is
        reported for the parent. One look by path, which follows every folder
        above the parent. As the Rust crate's ``parent_in_place``.
        """
        place = self.place
        try:
            now = self.backend.stat_path(place.path)
        except (FileNotFoundError, NotADirectoryError) as error:
            raise JunkCleanerIOError(None, self._moved, place.shown) from error
        except OSError as error:
            raise _io_error(place.shown, error) from error
        if (
            now.kind is not FileKind.DIRECTORY
            or _differ(now.device, place.device)
            or _differ(now.inode, place.inode)
        ):
            raise JunkCleanerIOError(None, self._moved, place.shown)

    def _require_in_place(self, parent: D, frames: Sequence[_Frame[D]]) -> None:
        """Raise unless every directory of ``frames`` still holds its name in the one above it.

        ``frames`` runs from the target down; the parent of the target holds
        the first. Asked, unless the backend pins its folders (see the module
        docs), before anything more is done inside the last of them: just
        before each entry is deleted, before it is listed again, before its
        describers go, and (for the folders above it) before it is removed.
        A directory gone from its place has left the tree as far as this
        removal knows, and whatever lies below it is no longer the removal's
        to touch: so the whole chain is asked, not the last directory alone
        (a folder moved out before the walk entered one of its subfolders
        would otherwise have the subfolder emptied where it now lies). One
        look by name per level: the price of the guarantee where nothing
        pins the folders, since any level may have been moved on its own,
        and only a look in the directory above it can tell. The parent of the
        target is looked at first, by the path at which it was located (see
        :meth:`_parent_in_place`).
        """
        self._parent_in_place()
        container = parent
        for frame in frames:
            if not self._in_place(container, frame):
                raise JunkCleanerIOError(None, self._moved, self._shown(frame.relative))
            container = frame.directory

    def _visit(
        self,
        frame: _Frame[D],
        confirm: Callable[[], None],
        name: str,
        phase: _Phase,
        counts: _Counts,
    ) -> _Frame[D] | None:
        """Deal with one entry; return the frame of a subdirectory to enter.

        ``confirm`` looks at the chain of directories that holds the entry
        (see :meth:`_require_in_place`); it is asked just before a file is
        deleted, where the backend does not pin its folders.
        """
        relative = os.path.join(frame.relative, name)
        shown = self._shown(relative)
        try:
            meta = self.backend.stat_at(frame.directory, name)
        except BeingDeletedError as error:
            # Marked for deletion by another program, which still holds it
            # (Windows): its name stays, so its folder cannot be removed until
            # that program closes it, which the check foresees (finding TP2 of
            # the final review). In the removal it has gone as far as this
            # removal is concerned.
            if phase is _Phase.CHECK:
                raise _blocked(shown, BEING_DELETED, errno.EBUSY) from error
            return None
        except FileNotFoundError:
            return None  # Gone since it was listed.
        except OSError as error:
            raise _io_error(shown, error) from error
        if meta.kind is FileKind.REGULAR_FILE:
            self._visit_file(frame, confirm, name, meta, shown, phase, counts)
            return None
        if meta.kind is FileKind.DIRECTORY:
            return self._visit_directory(frame, name, meta, relative, phase)
        # Links, pipes, sockets, devices: never junk, even inside a junk
        # directory, where they have no business being.
        raise ContainsNonJunkError(shown, NonJunkReason.NOT_REGULAR, kind=meta.kind)

    def _visit_file(  # noqa: PLR0913, PLR0917 - the state of one step of the walk
        self,
        frame: _Frame[D],
        confirm: Callable[[], None],
        name: str,
        meta: Meta,
        shown: str,
        phase: _Phase,
        counts: _Counts,
    ) -> None:
        """Count or remove a regular file that is junk; refuse one that is not."""
        # A file on the list of reboot operations of Windows is never junk,
        # whatever its name or age, in a junk folder too (the owner's decision
        # 15, as amended), in each phase: its verdict is that, before any its
        # name would give (as classify's), so that a listed file is refused
        # for that reason whatever its name.
        if self._held_for_restart(frame, name, meta):
            raise ContainsNonJunkError(shown, NonJunkReason.PENDING_REBOOT)
        # The file's age, from the status just read through its folder: a
        # rule that judges by age (.tmp) is judged by it here, in each phase,
        # as the name is.
        age = self.judge.age_from(meta.modified, meta.newest)
        # Every directory from the parent of the target down must still be
        # where the removal found it before anything of the file is read or
        # deleted, unless the backend pins its folders (see the module docs).
        if phase is _Phase.REMOVE and not self.backend.pins_folders():
            confirm()
        read = self._judge_file(frame, name, meta, shown, phase, age)
        # Where the verdict rested on the file's age or on its content (a
        # companion read off macOS just now), its deletion is bound to the
        # file as it was judged (unlink_aged), and predicted so. A companion
        # released by its name alone (what it accompanies gone, or junk) is
        # judged as any name is, and its deletion, as theirs, is not bound to
        # its times: the second hostile review of 0.4.0 found every companion
        # off macOS bound, so that where no identity could be had the removal
        # refused an orphan that the cleaning deleted. The check reads no
        # companion, and so predicts none bound.
        encoded = os.fsencode(name)
        bound = not frame.junk and (_junk_by_age(encoded, self.judge, age) or read)
        if phase is _Phase.CHECK:
            # Predict the refusals that flags, sticky directories, access
            # control lists and programs holding the file open cause.
            reason = _removal_blocker(frame.meta, meta, self.euid)
            if reason is not None:
                raise _blocked(shown, reason)
            _deletion_denied(self.backend, shown, frame.directory, name, bound=bound)
            counts.files += 1
            return
        # The file must be the one just judged (the backend compares it with
        # ``meta`` where it can), and, where the verdict rested on its age or
        # on its content (``bound``), one that has not changed since (its
        # newest time is another: it stays); on any other backend its status
        # is taken again, immediately before the unlink, and compared
        # (finding U1; see the module docs).
        try:
            if self._unlinked(frame, name, meta, bound=bound):
                counts.files += 1
        except OSError as error:
            raise _io_error(shown, error) from error

    def _judge_file(  # noqa: PLR0913, PLR0917 - the state of one step of the walk
        self,
        frame: _Frame[D],
        name: str,
        meta: Meta,
        shown: str,
        phase: _Phase,
        age: int | None,
    ) -> bool:
        """Refuse the regular file ``name`` of ``frame`` unless it is junk; say if it was read.

        Inside a junk directory every file is junk; elsewhere the name
        decides (an overridable one too, with the unsafe option; one old
        enough, where a rule judges by age, ``age``), and companions and
        describers count as junk (see the module docstring), a companion
        being looked at once more in the removal just before it is unlinked.
        True only for a companion that its content released, read just now
        (whose deletion is then bound to it). As the Rust crate's part of
        ``visit_file``.
        """
        if frame.junk:
            # But for the companion of a file or a folder on the list of
            # reboot operations, which stays with it (finding L1, inside a
            # junk folder too: the second hostile review of 0.4.0), looked for
            # in the removal just before the companion's unlink, as every
            # companion outside junk is; the check, as there, counts it as
            # junk, and refuses the listed file itself.
            if phase is _Phase.REMOVE:
                try:
                    rule = self._accompanies_listed(frame, name)
                except OSError as error:
                    raise _io_error(shown, error) from error
                if rule is not None:
                    raise ContainsNonJunkError(shown, NonJunkReason.ACCOMPANIES, rule=rule)
            return False
        verdict = _classify_aged(os.fsencode(name), self.judge, age)
        if (
            verdict.verdict is Verdict.COMPANION
            and phase is _Phase.REMOVE
            and verdict.rule is not None
        ):
            settled = self._accompanied(frame, name, verdict.rule, meta, shown)
            if settled is _Settled.KEPT:
                raise ContainsNonJunkError(shown, NonJunkReason.ACCOMPANIES, rule=verdict.rule)
            return settled is _Settled.BY_CONTENT
        # The one mapping of verdicts to reasons: an unsafe name is refused
        # with its rule, an unlisted one too, and one that a suspended unsafe
        # option would have let go says so.
        refusal = _refusal_for(verdict, os.fsencode(name), self.judge, age)
        if refusal is not None:
            raise ContainsNonJunkError(shown, refusal, rule=verdict.rule)
        return False

    def _unlinked(self, frame: _Frame[D], name: str, meta: Meta, *, bound: bool) -> bool:
        """Unlink the regular file ``name`` of ``frame``, judged junk as ``meta``.

        On a backend that does not pin its folders, its status is taken again
        first (see :meth:`_unchanged`); where the judgement rested on its
        times (``bound``), the backend binds the deletion to them
        (``unlink_aged``). True if the file was deleted; False if it was gone
        (removed by someone else meanwhile, or, on Windows, where the deletion
        takes effect only once every handle has closed, marked and still held
        by another program: not counted, since only a deletion that has taken
        effect is). Raises the :class:`OSError` of a look or a deletion that
        failed, the file kept. Shared by the removal and the cleaning.
        """
        if not self.backend.pins_folders() and not self._unchanged(frame, name, meta, bound=bound):
            return False
        try:
            if bound:
                self.backend.unlink_aged(frame.directory, name, meta, meta.newest)
            else:
                self.backend.unlink_at(frame.directory, name, meta)
        except FileNotFoundError:
            return False
        return True

    def _accompanied(
        self, frame: _Frame[D], name: str, rule: Rule, own: Meta, shown: str
    ) -> _Settled:
        """Say how what the companion ``name`` accompanies settles it (see :class:`_Settled`).

        Called just before the companion is unlinked: a file that is there and
        is not junk arrived after the check, and the companion, which holds
        its metadata, must stay. What is found is judged by the name the
        folder stores: on a case-insensitive volume the look may find another
        spelling (``THUMBS.DB`` for ``._Thumbs.db``), which the rules judge on
        its own, so a file found that the folder does not store under exactly
        that name keeps the companion (finding WALK-6 of the final review), as
        :func:`~junk_cleaner.is_junk_file` keeps it. Off macOS a ``._NAME``
        beside a file that stays goes all the same if it holds no resource
        fork with content (the owner's decision 14), read now through the
        backend (see :meth:`_fork_is_empty_at`); ``own`` is the companion's
        status, examined just before. As the Rust crate's ``accompanied``.
        """
        # A Companion verdict always has a target, so the empty default never
        # decides anything.
        target = _companion_target(rule, os.fsencode(name)) or b""
        accompanied = os.fsdecode(target)
        try:
            meta = self.backend.stat_at(frame.directory, accompanied)
        except FileNotFoundError:
            return _Settled.BY_NAME  # Gone: the companion accompanies nothing.
        except OSError as error:
            raise _io_error(shown, error) from error
        # A file on the list of reboot operations of Windows stays, and so
        # does its companion, whatever it holds: it is never read (finding L1
        # of the hostile review of 0.4.0); and so does a folder on the list,
        # which takes its contents with it at the restart (the second hostile
        # review of 0.4.0).
        if self._held_for_restart(frame, accompanied, meta):
            return _Settled.KEPT
        # The names of the folder, listed once for all its companions.
        try:
            stored = self._stored(frame, accompanied)
        except OSError as error:
            raise _io_error(shown, error) from error
        # A companion of a companion counts with the files that will go (as
        # its own rules and its age judge it: an old ._x.tmp is a companion
        # too); anything else must be disposable by its own name.
        age = self.judge.age_from(meta.modified, meta.newest)
        disposable = stored and (
            _disposable_by_name(target, meta.kind, age, self.judge)
            or (
                meta.kind is FileKind.REGULAR_FILE
                and _classify_aged(target, self.judge, age).verdict is Verdict.COMPANION
            )
        )
        if disposable:
            return _Settled.BY_NAME
        # Off macOS a ._NAME beside a file that stays goes only if it holds
        # no resource fork with content (decision 14), once its quiet period
        # has passed, read now, through a descriptor or handle opened
        # relative to its folder; the file read must be the one examined,
        # unchanged, or it is kept.
        if (
            _fork_checked(rule, self.judge.host)
            and _quiet(self.judge, own.newest)
            and self._fork_is_empty_at(frame, name, own)
        ):
            return _Settled.BY_CONTENT
        return _Settled.KEPT

    def _fork_is_empty_at(self, frame: _Frame[D], name: str, own: Meta) -> bool:
        """Whether the companion ``name`` of the directory of ``frame`` holds no resource fork.

        Read through the backend (see :meth:`_read_fork`); a reading that
        fails keeps the companion. As the Rust crate's
        ``Walk::fork_is_empty``.
        """
        try:
            return self._read_fork(frame, name, own)
        except OSError as caught:
            _reraise_foreign(caught)
            return False

    def _read_fork(self, frame: _Frame[D], name: str, own: Meta) -> bool:
        """As :meth:`_fork_is_empty_at`, raising the failure of a reading that failed.

        Read through the backend (see
        :func:`~junk_cleaner._is_junk._fork_is_empty`): what is read must be
        the file examined, whose status is ``own`` (its identity), unchanged
        since (its newest time), or nothing is certain and the companion is
        kept: False, as for a companion gone since. Any other failure (of
        the system, or a reading that another program's opportunistic lock
        held beyond the limits) is raised, so that the cleaning reports it.
        As the Rust crate's ``Walk::read_fork``.
        """
        changed = False

        def read(offset: int, length: int) -> tuple[bytes, int]:
            """Read through the folder, holding what is read to the file examined."""
            nonlocal changed
            excerpt = self.backend.read_at(frame.directory, name, offset, length)
            if (
                _differ(excerpt.device, own.device)
                or _differ(excerpt.inode, own.inode)
                or excerpt.newest != own.newest
            ):
                changed = True
                raise OSError(None, _MOVED, name)
            return excerpt.data, excerpt.size

        try:
            return _fork_is_empty(read)
        except FileNotFoundError:
            return False
        except OSError as caught:
            _reraise_foreign(caught)
            if changed:
                return False
            raise

    def _held_for_restart(self, frame: _Frame[D], name: str, meta: Meta) -> bool:
        """Whether the file or folder ``name`` of ``frame``, examined as ``meta``, is listed.

        The list of reboot operations of Windows (see
        :mod:`junk_cleaner._pending`): by its identity, or by its final path,
        the path at which its folder lies now, as the system reads it back
        from the folder's handle, joined with its name, or, by a backend that
        reads no path back (the path-based one), the canonical path of the
        path at which the walk found it (asked only where the list names
        anything); where neither identity nor path can be had, it is taken to
        be listed, and kept (it fails closed). As the Rust crate's
        ``held_for_restart``.
        """

        def final_path() -> str | None:
            """The path at which the file lies now: through its folder, or made canonical."""
            folder = self.backend.path_of(frame.directory)
            if folder is not None:
                return os.path.join(folder, name)
            try:
                return os.path.realpath(
                    self._shown(os.path.join(frame.relative, name)), strict=True
                )
            except (OSError, ValueError) as caught:
                _reraise_foreign(caught)
                return None

        return self.pending.holds((meta.device, meta.inode), final_path)

    def _accompanies_listed(self, frame: _Frame[D], name: str) -> Rule | None:
        """The companion rule of ``name`` if it accompanies a file or folder on the list.

        If its name makes it a companion
        (:func:`~junk_cleaner._is_junk._companion_rule`, whatever its verdict)
        of a file or a folder of ``frame`` that is there and is on the list of
        reboot operations of Windows, which keeps it, whatever it holds
        (finding L1): asked inside a junk folder, where every other file is
        junk (the second hostile review of 0.4.0 found the companion of a
        listed file deleted there, by the removal and by the cleaning). Where
        the list names nothing (off Windows, or while it cannot be read),
        nothing is looked at. Raises the :class:`OSError` of a look that
        fails; the caller keeps the companion. As the Rust crate's
        ``accompanies_listed``.
        """
        if not self.pending:
            return None
        rule = _companion_rule(os.fsencode(name))
        if rule is None:
            return None
        # A companion rule is only given to a name with a target, so the empty
        # default never decides anything.
        accompanied = os.fsdecode(_companion_target(rule, os.fsencode(name)) or b"")
        try:
            meta = self.backend.stat_at(frame.directory, accompanied)
        except FileNotFoundError:
            return None
        return rule if self._held_for_restart(frame, accompanied, meta) else None

    def _gate(self, parent: D, stack: list[_Frame[D]]) -> None:
        """List the deepest directory again before its next describer is removed.

        If only describers are left, the frame is marked gated, and that
        describer goes (the walk keeps its own order of the entries, so that a
        describer it could not remove, one that another program is deleting,
        never brings the walk back to it); if anything else arrived
        meanwhile, the entries are replaced by the fresh listing and the
        newcomers are dealt with first (a bounded number of times), the
        describers waiting for the next look. Unless the backend pins its
        folders, the directory, and every one above it, is looked at first,
        and must still be where the removal found it (finding RA2). As the
        Rust crate's ``gate``.
        """
        frame = stack[-1]
        shown = self._shown(frame.relative)
        if not self.backend.pins_folders():
            self._require_in_place(parent, stack)
        try:
            entries = self._list_ordered(frame.directory, _Phase.REMOVE, junk=False)
        except OSError as error:
            raise _io_error(shown, error) from error
        if all(_group(name, self.judge.host) is _Group.DESCRIBER for name in entries):
            frame.gated = True
            return
        if frame.relists >= MAX_RELISTS:
            raise JunkCleanerIOError(
                None, "entries kept arriving in it while it was being removed", shown
            )
        frame.relists += 1
        frame.entries = entries
        frame.next = 0
        frame.names = None

    def _visit_directory(
        self, frame: _Frame[D], name: str, meta: Meta, relative: str, phase: _Phase
    ) -> _Frame[D] | None:
        """Refuse or open a subdirectory, returning its frame (marked junk if it is)."""
        shown = self._shown(relative)
        # A folder on the list of reboot operations is never removed, empty or
        # not, junk or not (finding 5 of the second review of 0.4.0), as the
        # Rust crate's visit_directory.
        if self._held_for_restart(frame, name, meta):
            raise ContainsNonJunkError(shown, NonJunkReason.PENDING_REBOOT)
        # Inside a junk directory every subdirectory is junk too, whatever it
        # is called (the owner's decision of 2nd December 2026: a junk folder
        # goes whole). Elsewhere the one judgement of folder names decides: a
        # folder unsafe by any spelling of its name, or by a directory
        # pattern, is refused before the test for a recursive removal, so the
        # refusal names its rule with or without one; an unlisted directory is
        # entered only by a recursive removal.
        junk = frame.junk
        if not junk:
            verdict = _classify_directory_bytes(os.fsencode(name), self.judge.host)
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
            raise _opening_error(shown, error) from error
        # From the next instruction on, the directory is held: until its frame
        # is on the stack, nothing else would close it, so it is closed on
        # anything raised, an interrupt included (finding PC4).
        try:
            entered = _Frame(child, meta, name, relative, [], junk=junk)
            self._enter(frame.meta, entered, phase)
        except BaseException:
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
        refused rather than judged by a name that is no longer its own. A
        directory that carries named data streams (Windows) is refused, in
        either phase: they are no entries, and may hold what is not junk (the
        backend looks once more, through the handle that deletes it).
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
        # A folder of the operating system or of installed software, by its
        # identity, is never entered, and a tree that holds one is not removed
        # (decision S2; see junk_cleaner._system_folders).
        folder = self.protected.holding(opened.device, opened.inode)
        if folder is not None:
            raise JunkCleanerIOError(errno.EINVAL, folder_words(folder.shown), shown)
        # Nor is a folder of a share that a target may not be reached through,
        # as a FUSE client shows it (see junk_cleaner._system_folders).
        mounted = self.protected.entered(
            os.path.join(self.at, frame.relative) if frame.relative else self.at,
            (opened.device, opened.inode),
        )
        if mounted is not None:
            raise JunkCleanerIOError(errno.EINVAL, mounted, shown)
        frame.meta = opened
        try:
            # In either phase: streams added between the phases are met
            # here, before anything in the directory is removed.
            if self.backend.named_streams(frame.directory):
                raise ContainsNonJunkError(shown, NonJunkReason.NAMED_STREAMS)
            frame.entries = self._list_ordered(frame.directory, phase, junk=frame.junk)
            # Nor is the root of an installation of Windows, told by its
            # entries (see junk_cleaner._system_folders).
            installation = self.protected.installations and _holds_windows(
                self.backend, frame.directory, frame.entries
            )
            # A directory with entries to remove must let this process remove
            # them; an empty one needs only its parent to be writable.
            if not installation and phase is _Phase.CHECK and frame.entries:
                self.backend.check_writable(frame.directory)
        except OSError as error:
            raise _io_error(shown, error) from error
        if installation:
            at = os.path.join(self.at, frame.relative) if frame.relative else self.at
            raise JunkCleanerIOError(errno.EINVAL, installation_words(at), shown)

    def _give_up(self, frame: _Frame[D]) -> None:
        """Close the frame's own handle, just before its directory's removal.

        The frame gives the handle up in the instruction before the
        backend's ``close`` closes it, and nothing between the two is an
        instant at which CPython delivers an interrupt (see "Interrupts" in
        the module docs): an interrupt before them leaves the handle held,
        for the walk's clean-up (or, for the target, :func:`_walk_root`) to
        close; one after them finds nothing held, and nothing to close
        twice.
        """
        frame.held = False
        self.backend.close(frame.directory)

    def _reopen(self, container: D, frame: _Frame[D]) -> None:
        """Open the frame's directory again, by its name in ``container``, to list it anew.

        Its handle was given up for its removal, which was refused as not
        empty. What the name opens must be the directory walked: a directory
        with the identity of ``frame.meta``, its status when it was first
        opened. Anything else under the name, or nothing at all, means it
        left its place after its removal was refused, and the removal stops
        ("it was moved or replaced while it was being removed"): a handle
        opened on a newcomer would have its contents judged as the walked
        directory's. The handle opened is held by a ``try`` until the frame
        holds it (finding PC4). As the Rust crate's ``reopen``.
        """
        shown = self._shown(frame.relative)
        try:
            child = self.backend.open_dir_at(container, frame.name)
        except (FileNotFoundError, NotADirectoryError) as error:
            raise JunkCleanerIOError(None, _MOVED, shown) from error
        except OSError as error:
            raise _opening_error(shown, error) from error
        try:
            self._walked(child, frame.meta, shown)
            frame.directory = child
            frame.held = True
        except BaseException:
            self.backend.close(child)
            raise

    def _walked(self, child: D, meta: Meta, shown: str) -> None:
        """Raise unless the directory open as ``child`` has the identity of ``meta``.

        ``meta`` is the status of the directory walked, when it was first
        opened; anything else under its name has taken its place ("it was
        moved or replaced while it was being removed").
        """
        try:
            opened = self.backend.stat_dir(child)
        except OSError as error:
            raise _io_error(shown, error) from error
        if _differ(opened.device, meta.device) or _differ(opened.inode, meta.inode):
            raise JunkCleanerIOError(None, _MOVED, shown)

    def _finish(self, parent: D, stack: list[_Frame[D]], counts: _Counts) -> bool:
        """Remove the deepest directory, whose entries are all dealt with.

        Returns True if the directory was not empty and has been listed again
        (its frame then stays open), False when it is done with. Unless the
        backend pins its folders, the folders above it must still be where
        the removal found them, and what holds its own name must be the
        directory itself, before it is removed and before it is listed again
        (finding RA2); one whose name nothing holds any more is done with, as
        one that rmdir finds gone: someone else removed it, or took it away,
        and nothing more is done to it.

        Its own handle is given up just before its removal, on every
        backend: a backend that pins its folders holds each through a handle
        that shares no deletion, which its own deletion would meet. Should
        the removal be refused as not empty, the directory is opened again
        by name, and must be the very directory walked (see :meth:`_reopen`).
        """
        frame = stack[-1]
        container = stack[-2].directory if len(stack) > 1 else parent
        shown = self._shown(frame.relative)
        pins = self.backend.pins_folders()
        if not pins:
            self._require_in_place(parent, stack[:-1])
            if not self._in_place(container, frame):
                return False
        # The deletion opens the name afresh, and on a backend that pins its
        # folders it would otherwise meet this handle's sharing; it holds the
        # name to the identity of the directory walked, so a directory moved
        # away in this instant, and another put in its place, is never
        # deleted.
        self._give_up(frame)
        try:
            self.backend.rmdir_at(container, frame.name, frame.meta)
        except FileNotFoundError:
            return False  # Removed by someone else meanwhile.
        except NamedStreamsError as error:
            # Streams added since the check: the directory stays, with them.
            raise ContainsNonJunkError(
                shown, NonJunkReason.NAMED_STREAMS, entry_name=frame.name
            ) from error
        except OSError as error:
            if not (_is_not_empty(error) and frame.relists < MAX_RELISTS):
                raise _io_error(shown, error) from error
            # Not empty: something arrived after the listing. List again, if
            # the directory is still in its place, and let the loop deal with
            # the newcomers like any other entry.
            if not pins:
                self._require_in_place(parent, stack)
            self._reopen(container, frame)
            try:
                frame.entries = self._list_ordered(frame.directory, _Phase.REMOVE, junk=frame.junk)
            except OSError as relisting:
                raise _io_error(shown, relisting) from relisting
            frame.next = 0
            frame.relists += 1
            frame.names = None
            # Newcomers may include describers, which must wait for a fresh look
            # once the rest is dealt with.
            frame.gated = False
            return True
        counts.directories += 1
        return False

    def _step(self, stack: list[_Frame[D]], parent: D, phase: _Phase, counts: _Counts) -> None:
        """Deal with the next entry of the deepest open directory, entering a subdirectory.

        Before the first describer of a directory is removed, the directory is
        listed again instead (see the module docs), and the step ends there.
        ``parent`` holds the target, at the bottom of ``stack``.
        """
        frame = stack[-1]
        name = frame.entries[frame.next]
        describer = (
            phase is _Phase.REMOVE
            and not frame.junk
            and _group(name, self.judge.host) is _Group.DESCRIBER
        )
        if describer and not frame.gated:
            self._gate(parent, stack)
            return
        # The look holds for this describer alone: the next waits for a fresh
        # one, however long this one takes to go (a describer folder is
        # emptied entry by entry; finding WALK-2 of the final review).
        if describer:
            frame.gated = False
        frame.next += 1
        confirm = functools.partial(self._require_in_place, parent, stack)
        child = self._visit(frame, confirm, name, phase, counts)
        if child is not None:
            # The directory stays open beneath the subdirectory just entered;
            # from here on the stack holds the subdirectory's handle.
            stack.append(child)

    def _release(self, stack: list[_Frame[D]]) -> None:
        """Close the finished frame's directory, then take the frame off the stack.

        The root's directory, the bottom of the stack, is its caller's to
        close. The directory is closed while its frame is still on the
        stack, which the walk's own clean-up reads, and the frame gives it
        up in the instruction before the backend's ``close`` closes it (see
        :meth:`_give_up`): an interrupt before them leaves it held, for the
        clean-up to close; one after them leaves a frame on the stack that
        holds nothing (finding of the hostile review of 0.4.0: the frame
        left the stack first, and an interrupt at the entry of a ``close``
        written in Python lost the directory). A directory whose handle the
        frame gave up for its removal is not closed again.
        """
        finished = stack[-1]
        if len(stack) > 1 and finished.held:
            finished.held = False
            self.backend.close(finished.directory)
        stack.pop()

    def _turns(self, parent: D, stack: list[_Frame[D]], phase: _Phase, counts: _Counts) -> None:
        """Take the turns of the walk until the stack is empty.

        Each turn takes the deepest open directory and either deals with its
        next entry or, when it has none left, removes it (when checking,
        counts it). An explicit stack rather than recursion keeps a deep
        tree off the call stack. The loop is a function of its own, called
        inside the ``try`` of :meth:`walk`, and holds no ``try``: CPython
        3.13 and 3.14 can leave the backward jump of a loop inside a ``try``
        out of the ranges of the exception table, so that an interrupt
        delivered there leaves the function without running its ``finally``
        clause (measured: 1,629 interrupts of 2,000 at the back edge of such
        a loop in 3.14 skipped it), whereas an exception that leaves a call
        is always met by the ``try`` around the call (see "Interrupts" in
        the module docs).
        """
        while stack:
            frame = stack[-1]
            if frame.next < len(frame.entries):
                self._step(stack, parent, phase, counts)
                continue
            # Every entry is dealt with: remove the directory itself (when
            # checking, count it).
            if phase is _Phase.CHECK:
                counts.directories += 1
            elif self._finish(parent, stack, counts):
                continue
            self._release(stack)

    def walk(self, parent: D, root: _Frame[D], phase: _Phase) -> RemoveOutcome:
        """Walk the tree in the given phase; return what was (or would be) removed.

        ``root`` is the frame of the target, made by the caller, which owns
        the target's handle and closes it if the frame still holds it at the
        end (the walk gives it up for the target's removal, and holds a new
        one if it opens the target anew). The walk owns every directory it
        opens below the root: each is held from the instruction that follows
        its opening, stays on the stack until it is finished, and is closed
        either when its frame completes or, on any error or interrupt, by
        the ``finally`` clause, which keeps an interrupt that arrives while
        it closes them until all are closed (see :func:`_close_frames`). The
        turns of the walk are taken in a function of their own (see
        :meth:`_turns`). The target is judged entry by entry even if its own
        name is that of a junk directory.
        """
        counts = _Counts()
        stack = [root]
        try:
            try:
                if self.backend.named_streams(root.directory):
                    raise ContainsNonJunkError(
                        self.display, NonJunkReason.NAMED_STREAMS, entry_name=root.name
                    )
                root.entries = self._list_ordered(root.directory, phase, junk=False)
                if phase is _Phase.CHECK and root.entries:
                    self.backend.check_writable(root.directory)
            except OSError as error:
                raise _io_error(self.display, error) from error
            self._turns(parent, stack, phase, counts)
        except JunkCleanerError as error:
            if phase is _Phase.REMOVE and counts.directories + counts.files > 0:
                raise IncompleteRemovalError(counts.outcome()) from error
            raise
        finally:
            # Every directory still held below the root, whatever happened,
            # and whatever interrupts the closing: an interrupt is kept, and
            # the closing taken up again where it stopped, until every
            # directory is closed (see _close_frames); then it is raised.
            kept: BaseException | None = None
            while True:
                try:
                    _close_frames(self.backend.close, stack[1:])
                    break
                except BaseException as error:  # noqa: BLE001 - kept, and raised once all are closed
                    kept = kept or error
            if kept is not None:
                raise kept
        return counts.outcome()


# --- The entry points --------------------------------------------------------------


def _open_target(  # noqa: PLR0913 - the target, where it lies, and what it may be
    backend: Backend[D],
    shown: str,
    parent_path: str,
    parent: D,
    name: str,
    *,
    mounted: bool = False,
) -> tuple[Meta, Meta, str]:
    """Read the status of the parent and of the target, refusing a target that must not go.

    Refused: a target that is not a directory (a link to one included),
    one that the judgement of folder names finds unsafe (an unsafe directory
    rule in any ASCII case of its name, or an unsafe directory pattern) or
    that is by its identity the directory an unsafe rule names, one inside
    such a directory (decided on where the parent that was opened lies: see
    :func:`_parent_location`), and, unless ``mounted`` allows it, one on
    another device than its parent (a removal refuses one, whose ``rmdir``
    would fail after its contents were gone; a cleaning, which never removes
    its target, cleans the root of a mounted volume). Returns the status of
    the parent and of the target, and where the parent lies.
    """
    try:
        parent_meta = backend.stat_dir(parent)
    except OSError as error:
        raise _io_error(parent_path, error) from error
    location = _parent_location(backend, parent_path, parent, parent_meta, shown)
    # The target's own status, read without following it: a link to a
    # directory is a link, and is refused as not being a directory.
    try:
        root_meta = backend.stat_at(parent, name)
    except (OSError, ValueError) as error:
        raise _not_found_or_io(shown, error) from error
    if root_meta.kind is not FileKind.DIRECTORY:
        raise NotADirectory(shown, root_meta.kind)
    # A directory listed as unsafe (a volume's .Trashes) is never removed,
    # even when it is the target itself, however its name is spelled: by the
    # one judgement of folder names (an exact rule, else an unsafe name in
    # any ASCII case, else an unsafe directory pattern), which a folder met
    # inside the tree is judged by too, and by its identity, which catches
    # what no comparison of names can foresee.
    rule = _unsafe_directory_rule(os.fsencode(name)) or _unsafe_by_identity(
        backend, parent, root_meta
    )
    if rule is not None:
        raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=rule, entry_name=name)
    # Nor is anything inside one: the folders of a volume's Trash hold files
    # that people may still restore.
    enclosing = _enclosing_unsafe(location)
    if enclosing is not None:
        raise ContainsNonJunkError(
            shown, NonJunkReason.INSIDE_UNSAFE, rule=enclosing, entry_name=name
        )
    # A target on another device than its parent is a mount point: rmdir would
    # fail (EBUSY) after its contents were gone, so a removal refuses it up
    # front.
    if not mounted and _differ(parent_meta.device, root_meta.device):
        raise JunkCleanerIOError(errno.EBUSY, _MOUNTED, shown)
    return parent_meta, root_meta, location


def _open_root(
    backend: Backend[D], shown: str, parent: D, parent_meta: Meta, name: str
) -> _Frame[D]:
    """Open the directory to remove, never following a link, and return its frame.

    Called once per phase: between the phases the target could have been
    replaced, and opening it again makes phase 2 work on whatever directory
    is there now, re-checking all of it. A file system mounted on the target
    (seen only in the status of what was opened) is refused before anything
    on it is touched. The directory is closed on anything raised before its
    frame is returned, an interrupt included; from then on the frame holds
    it (see :func:`_walk_root`).
    """
    try:
        root = backend.open_dir_at(parent, name)
    except FileNotFoundError as error:
        raise PathNotFoundError(shown) from error
    except OSError as error:
        raise _opening_error(shown, error) from error
    try:
        return _Frame(root, _opened_root(backend, shown, root, parent_meta), name, "", [])
    except BaseException:
        backend.close(root)
        raise


def _opened_root(backend: Backend[D], shown: str, root: D, parent_meta: Meta) -> Meta:
    """The status of the target just opened, refused if a file system is mounted on it."""
    try:
        opened = backend.stat_dir(root)
    except OSError as error:
        raise _io_error(shown, error) from error
    if _crosses(parent_meta, opened):
        raise JunkCleanerIOError(errno.EBUSY, _MOUNTED, shown)
    return opened


def _same_target(examined: Meta | None, opened: Meta, shown: str) -> None:
    """Refuse a target whose directory opened is not the one ``examined`` (when there is one)."""
    if examined is not None and _differ(examined.inode, opened.inode):
        raise JunkCleanerIOError(None, _REPLACED, shown)


def _walk_root(  # noqa: PLR0913, PLR0917 - a phase, and everything it is run on
    walk: _Walk[D],
    parent: D,
    parent_meta: Meta,
    name: str,
    phase: _Phase,
    examined: Meta | None,
) -> RemoveOutcome:
    """Open the target for one phase, walk it, and close it, whatever happens.

    ``examined`` is the status of the target read before it was opened, in
    phase 1: the directory opened must be the one examined (a directory put
    in its place in between is refused, not judged by a name that is not its
    own). In phase 2 whatever directory is there now is checked as it goes.
    """
    frame = _open_root(walk.backend, walk.display, parent, parent_meta, name)
    # Held from the next instruction on (finding PC4), by the frame, which
    # gives the handle up for the target's removal (and holds a new one,
    # should the target be listed anew): closed here if it is still held,
    # given up in the instruction before the backend's close closes it,
    # with no instant of an interrupt between the two (see "Interrupts").
    try:
        _same_target(examined, frame.meta, walk.display)
        return walk.walk(parent, frame, phase)
    finally:
        if frame.held:
            frame.held = False
            walk.backend.close(frame.directory)


class _Running(enum.Enum):
    """The platform the package runs on, as a default read when a removal starts."""

    PLATFORM = enum.auto()
    """Judge for the platform that :func:`~junk_cleaner._is_junk._host` reads."""


def _final_path(path: str) -> str | None:
    """The final path of ``path`` (its links and 8.3 short names resolved), or None.

    None where it cannot be had: whether the list names it cannot then be
    told, and :meth:`~junk_cleaner._pending._Pending.holds` fails closed.
    As the Rust crate's ``fs::canonicalize`` of the target in
    ``run_guarded``.
    """
    try:
        return os.path.realpath(path, strict=True)
    except (OSError, ValueError):
        return None


def _run(  # noqa: PLR0913 - a tree, a phase, and how it is judged
    backend: Backend[D],
    path: PathArg,
    recursive: bool,  # noqa: FBT001
    remove: bool,  # noqa: FBT001
    *,
    unsafe: bool = False,
    host: Platform | _Running | None = _Running.PLATFORM,
    now: int | None = None,
    reboot: Sequence[str] | _Running | None = _Running.PLATFORM,
    protected: Protected | None = None,
) -> RemoveOutcome:
    """Check the tree at ``path`` and, if ``remove`` is set, remove it.

    ``unsafe`` makes a regular file whose name only overridable unsafe rules
    match count as junk. ``host`` is the platform the removal judges for
    (off macOS a ``.DS_Store`` is plain junk, and a ``._NAME`` is read): by default
    the platform the package runs on, which only the public functions use;
    the tests give it, so that every platform's judgement is tested on
    every platform. ``now`` (nanoseconds since the Unix epoch) is the time
    against which the ages of files are reckoned: by default the clock's,
    read once when the removal starts; the tests give another. ``reboot``
    is Windows' list of operations pending at the next restart, as the
    strings of the registry value (see :mod:`junk_cleaner._pending`): by
    default the system's, read once when the removal starts, through
    ``backend``; None, a list that cannot be read; the tests give their
    own. ``protected`` holds the folders of the operating system and of
    installed software (decision S2): a target that is, or lies inside, one
    of them is refused, and a tree that holds one is not removed; by default
    those of this system (see :mod:`junk_cleaner._system_folders`), the
    tests give their own.
    """
    if protected is None:
        protected = Protected.here()
    judge = _Judge.here(unsafe=unsafe)
    if host is not _Running.PLATFORM:
        judge = replace(judge, host=host)
    if now is not None:
        judge = replace(judge, now=now)
    pending, age_by = _prepare(backend, _reboot_values(reboot))
    judge = judge.reckoning(age_by)
    shown = os.fsdecode(os.fspath(path))
    _encodable(shown)
    # Find and open the target; every refusal here happens before anything in
    # the tree has been looked at, let alone changed.
    parent_path, name = _resolve(shown)
    try:
        parent = backend.open_dir(parent_path)
    except (OSError, ValueError) as error:
        # A parent that does not exist, or is not a directory, means the target
        # cannot exist either; one that cannot be pinned is held by another
        # program (see _opening_error).
        if isinstance(error, (FileNotFoundError, NotADirectoryError)):
            raise PathNotFoundError(shown) from error
        raise _opening_error(parent_path, error) from error
    # Held from the next instruction on (finding PC4).
    try:
        parent_meta, root_meta, location = _open_target(backend, shown, parent_path, parent, name)
        target_place = os.path.join(location, name)
        protected.refuse(shown, target_place, (root_meta.device, root_meta.inode), examine)
        # A folder on the list of reboot operations is never removed, the
        # target least of all (finding 5 of the second review of 0.4.0), as
        # the Rust crate's run_guarded. Where its identity does not settle
        # it, its final path is compared: the name given may be an 8.3 short
        # name, or another spelling, of the name the list holds (see
        # junk_cleaner._pending); where no final path can be had, it cannot
        # be told, and holds fails closed.
        if pending.holds((root_meta.device, root_meta.inode), lambda: _final_path(target_place)):
            raise ContainsNonJunkError(shown, NonJunkReason.PENDING_REBOOT)
        place = _Place(location, parent_meta.device, parent_meta.inode, parent_path)
        walk = _Walk(
            backend,
            shown,
            recursive,
            place,
            backend.effective_uid(),
            judge=judge,
            pending=pending,
            protected=protected,
            at=target_place,
        )
        # Phase 1: the target itself must be removable from its parent, and
        # then the whole tree is checked. The flags come first: a parent marked
        # immutable is reported as such, in the words of the Rust crate,
        # rather than as the bare refusal of the access check that it causes
        # (finding WALK-8 of the final review: EACCES here, EPERM there).
        reason = _removal_blocker(parent_meta, root_meta, walk.euid)
        if reason is not None:
            raise _blocked(shown, reason)
        try:
            backend.check_writable(parent)
        except OSError as error:
            raise _io_error(parent_path, error) from error
        _deletion_denied(backend, shown, parent, name)
        planned = _walk_root(walk, parent, parent_meta, name, _Phase.CHECK, root_meta)
        if not remove:
            return planned
        # Phase 2: open the directory again (it must still be a directory and not
        # a link, on the parent's file system) and remove, checking every entry
        # again; whatever directory is there now is checked as it goes.
        return _walk_root(walk, parent, parent_meta, name, _Phase.REMOVE, None)
    finally:
        # The backend's own close, a function of C called directly: no
        # interrupt can come between the decision and the closing (see
        # "Interrupts").
        backend.close(parent)


# --- Windows' list of operations pending at the next restart ----------------------------


if sys.platform == "win32":  # pragma: windows only

    def _system_reboot_list() -> list[str] | None:
        """The strings of Windows' two lists of operations pending at the next restart, now.

        ``PendingFileRenameOperations`` and ``PendingFileRenameOperations2``,
        merged: an empty list where both are absent, None where either
        cannot be read (see :func:`~junk_cleaner._windows._reboot_list`).
        Read once per public call: the lists change over time.
        """
        return _reboot_list(_registry_value)

else:  # pragma: not windows

    def _system_reboot_list() -> list[str] | None:
        """No list: only Windows keeps one of operations pending at the next restart."""
        return []


def _reboot_values(reboot: Sequence[str] | _Running | None) -> list[str] | None:
    """The strings of the list of a call: the system's, read now, or those given.

    None stands for a list that cannot be read.
    """
    if reboot is _Running.PLATFORM:
        return _system_reboot_list()
    return None if reboot is None else list(reboot)


def _pending_here() -> tuple[_Pending, AgeBy]:
    """The list of reboot operations of this system, read now, and how the call's ages are reckoned.

    Through the backend of the platform (see :func:`~junk_cleaner._pending._prepare`);
    for :func:`~junk_cleaner.is_junk_file` and :func:`~junk_cleaner.classify`. As
    the Rust crate's ``pending_here``.
    """
    return _prepare(_default_backend(), _system_reboot_list())


def _identity_at(path: PathArg) -> Identity:
    """The identity of what ``path`` names, through the backend of the platform.

    Unknown if it cannot be examined. As the Rust crate's ``identity_at``.
    """
    try:
        meta = _default_backend().stat_path(os.fsdecode(os.fspath(path)))
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return UNKNOWN
    return meta.device, meta.inode


def _read_beside(path: bytes, offset: int, length: int) -> Excerpt:
    """Read up to ``length`` bytes of the regular file at ``path`` from ``offset``.

    Through the backend of the platform: its folder opened by path (links
    followed, as for the parent of a target), the file read relative to it,
    never followed (see :meth:`~junk_cleaner._backend.Backend.read_at`),
    with what that reading's own descriptor or handle says of the file (its
    size, identity and newest time), to which the caller binds the reading.
    The reading of a companion by :func:`~junk_cleaner.classify`, as the
    Rust crate's ``remove_empty::read_beside``. Raises :class:`OSError` on
    any failure.
    """
    folder, name = os.path.split(path)
    backend = _default_backend()
    directory = backend.open_dir(os.fsdecode(folder or b"."))
    try:
        return backend.read_at(directory, os.fsdecode(name), offset, length)
    finally:
        backend.close(directory)


def remove_empty_dir(
    path: PathArg,
    recursive: bool = False,  # noqa: FBT001, FBT002
    *,
    unsafe: bool = False,
) -> RemoveOutcome:
    r"""Remove the directory at ``path`` if it holds nothing but junk files.

    Without ``recursive``, the directory may hold only junk files, junk
    directories (``__pycache__``) and describer directories
    (``.AppleDouble``, ``@eaDir``), these removed whole, whatever they hold,
    directories named like unsafe ones included (the owner's decision); any
    other subdirectory, even an empty one, makes it not removable. With
    ``recursive``, every directory of the tree may hold only junk and
    directories that satisfy the same rule. A companion (``._NAME``) and a
    describer (``.DS_Store``) count as junk, since whatever they describe
    must itself be junk for the removal to go ahead; the removal takes them
    last, and looks again before it does. Symbolic links, special files,
    mount points and directories listed as unsafe (``.Trashes``) are never
    junk, but inside a junk or describer directory, which goes whole with
    everything in it; ``path`` itself must be a directory, not a link, with
    a trailing separator too (``link/`` and ``link/.``, and on Windows the
    same with a backslash, are refused as the link: a removal never reaches
    the directory that the link leads to, which it would remove while the
    link was left dangling), and may be neither an unsafe directory nor
    inside one, nor a folder of the operating system or of installed
    software nor inside one (compared by identity and by canonical path:
    ``C:\Windows``, ``C:\Program Files``, ``/usr``, ``/Library``, ``/etc``;
    see :mod:`junk_cleaner._system_folders`), and a tree that holds one is
    not removed. A junk or describer directory given as ``path`` is judged
    entry by entry, like any other.

    With ``unsafe``, a regular file whose name only overridable unsafe rules
    match counts as junk (see :func:`~junk_cleaner.is_junk_name`); a folder
    never does, so an unsafe folder (``.Trashes``) still refuses the
    removal, unless it lies inside a junk or describer directory.

    Nothing that is not junk is ever removed. A tree that does not change is
    removed all or nothing; see the module documentation for the guarantees.
    The removal stops at the first failure that its check could not foresee:
    a tree that cannot be removed whole need not be emptied further, and one
    that changes under a removal is best left alone at once (the owner's
    decision 5 of 2nd December 2026; ``clean_dir`` carries on instead).

    Args:
        path: The directory to remove.
        recursive: Whether to descend into subdirectories.
        unsafe: Whether overridable unsafe files count as junk (keyword
            only).

    Returns:
        The counts of the directories and files removed.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotADirectoryError: ``path`` is not a directory.
        ContainsNonJunkError: The tree holds an entry that is not junk; nothing
            was removed.
        JunkCleanerIOError: ``path`` is, or lies inside, a folder of the
            operating system or of installed software, or the tree holds one;
            the system refused an operation, or the check predicted it would;
            nothing was removed.
        IncompleteRemovalError: Removal began and stopped; only junk was
            removed, and ``__cause__`` says why it stopped (in the process
            that raised it: see :mod:`junk_cleaner.exceptions` for what
            crosses to another).
    """
    return _run(_default_backend(), path, recursive, remove=True, unsafe=unsafe)


def check_removable(
    path: PathArg,
    recursive: bool = False,  # noqa: FBT001, FBT002
    *,
    unsafe: bool = False,
) -> RemoveOutcome:
    """Check whether :func:`remove_empty_dir` would remove ``path``, changing nothing.

    Args:
        path: The directory to check.
        recursive: Whether to descend into subdirectories.
        unsafe: Whether overridable unsafe files count as junk (keyword
            only).

    Returns:
        What would be removed.

    Raises:
        As :func:`remove_empty_dir`, except never IncompleteRemovalError.
    """
    return _run(_default_backend(), path, recursive, remove=False, unsafe=unsafe)
