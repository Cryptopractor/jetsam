# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The cleaning of a directory: clean_dir and check_clean, which remove the
# junk files of a tree and nothing else, written once for every backend with
# the machinery of the removal.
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

r"""The cleaning of a directory, written once for every backend.

A cleaning removes the junk files of a directory and nothing else: no
directory is ever removed, the target included, even an empty one (the
owner's decisions of 2nd December 2026, section 5 of the design note of
0.4.0). It mirrors the Rust crate's ``src/remove_empty/clean.rs`` step for
step, and reuses the machinery of the removal
(:mod:`junk_cleaner._remove_empty`): the target is resolved and opened as a
removal opens it (but that a link given with a trailing separator,
``link/`` or ``link/.``, names the directory that it leads to, as POSIX
resolves it, where a removal refuses it as the link), and refused as a
removal refuses it (an unsafe folder in any ASCII spelling or by a folder
pattern, by its identity, or a folder inside an unsafe folder), but for a
root (see "Roots" below); every entry
is examined relative to its folder's
handle or descriptor and never followed; every folder entered is opened
relative to its parent's handle, held (pinned, on Windows) while it is
walked, and compared with what was examined; and, where the backend does
not pin its folders, the whole chain from the parent of the target down is
looked at before every deletion, so that nothing is ever deleted in a
folder that has left the tree.

Roots: a removal opens its target through its parent, which a root does
not have, so it refuses every root. A cleaning never removes its target,
and a root cannot be moved or renamed, so it cleans a root, opened
directly: another drive (``E:\``, a USB stick, the main use of cleaning on
Windows), the root of a share (``\\server\share\``), a volume mounted
without a folder, with the rules that hold for any target (a share whose
listings identify nothing is refused as a removal refuses it). It refuses
only **the root of the system** (``/`` on POSIX; on Windows the root of the
drive that holds Windows, as the system reports it,
``GetSystemWindowsDirectoryW`` and the variable ``SystemDrive``, never a
letter written here), where a recursive cleaning would sweep the operating
system: by its spelling, and by its identity (a ``subst`` drive of ``C:\``,
or a share of it, is the system's root all the same), failing closed where
either cannot be told (see :func:`_is_system_root`). Where folders are not
pinned, the look that a cleaning takes at the parent of its target before
each deletion is taken at the root itself, by its path. As the Rust
crate's.

What is entered:

- Without ``recursive``, the target's own entries alone: no subfolder is
  entered, junk folders included.
- With it, every subfolder, except an unsafe folder (never entered, in any
  spelling or by pattern, but inside a junk folder: below), a folder on
  another device or mount (never crossed into), and a link or a junction
  (never followed). A describer folder (``.AppleDouble``, ``@eaDir``) is
  entered only once it is junk (below). A junk or describer folder named
  as the target is judged entry by entry, like any target.

What is removed:

- In a **junk folder** (``__pycache__``, ``.mypy_cache``; met inside the
  target), every regular file, at any depth, whatever its name, but the
  companion (by its name) of a file or a folder on the list of reboot
  operations of Windows, which stays with it (finding L1, inside a junk
  folder too: the second hostile review of 0.4.0); and an unsafe-named
  folder inside it is entered like any other; every folder is kept (the
  owner's decision 2).
- Elsewhere, a regular file that the judgement calls junk: by its name (and
  its age, where a rule judges age; with the unsafe option, an overridable
  one); a **companion** (``._NAME``, whatever its own name's unsafe rules
  allow: finding C1 of the hostile review of 0.4.0) once the file it
  accompanies is gone or is junk itself, as in 0.3.1, never once it is a
  folder, since every folder stays in a cleaning (a ``._@eaDir`` beside an
  ``@eaDir`` that stays is kept), nor beside a file or a folder on the list
  of reboot operations of Windows, whatever it holds (finding L1); off
  macOS, by decision 14, a ``._NAME`` whose quiet period of ten minutes has
  passed and that is read with certainty as holding no resource fork with
  content; a **describer** judged whole (decision 6): only once every other
  entry of its folder is gone or junk and the folder holds no other
  subfolder, since every subfolder stays and may be described. A describer
  folder that is junk so is emptied of its files and kept, as a junk folder
  is; one that is not is not entered.

Within each folder, ordinary entries go first, then companions, then
describers, as in a removal, so that a companion is judged after what it
accompanies and a describer after everything else; each describer is
judged on a fresh listing of its folder. A companion is grouped by what its
name is (the companion pattern ``._*`` matches it), whatever its verdict:
``._x.tmp``, which its own unsafe rule classifies, comes after ``x.tmp`` too
(the second hostile review of 0.4.0). The names of a folder are listed once
for all its companions (finding Q1 of the hostile review of 0.4.0).

Each deletion: before a file is deleted, where the backend does not pin its
folders, the whole chain of folders is looked at; only then is a ``._NAME``
that its content may release read; and then the file's status is taken
again, immediately before its unlink, and compared with the status it was
judged by (its identity, and, for a file judged by its age or its content,
its times): anything else keeps it, and is reported (finding U1; see
:mod:`junk_cleaner._remove_empty`, which states the interval that remains).
A target below a parent that is a root of the system by its identity,
whatever its path (a bind mount of ``/`` on Linux; the data volume of macOS,
``/System/Volumes/Data``), is refused (finding S1).

On failure: a cleaning carries on (decision 3). Every deletion is a single
unlink, so a file is removed or untouched; a file that cannot be removed is
skipped and its failure recorded; a folder that cannot be opened or listed
is skipped and recorded; a folder that moved or was replaced while the walk
was inside it is never entered again, its failure recorded (and if the
parent of the target moved, the walk stops there, as nothing below it is the
cleaning's any more). The result is then an
:class:`~junk_cleaner.exceptions.IncompleteCleanError` that holds what was
removed and every failure. A failure before the walk began (the target not
found, not a directory, refused, or unreadable) is an error of its own, and
nothing has been removed. This is the deliberate difference from the
removal, which stops at its first unforeseen failure (decision 5).

The check (:func:`check_clean`) walks the same way, removes nothing, and
reports what would be removed and every failure that can be predicted
(flags, sticky directories, a folder that this process may not write,
reported as such before the system is asked about access control lists,
and, on Windows, the refusals that the check of a removal predicts).
"""

from __future__ import annotations

import enum
import errno
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Generic, TypeAlias

from ._backend import Backend, D, Meta
from ._data import Platform, Rule
from ._is_junk import (
    FileKind,
    PathArg,
    Verdict,
    _classify_aged,
    _classify_directory_bytes,
    _companion_target,
    _describer_released,
    _fork_checked,
    _Judge,
    _junk_by_age,
    _Neighbour,
    _quiet,
)
from ._pending import _Pending, _prepare
from ._remove_empty import (
    _REPLACED,
    _blocked,
    _close_frames,
    _crosses,
    _default_backend,
    _deletion_denied,
    _differ,
    _encodable,
    _Frame,
    _holds_windows,
    _io_error,
    _open_target,
    _opening_error,
    _Phase,
    _Place,
    _reboot_values,
    _removal_blocker,
    _resolve_target,
    _Running,
    _Walk,
)
from ._system_folders import Protected, examine
from .exceptions import (
    IncompleteCleanError,
    JunkCleanerError,
    JunkCleanerIOError,
    PathNotFoundError,
    _reraise_foreign,
)

#: The refusal of a target, below a parent, that is a root of the system under
#: another path (finding S1; the same words as the Rust crate's).
_SYSTEM_VOLUME_CLEANED: Final = (
    "it is the root of the system, or of the volume that holds its data, under another path; "
    "clean a folder inside it instead"
)


class _Decision(enum.Enum):
    """What the judgement of a regular file decided, before its deletion (the Rust crate's)."""

    GOES = enum.auto()
    """It goes."""
    READ = enum.auto()
    """It goes if reading it shows no resource fork with content (a ``._NAME`` off macOS).

    Read only once the chain of folders has been looked at.
    """
    STAYS = enum.auto()
    """It stays."""


class _Accompanied(enum.Enum):
    """What the file that a companion accompanies says of the companion (the Rust crate's)."""

    RELEASED = enum.auto()
    """Gone, or junk: the companion goes."""
    STAYS = enum.auto()
    """There, and staying: the companion stays, unless its content releases it off macOS."""
    LISTED = enum.auto()
    """On the list of reboot operations: it stays, whatever it holds, and is never read (L1)."""


#: The refusal of the root of the system as the directory to clean (the same
#: words as the Rust crate's; see "Roots" in the module docs).
_ROOT_CLEANED: Final = "the root of the system cannot be cleaned; clean a folder inside it instead"


@dataclass(frozen=True, slots=True)
class CleanOutcome:
    """What a cleaning removed (or, from :func:`check_clean`, would remove).

    The junk files, each named as the path given joined with its path within
    the tree, in the order in which the cleaning met them (depth first, in
    the bytewise order of the names, ordinary entries before companions and
    describers in each folder). No directory is ever removed. As the Rust
    crate's ``CleanOutcome``.
    """

    removed: tuple[str, ...] = ()
    """The files removed (or that would be)."""
    unsafe_suspended: bool = False
    """Whether the caller gave the unsafe option, and it was suspended for the cleaning.

    Windows' list of operations pending at the next restart could not be
    read, so only safe junk went, and the files that only the option's
    overridable rules let go were kept (finding R1 of the review of 0.4.0: it
    fails closed). As the Rust crate's ``CleanOutcome::unsafe_suspended``.
    """

    @property
    def files_removed(self) -> int:
        """The number of files removed (or that would be)."""
        return len(self.removed)

    def __str__(self) -> str:
        """Describe the count in words, such as ``1 file`` or ``3 files``."""
        count = self.files_removed
        return f"{count} {'file' if count == 1 else 'files'}"


@dataclass(frozen=True, slots=True)
class _Abandon:
    """Abandon the folder at ``level`` of the chain (from the target down), and those below it.

    It has left its place: the walk goes on with the folder that holds it.
    """

    level: int
    """The position of the folder in the chain, the target being 0."""


class _Stop(enum.Enum):
    """Stop the walk: the parent of the target has left its place."""

    STOP = enum.auto()
    """The one value."""


#: What the walk does after an entry: go on with the next entry of the same
#: folder (None), enter a folder and come back to the same one after it (its
#: frame), abandon a folder that has left its place, or stop. As the Rust
#: crate's ``Step``.
_Step: TypeAlias = "_Frame[D] | _Abandon | _Stop | None"


@dataclass
class _Cleaning(Generic[D]):
    """One cleaning of one tree."""

    walk: _Walk[D]
    """The machinery of the removal, with the judge and the place of the parent."""
    remove: bool
    """Whether files are removed (:func:`clean_dir`) or only counted (:func:`check_clean`)."""
    removed: list[str] = field(default_factory=list)
    """The files removed, or that would be."""
    failures: list[JunkCleanerError] = field(default_factory=list)
    """Every failure, in the order met."""

    @property
    def _judge(self) -> _Judge:
        """The judge of the cleaning."""
        return self.walk.judge

    @property
    def _backend(self) -> Backend[D]:
        """The backend of the cleaning.

        Never read on a path that closes a folder: a property is a Python
        function, whose entry is an instant at which CPython delivers an
        interrupt (finding of the hostile review of 0.4.0: one there lost the
        folder about to be closed); those paths read ``self.walk.backend``,
        an attribute (see "Interrupts" in :mod:`junk_cleaner._remove_empty`).
        """
        return self.walk.backend

    def _fail(self, failure: JunkCleanerError) -> None:
        """Record a failure, and go on."""
        self.failures.append(failure)

    # --- The walk ------------------------------------------------------------------

    def walk_tree(self, parent: D | None, root: _Frame[D]) -> None:
        """Walk the tree from ``root``, held in ``parent`` (None for a root, which has none).

        Each turn takes the deepest open folder and deals with its next
        entry; a folder whose entries are all dealt with is left (its handle
        closed), never removed. An explicit stack keeps a deep tree off the
        call stack. ``root`` is its caller's to close; every folder opened
        below it is held, from the instruction that follows its frame's
        return, by ``last`` (which the ``finally`` clause reads too) and
        then by the stack, and closed when its frame is done with or
        abandoned, or, on anything raised, by the ``finally`` clause, which
        keeps an interrupt that arrives while it closes them until all are
        closed (see :func:`~junk_cleaner._remove_empty._close_frames`). The
        turns are taken in a function of their own (see :meth:`_turns`).
        """
        stack = [root]
        last: list[_Step[D]] = [None]
        try:
            self._turns(parent, stack, last)
        finally:
            # Every folder still held below the root, and the one just
            # entered whose frame may not have reached the stack, whatever
            # happened, and whatever interrupts the closing: an interrupt is
            # kept, and the closing taken up again where it stopped, until
            # every folder is closed; then it is raised.
            kept: BaseException | None = None
            while True:
                try:
                    step = last[0]
                    entered = [step] if isinstance(step, _Frame) else []
                    _close_frames(self.walk.backend.close, [*stack[1:], *entered])
                    break
                except BaseException as error:  # noqa: BLE001 - kept, and raised once all are closed
                    kept = kept or error
            if kept is not None:
                raise kept

    def _turns(self, parent: D | None, stack: list[_Frame[D]], last: list[_Step[D]]) -> None:
        """Take the turns of the walk until the stack is empty, or the walk stops.

        ``last[0]`` holds what the last entry dealt with returned: the frame
        of a folder entered is held there from the instruction that follows
        its return (a store into a list, which is no instant of an
        interrupt) until the stack holds it, and the clean-up of
        :meth:`walk_tree` closes whatever frame it holds that still holds its
        folder, so that a frame on both is closed once (the return of
        ``isinstance`` lost it before it reached the stack: a finding of the
        sweeps of the interrupts of 0.4.0). The loop is a function of its
        own, holding no ``try``, as
        :meth:`~junk_cleaner._remove_empty._Walk._turns` is: CPython 3.13 and
        3.14 can leave the backward jump of a loop inside a ``try`` out of
        the ranges of the exception table, and an interrupt delivered there
        skipped the ``finally`` clause of this walk (measured with real
        signals).
        """
        while stack:
            frame = stack[-1]
            if frame.next >= len(frame.entries):
                self._release(stack)
                continue
            name = frame.entries[frame.next]
            frame.next += 1
            last[0] = self._visit(parent, stack[:-1], frame, name)
            step = last[0]
            if isinstance(step, _Frame):
                stack.append(step)
            elif isinstance(step, _Abandon):
                # The folder at that level and everything below it are given
                # up; the walk goes on with the folder that holds it.
                while len(stack) > step.level:
                    self._release(stack)
            elif step is _Stop.STOP:
                return

    def _release(self, stack: list[_Frame[D]]) -> None:
        """Close the deepest frame's folder, then take the frame off the stack.

        The root's folder, the bottom of the stack, is the caller's to
        close. The folder is closed while its frame is still on the stack,
        which the walk's clean-up reads, and the frame gives it up in the
        instruction before the backend's ``close`` closes it, as
        :meth:`~junk_cleaner._remove_empty._Walk._release` does (see
        "Interrupts" in :mod:`junk_cleaner._remove_empty`): whatever
        interrupts this, the folder is closed once (finding of the hostile
        review of 0.4.0: the frame left the stack first, and an interrupt at
        the entry of the property ``_backend``, or of a ``close`` written in
        Python, lost the folder).
        """
        finished = stack[-1]
        if len(stack) > 1 and finished.held:
            finished.held = False
            self.walk.backend.close(finished.directory)
        stack.pop()

    def _visit(
        self, parent: D | None, above: list[_Frame[D]], frame: _Frame[D], name: str
    ) -> _Step[D]:
        """Deal with the entry ``name`` of the folder of ``frame``.

        The folders of ``above`` (from the target down) hold it, ``parent``
        holding the first.
        """
        relative = os.path.join(frame.relative, name)
        try:
            meta = self._backend.stat_at(frame.directory, name)
        except FileNotFoundError:
            # Gone since it was listed (or being deleted by another program):
            # nothing to clean, unless its folder has left the tree, which a
            # backend that works through paths shows only so (every entry of
            # a folder moved away is gone from its path).
            return self._after_a_gone_entry(parent, above, frame)
        except OSError as error:
            self._fail(_io_error(self.walk._shown(relative), error))
            return None
        if meta.kind is FileKind.REGULAR_FILE:
            return self._file(parent, above, frame, name, meta, relative)
        if meta.kind is FileKind.DIRECTORY:
            return self._folder(frame, name, meta, relative)
        # Links, junctions, pipes, sockets, devices: never junk, never
        # followed, kept.
        return None

    def _file(  # noqa: PLR0911, PLR0913, PLR0917 - the state of one step of the walk
        self,
        parent: D | None,
        above: list[_Frame[D]],
        frame: _Frame[D],
        name: str,
        meta: Meta,
        relative: str,
    ) -> _Abandon | _Stop | None:
        """Deal with a regular file: remove it (or count it) if it is junk; keep it otherwise."""
        judge = self._judge
        encoded = os.fsencode(name)
        age = judge.age_from(meta.modified, meta.newest)
        # A file that Windows' list of operations pending at the next restart
        # names is never junk, whatever its name or age (the owner's decision
        # 15, as amended): kept, which is no failure, before its name is
        # judged (as classify). Inside a junk folder every other file is
        # junk, but for the companion (by its name) of a file or a folder on
        # the list, which stays with it (finding L1, inside a junk folder too:
        # the second hostile review of 0.4.0); elsewhere the judgement
        # decides, companions and describers by what lies beside them.
        if self.walk._held_for_restart(frame, name, meta):
            return None
        if frame.junk:
            decision = self._in_junk(frame, name, relative)
        else:
            decision = self._judged(frame, name, meta, relative, age)
        if decision is _Decision.STAYS:
            return None
        shown = self.walk._shown(relative)
        # A file judged by its age, or a companion judged by its content, is
        # deleted only if it has not changed since, and only if no program
        # holds it open for writing (Backend.unlink_aged, and the look just
        # before the unlink: finding U1), as the check predicts it.
        bound = not frame.junk and (_junk_by_age(encoded, judge, age) or decision is _Decision.READ)
        if not self.remove:
            # The check reads what the cleaning would read.
            if decision is _Decision.READ and not self._content_releases(
                frame, name, meta, relative
            ):
                return None
            self._predict(frame, name, meta, shown, bound=bound)
            return None
        # Every folder from the parent of the target down must still be
        # where the cleaning found it, unless the backend pins them, before
        # anything of the file is read or deleted.
        if not self._backend.pins_folders():
            step = self._left_its_place(parent, above, frame)
            if step is not None:
                return step
        if decision is _Decision.READ and not self._content_releases(frame, name, meta, relative):
            return None
        try:
            if self.walk._unlinked(frame, name, meta, bound=bound):
                self.removed.append(shown)
        except OSError as error:
            self._fail(_io_error(shown, error))
        return None

    def _in_junk(self, frame: _Frame[D], name: str, relative: str) -> _Decision:
        """What becomes of the regular file ``name`` inside a junk folder: it goes.

        But for the companion (by its name) of a file or a folder on the list
        of reboot operations of Windows, which stays (see
        :meth:`~junk_cleaner._remove_empty._Walk._accompanies_listed`); a
        failure to look for what it accompanies keeps it, and is recorded.
        """
        try:
            listed = self.walk._accompanies_listed(frame, name)
        except OSError as error:
            self._fail(_io_error(self.walk._shown(relative), error))
            return _Decision.STAYS
        return _Decision.GOES if listed is None else _Decision.STAYS

    def _judged(
        self, frame: _Frame[D], name: str, meta: Meta, relative: str, age: int | None
    ) -> _Decision:
        """What the judgement decides of the regular file ``name``, outside junk.

        By its name and age; a companion by what it accompanies (and its
        content, off macOS, read later); a describer judged whole.
        """
        verdict = _classify_aged(os.fsencode(name), self._judge, age)
        if verdict.verdict is Verdict.JUNK:
            return _Decision.GOES
        if verdict.verdict is Verdict.COMPANION and verdict.rule is not None:
            return self._companion_decision(frame, name, verdict.rule, meta, relative)
        if verdict.verdict is Verdict.DESCRIBER and self._describer_goes(frame, name, relative):
            return _Decision.GOES
        return _Decision.STAYS

    def _predict(self, frame: _Frame[D], name: str, meta: Meta, shown: str, *, bound: bool) -> None:
        """Count a junk file for the check, or record the refusal of its deletion that is foreseen.

        The refusals that can be predicted, as the check of a removal
        predicts them for a file: flags and sticky directories, a denial of
        the system, and a folder that cannot be written; a deletion
        ``bound`` to the file as it was judged as it will be made (see
        :func:`~junk_cleaner._remove_empty._deletion_denied`).
        """
        reason = _removal_blocker(frame.meta, meta, self.walk.euid)
        if reason is not None:
            self._fail(_blocked(shown, reason))
            return
        # A folder that this process may not write is said as such, before
        # the system is asked whether it denies the deletion, so that a plain
        # lack of permission is not blamed on an access control list (a minor
        # finding of the hostile review of 0.4.0).
        try:
            self._backend.check_writable(frame.directory)
        except OSError as error:
            self._fail(_io_error(shown, error))
            return
        try:
            _deletion_denied(self._backend, shown, frame.directory, name, bound=bound)
        except JunkCleanerIOError as failure:
            self._fail(failure)
            return
        self.removed.append(shown)

    # --- The chain of folders --------------------------------------------------------

    def _after_a_gone_entry(
        self, parent: D | None, above: list[_Frame[D]], frame: _Frame[D]
    ) -> _Abandon | _Stop | None:
        """What the walk does after an entry of the folder of ``frame`` turned out to be gone.

        Where the backend does not pin its folders, it looks at the chain,
        so that a folder that left the tree is reported and never cleaned
        again (see :meth:`_left_its_place`); otherwise, or if the chain is in
        place, it goes on.
        """
        if self._backend.pins_folders():
            return None
        return self._left_its_place(parent, above, frame)

    def _left_its_place(
        self, parent: D | None, above: list[_Frame[D]], frame: _Frame[D]
    ) -> _Abandon | _Stop | None:
        """Look at the chain of folders that holds ``frame``; say what the walk does if it moved.

        The parent of the target, by its path, then each folder of ``above``
        and ``frame``, by its name in the folder above it (see
        :meth:`~junk_cleaner._remove_empty._Walk._in_place`); for a root,
        which has no parent (``parent`` None), the root itself by its path,
        then the folders below it. Where it first fails, the failure is
        recorded and the walk stops, if the parent of the target (or the
        root) moved, or abandons the folder that moved, and those below it,
        otherwise. None if the chain is in place. As the Rust crate's
        ``left_its_place`` and ``chain_in_place``.
        """
        try:
            self.walk._parent_in_place()
        except JunkCleanerIOError as failure:
            self._fail(failure)
            return _Stop.STOP
        chain = [*above, frame]
        # A root was looked at by its path, as a parent is: the chain by names
        # begins in it.
        first = 0 if parent is not None else 1
        container = parent if parent is not None else chain[0].directory
        for level, folder in enumerate(chain[first:], start=first):
            try:
                in_place = self.walk._in_place(container, folder)
            except JunkCleanerIOError as failure:
                self._fail(failure)
                return _Abandon(level)
            if not in_place:
                self._fail(
                    JunkCleanerIOError(None, self.walk._moved, self.walk._shown(folder.relative))
                )
                return _Abandon(level)
            container = folder.directory
        return None

    # --- Companions and describers ------------------------------------------------------

    def _companion_decision(
        self, frame: _Frame[D], name: str, rule: Rule, own: Meta, relative: str
    ) -> _Decision:
        """What becomes of the companion ``name`` (of the rule ``rule``, examined as ``own``).

        It goes once the file it accompanies is gone, or is junk itself
        (judged as a file of its folder is, its own companion or describer
        settled in turn), stored under exactly the name the companion
        implies; it stays beside a folder (every folder stays in a cleaning)
        and beside a file on the list of reboot operations, whatever it
        holds (finding L1); off macOS, by decision 14, beside a file that
        stays it goes if its quiet period has passed and reading it shows no
        resource fork with content (a read decision, which the caller makes
        once the chain of folders is looked at). A failure to look keeps it,
        and is recorded (the Rust crate's ``companion_decision``).
        """
        judge = self._judge
        try:
            accompanied = self._accompanied_released(frame, name, rule)
        except OSError as error:
            self._fail(_io_error(self.walk._shown(relative), error))
            return _Decision.STAYS
        if accompanied is _Accompanied.RELEASED:
            return _Decision.GOES
        if (
            accompanied is _Accompanied.STAYS
            and _fork_checked(rule, judge.host)
            and _quiet(judge, own.newest)
        ):
            return _Decision.READ
        return _Decision.STAYS

    def _content_releases(self, frame: _Frame[D], name: str, own: Meta, relative: str) -> bool:
        """Whether reading the companion ``name``, examined as ``own``, shows no resource fork.

        With certainty, the very file examined, unchanged (see
        :meth:`~junk_cleaner._remove_empty._Walk._read_fork`). A reading
        that failed, or that another program held beyond the limits (see
        ``Backend.read_at``), keeps it, and is reported.
        """
        try:
            return self.walk._read_fork(frame, name, own)
        except OSError as error:
            self._fail(_io_error(self.walk._shown(relative), error))
            return False

    def _accompanied_released(self, frame: _Frame[D], name: str, rule: Rule) -> _Accompanied:
        """What the file that the companion ``name`` of the rule ``rule`` accompanies says of it.

        Released if it is gone, or a regular file that is junk, stored under
        exactly the name the companion implies (the folder's names listed
        once for all its companions); listed if it is a file or a folder on
        the list of reboot operations (a folder there takes its contents with
        it at the restart: the second hostile review of 0.4.0 found the
        companion of a listed folder read and deleted off macOS); staying
        otherwise, a folder included, since a cleaning removes no folder (a
        ``._@eaDir`` beside an ``@eaDir`` that stays: a minor finding of the
        hostile review of 0.4.0). Raises :class:`OSError` where it cannot be
        looked at.
        """
        # _classify_aged gives a Companion verdict only to a name with a
        # target, so the empty default never decides anything.
        target = _companion_target(rule, os.fsencode(name)) or b""
        accompanied = os.fsdecode(target)
        try:
            meta = self._backend.stat_at(frame.directory, accompanied)
        except FileNotFoundError:
            return _Accompanied.RELEASED
        if self.walk._held_for_restart(frame, accompanied, meta):
            return _Accompanied.LISTED
        if meta.kind is not FileKind.REGULAR_FILE:
            return _Accompanied.STAYS
        # The file found must be stored under exactly that name: on a
        # case-insensitive volume another spelling is another name.
        if not self.walk._stored(frame, accompanied) or not self._file_is_junk(
            frame, accompanied, meta
        ):
            return _Accompanied.STAYS
        return _Accompanied.RELEASED

    def _file_is_junk(self, frame: _Frame[D], name: str, meta: Meta) -> bool:
        """Whether the regular file ``name`` of the folder of ``frame`` is junk to the cleaning.

        For the companion that accompanies it: by its name and age (examined
        as ``meta``), its own companion or describer settled in turn (a
        companion of it read off macOS only once its quiet period has
        passed). Raises :class:`OSError` where something cannot be looked
        at. Its caller, :meth:`_accompanied_released`, has made sure that it
        is not on the list of reboot operations (which would keep it, and its
        companion).
        """
        judge = self._judge
        encoded = os.fsencode(name)
        verdict = _classify_aged(encoded, judge, judge.age_from(meta.modified, meta.newest))
        if verdict.verdict is Verdict.JUNK:
            return True
        if verdict.verdict is Verdict.COMPANION and verdict.rule is not None:
            accompanied = self._accompanied_released(frame, name, verdict.rule)
            if accompanied is not _Accompanied.STAYS:
                return accompanied is _Accompanied.RELEASED
            return (
                _fork_checked(verdict.rule, judge.host)
                and _quiet(judge, meta.newest)
                and self.walk._fork_is_empty_at(frame, name, meta)
            )
        if verdict.verdict is Verdict.DESCRIBER:
            return _describer_released(encoded, self._neighbours(frame), judge, folders_stay=True)
        return False

    def _describer_goes(self, frame: _Frame[D], name: str, relative: str) -> bool:
        """Whether the describer ``name`` (a file, or a describer folder) of ``frame`` goes.

        Judged whole on a fresh listing of its folder (see
        :func:`~junk_cleaner._is_junk._describer_released`: every subfolder
        stays and keeps it). A folder that cannot be listed keeps it, and is
        recorded.
        """
        try:
            entries = self._neighbours(frame)
        except OSError as error:
            self._fail(_io_error(self.walk._shown(relative), error))
            return False
        return _describer_released(os.fsencode(name), entries, self._judge, folders_stay=True)

    def _neighbours(self, frame: _Frame[D]) -> list[_Neighbour]:
        """Every entry of the folder of ``frame`` now, with its kind and times.

        Read relative to its handle without following anything; an entry
        gone since it was listed no longer counts. Raises :class:`OSError`
        where the folder cannot be listed or an entry examined.
        """
        entries: list[_Neighbour] = []
        for name in self._backend.list(frame.directory):
            try:
                meta = self._backend.stat_at(frame.directory, name)
            except FileNotFoundError:
                continue
            kept = meta.kind is FileKind.REGULAR_FILE and self.walk._held_for_restart(
                frame, name, meta
            )
            entries.append(
                _Neighbour(os.fsencode(name), meta.kind, meta.newest, meta.modified, kept)
            )
        return entries

    # --- Folders -------------------------------------------------------------------

    def _folder(self, frame: _Frame[D], name: str, meta: Meta, relative: str) -> _Frame[D] | None:
        """Deal with a folder: enter it when the cleaning may (see the module docs); keep it."""
        if not self.walk.recursive:
            return None
        # Inside a junk folder every folder is entered, as junk, whatever its
        # name (the owner's decision 2: an unsafe-named folder inside a junk
        # folder included). Elsewhere the one judgement of folder names
        # decides.
        junk = frame.junk
        if not junk:
            verdict = _classify_directory_bytes(os.fsencode(name), self._judge.host).verdict
            if verdict is Verdict.UNSAFE:
                return None
            if verdict is Verdict.DESCRIBER and not self._describer_goes(frame, name, relative):
                return None
            junk = verdict in (Verdict.JUNK, Verdict.DESCRIBER)
        return self._enter(frame, name, meta, relative, junk=junk)

    def _enter(
        self, frame: _Frame[D], name: str, meta: Meta, relative: str, *, junk: bool
    ) -> _Frame[D] | None:
        """Open the folder ``name`` of the folder of ``frame``, examined as ``meta``, to walk it.

        Unless it lies on another file system (never crossed), cannot be
        opened or listed (recorded), or was replaced between its examination
        and its opening (recorded). The handle opened is closed on every
        outcome but the frame returned, which holds it, an interrupt
        included (finding PC4).
        """
        if _crosses(frame.meta, meta):
            return None
        shown = self.walk._shown(relative)
        try:
            child = self._backend.open_dir_at(frame.directory, name)
        except FileNotFoundError:
            return None
        except OSError as error:
            self._fail(_opening_error(shown, error))
            return None
        entered: _Frame[D] | None = None
        try:
            entered = self._opened(frame, child, name, meta, relative, junk=junk)
        finally:
            if entered is None:
                # The backend read as an attribute, not through the property
                # (see _backend), and its own close: no interrupt can come
                # between the decision and the closing.
                self.walk.backend.close(child)
        return entered

    def _opened(  # noqa: PLR0913 - the folder above, the folder opened, and what it was
        self, frame: _Frame[D], child: D, name: str, meta: Meta, relative: str, *, junk: bool
    ) -> _Frame[D] | None:
        """Make sure of the folder just opened as ``child``, and list it into a frame.

        What opened is compared with its parent again (a file system mounted
        on it meanwhile is never crossed) and with what was examined (a
        folder put in its place is not judged by a name that is not its
        own). None, the failure recorded where there is one, if it is not to
        be walked.
        """
        shown = self.walk._shown(relative)
        try:
            opened = self._backend.stat_dir(child)
        except OSError as error:
            self._fail(_io_error(shown, error))
            return None
        if _crosses(frame.meta, opened):
            return None
        if _differ(meta.inode, opened.inode):
            self._fail(JunkCleanerIOError(None, _REPLACED, shown))
            return None
        # A folder of the operating system or of installed software, by its
        # identity, is never entered (decision S2; see junk_cleaner._system_folders),
        # nor a folder of a share that a target may not be reached through, as a
        # FUSE client shows it: both passed by.
        protected, identity = self.walk.protected, (opened.device, opened.inode)
        at = os.path.join(self.walk.at, relative) if relative else self.walk.at
        if protected.holding(*identity) is not None or protected.entered(at, identity) is not None:
            return None
        try:
            entries = self.walk._list_ordered(child, _Phase.REMOVE, junk=junk)
        except OSError as error:
            self._fail(_io_error(shown, error))
            return None
        # The root of an installation of Windows, told by its entries, is
        # passed by, as a folder of the system is (see junk_cleaner._system_folders).
        installation = protected.installations and _holds_windows(self.walk.backend, child, entries)
        return None if installation else _Frame(child, opened, name, relative, entries, junk=junk)


# --- Roots ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SystemRoot:
    """A root of the system, as a cleaning compares a root with it (see :func:`_is_system_root`).

    As the Rust crate's ``SystemRoot``.
    """

    key: str | None
    """Its key (see :func:`_root_key`)."""
    device: int | None
    """Its device, as the backend sees it, where known."""
    inode: int | None
    """Its identity on that device, as the backend sees it, where known."""


def _root_key(path: str | bytes) -> str | None:
    r"""The key that the root of a file system is compared by, from a path on it.

    ASCII letters in lower case: ``/`` for the root of POSIX; a drive's
    letter and colon (``c:``) for a path on a drive, written plainly,
    verbatim (``\\?\C:\``) or in the form of the NT namespace (``\??\C:\``);
    ``\\server\share`` for a path on a share, written plainly or verbatim
    (``\\?\UNC\server\share``); and the volume's name for a verbatim path of
    a volume (``volume{…}``). None for any other path, which no root of the
    system is compared equal with by its spelling. Both separators are read,
    on every platform, so that the decision is tested everywhere. As the
    Rust crate's ``root_key``.
    """
    text = os.fsdecode(path)
    # Nothing but slashes: no generator left unfinished, which an interrupt
    # at its closing would be lost in.
    if text and not text.strip("/"):
        return "/"
    lowered = "".join(
        "\\" if character == "/" else character.lower() if character.isascii() else character
        for character in text
    )
    verbatim = next(
        (lowered[len(prefix) :] for prefix in ("\\\\?\\", "\\??\\") if lowered.startswith(prefix)),
        None,
    )
    if verbatim is not None:
        unc = verbatim.startswith("unc\\")
        rest = verbatim[4:] if unc else verbatim
    else:
        unc = lowered.startswith("\\\\")
        rest = lowered[2:] if unc else lowered
    if unc:
        server, _, below = rest.partition("\\")
        share = below.split("\\")[0]
        if not (server and share):
            return None
        return f"\\\\{server}\\{share}"
    drive = rest[:2]
    if drive[1:] == ":" and drive[:1].isascii() and drive[:1].isalpha():
        return drive
    if verbatim is not None:
        return rest.split("\\")[0] or None
    return None


def _is_system_root(
    root: str | bytes, identity: tuple[int | None, int | None], systems: Sequence[_SystemRoot]
) -> bool:
    r"""Whether the root of a file system written ``root``, of ``identity``, is the system's.

    ``identity`` is its device and its identity on that device; ``systems``
    the roots of the system. It is, if its key is a system root's (see
    :func:`_root_key`), or if it is the same directory: on the same device,
    with the same identity on it (``subst X: C:\``, or the share
    ``\\localhost\C$\``, is the root of ``C:``; ``subst Q: C:\stuff``, the
    same volume but another directory, is not). A root on another device is
    not. It fails closed: a root is taken for the system's where its device
    or the system root's is unknown, or, on the same device, either identity
    on it is; and every root is, where no root of the system is known. As
    the Rust crate's ``is_system_root``.
    """
    key = _root_key(root)
    device, inode = identity

    def same(system: _SystemRoot) -> bool:
        """Whether ``root`` is the root ``system``."""
        if key is not None and key == system.key:
            return True
        if device is None or system.device is None:
            return True
        return device == system.device and (
            inode is None or system.inode is None or inode == system.inode
        )

    return not systems or any(same(system) for system in systems)


if sys.platform == "win32":  # pragma: windows only

    def _system_root_paths() -> list[str]:
        """The roots of the system on Windows, as it reports them (see ``_windows_roots``)."""
        from ._windows import _windows_roots, native  # noqa: PLC0415 - Windows alone

        return _windows_roots(native().windows_directory, os.environ)

else:  # pragma: not windows

    def _system_root_paths() -> list[str]:
        """The root of the system on POSIX: ``/``."""
        return ["/"]


def _system_volume_paths(platform: str = sys.platform) -> list[str]:
    """The roots of the system that a target below a parent is compared with by its identity.

    Those of :func:`_system_root_paths`, and on macOS the root of the data
    volume, ``/System/Volumes/Data``, which holds ``/Users``, ``/Library``
    and ``/private/var`` behind firmlinks (finding S1 of the hostile review
    of 0.4.0: it, and a Linux bind mount of ``/``, were cleaned as any
    folder). As the Rust crate's ``system_volumes``.
    """
    data = ["/System/Volumes/Data"] if platform == "darwin" else []
    return [*_system_root_paths(), *data]


def _system_roots(backend: Backend[D], paths: Sequence[str] | None = None) -> list[_SystemRoot]:
    """The roots of the system, each with its key and its identity as ``backend`` sees it.

    Those of ``paths`` (by default :func:`_system_root_paths`). The identity
    is unknown where the root cannot be examined, which
    :func:`_is_system_root` takes for the system's (it fails closed).
    """
    roots: list[_SystemRoot] = []
    for path in _system_root_paths() if paths is None else paths:
        try:
            meta = backend.stat_path(path)
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            roots.append(_SystemRoot(_root_key(path), None, None))
        else:
            roots.append(_SystemRoot(_root_key(path), meta.device, meta.inode))
    return roots


def _clean_root(  # noqa: PLR0913 - a root, how it is judged, and the roots of the system
    backend: Backend[D],
    shown: str,
    root: str,
    *,
    judge: _Judge,
    recursive: bool,
    remove: bool,
    systems: Sequence[_SystemRoot],
    pending: _Pending,
    protected: Protected,
) -> CleanOutcome:
    r"""Clean the root of a file system ``root`` (named ``shown``), which has no parent.

    Opened directly, refused if it is a root of the system (one of
    ``systems``; see "Roots" in the module docs), or, by its identity and
    its path, one of the folders of the system ``protected`` or a root
    reached through a share of this computer (``\\localhost\C$\``: see
    :meth:`~junk_cleaner._system_folders.Protected.refuse`; the second
    review of 0.4.0: a root never met them), before it is listed; and walked
    with the root itself in the place of a parent, the files of ``pending``
    kept, never entering the folders of ``protected``. As the Rust crate's
    ``run_root``.
    """
    try:
        directory = backend.open_dir(root)
    except (OSError, ValueError) as error:
        if isinstance(error, (FileNotFoundError, NotADirectoryError)):
            raise PathNotFoundError(shown) from error
        raise _opening_error(shown, error) from error
    # Held from the next instruction on (finding PC4).
    try:
        try:
            opened = backend.stat_dir(directory)
        except OSError as error:
            raise _io_error(shown, error) from error
        if _is_system_root(root, (opened.device, opened.inode), systems):
            raise JunkCleanerIOError(errno.EINVAL, _ROOT_CLEANED, shown)
        # A root is refused as any target is (decision S2): by its identity,
        # by its path, and as a share of this computer.
        protected.refuse(shown, root, (opened.device, opened.inode), examine)
        # Where folders are not pinned, the root is looked at by its path
        # before each deletion, as a parent would be.
        place = _Place(root, opened.device, opened.inode, shown)
        walk = _Walk(
            backend,
            shown,
            recursive,
            place,
            backend.effective_uid(),
            judge=judge,
            pending=pending,
            cleaning=True,
            protected=protected,
            at=root,
        )
        cleaning = _Cleaning(walk, remove)
        try:
            entries = walk._list_ordered(directory, _Phase.REMOVE, junk=False)
        except OSError as error:
            raise _io_error(shown, error) from error
        cleaning.walk_tree(None, _Frame(directory, opened, "", "", entries))
    finally:
        backend.close(directory)
    return _outcome(cleaning)


def _outcome(cleaning: _Cleaning[D]) -> CleanOutcome:
    """What ``cleaning`` removed, or the failure that holds it and every failure it met."""
    outcome = CleanOutcome(
        tuple(cleaning.removed), unsafe_suspended=cleaning.walk.judge.unsafe_suspended
    )
    if cleaning.failures:
        raise IncompleteCleanError(outcome, tuple(cleaning.failures))
    return outcome


def _open_root(
    walk: _Walk[D],
    parent: D,
    name: str,
    examined: Meta,
    volumes: Sequence[_SystemRoot] = (),
) -> _Frame[D]:
    """Open the directory to clean, never following a link, and return its frame.

    The directory opened must be the one ``examined`` (a directory put in
    its place in between is refused, not judged by a name that is not its
    own), none of the roots of the system ``volumes`` by its identity
    (finding S1), and neither one of the folders of the operating system or
    of installed software nor inside one (decision S2: see
    :meth:`~junk_cleaner._system_folders.Protected.refuse`), before it is
    listed, as the Rust crate refuses it (the second review of 0.4.0: it was
    refused only once it had been listed); it is then listed in the order of
    the walk. Unlike a removal's,
    it may be the root of a mounted volume. The directory is closed on
    anything raised before its frame is returned, an interrupt included;
    from then on the caller holds it.
    """
    backend, shown = walk.backend, walk.display
    try:
        root = backend.open_dir_at(parent, name)
    except FileNotFoundError as error:
        raise PathNotFoundError(shown) from error
    except OSError as error:
        raise _opening_error(shown, error) from error
    try:
        return _root_frame(walk, root, name, examined, volumes)
    except BaseException:
        backend.close(root)
        raise


def _root_frame(
    walk: _Walk[D],
    root: D,
    name: str,
    examined: Meta,
    volumes: Sequence[_SystemRoot] = (),
) -> _Frame[D]:
    """The frame of the directory to clean, just opened as ``root`` (see :func:`_open_root`)."""
    shown = walk.display
    try:
        opened = walk.backend.stat_dir(root)
    except OSError as error:
        raise _io_error(shown, error) from error
    if _differ(examined.inode, opened.inode):
        raise JunkCleanerIOError(None, _REPLACED, shown)
    # A root of the system under another path: the very directory, by its
    # identity, whatever the path that reached it (finding S1).
    if _is_system_volume((opened.device, opened.inode), volumes):
        raise JunkCleanerIOError(errno.EINVAL, _SYSTEM_VOLUME_CLEANED, shown)
    # A folder of the operating system or of installed software, or one inside
    # it (decision S2), after the roots of the system, whose refusal says more
    # of what it is, and before anything of it is read.
    place = os.path.join(walk.place.path, name)
    walk.protected.refuse(shown, place, (opened.device, opened.inode), examine)
    try:
        entries = walk._list_ordered(root, _Phase.REMOVE, junk=False)
    except OSError as error:
        raise _io_error(shown, error) from error
    # The target is judged entry by entry, whatever its own name.
    return _Frame(root, opened, name, "", entries)


def _is_system_volume(
    identity: tuple[int | None, int | None], systems: Sequence[_SystemRoot]
) -> bool:
    """Whether the directory of ``identity`` is one of the roots of the system ``systems``.

    By its identity alone: on the same device, with the same identity on
    it, both known (finding S1 of the hostile review of 0.4.0). A root of
    the system whose identity cannot be had matches nothing here: every
    target lies below one, and refusing them all would refuse every
    cleaning; the identity of ``/`` can always be had, and a data volume
    that cannot be examined is not there. As the Rust crate's
    ``is_system_volume``.
    """
    device, inode = identity
    return any(
        device is not None
        and inode is not None
        and (device, inode) == (system.device, system.inode)
        for system in systems
    )


def _clean(  # noqa: PLR0913 - a tree, whether it is cleaned, and how it is judged
    backend: Backend[D],
    path: PathArg,
    *,
    recursive: bool,
    unsafe: bool,
    remove: bool,
    host: Platform | _Running | None = _Running.PLATFORM,
    now: int | None = None,
    reboot: Sequence[str] | _Running | None = _Running.PLATFORM,
    systems: Sequence[_SystemRoot] | None = None,
    volumes: Sequence[_SystemRoot] | None = None,
    protected: Protected | None = None,
) -> CleanOutcome:
    """Clean the directory at ``path`` (or, unless ``remove``, check what a cleaning would remove).

    Through ``backend``, as a judge of ``unsafe`` judges: ``host`` is the
    platform judged for (by default the platform the package runs on, which
    only the public functions use; the tests give it, so that every
    platform's judgement is tested on every platform) and ``now``
    (nanoseconds since the Unix epoch) the time against which the ages of
    files are reckoned (by default the clock's, read once). ``reboot`` is
    Windows' list of operations pending at the next restart (see
    :mod:`junk_cleaner._pending`), read once, through ``backend``, ``systems`` the
    roots of the system (by default the system's own; see
    :func:`_system_roots`), ``volumes`` those that a target below a
    parent is compared with by its identity (by default those of
    :func:`_system_volume_paths`), and ``protected`` the folders of the
    operating system and of installed software (decision S2: by default this
    system's; see :mod:`junk_cleaner._system_folders`). As the Rust crate's
    ``clean::run``.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotADirectoryError: ``path`` is not a directory.
        ContainsNonJunkError: The target is, or lies inside, an unsafe folder;
            nothing was removed.
        JunkCleanerIOError: The target is the root of the system (by its path,
            or, below a parent, by its identity), is or lies inside a folder of
            the operating system or of installed software, or could not be
            opened or listed; nothing was removed.
        IncompleteCleanError: The cleaning met failures, and went on; it
            holds what was removed (or would be) and every failure.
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
    # A link given with a trailing separator names the directory it leads
    # to, as POSIX resolves it: a cleaning removes no folder.
    target = _resolve_target(shown, through_links=True)
    if isinstance(target, str):
        return _clean_root(
            backend,
            shown,
            target,
            judge=judge,
            recursive=recursive,
            remove=remove,
            systems=_system_roots(backend) if systems is None else systems,
            pending=pending,
            protected=protected,
        )
    parent_path, name = target
    try:
        parent = backend.open_dir(parent_path)
    except (OSError, ValueError) as error:
        # A parent that does not exist, or is not a directory, means the
        # target cannot exist either; one that cannot be pinned is held by
        # another program (see _opening_error).
        if isinstance(error, (FileNotFoundError, NotADirectoryError)):
            raise PathNotFoundError(shown) from error
        raise _opening_error(parent_path, error) from error
    # Held from the next instruction on (finding PC4).
    try:
        # Refused as a removal refuses its target, but for a mount point: the
        # target is never removed, so the root of a mounted volume is cleaned.
        parent_meta, root_meta, location = _open_target(
            backend, shown, parent_path, parent, name, mounted=True
        )
        place = _Place(location, parent_meta.device, parent_meta.inode, parent_path)
        walk = _Walk(
            backend,
            shown,
            recursive,
            place,
            backend.effective_uid(),
            judge=judge,
            pending=pending,
            cleaning=True,
            protected=protected,
            at=os.path.join(location, name),
        )
        cleaning = _Cleaning(walk, remove)
        if volumes is None:
            volumes = _system_roots(backend, _system_volume_paths())
        root = _open_root(walk, parent, name, root_meta, volumes)
        try:
            cleaning.walk_tree(parent, root)
        finally:
            # The backend's own close, a function of C called directly, here
            # and below: no interrupt can come between the decision and the
            # closing (see "Interrupts" in junk_cleaner._remove_empty).
            backend.close(root.directory)
    finally:
        backend.close(parent)
    return _outcome(cleaning)


def clean_dir(path: PathArg, *, recursive: bool = False, unsafe: bool = False) -> CleanOutcome:
    r"""Remove the junk files of the directory at ``path``, and nothing else.

    **No directory is ever removed**, the target included, even an empty
    one.

    - The target must be a directory, and is refused as
      :func:`~junk_cleaner.remove_empty_dir` refuses its target: an unsafe
      folder in any ASCII spelling of its name or by a folder pattern, by its
      identity, or a folder inside an unsafe folder. The root of a drive, a
      share or a volume (``E:\``, ``\\server\share\``) is cleaned like any
      folder; only the root of the system is refused (``/`` on POSIX, and
      the root of the drive that holds Windows), where a recursive cleaning
      would sweep the operating system.
    - Without ``recursive``, only the target's own entries are judged: no
      subfolder is entered, junk folders included.
    - With it, every subfolder is entered, except unsafe folders (never
      entered, but inside a junk folder), folders on another device or mount
      (never crossed into), and links and junctions (never followed). Inside
      a junk folder (``__pycache__``) met below the target every file is
      removed, at any depth, whatever its name, and every folder entered and
      kept, one named like an unsafe folder included; a junk folder named as
      the target is judged entry by entry, like any target. A describer
      (``.DS_Store``; the folders ``.AppleDouble`` and ``@eaDir``) is judged
      whole: it goes only once every other entry of its folder is gone or
      junk (a junk file whose deletion failed counts as junk) and the folder
      holds no other subfolder (which stays, and may be described); a
      describer folder that goes so is emptied of its files and kept.
    - Elsewhere a file is judged as :func:`~junk_cleaner.is_junk_file`
      judges it: by its name, its age where a rule judges age (``.tmp``), the
      ``unsafe`` option (suspended, and said so in the outcome's
      ``unsafe_suspended``, where Windows' list of operations pending at the
      next restart cannot be read), the file a companion accompanies, and the platform
      (on macOS ``.DS_Store`` and ``._NAME`` keep their protection; on every
      other platform ``.DS_Store`` is plain junk, and a ``._NAME`` beside a
      file that stays goes only once it has been left alone for more than
      ten minutes and holds no resource fork with content). A ``._NAME``
      beside a folder stays, as every folder does; so does the companion of
      a file on Windows' list of reboot operations.
    - The target is refused if it is a root of the system under another
      path, by its identity: a Linux bind mount of ``/``, or on macOS the
      root of the data volume, ``/System/Volumes/Data``.
    - The target is refused if it is, or lies inside, a folder of the
      operating system or of installed software, compared by identity and
      by canonical path (``C:\Windows``, ``C:\Program Files`` and
      ``C:\ProgramData`` as Windows and its environment name them;
      ``/System``, ``/Library``, ``/usr``, ``/private`` but for the users'
      temporary folders, ``/Applications`` and ``/opt`` on macOS; ``/usr``,
      ``/etc``, ``/var`` and the like on Linux: see
      :mod:`junk_cleaner._system_folders`), and a folder with the identity
      of one of them is never entered.

    On failure the cleaning carries on: a file that cannot be removed is
    skipped, a folder that cannot be entered is skipped, a folder that moved
    or was replaced while the cleaning was inside it is never entered again
    (its failure says "it was moved or replaced while it was being
    cleaned"), and the cleaning goes on everywhere else; each file is removed or
    untouched, never half-removed. If anything failed,
    :class:`~junk_cleaner.IncompleteCleanError` is raised, which holds what
    was removed and every failure with its path and cause. This differs
    deliberately from :func:`~junk_cleaner.remove_empty_dir`, which stops at
    its first unforeseen failure.

    Nothing that is not junk is ever removed, and no directory at all: every
    entry is examined relative to its folder's handle, never following a
    link, and judged again as it is removed; nothing is deleted in a folder
    that has left the tree. See the README for the remaining window.

    Args:
        path: The directory to clean.
        recursive: Whether to enter subfolders (keyword only).
        unsafe: Whether overridable unsafe files count as junk (keyword
            only).

    Returns:
        The files removed.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotADirectoryError: ``path`` is not a directory (a symbolic link to
            one is not one).
        ContainsNonJunkError: The target is, or lies inside, a folder listed
            as unsafe; nothing was removed.
        JunkCleanerIOError: The target is the root of the system (by its path,
            or, below a parent, by its identity), is or lies inside a folder of
            the operating system or of installed software, or could not be
            opened or listed; nothing was removed.
        IncompleteCleanError: The cleaning met failures, and went on.
    """
    return _clean(_default_backend(), path, recursive=recursive, unsafe=unsafe, remove=True)


def check_clean(path: PathArg, *, recursive: bool = False, unsafe: bool = False) -> CleanOutcome:
    """Check what :func:`clean_dir` would remove from the directory at ``path``, removing nothing.

    It walks the same way, and reports the files that would be removed and
    every failure that can be predicted (a folder that this process may not
    write, in the system's words; flags, sticky directories, access control
    lists, and on Windows the refusals that the check of a removal
    predicts). It opens, reads and closes, and never asks the system to
    delete, mark or write anything; off macOS it reads the ``._NAME`` files
    that their content may release, as the cleaning reads them.

    Args:
        path: The directory to check.
        recursive: Whether to enter subfolders (keyword only).
        unsafe: Whether overridable unsafe files count as junk (keyword
            only).

    Returns:
        The files that would be removed.

    Raises:
        As :func:`clean_dir`; :class:`~junk_cleaner.IncompleteCleanError`
        holds the files that would be removed and the failures predicted.
    """
    return _clean(_default_backend(), path, recursive=recursive, unsafe=unsafe, remove=False)
