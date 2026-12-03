# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The exceptions of the package.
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

"""The exceptions of junk-cleaner.

Every exception derives from :class:`JunkCleanerError`. Those that describe
an operating-system condition also derive from the matching built-in
exception, so that code written against the standard library catches them:
:class:`PathNotFoundError` is a :class:`FileNotFoundError`, and
:class:`JunkCleanerIOError` an :class:`OSError`.

Every exception survives :mod:`pickle` and :mod:`copy` with its attributes
and its message, so that it can cross the boundary of a process (a
``concurrent.futures.ProcessPoolExecutor`` that checks many trees, for
example). As for every Python exception, the chained ``__cause__`` and the
traceback are not pickled: an :class:`IncompleteRemovalError` unpickled has
no ``__cause__``. Across a ``ProcessPoolExecutor`` the cause survives as
text alone: the pool sets the ``__cause__`` of the exception it raises in
the parent to a ``concurrent.futures.process._RemoteTraceback``, whose text
is the worker's traceback, the cause's type and message included
(``JunkCleanerIOError: [Errno 1] Operation not permitted: 't/a.temp'``),
never the cause itself. The failures of an :class:`IncompleteCleanError`
are attributes, and cross with it, each with its own message.
"""

from __future__ import annotations

import builtins
import enum
import errno
import os
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ._clean_dir import CleanOutcome
    from ._data import Rule
    from ._is_junk import FileKind
    from ._remove_empty import RemoveOutcome


class NonJunkReason(enum.StrEnum):
    """Why an entry met during a removal is not junk, and so blocks it."""

    UNLISTED = "unlisted"
    """A regular file whose name matches no rule."""
    UNSAFE = "unsafe"
    """A regular file or a directory whose name matches a rule that is not safe."""
    NOT_REGULAR = "not-regular"
    """Something other than a regular file or a directory, such as a link."""
    SUBDIRECTORY = "subdirectory"
    """A directory, met by a removal that is not recursive."""
    MOUNT_POINT = "mount-point"
    """A directory on another file system, which a removal never enters."""
    ACCOMPANIES = "accompanies"
    """A companion (``._NAME``) whose file is there and is not junk.

    The file arrived after the tree was checked, and the companion holds its
    metadata, so it stays.
    """
    INSIDE_UNSAFE = "inside-unsafe"
    """The directory to remove lies inside a directory listed as not safe (``.Trashes``)."""
    NAMED_STREAMS = "named-streams"
    """A directory that carries named data streams (``folder:notes.txt``), on Windows.

    They are not entries, so no rule can judge them, and they may hold data
    that is not junk; removing the directory would remove them with it.
    Only Windows reports them (a file's streams go with the file, which is
    judged by its name).
    """
    UNSAFE_SUSPENDED = "unsafe-suspended"
    """An unsafe file that the unsafe option would have let go, had it not been suspended.

    Windows' list of operations pending at the next restart could not be
    read, which suspends the unsafe option's overridable rules for the call
    (only safe junk goes: it fails closed). The error names the unsafe rule.
    As the Rust crate's ``NonJunkReason::UnsafeSuspended``.
    """
    PENDING_REBOOT = "pending-reboot"
    """A file that Windows' list of operations pending at the next restart names.

    The registry value ``PendingFileRenameOperations``, where ``MoveFileEx``
    with ``MOVEFILE_DELAY_UNTIL_REBOOT`` registers a file to be renamed or
    deleted when the computer next starts (an installer's library staged to
    replace one in use, Windows Update): such a file is never junk, whatever
    its name or age (the owner's decision 15 of 2nd December 2026). Only
    Windows reports it.
    """


class JunkCleanerError(Exception):
    """Base exception for junk-cleaner."""


class DataError(JunkCleanerError):
    """The canonical data shipped with the package is invalid, or cannot be read.

    This can only happen if the package was built from data that fails the
    schema, or if its data files were damaged or left out; the message
    names the file and, where there is one, the entry.
    """


class PathNotFoundError(JunkCleanerError, FileNotFoundError):
    """The given path does not exist (or runs through something that is not a directory)."""

    def __init__(self, path: str) -> None:
        """Record the path that does not exist."""
        super().__init__(errno.ENOENT, "path does not exist", path)

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from the path alone, which is all the constructor takes."""
        # BaseException would rebuild from self.args, which hold the error
        # number and the message too, and which this constructor refuses.
        return (type(self), (self.filename,), self.__dict__)


class NotAFileError(JunkCleanerError):
    """The given path exists but is not a regular file.

    Attributes:
        path: The path given.
        kind: What the path is instead.
    """

    def __init__(self, path: str, kind: FileKind) -> None:
        """Record the path and its kind."""
        self.path = path
        self.kind = kind
        super().__init__(f"not a regular file: '{path}' is a {kind}")

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from the path and the kind, as the constructor takes them."""
        return (type(self), (self.path, self.kind), self.__dict__)


class JunkCleanerIOError(JunkCleanerError, OSError):
    """An operating-system error on a path; ``errno``, ``strerror`` and ``filename`` say which.

    ``errno`` is None for a refusal that has no error number of the
    operating system behind it ("it was replaced while it was being
    examined"), as the Rust crate reports such a refusal through
    ``io::Error::other``.
    """

    def __str__(self) -> str:
        """Describe the error as OSError does, without an error number that is not there."""
        if self.errno is None and self.strerror is not None:
            if self.filename is None:
                return str(self.strerror)
            return f"{self.strerror}: {self.filename!r}"
        return super().__str__()


class NotADirectoryError(JunkCleanerError, builtins.NotADirectoryError):
    """The given path exists but is not a directory.

    A symbolic link to a directory is not a directory: links are never
    followed. The name is the brief's; the class is also the built-in
    :class:`NotADirectoryError`, so ``except builtins.NotADirectoryError``
    catches it. It is not in the package's ``__all__``, so that
    ``from junk_cleaner import *`` never hides the built-in of that name.

    Attributes:
        kind: What the path is instead.
    """

    def __init__(self, path: str, kind: FileKind) -> None:
        """Record the path and its kind."""
        self.kind = kind
        super().__init__(errno.ENOTDIR, f"not a directory, it is a {kind}", path)

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from the path and the kind, as the constructor takes them."""
        return (type(self), (self.filename, self.kind), self.__dict__)


def _explain(reason: NonJunkReason, rule: Rule | None, kind: FileKind | None) -> str:  # noqa: PLR0911
    """Explain a reason in the words the Rust crate uses (``NonJunkReason``'s ``Display``).

    One return per reason keeps each wording on its own line, as the Rust
    ``match`` does.
    """
    if rule is not None:
        if reason is NonJunkReason.UNSAFE:
            text = f"{rule} lists it as {rule.category}, but not as safe to delete"
            return f"{text}: {rule.note}" if rule.note else text
        if reason is NonJunkReason.ACCOMPANIES:
            return (
                f"{rule} makes it the companion of a file that is there and is not junk, "
                "whose metadata it holds"
            )
        if reason is NonJunkReason.INSIDE_UNSAFE:
            text = f"it lies inside a directory listed as not safe to delete ({rule})"
            return f"{text}: {rule.note}" if rule.note else text
        if reason is NonJunkReason.UNSAFE_SUSPENDED:
            return (
                f"{rule} lists it as {rule.category}; the unsafe option would let it go, but it "
                "is suspended: the system's list of files to rename or delete at the next "
                "restart could not be read"
            )
    if reason is NonJunkReason.NOT_REGULAR:
        return f"it is a {kind}, and only regular files are junk"
    if reason is NonJunkReason.SUBDIRECTORY:
        return "it is a subdirectory, and the removal is not recursive"
    if reason is NonJunkReason.MOUNT_POINT:
        return "it is the mount point of another file system, which is never crossed"
    if reason is NonJunkReason.NAMED_STREAMS:
        return (
            "it carries named data streams, which are not entries "
            "and may hold data that is not junk"
        )
    if reason is NonJunkReason.PENDING_REBOOT:
        return "it is named in the system's list of files to rename or delete at the next restart"
    return "its name matches no junk rule"


class ContainsNonJunkError(JunkCleanerError):
    """A directory tree holds an entry that is not junk, so it was not removed.

    Attributes:
        path: The entry, as the path given joined with the entry's path
            within the tree (for the directory to remove itself, the path
            as given).
        entry_name: The name of the entry: the name listed in its directory,
            or, for the directory to remove itself, the name it resolved to
            (so ``.Trashes`` for ``vol/.Trashes/`` and for
            ``vol/.Trashes/501/..``).
        reason: Why the entry is not junk.
        rule: For an unsafe entry, the rule that lists it; for a companion,
            its companion rule; for an entry inside an unsafe directory, the
            rule of that directory.
        kind: For something that is not a regular file, what it is.
    """

    def __init__(
        self,
        path: str,
        reason: NonJunkReason,
        *,
        rule: Rule | None = None,
        kind: FileKind | None = None,
        entry_name: str | None = None,
    ) -> None:
        """Record the entry and why it is not junk.

        ``entry_name`` defaults to the last component of ``path``, which is
        the entry's name whenever ``path`` ends in it.
        """
        self.path = path
        self.entry_name = os.path.basename(path) if entry_name is None else entry_name
        self.reason = reason
        self.rule = rule
        self.kind = kind
        super().__init__(f"found non-junk entry '{path}': {_explain(reason, rule, kind)}")

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild through the constructor, whose keyword arguments pickle cannot pass."""
        return (
            _rebuild_contains_non_junk,
            (type(self), self.path, self.reason, self.rule, self.kind, self.entry_name),
            self.__dict__,
        )


def _rebuild_contains_non_junk(  # noqa: PLR0913, PLR0917 - every attribute of the error
    cls: type[ContainsNonJunkError],
    path: str,
    reason: NonJunkReason,
    rule: Rule | None,
    kind: FileKind | None,
    entry_name: str,
) -> ContainsNonJunkError:
    """Rebuild a :class:`ContainsNonJunkError` (or a subclass) for :mod:`pickle` and :mod:`copy`."""
    return cls(path, reason, rule=rule, kind=kind, entry_name=entry_name)


class IncompleteRemovalError(JunkCleanerError):
    """A removal began and stopped before it finished.

    The tree changed, or the system refused an operation that could not be
    predicted. Only junk was removed. ``__cause__`` says why it stopped, in
    the process that raised it; pickled, the error keeps ``removed`` and its
    message but not its cause, which a ``ProcessPoolExecutor`` carries as
    the text of the worker's traceback alone (see the module docs).

    Attributes:
        removed: What had been removed when the removal stopped.
    """

    def __init__(self, removed: RemoveOutcome) -> None:
        """Record what had been removed."""
        self.removed = removed
        super().__init__(f"removal stopped after removing {removed}")

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from the counts, as the constructor takes them."""
        return (type(self), (self.removed,), self.__dict__)


class IncompleteCleanError(JunkCleanerError):
    """A cleaning met failures, and carried on.

    Raised by :func:`~junk_cleaner.clean_dir` and, for the failures it
    predicts, by :func:`~junk_cleaner.check_clean`: the cleaning removed
    every other junk file it could (or, from the check, would remove them),
    and each failure says what failed and why. Each file was removed or left
    untouched; no directory was removed. This differs deliberately from
    :func:`~junk_cleaner.remove_empty_dir`, which stops at its first failure
    that its check could not foresee (the owner's decisions 3 and 5 of 2nd
    December 2026). As the Rust crate's ``JetsamError::IncompleteClean``,
    in its words: ``cleaning met 1 failure``, ``cleaning met 2 failures``.

    Attributes:
        cleaned: What was removed (or, from the check, would be).
        failures: Every failure, in the order met, each an exception of its
            own with the path concerned and its cause
            (:class:`JunkCleanerIOError` for a file that could not be
            removed, a folder that could not be entered, or one that moved
            or was replaced while the cleaning was inside it).
    """

    def __init__(self, cleaned: CleanOutcome, failures: tuple[JunkCleanerError, ...]) -> None:
        """Record what was removed, and every failure."""
        self.cleaned = cleaned
        self.failures = tuple(failures)
        count = len(self.failures)
        super().__init__(f"cleaning met {count} {'failure' if count == 1 else 'failures'}")

    def __reduce__(self) -> tuple[Any, ...]:
        """Rebuild from the outcome and the failures, as the constructor takes them."""
        return (type(self), (self.cleaned, self.failures), self.__dict__)


def _foreign(error: BaseException) -> bool:
    """Whether ``error``, met where a failure of the file system is caught, is none.

    What a signal handler raises (the second review of 0.4.0: it was recorded
    as a failure, or answered False): a :class:`TimeoutError` without an
    error number, with words or without (``TimeoutError()``,
    ``TimeoutError("timed out")``), which neither the system nor the standard
    library raises for a path (a system's time-out carries ``ETIMEDOUT``);
    or an :class:`OSError` with no error number and no arguments at all
    (``OSError()``). Such an error is no failure to record or to report in
    words of the package's own, and propagates as raised.

    Never an error that carries words alone: the standard library raises
    such errors for a path (Windows' ``realpath`` raises
    ``OSError("_getfinalpathname: embedded null character in path")``), and
    one that a signal handler raises with words (``OSError("Couldn't open
    device!")``, as the documentation of :mod:`signal` shows) cannot be told
    from them, so it is taken for the failure it looks like. Never a
    :class:`ValueError`, nor an error with an error number: every failure of
    a system call, and every refusal of the package, has one or words.
    """
    if not isinstance(error, OSError) or error.errno is not None:
        return False
    return isinstance(error, TimeoutError) or not error.args


def _reraise_foreign(error: BaseException) -> None:
    """Raise ``error`` again if it is foreign (see :func:`_foreign`); return otherwise."""
    if _foreign(error):
        raise error
