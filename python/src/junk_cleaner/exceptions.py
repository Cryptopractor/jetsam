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
"""

from __future__ import annotations

import builtins
import enum
import errno
import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ._data import Rule
    from ._is_junk import FileKind
    from ._remove_empty import RemoveOutcome


class NonJunkReason(enum.StrEnum):
    """Why an entry met during a removal is not junk, and so blocks it."""

    UNLISTED = "unlisted"
    """A regular file whose name matches no rule."""
    UNSAFE = "unsafe"
    """A regular file whose name matches a rule that is not safe."""
    NOT_REGULAR = "not-regular"
    """Something other than a regular file or a directory, such as a link."""
    SUBDIRECTORY = "subdirectory"
    """A directory, met by a removal that is not recursive."""
    MOUNT_POINT = "mount-point"
    """A directory on another file system, which a removal never enters."""


class JunkCleanerError(Exception):
    """Base exception for junk-cleaner."""


class DataError(JunkCleanerError):
    """The canonical data shipped with the package is invalid.

    This can only happen if the package was built from data that fails the
    schema; the message names the file and the entry.
    """


class PathNotFoundError(JunkCleanerError, FileNotFoundError):
    """The given path does not exist (or runs through something that is not a directory)."""

    def __init__(self, path: str) -> None:
        """Record the path that does not exist."""
        super().__init__(errno.ENOENT, "path does not exist", path)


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


class JunkCleanerIOError(JunkCleanerError, OSError):
    """An operating-system error on a path; ``errno``, ``strerror`` and ``filename`` say which."""


class NotADirectoryError(JunkCleanerError, builtins.NotADirectoryError):
    """The given path exists but is not a directory.

    A symbolic link to a directory is not a directory: links are never
    followed. The name is the brief's; the class is also the built-in
    :class:`NotADirectoryError`, so ``except NotADirectoryError`` written
    against either catches it.

    Attributes:
        kind: What the path is instead.
    """

    def __init__(self, path: str, kind: FileKind) -> None:
        """Record the path and its kind."""
        self.kind = kind
        super().__init__(errno.ENOTDIR, f"not a directory, it is a {kind}", path)


def _explain(reason: NonJunkReason, rule: Rule | None, kind: FileKind | None) -> str:
    """Explain a reason in the words the Rust crate uses."""
    if reason is NonJunkReason.UNSAFE and rule is not None:
        text = f"{rule} lists it as {rule.category}, but not as safe to delete"
        return f"{text}: {rule.note}" if rule.note else text
    if reason is NonJunkReason.NOT_REGULAR:
        return f"it is a {kind}, and only regular files are junk"
    if reason is NonJunkReason.SUBDIRECTORY:
        return "it is a subdirectory, and the removal is not recursive"
    if reason is NonJunkReason.MOUNT_POINT:
        return "it is the mount point of another file system, which is never crossed"
    return "its name matches no junk rule"


class ContainsNonJunkError(JunkCleanerError):
    """A directory tree holds an entry that is not junk, so it was not removed.

    Attributes:
        path: The entry, as the path given joined with the entry's path
            within the tree.
        entry_name: The name of the entry (the last component of ``path``).
        reason: Why the entry is not junk.
        rule: For an unsafe file, the rule that lists it.
        kind: For something that is not a regular file, what it is.
    """

    def __init__(
        self,
        path: str,
        reason: NonJunkReason,
        *,
        rule: Rule | None = None,
        kind: FileKind | None = None,
    ) -> None:
        """Record the entry and why it is not junk."""
        self.path = path
        self.entry_name = os.path.basename(path)
        self.reason = reason
        self.rule = rule
        self.kind = kind
        super().__init__(f"found non-junk entry '{path}': {_explain(reason, rule, kind)}")


class IncompleteRemovalError(JunkCleanerError):
    """A removal began and stopped before it finished.

    The tree changed, or the system refused an operation that could not be
    predicted. Only junk was removed. ``__cause__`` says why it stopped.

    Attributes:
        removed: What had been removed when the removal stopped.
    """

    def __init__(self, removed: RemoveOutcome) -> None:
        """Record what had been removed."""
        self.removed = removed
        super().__init__(f"removal stopped after removing {removed}")
