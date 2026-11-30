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

import errno
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ._is_junk import FileKind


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
