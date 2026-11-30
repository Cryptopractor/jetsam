# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Classification of file names, and of files on disk: is_junk_file and the
# functions that explain its verdict.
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

"""Classification of file names, and of files on disk.

How a name is decided (exactly as in the Rust crate ``jetsam``): the name
is compared, as the bytes the operating system stores (``os.fsencode``),
with the rules of the canonical data, most specific first:

1. an exact **file-name** rule;
2. the **pattern** rules: if any matching pattern is not safe, it decides;
   otherwise the first matching pattern in the data decides;
3. the **extension** rule for the bytes after the last dot, compared
   case-insensitively for ASCII letters only. A name has no extension when
   it has no dot, when its only dot is its first character (``.profile``),
   or when it ends with a dot.

A safe rule makes the name junk, an unsafe rule makes it listed but not
junk, and no rule leaves it unlisted. On disk, only a **regular file** is
ever junk; symbolic links are never followed.
"""

from __future__ import annotations

import enum
import errno
import os
import stat
from dataclasses import dataclass
from typing import Final, TypeAlias

from ._data import Rule, _find_extension_bytes, _find_filename_bytes, patterns
from .exceptions import JunkCleanerIOError, NotAFileError, PathNotFoundError

#: A path as the os module accepts it.
PathArg: TypeAlias = str | bytes | os.PathLike[str] | os.PathLike[bytes]


class Verdict(enum.StrEnum):
    """The verdict on a name, in the vocabulary of the conformance tests."""

    JUNK = "junk"
    """The name matches a rule marked safe."""
    UNSAFE = "unsafe"
    """The name matches a rule marked not safe."""
    UNLISTED = "unlisted"
    """The name matches no rule."""


@dataclass(frozen=True, slots=True)
class NameVerdict:
    """The verdict on a file name, with the rule that decided it."""

    verdict: Verdict
    """Junk, unsafe or unlisted."""
    rule: Rule | None
    """The deciding rule; None when the name is unlisted."""

    @property
    def is_junk(self) -> bool:
        """Whether the verdict is junk."""
        return self.verdict is Verdict.JUNK


#: The verdict on a name that matches no rule.
_UNLISTED: Final = NameVerdict(Verdict.UNLISTED, None)


class FileKind(enum.StrEnum):
    """What kind of file system object a path names, read without following links."""

    REGULAR_FILE = "regular file"
    DIRECTORY = "directory"
    SYMLINK = "symbolic link"
    FIFO = "named pipe"
    SOCKET = "socket"
    CHAR_DEVICE = "character device"
    BLOCK_DEVICE = "block device"
    REPARSE_POINT = "reparse point"
    """A Windows reparse point that is not a symbolic link, such as a junction."""
    OTHER = "special file"
    """Anything else, such as a whiteout on a union mount."""


#: The tests of a mode, after symbolic links and reparse points, in order.
_KIND_TESTS: Final = (
    (stat.S_ISDIR, FileKind.DIRECTORY),
    (stat.S_ISREG, FileKind.REGULAR_FILE),
    (stat.S_ISFIFO, FileKind.FIFO),
    (stat.S_ISSOCK, FileKind.SOCKET),
    (stat.S_ISCHR, FileKind.CHAR_DEVICE),
    (stat.S_ISBLK, FileKind.BLOCK_DEVICE),
)


def _kind_of(status: os.stat_result) -> FileKind:
    """The kind of the object that ``status`` (from ``os.lstat``) describes."""
    if stat.S_ISLNK(status.st_mode):
        return FileKind.SYMLINK
    # st_file_attributes exists only on Windows.
    if (getattr(status, "st_file_attributes", 0) or 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return FileKind.REPARSE_POINT
    for test, kind in _KIND_TESTS:
        if test(status.st_mode):
            return kind
    return FileKind.OTHER


def _extension(name: bytes) -> bytes | None:
    """The bytes after the last dot, unless the dot is first or last, or absent."""
    dot = name.rfind(b".")
    if dot <= 0 or dot + 1 == len(name):
        return None
    return name[dot + 1 :]


def _glob_matches(glob: bytes, name: bytes) -> bool:
    """Whether ``name`` matches ``glob``, in which ``*`` stands for any run of bytes.

    The algorithm is the Rust crate's: the name must start with the part
    before the first ``*`` and end with the part after the last (without
    the two overlapping), and the pieces in between must occur in order,
    each found at its leftmost position.
    """
    first = glob.find(b"*")
    if first < 0:
        return glob == name
    last = glob.rfind(b"*")
    prefix, suffix = glob[:first], glob[last + 1 :]
    if (
        len(name) < len(prefix) + len(suffix)
        or not name.startswith(prefix)
        or not name.endswith(suffix)
    ):
        return False
    position, end = len(prefix), len(name) - len(suffix)
    for piece in glob[first + 1 : last].split(b"*"):
        if not piece:
            continue
        found = name.find(piece, position, end)
        if found < 0:
            return False
        position = found + len(piece)
    return True


def _of_rule(rule: Rule) -> NameVerdict:
    """The verdict that a rule gives."""
    return NameVerdict(Verdict.JUNK if rule.safe else Verdict.UNSAFE, rule)


#: The patterns with their keys encoded, in the order of the data file.
_PATTERNS: Final = tuple((rule.key.encode("utf-8"), rule) for rule in patterns())


def _classify_bytes(name: bytes) -> NameVerdict:
    """Classify a name given as the bytes the operating system stores."""
    rule = _find_filename_bytes(name)
    if rule is not None:
        return _of_rule(rule)
    first_safe: Rule | None = None
    for glob, pattern in _PATTERNS:
        if _glob_matches(glob, name):
            if not pattern.safe:
                return NameVerdict(Verdict.UNSAFE, pattern)
            # Keep the first safe match (a Rule is always truthy).
            first_safe = first_safe or pattern
    if first_safe is not None:
        return NameVerdict(Verdict.JUNK, first_safe)
    ext = _extension(name)
    rule = None if ext is None else _find_extension_bytes(ext)
    return _UNLISTED if rule is None else _of_rule(rule)


def classify_name(name: str | bytes) -> NameVerdict:
    """Classify a file name (the last component of a path) by the rules alone.

    >>> classify_name("report.TMP").is_junk
    True
    >>> classify_name("Cargo.lock").verdict
    <Verdict.UNSAFE: 'unsafe'>
    >>> classify_name("main.rs").verdict
    <Verdict.UNLISTED: 'unlisted'>
    """
    return _classify_bytes(os.fsencode(name))


def is_junk_name(name: str | bytes) -> bool:
    """Whether a file with this name would be junk, by the rules alone."""
    return classify_name(name).is_junk


def _shown(path: PathArg) -> str:
    """The path as text, for messages."""
    return os.fsdecode(os.fspath(path))


def classify(path: PathArg) -> NameVerdict:
    """Classify the file at ``path``, without following symbolic links.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotAFileError: ``path`` names something other than a regular file.
        JunkCleanerIOError: The file system cannot be asked, for example for
            lack of permission.
    """
    try:
        status = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        raise PathNotFoundError(_shown(path)) from None
    except OSError as error:
        raise JunkCleanerIOError(error.errno, error.strerror, _shown(path)) from error
    except ValueError as error:  # A path holding a NUL character.
        raise JunkCleanerIOError(errno.EINVAL, str(error), _shown(path)) from error
    kind = _kind_of(status)
    if kind is not FileKind.REGULAR_FILE:
        raise NotAFileError(_shown(path), kind)
    return classify_name(os.path.basename(os.fspath(path)))


def is_junk_file(path: PathArg) -> bool:
    """Return True if the file at ``path`` is a junk file that can be safely deleted.

    A file is junk if it is a regular file (not a symbolic link, directory or
    special file) and its name is junk by the rules of the canonical data.
    A path that does not exist, cannot be examined, or names anything but a
    regular file is not junk; :func:`classify` tells these cases apart.
    """
    try:
        return classify(path).is_junk
    except (PathNotFoundError, NotAFileError, JunkCleanerIOError):
        return False
