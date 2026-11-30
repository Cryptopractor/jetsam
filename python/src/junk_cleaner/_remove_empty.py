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

"""Removal of directory trees that hold nothing but junk.

The algorithm mirrors the Rust crate ``jetsam`` step for step, and is
written once for both backends. It has two phases:

1. **Check.** The whole tree is walked and nothing is changed. Every entry
   must be junk:

   - a regular file whose name is junk, or a companion (``._NAME``), which is
     junk during a removal whatever happens to ``NAME`` (see below);
   - a directory whose name is a junk directory (``.AppleDouble``,
     ``@eaDir``), which is entered and removed whole, whatever it holds;
   - with ``recursive``, any other directory, entered and judged entry by
     entry; without it, such a directory is refused;

   and anything else is refused: a file that is not junk, a directory listed
   as unsafe (``.Trashes``), a symbolic link, a special file, a mount point.
   The refusals that can be predicted are predicted here too: directories
   this process may not modify, macOS flags and sticky directories. If
   anything is refused, the error names the first offending entry and
   nothing has been removed.
2. **Remove.** The tree is walked again and every entry is checked again at
   the moment it is removed: only junk is unlinked, and directories are
   removed with ``rmdir``, which refuses a directory that is not empty. Junk
   that appears meanwhile is removed after a bounded relisting; anything
   else stops the removal.

Nothing that is not junk is ever removed. If the tree changes, or the system
refuses what could not be predicted, after removal has begun, the error is
:class:`~junk_cleaner.exceptions.IncompleteRemovalError`. Entries are taken
depth first in the bytewise order of their names, so the first offending
entry reported is the one the Rust crate reports.

Companions during a removal: a companion ``._NAME`` in a directory being
removed is always junk, because either ``NAME`` is gone, or ``NAME`` is in the
same directory, where it must itself pass the check or the whole removal is
refused.

Junk directories are removed whole only when met *inside* the tree. Named as
the target itself, a junk directory is judged entry by entry like any other
(``.AppleDouble`` describes the files beside it, which may still exist). A
directory listed as unsafe is refused even as the target.

On POSIX systems every operation works relative to an open directory
descriptor (``dir_fd``) and never follows a symbolic link, so a directory
replaced by a link during a removal cannot redirect it; elsewhere a
path-based backend is used.
"""

from __future__ import annotations

import enum
import errno
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from typing import Any, Final, Generic, Protocol, TypeVar

from ._is_junk import (
    FileKind,
    PathArg,
    Verdict,
    _classify_bytes,
    _classify_directory_bytes,
    _kind_of,
)
from .exceptions import (
    ContainsNonJunkError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    PathNotFoundError,
)
from .exceptions import NotADirectoryError as NotADirectory

#: How many times a directory found not empty at removal is listed again.
MAX_RELISTS: Final = 3

#: The macOS flags that make an entry impossible to remove
#: (UF_IMMUTABLE, UF_APPEND, SF_IMMUTABLE and SF_APPEND).
_BLOCKING_FLAGS: Final = stat.UF_IMMUTABLE | stat.UF_APPEND | stat.SF_IMMUTABLE | stat.SF_APPEND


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


@dataclass(frozen=True, slots=True)
class Meta:
    """What the algorithm needs to know about an object, read without following links."""

    kind: FileKind
    device: int | None
    owner: int | None
    sticky: bool
    immutable: bool


def _meta_of(status: os.stat_result, platform: str = sys.platform) -> Meta:
    """Convert a stat result into :class:`Meta`, as the Rust backends do."""
    kind = _kind_of(status)
    windows = platform == "win32"
    if platform == "darwin":
        immutable = bool((getattr(status, "st_flags", 0) or 0) & _BLOCKING_FLAGS)
    elif windows:
        # A read-only Windows file cannot be deleted.
        attributes = getattr(status, "st_file_attributes", 0) or 0
        immutable = kind is FileKind.REGULAR_FILE and bool(
            attributes & stat.FILE_ATTRIBUTE_READONLY
        )
    else:
        immutable = False
    return Meta(
        kind=kind,
        device=None if windows else status.st_dev,
        owner=None if windows else status.st_uid,
        sticky=not windows and bool(status.st_mode & stat.S_ISVTX),
        immutable=immutable,
    )


def _removal_blocker(directory: Meta, entry: Meta, euid: int | None) -> str | None:
    """Predict whether removing ``entry`` from ``directory`` will be refused, and why."""
    if entry.immutable:
        return "it is marked read-only, immutable or append-only"
    if directory.immutable:
        return "its directory is marked immutable or append-only"
    if (
        directory.sticky
        and euid is not None
        and directory.owner is not None
        and entry.owner is not None
        and euid not in (0, directory.owner, entry.owner)
    ):
        return "its directory is sticky and it belongs to another user"
    return None


D = TypeVar("D")


class Backend(Protocol[D]):
    """The file-system operations of the algorithm; names are never followed."""

    def open_dir(self, path: str) -> D:
        """Open a directory by path, following links (for the parent only)."""

    def open_dir_at(self, directory: D, name: str) -> D:
        """Open the directory ``name`` within ``directory``; fail if it is not one."""

    def stat_at(self, directory: D, name: str) -> Meta:
        """Read the metadata of ``name`` within ``directory``."""

    def stat_dir(self, directory: D) -> Meta:
        """Read the metadata of an open directory."""

    def list(self, directory: D) -> list[str]:
        """List the names in ``directory``, without ``.`` and ``..``."""

    def unlink_at(self, directory: D, name: str) -> None:
        """Remove the non-directory ``name`` within ``directory``."""

    def rmdir_at(self, directory: D, name: str) -> None:
        """Remove the empty directory ``name`` within ``directory``."""

    def check_writable(self, directory: D) -> None:
        """Raise if entries cannot be added to or removed from ``directory``."""

    def effective_uid(self) -> int | None:
        """The effective user of this process, where the platform has users."""

    def close(self, directory: D) -> None:
        """Release an open directory."""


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


class FdBackend:
    """The POSIX backend: directory descriptors and the ``dir_fd`` functions."""

    def open_dir(self, path: str) -> int:
        """Open a directory by path."""
        # Only the parent of the target is opened by path, following links as a
        # path through a linked folder should. O_DIRECTORY makes the open fail if a
        # file was swapped in; Python opens descriptors non-inheritable (PEP 446).
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY)

    def open_dir_at(self, directory: int, name: str) -> int:
        """Open a subdirectory, refusing a symbolic link."""
        # O_NOFOLLOW makes a symbolic link fail (ELOOP) instead of being followed,
        # and dir_fd resolves the name inside the open directory: a directory swapped
        # for a link mid-removal cannot redirect the removal outside the tree.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        return os.open(name, flags, dir_fd=directory)

    def stat_at(self, directory: int, name: str) -> Meta:
        """Read the metadata of an entry without following it."""
        # fstatat without following: a link reports itself, never its target.
        return _meta_of(os.stat(name, dir_fd=directory, follow_symlinks=False))

    def stat_dir(self, directory: int) -> Meta:
        """Read the metadata of an open directory."""
        # The very directory the descriptor holds, whatever its name has become.
        return _meta_of(os.fstat(directory))

    def list(self, directory: int) -> list[str]:
        """List a directory (scandir rewinds the shared position when it closes)."""
        # scandir on a descriptor duplicates it and rewinds the shared position when
        # it closes, so the same directory can be listed again after a refused rmdir.
        with os.scandir(directory) as entries:
            return [entry.name for entry in entries]

    def unlink_at(self, directory: int, name: str) -> None:
        """Remove a file."""
        # unlink never removes a directory, and removes a link rather than its target.
        os.unlink(name, dir_fd=directory)

    def rmdir_at(self, directory: int, name: str) -> None:
        """Remove an empty directory."""
        # rmdir refuses a directory that is not empty: the atomic last line of defence
        # against something that arrived after the directory's entries were dealt with.
        os.rmdir(name, dir_fd=directory)

    def check_writable(self, directory: int) -> None:
        """Raise PermissionError if the directory cannot be modified."""
        # Removing entries needs write and search permission on the directory; where
        # faccessat is missing, the refusal surfaces when the removal is attempted.
        if _ACCESS_AT and not os.access(".", os.W_OK | os.X_OK, dir_fd=directory):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    def effective_uid(self) -> int | None:
        """The effective user of this process."""
        return os.geteuid()

    def close(self, directory: int) -> None:
        """Close a directory descriptor."""
        os.close(directory)


class PathBackend:
    """The portable backend: paths and the os functions that take them."""

    def open_dir(self, path: str) -> str:
        """Check that a path is a directory, following links."""
        # "Opening" by path is checking that the path is a directory (following links,
        # as for the parent of the target).
        if not stat.S_ISDIR(os.stat(path).st_mode):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        return path

    def open_dir_at(self, directory: str, name: str) -> str:
        """Check that an entry is a directory, without following it."""
        path = os.path.join(directory, name)
        # lstat: a link (or a Windows junction) is refused rather than entered. Nothing
        # can stop a component above this one from being swapped for a link later;
        # that is the guarantee only the descriptor backend gives.
        if _kind_of(os.lstat(path)) is not FileKind.DIRECTORY:
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        return path

    def stat_at(self, directory: str, name: str) -> Meta:
        """Read the metadata of an entry without following it."""
        return _meta_of(os.lstat(os.path.join(directory, name)))

    def stat_dir(self, directory: str) -> Meta:
        """Read the metadata of a directory."""
        return _meta_of(os.stat(directory))

    def list(self, directory: str) -> list[str]:
        """List a directory."""
        return os.listdir(directory)

    def unlink_at(self, directory: str, name: str) -> None:
        """Remove a file."""
        os.unlink(os.path.join(directory, name))

    def rmdir_at(self, directory: str, name: str) -> None:
        """Remove an empty directory."""
        os.rmdir(os.path.join(directory, name))

    def check_writable(self, directory: str) -> None:
        """Do nothing: there is no portable way to ask beforehand."""

    def effective_uid(self) -> int | None:
        """No user is known."""
        return None

    def close(self, directory: str) -> None:
        """Nothing to release."""


def _default_backend() -> Backend[Any]:
    """The backend of this platform."""
    return FdBackend() if _USE_FD else PathBackend()


# --- Resolution of the target ----------------------------------------------------


def _io_error(path: str, error: OSError | ValueError) -> JunkCleanerIOError:
    """Wrap an error of the operating system (or a NUL in a path) for ``path``."""
    if isinstance(error, OSError):
        return JunkCleanerIOError(error.errno, error.strerror, path)
    return JunkCleanerIOError(errno.EINVAL, str(error), path)


def _not_found_or_io(path: str, error: OSError | ValueError) -> JunkCleanerError:
    """A path that does not exist, or runs through a non-directory, does not exist."""
    if isinstance(error, (FileNotFoundError, NotADirectoryError)):
        return PathNotFoundError(path)
    return _io_error(path, error)


def _split(path: str) -> tuple[str, str] | None:
    """Split a path ending in a normal name into its parent and that name.

    This follows the components of a Rust ``Path``: empty and ``.``
    components are ignored, and a path ending in ``..``, ``.`` or a root has
    no normal last name.
    """
    drive, rest = os.path.splitdrive(path)
    separators = os.sep + (os.altsep or "")
    parts = [part for part in re.split(f"[{re.escape(separators)}]", rest) if part not in ("", ".")]
    if not parts or parts[-1] == "..":
        return None
    rooted = rest[:1] in tuple(separators)
    parent = drive + (os.sep if rooted else "") + os.sep.join(parts[:-1])
    return (parent or "."), parts[-1]


def _resolve(path: str) -> tuple[str, str]:
    """Resolve the path given into the parent and name of the directory to remove."""
    if not path:
        raise PathNotFoundError(path)
    target = _split(path)
    if target is not None:
        return target
    try:
        canonical = os.path.realpath(path, strict=True)
    except (OSError, ValueError) as error:
        raise _not_found_or_io(path, error) from error
    target = _split(canonical)
    if target is None:
        raise JunkCleanerIOError(errno.EINVAL, "the root of a file system cannot be removed", path)
    return target


# --- The walk ------------------------------------------------------------------------


class _Phase(enum.Enum):
    """Which phase a walk performs."""

    CHECK = enum.auto()
    """Check everything; change nothing."""
    REMOVE = enum.auto()
    """Remove, checking each entry again as it goes."""


@dataclass(slots=True)
class _Counts:
    """Running counts of a walk."""

    directories: int = 0
    files: int = 0

    def outcome(self) -> RemoveOutcome:
        """The counts as an outcome."""
        return RemoveOutcome(self.directories, self.files)


@dataclass(slots=True)
class _Frame(Generic[D]):
    """One directory being walked."""

    directory: D
    meta: Meta
    name: str
    relative: str
    entries: list[str]
    next: int = 0
    relists: int = 0
    junk: bool = False
    """Whether it is (or lies inside) a junk directory, whose files are junk by default."""


def _is_not_empty(error: OSError) -> bool:
    """Whether an error of rmdir means the directory was not empty."""
    return error.errno in (errno.ENOTEMPTY, errno.EEXIST)


def _blocked(path: str, reason: str) -> JunkCleanerIOError:
    """The error for an entry whose removal is predicted to be refused."""
    return JunkCleanerIOError(errno.EACCES, reason, path)


@dataclass
class _Walk(Generic[D]):
    """One run of the algorithm on one tree."""

    backend: Backend[D]
    display: str
    recursive: bool
    euid: int | None = field(default=None)

    def _shown(self, relative: str) -> str:
        """The path to show for an entry of the tree."""
        return os.path.join(self.display, relative) if relative else self.display

    def _list_sorted(self, directory: D) -> list[str]:
        """List a directory, sorted by the bytes of the names."""
        return sorted(self.backend.list(directory), key=os.fsencode)

    def _visit(
        self, frame: _Frame[D], name: str, phase: _Phase, counts: _Counts
    ) -> _Frame[D] | None:
        """Deal with one entry; return the frame of a subdirectory to enter."""
        relative = os.path.join(frame.relative, name)
        shown = self._shown(relative)
        try:
            meta = self.backend.stat_at(frame.directory, name)
        except FileNotFoundError:
            return None  # Gone since it was listed.
        except OSError as error:
            raise _io_error(shown, error) from error
        if meta.kind is FileKind.REGULAR_FILE:
            self._visit_file(frame, name, meta, shown, phase, counts)
            return None
        if meta.kind is FileKind.DIRECTORY:
            return self._visit_directory(frame, name, meta, relative, phase)
        raise ContainsNonJunkError(shown, NonJunkReason.NOT_REGULAR, kind=meta.kind)

    def _visit_file(  # noqa: PLR0913, PLR0917 - the state of one step of the walk
        self, frame: _Frame[D], name: str, meta: Meta, shown: str, phase: _Phase, counts: _Counts
    ) -> None:
        """Count or remove a regular file that is junk; refuse one that is not."""
        # Inside a junk directory every file is junk; elsewhere the name
        # decides, and a companion counts as junk (see the module docstring).
        if not frame.junk:
            verdict = _classify_bytes(os.fsencode(name))
            if verdict.verdict is Verdict.UNSAFE:
                raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=verdict.rule)
            if verdict.verdict is Verdict.UNLISTED:
                raise ContainsNonJunkError(shown, NonJunkReason.UNLISTED)
        if phase is _Phase.CHECK:
            reason = _removal_blocker(frame.meta, meta, self.euid)
            if reason is not None:
                raise _blocked(shown, reason)
            counts.files += 1
            return
        try:
            self.backend.unlink_at(frame.directory, name)
        except FileNotFoundError:
            return
        except OSError as error:
            raise _io_error(shown, error) from error
        counts.files += 1

    def _visit_directory(
        self, frame: _Frame[D], name: str, meta: Meta, relative: str, phase: _Phase
    ) -> _Frame[D] | None:
        """Refuse or open a subdirectory, returning its frame (marked junk if it is)."""
        shown = self._shown(relative)
        # Inside a junk directory every subdirectory is junk too. Elsewhere
        # the directory rules decide; an unlisted directory is entered only by
        # a recursive removal.
        junk = frame.junk
        if not junk:
            verdict = _classify_directory_bytes(os.fsencode(name))
            if verdict.verdict is Verdict.UNSAFE:
                raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=verdict.rule)
            junk = verdict.is_junk
            if not junk and not self.recursive:
                raise ContainsNonJunkError(shown, NonJunkReason.SUBDIRECTORY)
        # Another file system is never entered, junk directory or not.
        if None not in (frame.meta.device, meta.device) and frame.meta.device != meta.device:
            raise ContainsNonJunkError(shown, NonJunkReason.MOUNT_POINT)
        if phase is _Phase.CHECK:
            reason = _removal_blocker(frame.meta, meta, self.euid)
            if reason is not None:
                raise _blocked(shown, reason)
        try:
            child = self.backend.open_dir_at(frame.directory, name)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise _io_error(shown, error) from error
        try:
            entries = self._list_sorted(child)
            if phase is _Phase.CHECK and entries:
                self.backend.check_writable(child)
        except OSError as error:
            self.backend.close(child)
            raise _io_error(shown, error) from error
        return _Frame(child, meta, name, relative, entries, junk=junk)

    def _finish(self, container: D, frame: _Frame[D], counts: _Counts) -> bool:
        """Remove a finished directory from ``container``.

        Returns True if the directory was not empty and has been listed again
        (its frame then stays open), False when it is done with.
        """
        try:
            self.backend.rmdir_at(container, frame.name)
        except FileNotFoundError:
            return False  # Removed by someone else meanwhile.
        except OSError as error:
            if not (_is_not_empty(error) and frame.relists < MAX_RELISTS):
                raise _io_error(self._shown(frame.relative), error) from error
            try:
                frame.entries = self._list_sorted(frame.directory)
            except OSError as relisting:
                raise _io_error(self._shown(frame.relative), relisting) from relisting
            frame.next = 0
            frame.relists += 1
            return True
        counts.directories += 1
        return False

    def walk(
        self, parent: D, root: D, root_meta: Meta, root_name: str, phase: _Phase
    ) -> RemoveOutcome:
        """Walk the tree in the given phase; return what was (or would be) removed.

        The walk owns ``root``. Every open directory stays on the stack until
        it is finished, so each is closed either when its frame completes or,
        on any error, by the ``finally`` clause.
        """
        counts = _Counts()
        stack = [_Frame(root, root_meta, root_name, "", [])]
        try:
            try:
                stack[0].entries = self._list_sorted(root)
                if phase is _Phase.CHECK and stack[0].entries:
                    self.backend.check_writable(root)
            except OSError as error:
                raise _io_error(self.display, error) from error
            while stack:
                frame = stack[-1]
                if frame.next < len(frame.entries):
                    name = frame.entries[frame.next]
                    frame.next += 1
                    child = self._visit(frame, name, phase, counts)
                    if child is not None:
                        stack.append(child)
                    continue
                # Every entry is dealt with: remove the directory itself.
                if phase is _Phase.CHECK:
                    counts.directories += 1
                else:
                    container = stack[-2].directory if len(stack) > 1 else parent
                    if self._finish(container, frame, counts):
                        continue
                stack.pop()
                self.backend.close(frame.directory)
        except JunkCleanerError as error:
            if phase is _Phase.REMOVE and counts.directories + counts.files > 0:
                raise IncompleteRemovalError(counts.outcome()) from error
            raise
        finally:
            for frame in stack:
                self.backend.close(frame.directory)
        return counts.outcome()


# --- The entry points --------------------------------------------------------------


def _run(backend: Backend[D], path: PathArg, recursive: bool, remove: bool) -> RemoveOutcome:  # noqa: FBT001
    """Check the tree at ``path`` and, if ``remove`` is set, remove it."""
    shown = os.fsdecode(os.fspath(path))
    parent_path, name = _resolve(shown)
    try:
        parent = backend.open_dir(parent_path)
    except (OSError, ValueError) as error:
        if isinstance(error, (FileNotFoundError, NotADirectoryError)):
            raise PathNotFoundError(shown) from error
        raise _io_error(parent_path, error) from error
    try:
        try:
            parent_meta = backend.stat_dir(parent)
        except OSError as error:
            raise _io_error(parent_path, error) from error
        try:
            root_meta = backend.stat_at(parent, name)
        except (OSError, ValueError) as error:
            raise _not_found_or_io(shown, error) from error
        if root_meta.kind is not FileKind.DIRECTORY:
            raise NotADirectory(shown, root_meta.kind)
        # A directory listed as unsafe (a volume's .Trashes) is never removed,
        # even when it is the target itself.
        target_verdict = _classify_directory_bytes(os.fsencode(name))
        if target_verdict.verdict is Verdict.UNSAFE:
            raise ContainsNonJunkError(shown, NonJunkReason.UNSAFE, rule=target_verdict.rule)
        if None not in (parent_meta.device, root_meta.device) and (
            parent_meta.device != root_meta.device
        ):
            raise JunkCleanerIOError(
                errno.EBUSY, "it is the mount point of another file system", shown
            )
        walk = _Walk(backend, shown, recursive, backend.effective_uid())
        try:
            backend.check_writable(parent)
        except OSError as error:
            raise _io_error(parent_path, error) from error
        reason = _removal_blocker(parent_meta, root_meta, walk.euid)
        if reason is not None:
            raise _blocked(shown, reason)
        planned = walk.walk(
            parent, _open_root(backend, shown, parent, name), root_meta, name, _Phase.CHECK
        )
        if not remove:
            return planned
        root = _open_root(backend, shown, parent, name)
        try:
            root_meta = backend.stat_dir(root)
        except OSError as error:
            backend.close(root)
            raise _io_error(shown, error) from error
        return walk.walk(parent, root, root_meta, name, _Phase.REMOVE)
    finally:
        backend.close(parent)


def _open_root(backend: Backend[D], shown: str, parent: D, name: str) -> D:
    """Open the directory to remove, never following a symbolic link."""
    try:
        return backend.open_dir_at(parent, name)
    except FileNotFoundError as error:
        raise PathNotFoundError(shown) from error
    except OSError as error:
        raise _io_error(shown, error) from error


def remove_empty_dir(path: PathArg, recursive: bool = False) -> RemoveOutcome:  # noqa: FBT001, FBT002
    """Remove the directory at ``path`` if it holds nothing but junk files.

    Without ``recursive``, the directory may hold only junk files and junk
    directories (``.AppleDouble``, ``@eaDir``, removed whole); any other
    subdirectory, even an empty one, makes it not removable. With
    ``recursive``, every directory of the tree may hold only junk and
    directories that satisfy the same rule. A companion (``._NAME``) counts as
    junk. Symbolic links, special files, mount points and directories listed
    as unsafe (``.Trashes``) are never junk, and ``path`` itself must be a
    directory, not a link.

    Nothing that is not junk is ever removed. A tree that does not change is
    removed all or nothing; see the module documentation for the guarantees.

    Args:
        path: The directory to remove.
        recursive: Whether to descend into subdirectories.

    Returns:
        The counts of the directories and files removed.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotADirectoryError: ``path`` is not a directory.
        ContainsNonJunkError: The tree holds an entry that is not junk; nothing
            was removed.
        JunkCleanerIOError: The system refused an operation, or the check
            predicted it would; nothing was removed.
        IncompleteRemovalError: Removal began and stopped; only junk was
            removed, and ``__cause__`` says why it stopped.
    """
    return _run(_default_backend(), path, recursive, remove=True)


def check_removable(path: PathArg, recursive: bool = False) -> RemoveOutcome:  # noqa: FBT001, FBT002
    """Check whether :func:`remove_empty_dir` would remove ``path``, changing nothing.

    Returns:
        What would be removed.

    Raises:
        As :func:`remove_empty_dir`, except never IncompleteRemovalError.
    """
    return _run(_default_backend(), path, recursive, remove=False)
