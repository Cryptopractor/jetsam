# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the Windows backend: its decisions, against a model of the
# Windows system that runs everywhere, and the backend itself against the
# real system on Windows, the attack of finding C2 included, mirrored from
# the Rust crate's tests (src/remove_empty/tests.rs, module windows).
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

"""Tests of junk_cleaner._windows.

Two halves. The first runs on every platform: the pieces of the backend
that decide (names, kinds, errors, listings) and the backend itself against
:class:`Model`, an in-memory model of the system calls it makes, which
answers as NTFS answered on Windows 11 in the experiments behind the backend
and can fail or change at any call. The second runs on Windows alone,
against the real system: the attack of finding C2 staged at eight moments
of a removal, with its controls; junctions and links; read-only files and
folders; access control lists; names that are not valid UTF-16, names that
Win32 would rewrite and names of DOS devices; long paths; listings of more
than a thousand entries; the semantics of the deletion; the fallbacks; and
the handles, none of which may leak.
"""

from __future__ import annotations

import ctypes
import dataclasses
import errno
import itertools
import os
import stat
import struct
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    ContainsNonJunkError,
    FileKind,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    _is_junk,
    _windows,
)
from junk_cleaner._remove_empty import MAX_RELISTS, PathBackend, _run, _split
from junk_cleaner._windows import (
    Handle,
    WindowsBackend,
    _directory_meta,
    _entry_meta,
    _Examined,
    _is_directory,
    _kind,
    _names,
    _os_error,
    _single_name,
    _SystemError,
)
from test_is_junk import fake_status
from test_remove_empty import Faulty, counts, inject, mounted_at, tree

if sys.platform == "win32":
    from junk_cleaner._windows import native

WINDOWS = sys.platform == "win32"
#: Marks a test that needs the real Windows system.
windows_only = pytest.mark.skipif(not WINDOWS, reason="needs the Windows system itself")

# Constants of the Windows SDK, as the backend names them.
DIRECTORY = _windows._FILE_ATTRIBUTE_DIRECTORY
READONLY = _windows._FILE_ATTRIBUTE_READONLY
REPARSE = _windows._FILE_ATTRIBUTE_REPARSE_POINT
IO_REPARSE_TAG_MOUNT_POINT = 0xA000_0003
IO_REPARSE_TAG_SYMLINK = 0xA000_000C
IO_REPARSE_TAG_CLOUD_6 = 0x9000_601A
STATUS_OBJECT_NAME_NOT_FOUND = 0xC000_0034
STATUS_OBJECT_NAME_INVALID = 0xC000_0033
STATUS_ACCESS_DENIED = 0xC000_0022
STATUS_CANNOT_DELETE = 0xC000_0121
STATUS_NOT_A_DIRECTORY = 0xC000_0103
STATUS_DIRECTORY_NOT_EMPTY = 0xC000_0101
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_DIR_NOT_EMPTY = 145
ERROR_DIRECTORY = 267
#: The volume serial number of the model.
SERIAL = 0x0123_4567_89AB_CDEF


# --- The pieces that decide -------------------------------------------------------------


@pytest.mark.parametrize(
    "name", ["", ".", "..", "a\\b", "a/b", "a:b", "a:$DATA", "a\0b", "x" * 32_768]
)
def test_only_single_names_are_opened(name: str) -> None:
    """A name that an open relative to a directory might resolve elsewhere is refused."""
    with pytest.raises(OSError, match="not a single name") as caught:
        _single_name(name)
    assert caught.value.errno == errno.EINVAL


@pytest.mark.parametrize(
    "name", ["a.temp", "...", ".DS_Store", "@eaDir", "x.", "y ", "\ud800.temp", "x" * 32_767]
)
def test_single_names_are_kept_exactly(name: str) -> None:
    """Names a listing returns, dots, spaces and unpaired surrogates included, pass unchanged."""
    assert _single_name(name) is name


@pytest.mark.parametrize(
    ("attributes", "tag", "file_type", "kind"),
    [
        (0, 0, 1, FileKind.REGULAR_FILE),
        (READONLY, 0, 1, FileKind.REGULAR_FILE),
        (DIRECTORY, 0, 1, FileKind.DIRECTORY),
        (DIRECTORY | REPARSE, IO_REPARSE_TAG_MOUNT_POINT, 1, FileKind.SYMLINK),
        (REPARSE, IO_REPARSE_TAG_SYMLINK, 1, FileKind.SYMLINK),
        (DIRECTORY | REPARSE, IO_REPARSE_TAG_CLOUD_6, 1, FileKind.REPARSE_POINT),
        (REPARSE, 0, 1, FileKind.REPARSE_POINT),
        (0, 0, 2, FileKind.CHAR_DEVICE),
        (0, 0, 3, FileKind.FIFO),
        (0, 0, 0, FileKind.OTHER),
        (0, 0, 0x8000, FileKind.OTHER),
    ],
)
def test_kinds(attributes: int, tag: int, file_type: int, kind: FileKind) -> None:
    """Kinds are read from the attributes, the reparse tag and the type of the object."""
    assert _kind(attributes, tag, file_type) is kind


@pytest.mark.parametrize(
    ("mode", "attributes", "tag"),
    [
        (stat.S_IFREG, 0, 0),
        (stat.S_IFDIR, DIRECTORY, 0),
        (stat.S_IFDIR, DIRECTORY | REPARSE, IO_REPARSE_TAG_MOUNT_POINT),
        (stat.S_IFLNK, REPARSE, IO_REPARSE_TAG_SYMLINK),
        (stat.S_IFDIR, DIRECTORY | REPARSE, IO_REPARSE_TAG_CLOUD_6),
        (stat.S_IFREG, REPARSE, 0),
    ],
)
def test_kinds_agree_with_the_path_backend(mode: int, attributes: int, tag: int) -> None:
    """The handle backend names every object as the path backend does, from os.lstat.

    CPython reports a junction as a directory with the reparse attribute,
    and a true symbolic link with S_IFLNK; both are symbolic links to both
    backends, as to the Rust crate.
    """
    assert _kind(attributes, tag, 1) is _is_junk._kind_of(fake_status(mode, attributes, tag))


@pytest.mark.parametrize(
    ("attributes", "tag", "directory"),
    [
        (DIRECTORY, 0, True),
        (DIRECTORY | REPARSE, IO_REPARSE_TAG_CLOUD_6, True),
        (DIRECTORY | REPARSE, IO_REPARSE_TAG_MOUNT_POINT, False),
        (0, 0, False),
        (REPARSE, IO_REPARSE_TAG_SYMLINK, False),
    ],
)
def test_directories_opened_by_path(attributes: int, tag: int, directory: bool) -> None:
    """The parent, opened by path, is a directory unless it is a file or a name surrogate.

    A OneDrive folder (a reparse point that is no name surrogate) is a
    directory to list, as to the Rust standard library's is_dir.
    """
    assert _is_directory(attributes, tag) is directory


def test_metadata_of_entries_and_of_open_directories() -> None:
    """A read-only file or folder is immutable as an entry; an open folder never is.

    Windows does not honour the read-only attribute of a folder for its
    contents (Explorer sets it on every customised folder), so it stops only
    the folder's own removal. The attribute of anything else means nothing.
    """
    file = _Examined(FileKind.REGULAR_FILE, READONLY, 7, 9)
    folder = _Examined(FileKind.DIRECTORY, READONLY | DIRECTORY, 7, 10)
    link = _Examined(FileKind.SYMLINK, READONLY | REPARSE, 7, 11)
    entry = _entry_meta(file)
    assert (entry.device, entry.inode, entry.mount, entry.owner, entry.sticky) == (
        7,
        9,
        None,
        None,
        False,
    )
    assert entry.immutable
    assert _entry_meta(folder).immutable
    assert not _entry_meta(link).immutable
    assert not _entry_meta(dataclasses.replace(file, attributes=0)).immutable
    opened = _directory_meta(folder)
    assert not opened.immutable
    assert (opened.kind, opened.device, opened.inode) == (FileKind.DIRECTORY, 7, 10)


@pytest.mark.parametrize(
    ("status", "code", "kind", "number"),
    [
        (_windows._STATUS_DELETE_PENDING, ERROR_ACCESS_DENIED, FileNotFoundError, errno.ENOENT),
        (
            _windows._STATUS_FILE_IS_A_DIRECTORY,
            ERROR_ACCESS_DENIED,
            IsADirectoryError,
            errno.EISDIR,
        ),
        (_windows._STATUS_SHARING_VIOLATION, 32, OSError, errno.EBUSY),
        (STATUS_OBJECT_NAME_NOT_FOUND, 2, FileNotFoundError, errno.ENOENT),
        (STATUS_ACCESS_DENIED, ERROR_ACCESS_DENIED, PermissionError, errno.EACCES),
        (STATUS_CANNOT_DELETE, ERROR_ACCESS_DENIED, PermissionError, errno.EACCES),
        (STATUS_NOT_A_DIRECTORY, ERROR_DIRECTORY, NotADirectoryError, errno.ENOTDIR),
        (STATUS_DIRECTORY_NOT_EMPTY, ERROR_DIR_NOT_EMPTY, OSError, errno.ENOTEMPTY),
        (STATUS_OBJECT_NAME_INVALID, 123, OSError, errno.EINVAL),
        (None, ERROR_DIR_NOT_EMPTY, OSError, errno.ENOTEMPTY),
        (None, ERROR_ACCESS_DENIED, PermissionError, errno.EACCES),
        (None, 18, FileNotFoundError, errno.ENOENT),
        (None, ERROR_INVALID_HANDLE, OSError, errno.EBADF),
    ],
)
def test_errors_keep_their_meaning(
    status: int | None, code: int, kind: type[OSError], number: int
) -> None:
    """Failures become the errors CPython raises, except where the code alone would mislead.

    An entry being deleted by someone else has gone (the code says "access
    denied"); a directory where a file was expected is a directory; a
    sharing violation is no refusal of access.
    """
    error = _os_error(_SystemError(code, "described", status), "name")
    assert type(error) is kind
    assert (error.errno, error.filename) == (number, "name")
    if status is None:
        assert error.strerror == "described"
    else:
        assert error.strerror == f"described (NTSTATUS 0x{status:08X})"
    if WINDOWS and status not in _windows._STATUS_ERRNO:
        assert getattr(error, "winerror", None) == code


def test_system_errors_are_errors_of_the_system() -> None:
    """A failure that escaped the backend would still be an OSError, and say what it was."""
    failure = _SystemError(5, "Access is denied.", STATUS_ACCESS_DENIED)
    assert isinstance(failure, OSError)
    assert (failure.code, failure.text, failure.status) == (5, "Access is denied.", 0xC000_0022)
    assert failure.errno is None


def entries(names: list[str], name_offset: int) -> bytes:
    """One buffer of a listing holding ``names``, laid out as the system lays it out.

    Each entry begins on a boundary of 8 bytes, its first field the offset of
    the next (0 for the last), its name length at offset 60, its name at
    ``name_offset``; everything else is zero.
    """
    chunks: list[bytes] = []
    for index, name in enumerate(names):
        encoded = name.encode("utf-16-le", "surrogatepass")
        body = bytearray(name_offset) + encoded
        size = (len(body) + 7) // 8 * 8
        last = index == len(names) - 1
        struct.pack_into("<I", body, 0, 0 if last else size)
        struct.pack_into("<I", body, 60, len(encoded))
        chunks.append(bytes(body) if last else bytes(body).ljust(size, b"\0"))
    return b"".join(chunks)


@pytest.mark.parametrize("name_offset", [104, 68])
def test_listing_buffers_are_read_exactly(name_offset: int) -> None:
    """Names come out exactly, unpaired surrogates included; "." and ".." are left out."""
    names = [".", "..", "a.temp", "\ud800x.temp", "\U0001f600.temp", "y "]
    raw = entries(names, name_offset) + b"\0" * 40
    assert _names(raw, name_offset) == names[2:]


@pytest.mark.parametrize(
    "raw",
    [
        b"\0" * 10,  # A head that runs past the buffer.
        struct.pack("<I56xI", 0, 200).ljust(104, b"\0"),  # A name that runs past it.
        struct.pack("<I56xI", 0, 3).ljust(120, b"\0"),  # A name of an odd length.
        struct.pack("<I56xI", 104, 0).ljust(104, b"\0"),  # A next entry past the end.
    ],
)
def test_malformed_listings_are_errors(raw: bytes) -> None:
    """A listing that cannot be read is an error, never a guess at its names."""
    with pytest.raises(OSError, match="cannot be read") as caught:
        _names(raw, 104)
    assert caught.value.errno == errno.EIO


# --- A model of the system --------------------------------------------------------------

#: The identities of the model's objects.
IDENTITIES = itertools.count(1 << 70)


@dataclass(eq=False)
class Node:
    """An object of the model: a file, a directory or a reparse point."""

    attributes: int
    """Its attributes."""
    tag: int = 0
    """Its reparse tag."""
    file_type: int = 1
    """What GetFileType says of it (1: a file on a disk)."""
    children: dict[str, Node] | None = None
    """A directory's entries, by their exact names."""
    identity: int = field(default_factory=lambda: next(IDENTITIES))
    """Its 128-bit file identifier."""
    deny_delete: bool = False
    """Whether its access control list denies DELETE."""
    pending: bool = False
    """Whether the classic disposition is set: it goes when its last handle closes."""
    parent: Node | None = None
    """The directory that holds it."""
    name: str = ""
    """Its name there."""


#: What a model's hook is called with: the method and its arguments.
Hook = Callable[[str, tuple[Any, ...]], None]


class Model:
    """A model of the system calls of the backend, in memory.

    It answers as NTFS answered on Windows 11 in the experiments behind the
    backend: names are matched exactly; an object being deleted cannot be
    opened (``STATUS_DELETE_PENDING``); ``FILE_DIRECTORY_FILE`` and
    ``FILE_NON_DIRECTORY_FILE`` fail on an object of the other kind; a
    disposition is refused on a read-only object and on a directory that is
    not empty; with POSIX semantics the name goes when the deleting handle
    closes, with the classic disposition when the last handle does; a
    listing restarts on its restart class and continues on the other, in
    batches, "." and ".." first. Switches turn off what an older file system
    lacks, and a hook, called first by every method, can fail a call or
    change the model at any moment.
    """

    def __init__(
        self,
        *,
        posix: bool = True,
        id_info: bool = True,
        id_both: bool = True,
        full: bool = True,
        dots: bool = True,
        batch: int = 2,
    ) -> None:
        """A model holding one empty directory, the parent, known by the path ``/model``."""
        self.posix, self.id_info, self.id_both, self.full = posix, id_info, id_both, full
        self.dots, self.batch = dots, batch
        self.root = Node(DIRECTORY, children={})
        self.paths: dict[str, Node] = {}
        self.handles: dict[int, Node] = {}
        self.cursors: dict[int, int] = {}
        self.deleting: set[int] = set()
        self.numbers = itertools.count(4, 4)
        self.hook: Hook = lambda _method, _arguments: None
        self.inert = False
        """Whether dispositions are accepted and then not carried out."""
        self.known("/model", self.root)

    # --- Building the model --------------------------------------------------

    def known(self, path: str, node: Node) -> None:
        """Let ``open_path`` open ``node`` by ``path``, as the backend hands the path over."""
        self.paths[_is_junk._os_path(path)] = node

    def add(self, parent: Node, name: str, node: Node) -> Node:
        """Put ``node`` into ``parent`` under ``name``."""
        assert parent.children is not None
        parent.children[name] = node
        node.parent, node.name = parent, name
        return node

    def folder(self, parent: Node, name: str, attributes: int = 0) -> Node:
        """A new directory."""
        return self.add(parent, name, Node(DIRECTORY | attributes, children={}))

    def file(self, parent: Node, name: str, attributes: int = 0) -> Node:
        """A new regular file."""
        return self.add(parent, name, Node(attributes))

    def junction(self, parent: Node, name: str) -> Node:
        """A new junction: a directory that is a name-surrogate reparse point."""
        return self.add(parent, name, Node(DIRECTORY | REPARSE, IO_REPARSE_TAG_MOUNT_POINT))

    def path_of(self, node: Node) -> str:
        """The path by which the walk names ``node``, below ``/model``."""
        parts: list[str] = []
        while node.parent is not None:
            parts.append(node.name)
            node = node.parent
        return "/".join(["/model", *reversed(parts)])

    # --- The system calls ----------------------------------------------------

    def _node(self, handle: Handle) -> Node:
        """The object of ``handle``, which must be open."""
        if handle not in self.handles:
            raise _SystemError(ERROR_INVALID_HANDLE, "The handle is invalid.")
        return self.handles[handle]

    def _handle(self, node: Node) -> Handle:
        """A new handle to ``node``."""
        handle = next(self.numbers)
        self.handles[handle] = node
        return Handle(handle)

    def _unlink(self, node: Node) -> None:
        """Take ``node`` out of its directory."""
        parent = node.parent
        if parent is not None and (parent.children or {}).get(node.name) is node:
            del (parent.children or {})[node.name]
        node.pending = False

    def open_at(self, root: Handle, name: str, access: int, options: int) -> Handle:
        """NtOpenFile, relative to ``root``."""
        self.hook("open_at", (root, name, access, options))
        # Every open of the backend is synchronous and never follows a
        # reparse point; anything else is a fault of the backend.
        assert access & _windows._SYNCHRONIZE
        assert options & _windows._FILE_OPEN_REPARSE_POINT
        assert options & _windows._FILE_SYNCHRONOUS_IO_NONALERT
        base = self._node(root)
        node = (base.children or {}).get(name) if name else base
        if node is None:
            raise _SystemError(2, "The system cannot find the file specified.", 0xC000_0034)
        if node.pending:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", 0xC000_0056)
        directory = bool(node.attributes & DIRECTORY)
        if options & _windows._FILE_DIRECTORY_FILE and not directory:
            raise _SystemError(ERROR_DIRECTORY, "The directory name is invalid.", 0xC000_0103)
        if options & _windows._FILE_NON_DIRECTORY_FILE and directory:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", 0xC000_00BA)
        if access & _windows._DELETE and node.deny_delete:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_ACCESS_DENIED)
        return self._handle(node)

    def open_path(self, path: str, access: int, flags: int) -> Handle:
        """CreateFileW, by a path the model knows."""
        self.hook("open_path", (path, access, flags))
        assert flags == _windows._FILE_FLAG_BACKUP_SEMANTICS
        node = self.paths.get(path)
        if node is None:
            raise _SystemError(3, "The system cannot find the path specified.")
        return self._handle(node)

    def query(self, handle: Handle, info_class: int, size: int) -> bytes:
        """GetFileInformationByHandleEx, of the classes the backend asks for."""
        self.hook("query", (handle, info_class, size))
        node = self._node(handle)
        if info_class == _windows._FILE_ATTRIBUTE_TAG_INFO:
            data = struct.pack("<II", node.attributes, node.tag)
        elif info_class == _windows._FILE_ID_INFO and self.id_info:
            data = struct.pack("<Q16s", SERIAL, node.identity.to_bytes(16, "little"))
        elif info_class in (10, 11, 14, 15):
            data = self._listing(handle, node, info_class)
        else:
            raise _SystemError(87, "The parameter is incorrect.")
        assert len(data) <= size
        return data.ljust(size, b"\0")

    def _listing(self, handle: Handle, node: Node, info_class: int) -> bytes:
        """The next batch of the listing of ``node`` through ``handle``."""
        id_both = info_class in (10, 11)
        if not (self.id_both if id_both else self.full):
            raise _SystemError(124, "The system call level is not correct.")
        assert node.children is not None
        restart = info_class in (11, 15)
        if restart:
            self.cursors[handle] = 0
        names = [*([".", ".."] if self.dots else []), *node.children]
        start = self.cursors.get(handle, 0)
        batch = names[start : start + self.batch]
        if not batch:
            if restart:
                raise _SystemError(2, "The system cannot find the file specified.")
            raise _SystemError(18, "There are no more files.")
        self.cursors[handle] = start + len(batch)
        return entries(batch, 104 if id_both else 68)

    def query_classic(self, handle: Handle) -> bytes:
        """GetFileInformationByHandle: the 32-bit serial number and the 64-bit index."""
        self.hook("query_classic", (handle,))
        node = self._node(handle)
        index = node.identity & 0xFFFF_FFFF_FFFF_FFFF
        return struct.pack(
            "<I24xIIIIII", node.attributes, SERIAL & 0xFFFF_FFFF, 0, 0, 1, index >> 32, index
        )

    def file_type(self, handle: Handle) -> int:
        """GetFileType."""
        self.hook("file_type", (handle,))
        return self._node(handle).file_type

    def set_information(self, handle: Handle, info_class: int, payload: bytes) -> None:
        """SetFileInformationByHandle, of the two classes of a disposition."""
        self.hook("set_information", (handle, info_class, payload))
        node = self._node(handle)
        if info_class == _windows._FILE_DISPOSITION_INFO_EX and self.posix:
            # Delete, with POSIX semantics, never ignoring the read-only attribute.
            assert payload == struct.pack("<I", 3)
        elif info_class == _windows._FILE_DISPOSITION_INFO:
            assert payload == b"\x01"
        else:
            raise _SystemError(87, "The parameter is incorrect.")
        if node.attributes & READONLY:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.")
        if node.children:
            raise _SystemError(ERROR_DIR_NOT_EMPTY, "The directory is not empty.")
        if self.inert:
            return
        if info_class == _windows._FILE_DISPOSITION_INFO_EX:
            self.deleting.add(handle)
        else:
            node.pending = True

    def close(self, handle: Handle) -> None:
        """CloseHandle; the deletions that wait for this handle take effect."""
        self.hook("close", (handle,))
        node = self._node(handle)
        del self.handles[handle]
        self.cursors.pop(handle, None)
        if handle in self.deleting:
            self.deleting.discard(handle)
            self._unlink(node)
        elif node.pending and node not in self.handles.values():
            self._unlink(node)


@contextmanager
def no_leaks(model: Model) -> Iterator[Model]:
    """Check that every handle opened in the block is closed by its end, whatever happens."""
    before = dict(model.handles)
    try:
        yield model
    finally:
        assert model.handles == before, "a handle was left open"


def failing(method: str, code: int, status: int | None = None, nth: int = 1, **match: Any) -> Hook:
    """A hook that fails the ``nth`` call of ``method`` whose arguments match ``match``.

    ``match`` may name ``name`` (the name of an open), ``info_class`` (of a
    query or of a disposition) or ``options`` (bits that must be set).
    """
    seen = 0

    def hook(called: str, arguments: tuple[Any, ...]) -> None:
        """Fail the chosen call; let every other through."""
        nonlocal seen
        if called != method or not matches(called, arguments, match):
            return
        seen += 1
        if seen == nth:
            raise _SystemError(code, "Injected.", status)

    return hook


def matches(method: str, arguments: tuple[Any, ...], match: dict[str, Any]) -> bool:
    """Whether the call of ``method`` with ``arguments`` is the one ``match`` describes."""
    for key, wanted in match.items():
        if key == "name" and arguments[1] != wanted:
            return False
        if key == "info_class" and (method == "open_at" or arguments[1] != wanted):
            return False
        if key == "options" and (method != "open_at" or not arguments[3] & wanted):
            return False
    return True


@pytest.fixture
def model() -> Model:
    """A fresh model, holding the parent ``/model`` and nothing else."""
    return Model()


def opened(backend: WindowsBackend) -> Handle:
    """The parent ``/model``, opened through the backend."""
    return backend.open_dir("/model")


# --- The backend against the model ------------------------------------------------------


def test_directories_are_opened_by_path(model: Model) -> None:
    """The parent opens by path when it is a directory, and is closed again when it is not."""
    backend = WindowsBackend(model)
    with no_leaks(model):
        parent = opened(backend)
        assert backend.stat_dir(parent).kind is FileKind.DIRECTORY
        backend.close(parent)
        with pytest.raises(FileNotFoundError):
            backend.open_dir("/elsewhere")
        model.known("/file", model.file(model.root, "f"))
        model.known("/link", model.junction(model.root, "j"))
        for path in ["/file", "/link"]:
            with pytest.raises(NotADirectoryError):
                backend.open_dir(path)
        model.hook = failing("query", ERROR_ACCESS_DENIED)
        with pytest.raises(PermissionError):
            backend.open_dir("/model")
    with pytest.raises(ValueError, match="null character"):
        backend.open_dir("/mo\0del")


def test_subdirectories_are_opened_relative_and_never_followed(model: Model) -> None:
    """Only a plain directory is entered; a file, a junction or a failure leaves nothing open."""
    backend = WindowsBackend(model)
    sub = model.folder(model.root, "sub")
    model.file(model.root, "file.temp")
    model.junction(model.root, "link")
    with no_leaks(model):
        parent = opened(backend)
        child = backend.open_dir_at(parent, "sub")
        assert backend.stat_dir(child).inode == sub.identity
        backend.close(child)
        with pytest.raises(NotADirectoryError):
            backend.open_dir_at(parent, "file.temp")
        with pytest.raises(NotADirectoryError, match="not a plain directory"):
            backend.open_dir_at(parent, "link")
        with pytest.raises(FileNotFoundError):
            backend.open_dir_at(parent, "missing")
        with pytest.raises(OSError, match="not a single name"):
            backend.open_dir_at(parent, "..")
        model.hook = failing("query", ERROR_ACCESS_DENIED, info_class=9, nth=1)
        with pytest.raises(PermissionError):
            backend.open_dir_at(parent, "sub")
        backend.close(parent)


def test_entries_are_examined_without_following(model: Model) -> None:
    """Every kind of entry is examined as itself, with the identity of its volume and file."""
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp", READONLY)
    model.junction(model.root, "link")
    model.add(model.root, "cloud", Node(DIRECTORY | REPARSE, IO_REPARSE_TAG_CLOUD_6))
    model.add(model.root, "con", Node(0, file_type=2))
    with no_leaks(model):
        parent = opened(backend)
        meta = backend.stat_at(parent, "a.temp")
        assert (meta.kind, meta.device, meta.inode, meta.immutable) == (
            FileKind.REGULAR_FILE,
            SERIAL,
            file.identity,
            True,
        )
        assert backend.stat_at(parent, "link").kind is FileKind.SYMLINK
        assert backend.stat_at(parent, "cloud").kind is FileKind.REPARSE_POINT
        assert backend.stat_at(parent, "con").kind is FileKind.CHAR_DEVICE
        model.hook = failing("query", ERROR_ACCESS_DENIED, info_class=18)
        with pytest.raises(PermissionError):
            backend.stat_at(parent, "a.temp")
        backend.close(parent)


def test_identities_fall_back_to_the_file_index() -> None:
    """A file system without FileIdInfo gives the 32-bit serial number and the 64-bit index."""
    model = Model(id_info=False)
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp")
    with no_leaks(model):
        parent = opened(backend)
        meta = backend.stat_at(parent, "a.temp")
        assert (meta.device, meta.inode) == (
            SERIAL & 0xFFFF_FFFF,
            file.identity & 0xFFFF_FFFF_FFFF_FFFF,
        )
        model.hook = failing("query_classic", ERROR_ACCESS_DENIED)
        with pytest.raises(PermissionError):
            backend.stat_at(parent, "a.temp")
        backend.close(parent)


def test_listings_restart_and_continue(model: Model) -> None:
    """A listing gives every name exactly, in batches, from the first one on every call."""
    backend = WindowsBackend(model)
    names = ["a.temp", "\udc00.py", "b ", "c.", "d.temp"]
    for name in names:
        model.file(model.root, name)
    with no_leaks(model):
        parent = opened(backend)
        assert backend.list(parent) == names
        assert backend.list(parent) == names, "a second listing starts again"
        backend.close(parent)


@pytest.mark.parametrize("missing", ["id_both", "both"])
def test_listings_fall_back_to_older_classes(missing: str) -> None:
    """A file system without the FileIdBothDirectory classes is listed with FileFullDirectory."""
    model = Model(id_both=False, full=missing != "both")
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    parent = opened(backend)
    if missing == "both":
        with pytest.raises(OSError, match="no way to list"):
            backend.list(parent)
    else:
        assert backend.list(parent) == ["a.temp"]


def test_empty_listings_without_dot_entries() -> None:
    """A directory without "." and ".." (the root of a FAT volume) can be empty."""
    model = Model(dots=False)
    backend = WindowsBackend(model)
    parent = opened(backend)
    assert backend.list(parent) == []
    model.file(model.root, "a.temp")
    assert backend.list(parent) == ["a.temp"]


@pytest.mark.parametrize("nth", [1, 2])
def test_listing_failures_are_errors(model: Model, nth: int) -> None:
    """A listing that fails, at its start or later, fails; it never stops short silently."""
    backend = WindowsBackend(model)
    for name in ["a", "b", "c"]:
        model.file(model.root, name)
    parent = opened(backend)
    model.hook = failing("query", ERROR_ACCESS_DENIED, nth=nth, info_class=11 if nth == 1 else 10)
    with pytest.raises(PermissionError):
        backend.list(parent)


def test_files_are_deleted_through_handles(model: Model) -> None:
    """A plain file is deleted; a directory, a link or a missing name is not."""
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    model.folder(model.root, "sub")
    model.add(model.root, "flink.temp", Node(REPARSE, IO_REPARSE_TAG_SYMLINK))
    with no_leaks(model):
        parent = opened(backend)
        backend.unlink_at(parent, "a.temp")
        assert "a.temp" not in (model.root.children or {})
        with pytest.raises(IsADirectoryError):
            backend.unlink_at(parent, "sub")
        with pytest.raises(OSError, match="not a plain regular file") as refused:
            backend.unlink_at(parent, "flink.temp")
        assert refused.value.errno is None
        with pytest.raises(FileNotFoundError):
            backend.unlink_at(parent, "missing")
        assert set(model.root.children or {}) == {"sub", "flink.temp"}
        backend.close(parent)


def test_read_only_files_are_never_deleted(model: Model) -> None:
    """The read-only attribute is never ignored: the deletion is refused, and the file stays."""
    backend = WindowsBackend(model)
    model.file(model.root, "b.temp", READONLY)
    with no_leaks(model):
        parent = opened(backend)
        with pytest.raises(PermissionError):
            backend.unlink_at(parent, "b.temp")
        backend.close(parent)
    assert "b.temp" in (model.root.children or {})


def test_classic_deletion_where_posix_semantics_are_missing() -> None:
    """Without POSIX semantics, the classic disposition deletes once the last handle closes."""
    model = Model(posix=False)
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp")
    parent = opened(backend)
    # Another program (an indexer, an antivirus scanner) holds the file open.
    keeper = model._handle(file)
    backend.unlink_at(parent, "a.temp")
    # Marked for deletion, still listed, and taken for gone by the backend.
    assert file.pending
    assert "a.temp" in backend.list(parent)
    with pytest.raises(FileNotFoundError):
        backend.stat_at(parent, "a.temp")
    model.close(keeper)
    assert backend.list(parent) == []
    model.hook = failing("set_information", ERROR_ACCESS_DENIED, info_class=4)
    model.file(model.root, "b.temp")
    with pytest.raises(PermissionError):
        backend.unlink_at(parent, "b.temp")


def test_dispositions_that_fail_otherwise_are_errors(model: Model) -> None:
    """A POSIX disposition refused for another reason is an error, not a cue to fall back."""
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    parent = opened(backend)
    model.hook = failing("set_information", ERROR_ACCESS_DENIED, info_class=21)
    with no_leaks(model), pytest.raises(PermissionError):
        backend.unlink_at(parent, "a.temp")
    assert "a.temp" in (model.root.children or {})


@pytest.mark.parametrize("change", ["kind", "identity", "reopen"])
def test_objects_that_change_before_their_deletion_stay(model: Model, change: str) -> None:
    """Between the check and the deletion, a change of kind or identity stops the deletion."""
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp")
    parent = opened(backend)
    reopens = 0

    def hook(method: str, arguments: tuple[Any, ...]) -> None:
        """Change the object as it is reopened for its deletion (an empty name, DELETE)."""
        nonlocal reopens
        if method == "open_at" and arguments[1] == "" and arguments[2] & _windows._DELETE:
            reopens += 1
            if change == "kind":
                file.attributes |= REPARSE
                file.tag = IO_REPARSE_TAG_SYMLINK
            elif change == "identity":
                file.identity += 1
            else:
                raise _SystemError(32, "Injected.", _windows._STATUS_SHARING_VIOLATION)

    model.hook = hook
    expected = "Injected" if change == "reopen" else "it changed between its examination"
    with no_leaks(model), pytest.raises(OSError, match=expected) as caught:
        backend.unlink_at(parent, "a.temp")
    assert reopens == 1
    assert caught.value.errno == (errno.EBUSY if change == "reopen" else None)
    assert "a.temp" in (model.root.children or {})


def test_directories_are_deleted_only_when_empty(model: Model) -> None:
    """An empty plain directory goes; one that is not empty is refused with ENOTEMPTY."""
    backend = WindowsBackend(model)
    model.folder(model.root, "empty")
    full = model.folder(model.root, "full")
    model.file(full, "x.temp")
    model.file(model.root, "file.temp")
    model.junction(model.root, "link")
    model.folder(model.root, "locked", READONLY)
    with no_leaks(model):
        parent = opened(backend)
        held = backend.open_dir_at(parent, "empty")
        backend.rmdir_at(parent, "empty")
        backend.close(held)
        assert "empty" not in (model.root.children or {})
        with pytest.raises(OSError, match="not empty") as caught:
            backend.rmdir_at(parent, "full")
        assert caught.value.errno == errno.ENOTEMPTY
        with pytest.raises(NotADirectoryError):
            backend.rmdir_at(parent, "file.temp")
        with pytest.raises(OSError, match="not a plain directory"):
            backend.rmdir_at(parent, "link")
        with pytest.raises(PermissionError):
            backend.rmdir_at(parent, "locked")
        backend.close(parent)
    assert set(model.root.children or {}) == {"full", "file.temp", "link", "locked"}


def test_directories_still_there_after_deletion_are_not_empty(model: Model) -> None:
    """The look after the deletion: the same directory still there is reported as not empty.

    Staged by a system that accepts the disposition and does not carry it
    out; a directory of another identity under the name means the deleted
    one went, and one marked for deletion (the classic disposition, while
    the walk's handle is open) has gone too.
    """
    backend = WindowsBackend(model)
    model.folder(model.root, "d")
    parent = opened(backend)
    model.inert = True
    with no_leaks(model), pytest.raises(OSError, match="was not empty") as caught:
        backend.rmdir_at(parent, "d")
    assert caught.value.errno == errno.ENOTEMPTY
    assert "d" in (model.root.children or {})


def test_directories_replaced_after_deletion_are_not_reported(model: Model) -> None:
    """A directory of another identity under the name, after the deletion: the deleted one went."""
    backend = WindowsBackend(model)
    first = model.folder(model.root, "d")
    parent = opened(backend)

    def newcomer(method: str, arguments: tuple[Any, ...]) -> None:
        """Put another directory under the name just before the look that follows the deletion.

        That look opens the name without FILE_DIRECTORY_FILE, which the
        deletion's own open of it always has.
        """
        if (
            method == "open_at"
            and arguments[1] == "d"
            and not arguments[3] & _windows._FILE_DIRECTORY_FILE
        ):
            assert (model.root.children or {}).get("d") is None, "the first one went"
            model.folder(model.root, "d")
            model.hook = lambda _method, _arguments: None

    model.hook = newcomer
    with no_leaks(model):
        backend.rmdir_at(parent, "d")
    assert (model.root.children or {})["d"] is not first, "the newcomer stays"


def test_directories_marked_for_deletion_have_gone() -> None:
    """With the classic disposition a directory the walk holds open is marked, and taken as gone."""
    model = Model(posix=False)
    backend = WindowsBackend(model)
    model.folder(model.root, "d")
    parent = opened(backend)
    held = backend.open_dir_at(parent, "d")
    backend.rmdir_at(parent, "d")
    assert "d" in (model.root.children or {})
    backend.close(held)
    assert "d" not in (model.root.children or {})


def test_deletion_predictions(model: Model) -> None:
    """Only a denial of DELETE is a predicted refusal; anything else is left to the removal."""
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    denied = model.file(model.root, "b.temp")
    denied.deny_delete = True
    model.file(model.root, "c.temp").pending = True
    with no_leaks(model):
        parent = opened(backend)
        backend.check_deletable(parent, "a.temp")
        with pytest.raises(PermissionError):
            backend.check_deletable(parent, "b.temp")
        backend.check_deletable(parent, "c.temp")  # Being deleted by someone else.
        backend.check_deletable(parent, "missing")
        backend.check_deletable(parent, "a:b")
        model.hook = failing("open_at", 32, _windows._STATUS_SHARING_VIOLATION, name="a.temp")
        backend.check_deletable(parent, "a.temp")
        backend.check_writable(parent)
        assert backend.effective_uid() is None
        backend.close(parent)


def build(model: Model, spec: list[str]) -> Node:
    """Build the tree ``t`` under the parent of the model from ``spec`` (``x/`` a directory)."""
    root = model.folder(model.root, "t")
    for item in spec:
        parent = root
        parts = item.rstrip("/").split("/")
        for part in parts[:-1]:
            assert parent.children is not None
            parent = parent.children[part]
        if item.endswith("/"):
            model.folder(parent, parts[-1])
        else:
            model.file(parent, parts[-1])
    return root


def target(model: Model) -> str:
    """The path of ``t`` as the walk is given it, its parent known to the model by its path."""
    path = os.path.join(os.sep, "model", "t")
    parent, _name = _split(path) or ("", "")
    model.known(parent, model.root)
    return path


def test_whole_removals_against_the_model(model: Model) -> None:
    """The walk removes a tree through the backend: junk folders whole, describers last."""
    build(model, ["a.temp", ".DS_Store", "@eaDir/", "@eaDir/thesis.docx", "sub/", "sub/x.temp"])
    backend = WindowsBackend(model)
    with no_leaks(model):
        assert counts(_run(backend, target(model), True, remove=False)) == (3, 4)
        assert counts(_run(backend, target(model), True, remove=True)) == (3, 4)
    assert model.root.children == {}


def test_refusals_against_the_model(model: Model) -> None:
    """A tree holding anything that is not junk is refused, and nothing is removed."""
    build(model, ["a.temp", "notes.txt"])
    backend = WindowsBackend(model)
    with no_leaks(model), pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, target(model), True, remove=True)
    assert caught.value.entry_name == "notes.txt"
    tree_node = (model.root.children or {})["t"]
    assert set(tree_node.children or {}) == {"a.temp", "notes.txt"}


#: The tree of the attack of finding C2: a junk folder, whose files are junk
#: whatever their names, holding names that a victim's folder holds too.
ATTACKED = ["@eaDir/", "@eaDir/a.jpg", "@eaDir/thesis.docx", "@eaDir/bait/", "@eaDir/bait/x.jpg"]

#: The moments at which the attack is staged: the operation of the walk, the
#: name it concerns, and which call of it (phase 1 makes the first call of
#: each, phase 2 the second). Phase 1 lists t, @eaDir and bait; phase 2 lists
#: t, lists it again before its first describer (@eaDir is one), then
#: @eaDir: the sixth listing. The same moments as the Rust crate's tests.
MOMENTS = [
    ("open_dir_at", "t", 2),  # Between the phases: phase 2 reopens the target.
    ("stat_at", "@eaDir", 2),  # Before the junk folder is examined again...
    ("open_dir_at", "@eaDir", 2),  # ...between its examination and its opening...
    ("list", "", 6),  # ...between its opening and its listing...
    ("unlink", "a.jpg", 1),  # ...before its first file is deleted...
    ("stat_at", "bait", 2),  # ...before a subfolder of the listing is examined...
    ("stat_at", "thesis.docx", 2),  # ...before a file of the listing is examined...
    ("rmdir", "@eaDir", 1),  # ...and once it is emptied, before it is removed.
]


def at_moment(op: str, name: str, nth: int, act: Callable[[], None]) -> Callable[..., None]:
    """A hook of :class:`Faulty` that calls ``act`` just before the ``nth`` ``op`` on ``name``."""
    seen = 0

    def hook(current: str, current_name: str) -> None:
        """Act at the chosen call; let every call through."""
        nonlocal seen
        if current == op and current_name == name:
            seen += 1
            if seen == nth:
                act()

    return hook


@pytest.mark.parametrize(("op", "name", "nth"), MOMENTS)
def test_swapped_junk_folders_never_redirect_the_model(
    model: Model, op: str, name: str, nth: int
) -> None:
    """The attack of finding C2, against the model, at every moment of the Rust crate's tests.

    ``@eaDir`` is moved out of the tree and a junction takes its name: every
    handle opened before the swap still holds the original folder, and
    every open after it opens the junction itself (the model fails any open
    that would follow it) and refuses it. Nothing outside the tree is
    touched, the junction stays, and the removal fails, leaving no handle
    open.
    """
    root = build(model, ATTACKED)
    victim = model.folder(model.root, "victim")
    for file in ["a.jpg", "thesis.docx"]:
        model.file(victim, file)
    staged: list[bool] = []

    def swap() -> None:
        """Move @eaDir away, and put a junction in its place."""
        assert root.children is not None
        model.add(model.root, "away", root.children.pop("@eaDir"))
        model.junction(root, "@eaDir")
        staged.append(True)

    faulty = Faulty(WindowsBackend(model), at_moment(op, name, nth, swap))
    with no_leaks(model), pytest.raises(JunkCleanerError):
        _run(faulty, target(model), False, remove=True)
    assert staged, "the attack was staged"
    assert set(victim.children or {}) == {"a.jpg", "thesis.docx"}, "the victim's files survive"
    assert root.children is not None
    assert root.children["@eaDir"].tag == IO_REPARSE_TAG_MOUNT_POINT, "the junction stays"


#: The tree of the test of handles: every kind of entry the walk treats apart.
EVERY_KIND = ["a.temp", "._a.temp", ".DS_Store", "@eaDir/", "@eaDir/x", "sub/", "sub/y.temp"]


def test_handles_are_closed_on_every_path(model: Model) -> None:
    """Every failure of every call of a removal leaves no handle open.

    The removal of a tree of every kind of entry is run once to count its
    calls, then once more for each call, failing that call (a close
    excepted, whose failure would leave its handle open by definition);
    whatever each run does, the model holds no handle afterwards.
    """
    calls: list[str] = []
    build(model, EVERY_KIND)
    model.hook = lambda method, _arguments: calls.append(method)
    assert counts(_run(WindowsBackend(model), target(model), True, remove=True)) == (3, 5)
    assert len(calls) > 100
    for index, method in enumerate(calls):
        if method == "close":
            continue
        fresh = Model()
        build(fresh, EVERY_KIND)

        def fail(
            _method: str,
            _arguments: tuple[Any, ...],
            index: int = index,
            numbers: Iterator[int] = itertools.count(),  # noqa: B008 - one count per run
        ) -> None:
            """Fail the call numbered ``index`` (its own count of the calls is ``numbers``)."""
            if next(numbers) == index:
                raise _SystemError(ERROR_ACCESS_DENIED, "Injected.", STATUS_ACCESS_DENIED)

        fresh.hook = fail
        with no_leaks(fresh), suppress(JunkCleanerError):
            _run(WindowsBackend(fresh), target(fresh), True, remove=True)


# --- The real system (Windows only) ---------------------------------------------------


def real_system() -> Any:
    """The system calls of this process, through ctypes; Windows only."""
    if sys.platform == "win32":
        return native()
    pytest.skip("needs the Windows system itself")


def real_backend() -> WindowsBackend:
    """The Windows backend over the real system."""
    return WindowsBackend(real_system())


def backend_named(which: str) -> Any:
    """The path backend (``path``) or the handle backend (``handles``) of Windows."""
    return PathBackend() if which == "path" else real_backend()


class Proxy:
    """The real system, with a hook called before each call, which may act or fail."""

    def __init__(self, inner: Any, hook: Hook) -> None:
        """Pass every call to ``inner``, once ``hook(method, arguments)`` has run."""
        self.inner = inner
        self.hook = hook

    def open_at(self, root: Handle, name: str, access: int, options: int) -> Handle:
        """NtOpenFile."""
        self.hook("open_at", (root, name, access, options))
        return self.inner.open_at(root, name, access, options)  # type: ignore[no-any-return]

    def open_path(self, path: str, access: int, flags: int) -> Handle:
        """CreateFileW."""
        self.hook("open_path", (path, access, flags))
        return self.inner.open_path(path, access, flags)  # type: ignore[no-any-return]

    def query(self, handle: Handle, info_class: int, size: int) -> bytes:
        """GetFileInformationByHandleEx."""
        self.hook("query", (handle, info_class, size))
        return self.inner.query(handle, info_class, size)  # type: ignore[no-any-return]

    def query_classic(self, handle: Handle) -> bytes:
        """GetFileInformationByHandle."""
        self.hook("query_classic", (handle,))
        return self.inner.query_classic(handle)  # type: ignore[no-any-return]

    def file_type(self, handle: Handle) -> int:
        """GetFileType."""
        self.hook("file_type", (handle,))
        return self.inner.file_type(handle)  # type: ignore[no-any-return]

    def set_information(self, handle: Handle, info_class: int, payload: bytes) -> None:
        """SetFileInformationByHandle."""
        self.hook("set_information", (handle, info_class, payload))
        self.inner.set_information(handle, info_class, payload)

    def close(self, handle: Handle) -> None:
        """CloseHandle."""
        self.hook("close", (handle,))
        self.inner.close(handle)


def junction(link: Path, target: Path) -> None:
    """Create a junction at ``link`` to the directory ``target``, which needs no privilege.

    Checks that both backends' reading of kinds sees it as the walk must: a
    symbolic link.
    """
    result = subprocess.run(  # noqa: S603 - fixed arguments, paths of the test
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"mklink /J {link}: {result.stdout}{result.stderr}"
    assert _is_junk._kind_of(os.lstat(link)) is FileKind.SYMLINK


def symbolic_link(link: Path, target: Path, *, directory: bool) -> None:
    """Create a symbolic link, or skip the test, saying why, where this process may not.

    Creating one needs the privilege to create symbolic links (developer
    mode, administrator rights, or the SYSTEM account).
    """
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError as error:
        pytest.skip(f"symbolic links cannot be created here, without the privilege ({error})")


def attributes_of(path: Path) -> int:
    """The Windows attributes of ``path``, read without following it."""
    if sys.platform == "win32":
        return os.lstat(path).st_file_attributes
    pytest.skip("needs the Windows system itself")


def set_read_only(path: Path, *, read_only: bool) -> None:
    """Set or clear the read-only attribute of a file or folder, and check it took."""
    os.chmod(path, stat.S_IREAD if read_only else stat.S_IREAD | stat.S_IWRITE)
    assert bool(attributes_of(path) & READONLY) is read_only


def icacls(path: Path, *arguments: str) -> None:
    """Run icacls on ``path``, and fail if it fails."""
    result = subprocess.run(  # noqa: S603 - fixed arguments, paths of the test
        ["icacls", str(path), *arguments],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"icacls {path} {arguments}: {result.stdout}{result.stderr}"


def handle_count() -> int:
    """The number of handles this process holds (GetProcessHandleCount)."""
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        kernel32.GetProcessHandleCount.argtypes = (ctypes.c_void_p, ctypes.c_void_p)
        count = ctypes.c_uint32()
        assert kernel32.GetProcessHandleCount(
            kernel32.GetCurrentProcess(), ctypes.addressof(count)
        ), ctypes.get_last_error()
        return count.value
    pytest.skip("needs the Windows system itself")


#: The files of the folder outside the tree that the attack aims at, with
#: their contents: the same names as the junk inside the tree.
VICTIM = (("a.jpg", "victim a"), ("thesis.docx", "victim thesis"), ("bait/x.jpg", "victim x"))


def attack_tree(base: Path) -> tuple[Path, Path]:
    """Build the tree of the attack, and the victim's folder beside it.

    ``t/@eaDir`` holds ``a.jpg``, ``thesis.docx`` and ``bait/x.jpg`` (junk
    whatever their names, being inside a junk folder); ``victim`` holds
    files of the same names, which are no part of the tree.
    """
    root = tree(base, ATTACKED)
    victim = base / "victim"
    (victim / "bait").mkdir(parents=True)
    for name, content in VICTIM:
        (victim / name).write_text(content, encoding="utf-8")
    return root, victim


def victim_intact(victim: Path) -> bool:
    """Whether every file of the victim's folder is still there, unchanged."""
    return all(
        (victim / name).is_file() and (victim / name).read_text(encoding="utf-8") == content
        for name, content in VICTIM
    )


def swap(root: Path, victim: Path) -> None:
    """Move ``t/@eaDir`` out of the tree and put a junction to the victim in its place.

    Then check that the path the tree had leads outside it, so that the
    attack is known to be staged, not merely attempted.
    """
    junk = root / "@eaDir"
    junk.rename(root.parent / "away")
    junction(junk, victim)
    assert (junk / "thesis.docx").read_text(encoding="utf-8") == "victim thesis"


@windows_only
@pytest.mark.parametrize(("op", "name", "nth"), MOMENTS)
def test_junctions_swapped_in_never_redirect_the_removal(
    tmp_path: Path, op: str, name: str, nth: int
) -> None:
    """Finding C2: a junk folder swapped for a junction never sends the removal outside the tree.

    Between the phases, or between any two operations of phase 2, every
    handle opened before the swap still names the original folder, and
    every open after it opens the junction itself and refuses it: the files
    outside survive, unchanged, at every moment; the junction is not removed
    either, and the removal fails.
    """
    root, victim = attack_tree(tmp_path)
    staged: list[bool] = []

    def act() -> None:
        """Stage the swap."""
        swap(root, victim)
        staged.append(True)

    with pytest.raises(JunkCleanerError):
        _run(Faulty(real_backend(), at_moment(op, name, nth, act)), root, False, remove=True)
    assert staged, "the attack was staged"
    assert victim_intact(victim), "files outside the tree were deleted"
    assert _is_junk._kind_of(os.lstat(root / "@eaDir")) is FileKind.SYMLINK, "the junction stays"


@windows_only
def test_the_path_backend_leaves_a_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: through paths, the swap staged inside an unlink reaches outside the tree.

    The path backend verifies, before each unlink, that every directory
    down to the file is still the one it opened; the swap staged here comes
    after that verification, at the instant the unlink resolves its path,
    and the victim's file of that name is deleted. The next operation's
    verification stops the removal. So the attack is real, and staged in a
    way that reaches outside: the backend that works through handles is
    what defeats it (next test).
    """
    root, victim = attack_tree(tmp_path)
    real_unlink = os.unlink
    staged: list[bool] = []

    def unlink(path: Any, *arguments: Any, **keywords: Any) -> None:
        """Swap @eaDir for the junction just before the first junk file is unlinked."""
        if os.fspath(path).endswith("a.jpg") and not staged:
            staged.append(True)
            swap(root, victim)
        real_unlink(path, *arguments, **keywords)

    monkeypatch.setattr(os, "unlink", unlink)
    with pytest.raises(IncompleteRemovalError):
        _run(PathBackend(), root, False, remove=True)
    monkeypatch.undo()
    assert staged
    assert not (victim / "a.jpg").exists(), "the staging did not reach outside the tree"
    assert (victim / "thesis.docx").exists(), "the verification stopped the next operation"


@windows_only
def test_handles_close_the_window(tmp_path: Path) -> None:
    """The same swap, staged inside the deletion itself, never reaches outside through handles.

    Staged at the system call that opens the first junk file for its
    deletion, relative to the handle of @eaDir: that handle still holds the
    original folder, so the file deleted is the original one, moved away
    with its folder, and the victim's survives; the removal then refuses
    the junction.
    """
    root, victim = attack_tree(tmp_path)
    staged: list[bool] = []

    def hook(method: str, arguments: tuple[Any, ...]) -> None:
        """Swap @eaDir just before the first open of a.jpg for its deletion."""
        if (
            method == "open_at"
            and arguments[1] == "a.jpg"
            and arguments[3] & _windows._FILE_NON_DIRECTORY_FILE
            and not staged
        ):
            staged.append(True)
            swap(root, victim)

    with pytest.raises(IncompleteRemovalError) as caught:
        _run(WindowsBackend(Proxy(real_system(), hook)), root, False, remove=True)
    assert staged
    assert caught.value.removed.files_removed >= 1
    assert victim_intact(victim)
    assert not (tmp_path / "away" / "a.jpg").exists(), "the original junk file went"


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
@pytest.mark.parametrize("name", ["link", "@eaDir"])
def test_junctions_are_never_followed(tmp_path: Path, which: str, name: str) -> None:
    """Junctions block removals, inside the tree or named like a junk folder, and are no target.

    A junk file outside, which each junction leads to, survives, and so does
    every junction.
    """
    backend = backend_named(which)
    root = tree(tmp_path, [])
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.temp").write_bytes(b"precious")
    junction(root / name, outside)
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.reason is NonJunkReason.NOT_REGULAR
    assert caught.value.kind is FileKind.SYMLINK
    assert caught.value.path == str(root / name)
    assert (outside / "keep.temp").exists()
    assert os.path.lexists(root / name)
    with pytest.raises(NotADirectoryError) as target_error:
        _run(backend, root / name, True, remove=True)
    assert getattr(target_error.value, "kind", None) is FileKind.SYMLINK
    assert (outside / "keep.temp").exists()


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
@pytest.mark.parametrize("directory", [True, False])
def test_symbolic_links_are_never_followed(tmp_path: Path, which: str, directory: bool) -> None:
    """Symbolic links to a folder or to a file block removals and are no target.

    Skipped, saying so, where this process may not create one.
    """
    backend = backend_named(which)
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.temp"
    keep.write_bytes(b"precious")
    root = tree(tmp_path, [])
    name = "dlink" if directory else "f.temp"
    symbolic_link(root / name, outside if directory else keep, directory=directory)
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, True, remove=True)
    assert caught.value.kind is FileKind.SYMLINK
    assert keep.exists()
    assert os.path.lexists(root / name)
    if directory:
        with pytest.raises(NotADirectoryError):
            _run(backend, root / name, True, remove=True)


def never_entered_or_deleted(
    backend: WindowsBackend, root: Path, name: str, *, of_directory: bool
) -> None:
    """Check, through the backend's own operations, that ``root/name`` is a link left alone.

    It is examined as a symbolic link, never entered, never deleted. A link
    to a directory (a junction too) is a directory to an open: it is never
    entered as a plain one, never unlinked as a file, never removed as a
    plain directory. A link to a file fails the open of a directory itself,
    and is never unlinked as a plain file.
    """
    directory = backend.open_dir(str(root))
    try:
        assert backend.stat_at(directory, name).kind is FileKind.SYMLINK
        with pytest.raises(NotADirectoryError):
            backend.open_dir_at(directory, name)
        if of_directory:
            with pytest.raises(IsADirectoryError):
                backend.unlink_at(directory, name)
            with pytest.raises(OSError, match="not a plain directory"):
                backend.rmdir_at(directory, name)
        else:
            with pytest.raises(OSError, match="not a plain regular file"):
                backend.unlink_at(directory, name)
            with pytest.raises(NotADirectoryError):
                backend.rmdir_at(directory, name)
    finally:
        backend.close(directory)
    assert os.path.lexists(root / name)


@windows_only
def test_junctions_are_never_entered_or_deleted(tmp_path: Path) -> None:
    """Through the backend's own operations, a junction is a link, never entered or deleted."""
    root = tree(tmp_path, [])
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.temp"
    keep.write_bytes(b"precious")
    junction(root / "junction", outside)
    never_entered_or_deleted(real_backend(), root, "junction", of_directory=True)
    assert keep.read_bytes() == b"precious"


@windows_only
def test_symbolic_links_are_never_entered_or_deleted(tmp_path: Path) -> None:
    """So are symbolic links, to a folder and to a file, where this process may create them."""
    root = tree(tmp_path, [])
    outside = tmp_path / "outside"
    outside.mkdir()
    keep = outside / "keep.temp"
    keep.write_bytes(b"precious")
    symbolic_link(root / "dlink", outside, directory=True)
    symbolic_link(root / "flink.temp", keep, directory=False)
    never_entered_or_deleted(real_backend(), root, "dlink", of_directory=True)
    never_entered_or_deleted(real_backend(), root, "flink.temp", of_directory=False)
    assert keep.read_bytes() == b"precious"


@windows_only
def test_metadata_agrees_with_os_lstat(tmp_path: Path) -> None:
    """Kinds and identities agree with os.lstat, and an entry examined and opened is one object."""
    root = tree(tmp_path, ["file.temp", "sub/", "other/"])
    junction(root / "link", tmp_path)
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        for name in ["file.temp", "sub", "link"]:
            meta = backend.stat_at(directory, name)
            status = os.lstat(root / name)
            assert meta.kind is _is_junk._kind_of(status), name
            # CPython 3.12 and later read FILE_ID_INFO, as the backend does.
            # 3.11 reads BY_HANDLE_FILE_INFORMATION, whose 32-bit volume
            # serial is the low half of the 64-bit one (seen on the
            # pipeline's Windows runner), and whose file index is, on NTFS,
            # the 128-bit identifier itself. The backend compares only its
            # own readings with each other, never with os.stat's.
            assert meta.device is not None, name
            device = meta.device if sys.version_info >= (3, 12) else meta.device & 0xFFFF_FFFF
            assert (device, meta.inode) == (status.st_dev, status.st_ino), name
            assert (meta.mount, meta.owner, meta.sticky) == (None, None, False)
        named = backend.stat_at(directory, "sub")
        child = backend.open_dir_at(directory, "sub")
        try:
            opened_meta = backend.stat_dir(child)
        finally:
            backend.close(child)
        assert (named.device, named.inode) == (opened_meta.device, opened_meta.inode)
        assert backend.stat_at(directory, "other").inode != named.inode
        assert backend.stat_dir(directory).inode == os.stat(root).st_ino
    finally:
        backend.close(directory)


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
def test_read_only_files_are_predicted(tmp_path: Path, which: str) -> None:
    """A read-only file is predicted to refuse its deletion, and nothing is removed.

    The handle backend's deletion itself refuses it too: the attribute is
    never ignored.
    """
    backend = backend_named(which)
    root = tree(tmp_path, ["a.temp", "b.temp"])
    locked = root / "b.temp"
    set_read_only(locked, read_only=True)
    try:
        with pytest.raises(JunkCleanerIOError) as caught:
            _run(backend, root, False, remove=True)
        handles = real_backend()
        directory = handles.open_dir(str(root))
        try:
            with pytest.raises(PermissionError):
                handles.unlink_at(directory, "b.temp")
        finally:
            handles.close(directory)
    finally:
        set_read_only(locked, read_only=False)
    assert (caught.value.filename, caught.value.errno) == (str(locked), errno.EACCES)
    assert (root / "a.temp").exists(), "nothing removed"
    assert locked.exists()


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
@pytest.mark.parametrize("folder", ["sub", ""])
def test_read_only_folders_are_predicted(tmp_path: Path, which: str, folder: str) -> None:
    """A read-only folder, inside the tree or as the target, is predicted; nothing is removed."""
    backend = backend_named(which)
    root = tree(tmp_path, ["a.temp", "sub/", "sub/c.temp"] if folder else ["a.temp"])
    locked = root / folder if folder else root
    set_read_only(locked, read_only=True)
    try:
        with pytest.raises(JunkCleanerIOError) as caught:
            _run(backend, root, True, remove=True)
    finally:
        set_read_only(locked, read_only=False)
    assert (caught.value.filename, caught.value.errno) == (str(locked), errno.EACCES)
    assert (root / "a.temp").exists(), "nothing removed"


@windows_only
def test_read_only_folders_cannot_be_deleted(tmp_path: Path) -> None:
    """The premise of that prediction: the handle deletion refuses a read-only folder."""
    root = tree(tmp_path, ["locked/"])
    set_read_only(root / "locked", read_only=True)
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        with pytest.raises(PermissionError):
            backend.rmdir_at(directory, "locked")
    finally:
        backend.close(directory)
        set_read_only(root / "locked", read_only=False)
    assert (root / "locked").is_dir()


@windows_only
def test_read_only_parents_do_not_block(tmp_path: Path) -> None:
    """A folder inside a read-only folder (as Explorer marks Documents) is removed by handles."""
    root = tree(tmp_path, ["inner/", "inner/a.temp"])
    set_read_only(root, read_only=True)
    try:
        outcome = _run(real_backend(), root / "inner", False, remove=True)
    finally:
        set_read_only(root, read_only=False)
    assert counts(outcome) == (1, 1)
    assert not (root / "inner").exists()


@windows_only
def test_access_control_lists_are_predicted(tmp_path: Path) -> None:
    """A list that denies a deletion is predicted, and one that only seems to is not.

    Everyone (S-1-1-0) is denied DELETE on b.temp; while the folder grants
    FILE_DELETE_CHILD (as its owner's folder does), Windows still lets b.temp
    be deleted, and both the prediction and the deletion agree. Once the
    folder denies FILE_DELETE_CHILD too, the deletion is denied, predicted,
    and nothing is removed.
    """
    root = tree(tmp_path, ["a.temp", "b.temp"])
    locked = root / "b.temp"
    backend = real_backend()
    icacls(locked, "/deny", "*S-1-1-0:(DE)")
    try:
        directory = backend.open_dir(str(root))
        try:
            backend.check_deletable(directory, "b.temp")
            icacls(root, "/deny", "*S-1-1-0:(DC)")
            try:
                with pytest.raises(PermissionError):
                    backend.check_deletable(directory, "b.temp")
                backend.check_deletable(directory, "a.temp")
                with pytest.raises(JunkCleanerIOError) as caught:
                    _run(backend, root, False, remove=True)
            finally:
                icacls(root, "/remove:d", "*S-1-1-0")
        finally:
            backend.close(directory)
        assert (caught.value.filename, caught.value.errno) == (str(locked), errno.EACCES)
        assert (root / "a.temp").exists(), "nothing removed"
        assert counts(_run(backend, root, False, remove=True)) == (1, 2)
    finally:
        if locked.exists():
            icacls(locked, "/remove:d", "*S-1-1-0")


def wide_name(units: list[int], rest: str) -> str:
    """The name made of the UTF-16 units ``units`` (unpaired surrogates allowed) and ``rest``."""
    return "".join(chr(unit) for unit in units) + rest


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
def test_names_that_are_not_valid_utf16(tmp_path: Path, which: str) -> None:
    """Names with unpaired surrogates are judged and removed exactly.

    A junk one goes; one that is not junk is refused under its own name.
    """
    backend = backend_named(which)
    junk = wide_name([ord("x"), 0xD800], ".temp")
    root = tree(tmp_path / "1", [])
    (root / junk).write_bytes(b"")
    assert counts(_run(backend, root, False, remove=True)) == (1, 1)
    kept = wide_name([0xDC00], ".py")
    root = tree(tmp_path / "2", ["a.temp"])
    (root / kept).write_bytes(b"")
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend, root, False, remove=True)
    assert caught.value.reason is NonJunkReason.UNLISTED
    assert caught.value.path == str(root / kept)
    assert (root / "a.temp").exists()
    assert (root / kept).exists()


@windows_only
def test_listings_are_exact_and_complete(tmp_path: Path) -> None:
    """The handle listing returns names exactly, from the first on every call, in many batches."""
    root = tree(tmp_path, [])
    expected = [wide_name([ord("x"), 0xD800], ".temp"), wide_name([0xDC00], ".py")]
    # A thousand names of 65 characters fill some fifteen buffers of 64 KiB... and
    # more than a hundred entries of a listing's batches either way.
    expected += [f"{index:0>60}.temp" for index in range(1000)]
    for name in expected:
        (root / name).write_bytes(b"")
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        for _ in range(2):
            assert sorted(backend.list(directory)) == sorted(expected)
        for name in expected[:500]:
            (root / name).unlink()
        assert sorted(backend.list(directory)) == sorted(expected[500:])
    finally:
        backend.close(directory)


@windows_only
def test_trailing_dots_and_spaces_are_exact(tmp_path: Path) -> None:
    """Names that Win32 would rewrite are opened exactly, and a junk folder of them goes whole."""
    root = tree(tmp_path, ["b.temp", "@eaDir/"])
    verbatim = "\\\\?\\" + str(root)
    with open(verbatim + "\\b.temp.", "wb") as dotted:
        dotted.write(b"dot")
    for name in ["x.jpg.", "y.jpg "]:
        with open(verbatim + "\\@eaDir\\" + name, "wb"):
            pass
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        plain = backend.stat_at(directory, "b.temp")
        dotted_meta = backend.stat_at(directory, "b.temp.")
        assert plain.inode != dotted_meta.inode
        backend.unlink_at(directory, "b.temp.")
        assert not os.path.lexists(verbatim + "\\b.temp.")
        assert (root / "b.temp").exists(), "the other file stays"
    finally:
        backend.close(directory)
    assert counts(_run(backend, root, False, remove=True)) == (2, 3)
    assert not root.exists()


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
def test_long_paths(tmp_path: Path, which: str) -> None:
    """Paths longer than MAX_PATH: a target reached by one, and a tree deeper than it."""
    backend = backend_named(which)
    root = tree(tmp_path, [])
    path = root
    for letter in "abcde":
        path = path / (letter * 60)
        os.mkdir("\\\\?\\" + str(path))
        with open("\\\\?\\" + str(path / "x.temp"), "wb"):
            pass
    assert len(str(path)) > 260
    assert counts(_run(backend, path, False, remove=True)) == (1, 1)
    assert counts(_run(backend, root, True, remove=True)) == (5, 4)
    assert not root.exists()


@windows_only
def test_operations_report_what_they_meet(tmp_path: Path) -> None:
    """Each operation reports the kinds and absences it meets as the walk expects.

    The removal of a directory that is not empty is refused with ENOTEMPTY,
    on which the walk lists it again; an empty one goes even while a handle
    to it is open, as the walk holds one to every directory it removes.
    """
    root = tree(tmp_path, ["full/", "full/x.temp", "empty/", "file.temp"])
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        with pytest.raises(OSError, match="not empty") as full:
            backend.rmdir_at(directory, "full")
        assert full.value.errno == errno.ENOTEMPTY
        assert (root / "full" / "x.temp").exists()
        held = backend.open_dir_at(directory, "empty")
        backend.rmdir_at(directory, "empty")
        backend.close(held)
        assert not (root / "empty").exists()
        with pytest.raises(NotADirectoryError):
            backend.rmdir_at(directory, "file.temp")
        with pytest.raises(IsADirectoryError):
            backend.unlink_at(directory, "full")
        with pytest.raises(NotADirectoryError):
            backend.open_dir_at(directory, "file.temp")
        with pytest.raises(NotADirectoryError):
            backend.open_dir(str(root / "file.temp"))
        for missing in ["missing", "missing.temp"]:
            for operation in [backend.unlink_at, backend.rmdir_at, backend.stat_at]:
                with pytest.raises(FileNotFoundError):
                    operation(directory, missing)
            with pytest.raises(FileNotFoundError):
                backend.open_dir_at(directory, missing)
            backend.check_deletable(directory, missing)
        with pytest.raises(FileNotFoundError):
            backend.open_dir(str(root / "missing"))
        backend.unlink_at(directory, "file.temp")
        assert not (root / "file.temp").exists()
    finally:
        backend.close(directory)


@windows_only
def test_names_of_dos_devices_are_exact(tmp_path: Path) -> None:
    """Names that Win32 takes for devices (aux.temp, nul.temp, COM1.temp) are entries here.

    An open relative to a handle knows no DOS devices, so such entries are
    examined, listed and deleted like any other: the tree goes, where the
    Rust crate, whose cap-std refuses to open them, refuses it.
    """
    root = tree(tmp_path, ["a.temp"])
    verbatim = "\\\\?\\" + str(root)
    names = ["aux.temp", "nul.temp", "COM1.temp"]
    for name in names:
        with open(verbatim + "\\" + name, "wb"):
            pass
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        for name in names:
            assert backend.stat_at(directory, name).kind is FileKind.REGULAR_FILE
    finally:
        backend.close(directory)
    assert counts(_run(backend, root, False, remove=True)) == (1, 4)
    assert not os.path.lexists(verbatim)


@windows_only
def test_deletion_reaches_the_opened_object(tmp_path: Path) -> None:
    """The deletion reaches the object that was opened, not the name.

    A file and a directory renamed after they were opened are the ones
    deleted; the newcomers that took their names stay.
    """
    root = tree(tmp_path, ["a.temp", "d/"])
    backend = real_backend()
    directory = backend.open_dir(str(root))
    reading = _windows._FILE_READ_ATTRIBUTES
    try:
        file = backend._open(directory, "a.temp", reading, _windows._FILE_NON_DIRECTORY_FILE, "a")
        folder = backend._open(directory, "d", reading, _windows._FILE_DIRECTORY_FILE, "d")
        try:
            (root / "a.temp").rename(root / "moved.temp")
            (root / "a.temp").write_bytes(b"newcomer")
            (root / "d").rename(root / "moved")
            (root / "d").mkdir()
            backend._delete(
                file, "a.temp", FileKind.REGULAR_FILE, _windows._FILE_NON_DIRECTORY_FILE
            )
            backend._delete(folder, "d", FileKind.DIRECTORY, _windows._FILE_DIRECTORY_FILE)
        finally:
            backend.close(file)
            backend.close(folder)
    finally:
        backend.close(directory)
    assert not (root / "moved.temp").exists(), "the opened file went"
    assert not (root / "moved").exists(), "the opened directory went"
    assert (root / "a.temp").read_bytes() == b"newcomer"
    assert (root / "d").is_dir()


@contextmanager
def held(directory: Path, name: str) -> Iterator[None]:
    """Hold a handle to ``directory/name`` for the block, sharing all, as an indexer would."""
    system = real_system()
    parent = system.open_path(
        str(directory),
        _windows._DIRECTORY_ACCESS | _windows._SYNCHRONIZE,
        _windows._FILE_FLAG_BACKUP_SEMANTICS,
    )
    try:
        handle = system.open_at(
            parent,
            name,
            _windows._FILE_READ_ATTRIBUTES | _windows._SYNCHRONIZE,
            _windows._FILE_OPEN_REPARSE_POINT | _windows._FILE_SYNCHRONOUS_IO_NONALERT,
        )
    finally:
        system.close(parent)
    try:
        yield
    finally:
        system.close(handle)


def classic_only(method: str, arguments: tuple[Any, ...]) -> None:
    """A hook under which the file system does not know POSIX semantics."""
    if method == "set_information" and arguments[1] == _windows._FILE_DISPOSITION_INFO_EX:
        raise _SystemError(87, "Injected: the parameter is incorrect.")


@windows_only
def test_posix_semantics_remove_files_others_hold_open(tmp_path: Path) -> None:
    """The evidence for POSIX semantics: a junk file another program holds open still goes.

    With POSIX semantics its name leaves the folder at once, and the folder
    is removed while the other handle is still open. With the classic
    disposition (forced here) the file lingers, marked for deletion, until
    that handle closes: the folder refuses its removal, the walk lists it
    again until it gives up, and the removal stops part-way; once the handle
    closes, the file has gone.
    """
    root = tree(tmp_path / "posix", ["a.temp", "b.temp"])
    with held(root, "a.temp"):
        assert counts(_run(real_backend(), root, False, remove=True)) == (1, 2)
        assert not root.exists()
    root = tree(tmp_path / "classic", ["a.temp", "b.temp"])
    classic = WindowsBackend(Proxy(real_system(), classic_only))
    with held(root, "a.temp"):
        with pytest.raises(IncompleteRemovalError) as caught:
            _run(classic, root, False, remove=True)
        assert counts(caught.value.removed) == (0, 2)
        assert "a.temp" in os.listdir(root)
        directory = classic.open_dir(str(root))
        try:
            with pytest.raises(FileNotFoundError):
                classic.stat_at(directory, "a.temp")  # Being deleted: taken for gone.
        finally:
            classic.close(directory)
    assert os.listdir(root) == []
    assert counts(_run(classic, root, False, remove=True)) == (1, 0)


@windows_only
def test_fallbacks_on_the_real_system(tmp_path: Path) -> None:
    """The older classes and the classic disposition work on the real system as on the model.

    Identities through GetFileInformationByHandle (the file index is the low
    half of NTFS's 128-bit identifier, and the 32-bit serial number the low
    half of the 64-bit one); listings through the FileFullDirectory classes;
    deletion through the classic disposition.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp"])

    def older(method: str, arguments: tuple[Any, ...]) -> None:
        """Refuse FileIdInfo, the FileIdBothDirectory classes and POSIX semantics."""
        if method == "query" and arguments[1] in (_windows._FILE_ID_INFO, 10, 11):
            raise _SystemError(87, "Injected: the parameter is incorrect.")
        classic_only(method, arguments)

    modern = real_backend()
    old = WindowsBackend(Proxy(real_system(), older))
    directory = modern.open_dir(str(root))
    try:
        new_meta = modern.stat_at(directory, "a.temp")
        old_meta = old.stat_at(directory, "a.temp")
        assert old_meta.inode == new_meta.inode
        assert old_meta.device == (new_meta.device or 0) & 0xFFFF_FFFF
        assert sorted(old.list(directory)) == sorted(modern.list(directory)) == ["a.temp", "sub"]
    finally:
        modern.close(directory)
    assert counts(_run(old, root, True, remove=True)) == (2, 2)
    assert not root.exists()


@windows_only
def test_the_system_reports_its_failures(tmp_path: Path) -> None:
    """Every call of the ctypes binding reports a failure as the system gives it."""
    system = real_system()
    with pytest.raises(_SystemError) as missing:
        system.open_path(str(tmp_path / "missing"), _windows._DIRECTORY_ACCESS, 0x0200_0000)
    assert missing.value.code == 2
    parent = system.open_path(
        str(tmp_path), _windows._DIRECTORY_ACCESS | _windows._SYNCHRONIZE, 0x0200_0000
    )
    options = _windows._FILE_OPEN_REPARSE_POINT | _windows._FILE_SYNCHRONOUS_IO_NONALERT
    access = _windows._FILE_READ_ATTRIBUTES | _windows._SYNCHRONIZE
    try:
        with pytest.raises(_SystemError) as absent:
            system.open_at(parent, "absent", access, options)
        assert (absent.value.code, absent.value.status) == (2, STATUS_OBJECT_NAME_NOT_FOUND)
        with pytest.raises(_SystemError) as long_name:
            system.open_at(parent, "x" * 40_000, access, options)
        assert long_name.value.code == _windows._ERROR_FILENAME_EXCED_RANGE
        with pytest.raises(_SystemError) as bad_class:
            system.query(parent, 999, 64)
        assert bad_class.value.code == 87
        with pytest.raises(_SystemError):
            system.set_information(parent, 999, b"\0\0\0\0")
        assert system.file_type(parent) == 1
        assert len(system.query_classic(parent)) == 52
    finally:
        system.close(parent)
    with pytest.raises(_SystemError) as closed:
        system.query_classic(parent)
    assert closed.value.code == ERROR_INVALID_HANDLE
    with pytest.raises(_SystemError) as twice:
        system.close(parent)
    assert twice.value.code == ERROR_INVALID_HANDLE


@windows_only
def test_no_handle_leaks(tmp_path: Path) -> None:
    """Every path through the backend closes what it opened.

    The process's handles are counted, removals that fail at every stage
    (refused, failing in phase 1, stopping in phase 2, a subdirectory
    failing after it was opened) and one that succeeds are run twenty times
    over, and the handles are counted again: any leak would show.
    """

    def denied() -> PermissionError:
        """A fresh refusal."""
        return PermissionError(errno.EACCES, "Permission denied")

    def rounds(count: int, base: Path) -> None:
        """Run every kind of removal ``count`` times under ``base``."""
        for index in range(count):
            root = tree(base / str(index), ["a.temp", "sub/", "sub/b.temp", "sub/deeper/"])
            (root / "sub" / "deeper" / "c.py").write_bytes(b"")
            backend = real_backend()
            with pytest.raises(JunkCleanerError):
                _run(backend, root, True, remove=True)
            with pytest.raises(JunkCleanerError):
                _run(inject(backend, "list", "", 3, denied()), root, True, remove=True)
            with pytest.raises(JunkCleanerError):
                _run(inject(backend, "stat_dir", "", 3, denied()), root, True, remove=True)
            with pytest.raises(JunkCleanerError):
                _run(mounted_at(backend, 2), root, True, remove=True)
            (root / "sub" / "deeper" / "c.py").unlink()
            with pytest.raises(IncompleteRemovalError):
                _run(inject(backend, "unlink", "b.temp", 1, denied()), root, True, remove=True)
            assert counts(_run(backend, root, True, remove=True)) == (3, 1)

    rounds(1, tmp_path / "warm-up")  # Whatever the interpreter opens once, it opens here.
    before = handle_count()
    rounds(20, tmp_path / "counted")
    assert handle_count() == before


@windows_only
def test_relists_give_up_on_entries_that_linger(tmp_path: Path) -> None:
    """An entry someone else is deleting (classic) lingers; the walk gives up after its relists."""
    root = tree(tmp_path, ["a.temp"])
    system = real_system()
    with held(root, "a.temp"):
        parent = system.open_path(
            str(root),
            _windows._DIRECTORY_ACCESS | _windows._SYNCHRONIZE,
            _windows._FILE_FLAG_BACKUP_SEMANTICS,
        )
        try:
            marking = system.open_at(
                parent,
                "a.temp",
                _windows._DELETE_ACCESS | _windows._SYNCHRONIZE,
                _windows._FILE_OPEN_REPARSE_POINT | _windows._FILE_SYNCHRONOUS_IO_NONALERT,
            )
            system.set_information(marking, _windows._FILE_DISPOSITION_INFO, b"\x01")
            system.close(marking)
        finally:
            system.close(parent)
        attempts = 0

        def count(op: str, _name: str) -> OSError | None:
            """Count the attempts to remove the target."""
            nonlocal attempts
            attempts += op == "rmdir"
            return None

        with pytest.raises(JunkCleanerIOError) as caught:
            _run(Faulty(real_backend(), count), root, False, remove=True)
        assert caught.value.errno == errno.ENOTEMPTY
        assert attempts == MAX_RELISTS + 1
    assert counts(_run(real_backend(), root, False, remove=True)) == (1, 0)
