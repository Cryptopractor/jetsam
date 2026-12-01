# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the Windows backend: its decisions, against a model of the
# Windows system that runs everywhere, and the backend itself against the
# real system on Windows, the attack of finding C2 and the findings of the
# review of the Windows engines included, mirrored from the Rust crate's
# tests (src/remove_empty/tests.rs, module windows).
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
that decide (names, kinds, errors, listings, streams) and the backend
itself against :class:`Model`, an in-memory model of the system calls it
makes, which answers as NTFS answered on Windows 11 in the experiments
behind the backend (sharing, access control lists, dispositions, streams,
remote volumes) and can fail or change at any call; there too every
instant at which an interrupt can arrive is tried. The second runs on
Windows alone, against the real system: the attack of finding C2 staged at
eight moments of a removal, with its controls, and over SMB; the findings
of the review of the Windows engines (PC1 to PC6, RA2, RA4 to RA6, RS3);
junctions and links; read-only files and folders; access control lists;
names that are not valid UTF-16, names that Win32 would rewrite and names
of DOS devices; long paths; listings of more than a thousand entries; the
semantics of the deletion; the fallbacks; and the handles, none of which
may leak, not even on an interrupt.
"""

from __future__ import annotations

import _thread
import ctypes
import dataclasses
import errno
import functools
import gc
import itertools
import os
import random
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from types import FrameType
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
    check_removable,
    remove_empty_dir,
)
from junk_cleaner._backend import HeldOpenError, Meta, NamedStreamsError
from junk_cleaner._remove_empty import MAX_RELISTS, PathBackend, _resolve, _run
from junk_cleaner._windows import (
    Handle,
    WindowsBackend,
    _another,
    _directory_meta,
    _entries,
    _entry_meta,
    _Examined,
    _is_directory,
    _kind,
    _named_streams,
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
STATUS_INVALID_INFO_CLASS = 0xC000_0003
STATUS_OBJECT_NAME_INVALID = 0xC000_0033
STATUS_OBJECT_NAME_NOT_FOUND = 0xC000_0034
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000_003A
STATUS_ACCESS_DENIED = 0xC000_0022
STATUS_FILE_LOCK_CONFLICT = 0xC000_0054
STATUS_DIRECTORY_NOT_EMPTY = 0xC000_0101
STATUS_NOT_A_DIRECTORY = 0xC000_0103
STATUS_CANNOT_DELETE = 0xC000_0121
STATUS_FILE_DELETED = _windows._STATUS_FILE_DELETED
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33
ERROR_HANDLE_EOF = 38
ERROR_DIR_NOT_EMPTY = 145
ERROR_MORE_DATA = 234
ERROR_DIRECTORY = 267
#: The access rights that sharing governs: reading data (and listing a
#: directory, the same bit), writing data, and deletion.
READ_LIKE = 0x0000_0001 | 0x0000_0020
WRITE_LIKE = 0x0000_0002 | 0x0000_0004
#: The volume serial number of the model.
SERIAL = 0x0123_4567_89AB_CDEF
#: The low 64 bits of an identifier: the file index, and a listing's FileId.
LOW_64 = 0xFFFF_FFFF_FFFF_FFFF
#: The messages of the refusals the backend and the walk share.
MOVED = "it was moved or replaced while it was being removed"
HELD_OPEN = (
    "another program holds it open without sharing its deletion "
    "(a console's current folder, for example)"
)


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


def test_identities_are_compared_only_when_known() -> None:
    """What the deletion opens is another object only if the status judged says so."""
    examined = _Examined(FileKind.REGULAR_FILE, 0, 7, 9)
    same = Meta(FileKind.REGULAR_FILE, 7, 9, None, None, sticky=False, immutable=False)
    assert not _another(None, examined)
    assert not _another(same, examined)
    assert _another(dataclasses.replace(same, inode=10), examined)
    assert _another(dataclasses.replace(same, device=8), examined)
    assert not _another(dataclasses.replace(same, device=None), examined)
    assert not _another(dataclasses.replace(same, inode=None), examined)


@pytest.mark.parametrize(
    ("status", "code", "kind", "number"),
    [
        (_windows._STATUS_DELETE_PENDING, ERROR_ACCESS_DENIED, FileNotFoundError, errno.ENOENT),
        (STATUS_FILE_DELETED, ERROR_ACCESS_DENIED, FileNotFoundError, errno.ENOENT),
        (
            _windows._STATUS_FILE_IS_A_DIRECTORY,
            ERROR_ACCESS_DENIED,
            IsADirectoryError,
            errno.EISDIR,
        ),
        (_windows._STATUS_SHARING_VIOLATION, ERROR_SHARING_VIOLATION, OSError, errno.EBUSY),
        (STATUS_FILE_LOCK_CONFLICT, ERROR_LOCK_VIOLATION, PermissionError, errno.EACCES),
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
        (None, 206, FileNotFoundError, errno.ENOENT),
    ],
)
def test_errors_keep_their_meaning(
    status: int | None, code: int, kind: type[OSError], number: int
) -> None:
    """Failures become the errors CPython raises, except where the code alone would mislead.

    An entry being deleted, or deleted, by someone else has gone (the code
    says "access denied"); a directory where a file was expected is a
    directory; a sharing violation is no refusal of access.
    """
    error = _os_error(_SystemError(code, "described", status), "name")
    assert type(error) is kind
    assert (error.errno, error.filename) == (number, "name")
    if status is None:
        assert error.strerror == "described"
    elif status in _windows._STATUS_TEXT:
        # The words of the Rust crate, which "access is denied" would belie.
        assert error.strerror == _windows._STATUS_TEXT[status]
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


def entries(names: list[str], name_offset: int, ids: list[int] | None = None) -> bytes:
    """One buffer of a listing holding ``names``, laid out as the system lays it out.

    Each entry begins on a boundary of 8 bytes, its first field the offset of
    the next (0 for the last), its name length at offset 60, its file ID (in
    the class whose names are at 104) at offset 96, its name at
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
        if ids is not None:
            struct.pack_into("<Q", body, 96, ids[index])
        chunks.append(bytes(body) if last else bytes(body).ljust(size, b"\0"))
    return b"".join(chunks)


def stream_info(names: list[str]) -> bytes:
    """A buffer of FILE_STREAM_INFO holding the streams ``names``, as the system lays it out."""
    chunks: list[bytes] = []
    for index, name in enumerate(names):
        encoded = name.encode("utf-16-le", "surrogatepass")
        body = bytearray(24) + encoded
        size = (len(body) + 7) // 8 * 8
        last = index == len(names) - 1
        struct.pack_into("<IIqq", body, 0, 0 if last else size, len(encoded), 5, 8)
        chunks.append(bytes(body) if last else bytes(body).ljust(size, b"\0"))
    return b"".join(chunks)


@pytest.mark.parametrize(("name_offset", "id_offset"), [(104, 96), (68, None)])
def test_listing_buffers_are_read_exactly(name_offset: int, id_offset: int | None) -> None:
    """Names come out exactly, unpaired surrogates included, with their file IDs where given.

    "." and ".." are left out; a class without file IDs gives 0 for each.
    """
    names = [".", "..", "a.temp", "\ud800x.temp", "\U0001f600.temp", "y "]
    ids = [1, 2, 3, 2**63 + 4, 5, 6]
    raw = entries(names, name_offset, ids if id_offset else None) + b"\0" * 40
    expected = [(name, ids[index] if id_offset else 0) for index, name in enumerate(names)]
    assert _entries(raw, name_offset, id_offset) == expected[2:]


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
    with pytest.raises(OSError, match="directory listing that cannot be read") as caught:
        _entries(raw, 104, 96)
    assert caught.value.errno == errno.EIO


def test_stream_buffers_are_read_exactly() -> None:
    """Named streams are told from the unnamed one, which is the file's own data.

    An empty name, which no stream has (a buffer the system left untouched
    holds one), is no stream either.
    """
    assert _named_streams(stream_info(["::$DATA"])) == []
    assert _named_streams(stream_info([":notes.txt:$DATA"])) == [":notes.txt:$DATA"]
    assert _named_streams(stream_info(["::$DATA", ":Zone.Identifier:$DATA", ":\ud800:$DATA"])) == [
        ":Zone.Identifier:$DATA",
        ":\ud800:$DATA",
    ]
    assert _named_streams(bytes(64)) == []


@pytest.mark.parametrize(
    "raw",
    [
        b"\0" * 10,  # A head that runs past the buffer.
        struct.pack("<IIqq", 0, 200, 0, 0),  # A name that runs past it.
        struct.pack("<IIqq", 0, 3, 0, 0) + b"\0" * 8,  # A name of an odd length.
        struct.pack("<IIqq", 24, 0, 0, 0),  # A next entry past the end.
    ],
)
def test_malformed_stream_buffers_are_errors(raw: bytes) -> None:
    """A list of streams that cannot be read is an error, never taken for no stream."""
    with pytest.raises(OSError, match="list of streams that cannot be read") as caught:
        _named_streams(raw)
    assert caught.value.errno == errno.EIO


# --- A model of the system --------------------------------------------------------------

#: The identities of the model's objects (more than 64 bits, as ReFS's can be).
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
    """Whether its access control list, and its folder's, deny DELETE."""
    bare: bool = False
    """Whether its own access control list grants nothing: only what its folder grants
    (read attributes, through listing; delete, through FILE_DELETE_CHILD) is had."""
    pending: bool = False
    """Whether a disposition is set: it goes when its deleting handle (POSIX) or its
    last handle (classic) closes; opening it by name fails meanwhile."""
    orphan: bool = False
    """Whether it has been deleted while a handle keeps it: no name, no link."""
    streams: list[str] = field(default_factory=list)
    """Its named data streams (``:name:$DATA``)."""
    many_streams: bool = False
    """Whether it has more streams than a buffer holds (ERROR_MORE_DATA)."""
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
    ``FILE_NON_DIRECTORY_FILE`` fail on an object of the other kind; an open
    conflicting with the sharing of another handle fails
    (``STATUS_SHARING_VIOLATION``); a disposition is refused on a read-only
    object, on a directory that is not empty, and on an object already
    deleted (``STATUS_FILE_DELETED``); with POSIX semantics the name goes
    when the deleting handle closes, with the classic disposition when the
    last handle does; a listing restarts on its restart class and continues
    on the other, in batches, "." and ".." first, with file IDs in the
    classes that have them; a folder with no data stream answers
    ``ERROR_HANDLE_EOF`` for its streams. Switches turn off what an older
    file system lacks, or make the volume remote, and a hook, called first
    by every method, can fail a call or change the model at any moment. It
    also checks the flags of every open against the backend's design (see
    :meth:`_check_flags`).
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
        remote: bool = False,
        streams: bool = True,
        final: bool = True,
        listed_ids: bool = True,
    ) -> None:
        """A model holding one empty directory, the parent, known by the path ``/model``."""
        self.posix, self.id_info, self.id_both, self.full = posix, id_info, id_both, full
        self.dots, self.batch = dots, batch
        self.remote, self.streams, self.final, self.listed_ids = remote, streams, final, listed_ids
        self.root = Node(DIRECTORY, children={})
        self.paths: dict[str, Node] = {}
        self.locations: dict[Node, str] = {}
        """Where final_path says an object lies, where not by its place in the model."""
        self.handles: dict[int, Node] = {}
        self.modes: dict[int, tuple[int, int]] = {}
        """The access and the sharing of each handle."""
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

    def hold(self, node: Node, access: int = 0, share: int = 7) -> Handle:
        """Open ``node`` as another program would, with ``access`` and ``share``."""
        return self._handle(node, access, share)

    def move(self, node: Node, parent: Node, name: str) -> None:
        """Move ``node`` to ``parent``, under ``name``, as another program would: if NTFS lets it.

        As NTFS answers (verified on Windows 11): refused with a sharing
        violation while a handle to the node shares no deletion (a folder
        that the walk holds is pinned so), and with access denied while any
        handle is open to anything below it.
        """
        for handle, held in self.handles.items():
            if held is node and not self.modes[handle][1] & 4:
                raise _SystemError(
                    ERROR_SHARING_VIOLATION,
                    "The process cannot access the file because it is being used by another "
                    "process.",
                    _windows._STATUS_SHARING_VIOLATION,
                )
            above = held.parent
            while above is not None:
                if above is node:
                    raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", 0xC000_0022)
                above = above.parent
        old = node.parent
        assert old is not None
        assert old.children is not None
        del old.children[node.name]
        self.add(parent, name, node)

    # --- The system calls ----------------------------------------------------

    def _node(self, handle: int) -> Node:
        """The object of ``handle``, which must be open."""
        if handle not in self.handles:
            raise _SystemError(ERROR_INVALID_HANDLE, "The handle is invalid.")
        return self.handles[handle]

    def _handle(self, node: Node, access: int = 0, share: int = 7) -> Handle:
        """A new handle to ``node``."""
        handle = next(self.numbers)
        self.handles[handle] = node
        self.modes[handle] = (access, share)
        return Handle(handle)

    def _unlink(self, node: Node) -> None:
        """Take ``node`` out of its directory: it has no name left."""
        parent = node.parent
        if parent is not None and (parent.children or {}).get(node.name) is node:
            del (parent.children or {})[node.name]
        node.pending, node.orphan = False, True

    @staticmethod
    def _check_flags(access: int, share: int, options: int) -> None:
        """Check an open against the backend's design (see "The flags" in its module docs).

        SYNCHRONIZE and synchronous I/O on the handles that are listed, and
        on no other (finding PC3); the deletion's own sharing, without
        deletion, and FILE_COMPLETE_IF_OPLOCKED on every open that asks for
        DELETE (findings RA4 and RS3); the same sharing on every folder held
        to be listed, which pins it; every other open shares everything.
        """
        listed = bool(access & _windows._FILE_LIST_DIRECTORY)
        synchronous = bool(access & _windows._SYNCHRONIZE)
        assert listed == synchronous == bool(options & _windows._FILE_SYNCHRONOUS_IO_NONALERT)
        if listed:
            assert options & _windows._FILE_DIRECTORY_FILE
        if access & _windows._DELETE:
            assert share == _windows._SHARE_KEEP
            assert options & _windows._FILE_COMPLETE_IF_OPLOCKED
        elif listed:
            assert share == _windows._SHARE_KEEP
        else:
            assert share == _windows._SHARE_ALL

    def _conflicts(self, node: Node, access: int, share: int) -> bool:
        """Whether an open of ``node`` with ``access`` and ``share`` conflicts with a handle."""
        for handle, held in self.handles.items():
            if held is not node:
                continue
            held_access, held_share = self.modes[handle]
            for wanted, shared in ((READ_LIKE, 1), (WRITE_LIKE, 2), (_windows._DELETE, 4)):
                if (access & wanted and not held_share & shared) or (
                    held_access & wanted and not share & shared
                ):
                    return True
        return False

    def _open(self, node: Node, access: int, share: int, options: int) -> Handle:
        """Open ``node``, as the system decides whether it may be."""
        if node.pending:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", 0xC000_0056)
        directory = bool(node.attributes & DIRECTORY)
        if options & _windows._FILE_DIRECTORY_FILE and not directory:
            raise _SystemError(ERROR_DIRECTORY, "The directory name is invalid.", 0xC000_0103)
        if options & _windows._FILE_NON_DIRECTORY_FILE and directory:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", 0xC000_00BA)
        granted = _windows._FILE_READ_ATTRIBUTES | _windows._DELETE
        if (node.bare and access & ~granted) or (access & _windows._DELETE and node.deny_delete):
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_ACCESS_DENIED)
        if self._conflicts(node, access, share):
            raise _SystemError(
                ERROR_SHARING_VIOLATION,
                "The process cannot access the file because it is being used by another process.",
                _windows._STATUS_SHARING_VIOLATION,
            )
        return self._handle(node, access, share)

    def open_at(self, root: int, name: str, access: int, share: int, options: int) -> Handle:
        """NtOpenFile, relative to ``root``."""
        self.hook("open_at", (root, name, access, share, options))
        # Every relative open opens a reparse point itself, and opens an
        # entry by its name: nothing is ever reopened under the empty name.
        assert options & _windows._FILE_OPEN_REPARSE_POINT
        assert name
        self._check_flags(access, share, options)
        node = (self._node(root).children or {}).get(name)
        if node is None:
            raise _SystemError(2, "The system cannot find the file specified.", 0xC000_0034)
        return self._open(node, access, share, options)

    def open_path(self, path: str, access: int, share: int, options: int) -> Handle:
        """NtOpenFile by a path the model knows, following links."""
        self.hook("open_path", (path, access, share, options))
        # The parent of the target is held, pinned; a status by path only looks.
        assert (access, share, options) in (
            (_windows._DIRECTORY_ACCESS, _windows._SHARE_KEEP, _windows._LISTED),
            (_windows._FILE_READ_ATTRIBUTES, _windows._SHARE_ALL, 0),
        )
        node = self.paths.get(path)
        if node is None:
            raise _SystemError(3, "The system cannot find the path specified.", 0xC000_003A)
        return self._open(node, access, share, options)

    def query(self, handle: int, info_class: int, size: int) -> bytes:
        """GetFileInformationByHandleEx, of the classes the backend asks for."""
        self.hook("query", (handle, info_class, size))
        node = self._node(handle)
        if info_class == _windows._FILE_ATTRIBUTE_TAG_INFO:
            data = struct.pack("<II", node.attributes, node.tag)
        elif info_class == _windows._FILE_ID_INFO and self.id_info:
            data = struct.pack("<Q16s", SERIAL, node.identity.to_bytes(16, "little"))
        elif info_class == _windows._FILE_STANDARD_INFO:
            directory = bool(node.attributes & DIRECTORY)
            data = struct.pack(
                "<qqIBB2x", 0, 0, 0 if node.orphan else 1, node.pending or node.orphan, directory
            )
        elif info_class == _windows._FILE_STREAM_INFO:
            data = self._streams(node)
        elif info_class in (10, 11, 14, 15):
            data = self._listing(handle, node, info_class)
        else:
            raise _SystemError(87, "The parameter is incorrect.")
        assert len(data) <= size
        return data.ljust(size, b"\0")

    def _streams(self, node: Node) -> bytes:
        """FileStreamInfo of ``node``: its data streams, the unnamed one of a file first."""
        if not self.streams:
            raise _SystemError(87, "The parameter is incorrect.")
        if node.many_streams:
            raise _SystemError(ERROR_MORE_DATA, "More data is available.")
        names = ([] if node.attributes & DIRECTORY else ["::$DATA"]) + node.streams
        if not names:
            raise _SystemError(ERROR_HANDLE_EOF, "Reached the end of the file.")
        return stream_info(names)

    def _listing(self, handle: int, node: Node, info_class: int) -> bytes:
        """The next batch of the listing of ``node`` through ``handle``."""
        id_both = info_class in (10, 11)
        if not (self.id_both if id_both else self.full):
            raise _SystemError(124, "The system call level is not correct.")
        assert node.children is not None
        restart = info_class in (11, 15)
        if restart:
            self.cursors[handle] = 0
        dots = [(".", node), ("..", node.parent or node)] if self.dots else []
        items = [*dots, *node.children.items()]
        start = self.cursors.get(handle, 0)
        batch = items[start : start + self.batch]
        if not batch:
            if restart:
                raise _SystemError(2, "The system cannot find the file specified.")
            raise _SystemError(18, "There are no more files.")
        self.cursors[handle] = start + len(batch)
        ids = [child.identity & LOW_64 if self.listed_ids else 0 for _name, child in batch]
        names = [name for name, _child in batch]
        return entries(names, 104, ids) if id_both else entries(names, 68)

    def query_classic(self, handle: int) -> bytes:
        """GetFileInformationByHandle: the 32-bit serial number and the 64-bit index."""
        self.hook("query_classic", (handle,))
        node = self._node(handle)
        index = node.identity & LOW_64
        return struct.pack(
            "<I24xIIIIII", node.attributes, SERIAL & 0xFFFF_FFFF, 0, 0, 1, index >> 32, index
        )

    def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
        """NtQueryVolumeInformationFile: FileFsDeviceInformation, remote or local."""
        self.hook("query_volume", (handle, info_class, size))
        self._node(handle)
        assert info_class == _windows._FILE_FS_DEVICE_INFORMATION
        characteristics = _windows._FILE_REMOTE_DEVICE if self.remote else 0x20
        return struct.pack("<II", 7, characteristics).ljust(size, b"\0")

    def file_type(self, handle: int) -> int:
        """GetFileType."""
        self.hook("file_type", (handle,))
        return self._node(handle).file_type

    def final_path(self, handle: int) -> str:
        """GetFinalPathNameByHandleW: where the object lies now."""
        self.hook("final_path", (handle,))
        node = self._node(handle)
        if not self.final:
            raise _SystemError(1, "Incorrect function.")
        return self.locations.get(node, self.path_of(node))

    def set_information(self, handle: int, info_class: int, payload: bytes) -> None:
        """NtSetInformationFile, of the two native classes of a disposition."""
        self.hook("set_information", (handle, info_class, payload))
        node = self._node(handle)
        if info_class == _windows._FILE_DISPOSITION_INFORMATION_EX and self.posix:
            # Delete, with POSIX semantics, never ignoring the read-only attribute.
            assert payload == struct.pack("<I", 3)
        elif info_class == _windows._FILE_DISPOSITION_INFORMATION:
            assert payload == b"\x01"
        else:
            raise _SystemError(87, "The parameter is incorrect.", STATUS_INVALID_INFO_CLASS)
        assert self.modes[handle][0] & _windows._DELETE, "deleted through a handle that may"
        if node.orphan:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_FILE_DELETED)
        if node.attributes & READONLY:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_CANNOT_DELETE)
        if node.children:
            raise _SystemError(
                ERROR_DIR_NOT_EMPTY, "The directory is not empty.", STATUS_DIRECTORY_NOT_EMPTY
            )
        if self.inert:
            return
        node.pending = True
        if info_class == _windows._FILE_DISPOSITION_INFORMATION_EX:
            self.deleting.add(handle)

    def close(self, handle: int) -> None:
        """CloseHandle; the deletions that wait for this handle take effect."""
        self.hook("close", (handle,))
        node = self._node(handle)
        del self.handles[handle]
        del self.modes[handle]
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
        if key == "options" and (method != "open_at" or not arguments[4] & wanted):
            return False
    return True


@pytest.fixture
def model() -> Model:
    """A fresh model, holding the parent ``/model`` and nothing else."""
    return Model()


def opened(backend: WindowsBackend) -> Any:
    """The parent ``/model``, opened through the backend."""
    return backend.open_dir("/model")


# --- The backend against the model ------------------------------------------------------


def test_directories_are_opened_by_path(model: Model) -> None:
    """The parent opens by path when it is a directory, and is closed again when it is not."""
    backend = WindowsBackend(model)
    with no_leaks(model):
        parent = opened(backend)
        assert backend.stat_dir(parent).kind is FileKind.DIRECTORY
        assert not parent.remote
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
        model.hook = failing("query_volume", ERROR_ACCESS_DENIED)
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
        assert (meta.device, meta.inode) == (SERIAL & 0xFFFF_FFFF, file.identity & LOW_64)
        model.hook = failing("query_classic", ERROR_ACCESS_DENIED)
        with pytest.raises(PermissionError):
            backend.stat_at(parent, "a.temp")
        backend.close(parent)


def test_paths_and_places_are_read(model: Model) -> None:
    """A status by path follows links; the parent's place is read back from its handle."""
    backend = WindowsBackend(model)
    model.locations[model.root] = "\\\\?\\C:\\somewhere\\model"
    with no_leaks(model):
        assert backend.stat_path("/model").inode == model.root.identity
        with pytest.raises(FileNotFoundError):
            backend.stat_path("/elsewhere")
        with pytest.raises(ValueError, match="null character"):
            backend.stat_path("/mo\0del")
        parent = opened(backend)
        assert backend.path_of(parent) == "\\\\?\\C:\\somewhere\\model"
        model.final = False
        assert backend.path_of(parent) is None
        backend.close(parent)


@pytest.mark.parametrize("remote", [False, True])
def test_listings_restart_and_continue(remote: bool) -> None:
    """A listing gives every name exactly, in batches, from the first one on every call.

    The file IDs it gives are kept with the directory on a remote volume,
    the only one that needs them (decision 6), as the Rust crate keeps them.
    """
    model = Model(remote=remote)
    backend = WindowsBackend(model)
    names = ["a.temp", "\udc00.py", "b ", "c.", "d.temp"]
    nodes = [model.file(model.root, name) for name in names]
    with no_leaks(model):
        parent = opened(backend)
        assert backend.list(parent) == names
        assert backend.list(parent) == names, "a second listing starts again"
        identified = {node.name: node.identity & LOW_64 for node in nodes}
        assert parent.listed == (identified if remote else None)
        backend.close(parent)


@pytest.mark.parametrize("missing", ["id_both", "both"])
def test_listings_fall_back_to_older_classes(missing: str) -> None:
    """A file system without the FileIdBothDirectory classes is listed with FileFullDirectory.

    Such a listing identifies no entries, which a local volume does not need.
    """
    model = Model(id_both=False, full=missing != "both")
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    parent = opened(backend)
    if missing == "both":
        with pytest.raises(OSError, match="no way to list"):
            backend.list(parent)
    else:
        assert backend.list(parent) == ["a.temp"]
        assert parent.listed is None


def test_empty_listings_without_dot_entries() -> None:
    """A directory without "." and ".." (the root of a FAT volume) can be empty."""
    model = Model(dots=False, remote=True)
    backend = WindowsBackend(model)
    parent = opened(backend)
    assert backend.list(parent) == []
    assert parent.listed == {}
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
        with pytest.raises(OSError, match="not a plain file") as refused:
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
    keeper = model.hold(file)
    backend.unlink_at(parent, "a.temp")
    # Marked for deletion, still listed, and taken for gone by the backend.
    assert file.pending
    assert "a.temp" in backend.list(parent)
    with pytest.raises(FileNotFoundError):
        backend.stat_at(parent, "a.temp")
    model.close(keeper)
    assert backend.list(parent) == []
    model.hook = failing("set_information", ERROR_ACCESS_DENIED, info_class=13)
    model.file(model.root, "b.temp")
    with pytest.raises(PermissionError):
        backend.unlink_at(parent, "b.temp")


def test_dispositions_that_fail_otherwise_are_errors(model: Model) -> None:
    """A POSIX disposition refused for another reason is an error, not a cue to fall back."""
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    parent = opened(backend)
    model.hook = failing(
        "set_information", ERROR_ACCESS_DENIED, STATUS_ACCESS_DENIED, info_class=64
    )
    with no_leaks(model), pytest.raises(PermissionError):
        backend.unlink_at(parent, "a.temp")
    model.hook = failing("set_information", ERROR_SHARING_VIOLATION, info_class=64)
    with no_leaks(model), pytest.raises(PermissionError):
        backend.unlink_at(parent, "a.temp")
    assert "a.temp" in (model.root.children or {})


@pytest.mark.parametrize("change", ["identity", "kind", "shared"])
def test_deletions_refuse_what_was_not_judged(model: Model, change: str) -> None:
    """The deletion's one handle refuses an object other than the one the walk judged.

    Another identity than the status judged (another file under the same
    name); a reparse point set on the object after it was opened (by a
    program writing to it, which the handle shares); a program holding it
    open with the right to delete (the handle shares no deletion).
    """
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp")
    parent = opened(backend)
    judged = backend.stat_at(parent, "a.temp")
    if change == "identity":
        file.identity += 1
    elif change == "kind":

        def reparse(method: str, arguments: tuple[Any, ...]) -> None:
            """Set a reparse point on the file once the deletion has opened it."""
            if method == "query" and arguments[1] == _windows._FILE_ATTRIBUTE_TAG_INFO:
                file.attributes |= REPARSE
                file.tag = IO_REPARSE_TAG_SYMLINK

        model.hook = reparse
    else:
        model.hold(file, _windows._DELETE, 7)
    expected = {
        "identity": MOVED,
        "kind": "not a plain file",
        "shared": "being used by another process",
    }[change]
    with pytest.raises(OSError, match=expected) as caught:
        backend.unlink_at(parent, "a.temp", judged)
    assert caught.value.errno == (errno.EBUSY if change == "shared" else None)
    assert "a.temp" in (model.root.children or {})


def test_directories_are_deleted_only_when_empty(model: Model) -> None:
    """An empty plain directory goes; one that is not empty is refused with ENOTEMPTY.

    One that this backend holds open (pinned: shared for reading and
    writing, not deletion) is refused until that handle is given up, as the
    walk gives up its own before every removal.
    """
    pauses: list[float] = []
    backend = WindowsBackend(model, pauses.append)
    model.folder(model.root, "empty")
    full = model.folder(model.root, "full")
    model.file(full, "x.temp")
    model.file(model.root, "file.temp")
    model.junction(model.root, "link")
    model.folder(model.root, "locked", READONLY)
    with no_leaks(model):
        parent = opened(backend)
        held = backend.open_dir_at(parent, "empty")
        walked = backend.stat_dir(held)
        with pytest.raises(OSError, match="being used by another process") as pinned:
            backend.rmdir_at(parent, "empty", walked)
        assert pinned.value.errno == errno.EBUSY
        assert pauses == [_windows._HELD_OPEN_PAUSE] * _windows._HELD_OPEN_RETRIES
        backend.close(held)
        backend.rmdir_at(parent, "empty", walked)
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
    """A directory's deletion is proven, never assumed: one not marked afterwards is reported.

    Staged by a system that accepts the disposition and does not carry it
    out: FileStandardInfo, read through the deleting handle, shows no
    deletion pending, and the directory is reported so, in the Rust crate's
    words, as one not empty (so that the walk looks again).
    """
    backend = WindowsBackend(model)
    model.folder(model.root, "d")
    parent = opened(backend)
    model.inert = True
    unmarked = "the system accepted its deletion, but did not mark it for deletion"
    with no_leaks(model), pytest.raises(OSError, match=unmarked) as caught:
        backend.rmdir_at(parent, "d")
    assert caught.value.errno == errno.ENOTEMPTY
    assert "d" in (model.root.children or {})


def test_directories_still_there_after_their_handle_closed_are_not_empty() -> None:
    """The look after the deletion: the very directory still there, unmarked, is not empty.

    Staged with the classic disposition, cancelled by a program that holds
    the directory as the deleting handle closes (as any handle with the
    right to delete may): the name holds the same directory, and that is
    no success. A denial of access at the look is no success either.
    """
    model = Model(posix=False)
    backend = WindowsBackend(model)
    folder = model.folder(model.root, "d")
    keeper = model.hold(folder)
    parent = opened(backend)

    def cancel(method: str, arguments: tuple[Any, ...]) -> None:
        """Cancel the pending deletion as the look opens the name."""
        if method == "open_at" and arguments[2] == _windows._FILE_READ_ATTRIBUTES:
            folder.pending = False

    model.hook = cancel
    with pytest.raises(OSError, match="was not empty") as caught:
        backend.rmdir_at(parent, "d")
    assert caught.value.errno == errno.ENOTEMPTY
    model.close(keeper)
    assert "d" in (model.root.children or {})
    model.hook = denied_look(folder)
    with pytest.raises(PermissionError):
        backend.rmdir_at(parent, "d")


def denied_look(folder: Node) -> Hook:
    """A hook that denies the look at ``folder``'s name that follows its deletion."""

    def hook(method: str, arguments: tuple[Any, ...]) -> None:
        """Deny an open for attributes alone once the folder is marked for deletion."""
        if (
            method == "open_at"
            and arguments[1] == folder.name
            and arguments[2] == _windows._FILE_READ_ATTRIBUTES
            and (folder.pending or folder.orphan)
        ):
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_ACCESS_DENIED)

    return hook


def test_directories_replaced_after_deletion_are_not_reported(model: Model) -> None:
    """A directory of another identity under the name, after the deletion: the deleted one went."""
    backend = WindowsBackend(model)
    first = model.folder(model.root, "d")
    parent = opened(backend)

    def newcomer(method: str, arguments: tuple[Any, ...]) -> None:
        """Put another directory under the name just before the look that follows the deletion."""
        if method == "open_at" and arguments[1] == "d" and not arguments[4] & 0x1:
            assert (model.root.children or {}).get("d") is None, "the first one went"
            model.folder(model.root, "d")
            model.hook = lambda _method, _arguments: None

    model.hook = newcomer
    with no_leaks(model):
        backend.rmdir_at(parent, "d")
    assert (model.root.children or {})["d"] is not first, "the newcomer stays"


def test_directories_marked_for_deletion_have_gone() -> None:
    """With the classic disposition a directory another program holds is marked, and taken as gone.

    The holder shares its deletion (as an indexer does); the directory goes
    when its last handle closes, and meanwhile is gone to the backend.
    """
    model = Model(posix=False)
    backend = WindowsBackend(model)
    folder = model.folder(model.root, "d")
    parent = opened(backend)
    held = model.hold(folder)
    backend.rmdir_at(parent, "d")
    assert "d" in (model.root.children or {})
    with pytest.raises(FileNotFoundError):
        backend.stat_at(parent, "d")
    model.close(held)
    assert "d" not in (model.root.children or {})


@pytest.mark.parametrize("when", ["before", "during"])
def test_entries_deleted_by_others_are_gone(model: Model, when: str) -> None:
    """An entry someone else deletes during the deletion has gone, and is never counted (PC1).

    Its deletion pending already when the handle examines it ("before"), or
    the object deleted under the handle, whose disposition then meets
    STATUS_FILE_DELETED ("during"): either way FileNotFoundError, which the
    walk skips without counting it.
    """
    build(model, ["a.temp", "b.temp", "c.temp"])
    staged: list[bool] = []

    def other(method: str, arguments: tuple[Any, ...]) -> None:
        """Delete b.temp as another program would, at the chosen moment of its deletion."""
        node = model.handles.get(arguments[0]) if arguments else None
        if node is None or node.name != "b.temp" or staged:
            return
        if when == "before" and method == "query" and arguments[1] == 1:
            staged.append(True)
            node.pending = True
        if when == "during" and method == "set_information":
            staged.append(True)
            model._unlink(node)

    model.hook = other
    with no_leaks(model):
        assert counts(_run(WindowsBackend(model), target(model), False, remove=True)) == (1, 2)
    assert staged


def test_deletion_predictions(model: Model) -> None:
    """A denial of DELETE and a program holding the entry open are predicted refusals (PC2).

    Each says why: a :class:`PermissionError` for the denial, a
    :class:`HeldOpenError` for a sharing violation or a lock violation.
    An entry being deleted by someone else, one that has gone and a name
    that cannot be opened are no refusal that can be predicted.
    """
    backend = WindowsBackend(model)
    model.file(model.root, "a.temp")
    denied = model.file(model.root, "b.temp")
    denied.deny_delete = True
    model.file(model.root, "c.temp").pending = True
    held = model.file(model.root, "d.temp")
    with no_leaks(model):
        parent = opened(backend)
        backend.check_deletable(parent, "a.temp")
        with pytest.raises(PermissionError) as refused:
            backend.check_deletable(parent, "b.temp")
        assert not isinstance(refused.value, HeldOpenError)
        backend.check_deletable(parent, "c.temp")  # Being deleted by someone else.
        backend.check_deletable(parent, "missing")
        backend.check_deletable(parent, "a:b")
        # CPython's open() shares reading and writing, never deletion.
        holder = model.hold(held, 0x0000_0001, 0x0000_0003)
        with pytest.raises(HeldOpenError) as in_use:
            backend.check_deletable(parent, "d.temp")
        assert in_use.value.errno == errno.EBUSY
        model.close(holder)
        backend.check_deletable(parent, "d.temp")

        def locked(method: str, arguments: tuple[Any, ...]) -> None:
            """Refuse every open of a.temp for its deletion with a lock conflict."""
            if method == "open_at" and arguments[1] == "a.temp":
                raise _SystemError(ERROR_LOCK_VIOLATION, "Locked.", STATUS_FILE_LOCK_CONFLICT)

        model.hook = locked
        with pytest.raises(HeldOpenError):
            backend.check_deletable(parent, "a.temp")
        # A conflict that ends before the retries do is no refusal.
        model.hook = failing("open_at", ERROR_LOCK_VIOLATION, STATUS_FILE_LOCK_CONFLICT)
        backend.check_deletable(parent, "a.temp")
        backend.check_writable(parent)
        assert backend.effective_uid() is None
        backend.close(parent)


def test_opens_for_deletion_wait_briefly_for_their_holders() -> None:
    """An open for deletion that meets another program's handle is tried again, about 100 ms.

    Up to five more attempts, each after a pause of 20 milliseconds: it
    succeeds as soon as the holder steps aside, and the refusal stands once
    the attempts are spent. Any other failure, and every open that does not
    ask for DELETE, comes back at once. The pauses are recorded, never
    slept. As the Rust crate's ``retrying``.
    """
    assert (_windows._HELD_OPEN_RETRIES, _windows._HELD_OPEN_PAUSE) == (5, 0.020)
    delete = _windows._DELETE_ACCESS
    for code in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
        attempts: list[int] = []
        pauses: list[float] = []

        def steps_aside(code: int = code, attempts: list[int] = attempts) -> Handle:
            """Fail twice, as a holder that closes its handle on the break, then open."""
            attempts.append(1)
            if len(attempts) < 3:
                raise _SystemError(code, "held")
            return Handle(4)

        assert _windows._retrying(delete, steps_aside, pauses.append) == 4
        assert pauses == [0.020, 0.020], code
    attempts = []
    pauses = []

    def keeps(code: int = ERROR_SHARING_VIOLATION) -> Handle:
        """Fail every time, as a holder that keeps its handle."""
        attempts.append(1)
        raise _SystemError(code, "held")

    with pytest.raises(_SystemError) as kept:
        _windows._retrying(delete, keeps, pauses.append)
    assert kept.value.code == ERROR_SHARING_VIOLATION
    assert len(attempts) == 6
    assert sum(pauses) == pytest.approx(0.1)
    for access, code in [
        (delete, ERROR_ACCESS_DENIED),
        (_windows._DIRECTORY_ACCESS, ERROR_SHARING_VIOLATION),
        (_windows._FILE_READ_ATTRIBUTES, ERROR_LOCK_VIOLATION),
    ]:
        attempts = []

        def once(code: int = code, attempts: list[int] = attempts) -> Handle:
            """Fail once, with a failure that is not retried."""
            attempts.append(1)
            raise _SystemError(code, "refused")

        with pytest.raises(_SystemError):
            _windows._retrying(access, once, lambda _seconds: pytest.fail("no pause"))
        assert attempts == [1], (access, code)


def test_objects_that_are_not_plain_are_refused_in_the_rust_crate_words() -> None:
    """A deletion that opened an object of another kind says what it found, as Rust says it."""
    directory = _windows._not_plain(FileKind.DIRECTORY, FileKind.REGULAR_FILE, "d")
    assert isinstance(directory, NotADirectoryError)
    assert (directory.errno, directory.strerror) == (errno.ENOTDIR, "it is not a directory")
    junction = _windows._not_plain(FileKind.DIRECTORY, FileKind.SYMLINK, "d")
    assert junction.errno is None
    assert junction.strerror == (
        "it is not a plain directory: it is a junction, a link or another reparse point, "
        "which is never entered or removed"
    )
    link = _windows._not_plain(FileKind.REGULAR_FILE, FileKind.REPARSE_POINT, "f")
    assert link.strerror == (
        "it is not a plain file: it is a junction, a link or another reparse point, "
        "which is never entered or removed"
    )


def test_folders_are_pinned_and_held_folders_cannot_be(model: Model) -> None:
    """Every folder the backend holds shares no deletion; one held with DELETE cannot be pinned.

    The backend pins (the walk then looks at no chain). While it holds a
    folder, the folder cannot be moved (a sharing violation), nor can the
    folder above it (access denied). A folder that another program holds
    with the right to delete it makes the walk's open fail: held open by
    another program, whether opened by path (the parent of the target) or
    by name; any other failure is reported as it is.
    """
    backend = WindowsBackend(model)
    assert backend.pins_folders()
    sub = model.folder(model.root, "sub")
    inner = model.folder(sub, "inner")
    with no_leaks(model):
        parent = opened(backend)
        held = backend.open_dir_at(parent, "sub")
        deeper = backend.open_dir_at(held, "inner")
        for node in [inner, sub]:
            with pytest.raises(_SystemError) as pinned:
                model.move(node, model.root, "away")
            assert pinned.value.code == ERROR_SHARING_VIOLATION
        backend.close(held)
        with pytest.raises(_SystemError) as above:
            model.move(sub, model.root, "away")
        assert above.value.code == ERROR_ACCESS_DENIED
        backend.close(deeper)
        rival = model.hold(sub, _windows._DELETE, 7)
        with pytest.raises(HeldOpenError) as busy:
            backend.open_dir_at(parent, "sub")
        assert (busy.value.errno, busy.value.filename) == (errno.EBUSY, "sub")
        model.close(rival)
        backend.close(parent)
        rival = model.hold(model.root, _windows._DELETE, 7)
        with pytest.raises(HeldOpenError):
            backend.open_dir("/model")
        model.close(rival)
        parent = opened(backend)
        with pytest.raises(FileNotFoundError):
            backend.open_dir_at(parent, "missing")
        backend.close(parent)
    model.move(inner, model.root, "away")  # Nothing holds it any more.


def test_files_held_open_are_refused_before_anything_goes(model: Model) -> None:
    """A tree whose junk is held open without shared deletion is refused, untouched (PC2)."""
    build(model, ["a.temp", "m.temp", "z.temp"])
    tree_node = (model.root.children or {})["t"]
    holder = model.hold((tree_node.children or {})["m.temp"], 0x0000_0001, 0x0000_0003)
    for remove in (False, True):
        with no_leaks(model), pytest.raises(JunkCleanerIOError) as caught:
            _run(WindowsBackend(model), target(model), False, remove=remove)
        assert caught.value.strerror == HELD_OPEN
        assert caught.value.errno == errno.EBUSY
        assert caught.value.filename == os.path.join(target(model), "m.temp")
    assert set(tree_node.children or {}) == {"a.temp", "m.temp", "z.temp"}
    model.close(holder)


def test_files_that_grant_nothing_are_deleted_as_explorer_deletes_them(model: Model) -> None:
    """A junk file whose own list grants nothing goes, as DeleteFileW deletes it (PC3).

    Its folder grants reading its attributes (by listing) and deleting it
    (FILE_DELETE_CHILD); asking for SYNCHRONIZE, which only its own list
    could grant, would have refused the whole tree.
    """
    build(model, ["a.temp", "bare.temp"])
    ((model.root.children or {})["t"].children or {})["bare.temp"].bare = True
    with no_leaks(model):
        assert counts(_run(WindowsBackend(model), target(model), False, remove=True)) == (1, 2)


def test_the_deletion_handle_lets_no_one_rename_or_delete(model: Model) -> None:
    """While the deletion holds an entry, no other program can open it to rename or delete it.

    Finding RA4: the entry cannot leave its place, or its name, between its
    examination and its deletion: a rival's open for that, tried as the
    disposition is set, meets a sharing violation, and the entry deleted is
    the one held.
    """
    backend = WindowsBackend(model)
    file = model.file(model.root, "x.crdownload")
    parent = opened(backend)
    refused: list[str] = []

    def rival(method: str, arguments: tuple[Any, ...]) -> None:
        """Try, as the disposition is set, to open the entry as a renaming program would."""
        if method == "set_information" and not refused:
            try:
                model.open_at(parent, "x.crdownload", _windows._DELETE, 3, 0x0020_0100)
            except _SystemError as failure:
                refused.append(failure.text)

    model.hook = rival
    with no_leaks(model):
        backend.unlink_at(parent, "x.crdownload", None)
    assert refused == [
        "The process cannot access the file because it is being used by another process."
    ]
    assert file.orphan, "the entry deleted is the one held"
    backend.close(parent)


def test_named_streams_of_folders_are_never_removed(model: Model) -> None:
    """A folder that carries named data streams is refused, in either phase (RA6).

    The target, a subfolder and a folder inside a junk folder alike; a
    file's streams go with the file. Streams that appear after the check
    stop the removal before the folder goes.
    """
    build(model, ["a.temp", "sub/", "sub/b.temp", "@eaDir/", "@eaDir/inner/"])
    root = (model.root.children or {})["t"]
    children = root.children or {}
    ((children["sub"].children or {})["b.temp"]).streams = [":Zone.Identifier:$DATA"]
    for node, entry in [
        (root, ""),
        (children["sub"], "sub"),
        ((children["@eaDir"].children or {})["inner"], "@eaDir/inner"),
    ]:
        node.streams = [":notes.txt:$DATA"]
        with no_leaks(model), pytest.raises(ContainsNonJunkError) as caught:
            _run(WindowsBackend(model), target(model), True, remove=True)
        assert caught.value.reason is NonJunkReason.NAMED_STREAMS
        assert caught.value.path == os.path.join(target(model), *entry.split("/") if entry else [])
        assert str(caught.value).endswith(
            "it carries named data streams, which are not entries "
            "and may hold data that is not junk"
        )
        node.streams = []
    staged: list[bool] = []

    def late(method: str, arguments: tuple[Any, ...]) -> None:
        """Add a stream to sub as its removal opens it (not as the check asks about it)."""
        if (
            method == "open_at"
            and arguments[1] == "sub"
            and arguments[2] & _windows._DELETE
            and arguments[4] & _windows._FILE_DIRECTORY_FILE
        ):
            staged.append(True)
            children["sub"].streams = [":late:$DATA"]

    model.hook = late
    with no_leaks(model), pytest.raises(IncompleteRemovalError) as stopped:
        _run(WindowsBackend(model), target(model), True, remove=True)
    assert staged
    cause = stopped.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    assert (cause.reason, cause.entry_name) == (NonJunkReason.NAMED_STREAMS, "sub")
    assert "sub" in (root.children or {})
    # Streams added between the phases are met as phase 2 enters the folder,
    # before anything in it goes.
    children["sub"].streams = []
    model.file(children["sub"], "c.temp")
    model.file(root, "d.temp")
    entries_in_phase_2 = 0

    def between(method: str, arguments: tuple[Any, ...]) -> None:
        """Add a stream to sub as phase 2 opens it to enter it."""
        nonlocal entries_in_phase_2
        if method == "open_at" and arguments[1] == "sub" and arguments[2] & 0x1:
            entries_in_phase_2 += 1
            if entries_in_phase_2 == 2:
                children["sub"].streams = [":between:$DATA"]

    model.hook = between
    with no_leaks(model), pytest.raises(IncompleteRemovalError) as entered:
        _run(WindowsBackend(model), target(model), True, remove=True)
    cause = entered.value.__cause__
    assert isinstance(cause, ContainsNonJunkError)
    assert cause.reason is NonJunkReason.NAMED_STREAMS
    assert "c.temp" in (children["sub"].children or {}), "nothing in it goes"


def test_streams_that_cannot_be_listed(model: Model) -> None:
    """More streams than a buffer holds are named ones; no way to list them means none."""
    backend = WindowsBackend(model)
    many = model.folder(model.root, "many")
    many.many_streams = True
    model.folder(model.root, "plain")
    with no_leaks(model):
        parent = opened(backend)
        assert backend.named_streams(parent) is False
        with pytest.raises(NamedStreamsError):
            backend.rmdir_at(parent, "many")
        model.streams = False
        backend.rmdir_at(parent, "plain")
        model.streams = True
        model.hook = failing("query", ERROR_ACCESS_DENIED, info_class=7)
        with pytest.raises(PermissionError):
            backend.named_streams(parent)
        backend.close(parent)
    assert "many" in (model.root.children or {})


def test_remote_volumes_verify_what_names_open() -> None:
    """On a remote volume, what a listed name opens must be what the listing identified.

    Decision 6 of the review: the server resolves names by path, so a junk
    folder swapped for a junction there would redirect relative opens; the
    file opened is refused, and stays, when its file ID is not the one the
    listing gave for its name.
    """
    model = Model(remote=True)
    build(model, ["@eaDir/", "@eaDir/a.jpg", "@eaDir/thesis.docx"])
    junk = ((model.root.children or {})["t"].children or {})["@eaDir"]
    stranger: list[Node] = []

    looks = 0

    def swap(method: str, arguments: tuple[Any, ...]) -> None:
        """Let the server resolve a.jpg to another file, as a junction swapped in would.

        Just before phase 2 looks at a.jpg again, once @eaDir has been listed
        again: the look, made on the name, finds the other file.
        """
        nonlocal looks
        examining = arguments[2] == _windows._FILE_READ_ATTRIBUTES if len(arguments) > 2 else False
        if method == "open_at" and arguments[1] == "a.jpg" and examining:
            looks += 1
            if looks == 2:
                stranger.append(model.file(junk, "a.jpg"))

    model.hook = swap
    with no_leaks(model), pytest.raises(JunkCleanerIOError) as caught:
        _run(WindowsBackend(model), target(model), False, remove=True)
    assert caught.value.strerror == MOVED
    assert (junk.children or {})["a.jpg"] is stranger[0], "the file opened is not deleted"
    model.hook = lambda _method, _arguments: None
    assert counts(_run(WindowsBackend(model), target(model), False, remove=True)) == (2, 2)
    # A name that no listing returned (one that arrived since, or the file a
    # companion accompanies) is not compared: the walk's own identities are.
    backend = WindowsBackend(model)
    with no_leaks(model):
        parent = opened(backend)
        assert backend.list(parent) == []
        newcomer = model.file(model.root, "late.temp")
        assert backend.stat_at(parent, "late.temp").inode == newcomer.identity
        backend.close(parent)


@pytest.mark.parametrize(("id_both", "listed_ids"), [(False, True), (True, False)])
def test_remote_volumes_that_identify_nothing_are_refused(id_both: bool, listed_ids: bool) -> None:
    """A remote listing without file IDs, or with only zeros, refuses the removal (decision 6)."""
    model = Model(remote=True, id_both=id_both, listed_ids=listed_ids)
    build(model, ["a.temp"])
    with no_leaks(model), pytest.raises(JunkCleanerIOError) as caught:
        _run(WindowsBackend(model), target(model), False, remove=True)
    assert caught.value.strerror == (
        "it lies on a network share that does not identify its entries, "
        "so what a name opens cannot be verified"
    )
    assert "a.temp" in ((model.root.children or {})["t"].children or {})


def test_local_volumes_need_no_identified_listing() -> None:
    """A local volume listed without file IDs is removed: the kernel binds relative opens."""
    model = Model(id_both=False)
    build(model, ["a.temp", "sub/", "sub/b.temp"])
    with no_leaks(model):
        assert counts(_run(WindowsBackend(model), target(model), True, remove=True)) == (2, 2)


def test_parents_are_located_through_their_handles(model: Model) -> None:
    """ "Inside an unsafe folder" is decided where the parent opened lies (RA5, decision 4).

    The handle says the parent lies inside a .Trashes: refused, whatever
    path led to it. The handle cannot say, and the canonical path of the
    model's parent does not exist on this system: refused as unlocated,
    never decided on the path as given.
    """
    build(model, ["a.temp"])
    model.locations[model.root] = os.path.join(os.sep, "usb", ".Trashes", "501", "model")
    with no_leaks(model), pytest.raises(ContainsNonJunkError) as inside:
        _run(WindowsBackend(model), target(model), False, remove=True)
    assert inside.value.reason is NonJunkReason.INSIDE_UNSAFE
    del model.locations[model.root]
    model.final = False
    with no_leaks(model), pytest.raises(JunkCleanerIOError) as unlocated:
        _run(WindowsBackend(model), target(model), False, remove=True)
    assert "cannot be located" in str(unlocated.value)
    assert "a.temp" in ((model.root.children or {})["t"].children or {})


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
    """The path of ``t`` as the walk is given it, its parent known to the model by its path.

    The parent is the one the walk resolves the path to (on Windows, named
    as Win32 names it).
    """
    path = os.path.join(os.sep, "model", "t")
    parent, _name = _resolve(path)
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
#: name it concerns, which call of it (phase 1 makes the first call of each,
#: phase 2 the second), and whether the walk then holds the junk folder
#: (pinned, so that it cannot be moved at all). Phase 1 lists t, @eaDir and
#: bait; phase 2 lists t, lists it again before its first describer (@eaDir
#: is one), then @eaDir: the sixth listing. The same moments as the Rust
#: crate's tests.
MOMENTS = [
    ("open_dir_at", "t", 2, False),  # Between the phases: phase 2 reopens the target.
    ("stat_at", "@eaDir", 2, False),  # Before the junk folder is examined again...
    ("open_dir_at", "@eaDir", 2, False),  # ...between its examination and its opening...
    ("list", "", 6, True),  # ...between its opening and its listing...
    ("unlink", "a.jpg", 1, True),  # ...before its first file is deleted...
    ("stat_at", "bait", 2, True),  # ...before a subfolder of the listing is examined...
    ("stat_at", "thesis.docx", 2, True),  # ...before a file of the listing is examined...
    ("rmdir", "@eaDir", 1, False),  # ...and once emptied and given up, before it is removed.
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


@pytest.mark.parametrize(("op", "name", "nth", "held"), MOMENTS)
def test_swapped_junk_folders_never_redirect_the_model(
    model: Model, op: str, name: str, nth: int, held: bool
) -> None:
    """The attack of finding C2, against the model, at every moment of the Rust crate's tests.

    ``@eaDir`` is moved out of the tree and a junction takes its name. While
    the walk holds the folder, it is pinned, and the move is refused (a
    sharing violation): the removal finishes, untouched. At every other
    moment, every handle opened before the swap still holds the original
    folder, every open after it opens the junction itself (the model fails
    any open that would follow it) and refuses it, and nothing in the moved
    folder is deleted once it has left its place. Nothing outside the tree
    is touched, the junction stays, and the removal fails, leaving no
    handle open.
    """
    root = build(model, ATTACKED)
    victim = model.folder(model.root, "victim")
    for file in ["a.jpg", "thesis.docx"]:
        model.file(victim, file)
    staged: list[Node] = []
    refused: list[int] = []
    moved: set[str] = set()

    def swap() -> None:
        """Move @eaDir away, and put a junction in its place; note what the moved folder holds."""
        assert root.children is not None
        folder = root.children["@eaDir"]
        try:
            model.move(folder, model.root, "away")
        except _SystemError as failure:
            refused.append(failure.code)
            return
        staged.append(folder)
        moved.update(folder.children or {})
        model.junction(root, "@eaDir")

    faulty = Faulty(WindowsBackend(model), at_moment(op, name, nth, swap))
    if held:
        with no_leaks(model):
            assert counts(_run(faulty, target(model), False, remove=True)) == (3, 3)
        assert refused == [ERROR_SHARING_VIOLATION], "the pin refused the move"
        assert set(victim.children or {}) == {"a.jpg", "thesis.docx"}, "the victim's files survive"
        return
    with no_leaks(model), pytest.raises(JunkCleanerError):
        _run(faulty, target(model), False, remove=True)
    assert staged, "the attack was staged"
    assert set(victim.children or {}) == {"a.jpg", "thesis.docx"}, "the victim's files survive"
    assert root.children is not None
    assert root.children["@eaDir"].tag == IO_REPARSE_TAG_MOUNT_POINT, "the junction stays"
    assert moved <= set(staged[0].children or {}), "nothing is deleted once the folder moved"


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


#: The folder of the package, whose Python functions an interrupt can enter.
PACKAGE = os.path.dirname(os.path.abspath(_windows.__file__))
#: The modules of the package that open, hold or close handles.
HANDLING = frozenset({"_remove_empty.py", "_windows.py", "_backend.py"})
#: The system calls of the model: an interrupt can arrive as each returns,
#: except an open, whose handle the system (not the model) would lose; the
#: real system's opens guard that instant themselves (see the Windows tests).
SYSTEM_CALLS = frozenset(
    getattr(Model, name).__code__
    for name in (
        "query",
        "query_classic",
        "query_volume",
        "file_type",
        "final_path",
        "set_information",
        "close",
    )
)


class Interrupter:
    """A profile function that raises KeyboardInterrupt at one instant where CPython could.

    The instants are those at which CPython delivers a pending interrupt:
    the entry of a Python function of the package, the return of a builtin
    function called from one, and the return of a system call (see
    ``points``). Counted from 1; ``at`` None only counts them.
    """

    def __init__(self, at: int | None, points: Callable[[FrameType, str], bool]) -> None:
        """Interrupt at the ``at``-th instant that ``points`` accepts."""
        self.at = at
        self.points = points
        self.seen = 0

    def __call__(self, frame: FrameType, event: str, _argument: Any) -> None:
        """Count the instant, and interrupt there if it is the chosen one."""
        if not self.points(frame, event):
            return
        self.seen += 1
        if self.seen == self.at:
            sys.setprofile(None)
            raise KeyboardInterrupt


def holds_handles(code_file: str) -> bool:
    """Whether a file of the package is one whose code opens, holds or closes handles."""
    return os.path.basename(code_file) in HANDLING and code_file.startswith(PACKAGE)


def model_instants(frame: FrameType, event: str) -> bool:
    """The instants of an interrupt against the model (see :class:`Interrupter`).

    Every instant in the code that handles handles; and the entry of any
    function of the package it calls (the naming of entries, say), which
    stands for every instant inside it: such code holds no handle, so an
    interrupt anywhere in it reaches its caller as one at its entry does.
    """
    code = frame.f_code
    if event == "c_return":
        return holds_handles(code.co_filename)
    if event == "call":
        caller = frame.f_back
        return code.co_filename.startswith(PACKAGE) and (
            holds_handles(code.co_filename)
            or (caller is not None and holds_handles(caller.f_code.co_filename))
        )
    return event == "return" and code in SYSTEM_CALLS


def profiled(profiler: Interrupter, run: Callable[[], object]) -> None:
    """Run ``run`` under ``profiler``, an interrupt or a refusal ending it."""
    sys.setprofile(profiler)
    try:
        run()
    except (KeyboardInterrupt, JunkCleanerError):
        pass
    finally:
        sys.setprofile(None)


def test_no_interrupt_leaves_a_handle_open() -> None:
    """An interrupt at any instant of a removal leaves no handle open (PC4), and none closed twice.

    The removal of a tree of every kind of entry is run once to count the
    instants at which CPython could deliver a KeyboardInterrupt, then once
    for each instant, with the interrupt raised there. A handle left open
    shows in the model; a handle closed twice fails the second close
    (the model knows the handle no more), which would surface as another
    error than the interrupt.
    """
    model = Model()
    build(model, EVERY_KIND)
    path = target(model)
    counter = Interrupter(None, model_instants)
    profiled(counter, lambda: _run(WindowsBackend(model), path, True, remove=True))
    assert model.root.children == {}, "the counting run removed the tree"
    assert counter.seen > 1000
    for at in range(1, counter.seen + 1):
        fresh = Model()
        build(fresh, EVERY_KIND)
        path = target(fresh)
        with no_leaks(fresh):
            profiled(
                Interrupter(at, model_instants),
                functools.partial(_run, WindowsBackend(fresh), path, True, remove=True),
            )


# --- The real system (Windows only) ---------------------------------------------------


def real_system() -> Any:
    """The system calls of this process, through ctypes; Windows only."""
    if sys.platform == "win32":
        return native()
    pytest.skip("needs the Windows system itself")


def fresh_system() -> Any:
    """System calls bound afresh, which a test may wrap without touching the shared ones."""
    if sys.platform == "win32":
        return _windows._System()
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

    def open_at(self, root: int, name: str, access: int, share: int, options: int) -> Handle:
        """NtOpenFile, relative."""
        self.hook("open_at", (root, name, access, share, options))
        return self.inner.open_at(root, name, access, share, options)  # type: ignore[no-any-return]

    def open_path(self, path: str, access: int, share: int, options: int) -> Handle:
        """NtOpenFile, by path."""
        self.hook("open_path", (path, access, share, options))
        return self.inner.open_path(path, access, share, options)  # type: ignore[no-any-return]

    def query(self, handle: int, info_class: int, size: int) -> bytes:
        """GetFileInformationByHandleEx."""
        self.hook("query", (handle, info_class, size))
        return self.inner.query(handle, info_class, size)  # type: ignore[no-any-return]

    def query_classic(self, handle: int) -> bytes:
        """GetFileInformationByHandle."""
        self.hook("query_classic", (handle,))
        return self.inner.query_classic(handle)  # type: ignore[no-any-return]

    def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
        """NtQueryVolumeInformationFile."""
        self.hook("query_volume", (handle, info_class, size))
        return self.inner.query_volume(handle, info_class, size)  # type: ignore[no-any-return]

    def file_type(self, handle: int) -> int:
        """GetFileType."""
        self.hook("file_type", (handle,))
        return self.inner.file_type(handle)  # type: ignore[no-any-return]

    def final_path(self, handle: int) -> str:
        """GetFinalPathNameByHandleW."""
        self.hook("final_path", (handle,))
        return self.inner.final_path(handle)  # type: ignore[no-any-return]

    def set_information(self, handle: int, info_class: int, payload: bytes) -> None:
        """NtSetInformationFile."""
        self.hook("set_information", (handle, info_class, payload))
        self.inner.set_information(handle, info_class, payload)

    def close(self, handle: int) -> None:
        """CloseHandle."""
        self.hook("close", (handle,))
        self.inner.close(handle)


def junction(link: Path | str, target: Path | str) -> None:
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


def verbatim(path: Path | str) -> str:
    """The verbatim form of an absolute local path, which Win32 takes name for name."""
    return "\\\\?\\" + str(path)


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


def listing(folder: Path) -> list[str]:
    """Every file and folder below ``folder``, by its path within it."""
    return sorted(
        os.path.relpath(os.path.join(place, name), folder)
        for place, folders, files in os.walk(folder)
        for name in (*folders, *files)
    )


@windows_only
@pytest.mark.parametrize(("op", "name", "nth", "held"), MOMENTS)
def test_junctions_swapped_in_never_redirect_the_removal(
    tmp_path: Path, op: str, name: str, nth: int, held: bool
) -> None:
    """Finding C2: a junk folder swapped for a junction never sends the removal outside the tree.

    While the walk holds the folder, it is pinned, and cannot be moved at
    all (a sharing violation, or access denied): the swap fails, and the
    removal finishes, untouched. At every other moment (between the phases,
    or between two operations of phase 2), every handle opened before the
    swap still names the original folder, every open after it opens the
    junction itself and refuses it, and nothing in the moved folder is
    deleted once it has left its place (finding RA2): the files outside
    survive, unchanged; the junction is not removed either, and the removal
    fails.
    """
    root, victim = attack_tree(tmp_path)
    moved: list[list[str]] = []
    refused: list[int | None] = []

    def act() -> None:
        """Stage the swap, and note what the moved folder holds (or why it could not move)."""
        try:
            swap(root, victim)
        except OSError as error:
            refused.append(getattr(error, "winerror", None))
            return
        moved.append(listing(tmp_path / "away"))

    faulty = Faulty(real_backend(), at_moment(op, name, nth, act))
    if held:
        assert counts(_run(faulty, root, False, remove=True)) == (3, 3)
        assert refused, "the move was tried"
        assert refused[0] in (32, 5), refused
        assert victim_intact(victim), "files outside the tree were deleted"
        return
    with pytest.raises(JunkCleanerError):
        _run(faulty, root, False, remove=True)
    assert moved, "the attack was staged"
    assert victim_intact(victim), "files outside the tree were deleted"
    assert _is_junk._kind_of(os.lstat(root / "@eaDir")) is FileKind.SYMLINK, "the junction stays"
    assert listing(tmp_path / "away") == moved[0], "the moved folder was touched"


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
    with pytest.raises(JunkCleanerError):
        _run(PathBackend(), root, False, remove=True)
    monkeypatch.undo()
    assert staged
    assert not (victim / "a.jpg").exists(), "the staging did not reach outside the tree"
    assert (victim / "thesis.docx").exists(), "the verification stopped the next operation"


@windows_only
def test_junk_in_a_moved_folder_is_never_deleted(tmp_path: Path) -> None:
    """The same swap, tried inside the deletion itself: the folder walked cannot be moved.

    Tried as the deletion of the first junk file opens it, relative to the
    handle of @eaDir: the walk holds @eaDir, pinned, sharing no deletion, so
    the move is refused (a sharing violation, or access denied), and every
    file is deleted where the removal found it (findings RA2 and RA4; before
    them the file was deleted where it had been moved to, and then, before
    the pinning, the walk found @eaDir moved and stopped). The victim's files
    survive untouched, and the tree goes whole. The same holds for every
    folder above, up to the parent of the target.
    """
    root, victim = attack_tree(tmp_path)
    refused: list[tuple[str, int | None]] = []

    def hook(method: str, arguments: tuple[Any, ...]) -> None:
        """Try to move @eaDir, and every folder above it, as a.jpg is opened for its deletion."""
        # The deletion's open (not the check's, which asks for DELETE too).
        deleting = (
            method == "open_at"
            and arguments[2] & _windows._DELETE
            and arguments[4] & _windows._FILE_NON_DIRECTORY_FILE
        )
        if deleting and arguments[1] == "a.jpg" and not refused:
            for folder in [root / "@eaDir", root, tmp_path]:
                try:
                    folder.rename(folder.with_name(folder.name + "-moved"))
                except OSError as error:
                    refused.append((folder.name, getattr(error, "winerror", None)))
                else:
                    refused.append((folder.name, None))

    assert counts(_run(WindowsBackend(Proxy(real_system(), hook)), root, False, remove=True)) == (
        3,
        3,
    )
    assert [code in (32, 5) for _folder, code in refused] == [True, True, True], refused
    assert victim_intact(victim)
    assert not root.exists()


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
            with pytest.raises(OSError, match="not a plain file"):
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
    """Kinds and identities agree with os.lstat, and an entry examined and opened is one object.

    Python 3.12 and later read the identities as the backend does
    (FileIdInfo); 3.11 reads BY_HANDLE_FILE_INFORMATION, whose 32-bit
    volume serial is the low half of the 64-bit one and whose file index
    is, on NTFS, the 128-bit identifier itself (finding PC5). The backend
    compares only its own readings with each other, never with os.stat's.
    """
    root = tree(tmp_path, ["file.temp", "sub/", "other/"])
    junction(root / "link", tmp_path)
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        for name in ["file.temp", "sub", "link"]:
            meta = backend.stat_at(directory, name)
            status = os.lstat(root / name)
            assert meta.kind is _is_junk._kind_of(status), name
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
        assert backend.stat_path(str(root)).inode == os.stat(root).st_ino
        located = backend.path_of(directory)
        assert located is not None
        assert os.path.normcase(located) == os.path.normcase(verbatim(os.path.realpath(root)))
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
        finally:
            backend.close(directory)
        icacls(root, "/deny", "*S-1-1-0:(DC)")
        try:
            directory = backend.open_dir(str(root))
            try:
                with pytest.raises(PermissionError) as refused:
                    backend.check_deletable(directory, "b.temp")
                assert not isinstance(refused.value, HeldOpenError)
                backend.check_deletable(directory, "a.temp")
            finally:
                # Given up before the removal: this handle pins the folder,
                # whose own deletion the removal's check would find held.
                backend.close(directory)
            with pytest.raises(JunkCleanerIOError) as caught:
                _run(backend, root, False, remove=True)
        finally:
            icacls(root, "/remove:d", "*S-1-1-0")
        assert (caught.value.filename, caught.value.errno) == (str(locked), errno.EACCES)
        assert "denies its deletion" in str(caught.value)
        assert (root / "a.temp").exists(), "nothing removed"
        assert counts(_run(backend, root, False, remove=True)) == (1, 2)
    finally:
        if locked.exists():
            icacls(locked, "/remove:d", "*S-1-1-0")


@windows_only
def test_files_whose_lists_grant_nothing_are_removed(tmp_path: Path) -> None:
    """A junk file whose own list grants nothing goes, as Explorer and del delete it (PC3).

    Its list made empty (inheritance removed) and denying SYNCHRONIZE to
    everyone, in a folder that grants the user full control: an open that
    asks for SYNCHRONIZE, which only the file's own list could grant, is
    denied; the backend asks for it only on the handles it lists, and
    removes the tree, as DeleteFileW would. The explicit denial makes the
    staging hold on any machine: removing inheritance alone left the file
    readable on the pipeline's runner, which works as an elevated
    administrator, and a denial outranks every grant.
    """
    root = tree(tmp_path, ["a.temp", "bare.temp"])
    bare = root / "bare.temp"
    icacls(bare, "/inheritance:r")
    # *S-1-1-0 is Everyone; (S) is SYNCHRONIZE.
    icacls(bare, "/deny", "*S-1-1-0:(S)")
    try:
        system = real_system()
        parent = system.open_path(
            str(root), _windows._DIRECTORY_ACCESS, _windows._SHARE_ALL, _windows._LISTED
        )
        try:
            with pytest.raises(_SystemError) as denied:
                system.open_at(
                    parent,
                    "bare.temp",
                    _windows._FILE_READ_ATTRIBUTES | _windows._SYNCHRONIZE,
                    _windows._SHARE_ALL,
                    _windows._FILE_OPEN_REPARSE_POINT | _windows._FILE_SYNCHRONOUS_IO_NONALERT,
                )
            assert denied.value.code == ERROR_ACCESS_DENIED
        finally:
            system.close(parent)
        assert counts(_run(real_backend(), root, False, remove=True)) == (1, 2)
    finally:
        if bare.exists():
            icacls(bare, "/reset")
    assert not root.exists()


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
        assert directory.listed is None, "a local volume keeps no identifiers of its listings"
        for name in expected[:500]:
            (root / name).unlink()
        assert sorted(backend.list(directory)) == sorted(expected[500:])
    finally:
        backend.close(directory)


@windows_only
def test_trailing_dots_and_spaces_are_exact(tmp_path: Path) -> None:
    """Names that Win32 would rewrite are opened exactly, and a junk folder of them goes whole."""
    root = tree(tmp_path, ["b.temp", "@eaDir/"])
    exact = verbatim(root)
    with open(exact + "\\b.temp.", "wb") as dotted:
        dotted.write(b"dot")
    for name in ["x.jpg.", "y.jpg "]:
        with open(exact + "\\@eaDir\\" + name, "wb"):
            pass
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        plain = backend.stat_at(directory, "b.temp")
        dotted_meta = backend.stat_at(directory, "b.temp.")
        assert plain.inode != dotted_meta.inode
        backend.unlink_at(directory, "b.temp.")
        assert not os.path.lexists(exact + "\\b.temp.")
        assert (root / "b.temp").exists(), "the other file stays"
    finally:
        backend.close(directory)
    assert counts(_run(backend, root, False, remove=True)) == (2, 3)
    assert not root.exists()


@windows_only
def test_targets_are_named_as_win32_names_them_on_windows(tmp_path: Path) -> None:
    """A target is named as Win32 names it; a verbatim one is taken exactly (PC6, decision 5).

    ``bar.``, ``bar `` and ``bar. .`` name the folder ``bar``, as they do
    to os.path and Explorer; so does ``par.\\sub`` name ``par\\sub`` (the
    parent's names too). A folder literally named ``bar.``, beside ``bar``,
    is reached by its verbatim path alone, and ``bar`` is left alone.
    """
    backend = real_backend()
    for index, suffix in enumerate([".", " ", ". ."]):
        base = tmp_path / str(index)
        (base / "bar").mkdir(parents=True)
        (base / "bar" / "x.temp").write_bytes(b"")
        assert counts(_run(backend, str(base / "bar") + suffix, False, remove=True)) == (1, 1)
        assert not (base / "bar").exists()
    (tmp_path / "par" / "sub").mkdir(parents=True)
    (tmp_path / "par" / "sub" / "x.temp").write_bytes(b"")
    assert counts(_run(backend, str(tmp_path / "par") + ".\\sub", False, remove=True)) == (1, 1)
    assert not (tmp_path / "par" / "sub").exists()
    exact = tmp_path / "exact"
    (exact / "bar").mkdir(parents=True)
    (exact / "bar" / "keep.docx").write_bytes(b"KEEP")
    os.mkdir(verbatim(exact) + "\\bar.")
    with open(verbatim(exact) + "\\bar.\\y.temp", "wb"):
        pass
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(str(exact / "bar") + ".")
    assert caught.value.entry_name == "keep.docx"
    assert counts(_run(backend, verbatim(exact) + "\\bar.", False, remove=True)) == (1, 1)
    assert not os.path.lexists(verbatim(exact) + "\\bar.")
    assert (exact / "bar" / "keep.docx").read_bytes() == b"KEEP"


def full_path(path: str) -> str:
    """GetFullPathNameW of ``path``, through the binding; Windows only."""
    if sys.platform == "win32":
        return _windows.full_path_name(path)
    pytest.skip("needs the Windows system itself")


@windows_only
def test_full_path_names(tmp_path: Path) -> None:
    """GetFullPathNameW, through the binding: long paths, and paths too long for Win32."""
    long = "C:\\" + "\\".join(["d" * 100] * 6) + "\\x."
    assert full_path(long) == long[:-1]
    assert full_path(str(tmp_path) + "\\a. .") == str(tmp_path) + "\\a"
    with pytest.raises(OSError, match="too long") as caught:
        full_path("C:\\" + "x" * 40_000)
    assert getattr(caught.value, "winerror", None) == 206


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
def test_long_paths(tmp_path: Path, which: str) -> None:
    """Paths longer than MAX_PATH: a target reached by one, and a tree deeper than it."""
    backend = backend_named(which)
    root = tree(tmp_path, [])
    path = root
    for letter in "abcde":
        path = path / (letter * 60)
        os.mkdir(verbatim(path))
        with open(verbatim(path / "x.temp"), "wb"):
            pass
    assert len(str(path)) > 260
    assert counts(_run(backend, path, False, remove=True)) == (1, 1)
    assert counts(_run(backend, root, True, remove=True)) == (5, 4)
    assert not root.exists()


@windows_only
def test_final_paths_of_deep_folders(tmp_path: Path) -> None:
    """The place of a folder deeper than the first buffer is read back whole."""
    path = tmp_path
    for letter in "abcdefghi":
        path = path / (letter * 60)
    os.makedirs(verbatim(path))
    backend = real_backend()
    directory = backend.open_dir(str(path))
    try:
        located = backend.path_of(directory)
    finally:
        backend.close(directory)
    assert located is not None
    assert len(located) > 512
    assert os.path.normcase(located) == os.path.normcase(verbatim(os.path.realpath(path)))


@windows_only
def test_operations_report_what_they_meet(tmp_path: Path) -> None:
    """Each operation reports the kinds and absences it meets as the walk expects.

    The removal of a directory that is not empty is refused with ENOTEMPTY,
    on which the walk lists it again; an empty one is refused while this
    backend holds it (pinned: a sharing violation, after the brief retry),
    and goes once that handle is given up, as the walk gives its own up
    before every removal.
    """
    root = tree(tmp_path, ["full/", "full/x.temp", "empty/", "file.temp"])
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        with pytest.raises(OSError, match="not empty") as full:
            backend.rmdir_at(directory, "full")
        assert full.value.errno == errno.ENOTEMPTY
        assert (root / "full" / "x.temp").exists()
        held_directory = backend.open_dir_at(directory, "empty")
        walked = backend.stat_dir(held_directory)
        with pytest.raises(OSError, match="being used by another process") as pinned:
            backend.rmdir_at(directory, "empty", walked)
        assert pinned.value.errno == errno.EBUSY
        backend.close(held_directory)
        backend.rmdir_at(directory, "empty", walked)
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
            operations: list[Callable[[Any, str], object]] = [
                backend.unlink_at,
                backend.rmdir_at,
                backend.stat_at,
            ]
            for operation in operations:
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
    exact = verbatim(root)
    names = ["aux.temp", "nul.temp", "COM1.temp"]
    for name in names:
        with open(exact + "\\" + name, "wb"):
            pass
    backend = real_backend()
    directory = backend.open_dir(str(root))
    try:
        for name in names:
            assert backend.stat_at(directory, name).kind is FileKind.REGULAR_FILE
    finally:
        backend.close(directory)
    assert counts(_run(backend, root, False, remove=True)) == (1, 4)
    assert not os.path.lexists(exact)


@windows_only
def test_entries_held_for_deletion_cannot_be_renamed_or_deleted(tmp_path: Path) -> None:
    """While the deletion holds an entry, no program can rename it, delete it, or move its folder.

    Finding RA4: the entry was renamed out of the tree, to a name that is
    not junk, between its examination and its deletion, and was deleted
    there. Now its one handle shares no deletion: the rename and the
    deletion by another program fail with a sharing violation (32), the
    rename of its folder too (the walk holds the folder, pinned; access
    denied, 5, is what NTFS answers for a folder above an open entry), and
    the entry deleted is the one in the tree. Nothing reaches the folder
    outside.
    """
    root = tree(tmp_path, ["x.crdownload"])
    outside = tmp_path / "outside"
    outside.mkdir()
    attempts: dict[str, object] = {}

    def rivals(method: str, arguments: tuple[Any, ...]) -> None:
        """At the disposition, try what another program could."""
        del arguments
        if method != "set_information" or attempts:
            return
        tries: list[tuple[str, Callable[[], object]]] = [
            ("rename", lambda: os.rename(root / "x.crdownload", outside / "download.zip")),
            ("unlink", lambda: os.unlink(root / "x.crdownload")),
            ("move folder", lambda: os.rename(root, tmp_path / "moved")),
        ]
        for label, act in tries:
            try:
                act()
            except OSError as error:
                attempts[label] = getattr(error, "winerror", None)
            else:
                attempts[label] = "done"

    assert counts(_run(WindowsBackend(Proxy(real_system(), rivals)), root, False, remove=True)) == (
        1,
        1,
    )
    assert attempts["rename"] == attempts["unlink"] == 32, attempts
    assert attempts["move folder"] in (32, 5), attempts
    assert os.listdir(outside) == []
    assert not root.exists()


@windows_only
def test_entries_renamed_away_are_never_followed(tmp_path: Path) -> None:
    """An entry renamed out of the tree before its deletion opens it stays where it went."""
    root = tree(tmp_path, ["download.crdownload"])
    (root / "download.crdownload").write_bytes(b"COMPLETED DOWNLOAD")
    outside = tmp_path / "outside"
    outside.mkdir()

    def rename(op: str, name: str) -> OSError | None:
        """Finish the download, as a browser would, just before the removal deletes it."""
        if op == "unlink" and name == "download.crdownload":
            os.rename(root / name, outside / "download.zip")
        return None

    assert counts(_run(Faulty(real_backend(), rename), root, False, remove=True)) == (1, 0)
    assert (outside / "download.zip").read_bytes() == b"COMPLETED DOWNLOAD"


@windows_only
def test_deleted_objects_report_that_they_have_gone(tmp_path: Path) -> None:
    """A disposition on an object deleted under the handle reports STATUS_FILE_DELETED (PC1).

    Which the backend reads as gone; and FileStandardInfo shows it so.
    Staged through a handle that shares deletion (the backend's own does
    not, so on NTFS this cannot happen to it).
    """
    root = tree(tmp_path, ["f.temp", "d/"])
    system = real_system()
    backend = WindowsBackend(system)
    parent = system.open_path(
        str(root), _windows._DIRECTORY_ACCESS, _windows._SHARE_ALL, _windows._LISTED
    )
    try:
        for name, kind, remove in [
            ("f.temp", _windows._FILE_NON_DIRECTORY_FILE, os.unlink),
            ("d", _windows._FILE_DIRECTORY_FILE, os.rmdir),
        ]:
            handle = system.open_at(
                parent,
                name,
                _windows._DELETE_ACCESS,
                _windows._SHARE_ALL,
                _windows._FILE_OPEN_REPARSE_POINT | kind,
            )
            try:
                remove(root / name)
                assert backend._pending(handle, name)
                with pytest.raises(_SystemError) as deleted:
                    system.set_information(
                        handle, _windows._FILE_DISPOSITION_INFORMATION_EX, struct.pack("<I", 3)
                    )
                assert deleted.value.status == STATUS_FILE_DELETED
                assert isinstance(_os_error(deleted.value, name), FileNotFoundError)
                with pytest.raises(FileNotFoundError):
                    backend._dispose(handle, name)
            finally:
                system.close(handle)
    finally:
        system.close(parent)


@windows_only
def test_entries_deleted_by_others_are_skipped(tmp_path: Path) -> None:
    """An entry another program deletes just before its deletion is skipped, never counted (PC1)."""
    root = tree(tmp_path, ["a.temp", "b.temp", "c.temp"])

    def other(op: str, name: str) -> OSError | None:
        """Delete b.temp as another program would, just before the removal does."""
        if op == "unlink" and name == "b.temp":
            os.unlink(root / name)
        return None

    assert counts(_run(Faulty(real_backend(), other), root, False, remove=True)) == (1, 2)


@windows_only
def test_files_held_open_without_sharing_are_predicted(tmp_path: Path) -> None:
    """A junk file held open without shared deletion is a refusal predicted (PC2).

    CPython's own ``open`` shares reading and writing, not deletion; a
    program holding the file so stops the removal, and the check foresees
    it: nothing is removed, and the refusal says why. The check's open is
    tried again for about 100 milliseconds first (five pauses of 20
    milliseconds), in case the holder steps aside: a refusal takes that long
    at least.
    """
    root = tree(tmp_path, ["a.temp", "m.temp", "z.temp"])
    with open(root / "m.temp", "rb"):
        for run in (check_removable, remove_empty_dir):
            started = time.monotonic()
            with pytest.raises(JunkCleanerIOError) as caught:
                run(root)
            waited = time.monotonic() - started
            assert (caught.value.strerror, caught.value.filename) == (
                HELD_OPEN,
                str(root / "m.temp"),
            )
            assert waited >= 0.1, f"refused after {waited:.3f} s, without the retry"
    assert sorted(os.listdir(root)) == ["a.temp", "m.temp", "z.temp"]
    assert counts(remove_empty_dir(root)) == (1, 3)


@windows_only
def test_folders_are_pinned_while_they_are_walked(tmp_path: Path) -> None:
    """While the walk holds a folder, neither it nor a folder above it can be renamed.

    Tried as the first file of ``a/b`` is about to go: ``a/b``, ``a``, the
    target and the parent of the target each refuse (a sharing violation,
    or access denied). The walk's own work is unaffected: it lists,
    examines and deletes the folders' entries, then the folders, and the
    tree goes whole.
    """
    root = tree(tmp_path, ["a/", "a/b/", "a/b/x.temp", "a/b/y.temp", "a/z.temp"])
    levels = [root / "a" / "b", root / "a", root, tmp_path]
    tried: list[tuple[str, int | None]] = []

    def rename_all(op: str, name: str) -> OSError | None:
        """Try to rename every folder from a/b up to the parent of the target, once."""
        if op == "unlink" and name == "x.temp" and not tried:
            for level in levels:
                try:
                    level.rename(level.with_name(level.name + "-moved"))
                except OSError as error:
                    tried.append((level.name, getattr(error, "winerror", None)))
                else:
                    tried.append((level.name, None))
        return None

    assert counts(_run(Faulty(real_backend(), rename_all), root, True, remove=True)) == (3, 3)
    assert [code in (32, 5) for _level, code in tried] == [True] * 4, tried
    assert not root.exists()


@windows_only
def test_folders_held_with_the_right_to_delete_cannot_be_pinned(tmp_path: Path) -> None:
    """A folder another program holds with the right to delete it is refused as in use.

    The walk's pinning open meets that program's access: the parent of the
    target, in either phase, and a subfolder taken just as the walk is about
    to open it (after the check has asked about its deletion). Nothing is
    removed.
    """
    root = tree(tmp_path / "p", ["a.temp"])
    with held_with_the_right_to_delete(root.parent):
        for run in (check_removable, remove_empty_dir):
            with pytest.raises(JunkCleanerIOError) as caught:
                run(root)
            assert (caught.value.errno, caught.value.strerror, caught.value.filename) == (
                errno.EBUSY,
                HELD_OPEN,
                str(root.parent),
            )
    assert (root / "a.temp").exists()
    root = tree(tmp_path / "q", ["sub/", "sub/a.temp"])
    taken: list[bool] = []
    with ExitStack() as holders:

        def take(op: str, name: str) -> OSError | None:
            """Take sub with the right to delete it, just as the walk is about to open it."""
            if op == "open_dir_at" and name == "sub" and not taken:
                taken.append(True)
                holders.enter_context(held_with_the_right_to_delete(root / "sub"))
            return None

        with pytest.raises(JunkCleanerIOError) as refused:
            _run(Faulty(real_backend(), take), root, True, remove=True)
    assert (refused.value.strerror, refused.value.filename) == (HELD_OPEN, str(root / "sub"))
    assert (root / "sub" / "a.temp").exists()


@windows_only
def test_current_folders_are_predicted(tmp_path: Path) -> None:
    """A folder that is the current folder of a console is a refusal predicted (PC2, RS2).

    Windows holds a process's current folder open without shared deletion;
    the removal of a tree holding one is refused before anything goes.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp"])
    console = subprocess.Popen(
        ["cmd", "/c", "ping -n 30 127.0.0.1 >nul"],  # noqa: S607
        cwd=root / "sub",
    )
    try:
        with pytest.raises(JunkCleanerIOError) as caught:
            remove_empty_dir(root, recursive=True)
    finally:
        console.kill()
        console.wait()
    assert (caught.value.strerror, caught.value.filename) == (HELD_OPEN, str(root / "sub"))
    assert (root / "a.temp").exists()
    assert (root / "sub" / "b.temp").exists()


@contextmanager
def held(directory: Path, name: str) -> Iterator[None]:
    """Hold a handle to ``directory/name`` for the block, sharing all, as an indexer would."""
    system = real_system()
    parent = system.open_path(
        str(directory), _windows._DIRECTORY_ACCESS, _windows._SHARE_ALL, _windows._LISTED
    )
    try:
        handle = system.open_at(
            parent,
            name,
            _windows._FILE_READ_ATTRIBUTES,
            _windows._SHARE_ALL,
            _windows._FILE_OPEN_REPARSE_POINT,
        )
    finally:
        system.close(parent)
    try:
        yield
    finally:
        system.close(handle)


def classic_only(method: str, arguments: tuple[Any, ...]) -> None:
    """A hook under which the file system does not know POSIX semantics."""
    if method == "set_information" and arguments[1] == _windows._FILE_DISPOSITION_INFORMATION_EX:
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
    listed = (_windows._DIRECTORY_ACCESS, _windows._SHARE_ALL, _windows._LISTED)
    with pytest.raises(_SystemError) as missing:
        system.open_path(str(tmp_path / "missing"), *listed)
    assert (missing.value.code, missing.value.status) == (2, STATUS_OBJECT_NAME_NOT_FOUND)
    for unconvertible_path in ["", "C:\\" + "x" * 40_000]:
        with pytest.raises(_SystemError) as unconvertible:
            system.open_path(unconvertible_path, *listed)
        assert unconvertible.value.status in (STATUS_OBJECT_NAME_INVALID, 0xC000_0106)
    parent = system.open_path(str(tmp_path), *listed)
    options = _windows._FILE_OPEN_REPARSE_POINT
    access = _windows._FILE_READ_ATTRIBUTES
    share = _windows._SHARE_ALL
    try:
        with pytest.raises(_SystemError) as absent:
            system.open_at(parent, "absent", access, share, options)
        assert (absent.value.code, absent.value.status) == (2, STATUS_OBJECT_NAME_NOT_FOUND)
        with pytest.raises(_SystemError) as long_name:
            system.open_at(parent, "x" * 40_000, access, share, options)
        assert long_name.value.code == _windows._ERROR_FILENAME_EXCED_RANGE
        with pytest.raises(_SystemError) as bad_class:
            system.query(parent, 999, 64)
        assert bad_class.value.code == 87
        with pytest.raises(_SystemError) as bad_information:
            system.set_information(parent, 999, b"\0\0\0\0")
        assert bad_information.value.status is not None
        with pytest.raises(_SystemError) as bad_volume_class:
            system.query_volume(parent, 999, 8)
        assert bad_volume_class.value.status is not None
        device_type, characteristics = struct.unpack(
            "<II", system.query_volume(parent, _windows._FILE_FS_DEVICE_INFORMATION, 8)
        )
        assert device_type
        assert not characteristics & _windows._FILE_REMOTE_DEVICE
        assert system.file_type(parent) == 1
        assert len(system.query_classic(parent)) == 52
        assert os.path.normcase(system.final_path(parent)) == os.path.normcase(
            verbatim(os.path.realpath(tmp_path))
        )
    finally:
        system.close(parent)
    for call in (system.query_classic, system.final_path, system.close):
        with pytest.raises(_SystemError) as closed:
            call(parent)
        assert closed.value.code == ERROR_INVALID_HANDLE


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
    # Handles that earlier tests left to the garbage collector (a process
    # object kept alive by a traceback) are closed before counting, so that
    # their closing is not counted.
    gc.collect()
    before = handle_count()
    rounds(20, tmp_path / "counted")
    gc.collect()
    assert handle_count() == before


#: The functions of the binding that call the system: each is wrapped in a
#: Python function by the test of interrupts, so that an interrupt can be
#: staged at the instant each returns, as CPython delivers a real one.
SYSTEM_FUNCTIONS = (
    "_nt_open_file",
    "_nt_set_information",
    "_nt_query_volume",
    "_to_dos_error",
    "_to_nt_path",
    "_free_string",
    "_get_information_ex",
    "_get_information",
    "_get_file_type",
    "_get_final_path",
    "_close_handle",
    "close",
)


def system_call_of(function: Callable[..., Any]) -> Callable[..., Any]:
    """``function``, called through a Python frame whose return an interrupt can be staged at."""

    def system_call(*arguments: Any) -> Any:
        """The system call itself."""
        return function(*arguments)

    return system_call


#: The code of every wrapper of a system call.
SYSTEM_CALL = system_call_of(print).__code__


def system_call_returns(frame: FrameType, event: str) -> bool:
    """The instants of an interrupt against the real system: as each system call returns."""
    return event == "return" and frame.f_code is SYSTEM_CALL


@windows_only
def test_no_interrupt_as_a_system_call_returns_leaks_a_handle(tmp_path: Path) -> None:
    """An interrupt as any system call of a removal returns leaves no handle open (PC4).

    The reviewer's interrupt, staged at every such instant in turn: right
    after NtOpenFile has opened a handle (which the binding closes, as
    nothing else could), after the conversion of a path to its NT form
    (whose buffer is freed), after every query, disposition and close. The
    process's handles are counted before and after each run.
    """
    system = fresh_system()
    for name in SYSTEM_FUNCTIONS:
        setattr(system, name, system_call_of(getattr(system, name)))
    rounds = itertools.count()

    def removal() -> Callable[[], object]:
        """A fresh tree of every kind of entry, and the removal of it through the wrapped system."""
        root = tree(tmp_path / str(next(rounds)), EVERY_KIND)
        return lambda: _run(WindowsBackend(system), root, True, remove=True)

    removal()()  # Whatever the interpreter opens once, it opens here.
    counter = Interrupter(None, system_call_returns)
    profiled(counter, removal())
    assert counter.seen > 100
    for at in range(1, counter.seen + 1):
        run = removal()
        gc.collect()
        before = handle_count()
        profiled(Interrupter(at, system_call_returns), run)
        gc.collect()
        assert handle_count() == before, f"a handle was left open by an interrupt at {at}"


def interrupted(run: Callable[[], object], delay: float) -> str:
    """Run ``run`` while another thread interrupts the main thread after ``delay`` seconds.

    As the reviewer did: ``_thread.interrupt_main`` trips SIGINT as the
    console's Ctrl+C handler does. The interrupt always lands inside this
    function, before it returns: it waits for the thread, whose last act is
    the interrupt, and the interpreter delivers it at the next instant it
    can, which follows the wait.
    """

    def interrupter() -> None:
        """Wait, then interrupt."""
        time.sleep(delay)
        _thread.interrupt_main()

    thread = threading.Thread(target=interrupter)
    outcome = "completed"
    try:
        thread.start()
        try:
            run()
        except JunkCleanerError:
            outcome = "refused"
        thread.join()
        time.sleep(0.05)
    except KeyboardInterrupt:
        outcome = "interrupted"
        thread.join()
    return outcome


@windows_only
def test_no_interrupt_at_a_random_instant_leaks_a_handle(tmp_path: Path) -> None:
    """The reviewer's experiment: Ctrl+C at random instants of removals leaves no handle (PC4).

    Forty removals of a tree of four folders, each with fifteen junk files
    and a __pycache__ of fifteen, are interrupted at random instants within
    the time an undisturbed removal takes (from a fixed seed). Before the
    fix, more than half left a handle open.
    """

    def build(index: int) -> Path:
        """The tree of the reviewer's experiment."""
        root = tmp_path / f"t{index}"
        for folder in range(4):
            cache = root / f"d{folder}" / "__pycache__"
            cache.mkdir(parents=True)
            for file in range(15):
                (cache / f"m{file}.pyc").write_bytes(b"")
                (root / f"d{folder}" / f"f{file}.temp").write_bytes(b"")
        return root

    timing = build(-1)
    start = time.perf_counter()
    remove_empty_dir(timing, recursive=True)
    span = time.perf_counter() - start
    chooser = random.Random(20_261_201)  # noqa: S311 - instants, not secrets
    outcomes: list[str] = []
    leaks: list[tuple[int, int]] = []
    for index in range(40):
        root = build(index)
        gc.collect()
        before = handle_count()
        outcomes.append(
            interrupted(
                functools.partial(remove_empty_dir, root, recursive=True), chooser.uniform(0, span)
            )
        )
        gc.collect()
        if handle_count() != before:
            leaks.append((index, handle_count() - before))
    assert leaks == []
    assert outcomes.count("interrupted") >= 20, outcomes


@windows_only
def test_relists_give_up_on_entries_that_linger(tmp_path: Path) -> None:
    """An entry someone else is deleting (classic) lingers; the walk gives up after its relists."""
    root = tree(tmp_path, ["a.temp"])
    system = real_system()
    with held(root, "a.temp"):
        parent = system.open_path(
            str(root), _windows._DIRECTORY_ACCESS, _windows._SHARE_ALL, _windows._LISTED
        )
        try:
            marking = system.open_at(
                parent,
                "a.temp",
                _windows._DELETE_ACCESS,
                _windows._SHARE_ALL,
                _windows._FILE_OPEN_REPARSE_POINT,
            )
            system.set_information(marking, _windows._FILE_DISPOSITION_INFORMATION, b"\x01")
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


def recycled_item(base: Path, name: str) -> Path:
    """A restorable item in a Recycle Bin folder under ``base``: its folder holds ``target``."""
    item = base / "vol" / "$RECYCLE.BIN" / "S-1-5-21-1" / name
    (item / "target").mkdir(parents=True)
    (item / "target" / "x.temp").write_bytes(b"in the trash, restorable")
    return item


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
def test_long_parents_through_junctions_into_the_recycle_bin(tmp_path: Path, which: str) -> None:
    """A parent path beyond MAX_PATH, through a junction into $RECYCLE.BIN, is refused (RA5).

    The parity check removed such an item: the canonical path of a long
    parent could not be had, and the refusal fell back on the path as
    typed. Now the parent's place is read back from its handle (or, for the
    path backend, canonicalised in its long form), and the item stays.
    """
    item = recycled_item(tmp_path, "$RLONG")
    deep = tmp_path / "long"
    for letter in "abcd":
        deep = deep / (letter * 60)
    os.makedirs(verbatim(deep))
    junction(tmp_path / "lnk", item)
    os.rename(verbatim(tmp_path / "lnk"), verbatim(deep / "lnk"))
    target = str(deep / "lnk" / "target")
    assert len(target) > 300
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend_named(which), target, False, remove=True)
    assert caught.value.reason is NonJunkReason.INSIDE_UNSAFE
    assert (item / "target" / "x.temp").read_bytes() == b"in the trash, restorable"


def short_name(path: Path) -> str:
    """The 8.3 short form of ``path`` (GetShortPathNameW), as Windows generates it."""
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetShortPathNameW.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32)
        kernel32.GetShortPathNameW.restype = ctypes.c_uint32
        buffer = ctypes.create_unicode_buffer(1024)
        assert kernel32.GetShortPathNameW(str(path), buffer, 1024), ctypes.get_last_error()
        return buffer.value
    pytest.skip("needs the Windows system itself")


@windows_only
@pytest.mark.parametrize("which", ["path", "handles"])
@pytest.mark.parametrize("deep", [False, True])
def test_short_names_of_unsafe_folders(tmp_path: Path, which: str, deep: bool) -> None:
    """A parent spelled with the 8.3 name of .Trashes (TRASHE~1) is refused (RA5).

    The parity check removed the item through a long path so spelled, where
    the canonicalisation failed and the typed text, holding no unsafe name,
    was searched instead.
    """
    base = tmp_path
    if deep:
        for letter in "abcd":
            base = base / (letter * 60)
        os.makedirs(verbatim(base))
    trash = base / ".Trashes"
    os.makedirs(verbatim(trash / "501" / "target"))
    with open(verbatim(trash / "501" / "target" / "x.temp"), "wb") as file:
        file.write(b"in the trash, restorable")
    spelled = os.path.basename(short_name(Path(verbatim(trash))))
    if spelled.lower() == ".trashes":
        pytest.skip("this volume generates no 8.3 names")
    target = str(base / spelled / "501" / "target")
    with pytest.raises(ContainsNonJunkError) as caught:
        _run(backend_named(which), target, False, remove=True)
    assert caught.value.reason is NonJunkReason.INSIDE_UNSAFE
    assert os.path.exists(verbatim(trash / "501" / "target" / "x.temp"))


@windows_only
def test_named_streams_of_folders_on_the_real_system(tmp_path: Path) -> None:
    """Folders with named data streams are refused; files with them go (RA6).

    The target, a subfolder and a folder inside a junk folder, each in its
    turn carrying ``:notes.txt``, refuse the removal before anything goes;
    a junk file carrying a stream goes with it. A stream added to a folder
    as its removal opens it keeps the folder.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp", "@eaDir/", "@eaDir/inner/"])
    with open(str(root / "sub" / "b.temp") + ":Zone.Identifier", "w", encoding="utf-8") as zone:
        zone.write("[ZoneTransfer]")
    for folder, entry in [(root, ""), (root / "sub", "sub"), (root / "@eaDir" / "inner", "inner")]:
        stream = str(folder) + ":notes.txt"
        with open(stream, "w", encoding="utf-8") as notes:
            notes.write("NOTES IN A STREAM OF THE FOLDER")
        with pytest.raises(ContainsNonJunkError) as caught:
            _run(real_backend(), root, True, remove=True)
        assert caught.value.reason is NonJunkReason.NAMED_STREAMS
        assert caught.value.entry_name == (entry or "t")
        os.remove(stream)
    assert (root / "a.temp").exists(), "nothing removed"
    staged: list[bool] = []

    def late(method: str, arguments: tuple[Any, ...]) -> None:
        """Add a stream to sub just before its removal opens it."""
        if (
            method == "open_at"
            and arguments[1] == "sub"
            and arguments[2] & _windows._DELETE
            and arguments[4] & _windows._FILE_DIRECTORY_FILE
            and not staged
        ):
            staged.append(True)
            with open(str(root / "sub") + ":late", "w", encoding="utf-8") as notes:
                notes.write("LATE")

    with pytest.raises(IncompleteRemovalError) as stopped:
        _run(WindowsBackend(Proxy(real_system(), late)), root, True, remove=True)
    assert isinstance(stopped.value.__cause__, ContainsNonJunkError)
    assert stopped.value.__cause__.reason is NonJunkReason.NAMED_STREAMS
    assert not (root / "sub" / "b.temp").exists(), "the file went with its stream"
    with open(str(root / "sub") + ":late", encoding="utf-8") as notes:
        assert notes.read() == "LATE"


@contextmanager
def held_with_the_right_to_delete(path: Path) -> Iterator[None]:
    """Hold the folder ``path`` for the block as a program that may rename or delete it would.

    ``DELETE`` and ``FILE_READ_ATTRIBUTES``, sharing everything: a holder
    that the walk's pinning (which shares no deletion) cannot share with.
    """
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
        kernel32.CreateFileW.restype = pointer
        kernel32.CreateFileW.argtypes = (ctypes.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
        kernel32.CloseHandle.argtypes = (pointer,)
        # DELETE | FILE_READ_ATTRIBUTES; every sharing; OPEN_EXISTING;
        # FILE_FLAG_BACKUP_SEMANTICS, which lets a folder be opened.
        handle = kernel32.CreateFileW(str(path), 0x0001_0080, 7, None, 3, 0x0200_0000, None)
        assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
        try:
            yield
        finally:
            kernel32.CloseHandle(handle)
    else:
        pytest.skip("needs the Windows system itself")


@contextmanager
def oplocked(path: Path, share: int, *, closes_on_break: bool = False) -> Iterator[None]:
    """Hold an opportunistic lock on ``path`` for the block, as another program would hold it.

    The file is opened for overlapped I/O, sharing ``share``, and a batch
    oplock is requested; the break that another open causes is never
    acknowledged. Unless ``closes_on_break``, the lock ends, and any wait for
    it, when the handle is closed at the end of the block; with it, a thread
    closes the handle as soon as the break is notified, as the search
    indexer steps aside.
    """
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
        kernel32.CreateFileW.restype = pointer
        kernel32.CreateFileW.argtypes = (ctypes.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
        kernel32.CreateEventW.restype = pointer
        kernel32.CreateEventW.argtypes = (pointer, ctypes.c_int, ctypes.c_int, pointer)
        kernel32.DeviceIoControl.argtypes = (
            pointer,
            u32,
            pointer,
            u32,
            pointer,
            u32,
            pointer,
            pointer,
        )
        kernel32.WaitForSingleObject.argtypes = (pointer, u32)
        kernel32.WaitForSingleObject.restype = u32
        kernel32.CloseHandle.argtypes = (pointer,)
        # GENERIC_READ, OPEN_EXISTING, FILE_FLAG_OVERLAPPED.
        handle = kernel32.CreateFileW(str(path), 0x8000_0000, share, None, 3, 0x4000_0000, None)
        assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
        event = kernel32.CreateEventW(None, 1, 0, None)
        # OVERLAPPED, on 64 bits: Internal, InternalHigh, Offset and OffsetHigh, hEvent.
        overlapped = (ctypes.c_void_p * 4)(None, None, None, event)
        closing = threading.Lock()
        closed: list[bool] = []
        done = threading.Event()

        def close_once() -> None:
            """Close the holder's handle, once, whichever thread comes first."""
            with closing:
                if not closed:
                    closed.append(True)
                    kernel32.CloseHandle(handle)

        def step_aside() -> None:
            """Close the handle as soon as the break is notified (the event is set)."""
            while not done.is_set():
                if kernel32.WaitForSingleObject(event, 20) == 0:  # WAIT_OBJECT_0
                    close_once()
                    return

        watcher = threading.Thread(target=step_aside)
        try:
            granted = kernel32.DeviceIoControl(
                handle, 0x0009_0008, None, 0, None, 0, None, ctypes.addressof(overlapped)
            )
            # ERROR_IO_PENDING: the oplock is granted, until it is broken.
            assert not granted
            assert ctypes.get_last_error() == 997
            if closes_on_break:
                watcher.start()
            yield
        finally:
            done.set()
            if watcher.is_alive():
                watcher.join()
            close_once()
            kernel32.CloseHandle(event)
    else:
        pytest.skip("needs the Windows system itself")


@windows_only
@pytest.mark.parametrize(
    ("share", "closes_on_break", "removed"), [(7, False, True), (3, False, False), (3, True, True)]
)
def test_oplocks_never_stall_a_removal(
    tmp_path: Path, share: int, closes_on_break: bool, removed: bool
) -> None:
    """An unacknowledged oplock on a junk file never stalls a check or a removal (RS3).

    Without FILE_COMPLETE_IF_OPLOCKED, an open that asks for DELETE waits
    for the holder to acknowledge the break, for as long as it likes. With
    it, a holder that shares deletion sees its file removed at once; one
    that does not, and keeps its handle, is a refusal predicted within about
    100 milliseconds (the open is tried again meanwhile); one that does not,
    and closes its handle on the break, is waited for by those attempts, and
    its file is removed. The removal runs in a thread, so that a stall would
    fail the test rather than hang it.
    """
    root = tree(tmp_path, ["a.temp", "x.temp"])
    (root / "x.temp").write_bytes(b"junk")
    time.sleep(0.5)  # Let a scanner finish with the new file before the lock.
    results: list[object] = []

    def removal() -> None:
        """Check, then remove, recording what happens."""
        for run in (check_removable, remove_empty_dir):
            try:
                results.append(run(root))
            except JunkCleanerError as error:
                results.append(error)

    worker = threading.Thread(target=removal)
    with oplocked(root / "x.temp", share, closes_on_break=closes_on_break):
        started = time.monotonic()
        worker.start()
        worker.join(5.0)
        elapsed = time.monotonic() - started
        stalled = worker.is_alive()
    worker.join()
    assert not stalled, f"the removal waited on the oplock ({elapsed:.1f} s)"
    if removed:
        assert [counts(result) for result in results] == [(1, 2), (1, 2)]  # type: ignore[arg-type]
        assert not root.exists()
    else:
        assert all(
            isinstance(result, JunkCleanerIOError) and result.strerror == HELD_OPEN
            for result in results
        ), results
        assert (root / "a.temp").exists()


def smb_path(path: Path) -> str:
    """The path of a local folder through the administrative share \\\\localhost\\C$ (SMB)."""
    drive, rest = os.path.splitdrive(str(path))
    return f"\\\\localhost\\{drive[0]}${rest}"


def require_smb(tmp_path: Path) -> None:
    """Skip, saying why, where the loopback share cannot be reached."""
    if not os.path.isdir(smb_path(tmp_path)):
        pytest.skip("the administrative share \\\\localhost\\C$ cannot be reached here")


@windows_only
@pytest.mark.parametrize(("op", "name", "nth", "held"), MOMENTS)
def test_junctions_swapped_in_over_smb_never_redirect_the_removal(
    tmp_path: Path, op: str, name: str, nth: int, held: bool
) -> None:
    """Finding C2 over SMB, at the moments of the local attack, through \\\\localhost\\C$.

    The server opens every name by its path, through any junction on the
    way. It holds every folder the walk holds with the walk's own sharing,
    so the pin holds through the share: while the walk holds @eaDir, the
    swap fails (a sharing violation, or access denied) and the removal
    finishes untouched. At every other moment the swap is staged, and the
    removal refuses what it then meets (the junction itself is never
    entered; a name the server would resolve through it opens another file
    ID than the listing gave, decision 6, which the model's tests stage, the
    pin leaving no moment to stage it here). The victim's files survive
    every time (the parity check saw them deleted before decision 6).
    """
    require_smb(tmp_path)
    root, victim = attack_tree(tmp_path)
    staged: list[bool] = []
    refused: list[int | None] = []

    def act() -> None:
        """Stage the swap, or note why it could not be staged."""
        try:
            swap(root, victim)
        except OSError as error:
            refused.append(getattr(error, "winerror", None))
            return
        staged.append(True)

    faulty = Faulty(real_backend(), at_moment(op, name, nth, act))
    if held:
        assert counts(_run(faulty, smb_path(root), False, remove=True)) == (3, 3)
        assert refused, "the move was tried"
        assert refused[0] in (32, 5), refused
        assert victim_intact(victim)
        return
    with pytest.raises(JunkCleanerError):
        _run(faulty, smb_path(root), False, remove=True)
    assert staged, "the attack was staged"
    assert victim_intact(victim)


@windows_only
def test_removals_over_smb(tmp_path: Path) -> None:
    """Over SMB a tree is removed, its entries verified; one listed without file IDs is refused."""
    require_smb(tmp_path)
    root = tree(tmp_path / "1", ["a.temp", "sub/", "sub/b.temp", "@eaDir/", "@eaDir/c"])
    backend = real_backend()
    parent = backend.open_dir(smb_path(root.parent))
    try:
        assert parent.remote
        assert backend.list(parent) == ["t"]
        assert parent.listed == {"t": os.stat(root).st_ino & LOW_64}
    finally:
        backend.close(parent)
    assert counts(_run(backend, smb_path(root), True, remove=True)) == (3, 3)
    assert not root.exists()
    root = tree(tmp_path / "2", ["a.temp"])

    def unidentified(method: str, arguments: tuple[Any, ...]) -> None:
        """Refuse the listing classes with file IDs, as the Parallels share does."""
        if method == "query" and arguments[1] in (10, 11):
            raise _SystemError(87, "Injected: the parameter is incorrect.")

    with pytest.raises(JunkCleanerIOError) as caught:
        _run(WindowsBackend(Proxy(real_system(), unidentified)), smb_path(root), False, remove=True)
    assert "does not identify its entries" in str(caught.value)
    assert (root / "a.temp").exists()
