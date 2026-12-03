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
import itertools
import os
import queue
import random
import signal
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
    IncompleteCleanError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    Platform,
    RemoveOutcome,
    _is_junk,
    _pending,
    _remove_empty,
    _windows,
    check_clean,
    check_removable,
    remove_empty_dir,
)
from junk_cleaner._backend import (
    BEING_DELETED,
    CHANGED,
    DENIED,
    IN_USE,
    LINGERING,
    LOADED,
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
from junk_cleaner._clean_dir import _clean
from junk_cleaner._remove_empty import MAX_RELISTS, PathBackend, _pending_here, _resolve, _run
from junk_cleaner._system_folders import Protected, Shares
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
from test_is_junk import appledouble_file, fake_status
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
    "another program holds it open in a way that the removal cannot share "
    "(a console's current folder, for example)"
)
assert HELD_OPEN == IN_USE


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
        (_windows._STATUS_DELETE_PENDING, ERROR_ACCESS_DENIED, BeingDeletedError, errno.ENOENT),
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
        (None, 206, OSError, errno.EINVAL),
        (None, 161, OSError, errno.EINVAL),
    ],
)
def test_errors_keep_their_meaning(
    status: int | None, code: int, kind: type[OSError], number: int
) -> None:
    """Failures become the errors CPython raises, except where the code alone would mislead.

    An entry being deleted, or deleted, by someone else has gone (the code
    says "access denied"), the first of them with the error that the check
    refuses (finding TP2 of the final review); a directory where a file was
    expected is a directory; a sharing violation is no refusal of access; a
    name that the system refused is an error, never an entry that has gone
    (finding PW3 of the final review, as the Rust crate reads it).
    """
    error = _os_error(_SystemError(code, "described", status), "name")
    assert type(error) is kind
    assert (error.errno, error.filename) == (number, "name")
    if status is None:
        assert error.strerror == "described"
    elif status == _windows._STATUS_DELETE_PENDING:
        assert isinstance(error, FileNotFoundError)
        assert error.strerror == BEING_DELETED
    elif status in _windows._STATUS_TEXT:
        # The words of the Rust crate, which "access is denied" would belie.
        assert error.strerror == _windows._STATUS_TEXT[status]
    else:
        assert error.strerror == f"described (NTSTATUS 0x{status:08X})"
    # An entry being deleted, and a name refused, are built without the code,
    # from which CPython would derive another meaning.
    built_alone = status == _windows._STATUS_DELETE_PENDING or code in _windows._REJECTED_NAMES
    if WINDOWS and status not in _windows._STATUS_ERRNO and not built_alone:
        assert getattr(error, "winerror", None) == code


def test_deletion_checks_refuse_denials_and_violations() -> None:
    """The check's failures are read from one list of Windows codes, with the Rust crate's words.

    Finding TP4 of the final review: the two libraries foresaw different
    refusals, from lists kept apart. The one list (``_FORESEEN``, the Rust
    crate's ``foreseen``): a denial, a write-protected medium, a read-only
    network share, and another program's handle (a sharing or a lock
    violation); nothing else foretells a refusal (the same codes as the Rust
    crate's ``deletion_checks_refuse_denials_and_violations``). An entry
    being deleted by another program is refused as such, and an entry
    deleted, or a directory where a file was asked for, foretells nothing,
    whatever its code.
    """
    expected = {
        5: (errno.EACCES, DENIED),
        19: (errno.EROFS, WRITE_PROTECTED),
        65: (errno.EACCES, SHARE_DENIED),
        32: (errno.EBUSY, IN_USE),
        33: (errno.EBUSY, IN_USE),
    }
    assert expected == _windows._FORESEEN
    for code, (number, reason) in expected.items():
        refused = _windows._deletion_check(_SystemError(code, "described", None), "x")
        assert isinstance(refused, RefusalError), code
        assert isinstance(refused, HeldOpenError) is (number == errno.EBUSY), code
        assert (refused.errno, refused.strerror, refused.filename) == (number, reason, "x")
    for code in [2, 3, 16, 20, 21, 31, 82, 83, 87, 108, 123, 145, 161, 206, 1117]:
        assert _windows._deletion_check(_SystemError(code, "described", None), "x") is None
    pending = _windows._deletion_check(
        _SystemError(ERROR_ACCESS_DENIED, "described", _windows._STATUS_DELETE_PENDING), "x"
    )
    assert isinstance(pending, BeingDeletedError)
    assert pending.strerror == BEING_DELETED
    for status in (STATUS_FILE_DELETED, _windows._STATUS_FILE_IS_A_DIRECTORY):
        failure = _SystemError(ERROR_ACCESS_DENIED, "described", status)
        assert _windows._deletion_check(failure, "x") is None


@windows_only
def test_cancellations_of_ended_threads_cancel_nothing() -> None:
    """The cancellation of a thread that has ended opens nothing, and closes nothing.

    ``NtOpenThread`` refuses an identifier that names no thread: nothing is
    cancelled, and no handle is closed (finding RW-1's cancellation, on the
    real system, where a waiter's thread may have ended).
    """
    ended = threading.Thread(target=lambda: None)
    ended.start()
    ended.join()
    assert ended.native_id is not None
    tracking = Tracking(fresh_system())
    tracking.system.cancel(ended.native_id)
    tracking.system.cancel(threading.get_native_id())  # One waiting on nothing.
    assert tracking.live == set()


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
    image: bool = False
    """Whether a running program has it mapped as an image: no disposition is accepted
    (``STATUS_CANNOT_DELETE``), as NTFS refuses one."""
    oplock: str | None = None
    """An opportunistic lock that another program holds on it, and that a disposition
    must break: ``held``, never acknowledged, so that the call waits until it is
    cancelled; ``late``, the call taking effect just as the cancellation reaches it;
    ``stuck``, a wait that no cancellation ends (until the test releases it)."""
    parent: Node | None = None
    """The directory that holds it."""
    name: str = ""
    """Its name there."""
    times: tuple[int, int, int, int] = field(default_factory=lambda: (made_now(),) * 4)
    """Its creation, last access, last write and change times (``FILETIME``; 0 is none),
    which ``FileBasicInfo`` reports: by default the moment it was made, as a file
    system that keeps times (NTFS) reports them for an object just made."""
    content: bytes = b""
    """A file's data, which ``ReadFile`` reads and ``GetFileInformationByHandle`` sizes."""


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
        attributes: bool = True,
    ) -> None:
        """A model holding one empty directory, the parent, known by the path ``/model``."""
        self.posix, self.id_info, self.id_both, self.full = posix, id_info, id_both, full
        self.dots, self.batch = dots, batch
        self.remote, self.streams, self.final, self.listed_ids = remote, streams, final, listed_ids
        self.attributes = attributes
        """Whether the volume answers FileFsAttributeInformation."""
        self.waits: dict[int, _thread.LockType] = {}
        """The calls waiting on an oplock, by the native identifier of their thread."""
        self.cancelled: set[int] = set()
        """The threads whose wait was cancelled."""
        self.release = threading.Event()
        """Set by a test to end the waits that no cancellation ends (``stuck``)."""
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
        self.windows_folder = "C:\\Windows"
        """What GetSystemWindowsDirectoryW answers."""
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

        SYNCHRONIZE and synchronous I/O on the handles that are listed or
        read, and on no other (finding PC3); a file read for its data only as
        a file (``read_at``, decision 14), sharing everything; the deletion's
        own sharing, without deletion (findings RA4), without writing either
        for a deletion bound to the file as it was judged (finding T1 of the
        review of 0.4.0), or none at all (the check's last look at a file on
        a classic volume); the same sharing on
        every folder held to be listed, which pins it;
        FILE_COMPLETE_IF_OPLOCKED on every open that shares no deletion
        (findings RS3 and PW2); every other open shares everything.
        """
        # FILE_LIST_DIRECTORY of a folder is FILE_READ_DATA of a file: the
        # same bit, which only a listing or a reading asks for.
        data = bool(access & _windows._FILE_LIST_DIRECTORY)
        synchronous = bool(access & _windows._SYNCHRONIZE)
        assert data == synchronous == bool(options & _windows._FILE_SYNCHRONOUS_IO_NONALERT)
        read = data and bool(options & _windows._FILE_NON_DIRECTORY_FILE)
        listed = data and not read
        if read:
            assert access == _windows._READING_ACCESS
        if listed:
            assert options & _windows._FILE_DIRECTORY_FILE
        if not share & _windows._FILE_SHARE_DELETE:
            assert options & _windows._FILE_COMPLETE_IF_OPLOCKED
        if access & _windows._DELETE:
            assert share in (_windows._SHARE_KEEP, _windows._SHARE_READ, _windows._SHARE_NONE)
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
        # The parent of the target is held, pinned, completing at once on an
        # oplock; a status by path only looks.
        assert (access, share, options) in (
            (
                _windows._DIRECTORY_ACCESS,
                _windows._SHARE_KEEP,
                _windows._LISTED | _windows._FILE_COMPLETE_IF_OPLOCKED,
            ),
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
        elif info_class == _windows._FILE_BASIC_INFO:
            data = struct.pack("<qqqqI4x", *node.times, node.attributes)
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
        """GetFileInformationByHandle: the 32-bit serial number, the size and the 64-bit index."""
        self.hook("query_classic", (handle,))
        node = self._node(handle)
        index = node.identity & LOW_64
        size = len(node.content)
        return struct.pack(
            "<I24xIIIIII",
            node.attributes,
            SERIAL & 0xFFFF_FFFF,
            size >> 32,
            size & 0xFFFF_FFFF,
            1,
            index >> 32,
            index & 0xFFFF_FFFF,
        )

    def read(self, handle: int, offset: int, size: int) -> bytes:
        """ReadFile from an offset, on a synchronous handle opened for the file's data.

        As a positioned read answers on Windows: fewer bytes where the file
        ends first, and ``ERROR_HANDLE_EOF`` from its end on.
        """
        self.hook("read", (handle, offset, size))
        node = self._node(handle)
        assert self.modes[handle][0] & _windows._FILE_READ_DATA, "read through a handle that may"
        if node.oplock is not None:
            # A reading breaks a write-caching oplock, and waits for it.
            self._wait(node)
        if offset >= len(node.content):
            raise _SystemError(ERROR_HANDLE_EOF, "Reached the end of the file.", 0xC000_0011)
        return node.content[offset : offset + size]

    def query_volume(self, handle: int, info_class: int, size: int) -> bytes:
        """NtQueryVolumeInformationFile: FileFsDeviceInformation, or FileFsAttributeInformation.

        The attributes are those of NTFS on Windows 11, with
        FILE_SUPPORTS_POSIX_UNLINK_RENAME where the volume knows POSIX deletion
        and is local (a redirector reports the server's attributes without it).
        """
        self.hook("query_volume", (handle, info_class, size))
        self._node(handle)
        if info_class == _windows._FILE_FS_ATTRIBUTE_INFORMATION:
            if not self.attributes:
                raise _SystemError(87, "The parameter is incorrect.", STATUS_INVALID_INFO_CLASS)
            flags = 0x03E7_2EFF if self.posix and not self.remote else 0x00C7_00FE
            name = "NTFS".encode("utf-16-le")
            return (struct.pack("<IiI", flags, 255, len(name)) + name).ljust(size, b"\0")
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
        """NtSetInformationFile, of the two native classes of a disposition.

        A deletion with POSIX semantics (the extended class, flags 3), or the
        classic deletion (the classic class's 1), and nothing else: the
        backend makes no other disposition (the check makes none at all, and
        the mark for deletion that it used to make, flags 1, and to clear,
        flags 0, would fail here); a file system without POSIX semantics
        (``posix`` off) knows no extended class at all. A deletion of an
        object with an oplock waits on it (see :meth:`_wait`), as NTFS waits
        for the break to be acknowledged.
        """
        self.hook("set_information", (handle, info_class, payload))
        node = self._node(handle)
        extended = info_class == _windows._FILE_DISPOSITION_INFORMATION_EX
        if extended and self.posix:
            # Delete with POSIX semantics, never ignoring the read-only
            # attribute (0x10).
            assert payload == struct.pack("<I", 3), payload
        elif info_class == _windows._FILE_DISPOSITION_INFORMATION:
            assert payload == b"\x01", payload
        else:
            raise _SystemError(87, "The parameter is incorrect.", STATUS_INVALID_INFO_CLASS)
        assert self.modes[handle][0] & _windows._DELETE, "deleted through a handle that may"
        if node.oplock is not None:
            self._wait(node)
        if node.orphan:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_FILE_DELETED)
        if node.attributes & READONLY or node.image:
            raise _SystemError(ERROR_ACCESS_DENIED, "Access is denied.", STATUS_CANNOT_DELETE)
        if node.children:
            raise _SystemError(
                ERROR_DIR_NOT_EMPTY, "The directory is not empty.", STATUS_DIRECTORY_NOT_EMPTY
            )
        if self.inert:
            return
        node.pending = True
        if payload == struct.pack("<I", 3):
            self.deleting.add(handle)

    def _wait(self, node: Node) -> None:
        """Wait, as a call that breaks the oplock of ``node`` waits, until it is cancelled.

        ``held``: until :meth:`cancel` cancels this thread's wait, when the
        call fails with ``STATUS_CANCELLED``. ``late``: the same, but the call
        takes effect as the cancellation reaches it (the deletion is pending,
        and the call still answers ``STATUS_CANCELLED``). ``stuck``: no
        cancellation ends the wait, only :attr:`release`, which a test sets
        once it has seen the call abandoned.
        """
        thread = threading.get_native_id()
        if node.oplock == "stuck":
            assert self.release.wait(30), "the test released the stuck call"
            return
        # A lock of _thread, taken here and given back by the cancellation:
        # the cancellation, made on the walk's thread, then runs no Python
        # code of threading there, as the system's own runs none (the tests
        # of interrupts try every instant of that code on the walk's thread).
        woken = _thread.allocate_lock()
        woken.acquire()
        self.waits[thread] = woken
        try:
            assert woken.acquire(True, 30), "the wait was cancelled"
        finally:
            del self.waits[thread]
        if node.oplock == "late":
            node.pending = True
        raise _SystemError(995, "The I/O operation has been aborted.", _windows._STATUS_CANCELLED)

    def windows_directory(self) -> str:
        """GetSystemWindowsDirectoryW."""
        self.hook("windows_directory", ())
        return self.windows_folder

    def cancel(self, thread: int) -> None:
        """CancelSynchronousIo: end the wait of ``thread`` on an oplock, if it waits on one."""
        self.hook("cancel", (thread,))
        woken = self.waits.get(thread)
        if woken is not None and woken.locked():
            # Given back only while taken (the walk's thread alone cancels):
            # the waiting thread takes it again as it wakes.
            self.cancelled.add(thread)
            woken.release()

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
    """The read-only attribute is never ignored: the deletion is refused, and the file stays.

    The refusal (``STATUS_CANNOT_DELETE``, which a loaded image gives too)
    is told apart by the attributes, and given in the words of the Rust
    crate (``READ_ONLY``, ``EACCES``).
    """
    backend = WindowsBackend(model)
    model.file(model.root, "b.temp", READONLY)
    with no_leaks(model):
        parent = opened(backend)
        with pytest.raises(RefusalError) as refused:
            backend.unlink_at(parent, "b.temp")
        assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, READ_ONLY)
        backend.close(parent)
    assert "b.temp" in (model.root.children or {})


def test_classic_deletion_where_posix_semantics_are_missing() -> None:
    """Without POSIX semantics, the classic disposition deletes once the last handle closes.

    The name is looked at once the deleting handle has closed: a file that
    another program still holds stays, marked for deletion, and is not
    counted (:class:`BeingDeletedError`, which the walk takes for an entry
    that has gone, and which nothing counts: finding RW-2 of the final
    review); one that nothing else holds has gone; one that the system kept,
    unmarked, is reported as kept. As the Rust crate's
    ``removals_are_judged_by_what_holds_the_name``.
    """
    model = Model(posix=False)
    backend = WindowsBackend(model)
    file = model.file(model.root, "a.temp")
    parent = opened(backend)
    # Another program (an indexer, an antivirus scanner) holds the file open.
    keeper = model.hold(file)
    with pytest.raises(BeingDeletedError) as lingering:
        backend.unlink_at(parent, "a.temp")
    assert (lingering.value.strerror, lingering.value.filename) == (BEING_DELETED, "a.temp")
    # Marked for deletion, still listed, and taken for gone by the backend.
    assert file.pending
    assert "a.temp" in backend.list(parent)
    with pytest.raises(FileNotFoundError):
        backend.stat_at(parent, "a.temp")
    model.close(keeper)
    assert backend.list(parent) == []
    # Nothing else holds it: gone when the deleting handle closes, and counted.
    model.file(model.root, "c.temp")
    backend.unlink_at(parent, "c.temp")
    assert backend.list(parent) == []
    # Accepted and ignored: the very file is still there, unmarked.
    model.file(model.root, "d.temp")
    model.inert = True
    with pytest.raises(OSError, match="accepted its deletion, and it is still there") as kept:
        backend.unlink_at(parent, "d.temp")
    model.inert = False
    assert (kept.value.errno, kept.value.filename) == (None, "d.temp")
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
        with pytest.raises(RefusalError) as read_only:
            backend.rmdir_at(parent, "locked")
        assert (read_only.value.errno, read_only.value.strerror) == (errno.EACCES, READ_ONLY)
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
    when its last handle closes, and meanwhile is gone to the backend, but
    not counted (:class:`BeingDeletedError`: finding RW-2 of the final
    review).
    """
    model = Model(posix=False)
    backend = WindowsBackend(model)
    folder = model.folder(model.root, "d")
    parent = opened(backend)
    held = model.hold(folder)
    with pytest.raises(BeingDeletedError):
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

    Each says why, in the words of the Rust crate: a :class:`RefusalError`
    for the denial, a :class:`HeldOpenError` for a sharing violation or a
    lock violation, a :class:`BeingDeletedError` for an entry that another
    program is deleting and still holds (finding TP2 of the final review:
    its folder could not go). One that has gone and a name that cannot be
    opened are no refusal that can be predicted.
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
        with pytest.raises(RefusalError) as refused:
            backend.check_deletable(parent, "b.temp")
        assert not isinstance(refused.value, HeldOpenError)
        assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, DENIED)
        with pytest.raises(BeingDeletedError) as pending:
            backend.check_deletable(parent, "c.temp")  # Being deleted by someone else.
        assert (pending.value.errno, pending.value.strerror) == (errno.ENOENT, BEING_DELETED)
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
    """An open that shares no deletion and meets another program's handle is tried again.

    Up to five more attempts, each after a pause of 20 milliseconds (about
    100 ms in all): it succeeds as soon as the holder steps aside, and the
    refusal stands once the attempts are spent. Every open that shares no
    deletion is retried so (the check's and the deletion's, a folder's pin,
    the check's last look sharing nothing), since every one of them
    completes at once on an opportunistic lock (finding PW2 of the final
    review). Any other failure, and every open that shares everything, comes
    back at once. The pauses are recorded, never slept. As the Rust crate's
    ``retrying``.
    """
    assert (_windows._HELD_OPEN_RETRIES, _windows._HELD_OPEN_PAUSE) == (5, 0.020)
    # The options of an open that completes at once on an oplock: every open
    # that shares no deletion, and the reading of a companion's content.
    for share in (
        _windows._LISTED | _windows._FILE_COMPLETE_IF_OPLOCKED,
        _windows._PROBED,
        _windows._READ,
    ):
        for code in (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION):
            attempts: list[int] = []
            pauses: list[float] = []

            def steps_aside(code: int = code, attempts: list[int] = attempts) -> Handle:
                """Fail twice, as a holder that closes its handle on the break, then open."""
                attempts.append(1)
                if len(attempts) < 3:
                    raise _SystemError(code, "held")
                return Handle(4)

            assert _windows._retrying(share, steps_aside, pauses.append) == 4
            assert pauses == [0.020, 0.020], (share, code)
    attempts = []
    pauses = []

    def keeps(code: int = ERROR_SHARING_VIOLATION) -> Handle:
        """Fail every time, as a holder that keeps its handle."""
        attempts.append(1)
        raise _SystemError(code, "held")

    with pytest.raises(_SystemError) as kept:
        _windows._retrying(_windows._PROBED, keeps, pauses.append)
    assert kept.value.code == ERROR_SHARING_VIOLATION
    assert len(attempts) == 6
    assert sum(pauses) == pytest.approx(0.1)
    for share, code in [
        (_windows._PROBED, ERROR_ACCESS_DENIED),
        (0, ERROR_SHARING_VIOLATION),
        (0, ERROR_LOCK_VIOLATION),
    ]:
        attempts = []

        def once(code: int = code, attempts: list[int] = attempts) -> Handle:
            """Fail once, with a failure that is not retried."""
            attempts.append(1)
            raise _SystemError(code, "refused")

        with pytest.raises(_SystemError):
            _windows._retrying(share, once, lambda _seconds: pytest.fail("no pause"))
        assert attempts == [1], (share, code)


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
    # The check asks nothing of what the server opened for a listed name when
    # it is not what the listing identified (it neither marks it nor refuses
    # it): the removal refuses it when it gets there.
    with no_leaks(model):
        parent = opened(backend)
        assert backend.list(parent) == ["late.temp"]
        model.file(model.root, "late.temp")
        seen = dispositions(model)
        backend.check_deletable(parent, "late.temp")
        assert seen == []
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
HANDLING = frozenset({"_remove_empty.py", "_clean_dir.py", "_windows.py", "_backend.py"})
#: The files of the modules of the standard library whose Python code a thread
#: runs when it waits through their locks (``threading``: ``Event``,
#: ``Condition``, ``Thread.start``; ``queue``: its Python queues): finding
#: PY-W1 of the focused review of 1st December 2026 lay in them (one interrupt
#: inside ``Condition.__enter__`` deadlocked the walk and the waiter), where
#: the sweep, which tried the package's own instants alone, could not see it.
#: Every instant of theirs that the walk's thread reaches is tried too.
LOCKING = frozenset(module.__file__ for module in (threading, queue) if module.__file__ is not None)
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
        "cancel",
        "close",
    )
)
#: How long a run of a sweep may take, in seconds, before it is taken for a
#: deadlock (an undisturbed run takes a few milliseconds).
WATCHDOG = 60.0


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

    Every instant in the code that handles handles; the entry of any
    function of the package it calls (the naming of entries, say), which
    stands for every instant inside it: such code holds no handle, so an
    interrupt anywhere in it reaches its caller as one at its entry does;
    and every instant in the Python code of ``threading`` and ``queue`` (the
    entry of each function, the return of each builtin it calls), whatever
    calls it, where a lock left held would deadlock (finding PY-W1). The
    profile function sees the thread that set it alone: the walk's.
    """
    code = frame.f_code
    if code.co_filename in LOCKING:
        return event in ("call", "c_return")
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


def watched(profiler: Interrupter, run: Callable[[], object]) -> None:
    """Run ``run`` under ``profiler`` on a thread of its own, failing on a deadlock.

    The thread is the walk's thread, which the profile function sees (the
    waiter's is not); a run that has not ended within :data:`WATCHDOG` is a
    deadlock, and fails the test, naming the instant, rather than hanging
    the whole suite (finding PY-W6). Whatever else the run raised is raised
    here.
    """
    raised: list[BaseException] = []

    def walk() -> None:
        """The run, whatever it raises kept for the test's thread."""
        try:
            profiled(profiler, run)
        except BaseException as error:  # noqa: BLE001 - raised again on the test's thread
            raised.append(error)

    thread = threading.Thread(target=walk, daemon=True)
    thread.start()
    thread.join(WATCHDOG)
    assert not thread.is_alive(), f"the run interrupted at instant {profiler.at} never ended"
    if raised:
        raise raised[0]


#: The tree of the interrupt sweeps: every kind of entry the walk treats apart,
#: and a file held by an opportunistic lock, whose deletion waits until it is
#: cancelled and takes effect as the cancellation reaches it (a call that
#: waits, finding PY-W6: without one, no interrupt ever reached the walk while
#: it waited, nor cancelled, nor settled a call).
SWEPT = [*EVERY_KIND, "z.temp"]
#: Limits for the sweeps: a call is cancelled at its first slice, every
#: millisecond, and never abandoned in a run.
SWEEP = _windows._Limits(wait=0.001, pause=0.001, give_up=30.0)


def swept(model: Model) -> str:
    """Build :data:`SWEPT` in ``model``, the oplock on ``z.temp`` included; the target."""
    top = build(model, SWEPT)
    (top.children or {})["z.temp"].oplock = "late"
    return target(model)


def test_no_interrupt_leaves_a_handle_open() -> None:
    """An interrupt at any instant of a removal leaves no handle open (PC4), and none closed twice.

    The removal of a tree of every kind of entry, one of which waits on an
    oplock until it is cancelled, is run once to count the instants at which
    CPython could deliver a KeyboardInterrupt (the package's own, and those
    of ``threading`` and ``queue`` that the walk's thread reaches: finding
    PY-W1), then once for each instant, with the interrupt raised there, on
    a thread of its own under a watchdog (a deadlock fails the test). A
    handle left open shows in the model; a handle closed twice fails the
    second close (the model knows the handle no more), which would surface
    as another error than the interrupt. A handle that the walk hands to the
    waiter's thread (see ``_Held``) is closed by that thread once its call
    is over, which the check waits for.
    """
    model = Model()
    path = swept(model)
    counter = Interrupter(None, model_instants)
    watched(counter, lambda: _run(WindowsBackend(model, limits=SWEEP), path, True, remove=True))
    assert model.root.children == {}, "the counting run removed the tree"
    assert counter.seen > 1000
    for at in range(1, counter.seen + 1):
        fresh = Model()
        path = swept(fresh)
        before = dict(fresh.handles)
        with no_leaks(fresh):
            watched(
                Interrupter(at, model_instants),
                functools.partial(
                    _run, WindowsBackend(fresh, limits=SWEEP), path, True, remove=True
                ),
            )
            handed_back(fresh, before)


def cleaned(model: Model, path: str, *, remove: bool) -> Callable[[], object]:
    """The recursive cleaning (or its check) of ``path``, by the Windows engine over ``model``."""
    return functools.partial(
        _clean,
        WindowsBackend(model, limits=SWEEP),
        path,
        recursive=True,
        unsafe=False,
        remove=remove,
    )


def test_no_interrupt_leaves_a_handle_open_in_a_cleaning() -> None:
    """An interrupt at any instant of a cleaning leaves no handle open, and none closed twice.

    As the removal is swept (see
    :func:`test_no_interrupt_leaves_a_handle_open`): the cleaning of the
    tree of every kind of entry, the oplocked file among them, is run once to
    count the instants at which CPython could deliver an interrupt (in the
    cleaning's own code too), then once for each instant, with the interrupt
    raised there, under a watchdog; after each, the model holds no handle
    but those it held before (a handle handed to the waiter's thread once
    its call is over).
    """
    model = Model()
    path = swept(model)
    counter = Interrupter(None, model_instants)
    watched(counter, cleaned(model, path, remove=True))
    top = (model.root.children or {})["t"]
    assert "z.temp" not in (top.children or {}), "the counting run cleaned the tree"
    assert counter.seen > 500
    for at in range(1, counter.seen + 1):
        fresh = Model()
        path = swept(fresh)
        before = dict(fresh.handles)
        with no_leaks(fresh):
            watched(Interrupter(at, model_instants), cleaned(fresh, path, remove=True))
            handed_back(fresh, before)


def test_no_interrupt_makes_a_dry_cleaning_change_anything() -> None:
    """An interrupt at any instant of a cleaning's check leaves the tree as it was, and no handle.

    As the removal's dry run is swept (see
    :func:`test_no_interrupt_makes_a_dry_run_change_anything`): after each
    interrupted check the tree holds every entry, none marked for deletion,
    no handle is left open, and no disposition was asked for.
    """
    model = Model()
    path = swept(model)
    counter = Interrupter(None, model_instants)
    watched(counter, cleaned(model, path, remove=False))
    assert counter.seen > 100
    for at in range(1, counter.seen + 1):
        fresh = Model()
        path = swept(fresh)
        nodes = every_node(fresh.root)
        asked = recording(fresh)
        with no_leaks(fresh):
            watched(Interrupter(at, model_instants), cleaned(fresh, path, remove=False))
        assert every_node(fresh.root) == nodes, f"an entry went at instant {at}"
        assert not any(node.pending for node in nodes), f"an entry was marked at instant {at}"
        assert "set_information" not in asked, f"a disposition at instant {at}"


def handed_back(model: Model, before: dict[int, Node]) -> None:
    """Wait until ``model`` holds no handle but those of ``before``, for five seconds at most.

    A handle that the walk handed to the waiter's thread (see ``_Held``) is
    closed by that thread as soon as its call is over, which here is at once
    (the model's calls answer, or are cancelled): this waits for that, so
    that :func:`no_leaks` judges what is really left.
    """
    deadline = time.perf_counter() + 5
    while model.handles != before and time.perf_counter() < deadline:
        time.sleep(0.001)


def test_no_interrupt_makes_a_dry_run_change_anything() -> None:
    """An interrupt at any instant of a dry run leaves the tree as it was, and no handle open.

    Finding PY-W6 of the focused review of 1st December 2026: the owner's
    rule, that a dry run never deletes, was asserted under no sweep. Here
    the dry run of the tree of the sweeps (the oplocked file included) is
    interrupted at every instant in turn, as above, and after each the tree
    holds every entry, none marked for deletion, no handle is left open, and
    no disposition at all was asked for (the check makes none).
    """
    model = Model()
    path = swept(model)
    counter = Interrupter(None, model_instants)
    watched(counter, lambda: _run(WindowsBackend(model, limits=SWEEP), path, True, remove=False))
    assert counter.seen > 100
    for at in range(1, counter.seen + 1):
        fresh = Model()
        path = swept(fresh)
        nodes = every_node(fresh.root)
        asked = recording(fresh)
        with no_leaks(fresh):
            watched(
                Interrupter(at, model_instants),
                functools.partial(
                    _run, WindowsBackend(fresh, limits=SWEEP), path, True, remove=False
                ),
            )
        assert every_node(fresh.root) == nodes, f"an entry went at instant {at}"
        assert not any(node.pending for node in nodes), f"an entry was marked at instant {at}"
        assert "set_information" not in asked, f"a disposition at instant {at}"


def every_node(node: Node) -> list[Node]:
    """``node`` and every node below it, depth first."""
    found = [node]
    for child in (node.children or {}).values():
        found.extend(every_node(child))
    return found


def lock_is_free(lock: Any) -> bool:
    """Whether another thread can take ``lock`` at once (that is, nobody holds it)."""
    taken: list[bool] = []

    def take() -> None:
        """Take the lock if it is free, and give it back."""
        got = lock.acquire(timeout=1)
        if got:
            lock.release()
        taken.append(got)

    thread = threading.Thread(target=take)
    thread.start()
    thread.join()
    return taken == [True]


def test_locks_are_given_back_whatever_interrupts() -> None:
    """A lock is given back whether the action under it, or the taking of it, is interrupted.

    A ``with`` statement can leave its lock held: in every version of Python
    where the lock's ``__enter__`` or ``__exit__`` is Python code
    (``threading.Condition``, and so ``threading.Event``; finding PY-W1 of
    the focused review of 1st December 2026), and from Python 3.14 for a lock
    of ``_thread`` too, whose ``__enter__`` the statement then calls as an
    ordinary call, at whose return an interrupt can land (the interrupt test
    above hung on it). ``_holding`` takes the lock inside the ``try`` that
    gives it back, and a lock interrupted before it was taken is not given
    back.
    """
    lock = _thread.RLock()

    def interrupted() -> None:
        """An action that a KeyboardInterrupt ends."""
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        _windows._holding(lock, interrupted)
    assert lock_is_free(lock)
    assert _windows._holding(lock, lambda: 7) == 7
    assert lock_is_free(lock)

    class Unready:
        """A lock whose taking is interrupted before it is taken."""

        def acquire(self) -> bool:
            """Interrupted before the lock is taken."""
            raise KeyboardInterrupt

        def release(self) -> None:
            """Not held, so there is nothing to give back."""
            raise RuntimeError("cannot release un-acquired lock")

    with pytest.raises(KeyboardInterrupt):
        _windows._holding(Unready(), lambda: None)


def test_the_walk_waits_through_no_python_code_of_threading_or_queue() -> None:
    """While the walk waits for a call, cancels it and settles it, it runs no Python code of either.

    Finding PY-W1 of the focused review of 1st December 2026: the walk's
    thread waited through ``threading.Event``, whose Python code one
    interrupt could leave holding its lock, deadlocking the walk and the
    waiter in every version from 3.11 to 3.14. Now it takes a lock of
    ``_thread`` with a timeout, and the locks it holds are ``_thread``'s
    own. Here every Python function that the walk's thread enters is
    recorded through a removal whose deletion waits on an oplock until it
    is cancelled, and none belongs to ``threading`` or ``queue`` (the waiter
    having been started before, which is no wait for a call). The waiter's
    thread, which runs ``threading``'s code as it is started, is not the
    walk's, and no interrupt reaches it.
    """
    model = Model()
    path = swept(model)
    backend = WindowsBackend(model, limits=SWEEP)
    # The waiter, started now (as at the first deletion of a process).
    warm = model.file(model.root, "warm.temp")
    parent = opened(backend)
    backend.unlink_at(parent, "warm.temp")
    backend.close(parent)
    assert warm.orphan
    entered: set[str] = set()

    def record(frame: FrameType, event: str, _argument: Any) -> None:
        """Record the file of every Python function entered."""
        if event == "call":
            entered.add(frame.f_code.co_filename)

    sys.setprofile(record)
    try:
        assert counts(_run(backend, path, True, remove=True)) == (3, 6)
    finally:
        sys.setprofile(None)
    assert model.cancelled, "the deletion of z.temp waited, and was cancelled"
    assert not entered & LOCKING, sorted(entered & LOCKING)


# --- Opportunistic locks and the waiter, against the model --------------------------------

#: Limits short enough for the tests: a call is waited for 20 milliseconds,
#: then cancelled every millisecond, and abandoned after two seconds of pauses
#: (long enough that a call that answers at once is never abandoned on a
#: loaded computer, where a thread may take tens of milliseconds to run it).
QUICK = _windows._Limits(wait=0.020, pause=0.001, give_up=2.0)
#: Limits long enough that only an interrupt ends the wait in a test.
PATIENT = _windows._Limits(wait=30.0, pause=0.010, give_up=30.0)
#: Limits under which a call is given up soon: waited for 10 milliseconds,
#: cancelled every millisecond, and abandoned after 300 milliseconds of pauses
#: (time enough for a thread that a cancellation has woken to answer, on a
#: loaded computer).
SOON = _windows._Limits(wait=0.010, pause=0.001, give_up=0.300)
#: The resolution of the clock that the tests read, in seconds: an interval
#: measured with ``time.perf_counter`` is exact to well within it, but a
#: lower bound is checked less this, so that no clock (Windows advances
#: ``time.monotonic`` in steps of about 15.6 milliseconds, which once read
#: 0.2 seconds as 0.187) can fail a test of correct code.
RESOLUTION = 0.016


def dispositions(model: Model) -> list[tuple[int, bytes]]:
    """Record the class and the payload of every disposition set on the model, in order.

    The hook runs on the waiter's thread; the list is only read once the
    calls have answered.
    """
    seen: list[tuple[int, bytes]] = []
    inner = model.hook

    def record(method: str, arguments: tuple[Any, ...]) -> None:
        """Record a disposition, then let the hook that was there decide."""
        if method == "set_information":
            seen.append((arguments[1], arguments[2]))
        inner(method, arguments)

    model.hook = record
    return seen


def test_the_limits_are_those_of_the_rust_crate() -> None:
    """Locally a tenth of a second, a cancellation every hundredth, abandoned after a second.

    On a remote volume (finding R2 of the focused review of 1st December
    2026: a slow server was taken for an oplock, or for a wait that could
    not be cancelled), five seconds, a cancellation every tenth, abandoned
    after ten seconds of pauses. A hundred cancellations either way, as in
    the Rust crate's ``limits_allow_a_server_its_round_trips``.
    """
    assert _windows._Limits(wait=0.100, pause=0.010, give_up=1.0) == _windows._LIMITS
    assert _windows._Limits(wait=5.0, pause=0.100, give_up=10.0) == _windows._REMOTE_LIMITS
    for limits in (_windows._LIMITS, _windows._REMOTE_LIMITS):
        assert round(limits.give_up / limits.pause) == 100
    assert _windows._SLICE == 0.010


def test_oplocks_never_stall_a_deletion() -> None:
    """A deletion that waits on another program's oplock is cancelled, refused and never counted.

    Findings RW-1 and PW1 of the final review: a reader of one junk file
    stalled the removal part-way. The disposition is made on the waiter's
    thread, cancelled after the limits, and judged by the system: not
    marked, it is refused in the words of the Rust crate (``WAITED``); one
    that took effect as the cancellation reached it is counted, since the
    system says it is marked. As the Rust crate's
    ``dispositions_cancelled_are_judged_by_the_system``.
    """
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    file = model.file(model.root, "a.temp")
    file.oplock = "held"
    with no_leaks(model):
        parent = opened(backend)
        started = time.perf_counter()
        with pytest.raises(RefusalError) as refused:
            backend.unlink_at(parent, "a.temp")
        assert time.perf_counter() - started < 5
        assert (refused.value.errno, refused.value.strerror, refused.value.filename) == (
            errno.EBUSY,
            WAITED,
            "a.temp",
        )
        assert model.cancelled, "the cancellation reached the call"
        assert "a.temp" in (model.root.children or {})
        assert not file.pending
        file.oplock = "late"
        backend.unlink_at(parent, "a.temp")
        assert "a.temp" not in (model.root.children or {})
        # A folder alike: refused, and never taken for one that is not empty.
        folder = model.folder(model.root, "d")
        folder.oplock = "held"
        with pytest.raises(RefusalError) as waited:
            backend.rmdir_at(parent, "d")
        assert waited.value.strerror == WAITED
        assert "d" in (model.root.children or {})
        backend.close(parent)


def test_remote_volumes_wait_longer_before_they_cancel() -> None:
    """On a remote volume the deletion is waited for within the remote limits, not the local ones.

    Finding R2 of the focused review of 1st December 2026: a server's
    round trip, which load can stretch to seconds, was cancelled at a tenth
    of a second, and taken for an oplock. Here the disposition answers after
    400 milliseconds: on a local volume, under limits that cancel at 20, it
    is cancelled; on a remote one, under remote limits that wait for 2
    seconds and give up after 5, it answers uncancelled, and the file goes.
    The margins (380 milliseconds for a cancellation to be made, 1.6 seconds
    for the answer to come) are those that a loaded virtual machine keeps:
    with an answer after 80 milliseconds, the cancellation was once made too
    late on the Windows guest under the full suite. The Rust crate's real-system
    test of the same (``dispositions_over_smb_wait_for_a_slow_server``) and
    the Windows test below stage it through ``\\\\localhost\\C$``.
    """
    for remote in (False, True):
        model = Model(remote=remote)
        backend = WindowsBackend(
            model,
            limits=QUICK,
            remote_limits=_windows._Limits(wait=2.0, pause=0.001, give_up=5.0),
        )
        model.file(model.root, "a.temp")
        cancels: list[int] = []

        def slow(method: str, arguments: tuple[Any, ...], cancels: list[int] = cancels) -> None:
            """Answer the disposition after 400 milliseconds; record the cancellations."""
            if method == "set_information":
                time.sleep(0.400)
            elif method == "cancel":
                cancels.append(arguments[0])

        with no_leaks(model):
            parent = opened(backend)
            assert parent.remote is remote
            model.hook = slow
            backend.unlink_at(parent, "a.temp")
            model.hook = lambda _method, _arguments: None
            backend.close(parent)
        assert "a.temp" not in (model.root.children or {})
        assert bool(cancels) is not remote, (remote, cancels)


def test_oplocks_that_no_cancellation_ends_are_abandoned() -> None:
    """A call that no cancellation ends is abandoned, and its handle handed to the waiter's thread.

    The deletion is refused as unanswered (it may yet take effect), its
    handle is handed to the thread, and the walk never closes it; the
    waiter is retired, and the next call starts another. Once the system
    answers, the thread closes the handle, and nothing leaks. As the Rust
    crate's ``waiters_answer_cancel_and_abandon``.
    """
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    stuck = model.file(model.root, "a.temp")
    stuck.oplock = "stuck"
    model.file(model.root, "b.temp")
    parent = opened(backend)
    before = dict(model.handles)
    with pytest.raises(RefusalError) as unanswered:
        backend.unlink_at(parent, "a.temp")
    assert (unanswered.value.errno, unanswered.value.strerror) == (errno.ETIMEDOUT, UNANSWERED)
    assert not _windows._WAITERS, "the waiter that abandoned a call is retired"
    # The deleting handle is still open: the thread holds it, waiting.
    assert len(model.handles) == len(before) + 1
    # Another deletion meanwhile gets a waiter of its own.
    backend.unlink_at(parent, "b.temp")
    assert "b.temp" not in (model.root.children or {})
    model.release.set()
    deadline = time.perf_counter() + 5
    while len(model.handles) > len(before) and time.perf_counter() < deadline:
        time.sleep(0.001)
    assert model.handles == before, "the thread closed the handle it was given"
    # It took effect once answered: the file goes with its last handle.
    assert "a.temp" not in (model.root.children or {})
    backend.close(parent)


def recording(model: Model) -> list[str]:
    """Record the name of every system call the model is asked to make, on any thread."""
    asked: list[str] = []
    inner = model.hook

    def record(method: str, arguments: tuple[Any, ...]) -> None:
        """Record the call, then let the hook that was there decide."""
        asked.append(method)
        inner(method, arguments)

    model.hook = record
    return asked


#: The system calls that change nothing: opens, queries, listings (queries of
#: a directory class) and closes. The check makes no other (the owner's
#: decision of 1st December 2026).
CHANGING_NOTHING = frozenset(
    {
        "open_at",
        "open_path",
        "query",
        "query_classic",
        "query_volume",
        "file_type",
        "final_path",
        "close",
    }
)


def test_the_check_makes_no_disposition_and_no_write() -> None:
    """Every system call that the check makes is an open, a query, a listing or a close.

    The owner's decision of 1st December 2026: the check, and so a dry run,
    changes nothing at all (before, it marked each entry for deletion and
    cleared the mark, which a lost network session, an abandoned mark or
    Ctrl+C could turn into a deletion; findings R1 to R3 of the focused
    review). Every call that the model is asked to make, on any thread, is
    recorded: through a whole dry run of every kind of entry, a file whose
    deletion would wait on an oplock and a file that a running program has
    loaded among them (the check sees neither), on a volume with POSIX
    deletion and on a classic one (where the check adds an open that shares
    nothing); and through the check of a read-only file, of one that
    another program holds and of one that another program is deleting,
    each also in a dry run that it stops. None is a disposition, nor a
    cancellation, and every entry stays as it was, unmarked. A removal, on
    the other hand, shows its dispositions, which proves that the record
    would see one. As the Rust crate's ``the_check_changes_nothing`` and
    ``dry_runs_change_nothing``.
    """
    for posix in (True, False):
        model = Model(posix=posix)
        backend = WindowsBackend(model, limits=QUICK, pause=lambda _seconds: None)
        top = build(model, EVERY_KIND)
        model.file(top, "locked.temp").oplock = "held"
        model.file(top, "image.temp").image = True
        asked = recording(model)
        assert counts(_run(backend, target(model), True, remove=False)) == (3, 7)
        model.file(top, "read-only.temp", READONLY)
        held = model.file(top, "held.temp")
        deleted = model.file(top, "deleted.temp")
        deleted.pending = True
        nodes = every_node(model.root)
        holder = model.hold(held, 0x0000_0001, 0x0000_0003)
        with no_leaks(model):
            parent = opened(backend)
            directory = backend.open_dir_at(parent, "t")
            assert directory.classic is not posix
            with pytest.raises(HeldOpenError):
                backend.check_deletable(directory, "held.temp")
            with pytest.raises(BeingDeletedError):
                backend.check_deletable(directory, "deleted.temp")
            for name in sorted(top.children or {}):
                if name not in ("held.temp", "deleted.temp"):
                    backend.check_deletable(directory, name)
            backend.close(directory)
            backend.close(parent)
        for refused in ("deleted.temp", "held.temp", "read-only.temp"):
            with pytest.raises(JunkCleanerIOError):
                _run(backend, target(model), True, remove=False)
            if refused == "deleted.temp":
                deleted.pending = False
            elif refused == "held.temp":
                model.close(holder)
        assert asked, "the record saw the calls"
        assert set(asked) <= CHANGING_NOTHING, sorted(set(asked) - CHANGING_NOTHING)
        assert every_node(model.root) == nodes
        assert not any(node.pending for node in nodes)
    model = Model()
    build(model, EVERY_KIND)
    asked = recording(model)
    assert counts(_run(WindowsBackend(model), target(model), True, remove=True)) == (3, 5)
    assert "set_information" in asked


def test_loaded_images_stop_the_removal() -> None:
    """A loaded image is met by the removal, which says so and stops part-way: junk alone goes.

    Finding RW-3 of the final review, as the owner's decision of 1st
    December 2026 leaves it: the check cannot foresee a file that a running
    program has loaded (it asks the system to delete nothing), so the dry
    run reports the tree as removable and changes nothing; the removal's
    disposition is refused (``STATUS_CANNOT_DELETE``, the file not
    read-only), and the removal stops there, in the words of the Rust crate
    (``LOADED``, ``ETXTBSY``), having removed only the junk before it. The
    same status on a read-only file (made so between the phases) is
    ``READ_ONLY``; attributes that cannot then be read are reported as such.
    As the Rust crate's ``dispositions_refused_by_loaded_images_say_so``.
    """
    for posix in (True, False):
        model = Model(posix=posix)
        top = build(model, ["a.temp", "x.temp"])
        image = (top.children or {})["x.temp"]
        image.image = True
        backend = WindowsBackend(model, limits=QUICK)
        asked = recording(model)
        assert counts(_run(backend, target(model), False, remove=False)) == (1, 2)
        assert "set_information" not in asked
        with no_leaks(model), pytest.raises(IncompleteRemovalError) as stopped:
            _run(backend, target(model), False, remove=True)
        assert counts(stopped.value.removed) == (0, 1)
        cause = stopped.value.__cause__
        assert isinstance(cause, JunkCleanerIOError), cause
        assert (cause.errno, cause.strerror) == (errno.ETXTBSY, LOADED)
        assert sorted(top.children or {}) == ["x.temp"], "only the junk before it went"
        assert not image.pending
    # A read-only file, made so between the phases; attributes unreadable.
    model = Model()
    file = model.file(model.root, "a.temp")
    backend = WindowsBackend(model, limits=QUICK)
    with no_leaks(model):
        parent = opened(backend)
        file.attributes |= READONLY
        with pytest.raises(RefusalError) as refused:
            backend.unlink_at(parent, "a.temp")
        assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, READ_ONLY)
        file.attributes &= ~READONLY
        file.image = True
        model.hook = failing(
            "query", ERROR_ACCESS_DENIED, STATUS_ACCESS_DENIED, nth=2, info_class=9
        )
        with pytest.raises(PermissionError):
            backend.unlink_at(parent, "a.temp")
        model.hook = lambda _method, _arguments: None
        backend.close(parent)
    assert "a.temp" in (model.root.children or {})


def test_the_check_foresees_files_that_would_linger_on_classic_volumes() -> None:
    """On a classic volume, a file that another program holds open is refused beforehand.

    Finding RW-2 of the final review: there the deletion of such a file
    leaves it, marked, until that program closes it, and its folder with
    it. The check's last open shares nothing: a program that holds the file
    for its data or its deletion makes it fail (``LINGERING``); one that
    holds it for its attributes alone takes no part in sharing, and is no
    refusal. A folder is not looked at so, and neither is a file on a
    volume that knows POSIX semantics. As the Rust crate's
    ``lingering_files_are_foreseen``.
    """
    for posix, remote, attributes in [
        (False, False, True),
        (True, True, True),
        (True, False, False),
    ]:
        model = Model(posix=posix, remote=remote, attributes=attributes)
        backend = WindowsBackend(model, limits=QUICK, pause=lambda _seconds: None)
        file = model.file(model.root, "a.temp")
        model.folder(model.root, "d")
        with no_leaks(model):
            parent = opened(backend)
            assert parent.classic
            reader = model.hold(file, 0x0000_0001, 0x0000_0007)
            with pytest.raises(RefusalError) as refused:
                backend.check_deletable(parent, "a.temp")
            assert (refused.value.errno, refused.value.strerror) == (errno.EBUSY, LINGERING)
            model.close(reader)
            looker = model.hold(file, _windows._FILE_READ_ATTRIBUTES, 0x0000_0007)
            backend.check_deletable(parent, "a.temp")
            model.close(looker)
            backend.check_deletable(parent, "d")
            backend.close(parent)
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    file = model.file(model.root, "a.temp")
    with no_leaks(model):
        parent = opened(backend)
        assert not parent.classic
        reader = model.hold(file, 0x0000_0001, 0x0000_0007)
        backend.check_deletable(parent, "a.temp")
        model.close(reader)
        backend.close(parent)


def test_classic_volumes_are_told_by_their_attributes() -> None:
    """A volume is classic if it is remote, does not answer, or lacks POSIX semantics."""
    posix = struct.pack("<IiI", 0x0000_0400, 255, 0)
    classic = struct.pack("<IiI", 0x0000_00FF, 255, 0)
    assert not _windows._classic(False, posix)
    assert _windows._classic(True, posix)
    assert _windows._classic(False, classic)
    assert _windows._classic(False, None)
    assert _windows._classic(False, b"\x00\x04")


def test_deletions_through_the_waiter_fall_back_where_the_class_is_unknown() -> None:
    """A volume that claims POSIX semantics, and knows no extended class, is deleted classically."""
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    model.file(model.root, "a.temp")
    with no_leaks(model):
        parent = opened(backend)
        assert not parent.classic
        seen = dispositions(model)
        inner = model.hook

        def unknown(method: str, arguments: tuple[Any, ...]) -> None:
            """Refuse the extended class, as a file system that does not know it."""
            inner(method, arguments)
            if method == "set_information" and arguments[1] == 64:
                raise _SystemError(87, "Injected.", STATUS_INVALID_INFO_CLASS)

        model.hook = unknown
        backend.unlink_at(parent, "a.temp")
        assert [info_class for info_class, _payload in seen] == [64, 13]
        assert "a.temp" not in (model.root.children or {})
        backend.close(parent)


def test_calls_that_raise_on_the_waiter_raise_in_the_walk() -> None:
    """Whatever the call raises on the waiter's thread is raised in the walk, the handle closed."""
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    model.file(model.root, "a.temp")

    def broken(method: str, _arguments: tuple[Any, ...]) -> None:
        """Fail the disposition with something that is no failure of the system."""
        if method == "set_information":
            message = "a bug"
            raise RuntimeError(message)

    with no_leaks(model):
        parent = opened(backend)
        model.hook = broken
        with pytest.raises(RuntimeError, match="a bug"):
            backend.unlink_at(parent, "a.temp")
        model.hook = lambda _method, _arguments: None
        backend.close(parent)


@pytest.fixture
def sigint_raises() -> Iterator[None]:
    """SIGINT raises KeyboardInterrupt for the test, whatever the process was started with.

    ``_thread.interrupt_main`` does nothing where SIGINT is ignored (a
    background job of a shell that is not interactive starts so), and a test
    that waits for its interrupt would then wait out its limits and fail
    (the second review of 0.4.0): Python's own handler is installed for the
    test, and the one before put back after it. Only the main thread can
    install a handler: elsewhere the test is skipped, saying why.
    """
    try:
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    except ValueError:
        pytest.skip("only the main thread can install the handler of SIGINT that the test needs")
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous if previous is not None else signal.SIG_DFL)


@pytest.mark.usefixtures("sigint_raises")
def test_interrupts_are_delivered_promptly_while_a_call_waits() -> None:
    """Ctrl+C reaches the walk within a hundredth of a second, the call settled first.

    Findings RW-1 and PW1 of the final review: the walk's thread was inside
    a foreign call that waited on an oplock, and Ctrl+C could not be
    delivered. Here the call waits on the waiter's thread, the limits never
    ending the wait; an interrupt sent to the walk's thread (as Ctrl+C
    sends one) is raised promptly, once the call has been cancelled and has
    answered, and no handle is left open.
    """
    model = Model()
    backend = WindowsBackend(model, limits=PATIENT)
    model.file(model.root, "a.temp").oplock = "held"
    with no_leaks(model):
        parent = opened(backend)
        timer = threading.Timer(0.2, _thread.interrupt_main)
        started = time.perf_counter()
        timer.start()
        try:
            with pytest.raises(KeyboardInterrupt):
                backend.unlink_at(parent, "a.temp")
        finally:
            timer.cancel()
        assert time.perf_counter() - started < 2
        assert model.cancelled
        backend.close(parent)


class Interrupting:
    """Limits whose first reading of ``wait`` raises KeyboardInterrupt, as Ctrl+C would there."""

    def __init__(self, limits: _windows._Limits) -> None:
        """Answer as ``limits`` do, after the one interrupt."""
        self.limits = limits
        self.raised = False
        self.pause = limits.pause
        self.give_up = limits.give_up

    @property
    def wait(self) -> float:
        """Raise KeyboardInterrupt the first time, then answer."""
        if not self.raised:
            self.raised = True
            raise KeyboardInterrupt
        return self.limits.wait


def answered_within(call: _windows._Call, seconds: float) -> bool:
    """Whether ``call`` is over within ``seconds``, as the walk waits for it."""
    return _windows._Waiter._within(call, seconds)


def test_waiters_settle_every_call_before_an_interrupt_goes_further() -> None:
    """An interrupt withdraws a call not taken yet, and sees one under way end, before it is raised.

    A call still in the queue is withdrawn, and the thread never makes it; a
    call under way is cancelled until it answers. A further interrupt
    during the settling (here, from the cancellation itself) is let pass,
    and the settling goes on. A call that answered in the very instant it
    was to be abandoned is not abandoned.
    """
    waiter = _windows._Waiter()
    gate = threading.Event()
    made: list[str] = []

    def first() -> _SystemError | None:
        """Hold the thread until the gate opens."""
        made.append("first")
        gate.wait(10)
        return None

    def second() -> _SystemError | None:
        """Record that the thread made the second call."""
        made.append("second")
        return None

    closed: list[int] = []
    busy = _windows._Call(first, _windows._Held(1, closed.append))
    waiter._calls.put(busy)
    while not made:
        time.sleep(0.001)
    queued = _windows._Call(second, _windows._Held(2, closed.append))
    with pytest.raises(KeyboardInterrupt):
        waiter.run(queued, Interrupting(QUICK), lambda _thread: None)  # type: ignore[arg-type]
    assert (queued.state, queued.over, queued.left) == ("withdrawn", True, False)
    gate.set()
    assert answered_within(busy, 5)
    # The withdrawn call is skipped; the thread goes on serving.
    third = _windows._Call(second, _windows._Held(3, closed.append))
    assert waiter.run(third, QUICK, lambda _thread: None)
    assert made == ["first", "second"]

    # A call under way, interrupted: cancelled until it answers, a second
    # interrupt (from the cancellation itself) let pass, and the settling
    # goes on.
    release = threading.Event()

    def waiting() -> _SystemError | None:
        """Wait until cancelled."""
        release.wait(10)
        return _SystemError(995, "Cancelled.", _windows._STATUS_CANCELLED)

    cancels = 0

    def cancel(_thread: int) -> None:
        """Interrupt the first time; end the call the second."""
        nonlocal cancels
        cancels += 1
        if cancels == 1:
            raise KeyboardInterrupt
        release.set()

    again = _windows._Call(waiting, _windows._Held(6, closed.append))
    waiter._calls.put(again)
    while again.state != "running":
        time.sleep(0.001)
    waiter._settle(again, QUICK, cancel)
    assert (again.state, again.over) == ("done", True)
    assert closed == []
    # Abandoned in the instant it answered: not left.
    waiter._abandon(again)
    assert (again.left, waiter.retired) == (False, False)
    # The finished lock of a call taken already (an interrupt came as the
    # taking returned) is never waited on again: the flag says it is over.
    assert answered_within(again, 0)


def test_waiters_never_count_the_time_inside_a_cancellation() -> None:
    """A cancellation that returns late (a server's) is not counted towards the give-up.

    Finding R2 of the focused review of 1st December 2026: over a network
    share ``CancelSynchronousIo`` returns only once the server has answered
    the call it cancels; a give-up counted from the first cancellation
    abandoned a call that answered a little after its cancellation had
    returned. Here the first cancellation takes twice the give-up, and the
    call answers 200 milliseconds after it has returned (it waits to be told
    so): at least one pause has then gone by without an answer, at which a
    give-up counted from the first cancellation abandoned the call; it is
    taken with its answer, 800 milliseconds of pauses before its give-up,
    a margin that a loaded virtual machine keeps. As the Rust crate's test
    of the same name.
    """
    limits = _windows._Limits(wait=0.010, pause=0.005, give_up=1.0)
    waiter = _windows._Waiter()
    returned = threading.Event()

    def answers_late() -> _SystemError | None:
        """Wait for the first cancellation to return, then answer a little after."""
        assert returned.wait(30), "the first cancellation returned"
        time.sleep(0.200)
        return _SystemError(995, "Cancelled.", _windows._STATUS_CANCELLED)

    cancels: list[float] = []

    def late(_thread: int) -> None:
        """The first cancellation returns after two seconds, as a slow server's."""
        cancels.append(time.perf_counter())
        if len(cancels) == 1:
            time.sleep(2.0)
            returned.set()

    call = _windows._Call(answers_late, _windows._Held(1, lambda _handle: None))
    started = time.perf_counter()
    assert waiter.run(call, limits, late)
    assert call.answer is not None
    assert time.perf_counter() - started >= 2.0 - RESOLUTION
    assert len(cancels) >= 2, "a pause went by after the cancellation"
    assert not waiter.retired


def test_waiters_that_cannot_start_fail_their_call() -> None:
    """A waiter whose thread does not start fails the call that needed it (``EAGAIN``).

    Its thread is started by a thread of ``_thread``'s own, so that the
    walk's thread waits on no ``Event`` (finding PY-W1); should that start
    fail, the walk's wait for the thread to run ends after the time it is
    given.
    """

    class Unstarted(threading.Thread):
        """A thread that never runs."""

        def start(self) -> None:
            """Start nothing, as a system that could start no further thread would leave it."""

    original = threading.Thread
    threading.Thread = Unstarted  # type: ignore[misc]
    try:
        with pytest.raises(OSError, match="did not start") as failed:
            _windows._Waiter(starting=0.05)
    finally:
        threading.Thread = original  # type: ignore[misc]
    assert failed.value.errno == errno.EAGAIN


def test_calls_left_before_they_were_taken_are_never_made() -> None:
    """A call that the walk leaves while it waits in the queue is never made, and its handle closed.

    The thread stays busy with an earlier call; the walk leaves the next one
    (abandoned, or taken away by an interrupt that the settling could not
    keep) before the thread has taken it, and hands its handle over. The
    thread skips the call (a disposition after the walk has gone is never
    made), closes the handle, and, retired, ends.
    """
    waiter = _windows._Waiter()
    gate = threading.Event()
    made: list[str] = []
    closed: list[int] = []

    def busy() -> _SystemError | None:
        """Hold the thread until the test lets it go."""
        made.append("busy")
        assert gate.wait(10), "the test let the thread go"
        return None

    def queued() -> _SystemError | None:
        """Record that the thread made it."""
        made.append("queued")
        return None

    first = _windows._Call(busy, _windows._Held(1, closed.append))
    waiter._calls.put(first)
    while not made:
        time.sleep(0.001)
    held = _windows._Held(2, closed.append)
    second = _windows._Call(queued, held)
    waiter._calls.put(second)
    waiter._abandon(second)
    assert (second.left, waiter.retired) == (True, True)
    waiter._calls.put(held)
    gate.set()
    deadline = time.perf_counter() + 10
    while not closed and time.perf_counter() < deadline:
        time.sleep(0.001)
    assert made == ["busy"], "the call left before it was taken was never made"
    assert (second.state, second.over) == ("withdrawn", True)
    assert closed == [2], "the thread closed the handle it was given, and only that"


@pytest.mark.usefixtures("sigint_raises")
def test_handles_are_never_closed_under_a_call_after_a_second_interrupt() -> None:
    """After a second interrupt ends the settling, the handle goes to the waiter's thread.

    Finding PY-W2 of the focused review of 1st December 2026: a first
    interrupt as the call was queued, and a second at the entry of the
    settling, left the call running while the walk closed its handle; the
    shared waiter then served the next check behind the stale call, whose
    cancellations reached it, and that check's handle leaked. Now the walk
    leaves the call, retires the waiter, and hands the handle to its
    thread, which closes it once the call is over: the handle is closed
    after the call has answered, never before, and the next deletion, in
    the same interpreter, gets a waiter of its own, is never cancelled by
    the stale call, and leaves no handle open.
    """
    model = Model()
    backend = WindowsBackend(model, limits=PATIENT)
    model.file(model.root, "a.temp").oplock = "held"
    model.file(model.root, "b.temp")
    events: list[str] = []

    def watch(method: str, arguments: tuple[Any, ...]) -> None:
        """Record the deletion of a.temp, its answer, and the close of its handle."""
        node = model.handles.get(arguments[0]) if arguments else None
        if node is not None and node.name == "a.temp":
            if method == "set_information":
                events.append("disposition")
            elif method == "close":
                events.append(f"closed after {len(model.cancelled)} cancellations")

    original = _windows._Waiter._settle
    interrupts = iter([True])

    def settle(self: Any, call: Any, limits: Any, cancel: Any) -> None:
        """The second interrupt, at the very entry of the settling, once only."""
        if next(interrupts, False):
            raise KeyboardInterrupt
        original(self, call, limits, cancel)

    parent = opened(backend)
    before = dict(model.handles)
    model.hook = watch
    timer = threading.Timer(0.1, _thread.interrupt_main)
    _windows._Waiter._settle = settle  # type: ignore[method-assign]
    timer.start()
    try:
        with pytest.raises(KeyboardInterrupt):
            backend.unlink_at(parent, "a.temp")
    finally:
        timer.cancel()
        _windows._Waiter._settle = original  # type: ignore[method-assign]
    # The call still waits: its handle is open, the thread's to close.
    assert events == ["disposition"]
    assert len(model.handles) == len(before) + 1
    assert not _windows._WAITERS, "the waiter with the stale call is retired"
    # The next deletion has a waiter of its own; nothing cancels the stale call.
    backend.unlink_at(parent, "b.temp")
    assert "b.temp" not in (model.root.children or {})
    assert not model.cancelled
    # The stale call answers (ended by its oplock's holder, as one letting
    # go would end it); only then is its handle closed.
    for woken in list(model.waits.values()):
        woken.release()
    deadline = time.perf_counter() + 10
    while len(model.handles) > len(before) and time.perf_counter() < deadline:
        time.sleep(0.001)
    assert model.handles == before
    assert events == ["disposition", "closed after 0 cancellations"]
    model.hook = lambda _method, _arguments: None
    backend.close(parent)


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

    def read(self, handle: int, offset: int, size: int) -> bytes:
        """ReadFile."""
        self.hook("read", (handle, offset, size))
        return self.inner.read(handle, offset, size)  # type: ignore[no-any-return]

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

    def cancel(self, thread: int) -> None:
        """CancelSynchronousIo, on the thread of that native identifier."""
        self.hook("cancel", (thread,))
        self.inner.cancel(thread)

    def windows_directory(self) -> str:
        """GetSystemWindowsDirectoryW."""
        self.hook("windows_directory", ())
        return self.inner.windows_directory()  # type: ignore[no-any-return]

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
            with pytest.raises(RefusalError) as refused:
                handles.unlink_at(directory, "b.temp")
            # Told apart from a loaded image, which the system refuses with
            # the same status, by the attribute: in the Rust crate's words.
            assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, READ_ONLY)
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
        with pytest.raises(RefusalError) as refused:
            backend.rmdir_at(directory, "locked")
        assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, READ_ONLY)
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
                with pytest.raises(RefusalError) as refused:
                    backend.check_deletable(directory, "b.temp")
                assert not isinstance(refused.value, HeldOpenError)
                assert (refused.value.errno, refused.value.strerror) == (errno.EACCES, DENIED)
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
    examined, listed and deleted like any other: the tree goes, as it goes
    in the Rust crate, which opens them relative to handles too (finding
    TP12 of the final review: this said that the Rust crate, through
    cap-std, refused them, which it no longer does).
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
        """At the deletion's disposition, try what another program could.

        The deletion's own (POSIX semantics), not the check's mark and its
        clearing, which come first, through the check's own handle.
        """
        deletion = (_windows._FILE_DISPOSITION_INFORMATION_EX, struct.pack("<I", 3))
        if method != "set_information" or arguments[1:] != deletion or attempts:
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
                    backend._dispose(
                        _windows._Held(handle, system.close),
                        name,
                        classic=False,
                        remote=False,
                        abandoned=[0],
                    )
            finally:
                system.close(handle)
    finally:
        system.close(parent)


@windows_only
def test_entries_deleted_by_others_are_skipped(tmp_path: Path) -> None:
    """An entry another program deletes just before the removal opens it is skipped, never counted.

    The deletion is staged before the backend's open, which finds nothing:
    a case of its own, not that of finding PC1 (a deletion between the
    backend's open and its disposition, which the backend's sharing now
    forbids, and which ``test_deleted_objects_report_that_they_have_gone``
    and the model's ``test_entries_deleted_by_others_are_gone`` stage;
    finding TP8 of the final review: this test was labelled PC1, and
    passed against the engine before that fix).
    """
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
    # The retry's pauses, all of them: the refusal takes at least that long.
    # Measured with perf_counter (the high-resolution counter of Windows), not
    # monotonic, which Windows advances in steps of about 15.6 milliseconds:
    # the pipeline's runner once read the five pauses of 20 milliseconds as
    # 0.094 seconds. A twentieth is allowed for the two clocks' drift.
    least = _windows._HELD_OPEN_RETRIES * _windows._HELD_OPEN_PAUSE * 0.95
    with open(root / "m.temp", "rb"):
        for run in (check_removable, remove_empty_dir):
            started = time.perf_counter()
            with pytest.raises(JunkCleanerIOError) as caught:
                run(root)
            waited = time.perf_counter() - started
            assert (caught.value.strerror, caught.value.filename) == (
                HELD_OPEN,
                str(root / "m.temp"),
            )
            assert waited >= least, f"refused after {waited:.3f} s, without the retry"
    assert sorted(os.listdir(root)) == ["a.temp", "m.temp", "z.temp"]
    assert counts(remove_empty_dir(root)) == (1, 3)


@windows_only
def test_folders_are_pinned_while_they_are_walked(tmp_path: Path) -> None:
    """While the walk holds a folder, no other program can rename it: a sharing violation.

    Each level is tried at a moment when nothing below it is open, so that
    the answer (32, a sharing violation) could only be that of a pin: NTFS
    refuses the rename of any folder below which a handle is open with
    access denied (5), pinned or not (finding TP7 of the final review: the
    test accepted either at every level, and proved the pin of the deepest
    folder alone). The parent of the target is tried when only it is held
    (as the check asks about the target), the target when it has just been
    opened, ``a`` and ``a/b`` as the walk examines their first entries. The
    walk's own work is unaffected, and the tree goes whole. As the Rust
    crate's test of the same name.
    """
    root = tree(tmp_path, ["a/", "a/b/", "a/b/x.temp", "a/b/y.temp", "a/z.temp"])
    moments = [
        ("deletable", "t", tmp_path),
        ("list", "", root),
        ("stat_at", "b", root / "a"),
        ("stat_at", "x.temp", root / "a" / "b"),
    ]
    tried: list[tuple[Path, int | None]] = []

    def rename(op: str, name: str) -> OSError | None:
        """Try to rename the level of this moment, once."""
        for moment, wanted, level in moments:
            first = all(tried_level != level for tried_level, _code in tried)
            if op == moment and name == wanted and first:
                try:
                    level.rename(level.with_name(level.name + "-moved"))
                except OSError as error:
                    tried.append((level, getattr(error, "winerror", None)))
                else:
                    tried.append((level, None))
        return None

    assert counts(_run(Faulty(real_backend(), rename), root, True, remove=True)) == (3, 3)
    assert tried == [(level, 32) for _moment, _name, level in moments]
    assert not root.exists()


@windows_only
def test_folders_held_with_the_right_to_delete_cannot_be_pinned(tmp_path: Path) -> None:
    """A folder another program holds with the right to delete it is refused as in use.

    Whether or not that program shares its deletion (it shares everything
    here), the walk's pinning open meets its access, and the folder is
    refused in the words of the check's refusal of an entry so held
    (findings RW-7 and PW6 of the final review). The parent of the target is
    refused in either phase. A subfolder taken just as the check is about
    to enter it (after the check has asked about its deletion) is refused in
    the check, and nothing is removed; one taken between the phases, as the
    removal is about to enter it, is refused in the removal, after the junk
    beside it has gone (finding RW-6: the test claimed the second phase, and
    staged neither case there). As the Rust crate's test of the same name.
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
    for nth, removed in [(1, False), (2, True)]:
        root = tree(tmp_path / f"q{nth}", ["a.temp", "sub/", "sub/b.temp"])
        taken: list[bool] = []
        seen = 0
        with ExitStack() as holders:

            def take(
                op: str,
                name: str,
                nth: int = nth,
                root: Path = root,
                taken: list[bool] = taken,
                holders: ExitStack = holders,
            ) -> OSError | None:
                """Take sub with the right to delete it, as the walk is about to open it."""
                nonlocal seen
                if op == "open_dir_at" and name == "sub":
                    seen += 1
                    if seen == nth:
                        taken.append(True)
                        holders.enter_context(held_with_the_right_to_delete(root / "sub"))
                return None

            with pytest.raises(JunkCleanerError) as stopped:
                _run(Faulty(real_backend(), take), root, True, remove=True)
        refusal: BaseException | None = stopped.value
        if removed:
            assert isinstance(refusal, IncompleteRemovalError), nth
            assert counts(refusal.removed) == (0, 1), "the junk beside it went"
            refusal = refusal.__cause__
        assert isinstance(refusal, JunkCleanerIOError), nth
        assert (refusal.errno, refusal.strerror, refusal.filename) == (
            errno.EBUSY,
            HELD_OPEN,
            str(root / "sub"),
        )
        assert taken == [True], nth
        assert (root / "a.temp").exists() is not removed, nth
        assert (root / "sub" / "b.temp").exists(), nth


@windows_only
def test_current_folders_are_predicted(tmp_path: Path) -> None:
    """A folder that is the current folder of a console is a refusal predicted (PC2, RS2).

    Windows holds a process's current folder open without shared deletion;
    the removal of a tree holding one is refused before anything goes.
    """
    root = tree(tmp_path, ["a.temp", "sub/", "sub/b.temp"])
    # The console says where it is once it runs: its current folder is held
    # from then on (a process sets it as it starts, after CreateProcess has
    # returned, so a removal made at once could come first).
    console = subprocess.Popen(
        ["cmd", "/c", "cd & ping -n 30 127.0.0.1 >nul"],  # noqa: S607
        cwd=root / "sub",
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert console.stdout is not None
        assert console.stdout.readline().strip().lower() == str(root / "sub").lower()
        with pytest.raises(JunkCleanerIOError) as caught:
            remove_empty_dir(root, recursive=True)
    finally:
        console.kill()
        console.wait()
        if console.stdout is not None:
            console.stdout.close()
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
        # b.temp went; a.temp, marked and still held, is not counted (finding
        # RW-2 of the final review: it was counted as removed).
        assert counts(caught.value.removed) == (0, 1)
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

    Removals that fail at every stage (refused, failing in phase 1, stopping
    in phase 2, a subdirectory failing after it was opened) and one that
    succeeds are run twenty times over, through a binding whose every handle
    is tracked from its opening to its closing (see :class:`Tracking`): any
    leak would show, and nothing else that the process opens or closes
    meanwhile is counted (finding TP5 of the final review: the count of the
    whole process's handles moved on its own).
    """

    def denied() -> PermissionError:
        """A fresh refusal."""
        return PermissionError(errno.EACCES, "Permission denied")

    def rounds(count: int, base: Path) -> None:
        """Run every kind of removal ``count`` times under ``base``."""
        for index in range(count):
            root = tree(base / str(index), ["a.temp", "sub/", "sub/b.temp", "sub/deeper/"])
            (root / "sub" / "deeper" / "c.py").write_bytes(b"")
            backend = WindowsBackend(tracking.system)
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

    tracking = Tracking(fresh_system())
    rounds(20, tmp_path)
    assert tracking.opened > 20 * 6
    assert tracking.live == set()


class Tracking:
    """The handles that a binding of the real system has opened and not yet closed.

    Finding TP5 of the final review: the count of the process's handles
    moves on its own (the thread pool, the loader), so it can fail a test
    of correct code and hide a leak. Here ``NtOpenFile`` is wrapped, and
    every handle it writes is recorded; ``CloseHandle`` (under both of its
    names in the binding, ``_close_handle`` and ``close``) forgets the
    handle it closes. What is left is what the binding opened and nothing
    closed, whoever was to close it (the walk, the binding on an interrupt,
    the waiter's thread for a call it was given).
    """

    def __init__(self, system: Any) -> None:
        """Wrap the opening and the closing of handles of ``system`` (a fresh binding)."""
        self.system = system
        self.live: set[int] = set()
        """The handles opened and not yet closed."""
        self.opened = 0
        """How many handles were opened in all."""
        self._lock = threading.Lock()
        opener = system._nt_open_file
        closer = system._close_handle

        def nt_open_file(*arguments: Any) -> Any:
            """NtOpenFile, then the handle it wrote (at the address of its first argument)."""
            status = opener(*arguments)
            handle = ctypes.c_void_p.from_address(arguments[0]).value
            if int(status) >= 0 and handle:
                with self._lock:
                    self.live.add(handle)
                    self.opened += 1
            return status

        def close_handle(handle: Any) -> Any:
            """CloseHandle, then the handle forgotten (a thread's, never recorded, too)."""
            result = closer(handle)
            with self._lock:
                self.live.discard(int(handle))
            return result

        system._nt_open_file = nt_open_file
        system._close_handle = close_handle
        system.close = close_handle

    def leaked(self, within: Path) -> set[int]:
        """The handles still recorded that are open on an object within ``within``.

        The wrappers above are Python functions, so an interrupt that the
        interpreter delivers at random (``_thread.interrupt_main``) can land
        in their bookkeeping, between a close and its record, where the
        binding itself has no such instant: such a handle is recorded but
        closed, and its number either names nothing (``GetFileType`` answers
        ``FILE_TYPE_UNKNOWN``) or has been given to an object elsewhere.
        Neither is a leak of the removal; a handle still open on an object
        of the tree (or on one that has no path left, deleted under it) is.
        """
        prefix = os.path.normcase(os.path.realpath(within))
        found: set[int] = set()
        for handle in set(self.live):
            if self.system.file_type(handle) != 1:  # FILE_TYPE_DISK
                continue
            try:
                where = str(self.system.final_path(handle)).removeprefix("\\\\?\\")
            except OSError:
                found.add(handle)
                continue
            if os.path.normcase(where).startswith(prefix):
                found.add(handle)
        return found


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
    (whose buffer is freed), after every query, disposition and close.
    Every handle that NtOpenFile opens is tracked until it is closed (see
    :class:`Tracking`), and none may be left after a run.
    """
    tracking = Tracking(fresh_system())
    system = tracking.system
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
        profiled(Interrupter(at, system_call_returns), run)
        assert tracking.live == set(), f"a handle was left open by an interrupt at {at}"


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
@pytest.mark.usefixtures("sigint_raises")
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

    tracking = Tracking(fresh_system())
    backend = WindowsBackend(tracking.system)
    timing = build(-1)
    start = time.perf_counter()
    _run(backend, timing, True, remove=True)
    span = time.perf_counter() - start
    chooser = random.Random(20_261_201)  # noqa: S311 - instants, not secrets
    outcomes: list[str] = []
    leaks: list[tuple[int, set[int]]] = []
    for index in range(40):
        root = build(index)
        outcomes.append(
            interrupted(
                functools.partial(_run, backend, root, True, remove=True),
                chooser.uniform(0, span),
            )
        )
        leaked = tracking.leaked(tmp_path)
        if leaked:
            leaks.append((index, leaked))
        tracking.live.clear()
    assert leaks == []
    assert outcomes.count("interrupted") >= 20, outcomes


@windows_only
def test_relists_give_up_on_entries_that_linger(tmp_path: Path) -> None:
    """An entry someone else is deleting (classic) lingers; the walk gives up after its relists.

    Marked before the check, it is refused by the check, and nothing goes
    (finding TP2 of the final review; see
    ``test_entries_being_deleted_are_refused_beforehand``). Marked between
    the phases (as the removal reopens the target), it has gone as far as
    the removal is concerned, and is not counted; but its name stays, so
    the target refuses its own removal, the walk lists it again until it
    gives up, and the removal stops part-way. Once the holder closes its
    handle, the file has gone.
    """
    root = tree(tmp_path, ["a.temp"])
    system = real_system()

    def mark() -> None:
        """Mark a.temp for deletion (the classic disposition), as another program would."""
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

    with held(root, "a.temp"):
        attempts = 0
        opened = 0

        def between(op: str, name: str) -> OSError | None:
            """Mark a.temp as the removal reopens the target; count the removals of the target."""
            nonlocal attempts, opened
            if op == "open_dir_at" and name == "t":
                opened += 1
                if opened == 2:
                    mark()
            attempts += op == "rmdir"
            return None

        # Nothing was removed (a.temp is not counted), so the error is the
        # plain one, not an incomplete removal.
        with pytest.raises(JunkCleanerIOError) as caught:
            _run(Faulty(real_backend(), between), root, False, remove=True)
        assert not isinstance(caught.value, IncompleteRemovalError)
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
        # OVERLAPPED, laid out as on 32 and on 64 bits (finding PW8 of the
        # final review: built as four pointers, its 64-bit layout alone).
        overlapped = Overlapped(hEvent=event)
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
        started = time.perf_counter()
        worker.start()
        worker.join(5.0)
        elapsed = time.perf_counter() - started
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


#: ``FSCTL_REQUEST_OPLOCK`` of ``winioctl.h``: the request of an oplock of any level.
FSCTL_REQUEST_OPLOCK = 0x0009_0240
#: The levels of an oplock: ``OPLOCK_LEVEL_CACHE_READ``, ``_HANDLE`` and ``_WRITE``.
OPLOCK_READ, OPLOCK_HANDLE, OPLOCK_WRITE = 1, 2, 4
#: ``GENERIC_READ``: the access of a program that reads a file's data.
GENERIC_READ = 0x8000_0000
#: The access of a program that lists a folder: ``FILE_LIST_DIRECTORY`` and
#: ``FILE_READ_ATTRIBUTES``.
LISTING = 0x0000_0001 | 0x0000_0080
#: ``DELETE``.
DELETE = 0x0001_0000
#: How long a removal that meets an oplock may take, at most, in these tests:
#: generously more than the tenth of a second it waits and the retries of its
#: opens, and far less than a holder that never lets go would hold it (the
#: Rust crate's ``BOUND``).
BOUND = 5.0


class Overlapped(ctypes.Structure):
    """``OVERLAPPED`` of ``minwinbase.h``, laid out by ctypes as on 32 and on 64 bits.

    Finding PW8 of the final review: the test built it as four pointers,
    its 64-bit layout alone; on 32 bits the event landed in ``OffsetHigh``,
    and the system read ``hEvent`` beyond the array.
    """

    _fields_ = (
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    )


class OplockRequest(ctypes.Structure):
    """``REQUEST_OPLOCK_INPUT_BUFFER``: the level asked for, and the flag of a request."""

    _fields_ = (
        ("StructureVersion", ctypes.c_uint16),
        ("StructureLength", ctypes.c_uint16),
        ("RequestedOplockLevel", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
    )


class OplockAnswer(ctypes.Structure):
    """``REQUEST_OPLOCK_OUTPUT_BUFFER``, which the system writes when the request completes."""

    _fields_ = (
        ("StructureVersion", ctypes.c_uint16),
        ("StructureLength", ctypes.c_uint16),
        ("OriginalOplockLevel", ctypes.c_uint32),
        ("NewOplockLevel", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
        ("AccessMode", ctypes.c_uint32),
        ("ShareMode", ctypes.c_uint16),
    )


#: The memory of every oplock request the tests make, kept for as long as
#: the process lives: the system writes into it when the request completes,
#: whenever that is (the break, or the closing of the handle), as the Rust
#: crate's tests leak theirs.
REQUESTS: list[tuple[Overlapped, OplockRequest, OplockAnswer]] = []


def test_the_structures_of_oplock_requests_are_laid_out_as_the_system_reads_them() -> None:
    """``OVERLAPPED`` and the buffers of a request have the sizes and offsets of the SDK.

    On 64 bits ``OVERLAPPED`` takes 32 bytes, ``hEvent`` at 24; on 32 bits
    20 bytes, ``hEvent`` at 16 (finding PW8 of the final review). The input
    buffer takes 12 bytes, the output buffer 24 (22, padded).
    """
    wide = ctypes.sizeof(ctypes.c_void_p) == 8
    assert ctypes.sizeof(Overlapped) == (32 if wide else 20)
    assert Overlapped.hEvent.offset == (24 if wide else 16)
    assert ctypes.sizeof(OplockRequest) == 12
    assert ctypes.sizeof(OplockAnswer) == 24


class Kernel:
    """The functions of kernel32 that the tests of the real system call, with their signatures."""

    create_file: Any
    """``CreateFileW``."""
    create_event: Any
    """``CreateEventW``."""
    control: Any
    """``DeviceIoControl``."""
    wait: Any
    """``WaitForSingleObject``."""
    close: Any
    """``CloseHandle``."""

    def __init__(self) -> None:
        """Bind them, on a private instance of the DLL (on Windows alone)."""
        # A test of sys.platform that mypy follows, so that it checks the
        # bindings, which exist on Windows alone, as Windows only.
        if sys.platform == "win32":
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
            self.create_file = kernel32.CreateFileW
            self.create_file.restype = pointer
            self.create_file.argtypes = (ctypes.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
            self.create_event = kernel32.CreateEventW
            self.create_event.restype = pointer
            self.create_event.argtypes = (pointer, ctypes.c_int, ctypes.c_int, pointer)
            self.control = kernel32.DeviceIoControl
            self.control.argtypes = (pointer, u32, pointer, u32, pointer, u32, pointer, pointer)
            self.control.restype = ctypes.c_int
            self.wait = kernel32.WaitForSingleObject
            self.wait.argtypes = (pointer, u32)
            self.wait.restype = u32
            self.close = kernel32.CloseHandle
            self.close.argtypes = (pointer,)
            self.close.restype = ctypes.c_int

        else:
            pytest.skip("needs the Windows system itself")

    @staticmethod
    def last_error() -> int:
        """The last error of the calling thread, as kernel32's functions here keep it."""
        if sys.platform == "win32":
            return ctypes.get_last_error()
        pytest.skip("needs the Windows system itself")

    def open(self, path: str, access: int, share: int = 7, flags: int = 0) -> int:
        """``CreateFileW`` of an existing ``path`` (``OPEN_EXISTING``); fails the test if refused.

        ``FILE_FLAG_BACKUP_SEMANTICS`` is always added, so that a folder can
        be opened too.
        """
        handle = self.create_file(path, access, share, None, 3, flags | 0x0200_0000, None)
        assert handle not in (None, ctypes.c_void_p(-1).value), self.last_error()
        return int(handle)


@contextmanager
def oplock_held(
    path: Path,
    access: int,
    level: int,
    *,
    steps_aside: bool = False,
    after: float = 0.0,
    let_go: list[float] | None = None,
) -> Iterator[threading.Event]:
    """Hold ``path`` for the block as a program that takes an oplock of ``level`` would.

    Opened with ``access``, sharing everything, for overlapped I/O, and an
    oplock of ``level`` requested on it, which must be granted (the request
    stays pending until the oplock breaks or the handle closes). The break
    is never acknowledged; with ``steps_aside`` a thread closes the handle
    ``after`` seconds after the break comes (at once by default), as a
    holder that lets go does, and notes in ``let_go``, if given, when it did
    (``time.perf_counter``). Yields an event set once the break has come.
    """
    kernel = Kernel()
    handle = kernel.open(str(path), access, 7, 0x4000_0000)
    event = kernel.create_event(None, 1, 0, None)
    overlapped = Overlapped(hEvent=event)
    request = OplockRequest(1, ctypes.sizeof(OplockRequest), level, 1)
    answer = OplockAnswer()
    REQUESTS.append((overlapped, request, answer))
    closing = threading.Lock()
    closed: list[bool] = []
    broken = threading.Event()
    done = threading.Event()

    def close_once() -> None:
        """Close the holder's handle, once, whichever thread comes first."""
        with closing:
            if not closed:
                closed.append(True)
                kernel.close(handle)

    def watch() -> None:
        """Note the break as soon as it comes (the event is set), and step aside if asked."""
        while not done.is_set():
            if kernel.wait(event, 10) == 0:  # WAIT_OBJECT_0
                broken.set()
                if steps_aside:
                    time.sleep(after)
                    if let_go is not None:
                        # Noted just before the handle closes: nothing that
                        # waits for the holder can end before this instant.
                        let_go.append(time.perf_counter())
                    close_once()
                return

    watcher = threading.Thread(target=watch)
    try:
        granted = kernel.control(
            handle,
            FSCTL_REQUEST_OPLOCK,
            ctypes.addressof(request),
            ctypes.sizeof(request),
            ctypes.addressof(answer),
            ctypes.sizeof(answer),
            None,
            ctypes.addressof(overlapped),
        )
        # ERROR_IO_PENDING: the oplock is granted, until it is broken.
        assert not granted
        assert kernel.last_error() == 997
        watcher.start()
        yield broken
    finally:
        done.set()
        if watcher.is_alive():
            watcher.join()
        close_once()
        # The request completes as the handle closes, and sets the event,
        # which is closed only then.
        kernel.wait(event, 1000)
        kernel.close(event)


def bounded(run: Callable[[], object]) -> tuple[object, float]:
    """Run ``run`` on a thread of its own; what it returned or raised, and how long it took.

    Whatever it raises is recorded as its outcome, an error of the package
    or any other (a refusal of a backend, such as :data:`WAITED`, is an
    ``OSError``), so that a thread that ended by raising is never taken for
    one still running. Fails the test if it has not ended within
    :data:`BOUND` (the thread is left to end once the holder lets go).
    """
    outcome: list[object] = []

    def worker() -> None:
        """Run, keeping whatever comes of it, a return or any exception."""
        started = time.perf_counter()
        try:
            result: object = run()
        except Exception as error:  # noqa: BLE001 - every outcome is the test's to judge
            result = error
        outcome.append((result, time.perf_counter() - started))

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(BOUND)
    assert outcome, f"stalled: still running after {BOUND} s"
    return outcome[0]  # type: ignore[return-value]


def waited_on(result: object, path: Path, removed: tuple[int, int]) -> bool:
    """Whether ``result`` is the refusal of ``path`` as held by an oplock not let go of.

    In the check (nothing removed) or in the removal (``removed`` already
    gone), in the words of the Rust crate's ``WAITED``.
    """
    refusal: object = result
    if isinstance(result, IncompleteRemovalError):
        if counts(result.removed) != removed:
            return False
        refusal = result.__cause__
    elif removed != (0, 0):
        return False
    return (
        isinstance(refusal, JunkCleanerIOError)
        and refusal.errno == errno.EBUSY
        and refusal.strerror == WAITED
        and refusal.filename == str(path)
    )


@windows_only
@pytest.mark.parametrize(
    ("level", "access"),
    [
        (OPLOCK_READ | OPLOCK_HANDLE, GENERIC_READ),
        (OPLOCK_READ | OPLOCK_WRITE | OPLOCK_HANDLE, GENERIC_READ),
        (OPLOCK_READ | OPLOCK_HANDLE, 0x0000_0080),
    ],
)
def test_oplocks_of_every_level_never_stall_a_removal(
    tmp_path: Path, level: int, access: int
) -> None:
    """An oplock that its holder never lets go of on a junk file never stalls a removal.

    Findings RW-1 and PW1 of the final review: a reader's read-handle lock,
    or a writer's write-caching one, made the deletion wait for the break to
    be acknowledged, which a local break never times out. The wait is
    cancelled after about a tenth of a second, and the file is refused as
    held by another program that did not let go. The check cannot foresee
    it (it makes no disposition, and its opens meet no lock: the owner's
    decision of 1st December 2026), so the dry run would remove the tree,
    and changes nothing; the removal stops at the file, after the junk
    before it, whether the lock was there at the check or taken between the
    phases. The holder needs nothing but the right to read the file's
    attributes. Every outcome comes within :data:`BOUND`. As the Rust
    crate's ``oplocks_never_stall_a_removal``.
    """
    root = tree(tmp_path / "held", ["a.temp", "x.temp"])
    with oplock_held(root / "x.temp", access, level):
        result, took = bounded(functools.partial(check_removable, root))
        assert isinstance(result, RemoveOutcome), (result, took)
        assert counts(result) == (1, 2)
        assert sorted(os.listdir(root)) == ["a.temp", "x.temp"], "the dry run changed nothing"
        result, took = bounded(functools.partial(remove_empty_dir, root))
        assert waited_on(result, root / "x.temp", (0, 1)), (result, took)
    assert sorted(os.listdir(root)) == ["x.temp"], "the junk before it went, and it stays"

    root = tree(tmp_path / "taken", ["a.temp", "x.temp"])
    with ExitStack() as holders:

        def take(op: str, name: str) -> OSError | None:
            """Take the oplock as the first file goes."""
            if op == "unlink" and name == "a.temp":
                holders.enter_context(oplock_held(root / "x.temp", access, level))
            return None

        result, took = bounded(
            functools.partial(_run, Faulty(real_backend(), take), root, False, remove=True)
        )
        assert waited_on(result, root / "x.temp", (0, 1)), (result, took)
    assert (root / "x.temp").exists()


@windows_only
def test_oplocks_let_go_of_promptly_never_stop_a_removal(tmp_path: Path) -> None:
    """A holder that lets go of its oplock as soon as it is told of the break never stops a removal.

    As the search indexer, or a client of a network share, does: the break
    is acknowledged (the handle closed) before the wait is cancelled, and
    the file goes. As the Rust crate's test of the same name.
    """
    root = tree(tmp_path, ["a.temp", "x.temp"])
    with oplock_held(
        root / "x.temp", GENERIC_READ, OPLOCK_READ | OPLOCK_HANDLE, steps_aside=True
    ) as broken:
        result, _took = bounded(functools.partial(remove_empty_dir, root))
        assert broken.is_set(), "the removal broke the oplock"
    assert isinstance(result, RemoveOutcome), result
    assert counts(result) == (1, 2)
    assert not root.exists()


@windows_only
def test_oplocked_folders_never_stall_a_removal(tmp_path: Path) -> None:
    """A folder held with an oplock never stalls the walk: refused as waited on, or as in use.

    Findings PW1 and PW2 of the final review, for folders. A lister of a
    junk folder that holds a read-handle oplock on it, never let go of,
    stops the removal at that folder, once its contents and the junk before
    it have gone (the folder's deletion must break the lock; the check,
    which makes no deletion, cannot foresee it, and the dry run would remove
    the tree). A holder with the right to delete the parent of the target,
    or a folder of the tree taken between the phases, and a read-handle
    oplock on it, never stalls the walk's open that holds the folder (which
    completes at once on the oplock, and meets the holder's access): the
    folder is refused as held open, within :data:`BOUND`. As the Rust
    crate's test of the same name.
    """
    level = OPLOCK_READ | OPLOCK_HANDLE
    root = tree(tmp_path / "sub", ["a.temp", "sub/", "sub/b.temp"])
    with oplock_held(root / "sub", LISTING, level):
        result, _took = bounded(functools.partial(check_removable, root, recursive=True))
        assert isinstance(result, RemoveOutcome), result
        assert counts(result) == (2, 2)
        result, _took = bounded(functools.partial(remove_empty_dir, root, recursive=True))
        assert waited_on(result, root / "sub", (0, 2)), result
    assert sorted(os.listdir(root)) == ["sub"]
    assert os.listdir(root / "sub") == [], "its contents went, and it stays"

    parent = tmp_path / "parent"
    root = tree(parent, ["a.temp"])
    with oplock_held(parent, LISTING | DELETE, level):
        for run in (check_removable, remove_empty_dir):
            result, _took = bounded(functools.partial(run, root))
            assert isinstance(result, JunkCleanerIOError), result
            assert (result.errno, result.strerror, result.filename) == (
                errno.EBUSY,
                HELD_OPEN,
                str(parent),
            )
    assert (root / "a.temp").exists()

    root = tree(tmp_path / "taken", ["a.temp", "sub/", "sub/b.temp"])
    with ExitStack() as holders:

        def take(op: str, name: str) -> OSError | None:
            """Take sub as the first file goes."""
            if op == "unlink" and name == "a.temp":
                holders.enter_context(oplock_held(root / "sub", LISTING | DELETE, level))
            return None

        result, _took = bounded(
            functools.partial(_run, Faulty(real_backend(), take), root, True, remove=True)
        )
    assert isinstance(result, IncompleteRemovalError), result
    assert counts(result.removed) == (0, 1)
    cause = result.__cause__
    assert isinstance(cause, JunkCleanerIOError)
    assert (cause.strerror, cause.filename) == (HELD_OPEN, str(root / "sub"))
    assert (root / "sub" / "b.temp").exists()


@windows_only
@pytest.mark.usefixtures("sigint_raises")
def test_interrupts_reach_a_removal_that_waits_on_a_real_oplock(tmp_path: Path) -> None:
    """Ctrl+C reaches a removal whose deletion waits on another program's oplock, at once.

    Findings RW-1 and PW1 of the final review: the walk's thread was inside
    ``NtSetInformationFile``, which waited for the break to be acknowledged,
    and Ctrl+C could not be delivered. With limits that never end the wait,
    an interrupt sent to the walk's thread (as the console's Ctrl+C handler
    sends one) during the removal's deletion of the file is raised within a
    fraction of a second, once the real ``CancelSynchronousIo`` has ended
    the call, and no handle is left open. The walk waits for the call by
    taking a lock of ``_thread`` with a timeout, through no ``Event``
    (finding PY-W1 of the focused review of 1st December 2026).
    """
    root = tree(tmp_path, ["x.temp"])
    tracking = Tracking(fresh_system())
    backend = WindowsBackend(tracking.system, limits=PATIENT)
    with oplock_held(root / "x.temp", GENERIC_READ, OPLOCK_READ | OPLOCK_HANDLE) as broken:
        timer = threading.Timer(0.5, _thread.interrupt_main)
        started = time.perf_counter()
        timer.start()
        try:
            with pytest.raises(KeyboardInterrupt):
                _run(backend, root, False, remove=True)
        finally:
            timer.cancel()
        took = time.perf_counter() - started
        assert broken.is_set(), "the deletion broke the oplock"
    assert took < 2, took
    assert tracking.live == set()
    assert (root / "x.temp").exists()


#: The program that the test of loaded images runs: it loads the DLL whose
#: path it is given, says so, and keeps it loaded until it is ended.
IMAGE_HOLDER = (
    "import ctypes, sys, time\n"
    "ctypes.WinDLL(sys.argv[1])\n"
    "print('loaded', flush=True)\n"
    "time.sleep(120)\n"
)


@windows_only
def test_images_loaded_by_programs_stop_the_removal(tmp_path: Path) -> None:
    """A junk file that a running program has loaded stops the removal, which says so.

    Finding RW-3 of the final review: a DLL that an installer extracted into
    a folder of temporary files, and loaded, cannot be deleted while it is
    loaded. No open tells, and the check asks the system to delete nothing
    (the owner's decision of 1st December 2026, after the focused review
    showed that the mark for deletion with which the check foresaw it could
    delete junk in a dry run), so the check does not foresee it: the dry
    run reports the tree as removable, makes no call that could change
    anything, and leaves the image as it was, unmarked. The removal meets
    the refusal at the image's disposition (``STATUS_CANNOT_DELETE``),
    reports it in the words of the Rust crate (``LOADED``, ``ETXTBSY``),
    and stops part-way, having removed only the junk before it. The program
    here is another Python, which loads a copy of a DLL of the system named
    like junk. Once it has ended, the rest of the tree goes. As the Rust
    crate's test of the same name.
    """
    root = tree(tmp_path, ["a.temp"])
    image = root / "x.temp"
    system32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
    image.write_bytes((system32 / "version.dll").read_bytes())
    holder = subprocess.Popen(  # noqa: S603 - this interpreter, a fixed program, a path of the test
        [sys.executable, "-c", IMAGE_HOLDER, str(image)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "loaded"
        asked: list[str] = []
        recorded = Proxy(real_system(), lambda method, _arguments: asked.append(method))
        assert counts(_run(WindowsBackend(recorded), root, False, remove=False)) == (1, 2)
        assert set(asked) <= CHANGING_NOTHING, sorted(set(asked) - CHANGING_NOTHING)
        assert sorted(os.listdir(root)) == ["a.temp", "x.temp"], "the dry run removed nothing"
        os.stat(image)  # Not marked for deletion: it can still be opened.
        with pytest.raises(IncompleteRemovalError) as stopped:
            remove_empty_dir(root)
        assert counts(stopped.value.removed) == (0, 1)
        cause = stopped.value.__cause__
        assert isinstance(cause, JunkCleanerIOError), cause
        assert (cause.errno, cause.strerror, cause.filename) == (errno.ETXTBSY, LOADED, str(image))
        assert sorted(os.listdir(root)) == ["x.temp"], "only the junk before it went"
    finally:
        holder.kill()
        holder.wait()
        if holder.stdout is not None:
            holder.stdout.close()
    assert counts(remove_empty_dir(root)) == (1, 1)
    assert not root.exists()


@windows_only
def test_dry_runs_change_nothing_on_the_real_system(tmp_path: Path) -> None:
    """Every system call of a dry run is an open, a query, a listing or a close: nothing changes.

    The owner's decision of 1st December 2026, on the real system, through a
    binding that records every call (on any thread): a dry run of a tree of
    every kind of entry; one stopped by each refusal that the check foresees
    (a read-only file, a file another program holds without sharing its
    deletion, one that another program is deleting); and one past a file
    that another program holds with an oplock (which the check cannot see).
    None calls ``NtSetInformationFile``, nor cancels anything, and each tree
    is as it was. The removal of the first tree, on the other hand, shows
    its dispositions. As the Rust crate's ``dry_runs_change_nothing``.
    """
    asked: list[str] = []
    recorded = Proxy(real_system(), lambda method, _arguments: asked.append(method))
    backend = WindowsBackend(recorded)
    every = tree(tmp_path / "every", EVERY_KIND)
    before = sorted(str(path) for path in every.rglob("*"))
    assert counts(_run(backend, every, True, remove=False)) == (3, 5)
    assert sorted(str(path) for path in every.rglob("*")) == before
    root = tree(tmp_path / "refused", ["a.temp", "x.temp"])
    file = root / "x.temp"
    set_read_only(file, read_only=True)
    with pytest.raises(JunkCleanerIOError):
        _run(backend, root, False, remove=False)
    set_read_only(file, read_only=False)
    kernel = Kernel()
    reader = kernel.open(str(file), GENERIC_READ, 3)
    try:
        with pytest.raises(JunkCleanerIOError):
            _run(backend, root, False, remove=False)
    finally:
        kernel.close(reader)
    kept = kernel.open(str(file), 0x0000_0080)
    try:
        # FILE_FLAG_DELETE_ON_CLOSE, closed at once: marked, kept by `kept`.
        kernel.close(kernel.open(str(file), DELETE | 0x0000_0080, 7, 0x0400_0000))
        with pytest.raises(JunkCleanerIOError):
            _run(backend, root, False, remove=False)
    finally:
        kernel.close(kept)
    file.write_bytes(b"")
    with oplock_held(file, GENERIC_READ, OPLOCK_READ | OPLOCK_HANDLE):
        assert counts(_run(backend, root, False, remove=False)) == (1, 2)
    assert set(asked) <= CHANGING_NOTHING, sorted(set(asked) - CHANGING_NOTHING)
    assert sorted(os.listdir(root)) == ["a.temp", "x.temp"]
    asked.clear()
    assert counts(_run(backend, every, True, remove=True)) == (3, 5)
    assert "set_information" in asked


@windows_only
def test_dispositions_over_smb_wait_for_a_slow_server(tmp_path: Path) -> None:
    """Over \\\\localhost\\C$ a deletion that a server-side program holds is waited for.

    Finding R2 of the focused review of 1st December 2026, on the real
    system: a deletion over a network share that waits on another program
    (here a program on the server that holds a read-handle oplock on the
    file, taken between the phases, and lets go of it two seconds after its
    break, as a slow server would answer) is waited for within the limits
    of a remote volume, five seconds before its first cancellation, and is
    never cancelled when it answers within them: no cancellation is made,
    the removal ends only once the holder has let go, and the tree goes.
    Under the limits of a local volume the call was cancelled at a tenth of
    a second, and the walk's thread then waited inside the cancellation
    until the server answered (measured by the review: 2.9 to 20 seconds).
    As the Rust crate's test of the same name.
    """
    require_smb(tmp_path)
    root = tree(tmp_path, ["a.temp", "x.temp"])
    let_go: list[float] = []
    cancels: list[int] = []
    system = Proxy(
        real_system(),
        lambda method, arguments: cancels.append(arguments[0]) if method == "cancel" else None,
    )
    with ExitStack() as holders:

        def take(op: str, name: str) -> OSError | None:
            """Take the oplock, as the first file goes; let go of it two seconds after its break."""
            if op == "unlink" and name == "a.temp":
                holders.enter_context(
                    oplock_held(
                        root / "x.temp",
                        GENERIC_READ,
                        OPLOCK_READ | OPLOCK_HANDLE,
                        steps_aside=True,
                        after=2.0,
                        let_go=let_go,
                    )
                )
            return None

        backend = Faulty(WindowsBackend(system), take)
        outcome = _run(backend, smb_path(root), False, remove=True, protected=shares_let_through())
        ended = time.perf_counter()
    assert counts(outcome) == (1, 2)
    assert let_go, "the deletion broke the lock, and its holder let go"
    assert ended >= let_go[0], "the deletion waited for the holder"
    assert cancels == [], "cancelled within the limits of a remote volume"
    assert not root.exists()


@windows_only
def test_entries_being_deleted_are_refused_beforehand(tmp_path: Path) -> None:
    """A junk file that another program has marked for deletion, and still holds, is refused.

    Finding TP2 of the final review, on the real system: the file stays in
    its folder until that program closes it (a deletion on close, as on
    FAT), so the folder cannot go; the check refuses it in the words of the
    Rust crate (``BEING_DELETED``), and nothing is removed. Once the handle
    closes, the tree goes. As the Rust crate's test of the same name.
    """
    root = tree(tmp_path, ["a.temp", "p.temp"])
    kernel = Kernel()
    kept = kernel.open(str(root / "p.temp"), 0x0000_0080)
    try:
        # FILE_FLAG_DELETE_ON_CLOSE, closed at once: marked, kept by `kept`.
        kernel.close(kernel.open(str(root / "p.temp"), DELETE | 0x0000_0080, 7, 0x0400_0000))
        for run in (check_removable, remove_empty_dir):
            with pytest.raises(JunkCleanerIOError) as refused:
                run(root)
            assert (refused.value.errno, refused.value.strerror, refused.value.filename) == (
                errno.EBUSY,
                BEING_DELETED,
                str(root / "p.temp"),
            )
        assert (root / "a.temp").exists(), "nothing removed"
    finally:
        kernel.close(kept)
    assert counts(remove_empty_dir(root)) == (1, 1)


@windows_only
def test_targets_in_the_nt_form_are_taken_exactly(tmp_path: Path) -> None:
    """A target in the form of the NT namespace (``\\??\\C:\\...``) is taken exactly.

    As the verbatim form is: a trailing dot of its name included, never read
    as a path on the current drive (findings RW-4, WALK-10 and TP10 of the
    final review: the Rust crate refused it). As the Rust crate's test of
    the same name.
    """
    base = os.path.realpath(tmp_path)
    for name in ("album", "album."):
        os.mkdir(verbatim(base + "\\" + name))
        with open(verbatim(base + "\\" + name + "\\x.temp"), "wb"):
            pass
    nt = "\\??\\" + base
    assert counts(remove_empty_dir(nt + "\\album.")) == (1, 1)
    assert os.path.isdir(verbatim(base + "\\album")), "its sibling stays"
    assert counts(check_removable(nt + "\\album")) == (1, 1)
    assert counts(remove_empty_dir(nt + "\\album")) == (1, 1)
    assert not os.path.exists(verbatim(base + "\\album"))


@windows_only
def test_companions_of_names_that_are_not_valid_utf16(tmp_path: Path) -> None:
    """A companion whose accompanied name holds an unpaired surrogate is looked for under it.

    Findings WALK-1 and TP1 of the final review: the Rust crate looked under
    the empty name, and so took the companion for junk alone even beside its
    file. NTFS allows such names. Alone, the companion is junk, and a tree
    holding it goes whole; beside its junk file, both go. As the Rust
    crate's test of the same name, judged as on macOS (through the internal
    input of the platform), where companions keep their protection: on
    Windows itself a ``._NAME`` is plain junk (the owner's decision 7 of 2nd
    December 2026), and the look for its file would not be made.
    """
    on_macos = _is_junk._Judge(unsafe=False, host=Platform.MACOS, now=time.time_ns())
    backend = WindowsBackend(real_system())
    companion = "._\ud800x.jpg"
    root = tree(tmp_path / "1", ["a.temp"])
    (root / companion).write_bytes(b"metadata")
    # Alone, it is junk, as classify finds it beside nothing it accompanies.
    assert _is_junk._classify(root / companion, on_macos).is_junk
    assert counts(_run(backend, root, False, remove=False, host=Platform.MACOS)) == (1, 2)
    assert counts(_run(backend, root, False, remove=True, host=Platform.MACOS)) == (1, 2)
    assert not root.exists()

    root = tree(tmp_path / "2", ["a.temp"])
    (root / "._\ud800x.temp").write_bytes(b"metadata")
    (root / "\ud800x.temp").write_bytes(b"junk")
    assert counts(_run(backend, root, False, remove=True, host=Platform.MACOS)) == (1, 3)
    # Beside a file that stays, the companion is kept, as on macOS.
    root = tree(tmp_path / "3", [])
    (root / companion).write_bytes(b"metadata")
    (root / "\ud800x.jpg").write_bytes(b"photo")
    assert _is_junk._classify(root / companion, on_macos).verdict.value == "companion"


@windows_only
def test_files_that_would_linger_over_smb_are_refused(tmp_path: Path) -> None:
    """Over a network share, a junk file that another program reads is refused by the check.

    Finding RW-2 of the final review, through the computer's own share
    (``\\\\localhost\\C$``), where the redirector refuses the POSIX deletion
    and a file is deleted only once every handle to it has closed: a junk
    file that another program reads, sharing its deletion, would stay,
    marked, and its folder could not go; the check refuses it in the words
    of the Rust crate (``LINGERING``), and nothing is removed. Once that
    program closes it, the tree goes through the share. As the Rust crate's
    test of the same name.
    """
    require_smb(tmp_path)
    root = tree(tmp_path, ["a.temp", "sub/", "sub/x.temp"])
    shared = smb_path(root)
    kernel = Kernel()
    reader = kernel.open(str(root / "sub" / "x.temp"), GENERIC_READ)
    try:
        with pytest.raises(JunkCleanerIOError) as refused:
            _run(real_backend(), shared, True, remove=True, protected=shares_let_through())
        assert (refused.value.errno, refused.value.strerror, refused.value.filename) == (
            errno.EBUSY,
            LINGERING,
            os.path.join(shared, "sub", "x.temp"),
        )
        assert (root / "a.temp").exists(), "nothing removed"
    finally:
        kernel.close(reader)
    removed = _run(real_backend(), shared, True, remove=True, protected=shares_let_through())
    assert counts(removed) == (2, 2)
    assert not root.exists()


def shares_let_through() -> Protected:
    """The folders of this system, but with a target through a share of this computer let through.

    A removal and a cleaning refuse a target reached through a share of
    this computer (the second review of 0.4.0), and the tests that stage the
    network engine through the loopback share give these instead.
    """
    return dataclasses.replace(Protected.here(), shares=Shares())


@windows_only
def test_targets_through_the_loopback_share_are_refused(tmp_path: Path) -> None:
    """A target reached through the loopback share is refused, to be handled by its local path.

    By the checks of a removal and of a cleaning, if that share can be
    reached (the second review of 0.4.0: ``\\\\localhost\\ADMIN$\\`` is the
    folder of Windows); its local path is not refused.
    """
    require_smb(tmp_path)
    root = tree(tmp_path, ["a.temp"])
    shared = smb_path(root)
    for check in (check_removable, check_clean):
        with pytest.raises(JunkCleanerIOError) as refused:
            check(shared)
        assert refused.value.errno == errno.EINVAL
        assert str(refused.value.strerror).startswith(
            "it is reached through a share of this computer"
        )
        assert refused.value.filename == shared
    check_removable(root)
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
        removed = _run(faulty, smb_path(root), False, remove=True, protected=shares_let_through())
        assert counts(removed) == (3, 3)
        assert refused, "the move was tried"
        assert refused[0] in (32, 5), refused
        assert victim_intact(victim)
        return
    with pytest.raises(JunkCleanerError):
        _run(faulty, smb_path(root), False, remove=True, protected=shares_let_through())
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
    removed = _run(backend, smb_path(root), True, remove=True, protected=shares_let_through())
    assert counts(removed) == (3, 3)
    assert not root.exists()
    root = tree(tmp_path / "2", ["a.temp"])

    def unidentified(method: str, arguments: tuple[Any, ...]) -> None:
        """Refuse the listing classes with file IDs, as the Parallels share does."""
        if method == "query" and arguments[1] in (10, 11):
            raise _SystemError(87, "Injected: the parameter is incorrect.")

    with pytest.raises(JunkCleanerIOError) as caught:
        _run(
            WindowsBackend(Proxy(real_system(), unidentified)),
            smb_path(root),
            False,
            remove=True,
            protected=shares_let_through(),
        )
    assert "does not identify its entries" in str(caught.value)
    assert (root / "a.temp").exists()


# --- Files judged by their age (decision 9) ------------------------------------------

#: An hour, in nanoseconds.
HOUR = 3_600 * 1_000_000_000


def made_now() -> int:
    """The ``FILETIME`` of now, which an object made now carries (see ``Node.times``)."""
    return filetime(time.time_ns())


def filetime(nanoseconds: int) -> int:
    """The ``FILETIME`` (100 ns since 1601) of a moment given in nanoseconds since 1970."""
    return nanoseconds // 100 + _windows._FILETIME_UNIX_EPOCH


def test_file_times_name_their_moments() -> None:
    """FILETIME values: 0 and negative values name no time; the epochs convert exactly.

    As the Rust crate's ``basic_information_gives_the_newest_time``: the
    newest of creation, last write and change decides, never the last
    access; a file system without a change time (FAT) reports 0 for it.
    """
    epoch = _windows._FILETIME_UNIX_EPOCH
    assert _windows._file_time(0) is None
    assert _windows._file_time(-1) is None
    assert _windows._file_time(epoch) == 0
    assert _windows._file_time(epoch + 10_000_000) == 1_000_000_000
    assert _windows._file_time(epoch - 10_000_000) == -1_000_000_000
    assert _windows._BASIC.size == 40
    second = 1_000_000_000

    def basic(created: int, accessed: int, written: int, changed: int) -> bytes:
        """A FILE_BASIC_INFO of the times given, in seconds since 1970 (0: no time)."""
        times = [
            filetime(value * second) if value else 0
            for value in (created, accessed, written, changed)
        ]
        return _windows._BASIC.pack(*times, 0)

    assert _windows._basic_newest(basic(1, 99, 3, 2)) == 3 * second
    assert _windows._basic_newest(basic(5, 99, 3, 0)) == 5 * second
    assert _windows._basic_newest(basic(0, 0, 0, 0)) is None
    examined = _Examined(FileKind.REGULAR_FILE, 0, 1, 2, 3 * second)
    assert _entry_meta(examined).newest == 3 * second
    assert _directory_meta(examined).newest == 3 * second
    assert _Examined(FileKind.REGULAR_FILE, 0, 1, 2).newest is None


def test_times_are_read_through_handles(model: Model) -> None:
    """The status of an entry and of an open folder carry the newest of their times."""
    backend = WindowsBackend(model)
    moment = 1_700_000_000 * 1_000_000_000
    file = model.file(model.root, "a.tmp")
    file.times = (filetime(moment - HOUR), filetime(moment + HOUR), filetime(moment), 0)
    model.root.times = (filetime(moment), 0, 0, filetime(moment + 2 * HOUR))
    with no_leaks(model):
        parent = opened(backend)
        assert backend.stat_at(parent, "a.tmp").newest == moment
        assert backend.stat_dir(parent).newest == moment + 2 * HOUR
        backend.close(parent)


def test_deletions_by_age_refuse_files_changed_since(model: Model) -> None:
    """unlink_aged reads the times through the deleting handle: a file changed since stays.

    A file unchanged goes; a file whose times changed after the walk judged
    it is refused with the words of the Rust crate (errno None), and stays;
    and so does one whose times cannot be compared, none given by the walk
    or none read through the handle (finding F7 of the review of 0.4.0: it
    fails closed). As the Rust crate's ``WindowsBackend::unlink_aged`` with
    ``unchanged``.
    """
    backend = WindowsBackend(model)
    moment = 1_700_000_000 * 1_000_000_000
    old = (filetime(moment), 0, filetime(moment), filetime(moment))
    for name in ("a.tmp", "b.tmp", "c.tmp", "d.tmp"):
        model.file(model.root, name).times = old
    with no_leaks(model):
        parent = opened(backend)
        judged = backend.stat_at(parent, "a.tmp")
        backend.unlink_aged(parent, "a.tmp", judged, judged.newest)
        assert "a.tmp" not in (model.root.children or {})
        judged = backend.stat_at(parent, "b.tmp")
        children = model.root.children or {}
        children["b.tmp"].times = (old[0], 0, old[2], filetime(moment + HOUR))
        with pytest.raises(OSError, match=CHANGED) as changed:
            backend.unlink_aged(parent, "b.tmp", judged, judged.newest)
        assert changed.value.errno is None
        assert "b.tmp" in children
        judged = backend.stat_at(parent, "c.tmp")
        with pytest.raises(OSError, match=UNTIMED):
            backend.unlink_aged(parent, "c.tmp", judged, None)
        assert "c.tmp" in children
        judged = backend.stat_at(parent, "d.tmp")
        children["d.tmp"].times = (0, 0, 0, 0)
        with pytest.raises(OSError, match=UNTIMED):
            backend.unlink_aged(parent, "d.tmp", judged, judged.newest)
        assert "d.tmp" in children
        backend.close(parent)


def test_files_are_read_through_their_folders_against_the_model(model: Model) -> None:
    """read_at opens a plain file relative to its folder, for its data, and reads part of it.

    As the Rust crate's ``read_at`` of its Windows backend (decision 14):
    opened for its data and attributes, synchronous, sharing everything,
    never following a reparse point; the bytes asked for, fewer at the end,
    none past it (``ERROR_HANDLE_EOF``), with the size, identity and times
    that the same handle reports. A folder, a link, a name not there, a file
    whose list grants nothing, and every failure of the reading are refused,
    and no handle is left open.
    """
    backend = WindowsBackend(model)
    moment = 1_700_000_000 * 1_000_000_000
    file = model.file(model.root, "f")
    file.content = b"0123456789"
    file.times = (filetime(moment), 0, filetime(moment), 0)
    model.folder(model.root, "sub")
    model.add(model.root, "flink", Node(REPARSE, IO_REPARSE_TAG_SYMLINK))
    model.file(model.root, "bare").bare = True
    opens: list[tuple[Any, ...]] = []

    def recorded(method: str, arguments: tuple[Any, ...]) -> None:
        """Record the opens."""
        if method == "open_at":
            opens.append(arguments)

    with no_leaks(model):
        parent = opened(backend)
        status = backend.stat_at(parent, "f")
        model.hook = recorded
        excerpt = backend.read_at(parent, "f", 2, 4)
        assert excerpt == Excerpt(b"2345", 10, SERIAL, file.identity, moment)
        assert (excerpt.device, excerpt.inode, excerpt.newest) == (
            status.device,
            status.inode,
            status.newest,
        )
        _root, name, access, share, options = opens[0]
        assert name == "f"
        assert access == _windows._READING_ACCESS
        assert share == _windows._SHARE_ALL
        assert options == _windows._READ | _windows._FILE_OPEN_REPARSE_POINT
        assert backend.read_at(parent, "f", 8, 100).data == b"89"
        assert backend.read_at(parent, "f", 50, 4).data == b""
        assert backend.read_at(parent, "f", 0, 0).data == b""
        with pytest.raises(OSError):  # noqa: PT011 - the open's own refusal of a folder
            backend.read_at(parent, "sub", 0, 4)
        with pytest.raises(OSError, match="not a plain file"):
            backend.read_at(parent, "flink", 0, 4)
        with pytest.raises(FileNotFoundError):
            backend.read_at(parent, "missing", 0, 4)
        with pytest.raises(PermissionError):
            backend.read_at(parent, "bare", 0, 4)
        for method in ("read", "query_classic"):
            model.hook = failing(method, ERROR_ACCESS_DENIED)
            with pytest.raises(PermissionError):
                backend.read_at(parent, "f", 0, 4)
        model.hook = lambda _method, _arguments: None
        backend.close(parent)


def test_companions_are_read_through_the_model(model: Model) -> None:
    """Off macOS a cleaning and a removal read a ._NAME through the Windows backend.

    A ._NAME that holds no resource fork goes beside a file that stays,
    deleted through unlink_aged with the times it was read with; one that
    holds a fork stays; on macOS neither is read. A removal re-checks a
    companion whose file arrived after its check, as the Rust crate's
    ``rechecks``.
    """
    root = build(model, ["photo.jpg", "b.jpg"])
    children = root.children or {}
    # Times of their own, which a deletion bound to a companion as it was read
    # compares (without them it could not be shown unchanged, and would stay),
    # and long past, so that the quiet period of a companion read for its
    # content has passed (finding A2 of the hostile review of 0.4.0).
    moment = filetime(1_700_000_000 * 1_000_000_000)
    model.file(root, "._photo.jpg").content = appledouble_file(None)
    model.file(root, "._b.jpg").content = appledouble_file(b"a real resource fork")
    for companion in ("._photo.jpg", "._b.jpg"):
        children[companion].times = (moment, 0, moment, moment)
    backend = WindowsBackend(model)
    with no_leaks(model):
        for host in (Platform.MACOS, None):
            checked = _clean(
                backend, target(model), recursive=True, unsafe=False, remove=False, host=host
            )
            assert [os.path.basename(path) for path in checked.removed] == (
                [] if host else ["._photo.jpg"]
            )
        cleaned = _clean(
            backend, target(model), recursive=True, unsafe=False, remove=True, host=None
        )
    assert [os.path.basename(path) for path in cleaned.removed] == ["._photo.jpg"]
    assert sorted(children) == ["._b.jpg", "b.jpg", "photo.jpg"]
    # A removal: the file arrives after the check, the companion is read.
    model.root.children = {}
    root = build(model, [])
    model.file(root, "._photo.jpg").content = appledouble_file(None)
    (root.children or {})["._photo.jpg"].times = (moment, 0, moment, moment)
    arrived: list[int] = []

    def arrival(method: str, arguments: tuple[Any, ...]) -> None:
        """Let photo.jpg arrive as the removal looks for it, once."""
        if method == "open_at" and arguments[1] == "photo.jpg" and not arrived:
            arrived.append(1)
            model.file(root, "photo.jpg")

    model.hook = arrival
    with no_leaks(model), pytest.raises(IncompleteRemovalError) as stopped:
        _run(backend, target(model), False, remove=True, host=None)
    assert counts(stopped.value.removed) == (0, 1)
    assert sorted(root.children or {}) == ["photo.jpg"]


def test_cleanings_against_the_model(model: Model) -> None:
    """A cleaning through the Windows backend: junk files go, folders stay, failures are listed.

    The folders it walks are pinned, so the chain is never looked at; a file
    that the system refuses to delete is recorded, and the cleaning goes on.
    """
    build(model, ["a.temp", "b.temp", "keep.txt", "sub/", "sub/c.temp", "__pycache__/"])
    root = (model.root.children or {})["t"]
    (root.children or {})["b.temp"].attributes |= READONLY
    backend = WindowsBackend(model)
    with no_leaks(model), pytest.raises(IncompleteCleanError) as incomplete:
        _clean(backend, target(model), recursive=True, unsafe=False, remove=True)
    names = [os.path.basename(path) for path in incomplete.value.cleaned.removed]
    assert names == ["a.temp", "c.temp"]
    assert len(incomplete.value.failures) == 1
    failure = incomplete.value.failures[0]
    assert isinstance(failure, JunkCleanerIOError)
    assert os.path.basename(str(failure.filename)) == "b.temp"
    assert sorted(root.children or {}) == ["__pycache__", "b.temp", "keep.txt", "sub"]


@windows_only
def test_files_are_read_through_the_real_system(tmp_path: Path) -> None:
    """read_at reads part of a real file through ReadFile, and the end of the file as nothing."""
    (tmp_path / "f").write_bytes(b"0123456789")
    (tmp_path / "sub").mkdir()
    backend = real_backend()
    parent = backend.open_dir(str(tmp_path))
    try:
        assert backend.read_at(parent, "f", 2, 4).data == b"2345"
        tail = backend.read_at(parent, "f", 8, 100)
        assert (tail.data, tail.size) == (b"89", 10)
        assert backend.read_at(parent, "f", 50, 4).data == b""
        with pytest.raises(OSError):  # noqa: PT011 - the system's own refusal of a folder
            backend.read_at(parent, "sub", 0, 4)
    finally:
        backend.close(parent)


def test_removals_by_age_against_the_model(model: Model) -> None:
    """The walk removes an old .tmp through unlink_aged, and stops at one changed meanwhile.

    The .tmp files of the model were last touched 800 hours before the
    judgement's now: junk without the option. One whose change time moves
    after the walk examined it (as a program writing to it would move it) is
    refused through the deleting handle, and the removal stops part-way.
    """
    now = 1_700_000_000 * 1_000_000_000
    long_ago = now - 800 * HOUR
    old = (filetime(long_ago), 0, filetime(long_ago), filetime(long_ago))
    root = build(model, ["a.temp", "b.tmp"])
    for node in (root.children or {}).values():
        node.times = old
    backend = WindowsBackend(model)
    with no_leaks(model):
        assert counts(_run(backend, target(model), False, remove=False, now=now)) == (1, 2)
        assert counts(_run(backend, target(model), False, remove=True, now=now)) == (1, 2)
    assert model.root.children == {}
    root = build(model, ["a.temp", "b.tmp"])
    for node in (root.children or {}).values():
        node.times = old
    tmp = (root.children or {})["b.tmp"]
    opens: list[int] = []

    disposed: list[int] = []

    def written(method: str, arguments: tuple[Any, ...]) -> None:
        """Move b.tmp's change time once its deletion has opened it (a write by another).

        Only in the removal: once a.temp has been disposed of, the next open
        of b.tmp that asks for DELETE is its deletion's (the check's own open
        comes before any disposition).
        """
        if method == "set_information":
            disposed.append(1)
        deleting = method == "open_at" and arguments[1] == "b.tmp"
        if deleting and disposed and arguments[2] & _windows._DELETE:
            opens.append(1)
            tmp.times = (old[0], 0, old[2], filetime(now - HOUR))

    model.hook = written
    with no_leaks(model), pytest.raises(IncompleteRemovalError) as stopped:
        _run(backend, target(model), False, remove=True, now=now)
    assert opens
    assert counts(stopped.value.removed) == (0, 1)
    assert CHANGED in str(stopped.value.__cause__)
    assert "b.tmp" in (root.children or {})


def test_classic_deletions_by_age_look_at_the_name_afterwards() -> None:
    """Without POSIX semantics a file deleted by its age is looked at once its handle closes.

    As for :meth:`WindowsBackend.unlink_at`: a file that another program
    still holds stays, marked, and is not counted; one that nothing else
    holds has gone.
    """
    model = Model(posix=False)
    backend = WindowsBackend(model)
    moment = 1_700_000_000 * 1_000_000_000
    old = (filetime(moment), 0, filetime(moment), filetime(moment))
    held = model.file(model.root, "a.tmp")
    held.times = old
    model.file(model.root, "b.tmp").times = old
    parent = opened(backend)
    keeper = model.hold(held)
    judged = backend.stat_at(parent, "a.tmp")
    with pytest.raises(BeingDeletedError):
        backend.unlink_aged(parent, "a.tmp", judged, judged.newest)
    assert held.pending
    model.close(keeper)
    judged = backend.stat_at(parent, "b.tmp")
    backend.unlink_aged(parent, "b.tmp", judged, judged.newest)
    assert backend.list(parent) == []
    backend.close(parent)


# --- Readings bounded, the reboot list and the roots of the system -------------------


def test_readings_held_by_an_oplock_are_cancelled(model: Model) -> None:
    """A reading that another program's oplock holds is cancelled within the limits, and refused.

    The open of a reading completes at once on an oplock, and is tried
    again while another program holds the file, as every open of the engine
    that does (the owner's decision of 1st December 2026); the reading
    itself is made on the readers' waiter, cancelled after the limits, and
    refused as held by another program (``WAITED``): the file is then kept.
    No handle is left open. As the Rust crate's ``read_settled``.
    """
    backend = WindowsBackend(model, limits=QUICK)
    held = model.file(model.root, "._f")
    held.content = appledouble_file(None)
    held.oplock = "held"
    with no_leaks(model):
        parent = opened(backend)
        with pytest.raises(RefusalError) as refused:
            backend.read_at(parent, "._f", 0, 26)
        assert (refused.value.errno, refused.value.strerror) == (errno.EBUSY, WAITED)
        assert model.cancelled, "the reading was cancelled"
        held.oplock = None
        assert backend.read_at(parent, "._f", 0, 4).data == appledouble_file(None)[:4]
        backend.close(parent)
    # Held by another program twice, then let go of: tried again, and read.
    attempts: list[int] = []

    def held_twice(method: str, arguments: tuple[Any, ...]) -> None:
        """Refuse the reading's open twice with a sharing violation."""
        if method == "open_at" and arguments[1] == "._f" and len(attempts) < 2:
            attempts.append(1)
            raise _SystemError(ERROR_SHARING_VIOLATION, "held", _windows._STATUS_SHARING_VIOLATION)

    pauses: list[float] = []
    patient = WindowsBackend(model, pause=pauses.append, limits=QUICK)
    with no_leaks(model):
        parent = opened(patient)
        model.hook = held_twice
        assert patient.read_at(parent, "._f", 0, 4).size == len(appledouble_file(None))
        model.hook = lambda _method, _arguments: None
        patient.close(parent)
    assert pauses == [0.020, 0.020]


def test_readings_that_no_cancellation_ends_are_abandoned() -> None:
    """A reading that no cancellation ends is abandoned, refused as unread, its handle handed over.

    The readers' waiter is retired; once the system answers, its thread
    closes the handle, and nothing leaks.
    """
    model = Model()
    backend = WindowsBackend(model, limits=SOON)
    stuck = model.file(model.root, "._f")
    stuck.content = appledouble_file(None)
    stuck.oplock = "stuck"
    parent = opened(backend)
    before = dict(model.handles)
    with pytest.raises(RefusalError) as unread:
        backend.read_at(parent, "._f", 0, 26)
    assert (unread.value.errno, unread.value.strerror) == (errno.ETIMEDOUT, UNREAD)
    assert not _windows._READERS, "the readers' waiter that abandoned a reading is retired"
    assert len(model.handles) == len(before) + 1, "the thread holds the reading's handle"
    model.release.set()
    deadline = time.perf_counter() + 5
    while len(model.handles) > len(before) and time.perf_counter() < deadline:
        time.sleep(0.001)
    assert model.handles == before, "the thread closed the handle it was given"
    backend.close(parent)


def test_readings_whose_call_raises_raise() -> None:
    """Whatever the reading raises on the waiter's thread, but the system's failure, is raised."""
    model = Model()
    backend = WindowsBackend(model, limits=QUICK)
    model.file(model.root, "._f").content = b"x"

    def broken(method: str, _arguments: tuple[Any, ...]) -> None:
        """Raise an error that is no failure of the system."""
        if method == "read":
            raise ValueError("broken")

    with no_leaks(model):
        parent = opened(backend)
        model.hook = broken
        with pytest.raises(ValueError, match="broken"):
            backend.read_at(parent, "._f", 0, 1)
        model.hook = lambda _method, _arguments: None
        backend.close(parent)


def registry(
    values: dict[str, list[bytes | int | _windows._SystemError]],
) -> Callable[[str, int], _windows._ValueRead | _windows._ValueNeeds]:
    """A registry that answers each value by the next of its answers, recording each question.

    An ``int`` is the size the value needs (``ERROR_MORE_DATA``), ``bytes``
    the value read whole, a failure is raised; a value without answers is
    absent (``ERROR_FILE_NOT_FOUND``).
    """
    asked: list[tuple[str, int]] = []

    def ask(name: str, capacity: int) -> _windows._ValueRead | _windows._ValueNeeds:
        """The next answer for ``name``."""
        asked.append((name, capacity))
        answers = values.get(name, [])
        if not answers:
            raise _windows._SystemError(2, "The system cannot find the file specified.")
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, _windows._SystemError):
            raise answer
        if isinstance(answer, int):
            return _windows._ValueNeeds(answer)
        return _windows._ValueRead(answer)

    ask.asked = asked  # type: ignore[attr-defined]
    return ask


def multi(*strings: str) -> bytes:
    """A ``REG_MULTI_SZ``: each string and its NUL, then a NUL, in UTF-16 with every unit kept."""
    return "".join(f"{string}\0" for string in [*strings, ""]).encode("utf-16-le", "surrogatepass")


FIRST, SECOND = _windows._PENDING_OPERATIONS


def test_the_reboot_lists_are_read_from_the_registry() -> None:
    """Both values the session manager reads, merged; absent, nothing; either unreadable, None.

    Findings R2 and R3 of the review of 0.4.0: ``PendingFileRenameOperations2``
    is read too, and a value is read at the size the system reports
    (``pcbData`` with ``ERROR_MORE_DATA``), asked again as it grows, up to
    64 MiB, beyond which, or growing without end, it cannot be read. Every
    UTF-16 unit is kept, a lone surrogate included. As the Rust crate's
    ``the_list_of_reboot_operations_is_read``.
    """
    assert _windows._PENDING_OPERATIONS == (
        "PendingFileRenameOperations",
        "PendingFileRenameOperations2",
    )
    assert _windows._SESSION_MANAGER == "SYSTEM\\CurrentControlSet\\Control\\Session Manager"
    assert _windows._reboot_list(registry({})) == []
    both = registry(
        {FIRST: [multi("*1\\??\\C:\\a.tmp", "")], SECOND: [multi("\\??\\C:\\b", "!\\??\\C:\\c")]}
    )
    assert [string for string in _windows._reboot_list(both) or [] if string] == [
        "*1\\??\\C:\\a.tmp",
        "\\??\\C:\\b",
        "!\\??\\C:\\c",
    ]
    # Read at the size reported: asked first at 4,096 bytes, then at 10,000.
    sized = registry({FIRST: [10_000, multi("\\??\\C:\\a\ud800.tmp")]})
    assert "\\??\\C:\\a\ud800.tmp" in (_windows._reboot_list(sized) or [])
    assert sized.asked[:2] == [(FIRST, 4096), (FIRST, 10_000)]  # type: ignore[attr-defined]
    # A size reported that is no larger than the one asked (the value grew and
    # shrank meanwhile): asked again at twice the size.
    shrunk = registry({FIRST: [100, multi("x")]})
    assert _windows._reboot_list(shrunk) == ["x", "", ""]
    assert shrunk.asked[:2] == [(FIRST, 4096), (FIRST, 8192)]  # type: ignore[attr-defined]
    # An odd last byte is no unit.
    assert _windows._reboot_list(registry({FIRST: [multi("ab") + b"\x00"]})) == ["ab", "", ""]
    denied = _windows._SystemError(5, "Access is denied.")
    assert _windows._reboot_list(registry({FIRST: [denied]})) is None
    assert _windows._reboot_list(registry({SECOND: [denied]})) is None
    huge = registry({FIRST: [64 * 1024 * 1024 + 2]})
    assert _windows._reboot_list(huge) is None
    largest = registry({FIRST: [64 * 1024 * 1024, multi("x")]})
    assert _windows._reboot_list(largest) == ["x", "", ""]
    growing = registry({FIRST: [100_000 + size for size in range(0, 18, 2)]})
    assert _windows._reboot_list(growing) is None
    assert len(growing.asked) == 8  # type: ignore[attr-defined]


def test_values_are_never_asked_for_beyond_the_cap() -> None:
    """Every size asked for is clamped to 64 MiB, and a buffer that cannot be made is unreadable.

    The second review of 0.4.0: a value that kept reporting a size no
    larger than the buffer refused was asked for at twice the buffer, again
    and again, without bound. Now the doubling stops at the cap, where the
    attempts run out (unreadable); a size beyond the cap is unreadable at
    once; and a buffer that cannot be made (``MemoryError``), or a size that
    would not fit the call's 32 bits (``OverflowError``), makes the value
    unreadable rather than escaping. As the Rust crate's
    ``the_list_of_reboot_operations_is_read``.
    """
    cap = 64 * 1024 * 1024
    stuck = registry({FIRST: [1]})
    assert _windows._reboot_list(stuck) is None
    sizes = [capacity for _name, capacity in stuck.asked]  # type: ignore[attr-defined]
    assert sizes == [4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288]
    at_the_cap = registry({FIRST: [cap // 2 + 2, 1, 1, 1, 1, 1, 1, 1]})
    assert _windows._reboot_list(at_the_cap) is None
    sizes = [capacity for _name, capacity in at_the_cap.asked]  # type: ignore[attr-defined]
    assert max(sizes) == cap
    assert sizes[:3] == [4096, cap // 2 + 2, cap]
    for raised in (MemoryError(), OverflowError("int too long to convert")):

        def failing(
            name: str, capacity: int, raised: BaseException = raised
        ) -> _windows._ValueRead:
            """No buffer can be made."""
            del name, capacity
            raise raised

        assert _windows._reboot_list(failing) is None, raised


def devices(answers: dict[str | None, list[str | int]]) -> Callable[[str | None, int], str]:
    """A ``QueryDosDeviceW`` that answers each name by the next of its answers.

    An ``int`` is a failure of that Windows code (122: the buffer was too
    small); a name without answers fails with ``ERROR_FILE_NOT_FOUND``.
    """

    def ask(name: str | None, capacity: int) -> str:
        """The next answer for ``name``, its strings each with its NUL, at ``capacity`` units."""
        del capacity
        found = answers.get(name, [2])
        answer = found.pop(0) if len(found) > 1 else found[0]
        if isinstance(answer, int):
            raise _windows._SystemError(answer, "failed")
        return answer

    return ask


def test_dos_devices_name_the_devices_of_the_system() -> None:
    """Every drive and volume and the device it names, whatever the listing's order.

    One rule in both languages (the second review of 0.4.0): the drives
    sorted by their letter, then the names that begin as a volume's in the
    order of their text; every one kept, so that a device named by two
    drives keeps both (Q: and C:), and a volume's name not well formed is
    kept too (an entry through its device is then unreadable); the key of a
    device without its trailing backslash and folded as NTFS folds names,
    so that W: naming ``\\Device\\HarddiskVolume11\\`` names the device that
    E: names; names that are neither a drive nor a volume's (GLOBALROOT,
    UNC, PhysicalDrive0) left out. Asked at 16 Ki units, twice as many while
    the answer does not fit, up to 4 Mi units; a name that cannot be asked
    about any more is passed over; names that cannot be listed are an
    error. As the Rust crate's ``devices_are_mapped_to_drives_and_volumes``.
    """
    volume = "Volume{0b6f5a5e-1b2c-4d3e-8f90-a1b2c3d4e5f6}"
    system = devices(
        {
            None: [
                122,
                122,
                f"Q:\0D:\0{volume}\0Volume{{aaaa}}\0C:\0COM1\0GLOBALROOT\0UNC\0"
                "PhysicalDrive0\0W:\0E:\0X:\0\0",
            ],
            "C:": ["\\Device\\HarddiskVolume3\0\0"],
            "Q:": ["\\Device\\HarddiskVolume3\0\0"],
            "D:": ["\\Device\\CdRom0\0\0"],
            volume: ["\\Device\\HarddiskVolume3\0\0"],
            "Volume{aaaa}": ["\\Device\\HarddiskVolume9\0\0"],
            "W:": ["\\Device\\HarddiskVolume11\\\0\0"],
            "E:": ["\\device\\harddiskvolume11\0\0"],
            "X:": [21],
        }
    )
    assert _windows._dos_devices(system) == [
        ("\\DEVICE\\HARDDISKVOLUME3", "C:"),
        ("\\DEVICE\\CDROM0", "D:"),
        ("\\DEVICE\\HARDDISKVOLUME11", "E:"),
        ("\\DEVICE\\HARDDISKVOLUME3", "Q:"),
        ("\\DEVICE\\HARDDISKVOLUME11", "W:"),
        ("\\DEVICE\\HARDDISKVOLUME3", volume),
        ("\\DEVICE\\HARDDISKVOLUME9", "Volume{aaaa}"),
    ]
    mapped = _windows._dos_devices(system)
    eleven = _pending._openable("\\Device\\HarddiskVolume11\\x.tmp", lambda: mapped, windows=True)
    assert eleven == ["\\\\?\\E:\\x.tmp", "\\\\?\\W:\\x.tmp"]
    assert _pending._openable("\\Device\\HarddiskVolume9\\x", lambda: mapped, windows=True) is None
    alone = devices({None: [f"{volume}\0\0"], volume: ["\\Device\\HarddiskVolume7\0\0"]})
    assert _windows._dos_devices(alone) == [("\\DEVICE\\HARDDISKVOLUME7", volume)]
    empty = devices({None: ["Z:\0\0"], "Z:": ["\0\0"]})
    assert _windows._dos_devices(empty) == []
    with pytest.raises(OSError, match="the DOS devices cannot be read"):
        _windows._dos_devices(devices({None: [5]}))
    asked: list[int] = []

    def never_fits(name: str | None, capacity: int) -> str:
        """An answer that never fits."""
        del name
        asked.append(capacity)
        raise _windows._SystemError(122, "The data area passed to a system call is too small.")

    with pytest.raises(OSError, match="cannot be read"):
        _windows._dos_query(never_fits, None)
    assert asked == [16 * 1024 * 2**step for step in range(9)]
    assert asked[-1] == 4 * 1024 * 1024


@windows_only
@pytest.mark.system_reboot_list
def test_the_registry_and_the_dos_devices_of_the_real_system() -> None:
    """The real calls: a value that is not there, one that is, and the drive of Windows.

    ``RegGetValueW`` of an absent value fails with ``ERROR_FILE_NOT_FOUND``;
    ``BootExecute``, a multi-string that every system has, asked for at two
    bytes, reports the size it needs, and read at that size holds
    ``autocheck``; both lists of reboot operations are read, as a list of
    strings or as unreadable (None), whichever the machine's state gives.
    ``QueryDosDeviceW`` names the device of the system's drive, which the
    map of devices gives back, and through which a ``\\Device\\`` path is
    read as the drive's (nothing is written anywhere).
    """
    if sys.platform == "win32":  # for mypy: the calls are defined on Windows alone
        with pytest.raises(_windows._SystemError) as absent:
            _windows._registry_value("JetsamNoSuchValueAnywhere", 4096)
        assert absent.value.code == 2
        needs = _windows._registry_value("BootExecute", 2)
        assert isinstance(needs, _windows._ValueNeeds)
        assert needs.size > 2
        read = _windows._registry_value("BootExecute", needs.size)
        assert isinstance(read, _windows._ValueRead)
        assert "autocheck" in read.data.decode("utf-16-le", "surrogatepass").lower()
        assert a_list_or_none(_windows._reboot_list(_windows._registry_value))
        drive = os.environ["SYSTEMDRIVE"]
        with pytest.raises(_windows._SystemError) as small:
            _windows._query_dos_device(None, 2)
        assert small.value.code == 122
        device = _windows._dos_query(_windows._query_dos_device, drive)[0]
        assert device.upper().startswith("\\DEVICE\\")
        mapped = _windows._dos_devices(_windows._query_dos_device)
        names = [name.upper() for key, name in mapped if key == _pending._fold(device)]
        assert drive.upper() in names
        assert f"\\\\?\\{drive}\\Windows" in (
            _pending._openable(device + "\\Windows", lambda: mapped) or []
        )


def test_the_roots_of_the_system_on_windows(model: Model) -> None:
    """The drive of the folder of Windows, and of SystemDrive; never a letter written in here."""
    assert _windows._windows_roots(model.windows_directory, {"SystemDrive": "D:"}) == [
        "C:\\",
        "D:\\",
    ]
    model.windows_folder = "E:\\WINNT"
    assert _windows._windows_roots(model.windows_directory, {}) == ["E:\\"]
    # An empty SystemDrive names no drive (finding F8 of the review of 0.4.0).
    assert _windows._windows_roots(model.windows_directory, {"SystemDrive": ""}) == ["E:\\"]

    def failing() -> str:
        """A folder of Windows that cannot be had."""
        raise OSError(5, "denied")

    assert _windows._windows_roots(failing, {"SystemDrive": "C:"}) == ["C:\\"]
    assert _windows._windows_roots(lambda: "", {}) == []


@windows_only
@pytest.mark.system_reboot_list
def test_the_roots_of_the_system_on_the_real_system() -> None:
    """The real system names the drive of Windows, as SystemDrive does; its reboot list is read."""
    roots = _windows._windows_roots(real_system().windows_directory, os.environ)
    assert os.environ["SYSTEMDRIVE"] + "\\" in roots
    # Read through the registry: a list of strings (empty where both values
    # are absent), or None where either cannot be read, as on any machine
    # (defined on Windows alone).
    if sys.platform == "win32":
        assert a_list_or_none(_windows._reboot_list(_windows._registry_value))


@windows_only
def test_oplocks_never_stall_the_reading_of_a_companion(tmp_path: Path) -> None:
    """An oplock another program never lets go of on a ._NAME holds neither reading nor cleaning.

    The owner's decision of 1st December 2026, for the reading of decision
    14: the reading fails (or the deletion that follows it is refused), the
    companion is kept, and the cleaning reports it, all within the bound.
    As the Rust crate's test of the same name.
    """
    root = tree(tmp_path, ["photo.jpg"])
    companion = root / "._photo.jpg"
    companion.write_bytes(appledouble_file(None))
    with oplock_held(companion, GENERIC_READ, OPLOCK_READ | OPLOCK_WRITE | OPLOCK_HANDLE):
        backend = real_backend()

        def read() -> object:
            """Read the head of the companion through the engine."""
            parent = backend.open_dir(str(root))
            try:
                return backend.read_at(parent, "._photo.jpg", 0, 26)
            finally:
                backend.close(parent)

        # The reading answers, or is refused as held by an oplock not let go
        # of (the guest refused it so), within the bound: the open completes
        # at once on the oplock, and the reading is cancelled after the
        # limits of a deletion on a local volume (a tenth of a second, then
        # a second of cancellations at most).
        result, took = bounded(read)
        assert isinstance(result, Excerpt) or (
            isinstance(result, RefusalError) and result.strerror == WAITED
        ), (result, took)
        assert took < BOUND, took
        # Judged eleven minutes from now, once the companion's quiet period
        # (ten minutes) has passed, so that the cleaning reaches the reading.
        cleaned, _took = bounded(
            functools.partial(
                _clean,
                backend,
                root,
                recursive=False,
                unsafe=False,
                remove=True,
                host=None,
                now=time.time_ns() + 660 * 10**9,
            )
        )
        assert isinstance(cleaned, IncompleteCleanError), cleaned
        assert cleaned.cleaned.removed == ()
        (failure,) = cleaned.failures
        assert isinstance(failure, JunkCleanerIOError)
        assert (failure.filename, failure.strerror) == (str(companion), WAITED)
    assert companion.exists()


@windows_only
def test_the_folder_of_windows_is_asked_for_until_it_fits(monkeypatch: pytest.MonkeyPatch) -> None:
    """``GetSystemWindowsDirectoryW`` is asked again, larger, where the buffer was too small.

    And a call that fails raises the system's error. Staged with a stand-in
    for the call (the real one never needs more than its first buffer, and
    never fails), as the Rust crate's ``final_path`` decision is tested.
    """
    calls: list[int] = []

    def growing(buffer: Any, size: int) -> int:
        """Answer the size needed the first time, then the folder."""
        calls.append(size)
        if len(calls) == 1:
            return size + 10
        buffer.value = "C:\\Windows"
        return len("C:\\Windows")

    def failing(buffer: Any, size: int) -> int:
        """Fail, as a call that sets the last error does (0 is its failure)."""
        del buffer, size
        return 0

    system = real_system()
    monkeypatch.setattr(_windows, "_windows_directory_function", lambda: growing)
    assert system.windows_directory() == "C:\\Windows"
    assert calls == [512, 522]
    monkeypatch.setattr(_windows, "_windows_directory_function", lambda: failing)
    with pytest.raises(OSError):  # noqa: PT011 - the system's own error
        system.windows_directory()


def a_list_or_none(values: object) -> bool:
    """Whether ``values`` is what a reading of the live list may give on any machine.

    A list of strings (empty where both values are absent), or None where
    either value cannot be read. What the list holds is the machine's, and
    no test of the live registry asserts it (see ``conftest.py``).
    """
    return values is None or (
        isinstance(values, list) and all(isinstance(value, str) for value in values)
    )


@windows_only
@pytest.mark.system_reboot_list
def test_the_public_judgements_read_the_list_of_the_system(tmp_path: Path) -> None:
    """``classify`` and ``is_junk_file`` read the system's own list, whatever it holds.

    A reading alone: nothing is written to the registry (the value is absent
    on most systems, and only an administrator may write it; the tests that
    need a list inject one). Marked to read the live list (every other test
    sees it empty), it asserts only what holds on any machine: the reading
    (:func:`~junk_cleaner._remove_empty._system_reboot_list`, through
    ``_reboot_list`` and ``_registry_value``) gives a list of strings or
    None; the list prepared from a reading reckons ages from the modification
    time, or, where it cannot be read or an entry cannot be resolved, from
    the newest of a file's times, naming nothing then; and the public
    judgements of a file answer against whatever it is now. Whether a file
    is listed is tested with the lists that the tests inject.
    """
    assert a_list_or_none(_remove_empty._system_reboot_list())
    pending, age_by = _pending_here()
    assert age_by in {"modified", "newest"}
    if age_by == "newest":
        assert not pending, "an unreadable list names nothing"
    file = tmp_path / "a.temp"
    file.write_bytes(b"")
    assert isinstance(_is_junk.classify(file).verdict, _is_junk.Verdict)
    assert isinstance(_is_junk.is_junk_file(file), bool)


#: ``FILE_WRITE_DATA``: a program that holds a file open for writing.
WRITING = 0x0000_0002


def test_bound_deletions_refuse_files_held_open_for_writing(model: Model) -> None:
    """A deletion judged by age or content shares no writing: a file held for writing stays.

    Finding T1 of the review of 0.4.0: FAT, exFAT, ReFS and NTFS before
    Windows 10 1809 update a file's last write time only when the writing
    handle closes, so a ``.tmp`` being written can look old. The bound
    deletion (``unlink_aged``) and its check (``check_deletable_bound``) open
    it sharing reading alone, which a program holding it for writing (and
    sharing everything) refuses: in use, kept. A deletion by name, and its
    check, share writing, and go through. As the Rust crate's
    ``bound_deletions_refuse_files_held_open_for_writing``.
    """
    backend = WindowsBackend(model, pause=lambda _seconds: None)
    moment = filetime(1_700_000_000 * 1_000_000_000)
    for name in ("a.tmp", "b.temp"):
        model.file(model.root, name).times = (moment, 0, moment, moment)
    children = model.root.children or {}
    writer = model.hold(children["a.tmp"], WRITING, 7)
    other = model.hold(children["b.temp"], WRITING, 7)
    parent = opened(backend)
    backend.check_deletable(parent, "a.tmp")
    with pytest.raises(RefusalError) as foreseen:
        backend.check_deletable_bound(parent, "a.tmp")
    assert foreseen.value.strerror == IN_USE
    judged = backend.stat_at(parent, "a.tmp")
    with pytest.raises(HeldOpenError) as refused:
        backend.unlink_aged(parent, "a.tmp", judged, judged.newest)
    assert (refused.value.errno, refused.value.strerror) == (errno.EBUSY, IN_USE)
    assert "a.tmp" in children
    # Any other failure of the bound open is the system's own.
    with pytest.raises(FileNotFoundError):
        backend.unlink_aged(parent, "missing.tmp", judged, judged.newest)
    backend.check_deletable_bound(parent, "missing\\name")
    backend.check_deletable(parent, "b.temp")
    model.close(writer)
    backend.check_deletable_bound(parent, "a.tmp")
    backend.unlink_aged(parent, "a.tmp", judged, judged.newest)
    assert "a.tmp" not in children
    backend.unlink_at(parent, "b.temp", backend.stat_at(parent, "b.temp"))
    assert "b.temp" not in children
    model.close(other)
    backend.close(parent)


def test_bound_checks_foresee_lingering_files_on_classic_volumes() -> None:
    """On a classic volume the bound check, as the other, looks for a file that would linger."""
    model = Model(posix=False)
    backend = WindowsBackend(model, pause=lambda _seconds: None)
    held = model.file(model.root, "a.tmp")
    parent = opened(backend)
    reader = model.hold(held, READ_LIKE, 7)
    with pytest.raises(RefusalError) as lingers:
        backend.check_deletable_bound(parent, "a.tmp")
    assert lingers.value.strerror == LINGERING
    model.close(reader)
    backend.check_deletable_bound(parent, "a.tmp")
    backend.close(parent)


def test_abandoned_calls_are_bounded_within_a_walk() -> None:
    """After a few abandoned calls, a walk refuses its further readings and deletions at once.

    Finding F16 of the review of 0.4.0: a call that no cancellation ends is
    abandoned, its thread left waiting; each one counts against the walk
    (the parent of the target and every folder below it share one count),
    and once :data:`_windows._ABANDONED_LIMIT` are spent, no call is made:
    the deletion or reading is refused as ``WAITED``, and no thread is
    started. As the Rust crate's ``abandoned_calls_are_bounded_within_a_walk``.
    """
    assert [_windows._within_budget(spent) for spent in range(5)] == [
        True,
        True,
        True,
        False,
        False,
    ]
    model = Model()
    backend = WindowsBackend(model, limits=SOON)
    stuck = model.file(model.root, "a.temp")
    stuck.oplock = "stuck"
    sub = model.folder(model.root, "sub")
    model.file(sub, "b.temp")
    model.file(sub, "c.temp").content = b"data"
    parent = opened(backend)
    child = backend.open_dir_at(parent, "sub")
    assert child.abandoned is parent.abandoned
    other = backend.open_dir("/model")
    assert other.abandoned is not parent.abandoned, "another walk counts on its own"
    backend.close(other)
    with pytest.raises(RefusalError) as unanswered:
        backend.unlink_at(parent, "a.temp")
    assert unanswered.value.strerror == UNANSWERED
    assert parent.abandoned == [1]
    child.abandoned[0] = _windows._ABANDONED_LIMIT
    asked = recording(model)
    with pytest.raises(RefusalError) as waited:
        backend.unlink_at(child, "b.temp")
    assert (waited.value.errno, waited.value.strerror) == (errno.EBUSY, WAITED)
    with pytest.raises(RefusalError) as unread:
        backend.read_at(child, "c.temp", 0, 4)
    assert (unread.value.errno, unread.value.strerror) == (errno.EBUSY, WAITED)
    assert "set_information" not in asked
    assert "read" not in asked
    assert sorted(sub.children or {}) == ["b.temp", "c.temp"]
    model.release.set()
    backend.close(child)
    backend.close(parent)


def test_abandoned_readings_count_against_the_walk() -> None:
    """A reading that no cancellation ends counts against the walk, as a deletion does."""
    model = Model()
    backend = WindowsBackend(model, limits=SOON)
    model.file(model.root, "a.temp").content = b"data"
    parent = opened(backend)
    gate = threading.Event()

    def stalled(method: str, _arguments: tuple[Any, ...]) -> None:
        """Hold every reading until the test lets it go."""
        if method == "read":
            gate.wait(5)

    model.hook = stalled
    with pytest.raises(RefusalError) as unread:
        backend.read_at(parent, "a.temp", 0, 4)
    assert unread.value.strerror == UNREAD
    assert parent.abandoned == [1]
    gate.set()
    backend.close(parent)


@windows_only
def test_bound_deletions_refuse_files_held_open_for_writing_on_windows(tmp_path: Path) -> None:
    """On the real system, a .tmp that a program holds open for writing is kept by a bound deletion.

    The program shares everything (deletion included), so a deletion by name
    goes through; the deletion bound to the file as it was judged shares
    reading alone, and is refused as in use (finding T1 of the review of
    0.4.0). Nothing outside the test's folder is touched.
    """
    for name in ("a.tmp", "b.tmp"):
        (tmp_path / name).write_bytes(b"being written")
    backend = real_backend()
    with held_for_writing(tmp_path / "a.tmp"), held_for_writing(tmp_path / "b.tmp"):
        parent = backend.open_dir(str(tmp_path))
        try:
            with pytest.raises(RefusalError) as foreseen:
                backend.check_deletable_bound(parent, "a.tmp")
            assert foreseen.value.strerror == IN_USE
            judged = backend.stat_at(parent, "a.tmp")
            with pytest.raises(HeldOpenError) as refused:
                backend.unlink_aged(parent, "a.tmp", judged, judged.newest)
            assert (refused.value.errno, refused.value.strerror) == (errno.EBUSY, IN_USE)
            backend.check_deletable(parent, "b.tmp")
            backend.unlink_at(parent, "b.tmp", backend.stat_at(parent, "b.tmp"))
        finally:
            backend.close(parent)
    assert (tmp_path / "a.tmp").exists()
    assert not (tmp_path / "b.tmp").exists()


@contextmanager
def held_for_writing(path: Path) -> Iterator[None]:
    """Hold the file ``path`` for the block as a program writing it would, sharing everything."""
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer, u32 = ctypes.c_void_p, ctypes.c_uint32
        kernel32.CreateFileW.restype = pointer
        kernel32.CreateFileW.argtypes = (ctypes.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
        kernel32.CloseHandle.argtypes = (pointer,)
        # FILE_WRITE_DATA; every sharing; OPEN_EXISTING.
        handle = kernel32.CreateFileW(str(path), WRITING, 7, None, 3, 0, None)
        assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
        try:
            yield
        finally:
            kernel32.CloseHandle(handle)
    else:
        pytest.skip("needs the Windows system itself")
