# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of junk_cleaner._pending: the list of the files that Windows renames
# or deletes at its next start, parsed, compared and consulted as the Rust
# crate's src/pending.rs does.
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

"""Tests of junk_cleaner._pending, the twins of the Rust crate's ``pending`` tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from junk_cleaner._pending import (
    _NO_PENDING,
    UNKNOWN,
    _openable,
    _path_key,
    _Pending,
    _pending_paths,
    _prepare,
)
from junk_cleaner._remove_empty import PathBackend

WINDOWS = sys.platform == "win32"


def test_the_multi_string_is_parsed() -> None:
    """The strings that winreg gives: empty ones dropped, a leading "!" taken off.

    As the Rust crate's ``the_multi_string_is_parsed``, whose multi-string
    winreg gives as a list.
    """
    values = [
        "\\??\\C:\\Temp\\nsa1.tmp",
        "",
        "!\\??\\C:\\Program Files\\App\\lib.dll",
        "\\??\\C:\\old.txt",
        "",
        "",
    ]
    assert _pending_paths(values) == [
        "\\??\\C:\\Temp\\nsa1.tmp",
        "\\??\\C:\\Program Files\\App\\lib.dll",
        "\\??\\C:\\old.txt",
    ]
    assert _pending_paths([]) == []
    assert _pending_paths(["", ""]) == []
    assert _pending_paths(["!"]) == []


def test_paths_are_compared_as_windows_compares_them() -> None:
    """Keys without regard to case, separators or prefix; a listed path examined verbatim.

    As the Rust crate's ``paths_are_compared_as_windows_compares_them``.
    """
    key = _path_key
    assert key("\\??\\C:\\Temp\\nsa1.tmp") == "C:\\TEMP\\NSA1.TMP"
    assert key("\\\\?\\c:\\temp\\NSA1.tmp") == key("\\??\\C:\\Temp\\nsa1.tmp")
    assert key("C:/Temp/nsa1.tmp") == key("C:\\Temp\\nsa1.tmp")
    assert key("\\??\\UNC\\Server\\Share\\x.tmp") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("\\\\?\\unc\\server\\share\\x.tmp") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("\\\\server\\share\\x.tmp\\") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("C:\\Temp\\été.tmp") == "C:\\TEMP\\ÉTÉ.TMP"
    assert key("C:\\Temp\\a.tmp") != key("C:\\Temp\\b.tmp")
    assert _openable("\\??\\C:\\Temp\\a.tmp") == "\\\\?\\C:\\Temp\\a.tmp"
    assert _openable("/var/a.tmp") == "/var/a.tmp"


def test_files_are_held_by_identity_or_path() -> None:
    """A file is held by its identity, both parts known, or by the key of its final path.

    An empty list holds nothing, and asks for no path. As the Rust crate's
    ``files_are_held_by_identity_or_path``.
    """

    def identity(path: str) -> tuple[int | None, int | None] | None:
        """The identity of the first listed path, examined verbatim; none for the other."""
        return (1, 5) if path == "\\\\?\\C:\\Temp\\nsa1.tmp" else None

    pending = _Pending.of(["\\??\\C:\\Temp\\nsa1.tmp", "\\??\\C:\\gone.tmp"], identity)
    assert pending

    def nowhere() -> str | None:
        """No final path."""
        return None

    assert pending.holds((1, 5), nowhere)
    # A known identity that is not listed, and no final path: not listed. An
    # identity of which a part is unknown, and no final path: it cannot be
    # told, so it is taken to be listed (fail closed).
    assert not pending.holds((1, 6), nowhere)
    assert pending.holds((1, None), nowhere)
    assert pending.holds((None, 5), nowhere)
    assert pending.holds((None, None), nowhere)
    # With a final path, the path decides where the identity cannot.
    assert not pending.holds((None, None), lambda: "C:\\kept.tmp")
    assert pending.holds((2, 9), lambda: "c:\\gone.TMP")
    assert not pending.holds((2, 9), lambda: "c:\\kept.tmp")
    # A listed path resolved to its final path (an 8.3 short name, a link)
    # names that final path too.

    def canonical(path: str) -> str | None:
        """The long final path of the short name, examined verbatim; none for others."""
        if path == "\\\\?\\C:\\PROGRA~1\\App\\lib.dll":
            return "\\\\?\\C:\\Program Files\\App\\lib.dll"
        return None

    resolved = _Pending.resolved(["\\??\\C:\\PROGRA~1\\App\\lib.dll"], lambda _: None, canonical)
    assert resolved.holds((None, None), lambda: "C:\\Program Files\\App\\LIB.DLL")
    assert resolved.holds((None, None), lambda: "C:\\PROGRA~1\\App\\lib.dll")
    calls: list[int] = []

    def ask() -> str | None:
        """Count the questions, and give no final path."""
        calls.append(1)
        return None

    assert not _NO_PENDING.holds((1, 5), ask)
    assert calls == [], "an empty list asks for no path"
    assert not pending.holds((3, 3), ask)
    assert calls == [1]
    assert not _NO_PENDING
    assert UNKNOWN == (None, None)


def test_lists_are_prepared_or_fall_back(tmp_path: Path) -> None:
    """An absent list is empty; an unreadable one makes ages fall back; a list is examined.

    A listed path in the NT form is examined verbatim, which on POSIX names
    nothing; its final path matches all the same. On Windows the path-based
    backend gives no identity, so a file with no final path either cannot be
    told from a listed one, and is held (it fails closed). As the Rust
    crate's ``lists_are_prepared_or_fall_back``.
    """
    backend = PathBackend()
    assert _prepare(backend, []) == (_NO_PENDING, "modified")
    assert _prepare(backend, None) == (_NO_PENDING, "newest")
    file = tmp_path / "nsa1.tmp"
    file.write_bytes(b"")
    pending, by = _prepare(backend, ["\\??\\" + str(file), ""])
    assert by == "modified"
    meta = backend.stat_path(str(file))
    identity = (meta.device, meta.inode)
    if WINDOWS:
        # Held by its identity where the backend gives one, and otherwise
        # because nothing can tell it from a listed file (it fails closed).
        assert pending.holds(identity, lambda: None), "unknown, and no final path: held"
    else:
        assert not pending.holds(identity, lambda: None), "a POSIX path is not opened verbatim"
    assert pending.holds(identity, lambda: str(file))
    # A POSIX path written as it is is examined, and held by its identity.
    plain, _by = _prepare(backend, [str(file)])
    assert plain.holds(identity, lambda: None) or WINDOWS
    assert os.path.exists(file)
