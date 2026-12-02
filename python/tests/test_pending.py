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

import pytest

from junk_cleaner._pending import (
    _NO_PENDING,
    UNKNOWN,
    _openable,
    _path_key,
    _Pending,
    _pending_paths,
    _prepare,
    _strip_markers,
    _system_devices,
    _upper,
)
from junk_cleaner._remove_empty import PathBackend

WINDOWS = sys.platform == "win32"

#: The DOS devices of a system, as the Windows engine maps them (upper case).
DEVICES = {
    "\\DEVICE\\HARDDISKVOLUME3": "C:",
    "\\DEVICE\\HARDDISKVOLUME7": "Volume{0b6f5a5e-1b2c-4d3e-8f90-a1b2c3d4e5f6}",
}


def no_devices() -> dict[str, str]:
    """A system on which the DOS devices may not be asked for: a test fails if they are."""
    raise AssertionError("the DOS devices were asked for")


def test_markers_are_stripped_in_any_order() -> None:
    """``*N``, ``!`` and ``@`` are taken off as long as one is there, in any order and number.

    As the Rust crate's ``markers_are_stripped_in_any_order``: ``*`` and one
    or more digits (Windows 10 22H2 and 11 write ``*1`` and ``*2`` before a
    source), ``!`` (replace the existing file), ``@``; a ``*`` without a
    digit is no marker.
    """
    path = "\\??\\C:\\Temp\\a.tmp"
    for marked in (
        path,
        "*1" + path,
        "*2" + path,
        "*12" + path,
        "!" + path,
        "@" + path,
        "*1!" + path,
        "!*1" + path,
        "@!*3@" + path,
        "*1*2" + path,
    ):
        assert _strip_markers(marked) == path, marked
    assert _strip_markers("*" + path) == "*" + path
    assert _strip_markers("*x" + path) == "*x" + path
    assert _strip_markers("") == ""
    assert _strip_markers("*1!@") == ""


def test_the_multi_string_is_parsed() -> None:
    """The strings of the values: empty ones dropped, markers taken off, bare markers dropped.

    As the Rust crate's ``the_multi_string_is_parsed``.
    """
    values = [
        "*1\\??\\C:\\Temp\\nsa1.tmp",
        "",
        "!\\??\\C:\\Program Files\\App\\lib.dll",
        "\\??\\C:\\old.txt",
        "@\\??\\C:\\gone.txt",
        "",
        "",
    ]
    assert _pending_paths(values) == [
        "\\??\\C:\\Temp\\nsa1.tmp",
        "\\??\\C:\\Program Files\\App\\lib.dll",
        "\\??\\C:\\old.txt",
        "\\??\\C:\\gone.txt",
    ]
    assert _pending_paths([]) == []
    assert _pending_paths(["", ""]) == []
    assert _pending_paths(["!", "*1", "@!"]) == []


@pytest.mark.parametrize(
    ("listed", "openable"),
    [
        ("\\??\\C:\\Temp\\a.tmp", "\\\\?\\C:\\Temp\\a.tmp"),
        ("\\??\\c:\\x", "\\\\?\\c:\\x"),
        ("\\DosDevices\\C:\\Temp\\a.tmp", "\\\\?\\C:\\Temp\\a.tmp"),
        ("\\dosdevices\\D:\\a", "\\\\?\\D:\\a"),
        ("\\GLOBAL??\\C:\\a", "\\\\?\\C:\\a"),
        ("\\??\\UNC\\server\\share\\a.tmp", "\\\\?\\UNC\\server\\share\\a.tmp"),
        ("\\??\\unc\\server\\share", "\\\\?\\UNC\\server\\share"),
        ("\\Device\\Mup\\server\\share\\a.tmp", "\\\\?\\UNC\\server\\share\\a.tmp"),
        ("\\device\\mup\\server", "\\\\?\\UNC\\server"),
        ("\\Device\\HarddiskVolume3\\Temp\\a.tmp", "\\\\?\\C:\\Temp\\a.tmp"),
        ("\\DEVICE\\harddiskvolume3", "\\\\?\\C:\\"),
        (
            "\\Device\\HarddiskVolume7\\a.tmp",
            "\\\\?\\Volume{0b6f5a5e-1b2c-4d3e-8f90-a1b2c3d4e5f6}\\a.tmp",
        ),
        ("\\??\\", None),
        ("\\??\\UNC\\", None),
        ("\\Device\\Mup\\", None),
        ("\\Device\\", None),
        ("\\Device\\HarddiskVolume9\\a.tmp", None),
        ("\\Device\\HarddiskVolume33\\a.tmp", None),
        ("C:\\Temp\\a.tmp", "\\\\?\\C:\\Temp\\a.tmp"),
        ("z:\\a.tmp", "\\\\?\\z:\\a.tmp"),
        ("\\\\?\\C:\\a.tmp", "\\\\?\\C:\\a.tmp"),
        ("\\\\.\\C:\\a.tmp", "\\\\?\\C:\\a.tmp"),
        ("\\\\?\\UNC\\server\\share", "\\\\?\\UNC\\server\\share"),
        ("\\\\server\\share\\a.tmp", "\\\\?\\UNC\\server\\share\\a.tmp"),
        ("\\\\server\\share", "\\\\?\\UNC\\server\\share"),
        ("Temp\\a.tmp", None),
        ("C:Temp\\a.tmp", None),
        ("1:\\a.tmp", None),
        ("\u00e9:\\a.tmp", None),
        ("C;\\a.tmp", None),
        ("C:/a.tmp", None),
        ("\\\\?\\", None),
        ("\\\\.\\", None),
        ("\\\\?\\UNC\\", None),
        ("\\\\server", None),
        ("\\\\server\\", None),
        ("\\\\\\share\\a.tmp", None),
        ("*x\\??\\C:\\a.tmp", None),
    ],
)
def test_listed_paths_are_read_as_the_session_manager_reads_them(
    listed: str, openable: str | None
) -> None:
    """Each NT or Win32 form becomes the Win32 path by which it is examined; anything else not.

    ``\\??\\``, ``\\DosDevices\\`` and ``\\GLOBAL??\\`` (in any ASCII case),
    a share through ``UNC`` or ``\\Device\\Mup``, a device through the drive
    or volume that names it; a Win32 path (a drive's, a verbatim or a device
    path, a share's) names its file too. A device that none names, a
    relative path, a drive's relative path, a share without a server or a
    share, or a prefix with nothing after it,
    cannot be read. As the Rust crate's
    ``every_form_of_an_entry_is_resolved_or_refused``.
    """
    assert _openable(listed, lambda: DEVICES, windows=True) == openable
    assert _openable(listed, lambda: DEVICES, windows=False) == openable


def test_devices_are_asked_for_only_where_a_path_needs_them() -> None:
    """The DOS devices are asked for by a ``\\Device\\`` path alone; POSIX paths off Windows.

    Off Windows, where only the tests give a list, an absolute POSIX path is
    taken as written; on Windows it cannot be read.
    """
    assert _openable("\\??\\C:\\a", no_devices, windows=True) == "\\\\?\\C:\\a"
    assert _openable("\\Device\\Mup\\s\\x", no_devices) == "\\\\?\\UNC\\s\\x"
    assert _openable("/srv/data/a.tmp", no_devices, windows=False) == "/srv/data/a.tmp"
    assert _openable("/srv/data/a.tmp", no_devices, windows=True) is None
    assert _openable("\\Device\\HarddiskVolume3\\a") is None, "no devices by default"


def test_the_system_devices_are_the_platforms() -> None:
    """On Windows the DOS devices of the system name its drive; elsewhere there are none."""
    devices = _system_devices()
    if WINDOWS:
        assert os.environ["SYSTEMDRIVE"].upper() in {name.upper() for name in devices.values()}
    else:
        assert devices == {}
    # Off Windows no device is mapped, so a device's path cannot be read.
    listed = _prepare(PathBackend(), ["\\Device\\HarddiskVolume3\\a.tmp"], windows=True)
    if not WINDOWS:
        assert listed == (_NO_PENDING, "newest")


def test_paths_are_compared_as_windows_compares_them() -> None:
    """Keys without regard to case, separators or prefix, by UTF-16 units, surrogates kept.

    A character whose upper case is two characters (``ß``) stays as it is,
    as NTFS keeps it; a lone surrogate, which no case changes, is kept and
    compared as it is, never through a replacement character (finding PY-F4
    of the review of 0.4.0). As the Rust crate's
    ``paths_are_compared_as_windows_compares_them``.
    """
    key = _path_key
    assert key("\\??\\C:\\Temp\\nsa1.tmp") == "C:\\TEMP\\NSA1.TMP"
    assert key("\\\\?\\c:\\temp\\NSA1.tmp") == key("\\??\\C:\\Temp\\nsa1.tmp")
    assert key("\\DosDevices\\c:\\temp\\nsa1.tmp") == "C:\\TEMP\\NSA1.TMP"
    assert key("C:/Temp/nsa1.tmp") == key("C:\\Temp\\nsa1.tmp")
    assert key("\\??\\UNC\\Server\\Share\\x.tmp") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("\\\\?\\unc\\server\\share\\x.tmp") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("\\\\server\\share\\x.tmp\\") == "\\\\SERVER\\SHARE\\X.TMP"
    assert key("C:\\Temp\\été.tmp") == "C:\\TEMP\\ÉTÉ.TMP"
    assert key("C:\\Straße") == "C:\\STRAßE"
    assert key("C:\\Temp\\a.tmp") != key("C:\\Temp\\b.tmp")
    lone = "C:\\Temp\\a\ud800.tmp"
    assert key(lone) == "C:\\TEMP\\A\ud800.TMP"
    assert key(lone) != key("C:\\Temp\\a\ud801.tmp")
    assert key(lone) != key("C:\\Temp\\a\ufffd.tmp")
    assert _upper("ß\ud800aé") == "ß\ud800AÉ"


def test_files_are_held_by_identity_or_path() -> None:
    """A file is held by its identity, both parts known, or by the key of its final path.

    An empty list holds nothing, and asks for no path. As the Rust crate's
    ``files_are_held_by_identity_or_path``.
    """

    def identity(path: str) -> tuple[int | None, int | None] | None:
        """The identity of the first listed path; none for the other."""
        return (1, 5) if path == "\\\\?\\C:\\Temp\\nsa1.tmp" else None

    pending = _Pending.of(["\\\\?\\C:\\Temp\\nsa1.tmp", "\\\\?\\C:\\gone.tmp"], identity)
    assert pending
    assert not pending.directories

    def nowhere() -> str | None:
        """No final path."""
        return None

    assert pending.holds((1, 5), nowhere)
    # A known identity that is not listed, and no final path: not listed (no
    # listed path is a folder). An identity of which a part is unknown, and
    # no final path: it cannot be told, so it is taken to be listed.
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
        """The long final path of the short name; none for others."""
        if path == "\\\\?\\C:\\PROGRA~1\\App\\lib.dll":
            return "\\\\?\\C:\\Program Files\\App\\lib.dll"
        return None

    resolved = _Pending.resolved(["\\\\?\\C:\\PROGRA~1\\App\\lib.dll"], lambda _: None, canonical)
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


def test_listed_folders_hold_what_they_contain() -> None:
    """A file inside a folder that the list names is held, however deep, and nothing beside it.

    By its final path, which lies inside the listed folder's; where the
    final path cannot be had, a file of known identity is taken to be held
    if any listed path was examined as a folder (it fails closed), and not
    otherwise. As the Rust crate's ``listed_folders_hold_what_they_contain``
    (finding F11 of the review of 0.4.0).
    """
    folder = _Pending.resolved(
        ["\\\\?\\C:\\Staged", "\\\\?\\C:\\Temp\\a.tmp"],
        lambda _: None,
        lambda _: None,
        lambda path: path.endswith("Staged"),
    )
    assert folder.directories
    assert folder.holds((1, 1), lambda: "C:\\Staged\\lib.dll")
    assert folder.holds((1, 1), lambda: "c:\\staged\\deep\\er\\lib.dll")
    assert folder.holds((1, 1), lambda: "C:\\Staged")
    assert not folder.holds((1, 1), lambda: "C:\\StagedAlso\\lib.dll")
    assert not folder.holds((1, 1), lambda: "C:\\Temp\\b.tmp")
    assert folder.holds((1, 1), lambda: None), "a folder is listed: it cannot be told"
    files = _Pending.resolved(["\\\\?\\C:\\Temp\\a.tmp"], lambda _: None, lambda _: None)
    assert not files.holds((1, 1), lambda: None)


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
    pending, by = _prepare(backend, ["*1\\??\\" + str(file), ""])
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
    plain, _by = _prepare(backend, [str(file)], windows=False)
    assert plain.holds(identity, lambda: None) or WINDOWS
    assert os.path.exists(file)
    # A folder listed holds what it contains; it is examined as a folder.
    folder, _by = _prepare(backend, [str(tmp_path)], windows=False)
    assert folder.directories or WINDOWS
    assert folder.holds((None, 1), lambda: str(file)) or WINDOWS


def test_lists_that_cannot_be_read_fail_closed() -> None:
    """One entry that cannot be read makes the whole list unreadable, as a registry failure does.

    A drive's relative path, a relative one, a device that no drive names,
    devices that cannot be listed: the list names nothing, and the call's ages fall back
    to the newest time (with the unsafe option suspended). The devices are
    asked for once, and only where a path needs them. As the Rust crate's
    ``lists_that_cannot_be_read_fail_closed``.
    """
    backend = PathBackend()
    unreadable = (_NO_PENDING, "newest")
    good = "*1\\??\\C:\\Temp\\a.tmp"
    assert _prepare(backend, [good, "C:Temp\\b.tmp"], no_devices, windows=True) == unreadable
    assert _prepare(backend, [good, "Temp\\b.tmp"], no_devices, windows=True) == unreadable
    unmapped = "\\Device\\HarddiskVolume9\\x.tmp"
    assert _prepare(backend, [good, unmapped], lambda: DEVICES, windows=True) == unreadable

    def unlisted() -> dict[str, str]:
        """Devices that cannot be listed."""
        raise OSError(5, "denied")

    mapped = "\\Device\\HarddiskVolume3\\Temp\\c.tmp"
    assert _prepare(backend, [good, mapped], unlisted, windows=True) == unreadable
    asked: list[int] = []

    def devices() -> dict[str, str]:
        """The devices, counting the questions."""
        asked.append(1)
        return DEVICES

    pending, by = _prepare(backend, [good, mapped, mapped, ""], devices, windows=True)
    assert by == "modified"
    assert asked == [1]
    assert pending.holds((None, None), lambda: "C:\\TEMP\\C.TMP")
    assert pending.holds((None, None), lambda: "c:\\temp\\a.tmp")
