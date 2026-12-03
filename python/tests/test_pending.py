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

import hashlib
import os
import sys
from pathlib import Path

import pytest

from junk_cleaner._backend import Meta
from junk_cleaner._pending import (
    _NO_PENDING,
    UNKNOWN,
    Devices,
    _fold,
    _openable,
    _path_key,
    _Pending,
    _pending_paths,
    _prepare,
    _strip_markers,
    _system_devices,
    _upcase,
    _well_formed_volume,
)
from junk_cleaner._remove_empty import PathBackend

WINDOWS = sys.platform == "win32"

#: A well-formed volume's DOS name.
VOLUME = "Volume{0b6f5a5e-1b2c-4d3e-8f90-a1b2c3d4e5f6}"

#: The DOS devices of a system, as the Windows engine maps them (keys folded).
DEVICES: Devices = [
    ("\\DEVICE\\HARDDISKVOLUME3", "C:"),
    ("\\DEVICE\\HARDDISKVOLUME7", VOLUME),
]


def no_devices() -> Devices:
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
        ("\\??\\C:\\Temp\\a.tmp", ["\\\\?\\C:\\Temp\\a.tmp"]),
        ("\\??\\c:\\x", ["\\\\?\\c:\\x"]),
        ("\\DosDevices\\C:\\Temp\\a.tmp", ["\\\\?\\C:\\Temp\\a.tmp"]),
        ("\\dosdevices\\D:\\a", ["\\\\?\\D:\\a"]),
        ("\\GLOBAL??\\C:\\a", ["\\\\?\\C:\\a"]),
        ("\\??\\UNC\\server\\share\\a.tmp", ["\\\\?\\UNC\\server\\share\\a.tmp"]),
        ("\\??\\unc\\server\\share", ["\\\\?\\UNC\\server\\share"]),
        ("\\Device\\Mup\\server\\share\\a.tmp", ["\\\\?\\UNC\\server\\share\\a.tmp"]),
        ("\\device\\mup\\server", ["\\\\?\\UNC\\server"]),
        ("\\Device\\HarddiskVolume3\\Temp\\a.tmp", ["\\\\?\\C:\\Temp\\a.tmp"]),
        ("\\DEVICE\\harddiskvolume3", ["\\\\?\\C:\\"]),
        ("\\Device\\HarddiskVolume7\\a.tmp", [f"\\\\?\\{VOLUME}\\a.tmp"]),
        ("\\??\\", None),
        ("\\??\\UNC\\", None),
        ("\\Device\\Mup\\", None),
        ("\\Device\\", None),
        ("\\Device\\HarddiskVolume9\\a.tmp", None),
        ("\\Device\\HarddiskVolume33\\a.tmp", None),
        ("C:\\Temp\\a.tmp", ["\\\\?\\C:\\Temp\\a.tmp"]),
        ("z:\\a.tmp", ["\\\\?\\z:\\a.tmp"]),
        ("\\\\?\\C:\\a.tmp", ["\\\\?\\C:\\a.tmp"]),
        ("\\\\.\\C:\\a.tmp", ["\\\\?\\C:\\a.tmp"]),
        ("\\\\?\\UNC\\server\\share", ["\\\\?\\UNC\\server\\share"]),
        ("\\\\server\\share\\a.tmp", ["\\\\?\\UNC\\server\\share\\a.tmp"]),
        ("\\\\server\\share", ["\\\\?\\UNC\\server\\share"]),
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
    listed: str, openable: list[str] | None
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
    assert _openable("\\??\\C:\\a", no_devices, windows=True) == ["\\\\?\\C:\\a"]
    assert _openable("\\Device\\Mup\\s\\x", no_devices) == ["\\\\?\\UNC\\s\\x"]
    assert _openable("/srv/data/a.tmp", no_devices, windows=False) == ["/srv/data/a.tmp"]
    assert _openable("/srv/data/a.tmp", no_devices, windows=True) is None
    assert _openable("\\Device\\HarddiskVolume3\\a") is None, "no devices by default"


def test_the_system_devices_are_the_platforms() -> None:
    """On Windows the DOS devices of the system name its drive; elsewhere there are none."""
    devices = _system_devices()
    if WINDOWS:
        assert os.environ["SYSTEMDRIVE"].upper() in {name.upper() for _key, name in devices}
    else:
        assert devices == []
    # Off Windows no device is mapped, so a device's path cannot be read.
    listed = _prepare(PathBackend(), ["\\Device\\HarddiskVolume3\\a.tmp"], windows=True)
    if not WINDOWS:
        assert listed == (_NO_PENDING, "newest")


def test_the_table_of_upper_cases_is_ntfss() -> None:
    """The table by which names are compared is NTFS's ``$UpCase`` of Windows 7 and later.

    Built from the rows that ntfs-3g reconstructs (generated by
    ``.agent/scripts/upcase-table.py``): its 65,536 units, little-endian,
    have the MD5 sum that ntfs-3g's ``unistr.c`` gives of the ``$UpCase``
    that Windows 8 writes (equal to Windows 7's), and the FNV-1a sum that
    the Rust crate's test checks of its own table, so that the two
    languages compare names by one table, whatever their versions of
    Unicode (the second review of 0.4.0). Some units, checked one by one:
    ASCII and Latin-1, ``ß`` (no upper case of one unit), ``ÿ`` to ``Ÿ``,
    the dotless i (U+0131, none in NTFS's table), the iota subscript folds of
    Greek, the final sigma (Windows 7 keeps it), the truncated row of
    U+1D79, the surrogates (their own), and a character outside the Basic
    Multilingual Plane. As the Rust crate's ``the_table_of_upper_cases_is_ntfss``.
    """
    table = _upcase()
    assert len(table) == 65536
    raw = b"".join(unit.to_bytes(2, "little") for unit in table)
    assert hashlib.md5(raw).hexdigest() == "7ff498a44e45e77374cc7c962b1b92f2"  # noqa: S324
    value = 0xCBF29CE484222325
    for byte in raw:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    assert value == 0x48ED4531E9399927
    for unit, upper in [
        (0x61, 0x41),
        (0x7A, 0x5A),
        (0xE9, 0xC9),
        (0xDF, 0xDF),
        (0xFF, 0x178),
        (0x131, 0x131),
        (0x1F80, 0x1F88),
        (0x1FB3, 0x1FBC),
        (0x3C2, 0x3C2),
        (0x3C3, 0x3A3),
        (0x1D79, 0xA77D),
        (0xD800, 0xD800),
        (0xDFFF, 0xDFFF),
        (0xFF41, 0xFF21),
    ]:
        assert table[unit] == upper, hex(unit)
    assert _fold("aß\ud800\U0001d41a\u03c2") == "Aß\ud800\U0001d41a\u03c2"


def test_paths_are_compared_as_ntfs_compares_names() -> None:
    """Keys without regard to case, separators or prefix, by UTF-16 units, surrogates kept.

    Through NTFS's table of upper cases, one unit for one (see
    :func:`test_the_table_of_upper_cases_is_ntfss`): ``ß`` stays as it is,
    as NTFS keeps it; a lone surrogate, which no case changes, is kept and
    compared as it is, never through a replacement character (finding PY-F4
    of the review of 0.4.0). As the Rust crate's
    ``paths_are_compared_as_ntfs_compares_names``.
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
    assert _fold("ß\ud800aé") == "ß\ud800AÉ"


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


def test_listed_paths_are_made_final() -> None:
    """Every listed path is made final, a file of known identity too.

    A file put in its place later, under the listed name, has another
    identity, and its final path alone shows that the list names it (the
    continuous integration of the second hostile review of 0.4.0 ran under
    ``RUNNER~1``, and such a file went). Each is asked once where it
    resolves. As the Rust crate's ``listed_paths_are_made_final``.
    """
    asked: list[str] = []

    def canonical(path: str) -> str | None:
        """Count the questions, and give the long final path of each."""
        asked.append(path)
        return path.replace("PROGRA~1", "Program Files")

    identities = {"\\\\?\\C:\\PROGRA~1\\file.tmp": (1, 2), "\\\\?\\C:\\PROGRA~1\\folder": (1, 3)}
    listed = [
        "\\\\?\\C:\\PROGRA~1\\file.tmp",
        "\\\\?\\C:\\PROGRA~1\\folder",
        "\\\\?\\C:\\PROGRA~1\\gone.tmp",
    ]
    pending = _Pending.resolved(listed, identities.get, canonical, lambda path: "folder" in path)
    assert asked == listed
    assert pending.directories
    for name in ("file.tmp", "folder\\lib.dll", "gone.tmp"):
        final: str = "C:\\Program Files\\" + name

        def arrived(final: str = final) -> str:
            """The final path of a file now under the listed name."""
            return final

        assert pending.holds((1, 9), arrived), name
    assert not pending.holds((1, 9), lambda: "C:\\Program Files\\other.tmp")
    asked.clear()
    _Pending.resolved(["\\\\?\\C:\\half.tmp"], lambda _: (1, None), canonical)
    assert asked == ["\\\\?\\C:\\half.tmp"]


def test_absent_paths_are_made_final_through_their_folders() -> None:
    """A listed path not there yet is made final through its nearest folder that can be.

    The rest joined to it as written: a short name in a folder above a file
    not yet there is resolved all the same, and a file arriving there later
    is held; a path nothing of which resolves keeps its key as written
    alone. Paths built on the platform's own separators, so that its own
    folders are walked. As the Rust crate's
    ``absent_paths_are_made_final_through_their_folders``.
    """
    short = os.path.join(os.sep, "SHORTF~1")
    long = os.path.join(os.sep, "Short folder")
    listed = os.path.join(short, "sub", "new.dll")
    asked: list[str] = []

    def canonical(path: str) -> str | None:
        """Resolve the short folder alone."""
        asked.append(path)
        return long if path == short else None

    pending = _Pending.resolved([listed], lambda _: None, canonical)
    assert asked == [listed, os.path.join(short, "sub"), short]
    assert pending.holds((1, 9), lambda: os.path.join(long, "sub", "new.dll"))
    assert not pending.holds((1, 9), lambda: os.path.join(long, "sub", "other.dll"))
    nowhere = _Pending.resolved([listed], lambda _: None, lambda _: None)
    assert nowhere.holds((1, 9), lambda: listed)
    assert not nowhere.holds((1, 9), lambda: os.path.join(long, "sub", "new.dll"))


class Examined:
    """A backend that answers ``stat_path`` from a table: a status, or the error to raise."""

    def __init__(self, answers: dict[str, Meta | Exception]) -> None:
        """Answer each path as ``answers`` says."""
        self.answers = answers

    def stat_path(self, path: str) -> Meta:
        """The status of ``path``, or its error."""
        answer = self.answers[path]
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_what_a_signal_handler_raises_goes_further(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An OSError with neither an error number nor words is no failure of the list.

    A signal handler raises such an error (``TimeoutError()``, as the example
    of Python's documentation of :mod:`signal` does); met while the entries
    are read, while a listed path is examined, or while its canonical form is
    asked for, it propagates, rather than making the list unreadable or a
    path unknown (the second review of 0.4.0).
    """

    def interrupted_devices() -> Devices:
        """Ask for the DOS devices, and be interrupted."""
        raise TimeoutError

    device_entry = ["\\Device\\HarddiskVolume3\\a.tmp"]
    with pytest.raises(TimeoutError):
        _prepare(PathBackend(), device_entry, interrupted_devices, windows=True)
    interrupted = Examined({"\\\\?\\C:\\x": TimeoutError()})
    with pytest.raises(TimeoutError):
        _prepare(interrupted, ["\\??\\C:\\x"], no_devices, windows=True)  # type: ignore[arg-type]

    def interrupted_realpath(path: str, *, strict: bool = False) -> str:
        """Make ``path`` canonical, and be interrupted."""
        raise TimeoutError

    # A listed folder is made canonical as the list is prepared.
    monkeypatch.setattr(os.path, "realpath", interrupted_realpath)
    with pytest.raises(TimeoutError):
        _prepare(PathBackend(), [str(tmp_path)], windows=False)


def test_listed_paths_that_cannot_be_examined_may_be_folders() -> None:
    """A listed path that cannot be examined is taken to be a folder; one that is absent is not.

    Finding 4 of the second review of 0.4.0: a listed path that cannot be
    examined (other than by being absent) may be a folder, which would hold
    what is inside it, so the list then holds a file whose final path
    cannot be had, whatever its identity (it fails closed); one that is
    absent holds nothing now. As the Rust crate's
    ``listed_paths_that_cannot_be_examined_may_be_folders``.
    """
    denied = Examined({"\\\\?\\C:\\locked": PermissionError(13, "denied")})
    pending, by = _prepare(denied, ["\\??\\C:\\locked"], no_devices, windows=True)  # type: ignore[arg-type]
    assert by == "modified"
    assert pending.directories
    assert pending.identities == ()
    assert pending.holds((1, 1), lambda: None)
    for unknown in (ValueError("nul"), OSError(5, "denied")):
        odd = Examined({"\\\\?\\C:\\odd": unknown})
        pending, _by = _prepare(odd, ["\\??\\C:\\odd"], no_devices, windows=True)  # type: ignore[arg-type]
        assert pending.directories, unknown
    for absent in (FileNotFoundError(2, "gone"), NotADirectoryError(20, "not")):
        gone = Examined({"\\\\?\\C:\\gone": absent})
        pending, _by = _prepare(gone, ["\\??\\C:\\gone"], no_devices, windows=True)  # type: ignore[arg-type]
        assert not pending.directories, absent
        assert not pending.holds((1, 1), lambda: None)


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

    def unlisted() -> Devices:
        """Devices that cannot be listed."""
        raise OSError(5, "denied")

    mapped = "\\Device\\HarddiskVolume3\\Temp\\c.tmp"
    assert _prepare(backend, [good, mapped], unlisted, windows=True) == unreadable
    asked: list[int] = []

    def devices() -> Devices:
        """The devices, counting the questions."""
        asked.append(1)
        return DEVICES

    pending, by = _prepare(backend, [good, mapped, mapped, ""], devices, windows=True)
    assert by == "modified"
    assert asked == [1]
    assert pending.holds((None, None), lambda: "C:\\TEMP\\C.TMP")
    assert pending.holds((None, None), lambda: "c:\\temp\\a.tmp")


def test_a_device_is_reached_through_every_name_that_stands_for_it() -> None:
    """A device's path gives one path through each drive and volume that names it.

    One rule in both languages (the second review of 0.4.0): Q: and C: both
    naming one volume list a file through both, so that it is held reached
    by either; a well-formed volume's name adds its own path; a volume's
    name that is not well formed among a device's names makes a path
    through that device one that cannot be read (it fails closed), as does
    a device that nothing names. As the Rust crate's
    ``a_device_is_reached_through_every_name_that_stands_for_it``.
    """
    two: Devices = [
        ("\\DEVICE\\HARDDISKVOLUME3", "C:"),
        ("\\DEVICE\\HARDDISKVOLUME3", "Q:"),
        ("\\DEVICE\\HARDDISKVOLUME3", VOLUME),
    ]
    listed = "\\Device\\HarddiskVolume3\\Temp\\nsa1.tmp"
    assert _openable(listed, lambda: two, windows=True) == [
        "\\\\?\\C:\\Temp\\nsa1.tmp",
        "\\\\?\\Q:\\Temp\\nsa1.tmp",
        f"\\\\?\\{VOLUME}\\Temp\\nsa1.tmp",
    ]
    pending, by = _prepare(PathBackend(), [listed], lambda: two, windows=True)
    assert by == "modified"
    assert pending.holds((1, 1), lambda: "C:\\Temp\\NSA1.TMP")
    assert pending.holds((1, 1), lambda: "q:\\temp\\nsa1.tmp")
    assert pending.holds((1, 1), lambda: f"\\\\?\\{VOLUME}\\Temp\\nsa1.tmp")
    assert not pending.holds((1, 1), lambda: "D:\\Temp\\nsa1.tmp")
    for malformed in ("Volume{aaaa}", "Volume{}", "Volume{bad\\x}"):
        bad: Devices = [
            ("\\DEVICE\\HARDDISKVOLUME3", "C:"),
            ("\\DEVICE\\HARDDISKVOLUME3", malformed),
        ]
        assert _openable(listed, lambda bad=bad: bad, windows=True) is None, malformed  # type: ignore[misc]
        assert _prepare(PathBackend(), [listed], lambda bad=bad: bad, windows=True) == (  # type: ignore[misc]
            _NO_PENDING,
            "newest",
        )
    assert _openable("\\Device\\HarddiskVolume4\\a", lambda: two, windows=True) is None
    assert _well_formed_volume(VOLUME)
    assert _well_formed_volume(VOLUME.upper().replace("VOLUME", "Volume"))
    for malformed in ("Volume{aaaa}", "Volume{}", "Volume{bad\\x}", VOLUME + "x", VOLUME[:-1]):
        assert not _well_formed_volume(malformed), malformed
