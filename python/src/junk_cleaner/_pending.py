# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The list of the files that Windows renames or deletes at its next start
# (PendingFileRenameOperations and PendingFileRenameOperations2), on which no
# file is junk (the owner's decision 15 of 2nd December 2026).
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

r"""The list of the files that Windows renames or deletes at its next start.

``MoveFileEx`` with ``MOVEFILE_DELAY_UNTIL_REBOOT`` registers a file to be
renamed or deleted when the computer next starts in the registry values
``PendingFileRenameOperations`` and ``PendingFileRenameOperations2`` of
``HKLM\SYSTEM\CurrentControlSet\Control\Session Manager``, both of which the
session manager reads at the start: an installer's library staged to
replace one in use (NSIS's reboot renames), Windows Update. A file named
there, as source or destination, is never junk, whatever its name or age,
and neither is anything inside a folder named there (the owner's decision 15
of 2nd December 2026, as amended, and finding F11 of the review of 0.4.0).

Each value is a ``REG_MULTI_SZ`` of pairs of strings, a source and its
destination (empty for a deletion), each an NT path carrying markers that
the session manager strips: ``*`` and digits (``*1``, ``*2``, which current
Windows 10 and 11 write before a source), ``!`` (replace the existing file)
and ``@``, in any order (:func:`_strip_markers`). The path itself is read as
the session manager reads it: ``\??\``, ``\DosDevices\`` and ``\GLOBAL??\``
name the DOS devices (a drive, ``UNC\`` a share), ``\Device\Mup\`` a share,
and any other ``\Device\NAME`` the device that drives and volumes map to,
through every one of them (see :func:`_openable`, and ``_dos_devices`` of
the Windows engine). An entry that cannot be read so makes the whole list
unreadable (findings R1 and R2 of the review of 0.4.0: it fails closed).

A file is on the list by its identity, where the listed path can be
examined (which catches a path named through an 8.3 short name, or through
a link), or by its final path, compared as NTFS compares names: by their
UTF-16 units, through its table of upper cases (``$UpCase``) of Windows 7
and later, one unit for one (see :func:`_path_key` and :func:`_fold`).
Paths are compared final on both sides, whatever form either is written in
(``MoveFileEx`` writes an entry as its caller spelled it, 8.3 short names
included): every listed path is made final, a file of known identity too
(another file put in its place later has another identity), and one not
there yet through its nearest folder that is (see :func:`_final_of`); the
final component of a file not yet there, written as an 8.3 short name,
cannot be resolved, since no file has that short name yet. An
absent value is an empty list; one that cannot be read makes every age of
the call be reckoned from the newest of a file's times, and suspends the
unsafe option's overridable rules (it fails closed). The list is read once
per public call, never kept: it changes over time. Everything here is
pure, and tested on every platform; only Windows has the list. The twin of
the Rust crate's ``src/pending.rs``.
"""

from __future__ import annotations

import functools
import os
import re
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, TypeAlias

from .exceptions import _reraise_foreign

if TYPE_CHECKING:
    from ._backend import Backend, D

#: How the ages of a call are reckoned: from the modification time (the owner's
#: decision 15); or, where the list cannot be read, from the newest of the
#: modification, change and creation times, the unsafe option's overridable rules
#: being suspended too ("newest"); or, in the one judgement that tells why a file
#: was refused, from the newest time with the option lifted ("newest-lifted": see
#: ``_Judge.lifted``). As the Rust crate's ``AgeBy``.
AgeBy: TypeAlias = Literal["modified", "newest", "newest-lifted"]

#: An identity: a device, and an identity on it, each where known.
Identity: TypeAlias = tuple[int | None, int | None]

#: The identity of which nothing is known.
UNKNOWN: Final[Identity] = (None, None)

#: Whether this is Windows, whose list holds NT paths alone; elsewhere (where no
#: system keeps a list, and only the tests give one) an absolute POSIX path is
#: taken as it is written.
_WINDOWS: Final = sys.platform == "win32"

#: The verbatim prefix of a Win32 path.
_VERBATIM: Final = "\\\\?\\"

#: The prefixes of the NT object namespace that name the DOS devices (a drive, a
#: share through ``UNC``), compared without regard to ASCII case: the session's own
#: (``\??\``), its older name, and the global one.
_DOS_PREFIXES: Final = ("\\??\\", "\\DosDevices\\", "\\GLOBAL??\\")

#: The prefix of a device of the NT object namespace, and that of the network's
#: multiple UNC provider, through which every share is reached.
_DEVICE_PREFIX: Final = "\\Device\\"
_MUP_PREFIX: Final = "\\Device\\Mup\\"

#: The marker of current Windows: ``*`` and one or more ASCII digits.
_STAR_MARKER: Final = re.compile(r"\*[0-9]+")

#: The map of the devices of the system to the DOS names that stand for them:
#: pairs of a device's key (``\DEVICE\HARDDISKVOLUME3``: see :func:`_fold`) and a
#: drive (``C:``) or a volume's name (``Volume{GUID}``), as many names to one device
#: as stand for it. As the Rust crate's ``Devices``.
Devices: TypeAlias = Sequence[tuple[str, str]]

#: A volume's DOS name as Windows makes it: ``Volume{`` and a GUID, in either case.
_WELL_FORMED_VOLUME: Final = re.compile(
    r"Volume\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
)


# --- NTFS's table of upper cases ($UpCase) -------------------------------------------
#
# Generated from ntfs-3g's libntfs-3g/unistr.c (ntfs_upcase_table_build, the
# rows of Windows XP and the changes of Windows Vista and 7) by
# .agent/scripts/upcase-table.py, which checks the tables of Windows XP, Vista
# and 7 that the rows build against the MD5 sums that unistr.c gives of
# $UpCase (Windows 7's equal to that of Windows 8 and later). The Rust crate's
# src/pending.rs holds the same rows; the tests of both check the sum of the
# table built.

#: Runs of units shifted by one amount: (first, end, add), the end excluded.
_UPCASE_RUNS: Final[tuple[tuple[int, int, int], ...]] = (
    (0x61, 0x7B, -0x20),
    (0x451, 0x45D, -0x50),
    (0x1F70, 0x1F72, 0x4A),
    (0xE0, 0xF7, -0x20),
    (0x45E, 0x460, -0x50),
    (0x1F72, 0x1F76, 0x56),
    (0xF8, 0xFF, -0x20),
    (0x561, 0x587, -0x30),
    (0x1F76, 0x1F78, 0x64),
    (0x256, 0x258, -0xCD),
    (0x1F00, 0x1F08, 0x8),
    (0x1F78, 0x1F7A, 0x80),
    (0x28A, 0x28C, -0xD9),
    (0x1F10, 0x1F16, 0x8),
    (0x1F7A, 0x1F7C, 0x70),
    (0x3AC, 0x3AD, -0x26),
    (0x1F20, 0x1F28, 0x8),
    (0x1F7C, 0x1F7E, 0x7E),
    (0x3AD, 0x3B0, -0x25),
    (0x1F30, 0x1F38, 0x8),
    (0x1FB0, 0x1FB2, 0x8),
    (0x3B1, 0x3C2, -0x20),
    (0x1F40, 0x1F46, 0x8),
    (0x1FD0, 0x1FD2, 0x8),
    (0x3C2, 0x3C3, -0x1F),
    (0x1F51, 0x1F52, 0x8),
    (0x1FE0, 0x1FE2, 0x8),
    (0x3C3, 0x3CC, -0x20),
    (0x1F53, 0x1F54, 0x8),
    (0x1FE5, 0x1FE6, 0x7),
    (0x3CC, 0x3CD, -0x40),
    (0x1F55, 0x1F56, 0x8),
    (0x2170, 0x2180, -0x10),
    (0x3CD, 0x3CF, -0x3F),
    (0x1F57, 0x1F58, 0x8),
    (0x24D0, 0x24EA, -0x1A),
    (0x430, 0x450, -0x20),
    (0x1F60, 0x1F68, 0x8),
    (0xFF41, 0xFF5B, -0x20),
)
#: Pairs of a capital and its small letter, from first to last: each odd unit of
#: the range (first + 1, first + 3, ...) is the small letter of the one before.
_UPCASE_PAIRS: Final[tuple[tuple[int, int], ...]] = (
    (0x100, 0x12F),
    (0x1A0, 0x1A6),
    (0x3E2, 0x3EF),
    (0x4CB, 0x4CC),
    (0x132, 0x137),
    (0x1B3, 0x1B7),
    (0x460, 0x481),
    (0x4D0, 0x4EB),
    (0x139, 0x149),
    (0x1CD, 0x1DD),
    (0x490, 0x4BF),
    (0x4EE, 0x4F5),
    (0x14A, 0x178),
    (0x1DE, 0x1EF),
    (0x4BF, 0x4BF),
    (0x4F8, 0x4F9),
    (0x179, 0x17E),
    (0x1F4, 0x1F5),
    (0x4C1, 0x4C4),
    (0x1E00, 0x1E95),
    (0x18B, 0x18B),
    (0x1FA, 0x218),
    (0x4C7, 0x4C8),
    (0x1EA0, 0x1EF9),
)
#: Single units and their upper cases.
_UPCASE_SINGLES: Final[tuple[tuple[int, int], ...]] = (
    (0xFF, 0x178),
    (0x1AD, 0x1AC),
    (0x1F3, 0x1F1),
    (0x269, 0x196),
    (0x183, 0x182),
    (0x1B0, 0x1AF),
    (0x253, 0x181),
    (0x26F, 0x19C),
    (0x185, 0x184),
    (0x1B9, 0x1B8),
    (0x254, 0x186),
    (0x272, 0x19D),
    (0x188, 0x187),
    (0x1BD, 0x1BC),
    (0x259, 0x18F),
    (0x275, 0x19F),
    (0x18C, 0x18B),
    (0x1C6, 0x1C4),
    (0x25B, 0x190),
    (0x283, 0x1A9),
    (0x192, 0x191),
    (0x1C9, 0x1C7),
    (0x260, 0x193),
    (0x288, 0x1AE),
    (0x199, 0x198),
    (0x1CC, 0x1CA),
    (0x263, 0x194),
    (0x292, 0x1B7),
    (0x1A8, 0x1A7),
    (0x1DD, 0x18E),
    (0x268, 0x197),
)
#: The changes of Windows Vista and 7: (first, last, add, step), the last included.
_UPCASE_LATER: Final[tuple[tuple[int, int, int, int], ...]] = (
    (0x37B, 0x37D, 0x82, 0x1),
    (0x1F80, 0x1F87, 0x8, 0x1),
    (0x1F90, 0x1F97, 0x8, 0x1),
    (0x1FA0, 0x1FA7, 0x8, 0x1),
    (0x2C30, 0x2C5E, -0x30, 0x1),
    (0x2D00, 0x2D25, -0x1C60, 0x1),
    (0x2C68, 0x2C6C, -0x1, 0x2),
    (0x219, 0x21F, -0x1, 0x2),
    (0x223, 0x233, -0x1, 0x2),
    (0x247, 0x24F, -0x1, 0x2),
    (0x3D9, 0x3E1, -0x1, 0x2),
    (0x48B, 0x48F, -0x1, 0x2),
    (0x4FB, 0x513, -0x1, 0x2),
    (0x2C81, 0x2CE3, -0x1, 0x2),
    (0x3F8, 0x3FB, -0x1, 0x3),
    (0x4C6, 0x4CE, -0x1, 0x4),
    (0x23C, 0x242, -0x1, 0x6),
    (0x4ED, 0x4F7, -0x1, 0xA),
    (0x450, 0x45D, -0x50, 0xD),
    (0x2C61, 0x2C76, -0x1, 0x15),
    (0x1FCC, 0x1FFC, -0x9, 0x30),
    (0x180, 0x180, 0xC3, 0x1),
    (0x195, 0x195, 0x61, 0x1),
    (0x19A, 0x19A, 0xA3, 0x1),
    (0x19E, 0x19E, 0x82, 0x1),
    (0x1BF, 0x1BF, 0x38, 0x1),
    (0x1F9, 0x1F9, -0x1, 0x1),
    (0x23A, 0x23A, 0x2A2B, 0x1),
    (0x23E, 0x23E, 0x2A28, 0x1),
    (0x26B, 0x26B, 0x29F7, 0x1),
    (0x27D, 0x27D, 0x29E7, 0x1),
    (0x280, 0x280, -0xDA, 0x1),
    (0x289, 0x289, -0x45, 0x1),
    (0x28C, 0x28C, -0x47, 0x1),
    (0x3F2, 0x3F2, 0x7, 0x1),
    (0x4CF, 0x4CF, -0xF, 0x1),
    (0x1D7D, 0x1D7D, 0xEE6, 0x1),
    (0x1FB3, 0x1FB3, 0x9, 0x1),
    (0x214E, 0x214E, -0x1C, 0x1),
    (0x2184, 0x2184, -0x1, 0x1),
    (0x23A, 0x23E, 0x0, 0x4),
    (0x250, 0x250, 0x2A1F, 0x2),
    (0x251, 0x251, 0x2A1C, 0x2),
    (0x271, 0x271, 0x29FD, 0x2),
    (0x371, 0x373, -0x1, 0x2),
    (0x377, 0x377, -0x1, 0x2),
    (0x3C2, 0x3C2, 0x0, 0x2),
    (0x3D7, 0x3D7, -0x8, 0x2),
    (0x515, 0x523, -0x1, 0x2),
    (0x1D79, 0x1D79, -0x75FC, 0x2),
    (0x1EFB, 0x1EFF, -0x1, 0x2),
    (0x1FC3, 0x1FF3, 0x9, 0x30),
    (0x1FCC, 0x1FFC, 0x0, 0x30),
    (0x2C65, 0x2C65, -0x2A2B, 0x2),
    (0x2C66, 0x2C66, -0x2A28, 0x2),
    (0x2C73, 0x2C73, -0x1, 0x2),
    (0xA641, 0xA65F, -0x1, 0x2),
    (0xA663, 0xA66D, -0x1, 0x2),
    (0xA681, 0xA697, -0x1, 0x2),
    (0xA723, 0xA72F, -0x1, 0x2),
    (0xA733, 0xA76F, -0x1, 0x2),
    (0xA77A, 0xA77C, -0x1, 0x2),
    (0xA77F, 0xA787, -0x1, 0x2),
    (0xA78C, 0xA78C, -0x1, 0x2),
)


@functools.cache
def _upcase() -> tuple[int, ...]:
    """NTFS's table of upper cases: each UTF-16 unit's, 65,536 of them.

    Built once, from the rows above, as ``ntfs_upcase_table_build`` builds
    the table of Windows 7 (and so of Windows 8 and later): every unit its
    own, then the runs, the pairs, the single units and the later changes,
    each value cut to 16 bits. As the Rust crate's ``UPCASE``.
    """
    table = list(range(65536))
    for first, end, add in _UPCASE_RUNS:
        for unit in range(first, end):
            table[unit] = (unit + add) & 0xFFFF
    for first, last in _UPCASE_PAIRS:
        for unit in range(first, last, 2):
            table[unit + 1] = unit
    for unit, upper in _UPCASE_SINGLES:
        table[unit] = upper
    for first, last, add, step in _UPCASE_LATER:
        for unit in range(first, last + 1, step):
            table[unit] = (unit + add) & 0xFFFF
    return tuple(table)


@functools.cache
def _folding() -> dict[int, int]:
    """The units that NTFS's table changes, and their upper cases, for :meth:`str.translate`."""
    return {unit: upper for unit, upper in enumerate(_upcase()) if unit != upper}


def _fold(text: str) -> str:
    """``text`` as NTFS compares names: each UTF-16 unit through its table of upper cases.

    One unit for one, by the table of Windows 7 and later (see
    :func:`_upcase`): ``ß`` stays ``ß``, and neither a lone surrogate nor a
    character outside the Basic Multilingual Plane (whose two surrogates the
    table keeps) changes, so that two paths are compared by their UTF-16
    units, never through a replacement character (finding PY-F4 of the
    review of 0.4.0), and by one fixed table in both languages, whatever the
    version of Unicode of the interpreter (the second review of 0.4.0). As
    the Rust crate's ``fold``.
    """
    return text.translate(_folding())


def _strip_markers(entry: str) -> str:
    """The path of a string of the list, without the markers before it.

    The markers are taken off as long as one is there, in any order and any
    number: ``*`` followed by one or more ASCII digits (``*1`` and ``*2``,
    which current Windows 10 (22H2) and 11 write before a source: Sysinternals
    issues 882 and 956), ``!`` (a rename that replaces the existing file) and
    ``@``. That is a superset of what the session manager strips (ReactOS's
    ``smss``: ``@`` before a deletion's source, ``!`` or ``@`` before a
    destination), so that no marker it would strip is ever left on a path; a
    ``*`` not followed by a digit is no marker. As the Rust crate's
    ``strip_markers``.
    """
    while True:
        star = _STAR_MARKER.match(entry)
        if star is not None:
            entry = entry[star.end() :]
        elif entry[:1] in ("!", "@"):
            entry = entry[1:]
        else:
            return entry


def _pending_paths(values: Iterable[str]) -> list[str]:
    """The paths that the strings of the list name, their markers taken off.

    Every string that is not empty (the empty destinations of deletions, and
    the terminators, are not paths), its markers stripped (see
    :func:`_strip_markers`); a string that is nothing but markers names
    nothing. As the Rust crate's ``entries``.
    """
    stripped = (_strip_markers(value) for value in values if value)
    return [path for path in stripped if path]


def _starts_with(text: str, prefix: str) -> bool:
    """Whether ``text`` begins with ``prefix``, without regard to ASCII case."""
    return text[: len(prefix)].upper() == prefix.upper()


def _after(text: str, prefixes: Iterable[str]) -> str | None:
    """What follows the first of ``prefixes`` that ``text`` begins with, in any ASCII case."""
    return next((text[len(prefix) :] for prefix in prefixes if _starts_with(text, prefix)), None)


def _dos_path(rest: str) -> str | None:
    r"""The Win32 path of a DOS device's path ``rest`` (what follows ``\??\``), or None.

    ``UNC\`` begins a share (``\\?\UNC\server\share\...``); anything else is
    a drive or a volume (``\\?\C:\...``); nothing at all names nothing.
    """
    if not rest:
        return None
    if _starts_with(rest, "UNC\\"):
        return _VERBATIM + "UNC\\" + rest[4:] if rest[4:] else None
    return _VERBATIM + rest


def _well_formed_volume(name: str) -> bool:
    """Whether a DOS name that begins as a volume's (``Volume{``) is one: ``Volume{GUID}``.

    As the Rust crate's ``well_formed_volume``.
    """
    return _WELL_FORMED_VOLUME.fullmatch(name) is not None


def _device_path(rest: str, devices: Callable[[], Devices]) -> list[str] | None:
    r"""The Win32 paths of a device's path ``rest`` (what follows ``\Device\``), or None.

    Through EVERY DOS name that stands for that device (``devices``: see
    :func:`_openable`), a drive or a volume, so that a file reached by any
    of them is held (the second review of 0.4.0: a device that two drives
    name is listed by both). A device that none names cannot be read, nor
    can one that a volume's name not well formed names (``Volume{aaaa}``):
    a path through it could not be told, and it fails closed. As the Rust
    crate's ``win32_path``.
    """
    name, separator, tail = rest.partition("\\")
    if not name:
        return None
    key = _fold(_DEVICE_PREFIX + name)
    names = [dos for device, dos in devices() if device == key]
    if not names or any(
        dos.startswith("Volume{") and not _well_formed_volume(dos) for dos in names
    ):
        return None
    return [_VERBATIM + dos + "\\" + (tail if separator else "") for dos in names]


def _openable(
    path: str,
    devices: Callable[[], Devices] = list,
    *,
    windows: bool = _WINDOWS,
) -> list[str] | None:
    r"""The Win32 paths by which a listed path is examined, or None where it cannot be read.

    ``path`` is an NT path, its markers stripped (see :func:`_pending_paths`).
    ``\??\``, ``\DosDevices\`` and ``\GLOBAL??\`` (in any ASCII case) name a
    DOS device: ``UNC\`` after them a share (``\\?\UNC\...``), anything
    else a drive or a volume (``\\?\C:\...``). ``\Device\Mup\`` names a
    share. Any other ``\Device\NAME`` is mapped to every DOS name that
    stands for that device (``devices``, asked only here: the device that
    each drive and volume names, as ``QueryDosDeviceW`` gives it; see
    :func:`_device_path`), which gives one path through each; a device that
    no drive or volume names cannot be read. A Win32 path names its
    file too (see :func:`_written_path`), and off Windows (``windows``
    false), where only the tests give a list, an absolute POSIX path is
    taken as written. Anything else cannot be read, which makes the whole
    list unreadable (see :func:`_prepare`). As the Rust crate's
    ``win32_path``.
    """
    rest = _after(path, _DOS_PREFIXES)
    if rest is not None:
        return _one(_dos_path(rest))
    share = _after(path, (_MUP_PREFIX,))
    if share is not None:
        return [_VERBATIM + "UNC\\" + share] if share else None
    rest = _after(path, (_DEVICE_PREFIX,))
    if rest is not None:
        return _device_path(rest, devices)
    return _one(_written_path(path, windows=windows))


def _one(path: str | None) -> list[str] | None:
    """The one path ``path`` as a list of paths, or None."""
    return None if path is None else [path]


def _written_path(path: str, *, windows: bool) -> str | None:
    r"""The verbatim Win32 path of a listed path that is already a path of Win32, or None.

    No program that asks the system to queue an operation writes one, but it
    names its file all the same, and is recognised, so that the file it
    names is kept: ``X:\...`` (a drive, its letter ASCII), ``\\?\...`` and
    ``\\.\...`` (a verbatim or a device path), ``\\server\share\...`` (a
    share, its server and share named). Off Windows (``windows`` false),
    where only the tests give a list, an absolute POSIX path is taken as
    written. As the Rust crate's ``written_path``.
    """
    if path[:1].isascii() and path[:1].isalpha() and path[1:3] == ":\\":
        return _VERBATIM + path
    rest = _after(path, (_VERBATIM, "\\\\.\\"))
    if rest is not None:
        return _dos_path(rest)
    if path.startswith("\\\\"):
        server, _, tail = path[2:].partition("\\")
        share = tail.partition("\\")[0]
        return _VERBATIM + "UNC\\" + path[2:] if server and share else None
    return path if not windows and path.startswith("/") else None


def _path_key(path: str) -> str:
    r"""The key by which the path ``path`` is compared, as NTFS compares names.

    Its separators made backslashes, its verbatim prefix taken off
    (``\\?\``; ``UNC\`` after it, in any case, made a share's ``\\``), any
    other NT prefix taken off as :func:`_openable` reads it, without a
    trailing backslash, each UTF-16 unit through NTFS's table of upper cases
    of Windows 7 and later (see :func:`_fold`): ``\??\C:\Temp\nsa1.tmp``,
    ``\\?\c:\temp\NSA1.tmp`` and ``c:/temp/NSA1.tmp`` have one key. As the
    Rust crate's ``path_key``.
    """
    text = path.replace("/", "\\")
    for prefix in _DOS_PREFIXES:
        if _starts_with(text, prefix):
            text = _VERBATIM + text[len(prefix) :]
            break
    if text.startswith(_VERBATIM):
        rest = text[len(_VERBATIM) :]
        text = "\\\\" + rest[4:] if _starts_with(rest, "UNC\\") else rest
    return _fold(text.rstrip("\\"))


def _final_of(path: str, canonical: Callable[[str], str | None]) -> str | None:
    """The final path of the listed path ``path``, through ``canonical``.

    The path itself made canonical, or, where it cannot be (it is not there
    yet, or cannot be opened), its nearest folder that can be, the rest of
    the path joined to it as written; None where nothing of it can be. So a
    short name, or a link, in the folders above a file not yet there is
    resolved all the same; the final component of such a file stays as
    written. The folders are those of the platform's own paths
    (``os.path.dirname``), as the Rust crate's ``Path::ancestors``. As the
    Rust crate's ``final_of``.
    """
    ancestor, rest = path, ""
    while True:
        resolved = canonical(ancestor)
        if resolved is not None:
            return os.path.join(resolved, rest) if rest else resolved
        parent = os.path.dirname(ancestor)
        if not parent or parent == ancestor:
            return None
        name = os.path.basename(ancestor)
        rest = os.path.join(name, rest) if rest else name
        ancestor = parent


@dataclass(frozen=True, slots=True)
class _Pending:
    """The list, as a judgement consults it: the keys of its paths, and the identities found.

    As the Rust crate's ``Pending``.
    """

    keys: tuple[str, ...] = ()
    """The keys of the paths named (see :func:`_path_key`)."""
    identities: tuple[Identity, ...] = ()
    """The identities of the paths named that could be examined."""
    directories: bool = False
    """Whether a path named was examined as a directory, everything inside which is held."""

    @classmethod
    def of(cls, paths: Iterable[str], identity: Callable[[str], Identity | None]) -> _Pending:
        """The list of ``paths``, each examined through ``identity`` (by :func:`_openable`).

        None resolved, and none a directory: the tests' way of naming files
        by their identity or their path alone. As the Rust crate's
        ``Pending::of``.
        """
        return cls.resolved(paths, identity, lambda _: None)

    @classmethod
    def resolved(
        cls,
        paths: Iterable[str],
        identity: Callable[[str], Identity | None],
        canonical: Callable[[str], str | None],
        directory: Callable[[str], bool] = lambda _: False,
    ) -> _Pending:
        """As :meth:`of`, each path also resolved, where it must be, to its final path.

        ``paths`` are the Win32 paths that :func:`_openable` makes of the
        listed paths. ``directory`` says whether a path is a directory, or
        may be one (it could not be examined, other than by being absent:
        finding 4 of the second review of 0.4.0, fail closed). The final path
        of every path (``canonical``; None where it cannot be resolved; see
        :func:`_final_of`: the path itself, or, where it is not there, its
        nearest folder that is, the rest joined to it) is kept beside the key
        of the path as listed: a list that names a file by an 8.3 short name,
        or through a link, then names its final path too, which every
        judgement compares a file's final path with where the file's identity
        does not settle it, and a folder so named holds what is inside it by
        that path. A file of known identity is made final too: a file put in
        its place later, under the listed name, has another identity, and
        only its final path shows that the list names it (the continuous
        integration of the second hostile review of 0.4.0; this gives up the
        saving of finding 8 of that review, one look at each listed file).
        As the Rust crate's ``Pending::examined``.
        """
        keys: list[str] = []
        identities: list[Identity] = []
        directories = False
        for path in paths:
            found = identity(path)
            if found is not None:
                identities.append(found)
            directories = directory(path) or directories
            final = _final_of(path, canonical)
            if final is not None:
                keys.append(_path_key(final))
            keys.append(_path_key(path))
        return cls(tuple(keys), tuple(identities), directories)

    def __bool__(self) -> bool:
        """Whether it names anything."""
        return bool(self.keys)

    def holds(self, identity: Identity, final_path: Callable[[], str | None]) -> bool:
        """Whether it names the file of ``identity``, whose final path ``final_path`` gives.

        Never, at once, where it is empty (``final_path`` is then never
        asked). An identity matches only where its device and its identity
        on that device are both known, and both equal those of a listed
        path. Otherwise the key of the file's final path (read back from its
        folder's handle, or the canonical path), where it can be had, is
        compared with the listed keys: the file is held if a listed path is
        the file itself, or a folder that holds it, however deep (finding
        F11 of the review of 0.4.0). Where the final path cannot be had, the
        file cannot be told from a listed one, and is taken to be (it fails
        closed), if its identity is unknown too, or if a listed path is a
        folder, which might hold it. As the Rust crate's ``holds``.
        """
        if not self:
            return False
        device, inode = identity
        known = device is not None and inode is not None
        if known and (device, inode) in self.identities:
            return True
        found = final_path()
        if found is None:
            return not known or self.directories
        key = _path_key(found)
        return key in self.keys or any(key.startswith(listed + "\\") for listed in self.keys)


#: The list that names nothing: every platform but Windows, and Windows when the
#: values are absent.
_NO_PENDING: Final = _Pending()


if sys.platform == "win32":  # pragma: windows only

    def _system_devices() -> Devices:
        """The DOS devices of this system: each device and every drive and volume that names it.

        See ``_dos_devices`` of the Windows engine; raises :class:`OSError`
        where they cannot be listed.
        """
        from ._windows import _dos_devices, _query_dos_device  # noqa: PLC0415 - Windows alone

        return _dos_devices(_query_dos_device)

else:  # pragma: not windows

    def _system_devices() -> Devices:
        """No DOS devices: only Windows has them, and only Windows has a list."""
        return []


def _prepare(
    backend: Backend[D],
    values: list[str] | None,
    devices: Callable[[], Devices] = _system_devices,
    *,
    windows: bool = _WINDOWS,
) -> tuple[_Pending, AgeBy]:
    """The list of a call, and how its ages are reckoned, from the strings of the values.

    ``values`` are the strings of the two values (empty where they are
    absent, and on every other platform), or None where they cannot be
    read. Each is read as the session manager reads it (see
    :func:`_pending_paths` and :func:`_openable`, which asks for the DOS
    ``devices`` only where a path needs them); a string that cannot be read
    so makes the whole list unreadable, as a failure of the registry does.
    Unreadable, the list names nothing, and every age of the call is
    reckoned from the newest of a file's times, the unsafe option's
    overridable rules suspended ("newest"; it fails closed). Each listed path
    is examined through ``backend`` (``stat_path``) once: one that is absent
    has no identity and holds nothing; one that cannot be examined
    otherwise has no identity and may be a folder (it fails closed); and a
    path is made canonical only where that look leaves it in doubt (see
    :meth:`_Pending.resolved`). The cost of a call is therefore one reading
    of each value of the registry, one look at each listed path, and a
    second for a folder or a path in doubt: the list is read and examined
    again on every public call, since it changes over time. As the Rust
    crate's ``prepare``.
    """
    if values is None:
        return _NO_PENDING, "newest"
    known: list[tuple[str, str]] = []
    asked = False

    def mapped() -> Devices:
        """The DOS devices, asked for once."""
        nonlocal asked
        if not asked:
            known.extend(devices())
            asked = True
        return known

    paths: list[str] = []
    try:
        for listed in _pending_paths(values):
            openable = _openable(listed, mapped, windows=windows)
            if openable is None:
                return _NO_PENDING, "newest"
            paths.extend(openable)
    except OSError as caught:
        # What a signal handler raises (an OSError with neither an error
        # number nor words) is no failure of the list, and goes further.
        _reraise_foreign(caught)
        return _NO_PENDING, "newest"
    examined: dict[str, tuple[Identity, bool] | None] = {}

    def examine(path: str) -> tuple[Identity, bool] | None:
        """The identity of what ``path`` names and whether it is (or may be) a directory.

        None where it is absent; ``(UNKNOWN, True)`` where it cannot be
        examined otherwise (a denial; a path that cannot even be asked
        about), so that it may be a folder (finding 4 of the second review
        of 0.4.0), as the Rust crate's ``Pending::examined`` takes every
        failure but ``NotFound`` and ``NotADirectory``.
        """
        if path not in examined:
            try:
                meta = backend.stat_path(path)
            except (FileNotFoundError, NotADirectoryError):
                examined[path] = None
            except (OSError, ValueError) as caught:
                _reraise_foreign(caught)
                examined[path] = (UNKNOWN, True)
            else:
                examined[path] = ((meta.device, meta.inode), meta.kind.value == "directory")
        return examined[path]

    def identity(path: str) -> Identity | None:
        """The identity of what ``path`` names, if it can be examined."""
        found = examine(path)
        return None if found is None or found[0] == UNKNOWN else found[0]

    def directory(path: str) -> bool:
        """Whether ``path`` names a directory, or may name one."""
        found = examine(path)
        return found is not None and found[1]

    def canonical(path: str) -> str | None:
        """The final path of what ``path`` names, if it can be resolved."""
        try:
            return os.path.realpath(path, strict=True)
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            return None

    return _Pending.resolved(paths, identity, canonical, directory), "modified"
