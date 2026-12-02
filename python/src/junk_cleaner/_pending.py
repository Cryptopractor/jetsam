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
and any other ``\Device\NAME`` the device that a drive or a volume maps to
(see :func:`_openable`, and ``_dos_devices`` of the Windows engine). An
entry that cannot be read so makes the whole list unreadable (findings R1
and R2 of the review of 0.4.0: it fails closed).

A file is on the list by its identity, where the listed path can be
examined (which catches a path named through an 8.3 short name, or through
a link), or by its final path, compared as Windows compares paths: by
their UTF-16 units, without regard to case (see :func:`_path_key`). An
absent value is an empty list; one that cannot be read makes every age of
the call be reckoned from the newest of a file's times, and suspends the
unsafe option's overridable rules (it fails closed). The list is read once
per public call, never kept: it changes over time. Everything here is
pure, and tested on every platform; only Windows has the list. The twin of
the Rust crate's ``src/pending.rs``.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, TypeAlias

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
    nothing. As the Rust crate's ``pending_paths``.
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


def _device_path(rest: str, devices: Callable[[], Mapping[str, str]]) -> str | None:
    r"""The Win32 path of a device's path ``rest`` (what follows ``\Device\``), or None.

    Through the DOS device that names that device (``devices``: see
    :func:`_openable`); a device that none names cannot be read.
    """
    name, separator, tail = rest.partition("\\")
    dos = devices().get((_DEVICE_PREFIX + name).upper()) if name else None
    if dos is None:
        return None
    return _VERBATIM + dos + "\\" + (tail if separator else "")


def _openable(
    path: str,
    devices: Callable[[], Mapping[str, str]] = dict,
    *,
    windows: bool = _WINDOWS,
) -> str | None:
    r"""The Win32 path by which a listed path is examined, or None where it cannot be read.

    ``path`` is an NT path, its markers stripped (see :func:`_pending_paths`).
    ``\??\``, ``\DosDevices\`` and ``\GLOBAL??\`` (in any ASCII case) name a
    DOS device: ``UNC\`` after them a share (``\\?\UNC\...``), anything
    else a drive or a volume (``\\?\C:\...``). ``\Device\Mup\`` names a
    share. Any other ``\Device\NAME`` is mapped to the DOS device that names
    that device (``devices``, asked only here: the upper-case device paths
    that each drive and volume names, as ``QueryDosDeviceW`` gives them);
    one that no drive or volume names cannot be read. A Win32 path names its
    file too (see :func:`_written_path`), and off Windows (``windows``
    false), where only the tests give a list, an absolute POSIX path is
    taken as written. Anything else cannot be read, which makes the whole
    list unreadable (see :func:`_prepare`). As the Rust crate's
    ``win32_path``.
    """
    rest = _after(path, _DOS_PREFIXES)
    if rest is not None:
        return _dos_path(rest)
    share = _after(path, (_MUP_PREFIX,))
    if share is not None:
        return _VERBATIM + "UNC\\" + share if share else None
    rest = _after(path, (_DEVICE_PREFIX,))
    if rest is not None:
        return _device_path(rest, devices)
    return _written_path(path, windows=windows)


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


def _upper(text: str) -> str:
    """``text`` in upper case, one character at a time, as Windows compares names.

    Each character becomes its upper case where that is one character, and
    stays as it is otherwise (``ß`` stays ``ß``, as NTFS's table of upper
    cases keeps it); a lone surrogate, which no case changes, stays as it is,
    so that two paths are compared by their UTF-16 units, never through a
    replacement character (finding PY-F4 of the review of 0.4.0). As the
    Rust crate's ``upper``.
    """
    return "".join(
        upper if len(upper := character.upper()) == 1 else character for character in text
    )


def _path_key(path: str) -> str:
    r"""The key by which Windows compares the path ``path``.

    Its separators made backslashes, its verbatim prefix taken off
    (``\\?\``; ``UNC\`` after it, in any case, made a share's ``\\``), any
    other NT prefix taken off as :func:`_openable` reads it, without a
    trailing backslash, in upper case one character at a time (see
    :func:`_upper`): ``\??\C:\Temp\nsa1.tmp``, ``\\?\c:\temp\NSA1.tmp`` and
    ``c:/temp/NSA1.tmp`` have one key. As the Rust crate's ``path_key``.
    """
    text = path.replace("/", "\\")
    for prefix in _DOS_PREFIXES:
        if _starts_with(text, prefix):
            text = _VERBATIM + text[len(prefix) :]
            break
    if text.startswith(_VERBATIM):
        rest = text[len(_VERBATIM) :]
        text = "\\\\" + rest[4:] if _starts_with(rest, "UNC\\") else rest
    return _upper(text.rstrip("\\"))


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
        """As :meth:`of`, each path also resolved through ``canonical`` to its final path.

        ``paths`` are the Win32 paths that :func:`_openable` makes of the
        listed paths. The key of the final path (None where it cannot be
        resolved) is kept beside the key of the path as listed: a list that
        names a file by an 8.3 short name, or through a link, then names its
        final path too, which a backend that knows no identities (the
        path-based backend on Windows) compares a file's final path with.
        ``directory`` says whether a path was examined as a directory. As the
        Rust crate's ``Pending::resolved``.
        """
        keys: list[str] = []
        identities: list[Identity] = []
        directories = False
        for path in paths:
            found = identity(path)
            if found is not None:
                identities.append(found)
            directories = directories or directory(path)
            final = canonical(path)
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

    def _system_devices() -> Mapping[str, str]:
        """The DOS devices of this system: the device path that each drive and volume names.

        See ``_dos_devices`` of the Windows engine; raises :class:`OSError`
        where they cannot be listed.
        """
        from ._windows import _dos_devices, _query_dos_device  # noqa: PLC0415 - Windows alone

        return _dos_devices(_query_dos_device)

else:  # pragma: not windows

    def _system_devices() -> Mapping[str, str]:
        """No DOS devices: only Windows has them, and only Windows has a list."""
        return {}


def _prepare(
    backend: Backend[D],
    values: list[str] | None,
    devices: Callable[[], Mapping[str, str]] = _system_devices,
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
    is examined through ``backend`` (``stat_path``); one that cannot be has
    no identity. As the Rust crate's ``prepare``.
    """
    if values is None:
        return _NO_PENDING, "newest"
    known: dict[str, str] = {}
    asked = False

    def mapped() -> Mapping[str, str]:
        """The DOS devices, asked for once."""
        nonlocal asked
        if not asked:
            known.update(devices())
            asked = True
        return known

    paths: list[str] = []
    try:
        for listed in _pending_paths(values):
            openable = _openable(listed, mapped, windows=windows)
            if openable is None:
                return _NO_PENDING, "newest"
            paths.append(openable)
    except OSError:
        return _NO_PENDING, "newest"
    examined: dict[str, tuple[Identity, bool] | None] = {}

    def examine(path: str) -> tuple[Identity, bool] | None:
        """The identity of what ``path`` names, and whether it is a directory, if it can be."""
        if path not in examined:
            try:
                meta = backend.stat_path(path)
            except (OSError, ValueError):
                examined[path] = None
            else:
                examined[path] = ((meta.device, meta.inode), meta.kind.value == "directory")
        return examined[path]

    def identity(path: str) -> Identity | None:
        """The identity of what ``path`` names, if it can be examined."""
        found = examine(path)
        return None if found is None else found[0]

    def directory(path: str) -> bool:
        """Whether ``path`` names a directory."""
        found = examine(path)
        return found is not None and found[1]

    def canonical(path: str) -> str | None:
        """The final path of what ``path`` names, if it can be resolved."""
        try:
            return os.path.realpath(path, strict=True)
        except (OSError, ValueError):
            return None

    return _Pending.resolved(paths, identity, canonical, directory), "modified"
