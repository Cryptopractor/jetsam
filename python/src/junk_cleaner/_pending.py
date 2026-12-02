# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The list of the files that Windows renames or deletes at its next start
# (PendingFileRenameOperations), on which no file is junk (the owner's
# decision 15 of 2nd December 2026).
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
renamed or deleted when the computer next starts in the registry value
``PendingFileRenameOperations`` of
``HKLM\SYSTEM\CurrentControlSet\Control\Session Manager``: an installer's
library staged to replace one in use (NSIS's reboot renames), Windows
Update. A file named there, as source or destination, is never junk,
whatever its name or age (the owner's decision 15 of 2nd December 2026).

The value is a ``REG_MULTI_SZ`` of pairs of strings, a source and its
destination, each an NT path such as ``\??\C:\dir\file`` (the destination
empty for a deletion, and marked replace-existing by a leading ``!``),
which ``winreg`` gives as a list of strings. A file is on the list by its
identity, where the listed path can be examined (which catches a path named
through an 8.3 short name, or through a link), or by its final path,
compared as Windows compares paths. An absent value is an empty list; one
that cannot be read makes every age of the call be reckoned from the newest
of a file's times (it fails closed). The list is read once per public call,
never kept: it changes over time. Everything here is pure, and tested on
every platform; only Windows has the list. The twin of the Rust crate's
``src/pending.rs``.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, TypeAlias

if TYPE_CHECKING:
    from ._backend import Backend, D

#: How the ages of a call are reckoned: from the modification time (the owner's
#: decision 15), or, where the list cannot be read, from the newest of the
#: modification, change and creation times (see ``_Judge.age_by``).
AgeBy: TypeAlias = Literal["modified", "newest"]

#: An identity: a device, and an identity on it, each where known.
Identity: TypeAlias = tuple[int | None, int | None]

#: The identity of which nothing is known.
UNKNOWN: Final[Identity] = (None, None)

#: The verbatim prefix of a Win32 path, and the prefix of the NT object namespace.
_VERBATIM: Final = "\\\\?\\"
_NT_PREFIX: Final = "\\??\\"


def _pending_paths(values: Iterable[str]) -> list[str]:
    """The paths that the strings of ``PendingFileRenameOperations`` name.

    Every string that is not empty, a leading ``!`` (replace existing)
    taken off, and empty once that is gone dropped too. As the Rust crate's
    ``pending_paths``.
    """
    named = (value[1:] if value.startswith("!") else value for value in values if value)
    return [path for path in named if path]


def _path_key(path: str) -> str:
    r"""The key by which Windows compares the path ``path``, as text.

    Its separators made backslashes, its NT or verbatim prefix taken off
    (``\??\`` or ``\\?\``; ``UNC\`` after it, in any case, made a share's
    ``\\``), without a trailing backslash, in upper case:
    ``\??\C:\Temp\nsa1.tmp`` and ``c:/temp/NSA1.tmp`` have one key. As the
    Rust crate's ``path_key``.
    """
    text = path.replace("/", "\\")
    rest = next(
        (text[len(prefix) :] for prefix in (_NT_PREFIX, _VERBATIM) if text.startswith(prefix)),
        None,
    )
    if rest is None:
        plain = text
    elif rest[:4].upper() == "UNC\\":
        plain = "\\\\" + rest[4:]
    else:
        plain = rest
    return plain.rstrip("\\").upper()


def _openable(path: str) -> str:
    r"""The path by which a listed path is examined: ``\??\`` made the verbatim ``\\?\``.

    Any other path is examined as written. As the Rust crate's
    ``openable``.
    """
    if path.startswith(_NT_PREFIX):
        return _VERBATIM + path[len(_NT_PREFIX) :]
    return path


@dataclass(frozen=True, slots=True)
class _Pending:
    """The list, as a judgement consults it: the keys of its paths, and the identities found.

    As the Rust crate's ``Pending``.
    """

    keys: tuple[str, ...] = ()
    """The keys of the paths named (see :func:`_path_key`)."""
    identities: tuple[Identity, ...] = ()
    """The identities of the paths named that could be examined."""

    @classmethod
    def of(cls, paths: Iterable[str], identity: Callable[[str], Identity | None]) -> _Pending:
        """The list of ``paths``, each examined through ``identity`` (by :func:`_openable`).

        None resolved: the tests' way of naming files by their identity or
        their path alone. As the Rust crate's ``Pending::of``.
        """
        return cls.resolved(paths, identity, lambda _: None)

    @classmethod
    def resolved(
        cls,
        paths: Iterable[str],
        identity: Callable[[str], Identity | None],
        canonical: Callable[[str], str | None],
    ) -> _Pending:
        """As :meth:`of`, each path also resolved through ``canonical`` to its final path.

        The key of the final path (None where it cannot be resolved) is
        kept beside the key of the path as listed: a list that names a file
        by an 8.3 short name, or through a link, then names its final path
        too, which a backend that knows no identities (the path-based
        backend on Windows) compares a file's final path with. As the Rust
        crate's ``Pending::resolved``.
        """
        keys: list[str] = []
        identities: list[Identity] = []
        for path in paths:
            openable = _openable(path)
            found = identity(openable)
            if found is not None:
                identities.append(found)
            final = canonical(openable)
            if final is not None:
                keys.append(_path_key(final))
            keys.append(_path_key(path))
        return cls(tuple(keys), tuple(identities))

    def __bool__(self) -> bool:
        """Whether it names anything."""
        return bool(self.keys)

    def holds(self, identity: Identity, final_path: Callable[[], str | None]) -> bool:
        """Whether it names the file of ``identity``, whose final path ``final_path`` gives.

        Never, at once, where it is empty (``final_path`` is then never
        asked). An identity matches only where its device and its identity
        on that device are both known, and both equal those of a listed
        path; otherwise the key of the file's final path (read back from its
        folder's handle, or the canonical path), where it can be had, is
        compared with the listed keys. Where neither can be had, the
        identity unknown and the final path too, it cannot be told whether
        the file is listed, and it is taken to be: kept (it fails closed).
        As the Rust crate's ``holds``.
        """
        if not self:
            return False
        device, inode = identity
        known = device is not None and inode is not None
        if known and (device, inode) in self.identities:
            return True
        found = final_path()
        if found is None:
            return not known
        return _path_key(found) in self.keys


#: The list that names nothing: every platform but Windows, and Windows when the
#: value is absent.
_NO_PENDING: Final = _Pending()


def _prepare(backend: Backend[D], values: list[str] | None) -> tuple[_Pending, AgeBy]:
    """The list of a call, and how its ages are reckoned, from the strings of the value.

    ``values`` are the strings of ``PendingFileRenameOperations`` (empty
    where the value is absent, and on every other platform), or None where
    it cannot be read: then the list names nothing, and every age of the
    call is reckoned from the newest of a file's times (it fails closed).
    Each listed path is examined through ``backend`` (``stat_path``); one
    that cannot be has no identity. As the Rust crate's ``prepare``.
    """
    if values is None:
        return _NO_PENDING, "newest"

    def identity(path: str) -> Identity | None:
        """The identity of what ``path`` names, if it can be examined."""
        try:
            meta = backend.stat_path(path)
        except (OSError, ValueError):
            return None
        return meta.device, meta.inode

    def canonical(path: str) -> str | None:
        """The final path of what ``path`` names, if it can be resolved."""
        try:
            return os.path.realpath(path, strict=True)
        except (OSError, ValueError):
            return None

    return _Pending.resolved(_pending_paths(values), identity, canonical), "modified"
