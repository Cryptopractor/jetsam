# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The reading of an AppleDouble file (a ._NAME): whether it holds a resource
# fork that carries content, decided from its bytes alone, failing closed
# (the owner's decision 14 of 2nd December 2026).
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

"""Whether an AppleDouble file (a ``._NAME``) holds a resource fork that carries content.

A pure function of its bytes, the twin of the Rust crate's
``src/appledouble.rs``, which reads every file exactly as this module does.

Why a ``._NAME`` is read at all: on macOS a ``._NAME`` keeps its companion
protection (junk only once ``NAME`` is gone or is junk itself). On every
other platform it was to be plain junk (decision 7), since only a Mac reads
it; but Samba's module for Macs, ``vfs_fruit``, the standard way a Linux
server or NAS serves Macs, stores each file's resource fork in a ``._NAME``
file on the server by default (``fruit:resource = file``), hidden from the
clients. So, off macOS, a ``._NAME`` beside a live file is junk only when its
bytes are read with certainty as AppleDouble and hold no resource fork that
carries content; anything else keeps it (the owner's decision 14 of 2nd
December 2026; see
https://www.samba.org/samba/docs/current/man-html/vfs_fruit.8.html).

The format: AppleDouble (Apple's AppleSingle/AppleDouble format; RFC 1740
describes version 1): a header of 26 bytes, big-endian, holding the magic
``0x00051607`` (4 bytes), the version ``0x00010000`` or ``0x00020000`` (4
bytes), a filler of 16 bytes (macOS writes ``Mac OS X`` and spaces there; it
is not checked) and a 16-bit count of entries; then, for each entry, its ID,
its offset and its length, 32 bits each. Entry 2 is the resource fork.

The verdict, failing closed: :func:`examine` answers
:attr:`ForkKind.EMPTY` only when the file is read with certainty as
AppleDouble and has no entry 2, or an entry 2 of length 0;
:attr:`ForkKind.PLACEHOLDER` when entry 2 is exactly as long as the
placeholder that macOS writes for an empty fork (:data:`BLANK_FORK`, 286
bytes), which is empty only if those bytes are the placeholder's, every one
(:func:`is_blank` tells, once the caller has read them); and
:attr:`ForkKind.KEPT` in every other case: a resource fork with content; a
magic or version not listed; a count, an offset or a length that is
inconsistent, overlaps the header, the table or another entry, or runs past
the end of the file; a file shorter than its header or its table; bytes read
that do not agree with the length of the file. Nothing here raises, whatever
the bytes.
"""

from __future__ import annotations

import enum
import itertools
from dataclasses import dataclass
from typing import Final

#: The most bytes that the judgement of a ``._NAME`` reads from its start:
#: 64 KiB, enough for the header and the table of every file that macOS or
#: Samba writes (macOS writes two entries; the table of the most entries a
#: 16-bit count allows, 65,535, would need 786,446 bytes, and such a file is
#: kept, unread, as no real AppleDouble file holds one).
HEAD_LIMIT: Final = 65_536

#: The resource fork that macOS writes for a file that has none, "This
#: resource fork intentionally left blank", 286 bytes: an empty resource map,
#: whose only content is that sentence. The bytes are those of the array
#: ``empty_resourcefork`` of Samba's ``source3/lib/adouble.c``, at the tag
#: ``samba-4.21.0`` (commit ``1c7d4b5b388ae2647732ed54834d5547a8c1357a``),
#: https://github.com/samba-team/samba/blob/samba-4.21.0/source3/lib/adouble.c,
#: which Samba compares, byte for byte, with the fork of a ``._NAME`` to tell
#: this placeholder from a real fork (``ad_convert_blank_rfork``, the option
#: ``fruit:wipe_intentionally_left_blank_rfork`` of ``vfs_fruit``). They were
#: extracted from that file by a program, never typed: bytes 16 to 61 hold
#: the sentence in ASCII, followed by three spaces. The Rust crate's
#: ``BLANK_FORK`` holds the same bytes.
BLANK_FORK: Final = bytes.fromhex(
    "0000010000000100000000000000001e54686973207265736f7572636520666f"
    "726b20696e74656e74696f6e616c6c79206c65667420626c616e6b2020200000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000010000000100000000000000001e0000000000000000001c001effff"
)

#: The magic number of an AppleDouble file; AppleSingle's (``0x00051600``)
#: and every other is refused.
_MAGIC: Final = 0x0005_1607
#: The versions of AppleDouble that are read: version 1 (RFC 1740) and
#: version 2, which macOS and Samba write.
_VERSIONS: Final = frozenset({0x0001_0000, 0x0002_0000})
#: The length of the header: magic (4), version (4), filler (16) and the
#: count of entries (2).
_HEADER_LENGTH: Final = 26
#: The length of one entry of the table: ID, offset and length, 32 bits each.
_ENTRY_LENGTH: Final = 12
#: The ID of the entry that holds the resource fork.
_RESOURCE_FORK: Final = 2
#: The greatest value of 32 bits: no entry may end beyond what a 32-bit
#: offset can name.
_LARGEST_32: Final = 0xFFFF_FFFF
#: The number of bytes of a 32-bit number, and of a 16-bit one.
_WORD: Final = 4
_HALF_WORD: Final = 2


class ForkKind(enum.Enum):
    """What the bytes of a ``._NAME`` say of its resource fork, as :func:`examine` reads them."""

    EMPTY = "empty"
    """Read with certainty as AppleDouble, with no resource fork that carries content.

    No entry 2, or an entry 2 of length 0.
    """
    PLACEHOLDER = "placeholder"
    """Read with certainty as AppleDouble, with an entry 2 exactly as long as :data:`BLANK_FORK`.

    It is empty only if those bytes are the placeholder's, which the caller
    reads, at :attr:`Fork.offset`, and compares (:func:`is_blank`).
    """
    KEPT = "kept"
    """Everything else: a resource fork with content, or a file not read with certainty.

    The ``._NAME`` is kept.
    """


@dataclass(frozen=True, slots=True)
class Fork:
    """The verdict of :func:`examine`: its kind, and for a placeholder where it lies."""

    kind: ForkKind
    """Empty, a placeholder to compare, or kept."""
    offset: int = 0
    """Where the 286 bytes of entry 2 begin in the file (for a placeholder; 0 otherwise)."""


#: The verdicts that carry no offset.
_EMPTY: Final = Fork(ForkKind.EMPTY)
_KEPT: Final = Fork(ForkKind.KEPT)


def _u32_at(data: bytes, offset: int) -> int | None:
    """The big-endian unsigned 32-bit number of ``data`` at ``offset``, if the 4 bytes are there."""
    four = data[offset : offset + _WORD]
    return int.from_bytes(four, "big") if len(four) == _WORD else None


def _u16_at(data: bytes, offset: int) -> int | None:
    """The big-endian unsigned 16-bit number of ``data`` at ``offset``, if the 2 bytes are there."""
    two = data[offset : offset + _HALF_WORD]
    return int.from_bytes(two, "big") if len(two) == _HALF_WORD else None


def examine(head: bytes, size: int) -> Fork:
    """Say what the AppleDouble file with first bytes ``head`` and length ``size`` holds.

    See the module docstring: :attr:`ForkKind.EMPTY` or
    :attr:`ForkKind.PLACEHOLDER` only for a file read with certainty,
    :attr:`ForkKind.KEPT` for anything else. ``head`` must be exactly the
    first ``min(size, HEAD_LIMIT)`` bytes of the file: bytes that do not
    agree with the length (more than the file holds, or fewer than it should
    give) are themselves a reason to keep it, since the file changed between
    the two looks or was not read in full. As the Rust crate's ``examine``.

    >>> examine(BLANK_FORK, len(BLANK_FORK)).kind
    <ForkKind.KEPT: 'kept'>
    """
    decoded = _decode(head, size)
    return _KEPT if decoded is None else decoded


def _decode(head: bytes, size: int) -> Fork | None:  # noqa: PLR0911
    """Do the work of :func:`examine`, with every refusal as None.

    One return for each refusal keeps each rule of the format visible on a
    line of its own, in the order of the Rust crate's ``decode``.
    """
    # The head must be the first min(size, HEAD_LIMIT) bytes, exactly.
    if len(head) != min(size, HEAD_LIMIT):
        return None
    # The header: magic, version, the filler (not checked) and the count.
    magic, version, count = _u32_at(head, 0), _u32_at(head, 4), _u16_at(head, 24)
    if magic != _MAGIC or version not in _VERSIONS or count is None:
        return None
    # The table must lie wholly within the bytes read (and so within the
    # file, which is at least as long).
    table_end = _HEADER_LENGTH + count * _ENTRY_LENGTH
    if table_end > len(head):
        return None
    # The ranges of the entries that carry bytes, checked for overlaps once
    # all are read, and the resource fork's offset and length.
    ranges: list[tuple[int, int]] = []
    fork: tuple[int, int] | None = None
    for index in range(count):
        at = _HEADER_LENGTH + index * _ENTRY_LENGTH
        # The table lies within the head, so the three numbers are there.
        entry_id = int.from_bytes(head[at : at + 4], "big")
        offset = int.from_bytes(head[at + 4 : at + 8], "big")
        length = int.from_bytes(head[at + 8 : at + 12], "big")
        # ID 0 is no entry of the format.
        if entry_id == 0:
            return None
        if length > 0:
            end = offset + length
            # An entry's bytes may not lie in the header or the table, run
            # past the end of the file, or end beyond what 32-bit offsets
            # can name.
            if offset < table_end or end > size or end > _LARGEST_32:
                return None
            ranges.append((offset, end))
        if entry_id == _RESOURCE_FORK:
            # A second resource fork is malformed: which one would count?
            if fork is not None:
                return None
            fork = (offset, length)
    # No two entries that carry bytes may overlap.
    ranges.sort()
    if any(later[0] < earlier[1] for earlier, later in itertools.pairwise(ranges)):
        return None
    if fork is None or fork[1] == 0:
        return _EMPTY
    if fork[1] == len(BLANK_FORK):
        return Fork(ForkKind.PLACEHOLDER, fork[0])
    return _KEPT


def is_blank(data: bytes) -> bool:
    """Whether ``data`` are exactly the placeholder fork :data:`BLANK_FORK`, every byte compared.

    The caller passes the bytes of entry 2 that a placeholder verdict names.

    >>> is_blank(BLANK_FORK), is_blank(bytes(286))
    (True, False)
    """
    return data == BLANK_FORK
