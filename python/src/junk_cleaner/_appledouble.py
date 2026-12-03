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

A file is read with certainty only if every byte of it is claimed. Bytes
that no entry claims could hold anything, and a reader that ignored them
could be wrong about what the file holds: Samba's ``vfs_fruit`` writes the
bytes of a resource fork into a ``._NAME`` before it writes their length into
the header (``fruit_pwrite_rsrc_adouble`` of ``source3/modules/vfs_fruit.c``:
the data at the fork's offset first, then ``ad_fset``), so a fork being
written looks, for an instant, like a file with an empty fork followed by
bytes that no entry claims (finding A1 of the hostile review of 0.4.0). An
empty entry claims no byte: the second hostile review of 0.4.0 found a fork's
bytes hidden after an empty fork and before an empty entry 3 placed at the
end of the file, which a rule that counted empty entries towards the end let
pass. So a file is read with certainty only if every entry, an empty one
included, lies after the header and the table, and no further than the end
of the file (Samba's ``ad_unpack`` refuses an offset past the end too); every
byte after the table belongs to exactly one entry that carries bytes (those
entries, in the order of their offsets, begin at the end of the table, each
where the one before it ends, and the file ends where the last of them ends:
no gap, no overlap, nothing after them); and the resource fork (entry 2),
where there is one, is the last entry (no other entry, an empty one included,
ends after its offset, so that an empty fork lies exactly at the end of the
file). Every file that macOS, Samba and Netatalk write is so: two entries,
the Finder information (with the attributes, on macOS) from offset 50, and
the resource fork right after it, to the end of the file.

The one exception is the leftover of Samba's own wiping of a blank fork
(``ad_convert_blank_rfork`` of ``source3/lib/adouble.c``, at the tag
``samba-4.21.0``, under the option
``fruit:wipe_intentionally_left_blank_rfork``): it compares the 286 bytes of
a fork of exactly that length with the placeholder, sets the fork's length
to 0 and writes the header (``ad_fset``), and only then truncates the file
to the fork's offset (``ad_convert_truncate``, to ``ADEDOFF_RFORK_DOT_UND``
plus the new length, 0). A truncation that fails, or a server stopped
between the two, leaves an entry 2 of length 0 at the end of the bytes that
the entries claim, the last entry, followed by exactly the 286 bytes of the
placeholder at the fork's offset, and nothing after them. That file, and no
other with bytes that no entry claims, is :attr:`ForkKind.PLACEHOLDER` at
the fork's offset: the caller compares the 286 bytes there with
:data:`BLANK_FORK`, every one, as for a fork of that length.

The extended attributes in entry 9: macOS keeps a file's extended attributes
in the entry of its Finder information (entry 9), after the 32 bytes of that
information and 2 of padding: a header of 36 bytes (the magic ``ATTR``,
``0x41545452``, a tag for debugging, the total size, the start and the
length of the area of the data, 12 reserved bytes, flags and the count of
attributes), then one record for each attribute (the offset and the length
of its data, 32 bits each, its flags, 16 bits, the length of its name, 8
bits, counting the final NUL, and the name), each record beginning 4-byte
aligned from the one before. This is the layout of ``attr_header_t`` and
``attr_entry_t`` in Apple's ``copyfile.c`` (the reader of ``dot_clean`` and
``ditto``, which restore what a ``._NAME`` holds) and in the kernel's
``vfs_xattr.c``; Samba writes it the same way (``ad_pack_xattrs``). macOS
never writes the resource fork among them (``copyfile_pack`` gives it entry
2), but ``dot_clean`` restores any attribute it finds there, so an attribute
named ``com.apple.ResourceFork`` would come back as the file's resource fork
(finding A3 of the hostile review of 0.4.0). So, where entry 9 is longer
than the Finder information, its list of attributes must be read with
certainty, and must name no resource fork (in any ASCII case of the name,
failing closed), or the file is :attr:`ForkKind.KEPT`: an entry 9 longer
than 32 bytes that holds no such header, a header too short for its entry, a
total size or an area of data outside the entry, a record or a name outside
the bytes read or not before the area of data, a name shorter than 2 bytes,
longer than 128 (the longest that macOS allows, its NUL counted) or not
ended by its NUL, or an attribute's data outside the area of data. An entry
9, like an entry 2, may appear once.

Where the list lies: the readers do not agree on where to look for it, but
they agree on one layout. ``copyfile.c`` (``copyfile_unpack``) unpacks only a
file of exactly two entries whose first is entry 9, and when that entry is
longer than 32 bytes it reads the list at the fixed offset 84
(``sizeof(apple_double_header_t)``), wherever the table says that entry 9
lies; Samba (``ad_unpack_xattrs``) reads it 34 bytes after the offset of entry
9; the kernel's ``vfs_xattr.c`` reads it only where the Finder information is
the first entry, at offset 50. A file whose entry 9 lay elsewhere could show
one reader a list that names no fork and another a list that does (the
second hostile review of 0.4.0 found ``dot_clean`` restoring a 416-byte fork
from such a file that the package had judged empty). So an entry 9 longer
than 32 bytes is read only in the layout that every writer uses
(``copyfile_pack``, Samba's ``ad_init``, Netatalk): at offset 50, as the first
of exactly two entries, where all three readers find the list at offset 84;
anything else is :attr:`ForkKind.KEPT`. An entry 9 no longer than the Finder
information holds no list for any reader, and may lie anywhere the table
allows. As the Rust crate's ``decode`` and ``attributes_hold_no_fork``.
"""

from __future__ import annotations

import enum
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
#: The ID of the entry that holds the Finder information, and, in a file that
#: macOS writes, the list of extended attributes after it (see the module
#: docstring).
_FINDER_INFO: Final = 9
#: The length of the Finder information at the start of entry 9; an entry 9
#: no longer than it holds no list of attributes.
_FINDER_INFO_LENGTH: Final = 32
#: Where an entry 9 longer than the Finder information must begin to be read:
#: offset 50, right after a table of two entries
#: (``offsetof(apple_double_header_t, finfo)`` of ``copyfile.c``), where every
#: writer puts it (see the module docstring).
_FINDER_INFO_AT: Final = 50
#: The one count of entries with which an entry 9 longer than the Finder
#: information is read: two, entry 9 the first (see the module docstring).
_ENTRIES_WITH_ATTRIBUTES: Final = 2
#: Where the header of the list of attributes begins: offset 84, after the 32
#: bytes of the Finder information at offset 50 and 2 bytes of padding
#: (``sizeof(apple_double_header_t)`` of ``copyfile.c``, the fixed offset at
#: which ``dot_clean`` reads it).
_ATTRIBUTES_AT: Final = _FINDER_INFO_AT + _FINDER_INFO_LENGTH + 2
#: The length of the header of the list of attributes: the magic, the tag for
#: debugging, the total size, the start and the length of the area of the data
#: (32 bits each), 12 reserved bytes, the flags and the count of attributes
#: (16 bits each).
_ATTRIBUTES_HEADER_LENGTH: Final = 36
#: The magic of the header of the list of attributes, ``ATTR``.
_ATTRIBUTES_MAGIC: Final = 0x4154_5452
#: The length of the fixed part of the record of one attribute: the offset and
#: the length of its data (32 bits each), its flags (16 bits) and the length of
#: its name (8 bits).
_ATTRIBUTE_FIXED_LENGTH: Final = 11
#: The shortest and the longest names of an attribute, their final NUL
#: counted: a character and the NUL, and 127 bytes of name
#: (``XATTR_MAXNAMELEN`` of macOS) and the NUL, as ``copyfile.c`` checks.
_ATTRIBUTE_NAME_SHORTEST: Final = 2
_ATTRIBUTE_NAME_LIMIT: Final = 128
#: The name under which ``dot_clean`` would restore an attribute as the file's
#: resource fork (``XATTR_RESOURCEFORK_NAME`` of macOS), in lower case: it is
#: compared without regard to ASCII case.
_RESOURCE_FORK_ATTRIBUTE: Final = b"com.apple.resourcefork"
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


def _decode(head: bytes, size: int) -> Fork | None:  # noqa: PLR0911, PLR0912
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
    # The ranges of the entries that carry bytes, which must claim every byte
    # after the table once all are read; where the entries other than the
    # resource fork end, the furthest (the end of the table, where there is
    # none), which the fork must not precede; the resource fork and the
    # Finder information, each of which may appear once.
    ranges: list[tuple[int, int]] = []
    others_end = table_end
    once: dict[int, tuple[int, int]] = {}
    for index in range(count):
        at = _HEADER_LENGTH + index * _ENTRY_LENGTH
        # The table lies within the head, so the three numbers are there.
        entry_id = int.from_bytes(head[at : at + 4], "big")
        offset = int.from_bytes(head[at + 4 : at + 8], "big")
        length = int.from_bytes(head[at + 8 : at + 12], "big")
        # ID 0 is no entry of the format.
        if entry_id == 0:
            return None
        # Every entry, an empty one included, lies after the header and the
        # table; its bytes may not run past the end of the file, nor end
        # beyond what 32-bit offsets can name.
        entry_end = offset + length
        if offset < table_end or entry_end > size or entry_end > _LARGEST_32:
            return None
        if length > 0:
            ranges.append((offset, entry_end))
        # An entry 9 that holds a list of attributes is read only at offset
        # 50, as the first of exactly two entries, where every reader finds
        # the list at offset 84 (finding A3 of the second hostile review of
        # 0.4.0; see the module docstring).
        if (
            entry_id == _FINDER_INFO
            and length > _FINDER_INFO_LENGTH
            and (count != _ENTRIES_WITH_ATTRIBUTES or index != 0 or offset != _FINDER_INFO_AT)
        ):
            return None
        if entry_id in (_RESOURCE_FORK, _FINDER_INFO):
            # A second resource fork, or a second Finder information, is
            # malformed: which one would count?
            if entry_id in once:
                return None
            once[entry_id] = (offset, length)
        if entry_id != _RESOURCE_FORK:
            others_end = max(others_end, entry_end)
    # Every byte after the table belongs to exactly one entry that carries
    # bytes: in the order of their offsets, each begins where the one before
    # ends, the first at the end of the table (no gap, no overlap; finding
    # A1, and the second hostile review of 0.4.0: an empty entry claims no
    # byte). ``reach`` is where the bytes so claimed end.
    reach = table_end
    for start, end in sorted(ranges):
        if start != reach:
            return None
        reach = end
    fork = once.get(_RESOURCE_FORK)
    # The resource fork is the last entry: no other ends after its offset.
    if fork is not None and others_end > fork[0]:
        return None
    # The list of attributes in entry 9 must be read with certainty, and must
    # name no resource fork (finding A3).
    finder = once.get(_FINDER_INFO)
    if finder is not None and not _attributes_hold_no_fork(head, finder[1]):
        return None
    # The file must end where the bytes that the entries claim end, but for
    # the leftover of Samba's wiping of a blank fork: an empty entry 2 there,
    # the last entry, followed by exactly the 286 bytes that the caller
    # compares with the placeholder.
    if size != reach:
        if fork is not None and fork[1] == 0 and reach == fork[0] == size - len(BLANK_FORK):
            return Fork(ForkKind.PLACEHOLDER, fork[0])
        return None
    if fork is None or fork[1] == 0:
        return _EMPTY
    if fork[1] == len(BLANK_FORK):
        return Fork(ForkKind.PLACEHOLDER, fork[0])
    return _KEPT


def _attributes_hold_no_fork(head: bytes, length: int) -> bool:  # noqa: PLR0911
    """Whether the list of attributes in entry 9 is read with certainty and names no fork.

    Entry 9 is ``length`` bytes long; the list follows its Finder
    information (see the module docstring). An entry 9 that holds a list
    lies at offset 50 (the caller, :func:`_decode`, has made sure of it), so
    the list's header is read at offset 84, where ``copyfile.c`` reads it.
    True if the list is read with certainty and names no resource fork, or
    if the entry is no longer than the Finder information and holds no list;
    False, and the file is kept, otherwise. The header and the records must
    lie within ``head``, the first bytes of the file; the data of the
    attributes need not, and are never read. Nothing here raises, whatever
    the bytes. As the Rust crate's ``attributes_hold_no_fork``.
    """
    if length <= _FINDER_INFO_LENGTH:
        return True
    # The header lies within the entry, and within the bytes read.
    entry_end = _FINDER_INFO_AT + length
    header = _ATTRIBUTES_AT
    header_end = header + _ATTRIBUTES_HEADER_LENGTH
    if header_end > entry_end or header_end > len(head):
        return False
    if _u32_at(head, header) != _ATTRIBUTES_MAGIC:
        return False
    total = int.from_bytes(head[header + 8 : header + 12], "big")
    data_start = int.from_bytes(head[header + 12 : header + 16], "big")
    data_end = data_start + int.from_bytes(head[header + 16 : header + 20], "big")
    attributes = int.from_bytes(head[header + 34 : header + 36], "big")
    # The list and its data end within the entry; the area of the data lies
    # after the header, and ends within the total size.
    if total > entry_end or data_start < header_end or data_end > total:
        return False
    # The records, from the end of the header, each within the bytes read and
    # before the area of the data.
    at = header_end
    for _ in range(attributes):
        name_at = at + _ATTRIBUTE_FIXED_LENGTH
        name_length = head[name_at - 1] if name_at <= len(head) else 0
        name_end = name_at + name_length
        if (
            name_end > data_start
            or name_end > len(head)
            or not _ATTRIBUTE_NAME_SHORTEST <= name_length <= _ATTRIBUTE_NAME_LIMIT
        ):
            return False
        name = head[name_at:name_end]
        # The name ends with its NUL; up to the first NUL is the name that a
        # reader in C uses.
        if name[-1] != 0:
            return False
        if name.split(b"\0", 1)[0].lower() == _RESOURCE_FORK_ATTRIBUTE:
            return False
        # The data of the attribute lies within the area of the data.
        data = int.from_bytes(head[at : at + 4], "big")
        data_length = int.from_bytes(head[at + 4 : at + 8], "big")
        if data < data_start or data + data_length > data_end:
            return False
        # The next record begins 4-byte aligned from this one
        # (ATTR_ENTRY_LENGTH of copyfile.c).
        at += (_ATTRIBUTE_FIXED_LENGTH + name_length + 3) & ~3
    return True


def is_blank(data: bytes) -> bool:
    """Whether ``data`` are exactly the placeholder fork :data:`BLANK_FORK`, every byte compared.

    The caller passes the bytes of entry 2 that a placeholder verdict names.

    >>> is_blank(BLANK_FORK), is_blank(bytes(286))
    (True, False)
    """
    return data == BLANK_FORK
