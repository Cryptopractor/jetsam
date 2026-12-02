# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of junk_cleaner._appledouble: crafted AppleDouble files, every
# malformed header, truncation at every byte, and random input.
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

"""Tests of junk_cleaner._appledouble, as the Rust crate's tests of src/appledouble.rs."""

from __future__ import annotations

import random
from collections.abc import Callable

import pytest

from junk_cleaner._appledouble import (
    BLANK_FORK,
    HEAD_LIMIT,
    Fork,
    ForkKind,
    examine,
    is_blank,
)

#: The magic of AppleDouble, and the versions read.
MAGIC = 0x0005_1607
VERSIONS = (0x0001_0000, 0x0002_0000)
#: The 32 bytes of Finder information, as entry 9.
FINDER = bytes([0x11]) * 32
EMPTY = Fork(ForkKind.EMPTY)
KEPT = Fork(ForkKind.KEPT)


def appledouble(version: int, entries: list[tuple[int, int, int]], body: bytes) -> bytes:
    """An AppleDouble file of ``version`` with ``entries`` (ID, offset, length) and ``body``."""
    head = MAGIC.to_bytes(4, "big") + version.to_bytes(4, "big") + b"Mac OS X        "
    table = b"".join(
        entry.to_bytes(4, "big") + offset.to_bytes(4, "big") + length.to_bytes(4, "big")
        for entry, offset, length in entries
    )
    return head + len(entries).to_bytes(2, "big") + table + body


def whole(data: bytes) -> Fork:
    """The verdict on a whole file of ``data``."""
    return examine(data, len(data))


def test_the_placeholder_is_sambas() -> None:
    """286 bytes, the sentence in ASCII from byte 16, the Rust crate's bytes."""
    assert len(BLANK_FORK) == 286
    assert BLANK_FORK[16:62] == b"This resource fork intentionally left blank   "
    assert is_blank(BLANK_FORK)
    assert not is_blank(BLANK_FORK[:285])
    assert not is_blank(bytes(286))
    assert BLANK_FORK.hex().endswith("0000001c001effff")


def test_forks_are_told_apart() -> None:
    """No fork, or one of length 0, is empty; a placeholder names its offset; a real fork stays."""
    assert whole(appledouble(0x0002_0000, [(9, 38, 32)], FINDER)) == EMPTY
    for version in VERSIONS:
        assert whole(appledouble(version, [(9, 50, 32), (2, 82, 0)], FINDER)) == EMPTY
    placeholder = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 286)], FINDER + BLANK_FORK)
    verdict = whole(placeholder)
    assert verdict == Fork(ForkKind.PLACEHOLDER, 82)
    assert is_blank(placeholder[verdict.offset : verdict.offset + 286])
    real = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 300)], FINDER + bytes([0x42]) * 300)
    assert whole(real) == KEPT
    assert whole(appledouble(0x0002_0000, [(2, 38, 1)], b"\x00")) == KEPT
    lookalike = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 286)], FINDER + b"B" * 286)
    assert whole(lookalike) == Fork(ForkKind.PLACEHOLDER, 82)
    assert not is_blank(lookalike[82:])


@pytest.mark.parametrize("position", range(286))
def test_a_placeholder_changed_anywhere_is_not_blank(position: int) -> None:
    """The placeholder with any one of its 286 bytes changed is never blank."""
    for new in (BLANK_FORK[position] ^ 0x01, (BLANK_FORK[position] + 0x80) % 256):
        altered = bytearray(BLANK_FORK)
        altered[position] = new
        assert not is_blank(bytes(altered))


def finder_entry(attributes: list[tuple[bytes, bytes]], area: int = 0) -> bytes:
    """The bytes of entry 9 as macOS writes them at offset 50 (``copyfile_pack``).

    32 bytes of Finder information, 2 of padding, the header of the list of
    attributes, a record for each of ``attributes`` (its name, without its
    NUL, and its data), each 4-byte aligned, and then the data, the area of
    the data padded to ``area`` bytes where that is longer. As the Rust
    crate's test helper.
    """
    records = []
    for name, _ in attributes:
        length = len(name) + 1
        records.append((length, (11 + length + 3) & ~3))
    header_end = 50 + 34 + 36
    data_start = header_end + sum(step for _, step in records)
    data = b"".join(value for _, value in attributes)
    total = max(data_start + len(data), 50 + area)
    entry = bytearray(b"\x11" * 32 + b"\0\0" + b"ATTR" + bytes(4))
    entry += total.to_bytes(4, "big") + data_start.to_bytes(4, "big")
    entry += len(data).to_bytes(4, "big") + bytes(14) + len(attributes).to_bytes(2, "big")
    at = data_start
    for (name, value), (length, step) in zip(attributes, records, strict=True):
        record = at.to_bytes(4, "big") + len(value).to_bytes(4, "big") + bytes(2)
        record += bytes([length]) + name + b"\0"
        entry += record.ljust(step, b"\0")
        at += len(value)
    entry += data
    return bytes(entry.ljust(total - 50, b"\0"))


def macos_file(attributes: list[tuple[bytes, bytes]], fork: bytes, area: int = 0) -> bytes:
    """A whole file shaped as macOS writes it: entry 9 of :func:`finder_entry`, then ``fork``."""
    entry = finder_entry(attributes, area)
    return appledouble(
        0x0002_0000, [(9, 50, len(entry)), (2, 50 + len(entry), len(fork))], entry + fork
    )


#: The very bytes that macOS wrote for a file with a tag and an attribute of
#: its own (the AppleDouble member that ``tar`` on macOS 27 wrote for it), and
#: for one with Finder information alone; the Rust crate's tests hold them too.
MACOS_TAGGED = bytes.fromhex(
    "00051607000200004d6163204f53205820202020202020200002000000090000"
    "0032000000a800000002000000da000000000000000000000000000000000000"
    "00000000000000000000000000000000000000004154545200000000000000da"
    "000000c00000001a00000000000000000000000000000002000000c000000014"
    "000024636f6d2e6170706c652e6d657461646174613a5f6b4d444974656d5573"
    "6572546167730000000000d40000000600000a757365722e6e6f746500000000"
    "62706c6973743030a10155477265656e0a36080a61206e6f7465"
)
MACOS_PLAIN = bytes.fromhex(
    "00051607000200004d6163204f53205820202020202020200002000000090000"
    "0032000000460000000200000078000000004141414141414141414141414141"
    "4141414141414141414141414141414141410000415454520000000000000078"
    "000000780000000000000000000000000000000000000000"
)


def test_files_shaped_as_macos_writes_them() -> None:
    """Entry 9 at 50, 3,760 bytes long, with attributes; entry 2 at 3,810, empty, blank or real."""
    tags = [(b"com.apple.metadata:_kMDItemUserTags", b"bplist00 a tag"), (b"user.note", b"a note")]
    assert whole(macos_file(tags, b"", 3_760)) == EMPTY
    blank = macos_file(tags, BLANK_FORK, 3_760)
    assert whole(blank) == Fork(ForkKind.PLACEHOLDER, 3_810)
    assert is_blank(blank[3_810:])
    assert whole(macos_file(tags, b"data", 3_760)) == KEPT
    # Written by macOS itself.
    assert len(MACOS_TAGGED) == 218
    assert whole(MACOS_TAGGED) == EMPTY
    assert len(MACOS_PLAIN) == 120
    assert whole(MACOS_PLAIN) == EMPTY


def test_files_end_where_their_entries_end() -> None:
    """A file is read with certainty only if it ends where its last entry ends (finding A1).

    Bytes after it, whatever they are, keep it, as a fork that Samba writes
    before its length is; but for the leftover of Samba's wiping of a blank
    fork, an empty entry 2 at the end of the entries followed by exactly 286
    bytes, which the caller compares with the placeholder.
    """
    empty = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 0)], FINDER)
    assert whole(empty) == EMPTY
    for trailing in (b"x", b"MY PRECIOUS RESOURCE FORK", bytes(4_000)):
        assert whole(empty + trailing) == KEPT
    finder = appledouble(0x0002_0000, [(9, 38, 32)], FINDER)
    assert whole(finder) == EMPTY
    assert whole(finder + b"\0") == KEPT
    none = appledouble(0x0002_0000, [], b"")
    assert whole(none) == EMPTY
    assert whole(none + b"\0") == KEPT
    leftover = empty + BLANK_FORK
    assert whole(leftover) == Fork(ForkKind.PLACEHOLDER, 82)
    assert is_blank(leftover[82:])
    assert whole(leftover + b"\0") == KEPT
    assert whole(leftover[:-1]) == KEPT
    not_last = appledouble(0x0002_0000, [(2, 50, 0), (9, 50, 32)], FINDER) + BLANK_FORK
    assert whole(not_last) == KEPT
    lookalike = empty + b"B" * 286
    assert whole(lookalike) == Fork(ForkKind.PLACEHOLDER, 82)
    assert not is_blank(lookalike[82:])


def test_attributes_that_name_a_fork_are_kept() -> None:
    """The list of attributes in entry 9 must name no resource fork (finding A3).

    ``dot_clean`` would restore an attribute named ``com.apple.ResourceFork``
    as the file's fork; so would it in any ASCII case of the name, as the
    second attribute, or cut at its first NUL by a reader in C.
    """
    hidden = [(b"com.apple.ResourceFork", b"HIDDEN RESOURCE FORK")]
    assert whole(macos_file(hidden, b"")) == KEPT
    assert whole(macos_file(hidden, BLANK_FORK)) == KEPT
    spelt = [(b"user.tag", b"hello"), (b"COM.APPLE.resourcefork", b"fork")]
    assert whole(macos_file(spelt, b"")) == KEPT
    assert whole(macos_file([(b"com.apple.ResourceFork\0x", b"fork")], b"")) == KEPT
    assert whole(macos_file([(b"user.tag", b"hello")], b"")) == EMPTY
    assert whole(macos_file([], b"")) == EMPTY


#: A file of one attribute, ``user.tag``: the header at 84 (magic 84, total
#: size 92, start of the data 96, its length 100, count 118), the record at 120
#: (data 120, its length 124, the length of the name 130, the name from 131).
TAGGED = macos_file([(b"user.tag", b"hello")], b"")


@pytest.mark.parametrize(
    ("offset", "value"),
    [
        (84, b"X"),  # No magic.
        (92, (1_000).to_bytes(4, "big")),  # A total size beyond the entry.
        (96, (100).to_bytes(4, "big")),  # The data starting inside the header.
        (100, (1_000).to_bytes(4, "big")),  # The data running past the total size.
        (119, b"\x02"),  # More records than the bytes before the data hold.
        (118, b"\xff"),
        (130, b"\x01"),  # A name too short.
        (130, b"\xc8"),  # A name too long.
        (139, b"x"),  # A name without its NUL.
        (120, (100).to_bytes(4, "big")),  # Data before the area of the data.
        (124, (6).to_bytes(4, "big")),  # Data past its end.
    ],
)
def test_unreadable_attributes_are_kept(offset: int, value: bytes) -> None:
    """Every way in which the list of attributes cannot be read with certainty keeps the file."""
    assert whole(TAGGED) == EMPTY
    data = bytearray(TAGGED)
    data[offset : offset + len(value)] = value
    assert whole(bytes(data)) == KEPT


def test_entries_that_hold_no_list_are_kept() -> None:
    """An entry 9 too short for a header, holding something else, or beyond the bytes read."""
    assert whole(appledouble(0x0002_0000, [(9, 38, 60)], bytes(60))) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 38, 100)], bytes(100))) == KEPT
    far = appledouble(0x0002_0000, [(9, 65_500, 200)], b"").ljust(65_500, b"\0")
    far = (far + finder_entry([(b"user.tag", b"hello")])[:36]).ljust(HEAD_LIMIT, b"\0")
    assert examine(far, 65_700) == KEPT
    # A count of records that runs past the bytes read.
    many = bytearray(TAGGED)
    many[118:120] = b"\xff\xff"
    many[96:100] = (0xFFFF).to_bytes(4, "big")
    many[92:96] = (0xFFFF).to_bytes(4, "big")
    assert whole(bytes(many)) == KEPT


#: The valid file that the malformed ones are made from: 82 bytes.
GOOD = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 0)], FINDER)


def changed(change: Callable[[bytearray], None]) -> Fork:
    """The verdict on :data:`GOOD` after ``change``."""
    data = bytearray(GOOD)
    change(data)
    return whole(bytes(data))


def put(offset: int, value: bytes) -> Callable[[bytearray], None]:
    """A change that writes ``value`` at ``offset``."""

    def change(data: bytearray) -> None:
        """Write the value."""
        data[offset : offset + len(value)] = value

    return change


@pytest.mark.parametrize(
    ("offset", "value"),
    [
        (3, b"\x00"),  # A magic that is not AppleDouble's.
        (0, (0x0005_1600).to_bytes(4, "big")),  # AppleSingle's magic.
        (4, (0).to_bytes(4, "big")),  # Versions not listed.
        (4, (0x0003_0000).to_bytes(4, "big")),
        (4, (0x0001_0001).to_bytes(4, "big")),
        (25, b"\x09"),  # A count too large for the bytes and the file.
        (24, b"\xff\xff"),
        (29, b"\x00"),  # An entry of ID 0.
        (33, b"\x0a"),  # An entry overlapping the header.
        (33, b"\x31"),  # An entry overlapping the table.
        (37, b"\x21"),  # An entry running past the end of the file.
    ],
)
def test_malformed_headers_are_kept(offset: int, value: bytes) -> None:
    """Every kind of malformed header, table or entry is kept."""
    assert whole(GOOD) == EMPTY
    assert changed(put(offset, value)) == KEPT


def test_malformed_tables_are_kept() -> None:
    """Overlapping entries, a 32-bit overflow, two resource forks and short files are kept."""
    assert whole(appledouble(0x0002_0000, [(9, 50, 32), (2, 70, 20)], bytes(52))) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 50, 40), (3, 60, 4)], bytes(40))) == KEPT
    huge = 0xFFFF_FFFF + 0x100
    overflowing = appledouble(0x0002_0000, [(3, 0xFFFF_FFF0, 0x20)], b"")
    assert whole(overflowing) == KEPT
    assert examine(overflowing.ljust(HEAD_LIMIT, b"\x00"), huge) == KEPT
    fitting = appledouble(0x0002_0000, [(3, 0xFFFF_FFD0, 0x20)], b"")
    assert examine(fitting.ljust(HEAD_LIMIT, b"\x00"), 0xFFFF_FFF0) == EMPTY
    assert whole(appledouble(0x0002_0000, [(2, 50, 0), (2, 50, 0)], bytes(24))) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 50, 0), (9, 50, 0)], b"")) == KEPT
    # An empty entry before the end of the table, or after the end of the file.
    assert whole(appledouble(0x0002_0000, [(9, 50, 32), (2, 0, 0)], FINDER)) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 50, 32), (2, 83, 0)], FINDER)) == KEPT
    assert whole(GOOD[:25]) == KEPT
    assert whole(b"") == KEPT


def test_heads_that_disagree_with_the_size_are_kept() -> None:
    """More bytes than the file holds, fewer than it gives, or not the limit for a long file."""
    size = len(GOOD)
    assert examine(GOOD, size) == EMPTY
    assert examine(GOOD, size - 1) == KEPT
    assert examine(GOOD, size + 1) == KEPT
    assert examine(GOOD[:-1], size) == KEPT
    assert examine(GOOD, -1) == KEPT
    size = HEAD_LIMIT + 10
    long = appledouble(0x0002_0000, [(9, 50, 32), (2, size - 286, 286)], FINDER)
    long = long.ljust(HEAD_LIMIT, b"\x00")
    assert examine(long, size) == Fork(ForkKind.PLACEHOLDER, size - 286)
    assert examine(long[:-1], size) == KEPT
    far = appledouble(0x0002_0000, [(2, 70_000, 286)], b"").ljust(HEAD_LIMIT, b"\x00")
    assert examine(far, 70_286) == Fork(ForkKind.PLACEHOLDER, 70_000)
    assert examine(far, 70_285) == KEPT


@pytest.mark.parametrize(
    "valid",
    [
        appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 286)], FINDER + BLANK_FORK),
        GOOD,
    ],
    ids=["placeholder", "empty"],
)
def test_truncation_at_every_byte_is_kept(valid: bytes) -> None:
    """A valid file whose entries reach its last byte, cut short anywhere, is kept."""
    assert whole(valid) != KEPT
    for length in range(len(valid)):
        assert whole(valid[:length]) == KEPT, length


def fork_of(data: bytes) -> tuple[int, int] | str | None:
    """An independent, simple reading of entry 2 of ``data``.

    ``"unreadable"`` without the magic, a version read, or a table that the
    bytes hold; None without an entry 2; else the offset and length of the
    last entry 2 of the table.
    """
    if len(data) < 26 or int.from_bytes(data[:4], "big") != MAGIC:
        return "unreadable"
    if int.from_bytes(data[4:8], "big") not in VERSIONS:
        return "unreadable"
    count = int.from_bytes(data[24:26], "big")
    if 26 + 12 * count > len(data):
        return "unreadable"
    found: tuple[int, int] | None = None
    for index in range(count):
        at = 26 + 12 * index
        if int.from_bytes(data[at : at + 4], "big") == 2:
            found = (
                int.from_bytes(data[at + 4 : at + 8], "big"),
                int.from_bytes(data[at + 8 : at + 12], "big"),
            )
    return found


def agrees(data: bytes) -> None:
    """Check the verdict on a whole file of ``data`` against the independent reading."""
    verdict = whole(data)
    if verdict.kind is ForkKind.EMPTY:
        fork = fork_of(data)
        assert fork is None or (isinstance(fork, tuple) and fork[1] == 0), fork
    elif verdict.kind is ForkKind.PLACEHOLDER:
        # A fork of 286 bytes, or Samba's leftover: an empty fork, and the
        # 286 bytes after it at the end of the file.
        fork = fork_of(data)
        assert fork == (verdict.offset, 286) or (
            fork == (verdict.offset, 0) and verdict.offset + 286 == len(data)
        ), fork
        assert verdict.offset + 286 <= len(data)


def test_random_input_is_read_safely() -> None:
    """Random input never raises, and every verdict agrees with an independent reading."""
    generator = random.Random(0x0004_0000_2026_1202)  # noqa: S311 - not for secrets
    for _ in range(5_000):
        data = generator.randbytes(generator.randrange(400))
        agrees(data)
        examine(data, generator.randrange(-10, 2**64))
    for _ in range(5_000):
        entries = [
            (generator.randrange(12), generator.randrange(400), generator.randrange(300))
            for _ in range(generator.randrange(5))
        ]
        body = generator.randbytes(generator.randrange(500))
        agrees(appledouble(generator.choice(VERSIONS), entries, body))
    valid = [
        appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 286)], FINDER + BLANK_FORK),
        GOOD,
        appledouble(0x0001_0000, [(9, 38, 32)], FINDER),
    ]
    for original in valid:
        for _ in range(3_000):
            mutated = bytearray(original)
            mutated[generator.randrange(len(mutated))] = generator.randrange(256)
            agrees(bytes(mutated))
