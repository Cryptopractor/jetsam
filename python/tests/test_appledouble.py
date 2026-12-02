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


def test_files_shaped_as_macos_writes_them() -> None:
    """Entry 9 at 50, 3,760 bytes long; entry 2 at 3,810, empty, blank or real."""
    attributes = bytes([0x22]) * 3_760

    def shaped(length: int, fork: bytes) -> bytes:
        """A file of the shape macOS writes, with a fork of ``length`` holding ``fork``."""
        return appledouble(0x0002_0000, [(9, 50, 3_760), (2, 3_810, length)], attributes + fork)

    assert whole(shaped(0, b"")) == EMPTY
    blank = shaped(286, BLANK_FORK)
    assert whole(blank) == Fork(ForkKind.PLACEHOLDER, 3_810)
    assert is_blank(blank[3_810:])
    assert whole(shaped(4, b"data")) == KEPT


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
    overflowing = appledouble(0x0002_0000, [(9, 0xFFFF_FFF0, 0x20)], b"")
    assert whole(overflowing) == KEPT
    assert examine(overflowing.ljust(HEAD_LIMIT, b"\x00"), huge) == KEPT
    fitting = appledouble(0x0002_0000, [(9, 0xFFFF_FFD0, 0x20)], b"")
    assert examine(fitting.ljust(HEAD_LIMIT, b"\x00"), huge) == EMPTY
    assert whole(appledouble(0x0002_0000, [(2, 50, 0), (2, 50, 0)], b"")) == KEPT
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
    long = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 286)], FINDER).ljust(HEAD_LIMIT, b"\x00")
    assert examine(long, HEAD_LIMIT + 10) == Fork(ForkKind.PLACEHOLDER, 82)
    assert examine(long[:-1], HEAD_LIMIT + 10) == KEPT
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
        assert fork_of(data) == (verdict.offset, 286)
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
