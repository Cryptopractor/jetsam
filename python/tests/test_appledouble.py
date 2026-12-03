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

import hashlib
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


def sparse(size: int, runs: list[tuple[int, str]]) -> bytes:
    """A file of ``size`` bytes, zeros but for ``runs``, each its offset and its bytes.

    Each run's bytes are given in hexadecimal. The files that real Macs
    wrote, which are mostly zeros, written so. As the Rust crate's test
    helper.
    """
    data = bytearray(size)
    for offset, text in runs:
        run = bytes.fromhex(text)
        data[offset : offset + len(run)] = run
    return bytes(data)


#: The runs of the placeholder fork at 3,810, the end of the 4,096-byte
#: ``._NAME`` files that macOS writes on FAT and exFAT (see :func:`sparse`).
PLACEHOLDER_AT_3810 = [
    (3_812, "0100000001"),
    (
        3_825,
        "1e54686973207265736f7572636520666f726b20696e74656e74696f6e616c6c79206c65667420626c616e6b202020",
    ),
    (4_068, "0100000001"),
    (4_081, "1e"),
    (4_091, "1c001effff"),
]
#: The header and table of the 4,096-byte files of :func:`test_files_that_real_macs_wrote`.
REAL_HEADER = (
    "051607000200004d6163204f53205820202020202020200002000000090000003200000eb00000000200000ee2"
)


def test_files_that_real_macs_wrote() -> None:
    """The very bytes of ``._NAME`` files that macOS 27 wrote on FAT and exFAT, judged as before.

    Written by ``cp`` and by setting attributes directly, on volumes that
    the reviewers of 0.4.0 made (kept here as runs of bytes): every one two
    entries, entry 9 at 50 and the fork after it to the end of the file. As
    the Rust crate's test.
    """
    tagged = sparse(
        4_096,
        [
            (1, REAL_HEADER + "0000011e"),
            (84, "415454520000000000000ee2000000a800000039"),
            (
                119,
                "01000000a800000039000024636f6d2e6170706c652e6d657461646174613a5f6b4d444974656d55"
                "73657254616773000062706c6973743030a20102555265640a3654576f726b080b11000000000000"
                "01010000000000000003",
            ),
            (224, "16"),
            *PLACEHOLDER_AT_3810,
        ],
    )
    quarantined = sparse(
        4_096,
        [
            (1, REAL_HEADER + "0000011e"),
            (84, "415454520000000000000ee20000009800000015"),
            (
                119,
                "010000009800000015000015636f6d2e6170706c652e71756172616e74696e650030303833"
                "3b36373439633061303b5361666172693b",
            ),
            *PLACEHOLDER_AT_3810,
        ],
    )
    finder = sparse(
        4_096,
        [
            (1, REAL_HEADER + "0000011e5445585474747874"),
            (84, "415454520000000000000ee200000078"),
            *PLACEHOLDER_AT_3810,
        ],
    )
    for real in (tagged, quarantined, finder):
        assert whole(real) == Fork(ForkKind.PLACEHOLDER, 3_810)
        assert is_blank(real[3_810:])
        assert whole(real + b"\0") == KEPT
    forked = (
        sparse(3_810, [(1, REAL_HEADER + "000003e8"), (84, "415454520000000000000ee200000078")])
        + (b"REAL RESOURCE FORK DATA " * 42)[:1_000]
    )
    assert len(forked) == 4_810
    assert whole(forked) == KEPT


def moved_finder(payload: bytes) -> bytes:
    """The reviewer's file of the second hostile review of 0.4.0 (``craft_moved_finder.py``).

    Two entries, entry 9 (70 bytes) at 572 and an empty fork at 642, the end
    of the file; at offset 84, where ``copyfile.c`` reads the list of
    attributes whatever the table says, a list naming
    ``com.apple.ResourceFork`` with ``payload``, the bytes of a hidden fork,
    which ``dot_clean`` restored; and in entry 9 itself, where the package
    read it, a list naming nothing. As the Rust crate's test helper.
    """
    name = b"com.apple.ResourceFork\0"
    data_at = 120 + ((11 + len(name) + 3) & ~3)
    finder_at = (data_at + len(payload) + 3) & ~3
    size = finder_at + 70
    data = bytearray(
        appledouble(0x0002_0000, [(9, finder_at, 70), (2, size, 0)], b"").ljust(size, b"\0")
    )

    def word(value: int) -> bytes:
        """``value`` as 32 bits, big-endian."""
        return value.to_bytes(4, "big")

    listed = b"ATTR" + bytes(4) + word(size) + word(data_at) + word(len(payload)) + bytes(14)
    listed += (1).to_bytes(2, "big") + word(data_at) + word(len(payload)) + bytes(2)
    listed += bytes([len(name)]) + name
    data[84 : 84 + len(listed)] = listed
    data[data_at : data_at + len(payload)] = payload
    benign = b"ATTR" + bytes(4) + word(size) + word(size) + bytes(20)
    data[finder_at + 34 : finder_at + 70] = benign
    return bytes(data)


#: The SHA-512 of the reviewer's 642-byte file (``._doc.txt``, of ``run1.hex``).
MOVED_FINDER_SHA512 = (
    "80002743474c6fb0c44ef737045f6bf57c996256ff37c5b92d2e525280ca0be9"
    "333ce54d24db16e64fb563a3a53a9df4abd13593c2e76e94e7ead47f5ab3298a"
)


def test_attributes_are_read_only_where_every_reader_finds_them() -> None:
    """An entry 9 that holds attributes is read only at 50, as the first of exactly two entries.

    Every reader finds the list at 84 there (finding A3 of the second
    hostile review of 0.4.0: ``dot_clean`` read it at 84 whatever the table
    said, and restored a fork from a file that the package judged empty).
    Anything else is kept; an entry 9 of 32 bytes may lie anywhere. As the
    Rust crate's test.
    """
    moved = moved_finder(b"MY PRECIOUS RESOURCE FORK " * 16)
    assert len(moved) == 642
    assert hashlib.sha512(moved).hexdigest() == MOVED_FINDER_SHA512
    assert whole(moved) == KEPT
    entry = finder_entry([(b"user.tag", b"hello")])
    length = len(entry)
    for version in VERSIONS:
        at_50 = appledouble(version, [(9, 50, length), (2, 50 + length, 0)], entry)
        assert whole(at_50) == EMPTY
    assert whole(appledouble(0x0002_0000, [(3, 50, 0), (9, 50, length)], entry)) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 38, length)], entry)) == KEPT
    three = [(9, 62, length), (3, 62 + length, 0), (2, 62 + length, 0)]
    assert whole(appledouble(0x0002_0000, three, entry)) == KEPT
    gapped = appledouble(0x0002_0000, [(9, 52, length), (2, 52 + length, 0)], b"\0\0" + entry)
    assert whole(gapped) == KEPT
    late = appledouble(0x0002_0000, [(9, 54, length), (2, 50, 4)], b"fork" + entry)
    assert whole(late) == KEPT
    plain = appledouble(0x0002_0000, [(3, 50, 4), (9, 54, 32)], b"name" + FINDER)
    assert whole(plain) == EMPTY


def hidden_after_an_empty_fork(fork: bytes) -> bytes:
    """The reviewer's file of the second hostile review of 0.4.0 for finding A1 (``make_e2e.py``).

    Entry 9 at 62, an empty fork at 94, the bytes of a fork from 94 that no
    entry claims, and an empty entry 3 at their end, the end of the file.
    As the Rust crate's test helper.
    """
    end = 94 + len(fork)
    # The reviewer's Finder information: 32 zeros.
    return appledouble(0x0002_0000, [(9, 62, 32), (2, 94, 0), (3, end, 0)], bytes(32) + fork)


#: The SHA-512 of the reviewer's 406-byte file (``._gap.txt``).
HIDDEN_SHA512 = (
    "c45be914a1f147547265c139e48d30c8b1f778b75b6211ce1f1321167f288cc3"
    "6925e40639b633818fb3c8cb45645bac5c2e9bc4dd7cfc1ba4eeea631af3318d"
)


def test_every_byte_is_claimed() -> None:
    """Every byte after the table belongs to one entry that carries bytes; the fork comes last.

    The second hostile review of 0.4.0: an empty entry claims no byte. The
    reviewer's file is kept, and so is any gap, and a fork followed by
    another entry; an empty entry before the fork changes nothing. As the
    Rust crate's test.
    """
    hidden = hidden_after_an_empty_fork(b"MY PRECIOUS RESOURCE FORK " * 12)
    assert len(hidden) == 406
    assert hashlib.sha512(hidden).hexdigest() == HIDDEN_SHA512
    assert whole(hidden) == KEPT
    assert whole(hidden_after_an_empty_fork(BLANK_FORK)) == KEPT
    leftover = appledouble(0x0002_0000, [(9, 50, 32), (2, 82, 0)], FINDER) + BLANK_FORK
    assert whole(leftover) == Fork(ForkKind.PLACEHOLDER, 82)
    assert whole(appledouble(0x0002_0000, [(9, 54, 32), (2, 86, 0)], bytes(4) + FINDER)) == KEPT
    between = appledouble(0x0002_0000, [(9, 50, 32), (2, 86, 4)], FINDER + bytes(4) + b"fork")
    assert whole(between) == KEPT
    not_last = appledouble(0x0002_0000, [(9, 62, 32), (2, 94, 0), (3, 94, 4)], FINDER + b"name")
    assert whole(not_last) == KEPT
    shuffled = appledouble(0x0002_0000, [(2, 98, 0), (9, 66, 32), (3, 62, 4)], b"name" + FINDER)
    assert whole(shuffled) == EMPTY
    empty_before = appledouble(0x0002_0000, [(9, 62, 32), (3, 70, 0), (2, 94, 0)], FINDER)
    assert whole(empty_before) == EMPTY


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


def records_up_to_the_limit(count: int) -> Fork:
    """The verdict on a long file whose list holds ``count`` records of ``user.x`` from 120.

    Entry 9 at 50, 70,000 bytes long, its area of data at 70,050 (the end
    of the file, where an empty fork lies); each record 20 bytes, written as
    far as the bytes read go: 3,270 lie within them, the next runs past
    them. As the Rust crate's test.
    """
    far = bytearray(
        appledouble(0x0002_0000, [(9, 50, 70_000), (2, 70_050, 0)], b"").ljust(HEAD_LIMIT, b"\0")
    )
    end = (70_050).to_bytes(4, "big")
    far[84:120] = b"ATTR" + bytes(4) + end + end + bytes(18) + count.to_bytes(2, "big")
    record = (end + bytes(6) + b"\x07" + b"user.x\0").ljust(20, b"\0")
    for at in range(120, HEAD_LIMIT, 20):
        stop = min(at + 20, HEAD_LIMIT)
        far[at:stop] = record[: stop - at]
    return examine(bytes(far), 70_050)


def test_entries_that_hold_no_list_are_kept() -> None:
    """An entry 9 too short for a header, holding something else, or beyond the bytes read."""
    assert whole(appledouble(0x0002_0000, [(9, 50, 60), (2, 110, 0)], bytes(60))) == KEPT
    assert whole(appledouble(0x0002_0000, [(9, 50, 100), (2, 150, 0)], bytes(100))) == KEPT
    assert records_up_to_the_limit(3_270) == EMPTY
    assert records_up_to_the_limit(3_271) == KEPT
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
    # An entry that ends just below the limit of 32 bits, from the end of the
    # table, is read; bytes that no entry claims before such an entry keep
    # the file.
    fitting = appledouble(0x0002_0000, [(3, 38, 0xFFFF_FFF0 - 38)], b"")
    assert examine(fitting.ljust(HEAD_LIMIT, b"\x00"), 0xFFFF_FFF0) == EMPTY
    gapped = appledouble(0x0002_0000, [(3, 0xFFFF_FFD0, 0x20)], b"")
    assert examine(gapped.ljust(HEAD_LIMIT, b"\x00"), 0xFFFF_FFF0) == KEPT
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
    # A long file: its entries may lie beyond the bytes read, within the file,
    # which ends where they end (an entry 3 claims the bytes between).
    size = HEAD_LIMIT + 10
    offset = size - 286
    long = appledouble(
        0x0002_0000, [(9, 62, 32), (3, 94, offset - 94), (2, offset, 286)], FINDER
    ).ljust(HEAD_LIMIT, b"\x00")
    assert examine(long, size) == Fork(ForkKind.PLACEHOLDER, offset)
    assert examine(long[:-1], size) == KEPT
    far = appledouble(0x0002_0000, [(3, 50, 69_950), (2, 70_000, 286)], b"").ljust(
        HEAD_LIMIT, b"\x00"
    )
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


def claimed_end(data: bytes) -> int | None:
    """An independent, simple reading of the layout of a file that :func:`examine` did not keep.

    Where the bytes that its entries claim end, if every byte from the end
    of its table to there belongs to exactly one entry that carries bytes
    (checked byte by byte), no entry but the resource fork ends after the
    fork's offset, and an entry 9 longer than 32 bytes is the first of two
    at offset 50; None otherwise. As the Rust crate's test helper.
    """
    count = int.from_bytes(data[24:26], "big")
    table_end = 26 + 12 * count
    entries = [
        tuple(int.from_bytes(data[at + k : at + k + 4], "big") for k in (0, 4, 8))
        for at in range(26, table_end, 12)
    ]
    end = max([table_end] + [offset + length for _, offset, length in entries])
    owners = [0] * end
    for _, offset, length in entries:
        for at in range(offset, offset + length):
            owners[at] += 1
    claimed = table_end
    while claimed < end and owners[claimed] == 1:
        claimed += 1
    forks = [offset for entry_id, offset, _ in entries if entry_id == 2]
    fork_last = all(
        offset + length <= fork
        for fork in forks
        for entry_id, offset, length in entries
        if entry_id != 2
    )
    finder_placed = all(
        entry_id != 9 or length <= 32 or (count == 2 and index == 0 and offset == 50)
        for index, (entry_id, offset, length) in enumerate(entries)
    )
    unclaimed = not any(owners[claimed:])
    return claimed if unclaimed and fork_last and finder_placed else None


def agrees(data: bytes) -> None:
    """Check the verdict on a whole file of ``data`` against the independent readings.

    Either verdict but kept only for a file whose every byte its entries
    claim, but for the 286 bytes of Samba's leftover (see :func:`claimed_end`).
    """
    verdict = whole(data)
    if verdict.kind is ForkKind.EMPTY:
        fork = fork_of(data)
        assert fork is None or (isinstance(fork, tuple) and fork[1] == 0), fork
        assert claimed_end(data) == len(data)
    elif verdict.kind is ForkKind.PLACEHOLDER:
        # A fork of 286 bytes, or Samba's leftover: an empty fork, and the
        # 286 bytes after it at the end of the file.
        fork = fork_of(data)
        leftover = fork == (verdict.offset, 0) and verdict.offset + 286 == len(data)
        assert fork == (verdict.offset, 286) or leftover, fork
        assert verdict.offset + 286 <= len(data)
        assert claimed_end(data) == len(data) - (286 if leftover else 0)


def contiguous_file(generator: random.Random) -> bytes:
    """A file whose table claims every byte, in a random order, perhaps disturbed a little.

    Random IDs (2, 3 and 9 among them) and lengths (none, 32 and the
    placeholder's among them); some with one offset moved by a few bytes, or
    a few bytes more at the end. As the Rust crate's random test.
    """
    count = 1 + generator.randrange(4)
    at = 26 + 12 * count
    entries = []
    for _ in range(count):
        length = generator.choice((0, 1, 4, 32, 286, 300))
        entries.append([generator.choice((2, 3, 9, 11)), at, length])
        at += length
    size = at
    disturbance = generator.randrange(4)
    if disturbance == 0:
        moved = generator.choice(entries)
        moved[1] = max(moved[1] + generator.randrange(5) - 2, 0)
    elif disturbance == 1:
        size += generator.randrange(3)
    generator.shuffle(entries)
    table = [(entry_id, offset, length) for entry_id, offset, length in entries]
    return appledouble(0x0002_0000, table, b"").ljust(size, b"\x42")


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
    read = 0
    for _ in range(20_000):
        data = contiguous_file(generator)
        read += whole(data) != KEPT
        agrees(data)
    assert read > 2_000, read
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
