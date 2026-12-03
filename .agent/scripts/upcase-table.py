#!/usr/bin/env python3
# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Generates the table of upper cases by which NTFS compares names ($UpCase),
# as the crate (src/pending.rs) and the Python package
# (python/src/junk_cleaner/_pending.py) both hold it, from ntfs-3g's own
# reconstruction of it (libntfs-3g/unistr.c, ntfs_upcase_table_build), and
# checks it against the MD5 sums that ntfs-3g gives of the tables that
# Windows XP, Vista and 8 write.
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
"""Generate NTFS's table of upper cases for jetsam and junk-cleaner from ntfs-3g's unistr.c.

Usage: upcase-table.py [-h] [-v] UNISTR_C {rust,python,check}

UNISTR_C is libntfs-3g/unistr.c of ntfs-3g (https://github.com/tuxera/ntfs-3g),
read as data. ``rust`` and ``python`` print the four tables of rows that both
libraries hold, in each language's syntax; ``check`` builds the tables of
Windows XP, Vista and 7 (whose $UpCase is that of Windows 8 and later) and
compares their MD5 sums with those that unistr.c gives, then prints the
FNV-1a sum of the last, which the tests of both libraries check.
"""

from __future__ import annotations

import hashlib
import re
import sys

VERSION = "1.0.0"

#: The MD5 sums of $UpCase that ntfs-3g's unistr.c gives, by the Windows
#: version (major, minor) whose rows build it.
EXPECTED = {
    (5, 1): "6fa3db2468275286210751e869d36373",
    (6, 0): "2f03b5a69d486ff3864cecbd07f24440",
    (6, 1): "7ff498a44e45e77374cc7c962b1b92f2",
}

LICENCE = """upcase-table.py {version}
Copyright (C) 2026 Xanagobe Development Operations
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law."""


def rows(body: str, name: str) -> list[list[int]]:
    """The rows of the C table ``name`` in ``body``, without its end mark."""
    block = body[body.index(name) :]
    end = re.search(r"\}\s*;", block)
    if end is None:
        raise SystemExit(f"upcase-table.py: no end to the table {name}")
    block = block[block.index("{") + 1 : end.start()]
    found = []
    for row in re.findall(r"\{([^{}]*)\}", block):
        values = [int(value.strip(), 0) for value in row.split(",") if value.strip()]
        if values and values[0] != 0:
            found.append(values)
    return found


def tables(source: str) -> dict[str, list[list[int]]]:
    """The four tables of ``ntfs_upcase_table_build`` in the text of unistr.c."""
    start = source.index("void ntfs_upcase_table_build")
    body = source[start : source.index("u32 ntfs_upcase_build_default")]
    return {
        "runs": rows(body, "uc_run_table"),
        "pairs": rows(body, "uc_dup_table"),
        "singles": rows(body, "uc_byte_table"),
        "later": rows(body, "newuppercase[]"),
    }


def build(found: dict[str, list[list[int]]], version: tuple[int, int]) -> list[int]:
    """The table as ``ntfs_upcase_table_build`` builds it for the Windows ``version``."""
    table = list(range(65536))
    for first, end, add in found["runs"]:
        for unit in range(first, end):
            table[unit] = (unit + add) & 0xFFFF
    for first, last in found["pairs"]:
        for unit in range(first, last, 2):
            table[unit + 1] = unit
    for unit, upper in found["singles"]:
        table[unit] = upper
    for first, last, diff, step, major, minor in found["later"]:
        if (major, minor) <= version:
            for unit in range(first, last + 1, step):
                table[unit] = (unit + diff) & 0xFFFF
    return table


def fnv1a(data: bytes) -> int:
    """The 64-bit FNV-1a sum of ``data``."""
    value = 0xCBF29CE484222325
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return value


def little_endian(table: list[int]) -> bytes:
    """The table as $UpCase stores it: 65,536 little-endian units."""
    return b"".join(unit.to_bytes(2, "little") for unit in table)


def number(value: int) -> str:
    """``value`` in hexadecimal, its sign before it."""
    return f"-{-value:#x}" if value < 0 else f"{value:#x}"


def main(arguments: list[str]) -> int:
    """Run as the usage says; 0 on success."""
    if not arguments or arguments[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if arguments[0] in ("-v", "--version"):
        print(LICENCE.format(version=VERSION))
        return 0
    if len(arguments) != 2 or arguments[1] not in ("rust", "python", "check"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(arguments[0], encoding="utf-8") as source:
        found = tables(source.read())
    if arguments[1] == "check":
        for version, expected in EXPECTED.items():
            got = hashlib.md5(little_endian(build(found, version))).hexdigest()  # noqa: S324
            print(f"Windows {version[0]}.{version[1]}: {got} {'ok' if got == expected else 'WRONG'}")
            if got != expected:
                return 1
        print(f"FNV-1a of the table of Windows 7 and later: {fnv1a(little_endian(build(found, (6, 1)))):#018x}")
        return 0
    # Only the rows of Windows 7 and earlier: the table the libraries hold.
    later = [row[:4] for row in found["later"] if (row[4], row[5]) <= (6, 1)]
    blocks = {"runs": found["runs"], "pairs": found["pairs"], "singles": found["singles"], "later": later}
    for name, table in blocks.items():
        if arguments[1] == "rust":
            print(f"{name}: [")
            for row in table:
                print("    (" + ", ".join(number(value) for value in row) + "),")
            print("]")
        else:
            print(f"{name} = (")
            for row in table:
                print("    (" + ", ".join(number(value) for value in row) + "),")
            print(")")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
