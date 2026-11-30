# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The matching of names against the rules of the data: the extension of a
# name and the "*" patterns, shared by the classification and by the checks
# of the data that look across its tables.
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

"""The matching of names against the rules of the data.

This module is the counterpart of ``src/matching.rs`` of the Rust crate.
It serves two masters: :mod:`junk_cleaner._is_junk`, which classifies names
with it, and :mod:`junk_cleaner._data`, whose checks across tables use it
to find rules that would contradict each other. One copy of the code serves
both, so the check and the classification cannot drift apart; it lives in
a module of its own because ``_is_junk`` imports ``_data``, and the reverse
import would be circular.

Both functions work on bytes, the form in which the operating system
stores a name, so that a name that is not valid UTF-8 is matched too.
"""

from __future__ import annotations


def extension(name: bytes) -> bytes | None:
    """The extension of a name: the bytes after its last dot.

    A name has no extension when it has no dot, when its only dot is its
    first byte (a hidden name such as ``.profile``), or when it ends with a
    dot (which would leave an empty extension, which nothing lists).

    >>> extension(b"report.TEMP")
    b'TEMP'
    >>> extension(b".profile") is None
    True
    """
    dot = name.rfind(b".")
    # rfind gives -1 for no dot and 0 for a hidden name; a dot as the last
    # byte leaves nothing after it. All three mean "no extension".
    if dot <= 0 or dot + 1 == len(name):
        return None
    return name[dot + 1 :]


def glob_matches(glob: bytes, name: bytes) -> bool:
    """Whether ``name`` matches ``glob``, in which ``*`` stands for any run of bytes.

    Every byte other than ``*`` stands for itself, and ``*`` matches any run
    of bytes, including none. The algorithm is the Rust crate's: the pattern
    is split at its first and last ``*`` into a prefix, a middle and a
    suffix; the name must start with the prefix and end with the suffix
    (without the two overlapping), and the ``*``-separated pieces of the
    middle must occur in order in what lies between. Finding each piece at
    its leftmost position leaves as much room as possible for the next one,
    which is what makes the greedy search correct without backtracking.

    >>> glob_matches(b"~$*", b"~$Report.docx")
    True
    >>> glob_matches(b"ab*ba", b"aba")
    False
    """
    first = glob.find(b"*")
    if first < 0:
        # The schema requires a '*' in every pattern, but a pattern without
        # one simply means the exact name.
        return glob == name
    last = glob.rfind(b"*")
    prefix, suffix = glob[:first], glob[last + 1 :]
    # The prefix and the suffix must both fit without sharing bytes: "ab*ba"
    # does not match "aba".
    if (
        len(name) < len(prefix) + len(suffix)
        or not name.startswith(prefix)
        or not name.endswith(suffix)
    ):
        return False
    # Each literal piece between stars is searched for in what remains
    # between the prefix and the suffix, from where the previous piece ended.
    position, end = len(prefix), len(name) - len(suffix)
    for piece in glob[first + 1 : last].split(b"*"):
        if not piece:
            continue  # Two stars in a row: nothing to find between them.
        found = name.find(piece, position, end)
        if found < 0:
            return False
        position = found + len(piece)
    return True
