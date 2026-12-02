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

Every function works on bytes, the form in which the operating system
stores a name, so that a name that is not valid UTF-8 is matched too.

One pattern matcher serves both kinds of pattern: those for the names of
regular files match exactly (:func:`glob_matches`), and those for the names
of folders, which are all listed as not safe, without regard to ASCII case
(:func:`glob_matches_ignoring_ascii_case`), so that no spelling of an unsafe
folder escapes them.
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


def glob_matches_ignoring_ascii_case(glob: bytes, name: bytes) -> bool:
    """Whether ``name`` matches ``glob`` without regard to ASCII case.

    Each ``*`` stands for any run of bytes, and every other byte for itself
    in either ASCII case: only ``A`` to ``Z`` fold (``bytes.lower`` changes
    nothing else), so no byte outside ASCII, and no part of a character
    outside it, ever matches another. This is how the patterns for the names
    of folders match: they are all listed as not safe, and a folder listed
    as not safe must be refused under every spelling that a
    case-insensitive volume would open as it (``.trash-1001`` for
    ``.Trash-1001``). Matching under ASCII case folding is exactly matching
    the two names folded to lower case, which is what this does; the Rust
    crate compares byte by byte as it folds, to the same effect.

    >>> glob_matches_ignoring_ascii_case(b".Trash-*", b".trash-1234")
    True
    >>> glob_matches_ignoring_ascii_case(b".Trash-*", b".Trashes")
    False
    """
    return glob_matches(glob.lower(), name.lower())
