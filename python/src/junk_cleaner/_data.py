# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Loading, validation and indexing of the canonical junk data shipped in the
# package (a byte-identical copy of the data/ folder of the repository).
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

"""Load, validate and index the canonical junk data.

The data files ``extensions.toml`` and ``filenames.toml`` are shipped inside
the package, in ``junk_cleaner/data``; ``scripts/sync-data`` copies them
there from the ``data`` folder of the repository, which the Rust crate
``jetsam`` compiles in. They are parsed and validated once, at import, by
the same rules as the Rust build script applies (schema version 5, in
``src/schema.rs``): every key is required unless stated otherwise, unknown
keys are errors, ``safe``, ``companion`` and ``describer`` have no default,
and an entry marked ``safe = false`` must say why in its ``note``. Invalid
data, and data that cannot be read at all, raises
:class:`~junk_cleaner.exceptions.DataError`.

Every unsafe rule for **files** (an exact file name, a pattern for names of
files, or an extension) carries the required boolean ``overridable``, added
in schema 5: whether the only risk of deleting a file it matches is the loss
of a temporary or backup copy, so that the ``unsafe`` option of the package
(``unsafe=True``) may delete it. It is refused on a safe rule, which is junk
without it, and on every rule for folders, which the option never removes.

An unsafe file rule that is not overridable may also carry
``junk-after-hours`` and ``overridable-after-hours``, added in schema 5 too
(the owner's decision 9 of 2nd December 2026): positive whole numbers of
hours, after which a file the rule matches is junk without the ``unsafe``
option, or with it; when both are given, ``overridable-after-hours`` must be
the smaller. A file's age is the time since its last modification (the
owner's decision 15 of 2nd December 2026), and only where Windows' list of
files to rename or delete at the next restart cannot be read, the time since
the newest of its modification, change and creation times. They are refused
on a safe rule, on an overridable rule and on every folder rule. They are
set on the extension ``tmp`` alone (720 and 48).

A companion or a describer rule may also carry ``protected-on``, added in
schema 5 too, whose one value is ``"macos"`` (:class:`Platform`): the
rule's protection (a companion kept while its file stays, a describer kept
while anything it may describe stays) applies only when the package runs on
that platform, and on every other platform a name the rule matches is plain
junk (the owner's decision 7 of 2nd December 2026, for ``.DS_Store`` and
``._*``, which only macOS reads). It is refused on every other rule, and so
is any other value.

A companion rule that names ``protected-on`` may also carry ``fork-check``,
added in schema 5 too (the owner's decision 14 of 2nd December 2026), whose
one value is ``"appledouble"`` (:class:`ForkCheck`): where the platform's
protection does not apply, a companion beside a file that stays is still
kept if reading it as an AppleDouble file finds a resource fork with content
(Samba's ``vfs_fruit`` keeps the resource forks of a Linux server's files in
such ``._NAME`` files). It is refused on every other rule, and so is any
other value.

There are five kinds of rule (see :class:`RuleKind`): extensions and exact
names of regular files, exact names of directories, patterns for the names
of regular files, and patterns for the names of directories (the table
``[[directory-pattern]]``, added in schema 4, whose rules must all be
unsafe: a safe one would remove the folders it matches whole, by pattern,
which is a separate decision for the project owner). Two flags make a safe
rule conditional:

- a *companion* pattern (the AppleDouble ``._NAME`` of macOS) names files
  that hold the metadata of the file named after the prefix;
- a *describer* (an exact file or directory name, such as the ``.DS_Store``
  of the Finder) holds metadata about the other entries of its folder.

Beyond each table, these rules bind the data as a whole, as in the Rust
crate: a companion pattern and a describer must be safe (an unsafe one is
never junk, so the flag could only mislead); a safe exact file name may not
be matched by an unsafe pattern or an unsafe extension (an exact name
decides alone, so such a pair would silently make junk of a name that
another rule calls unsafe); and a safe exact directory name may not equal
an unsafe one, nor be matched by an unsafe directory pattern, without
regard to ASCII case (unsafe folder rules match in any ASCII case, so such
a pair would make junk of one spelling of a folder that is unsafe in every
other).

The tables are ordered as in the Rust crate: extensions, file names and
directory names bytewise by key, patterns and directory patterns in the
order of the data file. Beside them, the unsafe directory names by which a
folder name is looked up without regard to ASCII case are indexed by their
names folded to lower case, the first in the data file of names that fold
alike (``$Recycle.Bin`` before ``$RECYCLE.BIN``).
"""

from __future__ import annotations

import enum
import os
import tomllib
import unicodedata
from dataclasses import dataclass
from importlib import resources
from typing import Any, Final, NamedTuple

from ._matching import extension, glob_matches, glob_matches_ignoring_ascii_case
from .exceptions import DataError

#: The only schema version this code understands (jetsam 0.1.0, 0.2.0,
#: 0.3.0 and 0.3.1 used 1, 2, 3 and 4; all are refused, as is any later
#: version, whose keys this code cannot know).
SCHEMA_VERSION: Final = 5
#: The longest extension accepted, in bytes.
MAX_EXTENSION_LEN: Final = 32
#: The longest file name, directory name or pattern accepted, in bytes.
MAX_NAME_LEN: Final = 255
#: The longest note accepted, in characters.
MAX_NOTE_LEN: Final = 300
#: The fewest literal (non-``*``) characters a pattern must hold.
MIN_PATTERN_LITERALS: Final = 2
#: The refusal of an unsafe file rule that does not say whether it is
#: overridable (the words of ``OVERRIDABLE_MISSING`` in ``src/schema.rs``).
OVERRIDABLE_MISSING: Final = (
    "an unsafe file rule must say whether the unsafe option may delete what it matches: "
    "overridable = true or false, with no default"
)
#: The refusal of a safe rule that says whether it is overridable.
OVERRIDABLE_ON_SAFE: Final = (
    "overridable belongs to unsafe file rules only: a safe rule is junk without it, so drop the key"
)
#: The refusal of a folder rule that says whether it is overridable.
OVERRIDABLE_ON_FOLDER: Final = (
    "a folder rule is never overridable: the unsafe option never removes a folder, so drop the key"
)
#: The refusal of ``protected-on`` on a rule that is neither a companion nor
#: a describer (the words of ``PROTECTED_ON_MISPLACED`` in ``src/schema.rs``).
PROTECTED_ON_MISPLACED: Final = (
    "protected-on belongs to companion and describer rules only: it limits their "
    "protection to one platform, and this rule has none"
)
#: The refusal of ``fork-check`` on a rule that is not a companion naming
#: ``protected-on`` (the words of ``FORK_CHECK_MISPLACED`` in ``src/schema.rs``).
FORK_CHECK_MISPLACED: Final = (
    "fork-check belongs to a companion rule that names protected-on: it reads the "
    "companion where the platform's protection does not apply, so drop the key"
)


class Category(enum.StrEnum):
    """What kind of junk a rule describes (the meaning that put it on the list)."""

    TEMP = "temp"
    """Temporary and scratch files, and logs."""
    BACKUP = "backup"
    """Backup copies of other files."""
    CACHE = "cache"
    """Caches, thumbnails and indexes that are rebuilt automatically."""
    LOCK = "lock"
    """Lock and owner files that mark a file or resource as in use."""
    CRASH = "crash"
    """Crash dumps and error reports."""
    OS_METADATA = "os-metadata"
    """Housekeeping files of an operating system or its file manager."""
    DOWNLOAD = "download"
    """Incomplete downloads."""
    BUILD_ARTIFACT = "build-artifact"
    """Intermediate files of compilers and development tools."""


class Platform(enum.StrEnum):
    """A platform that a rule can name in ``protected-on`` (data schema 5).

    The one on which the protection of a companion or a describer applies.
    ``.DS_Store`` and ``._NAME`` are written and read by macOS alone, so they
    keep their protection when the package runs on macOS, and are plain junk
    on every other platform, where nothing reads them (the owner's decision
    7 of 2nd December 2026). ``.AppleDouble`` and ``@eaDir`` name no
    platform: Linux servers that serve Macs (Netatalk, Synology DSM) write
    and read them, so they are protected everywhere. As the Rust crate's
    ``data::Platform``; the value is the name the data files write.
    """

    MACOS = "macos"
    """macOS, the only platform that reads ``.DS_Store`` and ``._NAME``."""


class ForkCheck(enum.StrEnum):
    """A format in which a companion is read where the protection of its rule does not apply.

    The key ``fork-check`` of data schema 5 (the owner's decision 14 of 2nd
    December 2026). As the Rust crate's ``data::ForkCheck``; the value is
    the name the data files write.
    """

    APPLEDOUBLE = "appledouble"
    """AppleDouble (Apple's AppleSingle and AppleDouble formats, RFC 1740 for version 1).

    A ``._NAME`` is kept if it holds a resource fork with content, which
    Samba's ``vfs_fruit`` keeps there for the files of a Linux server that
    serves Macs.
    """


class RuleKind(enum.StrEnum):
    """Which part of a name a rule matches, and what it may match."""

    EXTENSION = "extension"
    """The text after the last dot of a regular file's name (ASCII case ignored)."""
    FILENAME = "filename"
    """The whole name of a regular file, compared exactly."""
    DIRECTORY = "directory"
    """The whole name of a directory, compared exactly.

    A rule that is not safe is also compared without regard to ASCII case,
    where no rule names the directory exactly.
    """
    PATTERN = "pattern"
    """The whole name of a regular file, compared with a ``*`` pattern."""
    DIRECTORY_PATTERN = "directory-pattern"
    """The whole name of a directory, compared with a ``*`` pattern without regard to ASCII case.

    Every such rule is unsafe; the value is the name of its table in the
    data, ``[[directory-pattern]]``.
    """


def _is_control(character: str) -> bool:
    """Whether a character is a control character (Unicode category Cc).

    This is exactly Rust's ``char::is_control``, so both implementations
    accept and reject the same names and notes.
    """
    return unicodedata.category(character) == "Cc"


def _quote(text: str) -> str:
    """Quote a key as the Rust crate does (its ``Debug`` form)."""
    # Only the backslash and the double quote need escaping: the schema
    # admits no control character into a key.
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass(frozen=True, slots=True)
class Rule:
    """One rule of the canonical data."""

    kind: RuleKind
    """Which part of a name the rule matches."""
    key: str
    """The extension (lower case, without its dot), the exact name, or the pattern."""
    category: Category
    """What kind of junk the rule describes."""
    safe: bool
    """Whether a match may be deleted automatically."""
    note: str | None
    """Why the rule exists and, for a rule that is not safe, why not."""
    companion: bool = False
    """Whether the rule is a companion pattern (False for every other kind)."""
    describer: bool = False
    """Whether the rule names a describer: a file or directory that holds metadata
    about the other entries of its folder (the ``.DS_Store`` of the Finder), and so
    is junk only once every other entry of its folder is gone or junk (always
    False for extensions and patterns)."""
    overridable: bool = False
    """Whether the ``unsafe`` option (``unsafe=True``) may treat a file this rule matches as junk.

    True only when the only risk of deleting such a file is the loss of a
    temporary or backup copy (unsaved edits kept for recovery, an earlier
    version, a staged copy), which a person may decide not to need. Only an
    unsafe rule for files can be overridable, each reviewed and marked in
    the data; a safe rule and every rule for folders never are. A name that
    several unsafe rules match counts as junk with the option only if every
    one of them lets it go: is overridable, or judges the file by its age and
    finds it old enough.
    """
    protected_on: Platform | None = None
    """The one platform on which the protection of a companion or a describer applies.

    The key ``protected-on`` of the data: on every other platform a name the
    rule matches is plain junk, whatever lies beside it. ``Platform.MACOS``
    for ``.DS_Store`` and ``._*`` alone; None for every other rule,
    ``.AppleDouble`` and ``@eaDir`` included, whose protection applies
    everywhere.
    """
    junk_after_hours: int | None = None
    """The age in hours after which a file this rule matches is junk without the option.

    The key ``junk-after-hours`` of the data, for an unsafe rule that is not
    overridable: the extension ``tmp`` alone, 720 hours (30 days), by the
    owner's decision 9 of 2nd December 2026. A file's age is the time since
    its last modification (the owner's decision 15: a copy keeps that time;
    never its access time), and only where Windows' list of files to rename
    or delete at the next restart cannot be read, the time since the newest
    of its modification, change and creation times; a timestamp in the
    future, or none known (on Windows, one at or before 1st January 1601),
    makes it young. Only the functions that look at a file on disk can
    judge an age: to the judgement of a name alone, such a file is unsafe.
    """
    overridable_after_hours: int | None = None
    """The age in hours after which a file this rule matches is junk with the unsafe option.

    The key ``overridable-after-hours`` of the data: 48 hours (2 days) for
    ``tmp``, and smaller than :attr:`junk_after_hours` where both are given.
    """
    fork_check: ForkCheck | None = None
    """How a companion that this rule names is read where :attr:`protected_on` does not apply.

    The key ``fork-check`` of the data: ``ForkCheck.APPLEDOUBLE`` for ``._*``
    alone. Off macOS a ``._NAME`` beside a file that stays is then kept
    unless reading it shows, with certainty, that it holds no resource fork
    with content (the owner's decision 14 of 2nd December 2026: Samba's
    ``vfs_fruit`` keeps the resource forks of a Linux server's files in
    ``._NAME`` files). A name alone cannot be read: to the judgement of a
    name, such a file is a companion on every platform.
    """

    def __str__(self) -> str:
        """Describe the rule briefly, such as ``extension "temp"`` or ``pattern "~$*"``."""
        word = {
            RuleKind.EXTENSION: "extension",
            RuleKind.FILENAME: "file name",
            RuleKind.DIRECTORY: "directory name",
            RuleKind.PATTERN: "pattern",
            RuleKind.DIRECTORY_PATTERN: "directory pattern",
        }[self.kind]
        return f"{word} {_quote(self.key)}"


# --- Validation ---------------------------------------------------------------

#: The names of the categories (a set, because membership of a value in a
#: StrEnum is only supported from Python 3.12).
_CATEGORY_VALUES: Final = frozenset(member.value for member in Category)


def _check_extension(ext: str) -> str | None:
    """Return why an extension is invalid, or None if it is valid."""
    if not ext or len(ext.encode("utf-8")) > MAX_EXTENSION_LEN:
        return f"extension {_quote(ext)} must be 1 to {MAX_EXTENSION_LEN} characters long"
    # Letters and digits may start an extension; '-' and '_' may only follow.
    lower_or_digit = "abcdefghijklmnopqrstuvwxyz0123456789"
    if ext[0] not in lower_or_digit:
        return f"extension {_quote(ext)} must start with a lower-case letter or a digit"
    for character in ext:
        if character not in lower_or_digit and character not in "-_":
            return (
                f"extension {_quote(ext)} contains {character!r}; "
                "only a-z, 0-9, '-' and '_' are allowed"
            )
    return None


def _check_name_characters(what: str, text: str) -> str | None:
    """Return why a name or pattern has invalid length or characters, or None."""
    # The length is counted in bytes, as file systems count it.
    if not text or len(text.encode("utf-8")) > MAX_NAME_LEN:
        return f"{what} {_quote(text)} must be 1 to {MAX_NAME_LEN} bytes long"
    for character in text:
        if character in "/\\" or _is_control(character):
            return (
                f"{what} {_quote(text)} contains {character!r}; "
                "path separators and control characters are not allowed"
            )
    return None


def _check_exact_name(what: str, name: str) -> str | None:
    """Return why an exact name of ``what`` is invalid, or None if it is valid."""
    problem = _check_name_characters(what, name)
    if problem is None and name in (".", ".."):
        problem = f"{what} {_quote(name)} names a directory link, which is never junk"
    return problem


def _check_filename(name: str) -> str | None:
    """Return why an exact file name is invalid, or None if it is valid."""
    return _check_exact_name("file name", name)


def _check_directory(name: str) -> str | None:
    """Return why an exact directory name is invalid, or None if it is valid."""
    return _check_exact_name("directory name", name)


def _check_pattern(glob: str) -> str | None:
    """Return why a pattern for names of regular files is invalid, or None if it is valid."""
    return _check_glob("pattern", glob, "an [[entry]]")


def _check_directory_pattern(glob: str) -> str | None:
    """Return why a pattern for names of directories is invalid, or None if it is valid.

    The two kinds of pattern share one syntax and one matcher, and differ
    only in what they match and in how letters compare.
    """
    return _check_glob("directory pattern", glob, "a [[directory]]")


def _check_glob(what: str, glob: str, exact_table: str) -> str | None:
    """Return why a pattern of either kind is invalid, or None if it is valid.

    ``what`` names the pattern in messages (``pattern`` or ``directory
    pattern``), and ``exact_table`` the table where its exact counterpart
    belongs (``an [[entry]]`` or ``a [[directory]]``); the words are those
    of ``check_glob`` in ``src/schema.rs``.
    """
    problem = _check_name_characters(what, glob)
    if problem is not None:
        return problem
    # Without '*' a pattern names one name: an exact name, which has its table.
    if "*" not in glob:
        return f"{what} {_quote(glob)} has no '*'; an exact name belongs in {exact_table} table"
    # Reserved, so a later schema can give them their usual glob meanings.
    for character in "?[]":
        if character in glob:
            return (
                f"{what} {_quote(glob)} contains {character!r}, "
                "which is reserved for a later schema"
            )
    if "**" in glob:
        return f"{what} {_quote(glob)} contains \"**\"; write a single '*'"
    literals = len(glob) - glob.count("*")
    if literals < MIN_PATTERN_LITERALS:
        return (
            f"{what} {_quote(glob)} has {literals} literal character(s); "
            f"at least {MIN_PATTERN_LITERALS} are required"
        )
    return None


def _check_unsafe_only(safe: object) -> str | None:
    """Return why a directory pattern may not be safe, if it is; None otherwise.

    A safe directory pattern would make junk of every folder whose name it
    matches, and a junk folder is removed whole, whatever it holds: a pattern
    would then remove folders that nobody has listed, by their shape alone.
    Whether the data may ever do that is a separate decision for the project
    owner, which neither schema 4 nor schema 5 takes. Only ``True`` is refused here: a
    value that is not a boolean is left to :func:`_check_common`, which
    refuses it, as the Rust crate's parser does before any check. The words
    are those of ``check_unsafe_only`` in ``src/schema.rs``.
    """
    if safe is True:
        return (
            "a directory pattern must be unsafe (safe = false): a safe one would remove the "
            "folders it matches whole, by pattern, which is a separate decision for the "
            "project owner"
        )
    return None


def _check_companion(glob: str) -> str | None:
    """Return why a companion pattern has the wrong form, or None.

    A companion pattern is a prefix followed by a single ``*`` at the end,
    so that what the ``*`` matches is exactly the name of the accompanied
    file.
    """
    if glob.find("*") != len(glob) - 1:
        return (
            f"companion pattern {_quote(glob)} must be a prefix followed by a single '*' at its end"
        )
    return None


def _check_common(category: object, safe: object, note: object) -> str | None:  # noqa: PLR0911
    """Return why the shared fields of a rule are invalid, or None.

    One return per rule of the schema keeps each rule visible on its own
    line, in the same order as the Rust build script checks them.
    """
    if not isinstance(category, str) or category not in _CATEGORY_VALUES:
        names = ", ".join(member.value for member in Category)
        return f"category {category!r} is not one of {names}"
    if not isinstance(safe, bool):
        return f"safe must be true or false, not {safe!r}"
    if note is None:
        # An unsafe rule must explain itself: the note is what a refused
        # removal shows the person who asked for it.
        return None if safe else "an entry with safe = false must explain why in its note"
    if not isinstance(note, str):
        return f"note must be a string, not {note!r}"
    if not note.strip():
        return "note is empty"
    if note.strip() != note:
        return f"note {note!r} has leading or trailing white space"
    if any(_is_control(character) for character in note):
        return f"note {note!r} contains a control character"
    if len(note) > MAX_NOTE_LEN:
        return f"note is longer than {MAX_NOTE_LEN} characters"
    return None


def _check_flags(*, safe: bool, companion: bool, describer: bool) -> str | None:
    """Return why the flags that change what a match means are invalid, or None.

    A companion or a describer is junk only under a condition, which means
    nothing for a rule that is never junk, so both must be safe. The words
    are those of ``check_flags`` in ``src/schema.rs``.
    """
    if companion and not safe:
        return (
            "a companion pattern must be safe; an unsafe one is never junk, "
            "so drop the companion flag"
        )
    if describer and not safe:
        return "a describer must be safe; an unsafe one is never junk, so drop the describer flag"
    return None


#: The kinds of rule for regular files, the only ones that may say whether
#: they are overridable.
_FILE_KINDS: Final = frozenset({RuleKind.EXTENSION, RuleKind.FILENAME, RuleKind.PATTERN})


def _check_overridable(kind: RuleKind, *, safe: bool, overridable: bool | None) -> str | None:
    """Return why the key ``overridable`` of a rule is wrong, or None (schema 5).

    It is required on an unsafe file rule, so that whether the ``unsafe``
    option may delete what the rule matches is never left to a default (the
    owner's decision of 2nd December 2026: each rule is reviewed and
    marked); it is refused on a safe rule, which is junk without it, and on
    every folder rule, because the option never removes a folder. A folder
    rule is refused first, whatever its ``safe``. As ``check_overridable`` in
    ``src/schema.rs``, in its words.
    """
    if kind not in _FILE_KINDS:
        return None if overridable is None else OVERRIDABLE_ON_FOLDER
    if safe:
        return None if overridable is None else OVERRIDABLE_ON_SAFE
    return OVERRIDABLE_MISSING if overridable is None else None


#: The two keys that judge a file by its age (schema 5), in the order in
#: which they are checked.
_AGE_KEYS: Final = ("junk-after-hours", "overridable-after-hours")


def _check_age(  # noqa: PLR0911 - one return per rule of the schema, as _check_common
    kind: RuleKind, *, safe: bool, overridable: bool | None, ages: tuple[object, object]
) -> str | None:
    """Return why the keys that judge a file by its age are wrong, or None (schema 5).

    ``ages`` holds the values of ``junk-after-hours`` and
    ``overridable-after-hours``, in that order, None where absent (the owner's
    decision 9 of 2nd December 2026). They belong to an unsafe file rule that
    is not overridable (a folder is never judged by its age, a safe rule is
    junk at any age, and an overridable rule at any age with the unsafe
    option), and each must be a positive number of hours; when both are
    given, the unsafe option may only shorten the wait. A misplaced key is
    refused before its value. As ``check_age`` in ``src/schema.rs``, in its
    words (a value that is no whole number, which the Rust crate's parser
    refuses before any check, is refused here too).
    """
    for key, hours in zip(_AGE_KEYS, ages, strict=True):
        if hours is None:
            continue
        if kind not in _FILE_KINDS:
            return (
                f"{key} is never on a folder rule: no folder is judged by its age, so drop the key"
            )
        if safe:
            return (
                f"{key} belongs to unsafe file rules only: a safe rule is junk at any age, "
                "so drop the key"
            )
        if overridable:
            return (
                f"{key} belongs to rules that are not overridable: an overridable rule is junk "
                "with the unsafe option at any age, so drop the key"
            )
        # type() rather than isinstance(): True is an int to isinstance().
        if type(hours) is not int:
            return f"{key} must be a whole number of hours, not {hours!r}"
        if hours <= 0:
            return f"{key} = {hours} must be a positive number of hours"
    junk, allowed = ages
    if type(junk) is int and type(allowed) is int and allowed >= junk:
        return (
            f"overridable-after-hours = {allowed} must be smaller than junk-after-hours = "
            f"{junk}: the unsafe option may only shorten the wait"
        )
    return None


#: The platforms that ``protected-on`` may name, as written in the data.
_PLATFORM_VALUES: Final = frozenset(member.value for member in Platform)


def _check_protected_on(*, companion: bool, describer: bool, protected_on: object) -> str | None:
    """Return why the key ``protected-on`` of a rule is wrong, or None (schema 5).

    It limits the protection of a companion or a describer to one platform
    (the owner's decision 7 of 2nd December 2026), so it means nothing on any
    other rule, and is refused there first; its value must then be a
    platform that this schema knows. As ``check_protected_on`` in
    ``src/schema.rs``, in its words (a value that is not a string, which the
    Rust crate's parser refuses before any check, is refused here too).
    """
    if protected_on is None:
        return None
    if not (companion or describer):
        return PROTECTED_ON_MISPLACED
    if not isinstance(protected_on, str):
        return f"protected-on must be a string, not {protected_on!r}"
    if protected_on in _PLATFORM_VALUES:
        return None
    return (
        f"protected-on = {_quote(protected_on)} names no platform that this schema knows: "
        'the only value is "macos"'
    )


#: The formats that ``fork-check`` may name, as written in the data.
_FORK_FORMATS: Final = frozenset(member.value for member in ForkCheck)


def _check_fork_check(*, companion: bool, protected_on: object, fork_check: object) -> str | None:
    """Return why the key ``fork-check`` of a rule is wrong, or None (schema 5).

    It says how a companion is read off the one platform its rule names in
    ``protected-on`` (the owner's decision 14 of 2nd December 2026), so it
    belongs to a companion rule that names one, and is refused on every
    other rule first; its value must then be a format that this schema
    knows. As ``check_fork_check`` in ``src/schema.rs``, in its words (a
    value that is not a string, which the Rust crate's parser refuses before
    any check, is refused here too).
    """
    if fork_check is None:
        return None
    if not companion or protected_on is None:
        return FORK_CHECK_MISPLACED
    if not isinstance(fork_check, str):
        return f"fork-check must be a string, not {fork_check!r}"
    if fork_check in _FORK_FORMATS:
        return None
    return (
        f"fork-check = {_quote(fork_check)} names no format that this schema knows: "
        'the only value is "appledouble"'
    )


#: The key field of each kind of table.
_KEYS: Final = {
    RuleKind.EXTENSION: "ext",
    RuleKind.FILENAME: "name",
    RuleKind.DIRECTORY: "name",
    RuleKind.PATTERN: "glob",
    RuleKind.DIRECTORY_PATTERN: "glob",
}
#: The check that the key of each kind of rule must pass.
_CHECKS: Final = {
    RuleKind.EXTENSION: _check_extension,
    RuleKind.FILENAME: _check_filename,
    RuleKind.DIRECTORY: _check_directory,
    RuleKind.PATTERN: _check_pattern,
    RuleKind.DIRECTORY_PATTERN: _check_directory_pattern,
}
#: The flag that each kind of rule must carry, beyond the key, the category
#: and ``safe``: a pattern says whether it is a companion, an exact name
#: whether it is a describer, and an extension carries neither; nor does a
#: directory pattern (a companion accompanies a file, and a describer must
#: be safe, which a directory pattern never is).
_FLAGS: Final = {
    RuleKind.EXTENSION: frozenset[str](),
    RuleKind.FILENAME: frozenset({"describer"}),
    RuleKind.DIRECTORY: frozenset({"describer"}),
    RuleKind.PATTERN: frozenset({"companion"}),
    RuleKind.DIRECTORY_PATTERN: frozenset[str](),
}


def _check_meta(file: str, document: dict[str, Any], kind: str) -> None:
    """Check the ``[meta]`` table: the schema version and the kind of the file."""
    meta = document.get("meta")
    if not isinstance(meta, dict):
        raise DataError(f"{file}: missing field `meta`")
    if set(meta) != {"schema", "kind"}:
        raise DataError(f"{file}: [meta] must hold exactly schema and kind, not {sorted(meta)}")
    schema = meta["schema"]
    # A newer (or older) schema is refused outright: reading it with these
    # rules could silently misinterpret a key whose meaning has changed.
    # type() rather than isinstance(): True is an int to isinstance().
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise DataError(
            f"{file}: [meta] schema = {schema!r} is not supported; "
            f"this build understands schema {SCHEMA_VERSION} only"
        )
    # The kind guards against the two files being swapped or misnamed.
    if meta["kind"] != kind:
        raise DataError(
            f"{file}: [meta] kind = {meta['kind']!r}, but this file must hold kind = {kind!r}"
        )


def _parse_rule(place: str, kind: RuleKind, raw: dict[str, Any]) -> Rule:
    """Validate one rule as written; ``place`` locates it in error messages."""
    key_name = _KEYS[kind]
    # Every rule needs its key, a category and safe; a pattern must also say
    # whether it is a companion, and an exact name whether it is a describer.
    # Six keys are optional to the parser: note; overridable, which the
    # checks below require or refuse by the kind of the rule and its safe;
    # the two keys of age, which they refuse but on an unsafe file rule
    # that is not overridable; protected-on, which they refuse on a rule
    # that is neither a companion nor a describer; and fork-check, which
    # they refuse but on a companion that names protected-on (all read on
    # every table, so that they are refused in the words of the Rust crate,
    # which reads them there for the same reason).
    required = {key_name, "category", "safe"} | _FLAGS[kind]
    optional = {"note", "overridable", "protected-on", "fork-check", *_AGE_KEYS}
    unknown = sorted(set(raw) - required - optional)
    if unknown:
        raise DataError(f"{place}: unknown field(s) {unknown}")
    missing = sorted(required - set(raw))
    if missing:
        raise DataError(f"{place}: missing field(s) {missing}")
    key = raw[key_name]
    if not isinstance(key, str):
        raise DataError(f"{place}: {key_name} must be a string")
    # A flag that the kind does not carry is False (and was refused above
    # as unknown if it was written).
    flags = {flag: raw.get(flag, False) for flag in ("companion", "describer")}
    for flag, value in flags.items():
        if not isinstance(value, bool):
            raise DataError(f"{place}: {flag} must be true or false, not {value!r}")
    overridable = raw.get("overridable")
    if overridable is not None and not isinstance(overridable, bool):
        raise DataError(f"{place}: overridable must be true or false, not {overridable!r}")
    safe = raw["safe"]
    protected_on = raw.get("protected-on")
    fork_check = raw.get("fork-check")
    ages = (raw.get(_AGE_KEYS[0]), raw.get(_AGE_KEYS[1]))
    # The checks run in the order of validate_record in src/schema.rs: the
    # key (with the form of a companion, and for a directory pattern that it
    # is unsafe), the shared fields, the flags, overridable, the ages,
    # protected-on, then fork-check.
    problem = (
        _CHECKS[kind](key)
        or (_check_companion(key) if flags["companion"] else None)
        or (_check_unsafe_only(safe) if kind is RuleKind.DIRECTORY_PATTERN else None)
        or _check_common(raw["category"], safe, raw.get("note"))
        or _check_flags(safe=safe, companion=flags["companion"], describer=flags["describer"])
        or _check_overridable(kind, safe=safe, overridable=overridable)
        or _check_age(kind, safe=safe, overridable=overridable, ages=ages)
        or _check_protected_on(
            companion=flags["companion"], describer=flags["describer"], protected_on=protected_on
        )
        or _check_fork_check(
            companion=flags["companion"], protected_on=protected_on, fork_check=fork_check
        )
    )
    if problem is not None:
        raise DataError(f"{place}: {problem}")
    return Rule(
        kind,
        key,
        Category(raw["category"]),
        safe,
        raw.get("note"),
        companion=flags["companion"],
        describer=flags["describer"],
        overridable=bool(overridable),
        protected_on=None if protected_on is None else Platform(protected_on),
        # Checked above: whole numbers, or absent.
        junk_after_hours=ages[0] if type(ages[0]) is int else None,
        overridable_after_hours=ages[1] if type(ages[1]) is int else None,
        fork_check=None if fork_check is None else ForkCheck(fork_check),
    )


def _parse_table(file: str, table: str, kind: RuleKind, raws: object) -> list[Rule]:
    """Validate the rules of one table, in order, and reject duplicate keys."""
    if not isinstance(raws, list):
        raise DataError(f"{file}: [[{table}]] must be an array of tables")
    rules: list[Rule] = []
    seen: set[str] = set()
    # Positions are counted from one, as a person counts the tables.
    for index, raw in enumerate(raws, start=1):
        if not isinstance(raw, dict):
            raise DataError(f"{file}: [[{table}]] number {index} is not a table")
        place = f"{file}: [[{table}]] number {index} ({_quote(str(raw.get(_KEYS[kind])))})"
        rule = _parse_rule(place, kind, raw)
        # Two rules for one name could disagree, and which one won would
        # depend on the order of the file.
        if rule.key in seen:
            raise DataError(f"{file}: [[{table}]] {_quote(rule.key)} occurs more than once")
        seen.add(rule.key)
        rules.append(rule)
    return rules


#: The hexadecimal digits, as a TOML ``\xHH`` escape admits them.
_HEX_DIGITS: Final = frozenset("0123456789abcdefABCDEF")
#: The number of hexadecimal digits of a TOML ``\xHH`` escape.
_HEX_ESCAPE_DIGITS: Final = 2
#: The longest run of quotes that can close a multi-line TOML string: the
#: three of the delimiter and up to two that belong to the content.
_MAX_CLOSING_QUOTES: Final = 5


def _toml_10_escapes(text: str) -> str:
    r"""Rewrite the escapes of TOML 1.1 that TOML 1.0 lacks into their TOML 1.0 forms.

    The Rust crate parses the data with a TOML 1.1 parser; ``tomllib``
    parses TOML 1.0 up to Python 3.14. TOML 1.1 adds two escapes to basic
    strings, ``\xHH`` (the character U+00HH) and ``\e`` (U+001B, escape),
    which TOML 1.0 refuses. Each is rewritten into the ``\uXXXX`` escape of
    the same character, which both versions accept and read identically, so
    that the package accepts the data the crate accepts.

    Only basic strings (in double quotes, single or tripled) have escapes:
    literal strings (in single quotes, single or tripled) and comments are
    copied as they are, and an escape is always consumed whole, so
    ``\\x41`` (an escaped backslash followed by ``x41``) stays as it is.
    Anything malformed is left for ``tomllib`` to report.
    """
    # Text without a backslash has no escape to rewrite.
    if "\\" not in text:
        return text
    output: list[str] = []
    index, length = 0, len(text)
    while index < length:
        character = text[index]
        if character == "#":
            # A comment runs to the end of its line; quotes in it open nothing.
            end = text.find("\n", index)
            end = length if end < 0 else end
            output.append(text[index:end])
            index = end
        elif character in "\"'":
            index = _copy_string(text, index, output)
        else:
            output.append(character)
            index += 1
    return "".join(output)


def _copy_string(text: str, start: int, output: list[str]) -> int:
    """Copy the TOML string that opens at ``start`` to ``output``; return where it ends.

    The escapes of TOML 1.1 in a basic string are rewritten on the way (see
    :func:`_toml_10_escapes`). A string left open at the end of its line
    (or of the text) is copied as far as it goes, for ``tomllib`` to report.
    """
    quote = text[start]
    triple = text.startswith(quote * 3, start)
    delimiter = quote * 3 if triple else quote
    output.append(delimiter)
    index, length = start + len(delimiter), len(text)
    while index < length:
        if quote == '"' and text[index] == "\\":
            # An escape of a basic string, consumed whole.
            following = text[index + 1 : index + 2]
            digits = text[index + 2 : index + 4]
            if (
                following == "x"
                and len(digits) == _HEX_ESCAPE_DIGITS
                and set(digits) <= _HEX_DIGITS
            ):
                output.append("\\u00" + digits)
                index += 4
            elif following == "e":
                output.append("\\u001B")
                index += 2
            else:
                output.append(text[index : index + 2])
                index += 2
        elif text.startswith(delimiter, index):
            # The closing delimiter. A multi-line string may end in up to two
            # more quotes, which belong to its content: the run is taken whole.
            end = index + len(delimiter)
            while (
                triple and end < length and end - index < _MAX_CLOSING_QUOTES and text[end] == quote
            ):
                end += 1
            output.append(text[index:end])
            return end
        elif not triple and text[index] == "\n":
            # A single-line string cannot span lines: it was left open.
            return index
        else:
            output.append(text[index])
            index += 1
    return index


def _parse(file: str, text: str, kind: str, tables: dict[str, RuleKind]) -> list[list[Rule]]:
    """Parse one data file and validate its tables."""
    # The parser of the Rust crate accepts a byte-order mark at the start of
    # a file, and the escapes of TOML 1.1; tomllib accepts neither, so both
    # are brought into the form tomllib reads, which means the same.
    text = _toml_10_escapes(text.removeprefix("﻿"))
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise DataError(f"{file}: {error}") from error
    _check_meta(file, document, kind)
    unknown = sorted(set(document) - {"meta", *tables})
    if unknown:
        raise DataError(f"{file}: unknown table(s) {unknown}")
    return [
        _parse_table(file, table, rule_kind, document.get(table, []))
        for table, rule_kind in tables.items()
    ]


def _by_bytes(rule: Rule) -> bytes:
    """Sort key: the key's UTF-8 bytes, as the Rust crate sorts."""
    return rule.key.encode("utf-8")


def parse_extensions(file: str, text: str) -> tuple[Rule, ...]:
    """Parse and validate the text of ``extensions.toml``, sorted bytewise."""
    (rules,) = _parse(file, text, "extensions", {"entry": RuleKind.EXTENSION})
    return tuple(sorted(rules, key=_by_bytes))


class FilenameTables(NamedTuple):
    """The rules of ``filenames.toml``."""

    names: tuple[Rule, ...]
    """The exact file names, sorted bytewise."""
    directories: tuple[Rule, ...]
    """The exact directory names, sorted bytewise."""
    patterns: tuple[Rule, ...]
    """The patterns, in file order (which breaks ties between them)."""
    directory_patterns: tuple[Rule, ...]
    """The directory patterns, in file order (which breaks ties between them)."""
    folded_unsafe_directories: tuple[Rule, ...]
    """The unsafe exact directory rules by which a folder name is looked up without regard to case.

    Of rules whose names are equal without regard to ASCII case
    (``$Recycle.Bin`` and ``$RECYCLE.BIN``), only the first in the data
    file, so that both libraries name the same rule for ``$recycle.bin``;
    sorted bytewise by the name folded to ASCII lower case, as the Rust
    crate's index is.
    """


def parse_filenames(file: str, text: str) -> FilenameTables:
    """Parse and validate the text of ``filenames.toml``, and the rules binding its folder rules.

    Raises:
        DataError: The file breaks the schema, or a safe directory name is
            shadowed (see :func:`check_directory_shadowing`).
    """
    names, directories, patterns, directory_patterns = _parse(
        file,
        text,
        "filenames",
        {
            "entry": RuleKind.FILENAME,
            "directory": RuleKind.DIRECTORY,
            "pattern": RuleKind.PATTERN,
            "directory-pattern": RuleKind.DIRECTORY_PATTERN,
        },
    )
    # The order of the file decides which of two unsafe names that differ
    # only in ASCII case a folder name in a third spelling finds, so the
    # index is taken before the table is sorted.
    folded = _fold_unsafe_directories(directories)
    tables = FilenameTables(
        tuple(sorted(names, key=_by_bytes)),
        tuple(sorted(directories, key=_by_bytes)),
        tuple(patterns),
        tuple(directory_patterns),
        folded,
    )
    check_directory_shadowing(file, tables.directories, tables.directory_patterns)
    return tables


def _fold_unsafe_directories(directories: list[Rule]) -> tuple[Rule, ...]:
    """The unsafe rules of ``directories`` (in file order) for the look-up without regard to case.

    Of names equal without regard to ASCII case, the first in the file
    alone, sorted bytewise by the name folded to ASCII lower case (see
    :attr:`FilenameTables.folded_unsafe_directories`).
    """
    folded: dict[bytes, Rule] = {}
    for rule in directories:
        if not rule.safe:
            # The first in the file keeps its place; a later one that folds
            # alike is never found this way (it is still found exactly).
            folded.setdefault(rule.key.encode("utf-8").lower(), rule)
    return tuple(folded[key] for key in sorted(folded))


def check_shadowing(
    file: str,
    names: tuple[Rule, ...],
    patterns: tuple[Rule, ...],
    extensions: tuple[Rule, ...],
) -> None:
    """Reject a safe exact file name that an unsafe pattern or an unsafe extension also matches.

    An exact name decides on its own, so such a pair would make junk of a
    name that another rule calls unsafe, and nothing at run time would show
    it. The names are taken in the order given (bytewise, as
    :func:`parse_filenames` returns them), the patterns in the order of the
    data file; of a pattern and an extension that both match, the pattern
    is reported. The words are those of ``check_shadowing`` in
    ``src/schema.rs``.

    Raises:
        DataError: A safe exact name is shadowed.
    """
    # Extensions are listed in lower case and matched without regard to
    # ASCII case, so the name's extension is folded before the lookup.
    by_extension = {rule.key.encode("utf-8"): rule for rule in extensions}
    for name in names:
        if not name.safe:
            continue
        key = name.key.encode("utf-8")
        pattern = next(
            (rule for rule in patterns if not rule.safe and glob_matches(rule.key.encode(), key)),
            None,
        )
        suffix = extension(key)
        listed = None if suffix is None else by_extension.get(suffix.lower())
        # The pattern is reported first, as the Rust crate reports it.
        if pattern is not None:
            what, rule = "pattern", pattern
        elif listed is not None and not listed.safe:
            what, rule = "extension", listed
        else:
            continue
        raise DataError(
            f"{file}: [[entry]] {_quote(name.key)} is safe, but the unsafe {what} "
            f"{_quote(rule.key)} also matches it; an exact name decides alone, so it "
            "would silently override that rule: mark the name unsafe, or remove it"
        )


def check_directory_shadowing(
    file: str,
    directories: tuple[Rule, ...],
    directory_patterns: tuple[Rule, ...],
) -> None:
    """Reject a safe exact directory name that an unsafe folder rule matches in another case.

    An unsafe folder rule matches a folder name without regard to ASCII
    case, because a case-insensitive volume opens ``.Trashes`` when asked
    for ``.trashes``; but an exact name decides alone, so a safe ``.trashes``
    beside the unsafe ``.Trashes`` would make junk of one spelling of a
    folder that is unsafe in every other, and nothing at run time would show
    it. ``directories`` are taken in the order given (bytewise, as
    :func:`parse_filenames` sorts them), the patterns in the order of the
    data file; an unsafe name is reported before an unsafe pattern. Two
    unsafe rules that differ only in case are allowed: both refuse. The
    words are those of ``check_directory_shadowing`` in ``src/schema.rs``.

    Raises:
        DataError: A safe directory name is shadowed.
    """
    for safe in directories:
        if not safe.safe:
            continue
        key = safe.key.encode("utf-8")
        folded = key.lower()
        name = next(
            (
                ("directory name", rule)
                for rule in directories
                if not rule.safe and rule.key.encode("utf-8").lower() == folded
            ),
            None,
        )
        shadowed = name or next(
            (
                ("directory pattern", rule)
                for rule in directory_patterns
                if not rule.safe and glob_matches_ignoring_ascii_case(rule.key.encode(), key)
            ),
            None,
        )
        if shadowed is not None:
            what, rule = shadowed
            raise DataError(
                f"{file}: [[directory]] {_quote(safe.key)} is safe, but the unsafe {what} "
                f"{_quote(rule.key)} also matches it, without regard to ASCII case as every "
                "unsafe folder rule matches; an exact name decides alone, so it would make junk "
                "of one spelling of a folder that is unsafe in every other: mark the name "
                "unsafe, or remove it"
            )


class Tables(NamedTuple):
    """The validated contents of both data files."""

    extensions: tuple[Rule, ...]
    """The extension rules, sorted bytewise by extension."""
    filenames: tuple[Rule, ...]
    """The exact file-name rules, sorted bytewise by name."""
    directories: tuple[Rule, ...]
    """The exact directory-name rules, sorted bytewise by name."""
    patterns: tuple[Rule, ...]
    """The pattern rules, in the order of the data file."""
    directory_patterns: tuple[Rule, ...]
    """The directory-pattern rules, in the order of the data file."""
    folded_unsafe_directories: tuple[Rule, ...]
    """The unsafe directory rules for the look-up without regard to ASCII case.

    See :attr:`FilenameTables.folded_unsafe_directories`.
    """


def parse(extensions_text: str, filenames_text: str) -> Tables:
    """Parse and validate both data files, and the rules that bind them together.

    The files are named in messages as the Rust crate names them
    (``data/extensions.toml`` and ``data/filenames.toml``), which is also
    where they lie inside the package.

    Raises:
        DataError: Either file, or the two together, break the schema.
    """
    extensions = parse_extensions("data/extensions.toml", extensions_text)
    filenames = parse_filenames("data/filenames.toml", filenames_text)
    check_shadowing("data/filenames.toml", filenames.names, filenames.patterns, extensions)
    return Tables(
        extensions,
        filenames.names,
        filenames.directories,
        filenames.patterns,
        filenames.directory_patterns,
        filenames.folded_unsafe_directories,
    )


# --- The tables -----------------------------------------------------------------

#: The package this module belongs to, from its own name: a copy vendored
#: under another name (``myapp._vendor.junk_cleaner``) reads its own data,
#: never that of another installation called ``junk_cleaner``.
_PACKAGE: Final = __name__.rpartition(".")[0]


def _read(name: str) -> str:
    """Read a data file shipped in the package (works from wheels and zips too).

    Raises:
        DataError: The file is missing, cannot be read, or is not UTF-8
            (which TOML must be); the message names the file.
    """
    try:
        return resources.files(_PACKAGE).joinpath("data", name).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise DataError(f"data/{name}: {error}") from error


_TABLES: Final = parse(_read("extensions.toml"), _read("filenames.toml"))
# Dictionaries keyed by encoded bytes: names are matched as the bytes the
# operating system stores, exactly as the Rust crate matches them.
_EXTENSION_INDEX: Final = {rule.key.encode("ascii"): rule for rule in _TABLES.extensions}
_FILENAME_INDEX: Final = {rule.key.encode("utf-8"): rule for rule in _TABLES.filenames}
_DIRECTORY_INDEX: Final = {rule.key.encode("utf-8"): rule for rule in _TABLES.directories}
#: The unsafe directory rules keyed by their names folded to ASCII lower case
#: (bytes.lower() folds only A-Z): of names that fold alike, the first in
#: the data file, as the Rust crate's index holds it.
_FOLDED_UNSAFE_DIRECTORY_INDEX: Final = {
    rule.key.encode("utf-8").lower(): rule for rule in _TABLES.folded_unsafe_directories
}
#: The longest listed extension, in bytes; longer extensions cannot match.
_LONGEST_EXTENSION: Final = max((len(key) for key in _EXTENSION_INDEX), default=0)


def extensions() -> tuple[Rule, ...]:
    """Every extension rule, sorted bytewise by extension."""
    return _TABLES.extensions


def filenames() -> tuple[Rule, ...]:
    """Every exact file-name rule, sorted bytewise by name."""
    return _TABLES.filenames


def directories() -> tuple[Rule, ...]:
    """Every exact directory-name rule, sorted bytewise by name."""
    return _TABLES.directories


def patterns() -> tuple[Rule, ...]:
    """Every pattern rule, in the order of the data file (which breaks ties)."""
    return _TABLES.patterns


def directory_patterns() -> tuple[Rule, ...]:
    """Every directory-pattern rule, in the order of the data file (which breaks ties).

    Every one is unsafe; see :func:`~junk_cleaner.classify_directory_name`.

    >>> [rule.key for rule in directory_patterns() if rule.key == ".Trash-*"]
    ['.Trash-*']
    """
    return _TABLES.directory_patterns


def _name_bytes(name: str | bytes) -> bytes:
    """The bytes by which the name ``name`` is judged: those the operating system stores.

    ``os.fsencode`` of it; and, for a ``str`` holding a lone surrogate that
    the encoding of the file system cannot encode (which no file of POSIX
    can be named), the bytes that Windows would store for it, UTF-8 with the
    surrogate passed through (what Rust calls WTF-8), so that such a name
    has one verdict on every platform and never raises (finding P1 of the
    hostile review of 0.4.0), in the classification as in the look-ups of
    this module (:func:`find_extension`, :func:`find_filename` and
    :func:`find_directory`, which raised :class:`UnicodeEncodeError` for it:
    the second review of 0.4.0).
    """
    if isinstance(name, bytes):
        return name
    try:
        return os.fsencode(name)
    # Never on Windows, whose os.fsencode passes a lone surrogate through
    # itself (UTF-8 with "surrogatepass", PEP 529): it gives these very bytes.
    except UnicodeEncodeError:  # pragma: not windows
        return name.encode("utf-8", "surrogatepass")


def _find_extension_bytes(ext: bytes) -> Rule | None:
    """Look up an extension given as bytes, ignoring ASCII case only."""
    if not ext or len(ext) > _LONGEST_EXTENSION:
        return None
    # bytes.lower() changes only the ASCII letters A-Z, exactly as the Rust
    # crate's to_ascii_lowercase does, so look-alikes never match.
    return _EXTENSION_INDEX.get(ext.lower())


def find_extension(ext: str | bytes) -> Rule | None:
    """Look up the rule for an extension, without its dot, ignoring ASCII case.

    The extension is taken as the operating system stores it
    (``os.fsencode``), as :func:`~junk_cleaner.classify_name` takes a name,
    so a name that :func:`os.listdir` returns for bytes that are not UTF-8
    simply finds no rule; a ``str`` holding a lone surrogate, which the
    encoding cannot encode, is taken as the bytes that Windows would store
    for it (see :func:`_name_bytes`), and finds none either.

    >>> find_extension("TEMP").key
    'temp'
    >>> find_extension("rs") is None
    True
    """
    return _find_extension_bytes(_name_bytes(ext))


def _find_filename_bytes(name: bytes) -> Rule | None:
    """Look up an exact file name given as bytes."""
    return _FILENAME_INDEX.get(name)


def find_filename(name: str | bytes) -> Rule | None:
    """Look up the rule for an exact, case-sensitive file name.

    The name is taken as the operating system stores it (``os.fsencode``;
    for a lone surrogate see :func:`_name_bytes`).

    >>> find_filename(".DS_Store").describer
    True
    >>> find_filename(".ds_store") is None
    True
    """
    return _find_filename_bytes(_name_bytes(name))


def _find_directory_bytes(name: bytes) -> Rule | None:
    """Look up an exact directory name given as bytes."""
    return _DIRECTORY_INDEX.get(name)


def find_directory(name: str | bytes) -> Rule | None:
    """Look up the rule for an exact, case-sensitive directory name.

    The name is taken as the operating system stores it (``os.fsencode``;
    for a lone surrogate see :func:`_name_bytes`).
    This is the exact look-up alone: how a folder name is decided, unsafe
    rules in any ASCII case and directory patterns included, is
    :func:`~junk_cleaner.classify_directory_name`.

    >>> find_directory("@eaDir").safe
    True
    >>> find_directory("@eadir") is None
    True
    >>> find_directory(".trashes") is None
    True
    """
    return _find_directory_bytes(_name_bytes(name))


def _find_unsafe_directory_folded(name: bytes) -> Rule | None:
    """Look up the unsafe directory rule whose name equals ``name`` without regard to ASCII case.

    ``.Trashes`` for ``.trashes`` or ``.TRASHES``; of two unsafe rules whose
    names are equal so (``$Recycle.Bin`` and ``$RECYCLE.BIN``), the first in
    the data file. Safe directory rules are never found this way: they match
    their exact name alone. Only ``A`` to ``Z`` fold, so a look-alike outside
    ASCII (a long s in ``.Trashes``) never matches.
    """
    return _FOLDED_UNSAFE_DIRECTORY_INDEX.get(name.lower())
