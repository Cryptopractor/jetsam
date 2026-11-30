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
the same rules as the Rust build script applies (schema version 2): every
key is required unless stated otherwise, unknown keys are errors, ``safe``
and ``companion`` have no default, and an entry marked ``safe = false``
must say why in its ``note``. Invalid data raises
:class:`~junk_cleaner.exceptions.DataError`.

There are four kinds of rule (see :class:`RuleKind`): extensions and exact
names of regular files, exact names of directories, and patterns for the
names of regular files, some of which are *companion* patterns (the
AppleDouble ``._NAME`` of macOS).

The tables are ordered as in the Rust crate: extensions, file names and
directory names bytewise by key, patterns in the order of the data file.
"""

from __future__ import annotations

import enum
import tomllib
import unicodedata
from dataclasses import dataclass
from importlib import resources
from typing import Any, Final, NamedTuple

from .exceptions import DataError

#: The only schema version this code understands (jetsam 0.1.0 used 1).
SCHEMA_VERSION: Final = 2
#: The longest extension accepted, in bytes.
MAX_EXTENSION_LEN: Final = 32
#: The longest file name, directory name or pattern accepted, in bytes.
MAX_NAME_LEN: Final = 255
#: The longest note accepted, in characters.
MAX_NOTE_LEN: Final = 300
#: The fewest literal (non-``*``) characters a pattern must hold.
MIN_PATTERN_LITERALS: Final = 2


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


class RuleKind(enum.StrEnum):
    """Which part of a name a rule matches, and what it may match."""

    EXTENSION = "extension"
    """The text after the last dot of a regular file's name (ASCII case ignored)."""
    FILENAME = "filename"
    """The whole name of a regular file, compared exactly."""
    DIRECTORY = "directory"
    """The whole name of a directory, compared exactly."""
    PATTERN = "pattern"
    """The whole name of a regular file, compared with a ``*`` pattern."""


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

    def __str__(self) -> str:
        """Describe the rule briefly, such as ``extension "tmp"``."""
        word = {
            RuleKind.EXTENSION: "extension",
            RuleKind.FILENAME: "file name",
            RuleKind.DIRECTORY: "directory name",
            RuleKind.PATTERN: "pattern",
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
    """Return why a pattern is invalid, or None if it is valid."""
    problem = _check_name_characters("pattern", glob)
    if problem is not None:
        return problem
    # Without '*' a pattern names one name: an exact name, which has its table.
    if "*" not in glob:
        return f"pattern {_quote(glob)} has no '*'; an exact name belongs in an [[entry]] table"
    # Reserved, so a later schema can give them their usual glob meanings.
    for character in "?[]":
        if character in glob:
            return (
                f"pattern {_quote(glob)} contains {character!r}, "
                "which is reserved for a later schema"
            )
    if "**" in glob:
        return f"pattern {_quote(glob)} contains \"**\"; write a single '*'"
    literals = len(glob) - glob.count("*")
    if literals < MIN_PATTERN_LITERALS:
        return (
            f"pattern {_quote(glob)} has {literals} literal character(s); "
            f"at least {MIN_PATTERN_LITERALS} are required"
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


#: The key field of each kind of table.
_KEYS: Final = {
    RuleKind.EXTENSION: "ext",
    RuleKind.FILENAME: "name",
    RuleKind.DIRECTORY: "name",
    RuleKind.PATTERN: "glob",
}
#: The check that the key of each kind of rule must pass.
_CHECKS: Final = {
    RuleKind.EXTENSION: _check_extension,
    RuleKind.FILENAME: _check_filename,
    RuleKind.DIRECTORY: _check_directory,
    RuleKind.PATTERN: _check_pattern,
}


def _check_meta(file: str, document: dict[str, Any], kind: str) -> None:
    """Check the ``[meta]`` table: the schema version and the kind of the file."""
    meta = document.get("meta")
    if not isinstance(meta, dict):
        raise DataError(f"{file}: missing field `meta`")
    if set(meta) != {"schema", "kind"}:
        raise DataError(f"{file}: [meta] must hold exactly schema and kind, not {sorted(meta)}")
    schema = meta["schema"]
    # type() rather than isinstance(): True is an int to isinstance().
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise DataError(
            f"{file}: [meta] schema = {schema!r} is not supported; "
            f"this build understands schema {SCHEMA_VERSION} only"
        )
    if meta["kind"] != kind:
        raise DataError(
            f"{file}: [meta] kind = {meta['kind']!r}, but this file must hold kind = {kind!r}"
        )


def _parse_rule(place: str, kind: RuleKind, raw: dict[str, Any]) -> Rule:
    """Validate one rule as written; ``place`` locates it in error messages."""
    key_name = _KEYS[kind]
    # A pattern must say whether it is a companion; no other rule may.
    required = {key_name, "category", "safe"} | (
        {"companion"} if kind is RuleKind.PATTERN else set()
    )
    unknown = sorted(set(raw) - required - {"note"})
    if unknown:
        raise DataError(f"{place}: unknown field(s) {unknown}")
    missing = sorted(required - set(raw))
    if missing:
        raise DataError(f"{place}: missing field(s) {missing}")
    key = raw[key_name]
    if not isinstance(key, str):
        raise DataError(f"{place}: {key_name} must be a string")
    companion = raw.get("companion", False)
    if not isinstance(companion, bool):
        raise DataError(f"{place}: companion must be true or false, not {companion!r}")
    problem = (
        _CHECKS[kind](key)
        or (_check_companion(key) if companion else None)
        or _check_common(raw["category"], raw["safe"], raw.get("note"))
    )
    if problem is not None:
        raise DataError(f"{place}: {problem}")
    return Rule(kind, key, Category(raw["category"]), raw["safe"], raw.get("note"), companion)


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
        if rule.key in seen:
            raise DataError(f"{file}: [[{table}]] {_quote(rule.key)} occurs more than once")
        seen.add(rule.key)
        rules.append(rule)
    return rules


def _parse(file: str, text: str, kind: str, tables: dict[str, RuleKind]) -> list[list[Rule]]:
    """Parse one data file and validate its tables."""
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


def parse_filenames(file: str, text: str) -> FilenameTables:
    """Parse and validate the text of ``filenames.toml``."""
    names, directories, patterns = _parse(
        file,
        text,
        "filenames",
        {"entry": RuleKind.FILENAME, "directory": RuleKind.DIRECTORY, "pattern": RuleKind.PATTERN},
    )
    return FilenameTables(
        tuple(sorted(names, key=_by_bytes)),
        tuple(sorted(directories, key=_by_bytes)),
        tuple(patterns),
    )


# --- The tables -----------------------------------------------------------------


def _read(name: str) -> str:
    """Read a data file shipped in the package (works from wheels and zips too)."""
    return resources.files("junk_cleaner").joinpath("data", name).read_text(encoding="utf-8")


_EXTENSIONS: Final = parse_extensions("extensions.toml", _read("extensions.toml"))
_FILENAME_TABLES: Final = parse_filenames("filenames.toml", _read("filenames.toml"))
# Dictionaries keyed by encoded bytes: names are matched as the bytes the
# operating system stores, exactly as the Rust crate matches them.
_EXTENSION_INDEX: Final = {rule.key.encode("ascii"): rule for rule in _EXTENSIONS}
_FILENAME_INDEX: Final = {rule.key.encode("utf-8"): rule for rule in _FILENAME_TABLES.names}
_DIRECTORY_INDEX: Final = {rule.key.encode("utf-8"): rule for rule in _FILENAME_TABLES.directories}
#: The longest listed extension, in bytes; longer extensions cannot match.
_LONGEST_EXTENSION: Final = max((len(key) for key in _EXTENSION_INDEX), default=0)


def extensions() -> tuple[Rule, ...]:
    """Every extension rule, sorted bytewise by extension."""
    return _EXTENSIONS


def filenames() -> tuple[Rule, ...]:
    """Every exact file-name rule, sorted bytewise by name."""
    return _FILENAME_TABLES.names


def directories() -> tuple[Rule, ...]:
    """Every exact directory-name rule, sorted bytewise by name."""
    return _FILENAME_TABLES.directories


def patterns() -> tuple[Rule, ...]:
    """Every pattern rule, in the order of the data file (which breaks ties)."""
    return _FILENAME_TABLES.patterns


def _find_extension_bytes(ext: bytes) -> Rule | None:
    """Look up an extension given as bytes, ignoring ASCII case only."""
    if not ext or len(ext) > _LONGEST_EXTENSION:
        return None
    # bytes.lower() changes only the ASCII letters A-Z, exactly as the Rust
    # crate's to_ascii_lowercase does, so look-alikes never match.
    return _EXTENSION_INDEX.get(ext.lower())


def find_extension(ext: str) -> Rule | None:
    """Look up the rule for an extension, without its dot, ignoring ASCII case.

    >>> find_extension("TMP").key
    'tmp'
    >>> find_extension("rs") is None
    True
    """
    return _find_extension_bytes(ext.encode("utf-8"))


def _find_filename_bytes(name: bytes) -> Rule | None:
    """Look up an exact file name given as bytes."""
    return _FILENAME_INDEX.get(name)


def find_filename(name: str) -> Rule | None:
    """Look up the rule for an exact, case-sensitive file name.

    >>> find_filename(".DS_Store") is not None
    True
    >>> find_filename(".ds_store") is None
    True
    """
    return _find_filename_bytes(name.encode("utf-8"))


def _find_directory_bytes(name: bytes) -> Rule | None:
    """Look up an exact directory name given as bytes."""
    return _DIRECTORY_INDEX.get(name)


def find_directory(name: str) -> Rule | None:
    """Look up the rule for an exact, case-sensitive directory name.

    >>> find_directory("@eaDir").safe
    True
    >>> find_directory("@eadir") is None
    True
    """
    return _find_directory_bytes(name.encode("utf-8"))
