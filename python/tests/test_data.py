# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the data module: the schema rules (the same as the Rust build
# script enforces), the tables, the lookups, and the identity of the shipped
# data with the canonical data of the repository.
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

"""Tests of junk_cleaner._data."""

from __future__ import annotations

import builtins
import hashlib
import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

import pytest

import junk_cleaner
from junk_cleaner import Category, DataError, ForkCheck, Platform, Rule, RuleKind, _data

#: The data folder of the repository, when the tests run from a checkout.
REPOSITORY_DATA = Path(__file__).resolve().parents[2] / "data"


def extensions_file(entries: str = "") -> str:
    """Return a minimal, valid extensions file with the given entries appended."""
    return f'[meta]\nschema = 5\nkind = "extensions"\n{entries}'


def filenames_file(tables: str = "") -> str:
    """Return a minimal, valid filenames file with the given tables appended."""
    return f'[meta]\nschema = 5\nkind = "filenames"\n{tables}'


def directory_pattern(glob: str, *, safe: str = "false", extra: str = "") -> str:
    """Return one [[directory-pattern]] table of a filenames file, with a note."""
    return (
        f'[[directory-pattern]]\nglob = "{glob}"\ncategory = "os-metadata"\nsafe = {safe}\n'
        f'note = "Why."\n{extra}'
    )


def directory(name: str, *, safe: bool) -> str:
    """Return one [[directory]] table of a filenames file (an unsafe one with a note)."""
    return name_table("directory", name, "" if safe else 'note = "Why."\n', safe=str(safe).lower())


def entry(ext: str = "temp", category: str = "temp", safe: str = "true", extra: str = "") -> str:
    """Return one [[entry]] table of an extensions file."""
    return f'[[entry]]\next = "{ext}"\ncategory = "{category}"\nsafe = {safe}\n{extra}'


def name_table(
    table: str, name: str, extra: str = "", *, safe: str = "true", describer: str = "false"
) -> str:
    """Return one [[entry]] or [[directory]] table of a filenames file."""
    return (
        f'[[{table}]]\nname = "{name}"\ncategory = "cache"\nsafe = {safe}\n'
        f"describer = {describer}\n{extra}"
    )


def pattern(glob: str, companion: str = "false", extra: str = "", *, safe: str = "true") -> str:
    """Return one [[pattern]] table of a filenames file."""
    return (
        f'[[pattern]]\nglob = "{glob}"\ncategory = "os-metadata"\nsafe = {safe}\n'
        f"companion = {companion}\n{extra}"
    )


def rejected(text: str, *, filenames: bool = False) -> str:
    """Parse a file that must be rejected and return the message."""
    parse = _data.parse_filenames if filenames else _data.parse_extensions
    name = "f.toml" if filenames else "x.toml"
    with pytest.raises(DataError) as caught:
        parse(name, text)
    return str(caught.value)


def record(key: str, kind: RuleKind, *, safe: bool) -> Rule:
    """A rule built by hand, with a note when it is unsafe, as the schema demands."""
    return Rule(kind, key, Category.TEMP, safe, None if safe else "Why.")


# --- The shipped data -----------------------------------------------------------


@pytest.mark.skipif(not REPOSITORY_DATA.is_dir(), reason="not running from a repository checkout")
@pytest.mark.parametrize("name", ["extensions.toml", "filenames.toml"])
def test_shipped_data_is_identical_to_the_repository(name: str) -> None:
    """The package ships byte-identical copies of the canonical data (SHA-512)."""
    shipped = resources.files("junk_cleaner").joinpath("data", name).read_bytes()
    canonical = (REPOSITORY_DATA / name).read_bytes()
    assert hashlib.sha512(shipped).hexdigest() == hashlib.sha512(canonical).hexdigest(), (
        f"{name} differs from data/{name}; run scripts/sync-data"
    )


def test_tables_are_sorted_and_consistent() -> None:
    """Tables are strictly sorted bytewise and hold only their own kind and flags."""
    for table, kind in [
        (_data.extensions(), RuleKind.EXTENSION),
        (_data.filenames(), RuleKind.FILENAME),
        (_data.directories(), RuleKind.DIRECTORY),
    ]:
        keys = [rule.key.encode("utf-8") for rule in table]
        assert keys, f"the {kind} table is empty"
        assert keys == sorted(keys)
        assert len(set(keys)) == len(keys)
        assert all(rule.kind is kind and not rule.companion for rule in table)
    # Only exact names can be describers; only patterns can be companions.
    assert not any(rule.describer for rule in _data.extensions())
    assert all(rule.kind is RuleKind.PATTERN for rule in _data.patterns())
    assert not any(rule.describer for rule in _data.patterns())
    # Directory patterns are of their own kind, never safe, and carry neither flag.
    assert _data.directory_patterns()
    for rule in _data.directory_patterns():
        assert rule.kind is RuleKind.DIRECTORY_PATTERN
        assert not rule.safe, rule
        assert not rule.companion, rule
        assert not rule.describer, rule
    every = (
        *_data.extensions(),
        *_data.filenames(),
        *_data.directories(),
        *_data.patterns(),
        *_data.directory_patterns(),
    )
    for rule in every:
        assert rule.safe or rule.note, f"{rule} is unsafe without a note"
        assert rule.safe or not (rule.companion or rule.describer), f"{rule} is unsafe"
        # Only an unsafe rule for files can be overridable: never a safe
        # rule, never a rule for folders.
        file_rule = rule.kind in (RuleKind.EXTENSION, RuleKind.FILENAME, RuleKind.PATTERN)
        assert not rule.overridable or (file_rule and not rule.safe), f"{rule} is overridable"


#: The 34 rules of the review that the owner approved on 2nd December 2026
#: (decision 8), and the three partial downloads of torrent clients of
#: decision 13 (*.!ut, *.!bt and *.bc!), 37 in all, as the Rust crate's test
#: of the same name lists them.
APPROVED_OVERRIDABLE = sorted(
    [
        *(
            f'extension "{key}"'
            for key in (
                "bak", "old", "umb", "sik", "swo", "swn", "kate-swp", "autosave", "orig",
                "rpmsave", "pacsave", "dpkg-old", "rpmnew", "pacnew", "dpkg-dist", "blend1",
                "vbox-prev",
            )
        ),
        *(
            f'file name "{key}"'
            for key in (".swp", ".swo", ".swn", ".swm", ".swl", ".swk", ".swh", ".swj", ".swi")
        ),
        *(
            f'pattern "{key}"'
            for key in (
                ".*.swp", "*.swo", "*.!qB", "*.!ut", "*.!bt", "*.bc!", ".goutputstream-*",
                "*.*~", "#*#", "*___jb_tmp___", "*___jb_old___",
            )
        ),
    ]
)  # fmt: skip


def test_the_approved_overridable_rules_hold() -> None:
    """The 37 rules of the review and of decision 13 are overridable, and nothing else.

    *.swp is not overridable (SOLIDWORKS saves VBA macros as .swp), so a
    Vim swap of a named file, which it matches too, stays refused even with
    the option; the partial downloads of uTorrent, BitTorrent and BitComet
    are kept by default, as those of qBittorrent are (decision 13); tmp
    alone is judged by its age, 720 hours and 48 (decision 9).
    """
    every = (
        *_data.extensions(),
        *_data.filenames(),
        *_data.directories(),
        *_data.patterns(),
        *_data.directory_patterns(),
    )
    assert len(APPROVED_OVERRIDABLE) == 37
    assert sorted(str(rule) for rule in every if rule.overridable) == APPROVED_OVERRIDABLE
    torrents = [
        (rule.key, rule.safe, rule.overridable)
        for rule in _data.patterns()
        if rule.key in ("*.!qB", "*.!ut", "*.!bt", "*.bc!")
    ]
    assert torrents == [
        ("*.!ut", False, True),
        ("*.!qB", False, True),
        ("*.!bt", False, True),
        ("*.bc!", False, True),
    ]
    swp = next(rule for rule in _data.patterns() if rule.key == "*.swp")
    assert not swp.overridable
    log = _data.find_extension("log")
    assert log is not None
    assert not log.overridable
    tmp = _data.find_extension("tmp")
    assert tmp is not None
    assert not tmp.overridable
    assert not tmp.safe
    assert (tmp.junk_after_hours, tmp.overridable_after_hours) == (720, 48)
    aged = [
        rule.key
        for rule in every
        if rule.junk_after_hours is not None or rule.overridable_after_hours is not None
    ]
    assert aged == ["tmp"]


def test_extension_lookup_ignores_ascii_case() -> None:
    """Every extension is found in lower and upper case, as str and as bytes."""
    for rule in _data.extensions():
        assert _data.find_extension(rule.key) is rule
        assert _data.find_extension(rule.key.upper()) is rule
        assert _data.find_extension(rule.key.encode()) is rule
    found = _data.find_extension("TeMp")
    assert found is not None
    assert found.key == "temp"


@pytest.mark.parametrize("ext", ["", "x" * 40, "rs", ".temp", "loc\u212a"])
def test_extension_lookup_rejects_non_matches(ext: str) -> None:
    """Empty, over-long, unlisted and non-ASCII look-alike extensions find nothing."""
    assert _data.find_extension(ext) is None


def test_exact_lookups_are_exact() -> None:
    """Exact names are found only with their exact case, and never across forms."""
    for rule in _data.filenames():
        assert _data.find_filename(rule.key) is rule
        assert _data.find_filename(rule.key.encode()) is rule
    for rule in _data.directories():
        assert _data.find_directory(rule.key) is rule
        assert _data.find_directory(rule.key.encode()) is rule
    for name in [".DS_STORE", "x.DS_Store", "", "@eaDir"]:
        assert _data.find_filename(name) is None
    for name in [".DS_Store", ".appledouble", ".trashes"]:
        assert _data.find_directory(name) is None


def test_unsafe_directories_are_found_in_any_ascii_case() -> None:
    """Every unsafe directory rule is found under every ASCII spelling, and nothing else is.

    Of two unsafe rules that fold alike, the first in the data is found,
    for any spelling; a safe rule, and a look-alike outside ASCII, never
    are. The index holds every unsafe name but the later of such a pair,
    sorted by the folded names, as the Rust crate's does.
    """
    find = _data._find_unsafe_directory_folded
    unsafe = [rule for rule in _data.directories() if not rule.safe]
    for rule in unsafe:
        key = rule.key.encode()
        for spelling in [key, key.lower(), key.upper()]:
            found = find(spelling)
            assert found is not None, spelling
            assert not found.safe
            assert found.key.encode().lower() == spelling.lower()
    for spelling in [b"$recycle.bin", b"$RECYCLE.BIN", b"$Recycle.Bin"]:
        found = find(spelling)
        assert found is not None
        assert found.key == "$Recycle.Bin", spelling
    for name in ["@eadir", "@EADIR", ".appledouble", "__PYCACHE__", ".Tra\u017fhes", ""]:
        assert find(os.fsencode(name)) is None, name
    index = _data._TABLES.folded_unsafe_directories
    assert len(index) == len(unsafe) - 1  # $RECYCLE.BIN folds like $Recycle.Bin.
    assert all(not rule.safe for rule in index)
    folded = [rule.key.encode().lower() for rule in index]
    assert folded == sorted(set(folded))


def names_that_are_not_utf8() -> list[str]:
    """Names a listing of this platform can return that a strict UTF-8 encoding refuses.

    On POSIX a name is bytes, and os.listdir returns bytes that are not
    UTF-8 as a str holding surrogate escapes (U+DC80 to U+DCFF). On Windows a
    name is UTF-16, and os.listdir returns one that is not valid UTF-16 as a
    str holding an unpaired surrogate, which os.fsencode keeps (PEP 529,
    "surrogatepass"); bytes that are not UTF-8 cannot be decoded there at
    all, and no Windows name is made of them.
    """
    if sys.platform == "win32":
        names = ["\ud800.DS_Store", "x\udfff", "\udc80"]
    else:
        names = [os.fsdecode(raw) for raw in [b"\xff.DS_Store", b"x\xff", b"\xfe"]]
    return names


def test_lookups_accept_names_that_are_not_utf8() -> None:
    """A name a listing returns that is not valid in strict UTF-8 finds no rule, and raises nothing.

    The lookups encode as the file system does (os.fsencode), as
    classify_name does, both from the name as a str and as its bytes.
    """
    for name in names_that_are_not_utf8():
        with pytest.raises(UnicodeEncodeError):
            name.encode("utf-8")  # The case is not vacuous.
        raw = os.fsencode(name)
        assert _data.find_filename(name) is None
        assert _data.find_directory(name) is None
        assert _data.find_extension(name) is None
        assert _data.find_filename(raw) is None


def test_canonical_decisions_hold() -> None:
    """The decisions the design rests on hold, the names systems write into folders included."""
    # "tmp" can be the only copy of a document after a crash; "temp" has never
    # been shown to be.
    for ext, safe in {"tmp": False, "temp": True, "lock": False, "db-wal": False}.items():
        rule = _data.find_extension(ext)
        assert rule is not None
        assert rule.safe is safe
    for name in [".DS_Store", ".directory", "Thumbs.db", "ehthumbs.db", "ehthumbs_vista.db"]:
        rule = _data.find_filename(name)
        assert rule is not None
        assert rule.safe, name
    for name, safe in {".AppleDouble": True, "@eaDir": True, ".fseventsd": False}.items():
        rule = _data.find_directory(name)
        assert rule is not None
        assert rule.safe is safe
    # The describers, and a safe name that is not one.
    for rule in [
        _data.find_filename(".DS_Store"),
        _data.find_directory(".AppleDouble"),
        _data.find_directory("@eaDir"),
    ]:
        assert rule is not None
        assert rule.describer
    thumbs = _data.find_filename("Thumbs.db")
    assert thumbs is not None
    assert not thumbs.describer
    companion = next(rule for rule in _data.patterns() if rule.key == "._*")
    assert companion.safe
    assert companion.companion
    # No rule of its own for ".trash": it is refused as ".Trash" (the owner's
    # decision of 2nd December 2026); every user's Linux Trash has a pattern.
    assert _data.find_directory(".trash") is None
    trash = _data.find_directory(".Trash")
    assert trash is not None
    assert not trash.safe
    per_user = next(rule for rule in _data.directory_patterns() if rule.key == ".Trash-*")
    assert not per_user.safe
    assert per_user.category is Category.OS_METADATA


def test_rules_describe_themselves() -> None:
    """Rules print as the Rust crate prints them."""
    assert str(Rule(RuleKind.EXTENSION, "temp", Category.TEMP, True, None)) == 'extension "temp"'
    escaped = Rule(RuleKind.FILENAME, 'a"b\\c', Category.TEMP, True, None)
    assert str(escaped) == 'file name "a\\"b\\\\c"'
    assert str(Rule(RuleKind.DIRECTORY, "@eaDir", Category.CACHE, True, None)) == (
        'directory name "@eaDir"'
    )
    assert str(Rule(RuleKind.PATTERN, "~$*", Category.LOCK, False, "x")) == 'pattern "~$*"'
    assert str(Rule(RuleKind.DIRECTORY_PATTERN, ".Trash-*", Category.OS_METADATA, False, "x")) == (
        'directory pattern ".Trash-*"'
    )


def test_enumerations_use_the_data_vocabulary() -> None:
    """Categories and kinds carry the names of the data files."""
    assert [member.value for member in Category] == [
        "temp",
        "backup",
        "cache",
        "lock",
        "crash",
        "os-metadata",
        "download",
        "build-artifact",
    ]
    assert [member.value for member in RuleKind] == [
        "extension",
        "filename",
        "directory",
        "pattern",
        "directory-pattern",
    ]


def test_public_interface() -> None:
    """The package exports the data interface and its version, and hides no built-in."""
    assert junk_cleaner.__version__ == "0.4.0"
    assert junk_cleaner.find_directory is _data.find_directory
    assert junk_cleaner.directory_patterns is _data.directory_patterns
    assert set(junk_cleaner.__all__) <= set(dir(junk_cleaner))
    # A star import must never replace a built-in name in the importing
    # module; the package's NotADirectoryError stays importable by name.
    assert not [name for name in junk_cleaner.__all__ if hasattr(builtins, name)]
    assert issubclass(junk_cleaner.NotADirectoryError, builtins.NotADirectoryError)
    namespace: dict[str, object] = {}
    exec("from junk_cleaner import *", namespace)  # noqa: S102 - the star import under test
    assert "NotADirectoryError" not in namespace


# --- The schema -----------------------------------------------------------------


def test_valid_extensions_are_sorted() -> None:
    """A valid file parses, sorted bytewise, with its notes."""
    rules = _data.parse_extensions(
        "x.toml",
        extensions_file(
            entry("temp")
            + entry("bak", "backup", "false", 'overridable = true\nnote = "A backup."\n')
        ),
    )
    assert [rule.key for rule in rules] == ["bak", "temp"]
    assert rules[0].note == "A backup."
    assert rules[0].safe is False
    assert rules[0].companion is False
    assert rules[0].describer is False
    assert rules[0].overridable is True
    assert rules[1].overridable is False


def test_empty_tables_are_valid() -> None:
    """Files without entries are valid and empty."""
    assert _data.parse_extensions("x.toml", extensions_file()) == ()
    assert _data.parse_filenames("f.toml", filenames_file()) == ((), (), (), (), ())


def test_malformed_toml_is_rejected() -> None:
    """Text that is not TOML is reported with the file name."""
    assert rejected("this is = = not toml").startswith("x.toml: ")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('[meta]\nschema = 1\nkind = "extensions"\n', "schema = 1 is not supported"),
        ('[meta]\nschema = 2\nkind = "extensions"\n', "schema = 2 is not supported"),
        ('[meta]\nschema = 3\nkind = "extensions"\n', "schema = 3 is not supported"),
        ('[meta]\nschema = 4\nkind = "extensions"\n', "schema = 4 is not supported"),
        ('[meta]\nschema = 6\nkind = "extensions"\n', "schema = 6 is not supported"),
        ('[meta]\nschema = true\nkind = "extensions"\n', "schema = True is not supported"),
        ('[meta]\nschema = 5\nkind = "filenames"\n', "must hold kind = 'extensions'"),
        ("[meta]\nschema = 5\n", "must hold exactly schema and kind"),
        (entry(), "missing field `meta`"),
        ("meta = 1\n", "missing field `meta`"),
    ],
)
def test_meta_is_enforced(text: str, expected: str) -> None:
    """The schema version (5 only; the files of 0.1.0 to 0.3.1 are refused) and the kind."""
    message = rejected(text)
    assert expected in message
    assert "understands schema 5 only" in message or "schema = " not in expected


@pytest.mark.parametrize("schema", [1, 2, 3, 4, 6])
def test_filenames_of_other_schemas_are_refused(schema: int) -> None:
    """A filenames file of any schema but 5 is refused too, as the Rust crate refuses it."""
    message = rejected(f'[meta]\nschema = {schema}\nkind = "filenames"\n', filenames=True)
    assert f"schema = {schema} is not supported; this build understands schema 5 only" in message


def test_safe_and_flags_are_required_and_boolean() -> None:
    """Safe, companion and describer have no default and must be booleans."""
    no_safe = extensions_file('[[entry]]\next = "temp"\ncategory = "temp"\n')
    assert "missing field(s) ['safe']" in rejected(no_safe)
    assert "safe must be true or false" in rejected(extensions_file(entry(safe="1")))
    no_companion = filenames_file('[[pattern]]\nglob = "ab*"\ncategory = "temp"\nsafe = true\n')
    assert "missing field(s) ['companion']" in rejected(no_companion, filenames=True)
    bad = filenames_file(pattern("ab*", companion='"yes"'))
    assert "companion must be true or false" in rejected(bad, filenames=True)
    # describer is required of exact names, files and directories alike.
    for table in ["entry", "directory"]:
        no_describer = filenames_file(f'[[{table}]]\nname = "a"\ncategory = "temp"\nsafe = true\n')
        assert "missing field(s) ['describer']" in rejected(no_describer, filenames=True)
        bad = filenames_file(name_table(table, "a", describer="1"))
        assert "describer must be true or false" in rejected(bad, filenames=True)
    tables = _data.parse_filenames(
        "f.toml", filenames_file(name_table("entry", ".DS_Store", describer="true"))
    )
    assert tables.names[0].describer
    assert not tables.names[0].companion


def test_unknown_keys_and_tables_are_rejected() -> None:
    """Misspelt keys, misplaced keys and unknown tables are errors."""
    assert "unknown field(s) ['saef']" in rejected(extensions_file(entry(extra="saef = false\n")))
    assert "unknown table(s) ['extra']" in rejected(extensions_file("[extra]\nkey = 1\n"))
    # A companion flag belongs to patterns only, a describer flag to exact names.
    misplaced = filenames_file(name_table("entry", "a", "companion = true\n"))
    assert "unknown field(s) ['companion']" in rejected(misplaced, filenames=True)
    misplaced = filenames_file(pattern("ab*", extra="describer = false\n"))
    assert "unknown field(s) ['describer']" in rejected(misplaced, filenames=True)
    misplaced = extensions_file(entry(extra="describer = false\n"))
    assert "unknown field(s) ['describer']" in rejected(misplaced)
    # A top-level key must come before the first [table] header of TOML.
    assert "must be an array of tables" in rejected("entry = 1\n" + extensions_file())
    assert "is not a table" in rejected("entry = [1]\n" + extensions_file())
    not_string = extensions_file('[[entry]]\next = 1\ncategory = "temp"\nsafe = true\n')
    assert "ext must be a string" in rejected(not_string)


def test_conditional_rules_must_be_safe() -> None:
    """A companion pattern and a describer must be safe: an unsafe one is never junk."""
    assert _data._check_flags(safe=True, companion=True, describer=False) is None
    assert _data._check_flags(safe=True, companion=False, describer=True) is None
    assert _data._check_flags(safe=False, companion=False, describer=False) is None
    message = rejected(
        filenames_file(pattern("._*", companion="true", safe="false", extra='note = "Why."\n')),
        filenames=True,
    )
    assert (
        "a companion pattern must be safe; an unsafe one is never junk, "
        "so drop the companion flag" in message
    )
    message = rejected(
        filenames_file(
            name_table("directory", "x", 'note = "Why."\n', safe="false", describer="true")
        ),
        filenames=True,
    )
    assert (
        "a describer must be safe; an unsafe one is never junk, so drop the describer flag"
        in message
    )
    # The flags are checked after the shared fields, as in the Rust crate.
    message = rejected(
        filenames_file(name_table("entry", "x", safe="false", describer="true")),
        filenames=True,
    )
    assert "must explain why in its note" in message


#: The refusals of the key overridable, in the words of the Rust crate.
OVERRIDABLE_MISSING = (
    "an unsafe file rule must say whether the unsafe option may delete what it matches: "
    "overridable = true or false, with no default"
)
OVERRIDABLE_ON_SAFE = (
    "overridable belongs to unsafe file rules only: a safe rule is junk without it, so drop the key"
)
OVERRIDABLE_ON_FOLDER = (
    "a folder rule is never overridable: the unsafe option never removes a folder, so drop the key"
)


def test_overridable_is_required_on_unsafe_file_rules() -> None:
    """An unsafe extension, exact file name or pattern must say whether it is overridable."""
    assert rejected(extensions_file(entry("bak", "backup", "false", 'note = "Why."\n'))) == (
        f'x.toml: [[entry]] number 1 ("bak"): {OVERRIDABLE_MISSING}'
    )
    unsafe_name = name_table("entry", ".swp", 'note = "Why."\n', safe="false")
    assert rejected(filenames_file(unsafe_name), filenames=True) == (
        f'f.toml: [[entry]] number 1 (".swp"): {OVERRIDABLE_MISSING}'
    )
    unsafe_pattern = pattern("*.*~", extra='note = "Why."\n', safe="false")
    assert rejected(filenames_file(unsafe_pattern), filenames=True) == (
        f'f.toml: [[pattern]] number 1 ("*.*~"): {OVERRIDABLE_MISSING}'
    )
    # Kept as written where it belongs.
    tables = _data.parse_filenames(
        "f.toml",
        filenames_file(
            name_table("entry", ".swp", 'overridable = false\nnote = "Why."\n', safe="false")
            + pattern("*.*~", extra='overridable = true\nnote = "Why."\n', safe="false")
        ),
    )
    assert tables.names[0].overridable is False
    assert tables.patterns[0].overridable is True


@pytest.mark.parametrize("value", ["true", "false"])
def test_overridable_is_refused_on_safe_rules(value: str) -> None:
    """A safe rule is junk without the key, which is refused there, whatever its value."""
    extra = f"overridable = {value}\n"
    assert rejected(extensions_file(entry(extra=extra))) == (
        f'x.toml: [[entry]] number 1 ("temp"): {OVERRIDABLE_ON_SAFE}'
    )
    assert rejected(filenames_file(pattern("ab*", extra=extra)), filenames=True) == (
        f'f.toml: [[pattern]] number 1 ("ab*"): {OVERRIDABLE_ON_SAFE}'
    )
    assert rejected(filenames_file(name_table("entry", "a", extra)), filenames=True) == (
        f'f.toml: [[entry]] number 1 ("a"): {OVERRIDABLE_ON_SAFE}'
    )


@pytest.mark.parametrize("value", ["true", "false"])
def test_overridable_is_refused_on_folder_rules(value: str) -> None:
    """A folder rule is never overridable, safe or not, exact or a pattern."""
    extra = f"overridable = {value}\n"
    for safe in (True, False):
        text = filenames_file(directory(".x", safe=safe) + extra)
        assert rejected(text, filenames=True) == (
            f'f.toml: [[directory]] number 1 (".x"): {OVERRIDABLE_ON_FOLDER}'
        )
    text = filenames_file(directory_pattern(".x-*", extra=extra))
    assert rejected(text, filenames=True) == (
        f'f.toml: [[directory-pattern]] number 1 (".x-*"): {OVERRIDABLE_ON_FOLDER}'
    )


def test_overridable_is_checked_last_and_boolean() -> None:
    """The flags come before it, as in the Rust crate; a value must be a boolean."""
    describer = name_table(
        "directory", "x", 'overridable = true\nnote = "Why."\n', safe="false", describer="true"
    )
    assert "a describer must be safe" in rejected(filenames_file(describer), filenames=True)
    bad = entry("bak", "backup", "false", 'overridable = "yes"\nnote = "Why."\n')
    assert "overridable must be true or false, not 'yes'" in rejected(extensions_file(bad))
    # The check alone, every case.
    cases = [
        (RuleKind.EXTENSION, False, True, None),
        (RuleKind.FILENAME, False, False, None),
        (RuleKind.PATTERN, False, None, OVERRIDABLE_MISSING),
        (RuleKind.EXTENSION, True, None, None),
        (RuleKind.PATTERN, True, False, OVERRIDABLE_ON_SAFE),
        (RuleKind.DIRECTORY, False, None, None),
        (RuleKind.DIRECTORY_PATTERN, False, None, None),
        (RuleKind.DIRECTORY, True, True, OVERRIDABLE_ON_FOLDER),
        (RuleKind.DIRECTORY_PATTERN, False, False, OVERRIDABLE_ON_FOLDER),
    ]
    for kind, safe, overridable, expected in cases:
        assert _data._check_overridable(kind, safe=safe, overridable=overridable) == expected


def test_shadowing_is_rejected() -> None:
    """A safe exact name matched by an unsafe pattern or extension is refused.

    A safe one beside them, or an unsafe exact name, is not; of a pattern
    and an extension that both match, the pattern is reported.
    """
    extensions = (
        record("lock", RuleKind.EXTENSION, safe=False),
        record("temp", RuleKind.EXTENSION, safe=True),
    )
    patterns = (
        record("~$*", RuleKind.PATTERN, safe=False),
        record("._*", RuleKind.PATTERN, safe=True),
    )

    def shadowed(name: str, *, safe: bool = True) -> str | None:
        """Run the check on one exact name and return the message, if any."""
        names = (record(name, RuleKind.FILENAME, safe=safe),)
        try:
            _data.check_shadowing("f.toml", names, patterns, extensions)
        except DataError as error:
            return str(error)
        return None

    assert shadowed("x.LOCK") == (
        'f.toml: [[entry]] "x.LOCK" is safe, but the unsafe extension "lock" also matches '
        "it; an exact name decides alone, so it would silently override that rule: mark the "
        "name unsafe, or remove it"
    )
    assert 'the unsafe pattern "~$*"' in (shadowed("~$x") or "")
    assert 'the unsafe pattern "~$*"' in (shadowed("~$x.lock") or "")
    for name in ["x.temp", "._x", "plain", ".lock", "x.unlisted"]:
        assert shadowed(name) is None, name
    assert shadowed("x.lock", safe=False) is None


def test_parse_checks_both_files_together() -> None:
    """parse() runs the check across tables, naming the files as the Rust crate does."""
    filenames = filenames_file(name_table("entry", "Cargo.lock"))
    extensions = extensions_file(
        entry("lock", "lock", "false", 'overridable = false\nnote = "Why."\n')
    )
    with pytest.raises(DataError) as caught:
        _data.parse(extensions, filenames)
    assert str(caught.value).startswith('data/filenames.toml: [[entry]] "Cargo.lock" is safe')
    with pytest.raises(DataError) as bad:
        _data.parse("not toml = =", filenames)
    assert str(bad.value).startswith("data/extensions.toml: ")
    tables = _data.parse(extensions_file(entry()), filenames_file(name_table("entry", "a")))
    assert [len(table) for table in tables] == [1, 1, 0, 0, 0, 0]


def test_directory_shadowing_is_rejected() -> None:
    """A safe directory name that an unsafe folder rule matches in another ASCII case is refused.

    The unsafe name is reported before the unsafe pattern, in the words of
    the Rust crate; two unsafe names that differ only in case, a safe name
    that no unsafe rule matches, and a safe pattern (which the schema
    refuses) are not.
    """
    directories = (
        record("$RECYCLE.BIN", RuleKind.DIRECTORY, safe=False),
        record("$Recycle.Bin", RuleKind.DIRECTORY, safe=False),
        record(".Trash", RuleKind.DIRECTORY, safe=False),
        record("@eaDir", RuleKind.DIRECTORY, safe=True),
    )
    patterns = (
        record(".Trash-*", RuleKind.DIRECTORY_PATTERN, safe=False),
        record("@ea*", RuleKind.DIRECTORY_PATTERN, safe=True),
    )
    _data.check_directory_shadowing("f.toml", directories, patterns)

    def shadowed(name: str) -> str:
        """Run the check with one more safe directory name, which must be refused."""
        added = (*directories, record(name, RuleKind.DIRECTORY, safe=True))
        ordered = tuple(sorted(added, key=lambda rule: rule.key.encode()))
        with pytest.raises(DataError) as caught:
            _data.check_directory_shadowing("f.toml", ordered, patterns)
        return str(caught.value)

    assert shadowed(".trash") == (
        'f.toml: [[directory]] ".trash" is safe, but the unsafe directory name ".Trash" also '
        "matches it, without regard to ASCII case as every unsafe folder rule matches; an "
        "exact name decides alone, so it would make junk of one spelling of a folder that is "
        "unsafe in every other: mark the name unsafe, or remove it"
    )
    # Of two unsafe names that fold alike, the first bytewise.
    assert 'the unsafe directory name "$RECYCLE.BIN"' in shadowed("$recycle.bin")
    assert 'the unsafe directory pattern ".Trash-*"' in shadowed(".TRASH-1001")
    # An exact name and a pattern both match: the name is reported.
    both = (
        record(".Trash-x", RuleKind.DIRECTORY, safe=False),
        record(".trash-X", RuleKind.DIRECTORY, safe=True),
    )
    with pytest.raises(DataError) as caught:
        _data.check_directory_shadowing("f.toml", both, patterns)
    assert 'the unsafe directory name ".Trash-x"' in str(caught.value)
    # A safe pattern (which the schema refuses) shadows nothing.
    safe_only = (record("@eaDir", RuleKind.DIRECTORY, safe=True),)
    safe_pattern = (record("@EA*", RuleKind.DIRECTORY_PATTERN, safe=True),)
    _data.check_directory_shadowing("f.toml", safe_only, safe_pattern)
    # parse_filenames runs the check on the file it reads.
    text = filenames_file(directory(".Trash", safe=False) + directory(".trash", safe=True))
    assert rejected(text, filenames=True).startswith(
        'f.toml: [[directory]] ".trash" is safe, but the unsafe directory name ".Trash"'
    )
    text = filenames_file(directory(".trash-9", safe=True) + directory_pattern(".Trash-*"))
    assert 'the unsafe directory pattern ".Trash-*" also matches it' in rejected(
        text, filenames=True
    )


def test_unsafe_directories_are_folded_in_the_order_of_the_file() -> None:
    """The index of unsafe names holds them alone, the first of names that fold alike, sorted."""
    tables = _data.parse_filenames(
        "f.toml",
        filenames_file(
            directory("b", safe=False)
            + directory("$Recycle.Bin", safe=False)
            + directory("@eaDir", safe=True)
            + directory("$RECYCLE.BIN", safe=False)
            + directory("A", safe=False)
        ),
    )
    assert [rule.key for rule in tables.folded_unsafe_directories] == ["$Recycle.Bin", "A", "b"]
    # The other order in the file keeps the other spelling.
    tables = _data.parse_filenames(
        "f.toml",
        filenames_file(
            directory("$RECYCLE.BIN", safe=False) + directory("$Recycle.Bin", safe=False)
        ),
    )
    assert [rule.key for rule in tables.folded_unsafe_directories] == ["$RECYCLE.BIN"]


def test_directory_patterns_are_checked() -> None:
    """Directory patterns keep their order and carry no flag; a safe one is refused.

    So are the forms that a pattern for file names may not take, the flags
    of other tables, a missing ``safe`` and a missing note, in the words of
    the Rust crate.
    """
    tables = _data.parse_filenames(
        "f.toml", filenames_file(directory_pattern(".Trash-*") + directory_pattern("#snap*"))
    )
    assert [
        (rule.key, rule.kind, rule.safe, rule.companion, rule.describer)
        for rule in tables.directory_patterns
    ] == [
        (".Trash-*", RuleKind.DIRECTORY_PATTERN, False, False, False),
        ("#snap*", RuleKind.DIRECTORY_PATTERN, False, False, False),
    ]
    assert rejected(filenames_file(directory_pattern(".Trash-*", safe="true")), filenames=True) == (
        'f.toml: [[directory-pattern]] number 1 (".Trash-*"): a directory pattern must be unsafe '
        "(safe = false): a safe one would remove the folders it matches whole, by pattern, "
        "which is a separate decision for the project owner"
    )
    assert _data._check_unsafe_only(False) is None
    # A value that is not a boolean is left to the check of the shared fields.
    assert _data._check_unsafe_only("yes") is None
    message = rejected(filenames_file(directory_pattern("ab*", safe='"yes"')), filenames=True)
    assert "safe must be true or false" in message
    assert (
        "directory pattern \".Trash\" has no '*'; an exact name belongs in a [[directory]] table"
        in rejected(filenames_file(directory_pattern(".Trash")), filenames=True)
    )
    for glob, expected in [
        ("a?*", "reserved"),
        ("ab**", '"**"'),
        ("a*", "1 literal character"),
        ("a/*", "path separators"),
    ]:
        message = rejected(filenames_file(directory_pattern(glob)), filenames=True)
        assert expected in message, glob
        assert message.startswith("f.toml: [[directory-pattern]] number 1 "), message
    # The key is checked before the rule is found to be safe.
    assert "has no '*'" in rejected(
        filenames_file(directory_pattern("x", safe="true")), filenames=True
    )
    for flag in ["companion = false\n", "describer = false\n"]:
        message = rejected(filenames_file(directory_pattern("ab*", extra=flag)), filenames=True)
        assert "unknown field(s)" in message, flag
    no_safe = '[[directory-pattern]]\nglob = "ab*"\ncategory = "temp"\nnote = "Why."\n'
    assert "missing field(s) ['safe']" in rejected(filenames_file(no_safe), filenames=True)
    no_note = '[[directory-pattern]]\nglob = "ab*"\ncategory = "temp"\nsafe = false\n'
    assert "must explain why in its note" in rejected(filenames_file(no_note), filenames=True)
    twice = filenames_file(directory_pattern("ab*") + directory_pattern("ab*"))
    assert '[[directory-pattern]] "ab*" occurs more than once' in rejected(twice, filenames=True)
    assert _data._check_directory_pattern(".Trash-*") is None


@pytest.mark.parametrize(
    ("ext", "expected"),
    [
        ("", "1 to 32 characters"),
        ("abcdefghijklmnopqrstuvwxyz0123456", "1 to 32 characters"),
        ("Tmp", "must start with a lower-case letter or a digit"),
        ("-x", "must start with a lower-case letter or a digit"),
        ("t.mp", "contains '.'"),
        ("tMp", "contains 'M'"),
        ("t p", "contains ' '"),
    ],
)
def test_bad_extensions_are_rejected(ext: str, expected: str) -> None:
    """Every malformed extension is rejected with its reason."""
    assert expected in rejected(extensions_file(entry(ext)))


@pytest.mark.parametrize("ext", ["temp", "db-wal", "rsc_tmp", "m_p", "7z", "cache-3"])
def test_good_extensions_are_accepted(ext: str) -> None:
    """Every well-formed extension is accepted."""
    assert _data._check_extension(ext) is None


@pytest.mark.parametrize("table", ["entry", "directory"])
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("", "1 to 255 bytes"),
        ("x" * 256, "1 to 255 bytes"),
        ("a/b", "path separators"),
        ("a\\\\b", "path separators"),
        ("a\\u0007b", "control characters"),
        (".", "directory link"),
        ("..", "directory link"),
    ],
)
def test_bad_exact_names_are_rejected(table: str, name: str, expected: str) -> None:
    """Names may not hold separators or control characters, nor be links."""
    assert expected in rejected(filenames_file(name_table(table, name)), filenames=True)


def test_name_alphabet_matches_rust() -> None:
    """Only Unicode category Cc counts as a control character, as in Rust."""
    assert _data._check_filename("a\u00a0b") is None  # A no-break space is allowed.
    assert _data._check_filename("a\u200bb") is None  # So is a format character.
    assert _data._check_filename("a\u0085b") is not None  # NEL is in Cc.
    assert _data._check_filename("x" * 255) is None
    assert (_data._check_directory("..") or "").startswith("directory name")


@pytest.mark.parametrize(
    ("glob", "expected"),
    [
        ("abc", "has no '*'"),
        ("a?*", "reserved"),
        ("[a]*", "reserved"),
        ("ab]*", "reserved"),
        ("ab**", '"**"'),
        ("a*", "1 literal character"),
        ("*", "0 literal character"),
        ("a/*", "path separators"),
    ],
)
def test_bad_patterns_are_rejected(glob: str, expected: str) -> None:
    """Patterns need a '*', no reserved characters, no '**', and two literals."""
    assert expected in rejected(filenames_file(pattern(glob)), filenames=True)


@pytest.mark.parametrize("glob", ["~$*", ".#*", "*.swp", ".*.swp", ".~lock.*", ".nfs*", "._*"])
def test_good_patterns_are_accepted(glob: str) -> None:
    """The canonical patterns are well formed."""
    assert _data._check_pattern(glob) is None


@pytest.mark.parametrize("glob", ["*.x", "._*x", "._*.*", "a*b"])
def test_companion_patterns_need_a_final_star(glob: str) -> None:
    """A companion pattern must be a prefix followed by a single final '*'."""
    assert "single '*' at its end" in (_data._check_companion(glob) or "")
    message = rejected(filenames_file(pattern(glob, companion="true")), filenames=True)
    assert "companion pattern" in message


def test_companion_flags_are_kept() -> None:
    """The flag is read; a plain pattern of any form is accepted."""
    tables = _data.parse_filenames(
        "f.toml", filenames_file(pattern("*.x") + pattern("._*", companion="true"))
    )
    assert [rule.companion for rule in tables.patterns] == [False, True]
    assert _data._check_companion("._*") is None


@pytest.mark.parametrize(
    ("category", "safe", "note", "expected"),
    [
        ("junk", True, None, "is not one of"),
        (1, True, None, "is not one of"),
        ("temp", False, None, "must explain why"),
        ("temp", True, 5, "note must be a string"),
        ("temp", True, "  ", "note is empty"),
        ("temp", True, " x", "white space"),
        ("temp", True, "a\tb", "control character"),
        ("temp", True, "x" * 301, "longer than"),
    ],
)
def test_common_fields_are_checked(
    category: object, safe: object, note: object, expected: str
) -> None:
    """Categories must be known; notes are required for unsafe rules and tidy."""
    problem = _data._check_common(category, safe, note)
    assert problem is not None
    assert expected in problem


def test_common_fields_accept_valid_values() -> None:
    """Every category is accepted, and notes of the maximum length."""
    for category in Category:
        assert _data._check_common(category.value, True, None) is None
    assert _data._check_common("temp", False, "Why.") is None
    assert _data._check_common("temp", True, "x" * 300) is None


def test_errors_locate_the_entry() -> None:
    """An error names the table, the position and the key."""
    message = rejected(extensions_file(entry("temp") + entry("BAK", "backup")))
    assert message.startswith('x.toml: [[entry]] number 2 ("BAK"): ')
    message = rejected(filenames_file(pattern("x")), filenames=True)
    assert message.startswith('f.toml: [[pattern]] number 1 ("x"): ')
    message = rejected(filenames_file(name_table("entry", "..")), filenames=True)
    assert message.startswith('f.toml: [[entry]] number 1 (".."): ')
    message = rejected(filenames_file(name_table("directory", "a/b")), filenames=True)
    assert message.startswith('f.toml: [[directory]] number 1 ("a/b"): ')


def test_duplicates_are_rejected() -> None:
    """A key occurring twice is rejected in every table."""
    assert "occurs more than once" in rejected(extensions_file(entry() + entry()))
    for table in ["entry", "directory"]:
        twice = filenames_file(name_table(table, "a") + name_table(table, "a"))
        assert f'[[{table}]] "a" occurs more than once' in rejected(twice, filenames=True)
    twice = filenames_file(pattern("ab*") + pattern("ab*"))
    assert '[[pattern]] "ab*" occurs more than once' in rejected(twice, filenames=True)


def test_filenames_parse_in_order() -> None:
    """Names and directories sort bytewise; patterns keep their order; forms are separate."""
    tables = _data.parse_filenames(
        "f.toml",
        filenames_file(
            name_table("entry", "b")
            + name_table("entry", "B")
            + name_table("directory", "b")
            + name_table("directory", "@eaDir")
            + pattern("zz*")
            + pattern("aa*")
        ),
    )
    assert [rule.key for rule in tables.names] == ["B", "b"]
    assert [rule.key for rule in tables.directories] == ["@eaDir", "b"]
    assert [rule.kind for rule in tables.directories] == [RuleKind.DIRECTORY] * 2
    assert [rule.key for rule in tables.patterns] == ["zz*", "aa*"]


# --- What the parser of the Rust crate accepts ------------------------------------


def test_a_byte_order_mark_is_accepted() -> None:
    """A leading byte-order mark, which the Rust crate's parser accepts, is accepted."""
    assert len(_data.parse_extensions("x.toml", "\ufeff" + extensions_file(entry()))) == 1
    # Only at the start: anywhere else it is a character like any other.
    assert rejected(extensions_file("\ufeff" + entry())).startswith("x.toml: ")


def note_of(note: str) -> str | None:
    """Parse an extension whose note is the TOML text ``note`` (with its quotes)."""
    (rule,) = _data.parse_extensions("x.toml", extensions_file(entry(extra=f"note = {note}\n")))
    return rule.note


def test_toml_11_escapes_are_accepted() -> None:
    """The TOML 1.1 escapes \\xHH and \\e read as the Rust crate reads them."""
    assert note_of('"Caf\\xE9 and \\x41"') == "Café and A"
    # \e is read too; the character it stands for is a control character,
    # which the schema then refuses in a note, as the Rust crate does.
    message = rejected(extensions_file(entry(extra='note = "An escape: \\e"\n')))
    assert "contains a control character" in message
    # In multi-line basic strings too, beside the other escapes of TOML 1.0.
    assert note_of('"""Na\\xEFve \\u00e9 \\\\x41"""') == "Na\u00efve \u00e9 \\x41"
    # Up to two quotes before the closing delimiter belong to the content.
    assert note_of('"""Quoted \\xE9 """""') == 'Quoted \u00e9 ""'


def test_toml_11_escapes_are_not_rewritten_where_they_are_not_escapes() -> None:
    """Literal strings, comments, escaped backslashes and malformed escapes are left alone."""
    assert note_of("'C:\\xAB'") == "C:\\xAB"
    assert note_of("'''C:\\e and \"\\xAB\"'''") == 'C:\\e and "\\xAB"'
    assert note_of('"Not an escape: \\\\xAB"  # A comment with \\xAB and a " quote.') == (
        "Not an escape: \\xAB"
    )
    # A malformed \x escape is left for tomllib, which reports it.
    assert rejected(extensions_file(entry(extra='note = "Bad \\xZZ"\n'))).startswith("x.toml: ")
    assert rejected(extensions_file(entry(extra='note = "Short \\xA"\n'))).startswith("x.toml: ")


def test_toml_scanning_reaches_the_end_of_open_strings() -> None:
    """Strings left open, and a backslash at the very end, are copied for tomllib to report."""
    rewrite = _data._toml_10_escapes
    assert rewrite('a = "open\nb = 1 # \\x41') == 'a = "open\nb = 1 # \\x41'
    assert rewrite('a = "\\xE9') == 'a = "\\u00E9'
    assert rewrite('a = """\\e') == 'a = """\\u001B'
    assert rewrite('a = "\\') == 'a = "\\'
    assert rewrite("no backslash at all") == "no backslash at all"


# --- Reading the shipped files ------------------------------------------------------


def test_unreadable_data_is_a_data_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A data file that is missing or not UTF-8 raises DataError naming the file."""
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "extensions.toml").write_bytes(b"[meta]\n\xff")
    # resources.files gives a Traversable; a Path is one, rooted at tmp_path.
    monkeypatch.setattr(resources, "files", lambda _package: tmp_path)
    with pytest.raises(DataError) as damaged:
        _data._read("extensions.toml")
    assert str(damaged.value).startswith("data/extensions.toml: 'utf-8' codec can't decode")
    assert isinstance(damaged.value.__cause__, UnicodeDecodeError)
    with pytest.raises(DataError) as missing:
        _data._read("filenames.toml")
    assert str(missing.value).startswith("data/filenames.toml: ")
    assert isinstance(missing.value.__cause__, FileNotFoundError)


def test_data_is_read_from_the_package_itself(tmp_path: Path) -> None:
    """A copy of the package vendored under another name reads its own data files.

    The copy runs in a fresh interpreter that can see no other
    junk_cleaner, and its own data is made to differ, so that reading any
    other installation's data would show.
    """
    assert _data._PACKAGE == "junk_cleaner"
    vendor = tmp_path / "myapp" / "_vendor"
    vendor.mkdir(parents=True)
    for folder in (tmp_path / "myapp", vendor):
        (folder / "__init__.py").write_text('"""A package of the test."""\n')
    source = Path(junk_cleaner.__file__).parent
    copy = vendor / "junk_cleaner"
    shutil.copytree(source, copy, ignore=shutil.ignore_patterns("__pycache__"))
    extensions = copy / "data" / "extensions.toml"
    extensions.write_text(extensions.read_text("utf-8") + "\n# The vendored copy.\n", "utf-8")
    script = (
        "import sys\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n"
        "import myapp._vendor.junk_cleaner as vendored\n"
        "assert 'junk_cleaner' not in sys.modules\n"
        "print(vendored._data._PACKAGE, len(vendored.extensions()))\n"
    )
    result = subprocess.run(  # noqa: S603 - the interpreter running these tests
        [sys.executable, "-I", "-S", "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["myapp._vendor.junk_cleaner", str(len(_data.extensions()))]


# --- protected-on (schema 5) ----------------------------------------------------------

#: The refusal of protected-on on a rule that is neither a companion nor a
#: describer, in the words of the Rust crate.
PROTECTED_ON_MISPLACED = (
    "protected-on belongs to companion and describer rules only: it limits their "
    "protection to one platform, and this rule has none"
)


def test_protected_on_is_kept_on_companions_and_describers() -> None:
    """Allowed on a describer, file or folder, and on a companion, with the one value macos."""
    tables = _data.parse_filenames(
        "f.toml",
        filenames_file(
            name_table("entry", ".DS_Store", 'protected-on = "macos"\n', describer="true")
            + name_table("directory", "@eaDir", 'protected-on = "macos"\n', describer="true")
            + pattern("._*", companion="true", extra='protected-on = "macos"\n')
        ),
    )
    for rule in (tables.names[0], tables.directories[0], tables.patterns[0]):
        assert rule.protected_on is Platform.MACOS, rule
    plain = _data.parse_filenames("f.toml", filenames_file(name_table("entry", "a")))
    assert plain.names[0].protected_on is None


@pytest.mark.parametrize(
    ("text", "filenames", "place"),
    [
        (
            extensions_file(entry(extra='protected-on = "macos"\n')),
            False,
            '[[entry]] number 1 ("temp")',
        ),
        (
            filenames_file(name_table("entry", "Thumbs.db", 'protected-on = "macos"\n')),
            True,
            '[[entry]] number 1 ("Thumbs.db")',
        ),
        (
            filenames_file(name_table("directory", "__pycache__", 'protected-on = "macos"\n')),
            True,
            '[[directory]] number 1 ("__pycache__")',
        ),
        (
            filenames_file(pattern("*.!ut", extra='protected-on = "macos"\n')),
            True,
            '[[pattern]] number 1 ("*.!ut")',
        ),
        (
            filenames_file(directory_pattern(".x-*", extra='protected-on = "macos"\n')),
            True,
            '[[directory-pattern]] number 1 (".x-*")',
        ),
    ],
    ids=["extension", "file-name", "directory", "pattern", "directory-pattern"],
)
def test_protected_on_is_refused_on_every_other_rule(
    text: str, filenames: bool, place: str
) -> None:
    """A rule that is neither a companion nor a describer has no protection to limit."""
    name = "f.toml" if filenames else "x.toml"
    assert rejected(text, filenames=filenames) == f"{name}: {place}: {PROTECTED_ON_MISPLACED}"


@pytest.mark.parametrize("value", ["linux", "darwin", "MacOS", ""])
def test_protected_on_names_known_platforms_only(value: str) -> None:
    """Any other value than "macos" is refused, in the words of the Rust crate."""
    text = filenames_file(pattern("._*", companion="true", extra=f'protected-on = "{value}"\n'))
    assert rejected(text, filenames=True) == (
        f'f.toml: [[pattern]] number 1 ("._*"): protected-on = "{value}" names no platform '
        'that this schema knows: the only value is "macos"'
    )


def test_protected_on_is_checked_last_and_must_be_text() -> None:
    """Overridable comes first, as in the Rust crate; a value that is not a string is refused."""
    unsafe = name_table("entry", "x", 'protected-on = "macos"\nnote = "Why."\n', safe="false")
    assert rejected(filenames_file(unsafe), filenames=True).endswith(OVERRIDABLE_MISSING)
    number = pattern("._*", companion="true", extra="protected-on = 1\n")
    assert rejected(filenames_file(number), filenames=True) == (
        'f.toml: [[pattern]] number 1 ("._*"): protected-on must be a string, not 1'
    )
    check = _data._check_protected_on
    assert check(companion=False, describer=False, protected_on=None) is None
    assert check(companion=True, describer=False, protected_on="macos") is None
    assert check(companion=False, describer=True, protected_on="macos") is None
    assert check(companion=False, describer=False, protected_on="macos") == PROTECTED_ON_MISPLACED


def test_only_the_macos_metadata_is_protected_on_macos_alone() -> None:
    """Only .DS_Store and ._* name a platform, macOS; the folder describers name none."""
    every = (
        *_data.extensions(),
        *_data.filenames(),
        *_data.directories(),
        *_data.patterns(),
        *_data.directory_patterns(),
    )
    named = [f"{rule} {rule.protected_on}" for rule in every if rule.protected_on is not None]
    assert named == ['file name ".DS_Store" macos', 'pattern "._*" macos']
    for name in (".AppleDouble", "@eaDir"):
        rule = _data.find_directory(name)
        assert rule is not None
        assert rule.protected_on is None
    assert Platform.MACOS.value == "macos"
    assert str(Platform.MACOS) == "macos"
    assert "Platform" in junk_cleaner.__all__


# --- fork-check (schema 5, decision 14) -------------------------------------------------

#: The refusal of fork-check on a rule that is not a companion naming
#: protected-on, in the words of the Rust crate.
FORK_CHECK_MISPLACED = (
    "fork-check belongs to a companion rule that names protected-on: it reads the "
    "companion where the platform's protection does not apply, so drop the key"
)


def read_companion(extra: str) -> str:
    """A filenames file of the companion ``._*``, with ``extra`` keys."""
    return filenames_file(pattern("._*", companion="true", extra=extra))


def test_fork_check_is_kept_on_a_companion_that_names_a_platform() -> None:
    """Allowed on a companion that names protected-on, with the one value appledouble."""
    tables = _data.parse_filenames(
        "f.toml", read_companion('protected-on = "macos"\nfork-check = "appledouble"\n')
    )
    assert tables.patterns[0].fork_check is ForkCheck.APPLEDOUBLE
    plain = _data.parse_filenames("f.toml", read_companion('protected-on = "macos"\n'))
    assert plain.patterns[0].fork_check is None


@pytest.mark.parametrize(
    ("text", "filenames", "place"),
    [
        (
            read_companion('fork-check = "appledouble"\n'),
            True,
            '[[pattern]] number 1 ("._*")',
        ),
        (
            filenames_file(
                name_table(
                    "entry",
                    ".DS_Store",
                    'protected-on = "macos"\nfork-check = "appledouble"\n',
                    describer="true",
                )
            ),
            True,
            '[[entry]] number 1 (".DS_Store")',
        ),
        (
            filenames_file(pattern("ab*", extra='fork-check = "appledouble"\n')),
            True,
            '[[pattern]] number 1 ("ab*")',
        ),
        (
            filenames_file(name_table("directory", "x", 'fork-check = "appledouble"\n')),
            True,
            '[[directory]] number 1 ("x")',
        ),
        (
            filenames_file(directory_pattern(".x-*", extra='fork-check = "appledouble"\n')),
            True,
            '[[directory-pattern]] number 1 (".x-*")',
        ),
        (
            extensions_file(entry(extra='fork-check = "appledouble"\n')),
            False,
            '[[entry]] number 1 ("temp")',
        ),
    ],
    ids=["companion", "describer", "pattern", "directory", "directory-pattern", "extension"],
)
def test_fork_check_is_refused_on_every_other_rule(text: str, filenames: bool, place: str) -> None:
    """Only a companion that names protected-on has a companion to read where unprotected."""
    name = "f.toml" if filenames else "x.toml"
    assert rejected(text, filenames=filenames) == f"{name}: {place}: {FORK_CHECK_MISPLACED}"


@pytest.mark.parametrize("value", ["applesingle", "AppleDouble", ""])
def test_fork_check_names_known_formats_only(value: str) -> None:
    """Any other value than "appledouble" is refused, in the words of the Rust crate."""
    text = read_companion(f'protected-on = "macos"\nfork-check = "{value}"\n')
    assert rejected(text, filenames=True) == (
        f'f.toml: [[pattern]] number 1 ("._*"): fork-check = "{value}" names no format '
        'that this schema knows: the only value is "appledouble"'
    )


def test_fork_check_is_checked_last_and_must_be_text() -> None:
    """protected-on comes first, as in the Rust crate; a value that is not a string is refused."""
    linux = read_companion('protected-on = "linux"\nfork-check = "x"\n')
    assert 'protected-on = "linux"' in rejected(linux, filenames=True)
    number = read_companion('protected-on = "macos"\nfork-check = 1\n')
    assert rejected(number, filenames=True) == (
        'f.toml: [[pattern]] number 1 ("._*"): fork-check must be a string, not 1'
    )
    check = _data._check_fork_check
    assert check(companion=False, protected_on=None, fork_check=None) is None
    assert check(companion=True, protected_on="macos", fork_check="appledouble") is None
    assert check(companion=True, protected_on=None, fork_check="appledouble") == (
        FORK_CHECK_MISPLACED
    )
    assert check(companion=False, protected_on="macos", fork_check="appledouble") == (
        FORK_CHECK_MISPLACED
    )


def test_only_the_appledouble_companion_is_read() -> None:
    """Only ._* carries fork-check, appledouble, as the Rust crate's data test says."""
    every = (
        *_data.extensions(),
        *_data.filenames(),
        *_data.directories(),
        *_data.patterns(),
        *_data.directory_patterns(),
    )
    read = [(rule.key, rule.fork_check) for rule in every if rule.fork_check is not None]
    assert read == [("._*", ForkCheck.APPLEDOUBLE)]
    assert ForkCheck.APPLEDOUBLE.value == "appledouble"
    assert str(ForkCheck.APPLEDOUBLE) == "appledouble"
    assert "ForkCheck" in junk_cleaner.__all__


# --- The keys of age (schema 5, decision 9) -------------------------------------------

#: The keys that judge a file by its age, in the order in which they are checked.
AGE_KEYS = ("junk-after-hours", "overridable-after-hours")


def unsafe_tmp(extra: str) -> str:
    """An extensions file of one unsafe extension that is not overridable, with ``extra`` keys."""
    return extensions_file(
        entry("tmp", "temp", "false", f'overridable = false\n{extra}note = "Why."\n')
    )


def test_ages_are_kept_on_unsafe_file_rules_that_are_not_overridable() -> None:
    """Both keys, or either alone, on an extension, an exact file name and a pattern."""
    rules = _data.parse_extensions(
        "x.toml", unsafe_tmp("junk-after-hours = 720\noverridable-after-hours = 48\n")
    )
    assert (rules[0].junk_after_hours, rules[0].overridable_after_hours) == (720, 48)
    for key in AGE_KEYS:
        assert _data.parse_extensions("x.toml", unsafe_tmp(f"{key} = 1\n"))
        extra = f'overridable = false\n{key} = 1\nnote = "Why."\n'
        tables = _data.parse_filenames(
            "f.toml",
            filenames_file(
                name_table("entry", "x", extra, safe="false")
                + pattern("xy*", extra=extra, safe="false")
            ),
        )
        assert len(tables.names) + len(tables.patterns) == 2
        named = tables.names[0]
        hours = named.junk_after_hours or named.overridable_after_hours
        assert hours == 1
    plain = _data.parse_extensions("x.toml", unsafe_tmp(""))
    assert (plain[0].junk_after_hours, plain[0].overridable_after_hours) == (None, None)


@pytest.mark.parametrize("key", AGE_KEYS)
def test_ages_are_refused_where_they_do_not_belong(key: str) -> None:
    """On a folder rule, a safe rule and an overridable rule, in the words of the Rust crate."""
    for safe in (True, False):
        text = filenames_file(directory(".x", safe=safe) + f"{key} = 1\n")
        assert rejected(text, filenames=True) == (
            f'f.toml: [[directory]] number 1 (".x"): {key} is never on a folder rule: no folder '
            "is judged by its age, so drop the key"
        )
    text = filenames_file(directory_pattern(".x-*", extra=f"{key} = 1\n"))
    assert rejected(text, filenames=True).endswith(
        f"{key} is never on a folder rule: no folder is judged by its age, so drop the key"
    )
    assert rejected(extensions_file(entry(extra=f"{key} = 1\n"))) == (
        f'x.toml: [[entry]] number 1 ("temp"): {key} belongs to unsafe file rules only: a safe '
        "rule is junk at any age, so drop the key"
    )
    overridable = entry("bak", "backup", "false", f'overridable = true\n{key} = 1\nnote = "Why."\n')
    assert rejected(extensions_file(overridable)) == (
        f'x.toml: [[entry]] number 1 ("bak"): {key} belongs to rules that are not overridable: '
        "an overridable rule is junk with the unsafe option at any age, so drop the key"
    )


@pytest.mark.parametrize("key", AGE_KEYS)
@pytest.mark.parametrize("hours", [0, -1])
def test_ages_must_be_positive(key: str, hours: int) -> None:
    """A number of hours that is not positive is refused, in the words of the Rust crate."""
    assert rejected(unsafe_tmp(f"{key} = {hours}\n")) == (
        f'x.toml: [[entry]] number 1 ("tmp"): {key} = {hours} must be a positive number of hours'
    )


@pytest.mark.parametrize(("junk", "allowed"), [(48, 48), (48, 720)])
def test_the_unsafe_option_may_only_shorten_the_wait(junk: int, allowed: int) -> None:
    """With both keys, overridable-after-hours must be the smaller."""
    text = unsafe_tmp(f"junk-after-hours = {junk}\noverridable-after-hours = {allowed}\n")
    assert rejected(text) == (
        f'x.toml: [[entry]] number 1 ("tmp"): overridable-after-hours = {allowed} must be '
        f"smaller than junk-after-hours = {junk}: the unsafe option may only shorten the wait"
    )


@pytest.mark.parametrize("value", ["1.5", "true", '"48"'])
def test_ages_must_be_whole_numbers(value: str) -> None:
    """A value that is no whole number is refused (the Rust crate's parser refuses it first)."""
    message = rejected(unsafe_tmp(f"junk-after-hours = {value}\n"))
    assert "junk-after-hours must be a whole number of hours, not " in message


def test_ages_are_checked_after_overridable_and_before_protected_on() -> None:
    """The order of validate_record in src/schema.rs: overridable, the ages, protected-on."""
    no_overridable = extensions_file(
        entry("tmp", "temp", "false", 'junk-after-hours = 1\nnote = "Why."\n')
    )
    assert rejected(no_overridable).endswith(OVERRIDABLE_MISSING)
    both = name_table(
        "entry",
        "x",
        'overridable = true\njunk-after-hours = 1\nprotected-on = "macos"\nnote = "Why."\n',
        safe="false",
    )
    assert "junk-after-hours belongs to rules that are not overridable" in rejected(
        filenames_file(both), filenames=True
    )
    check = _data._check_age
    assert check(RuleKind.EXTENSION, safe=False, overridable=False, ages=(None, None)) is None
    assert check(RuleKind.EXTENSION, safe=False, overridable=False, ages=(720, 48)) is None
    assert check(RuleKind.PATTERN, safe=False, overridable=False, ages=(None, 1)) is None
