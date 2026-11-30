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

import hashlib
from importlib import resources
from pathlib import Path

import pytest

import junk_cleaner
from junk_cleaner import Category, DataError, Rule, RuleKind, _data

#: The data folder of the repository, when the tests run from a checkout.
REPOSITORY_DATA = Path(__file__).resolve().parents[2] / "data"


def extensions_file(entries: str = "") -> str:
    """Return a minimal, valid extensions file with the given entries appended."""
    return f'[meta]\nschema = 2\nkind = "extensions"\n{entries}'


def filenames_file(tables: str = "") -> str:
    """Return a minimal, valid filenames file with the given tables appended."""
    return f'[meta]\nschema = 2\nkind = "filenames"\n{tables}'


def entry(ext: str = "tmp", category: str = "temp", safe: str = "true", extra: str = "") -> str:
    """Return one [[entry]] table of an extensions file."""
    return f'[[entry]]\next = "{ext}"\ncategory = "{category}"\nsafe = {safe}\n{extra}'


def name_table(table: str, name: str, extra: str = "") -> str:
    """Return one [[entry]] or [[directory]] table of a filenames file."""
    return f'[[{table}]]\nname = "{name}"\ncategory = "cache"\nsafe = true\n{extra}'


def pattern(glob: str, companion: str = "false", extra: str = "") -> str:
    """Return one [[pattern]] table of a filenames file."""
    return (
        f'[[pattern]]\nglob = "{glob}"\ncategory = "os-metadata"\nsafe = true\n'
        f"companion = {companion}\n{extra}"
    )


def rejected(text: str, *, filenames: bool = False) -> str:
    """Parse a file that must be rejected and return the message."""
    parse = _data.parse_filenames if filenames else _data.parse_extensions
    name = "f.toml" if filenames else "x.toml"
    with pytest.raises(DataError) as caught:
        parse(name, text)
    return str(caught.value)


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
    """Tables are strictly sorted bytewise and hold only their own kind."""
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
    assert all(rule.kind is RuleKind.PATTERN for rule in _data.patterns())
    every = (*_data.extensions(), *_data.filenames(), *_data.directories(), *_data.patterns())
    for rule in every:
        assert rule.safe or rule.note, f"{rule} is unsafe without a note"


def test_extension_lookup_ignores_ascii_case() -> None:
    """Every extension is found in lower and upper case."""
    for rule in _data.extensions():
        assert _data.find_extension(rule.key) is rule
        assert _data.find_extension(rule.key.upper()) is rule
    found = _data.find_extension("TmP")
    assert found is not None
    assert found.key == "tmp"


@pytest.mark.parametrize("ext", ["", "x" * 40, "rs", ".tmp", "loc\u212a"])
def test_extension_lookup_rejects_non_matches(ext: str) -> None:
    """Empty, over-long, unlisted and non-ASCII look-alike extensions find nothing."""
    assert _data.find_extension(ext) is None


def test_exact_lookups_are_exact() -> None:
    """Exact names are found only with their exact case, and never across forms."""
    for rule in _data.filenames():
        assert _data.find_filename(rule.key) is rule
    for rule in _data.directories():
        assert _data.find_directory(rule.key) is rule
    for name in [".DS_STORE", "x.DS_Store", "", "@eaDir"]:
        assert _data.find_filename(name) is None
    for name in [".DS_Store", ".appledouble"]:
        assert _data.find_directory(name) is None


def test_canonical_decisions_hold() -> None:
    """The decisions the design rests on hold, page 7 of the standards included."""
    for ext, safe in {"tmp": True, "lock": False, "db-wal": False}.items():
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
    companion = next(rule for rule in _data.patterns() if rule.key == "._*")
    assert companion.safe
    assert companion.companion


def test_rules_describe_themselves() -> None:
    """Rules print as the Rust crate prints them."""
    assert str(Rule(RuleKind.EXTENSION, "tmp", Category.TEMP, True, None)) == 'extension "tmp"'
    escaped = Rule(RuleKind.FILENAME, 'a"b\\c', Category.TEMP, True, None)
    assert str(escaped) == 'file name "a\\"b\\\\c"'
    assert str(Rule(RuleKind.DIRECTORY, "@eaDir", Category.CACHE, True, None)) == (
        'directory name "@eaDir"'
    )
    assert str(Rule(RuleKind.PATTERN, "~$*", Category.LOCK, False, "x")) == 'pattern "~$*"'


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
    ]


def test_public_interface() -> None:
    """The package exports the data interface and its version."""
    assert junk_cleaner.__version__ == "0.2.0"
    assert junk_cleaner.find_directory is _data.find_directory
    assert set(junk_cleaner.__all__) <= set(dir(junk_cleaner))


# --- The schema -----------------------------------------------------------------


def test_valid_extensions_are_sorted() -> None:
    """A valid file parses, sorted bytewise, with its notes."""
    rules = _data.parse_extensions(
        "x.toml",
        extensions_file(entry("tmp") + entry("bak", "backup", "false", 'note = "A backup."\n')),
    )
    assert [rule.key for rule in rules] == ["bak", "tmp"]
    assert rules[0].note == "A backup."
    assert rules[0].safe is False
    assert rules[0].companion is False


def test_empty_tables_are_valid() -> None:
    """Files without entries are valid and empty."""
    assert _data.parse_extensions("x.toml", extensions_file()) == ()
    assert _data.parse_filenames("f.toml", filenames_file()) == ((), (), ())


def test_malformed_toml_is_rejected() -> None:
    """Text that is not TOML is reported with the file name."""
    assert rejected("this is = = not toml").startswith("x.toml: ")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('[meta]\nschema = 1\nkind = "extensions"\n', "schema = 1 is not supported"),
        ('[meta]\nschema = 3\nkind = "extensions"\n', "schema = 3 is not supported"),
        ('[meta]\nschema = true\nkind = "extensions"\n', "schema = True is not supported"),
        ('[meta]\nschema = 2\nkind = "filenames"\n', "must hold kind = 'extensions'"),
        ("[meta]\nschema = 2\n", "must hold exactly schema and kind"),
        (entry(), "missing field `meta`"),
        ("meta = 1\n", "missing field `meta`"),
    ],
)
def test_meta_is_enforced(text: str, expected: str) -> None:
    """The schema version (2 only) and the kind are enforced."""
    assert expected in rejected(text)


def test_safe_and_companion_are_required_and_boolean() -> None:
    """Safe and companion have no default and must be booleans."""
    no_safe = extensions_file('[[entry]]\next = "tmp"\ncategory = "temp"\n')
    assert "missing field(s) ['safe']" in rejected(no_safe)
    assert "safe must be true or false" in rejected(extensions_file(entry(safe="1")))
    no_companion = filenames_file('[[pattern]]\nglob = "ab*"\ncategory = "temp"\nsafe = true\n')
    assert "missing field(s) ['companion']" in rejected(no_companion, filenames=True)
    bad = filenames_file(pattern("ab*", companion='"yes"'))
    assert "companion must be true or false" in rejected(bad, filenames=True)


def test_unknown_keys_and_tables_are_rejected() -> None:
    """Misspelt keys, misplaced keys and unknown tables are errors."""
    assert "unknown field(s) ['saef']" in rejected(extensions_file(entry(extra="saef = false\n")))
    assert "unknown table(s) ['extra']" in rejected(extensions_file("[extra]\nkey = 1\n"))
    # A companion flag belongs to patterns only.
    misplaced = filenames_file(name_table("entry", "a", "companion = true\n"))
    assert "unknown field(s) ['companion']" in rejected(misplaced, filenames=True)
    # A top-level key must come before the first [table] header of TOML.
    assert "must be an array of tables" in rejected("entry = 1\n" + extensions_file())
    assert "is not a table" in rejected("entry = [1]\n" + extensions_file())
    not_string = extensions_file('[[entry]]\next = 1\ncategory = "temp"\nsafe = true\n')
    assert "ext must be a string" in rejected(not_string)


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


@pytest.mark.parametrize("ext", ["tmp", "db-wal", "rsc_tmp", "m_p", "7z", "cache-3"])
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
    message = rejected(extensions_file(entry("tmp") + entry("BAK", "backup")))
    assert message.startswith('x.toml: [[entry]] number 2 ("BAK"): ')
    message = rejected(filenames_file(pattern("x")), filenames=True)
    assert message.startswith('f.toml: [[pattern]] number 1 ("x"): ')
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
