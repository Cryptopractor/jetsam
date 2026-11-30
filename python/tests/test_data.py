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
    """A minimal, valid extensions file with the given entries appended."""
    return f'[meta]\nschema = 1\nkind = "extensions"\n{entries}'


def filenames_file(tables: str = "") -> str:
    """A minimal, valid filenames file with the given tables appended."""
    return f'[meta]\nschema = 1\nkind = "filenames"\n{tables}'


def entry(ext: str = "tmp", category: str = "temp", safe: str = "true", extra: str = "") -> str:
    """One [[entry]] table of an extensions file."""
    return f'[[entry]]\next = "{ext}"\ncategory = "{category}"\nsafe = {safe}\n{extra}'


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
    ]:
        keys = [rule.key.encode("utf-8") for rule in table]
        assert keys, f"the {kind} table is empty"
        assert keys == sorted(keys)
        assert len(set(keys)) == len(keys)
        assert all(rule.kind is kind for rule in table)
    assert all(rule.kind is RuleKind.PATTERN for rule in _data.patterns())
    for rule in (*_data.extensions(), *_data.filenames(), *_data.patterns()):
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


def test_filename_lookup_is_exact() -> None:
    """Exact names are found only with their exact case."""
    for rule in _data.filenames():
        assert _data.find_filename(rule.key) is rule
    for name in [".DS_STORE", "x.DS_Store", ""]:
        assert _data.find_filename(name) is None


def test_canonical_decisions_hold() -> None:
    """The decisions the design rests on hold."""
    decisions = {"tmp": True, "lock": False, "db-wal": False}
    for ext, safe in decisions.items():
        rule = _data.find_extension(ext)
        assert rule is not None
        assert rule.safe is safe
    for name, safe in {".DS_Store": True, "Thumbs.db": True, ".fseventsd": False}.items():
        rule = _data.find_filename(name)
        assert rule is not None
        assert rule.safe is safe


def test_rules_describe_themselves() -> None:
    """Rules print as the Rust crate prints them."""
    assert str(Rule(RuleKind.EXTENSION, "tmp", Category.TEMP, True, None)) == 'extension "tmp"'
    assert (
        str(Rule(RuleKind.FILENAME, 'a"b\\c', Category.TEMP, True, None))
        == 'file name "a\\"b\\\\c"'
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
    assert [member.value for member in RuleKind] == ["extension", "filename", "pattern"]


def test_public_interface() -> None:
    """The package exports the data interface and its version."""
    assert junk_cleaner.__version__ == "0.1.0"
    assert junk_cleaner.find_extension is _data.find_extension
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


def test_empty_tables_are_valid() -> None:
    """Files without entries are valid and empty."""
    assert _data.parse_extensions("x.toml", extensions_file()) == ()
    assert _data.parse_filenames("f.toml", filenames_file()) == ((), ())


def test_malformed_toml_is_rejected() -> None:
    """Text that is not TOML is reported with the file name."""
    assert rejected("this is = = not toml").startswith("x.toml: ")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('[meta]\nschema = 2\nkind = "extensions"\n', "schema = 2 is not supported"),
        ('[meta]\nschema = true\nkind = "extensions"\n', "schema = True is not supported"),
        ('[meta]\nschema = 1\nkind = "filenames"\n', "must hold kind = 'extensions'"),
        ("[meta]\nschema = 1\n", "must hold exactly schema and kind"),
        (entry(), "missing field `meta`"),
        ("meta = 1\n", "missing field `meta`"),
    ],
)
def test_meta_is_enforced(text: str, expected: str) -> None:
    """The schema version and kind are enforced."""
    assert expected in rejected(text)


def test_safe_is_required_and_boolean() -> None:
    """Safe has no default and must be a boolean."""
    assert "missing field(s) ['safe']" in rejected(
        extensions_file('[[entry]]\next = "tmp"\ncategory = "temp"\n')
    )
    assert "safe must be true or false" in rejected(extensions_file(entry(safe="1")))


def test_unknown_keys_and_tables_are_rejected() -> None:
    """Misspelt keys and unknown tables are errors."""
    assert "unknown field(s) ['saef']" in rejected(extensions_file(entry(extra="saef = false\n")))
    assert "unknown table(s) ['extra']" in rejected(extensions_file("[extra]\nkey = 1\n"))
    # A top-level key must come before the first [table] header of TOML.
    assert "must be an array of tables" in rejected("entry = 1\n" + extensions_file())
    assert "is not a table" in rejected("entry = [1]\n" + extensions_file())
    assert "ext must be a string" in rejected(
        extensions_file('[[entry]]\next = 1\ncategory = "temp"\nsafe = true\n')
    )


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
def test_bad_filenames_are_rejected(name: str, expected: str) -> None:
    """File names may not hold separators or control characters, nor be links."""
    text = filenames_file(f'[[entry]]\nname = "{name}"\ncategory = "cache"\nsafe = true\n')
    assert expected in rejected(text, filenames=True)


def test_filename_alphabet_matches_rust() -> None:
    """Only Unicode category Cc counts as a control character, as in Rust."""
    assert _data._check_filename("a\u00a0b") is None  # A no-break space is allowed.
    assert _data._check_filename("a\u200bb") is None  # So is a format character.
    assert _data._check_filename("a\u0085b") is not None  # NEL is in Cc.
    assert _data._check_filename("x" * 255) is None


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
    text = filenames_file(f'[[pattern]]\nglob = "{glob}"\ncategory = "lock"\nsafe = true\n')
    assert expected in rejected(text, filenames=True)


@pytest.mark.parametrize("glob", ["~$*", ".#*", "*.swp", ".*.swp", ".~lock.*", ".nfs*"])
def test_good_patterns_are_accepted(glob: str) -> None:
    """The canonical patterns are well formed."""
    assert _data._check_pattern(glob) is None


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
    message = rejected(
        filenames_file('[[pattern]]\nglob = "x"\ncategory = "lock"\nsafe = true\n'), filenames=True
    )
    assert message.startswith('f.toml: [[pattern]] number 1 ("x"): ')


def test_duplicates_are_rejected() -> None:
    """A key occurring twice is rejected in every table."""
    assert "occurs more than once" in rejected(extensions_file(entry() + entry()))
    name = '[[entry]]\nname = "a"\ncategory = "temp"\nsafe = true\n'
    assert '[[entry]] "a" occurs more than once' in rejected(
        filenames_file(name + name), filenames=True
    )
    pattern = '[[pattern]]\nglob = "ab*"\ncategory = "temp"\nsafe = true\n'
    assert '[[pattern]] "ab*" occurs more than once' in rejected(
        filenames_file(pattern + pattern), filenames=True
    )


def test_filenames_parse_in_order() -> None:
    """Names are sorted bytewise; patterns keep their file order."""
    names, patterns = _data.parse_filenames(
        "f.toml",
        filenames_file(
            '[[entry]]\nname = "b"\ncategory = "cache"\nsafe = true\n'
            '[[entry]]\nname = "B"\ncategory = "cache"\nsafe = true\n'
            '[[pattern]]\nglob = "zz*"\ncategory = "lock"\nsafe = false\nnote = "Z."\n'
            '[[pattern]]\nglob = "aa*"\ncategory = "lock"\nsafe = true\n'
        ),
    )
    assert [rule.key for rule in names] == ["B", "b"]
    assert [rule.key for rule in patterns] == ["zz*", "aa*"]
