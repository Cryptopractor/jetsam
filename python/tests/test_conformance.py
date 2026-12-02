# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Conformance tests: the cases of conformance.toml (a byte-identical copy of
# data/conformance.toml, which the Rust crate jetsam also passes), run
# against the Python package.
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

"""Conformance tests shared with the Rust crate.

Every case of the shared file becomes one test, named after the case, so a
failure says exactly which specification the package breaks.
"""

from __future__ import annotations

import hashlib
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    ContainsNonJunkError,
    NameVerdict,
    NonJunkReason,
    classify,
    classify_directory_name,
    classify_name,
    remove_empty_dir,
)

HERE = Path(__file__).resolve().parent
#: The canonical file, when the tests run from a repository checkout.
CANONICAL = HERE.parents[1] / "data" / "conformance.toml"
#: The cases, read once.
CONFORMANCE: dict[str, Any] = tomllib.loads((HERE / "conformance.toml").read_text("utf-8"))


def build(root: Path, entries: list[str]) -> None:
    """Create ``entries`` inside ``root``: names ending in "/" are folders."""
    for entry in entries:
        path = root / entry.rstrip("/")
        if entry.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.write_bytes(b"")


def described(verdict: NameVerdict) -> tuple[str, str | None, str | None]:
    """Describe a verdict as (verdict, rule kind, rule key), as the file does."""
    rule = verdict.rule
    return (
        verdict.verdict.value,
        None if rule is None else rule.kind.value,
        None if rule is None else rule.key,
    )


@pytest.mark.skipif(not CANONICAL.is_file(), reason="not running from a repository checkout")
def test_copy_is_identical_to_the_repository() -> None:
    """The copy used here is byte-identical to data/conformance.toml (SHA-512)."""
    copy = hashlib.sha512((HERE / "conformance.toml").read_bytes()).hexdigest()
    canonical = hashlib.sha512(CANONICAL.read_bytes()).hexdigest()
    assert copy == canonical, "tests/conformance.toml differs; run scripts/sync-data"


def test_meta() -> None:
    """The file is a conformance file of schema 4, with enough cases of each kind."""
    assert CONFORMANCE["meta"] == {"schema": 4, "kind": "conformance"}
    assert len(CONFORMANCE["name"]) >= 50
    assert len(CONFORMANCE["dirname"]) >= 10
    assert len(CONFORMANCE["file"]) >= 10
    assert len(CONFORMANCE["tree"]) >= 24


def check_name(case: dict[str, str], classify_with: Callable[[str], NameVerdict]) -> None:
    """Assert that a name case classifies as specified."""
    actual = described(classify_with(case["name"]))
    assert actual == (case["verdict"], case.get("rule"), case.get("key"))


#: The words of the shared vocabulary of reasons, as the Rust crate's
#: conformance harness writes them (tests/conformance.rs): every one must be
#: a reason the package knows, ``named-streams`` (Windows only) included.
REASONS = [
    "unlisted",
    "unsafe",
    "not-regular",
    "subdirectory",
    "mount-point",
    "accompanies",
    "inside-unsafe",
    "named-streams",
]


def test_the_vocabulary_of_reasons_is_shared() -> None:
    """The package knows every word of the vocabulary, and no other; every case uses one."""
    assert sorted(reason.value for reason in NonJunkReason) == sorted(REASONS)
    for case in CONFORMANCE["tree"]:
        if case["expect"] != "removed":
            assert NonJunkReason(case["reason"]).value in REASONS


@pytest.mark.parametrize("case", CONFORMANCE["name"], ids=lambda case: repr(case["name"]))
def test_names_classify_as_specified(case: dict[str, str]) -> None:
    """Every file-name case classifies as the file says."""
    check_name(case, classify_name)


@pytest.mark.parametrize("case", CONFORMANCE["dirname"], ids=lambda case: repr(case["name"]))
def test_directory_names_classify_as_specified(case: dict[str, str]) -> None:
    """Every directory-name case classifies as the file says."""
    check_name(case, classify_directory_name)


@pytest.mark.parametrize("case", CONFORMANCE["file"], ids=lambda case: case["description"])
def test_files_classify_as_specified(case: dict[str, Any], tmp_path: Path) -> None:
    """Every file on disk classifies as the file says, its neighbours included."""
    build(tmp_path, case["entries"])
    assert classify(tmp_path / case["file"]).verdict.value == case["verdict"]


@pytest.mark.parametrize("case", CONFORMANCE["tree"], ids=lambda case: case["description"])
def test_trees_remove_as_specified(case: dict[str, Any], tmp_path: Path) -> None:
    """Every tree is removed, or refused untouched, exactly as the file says.

    The directory to remove is ``t`` in a fresh folder, or the case's
    ``target`` (a relative path, "/"-separated), whose folders are created
    first.
    """
    root = tmp_path.joinpath(*case.get("target", "t").split("/"))
    root.mkdir(parents=True)
    build(root, case["entries"])
    if case["expect"] == "removed":
        outcome = remove_empty_dir(root, recursive=case["recursive"])
        assert (outcome.directories_removed, outcome.files_removed) == (
            case["directories"],
            case["files"],
        )
        assert not root.exists()
        return
    with pytest.raises(ContainsNonJunkError) as caught:
        remove_empty_dir(root, recursive=case["recursive"])
    # The entry is compared with "/" between components, whatever the platform;
    # the directory to remove itself is the empty entry, as in the Rust harness.
    relative = Path(caught.value.path).relative_to(root)
    entry = "" if relative == Path() else relative.as_posix()
    # The reason is read as a word of the shared vocabulary, so that a word
    # the package does not know fails here rather than passing unnoticed.
    assert (entry, caught.value.reason) == (case["entry"], NonJunkReason(case["reason"]))
    for listed in case["entries"]:
        assert (root / listed.rstrip("/")).exists(), "a refused tree must be untouched"
