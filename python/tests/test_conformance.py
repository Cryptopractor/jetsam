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

"""Conformance tests shared with the Rust crate."""

from __future__ import annotations

import hashlib
import tomllib
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import ContainsNonJunkError, classify_name, remove_empty_dir

HERE = Path(__file__).resolve().parent
#: The canonical file, when the tests run from a repository checkout.
CANONICAL = HERE.parents[1] / "data" / "conformance.toml"
CONFORMANCE: dict[str, Any] = tomllib.loads((HERE / "conformance.toml").read_text("utf-8"))


@pytest.mark.skipif(not CANONICAL.is_file(), reason="not running from a repository checkout")
def test_copy_is_identical_to_the_repository() -> None:
    """The copy used here is byte-identical to data/conformance.toml (SHA-512)."""
    copy = hashlib.sha512((HERE / "conformance.toml").read_bytes()).hexdigest()
    canonical = hashlib.sha512(CANONICAL.read_bytes()).hexdigest()
    assert copy == canonical, "tests/conformance.toml differs; run scripts/sync-data"


def test_meta() -> None:
    """The file is a conformance file of schema 1, with enough cases."""
    assert CONFORMANCE["meta"] == {"schema": 1, "kind": "conformance"}
    assert len(CONFORMANCE["name"]) >= 40


@pytest.mark.parametrize("case", CONFORMANCE["name"], ids=lambda case: repr(case["name"]))
def test_names_classify_as_specified(case: dict[str, str]) -> None:
    """Every name case classifies as the file says."""
    verdict = classify_name(case["name"])
    rule = verdict.rule
    actual = (
        verdict.verdict.value,
        None if rule is None else rule.kind.value,
        None if rule is None else rule.key,
    )
    assert actual == (case["verdict"], case.get("rule"), case.get("key"))


@pytest.mark.parametrize("case", CONFORMANCE["tree"], ids=lambda case: case["description"])
def test_trees_remove_as_specified(case: dict[str, Any], tmp_path: Path) -> None:
    """Every tree is removed, or refused untouched, exactly as the file says."""
    root = tmp_path / "t"
    root.mkdir()
    for entry in case["entries"]:
        path = root / entry.rstrip("/")
        if entry.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.write_bytes(b"")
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
    entry = Path(caught.value.path).relative_to(root).as_posix()
    assert (entry, caught.value.reason.value) == (case["entry"], case["reason"])
    for listed in case["entries"]:
        assert (root / listed.rstrip("/")).exists(), "a refused tree must be untouched"
