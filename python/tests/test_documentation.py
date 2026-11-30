# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# A test of the documentation itself: every module, class, function and
# method of the package and of its tests carries a docstring, private ones
# included, as the Rust crate's lints require of every Rust item.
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

"""The package and its tests are fully documented.

Ruff's pydocstyle rules check public names only; this test closes the gap,
so that a private helper or a test without a docstring fails the build just
as an undocumented private Rust item fails Clippy.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

#: The folder of the package's sources and the folder of its tests.
ROOTS = [Path(__file__).resolve().parents[1] / "src", Path(__file__).resolve().parent]
#: Every Python file of both.
SOURCES = sorted(path for root in ROOTS for path in root.rglob("*.py"))


def undocumented(path: Path) -> list[str]:
    """List the module, classes, functions and methods of ``path`` without docstrings."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    missing = [] if ast.get_docstring(tree) else ["the module"]
    # Every definition at any depth: nested hooks inside tests count too.
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
    missing.extend(
        f"{node.name} (line {node.lineno})"
        for node in ast.walk(tree)
        if isinstance(node, definitions) and not ast.get_docstring(node)
    )
    return missing


def test_sources_are_found() -> None:
    """The search finds the package and the tests, so the next test is not vacuous."""
    names = {path.name for path in SOURCES}
    assert {"_remove_empty.py", "test_documentation.py"} <= names


@pytest.mark.parametrize("path", SOURCES, ids=lambda path: path.name)
def test_everything_is_documented(path: Path) -> None:
    """Every module, class, function and method has a docstring."""
    missing = undocumented(path)
    assert not missing, f"{path.name}: no docstring for " + ", ".join(missing)
