# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The package root: the documentation of the package, its version and its
# public interface.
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

"""junk-cleaner: detect junk files by name and remove directories holding nothing else.

The decision rests on one canonical, reviewed data source of junk
extensions, exact file names and name patterns, shared with the Rust crate
``jetsam``. Every rule says whether a match is *safe* to delete; a name
that matches an unsafe rule is never junk.
"""

from ._data import (
    Category,
    Rule,
    RuleKind,
    directories,
    extensions,
    filenames,
    find_directory,
    find_extension,
    find_filename,
    patterns,
)
from ._is_junk import (
    FileKind,
    NameVerdict,
    Verdict,
    classify,
    classify_directory_name,
    classify_name,
    is_junk_file,
    is_junk_name,
)
from ._remove_empty import RemoveOutcome, check_removable, remove_empty_dir
from .exceptions import (
    ContainsNonJunkError,
    DataError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    NotADirectoryError,  # The brief's name; it also subclasses the built-in.
    NotAFileError,
    PathNotFoundError,
)

__version__ = "0.2.0"

__all__ = [
    "Category",
    "ContainsNonJunkError",
    "DataError",
    "FileKind",
    "IncompleteRemovalError",
    "JunkCleanerError",
    "JunkCleanerIOError",
    "NameVerdict",
    "NonJunkReason",
    "NotADirectoryError",
    "NotAFileError",
    "PathNotFoundError",
    "RemoveOutcome",
    "Rule",
    "RuleKind",
    "Verdict",
    "__version__",
    "check_removable",
    "classify",
    "classify_directory_name",
    "classify_name",
    "directories",
    "extensions",
    "filenames",
    "find_directory",
    "find_extension",
    "find_filename",
    "is_junk_file",
    "is_junk_name",
    "patterns",
    "remove_empty_dir",
]
