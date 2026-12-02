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
extensions, exact file names, exact directory names and name patterns for
files and for folders, shared with the Rust crate ``jetsam``. Every rule
says whether a match is *safe* to delete. A name that matches an unsafe
rule is not junk, but where its unsafe rules themselves let the file go:
with ``unsafe=True``, a file that only overridable rules match; and a file
that a rule judges by its age once it is old enough (``.tmp``, after 30
days, or 2 with ``unsafe=True``). A folder whose name an unsafe folder rule
matches in any ASCII case is never removed nor entered, but inside a junk
folder (``__pycache__``), where everything is junk whatever its name.

Questions about names (no file system involved)::

    >>> from junk_cleaner import classify_name, classify_directory_name, is_junk_name
    >>> is_junk_name("report.TEMP")
    True
    >>> is_junk_name("~WRD0001.tmp")  # After a crash, the only copy of a document.
    False
    >>> classify_name("Cargo.lock").verdict.value
    'unsafe'
    >>> classify_directory_name("@eaDir").verdict.value
    'describer'
    >>> classify_directory_name(".trash").rule.key  # In any ASCII case, an unsafe folder.
    '.Trash'

Questions about files on disk: :func:`is_junk_file` (a yes or no) and
:func:`classify` (the verdict and the rule, with errors for paths that do not
exist or are not regular files). Only regular files are ever junk; symbolic
links are never followed; a companion such as ``._photo.jpg`` is junk only
once the file it accompanies is gone or is junk itself, and a describer such
as ``.DS_Store`` only once nothing it describes is left beside it.

Removal: :func:`remove_empty_dir` removes a directory (or, with
``recursive``, a tree) that holds nothing but junk, and :func:`check_removable`
reports what it would remove. Nothing that is not junk is ever removed.

Cleaning: :func:`clean_dir` removes the junk files of a directory (or, with
``recursive``, of a tree) and nothing else, never a directory, carrying on
past every failure; :func:`check_clean` reports what it would remove. Both
take ``unsafe``, by keyword, as every function that judges files does: a
file whose name only overridable unsafe rules match (``report.bak``) then
counts as junk.

The rules themselves: :func:`extensions`, :func:`filenames`,
:func:`directories`, :func:`patterns`, :func:`directory_patterns`,
:func:`find_extension`, :func:`find_filename` and :func:`find_directory`.

Every exception derives from :class:`JunkCleanerError`.
"""

# The rules of the canonical data.
# The cleaning of directory trees.
from ._clean_dir import CleanOutcome, check_clean, clean_dir
from ._data import (
    Category,
    ForkCheck,
    Platform,
    Rule,
    RuleKind,
    directories,
    directory_patterns,
    extensions,
    filenames,
    find_directory,
    find_extension,
    find_filename,
    patterns,
)

# The classification of names and files.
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

# The removal of directory trees.
from ._remove_empty import RemoveOutcome, check_removable, remove_empty_dir

# The exceptions, all derived from JunkCleanerError.
from .exceptions import (
    ContainsNonJunkError,
    DataError,
    IncompleteCleanError,
    IncompleteRemovalError,
    JunkCleanerError,
    JunkCleanerIOError,
    NonJunkReason,
    NotAFileError,
    PathNotFoundError,
)
from .exceptions import (
    # The brief's name; it also subclasses the built-in, and is left out of
    # __all__ so that "from junk_cleaner import *" never hides the built-in.
    NotADirectoryError as NotADirectoryError,
)

#: The version of the package, the same as the Rust crate's (sync-data checks).
__version__ = "0.4.0"

#: The public interface; everything else is private and may change.
#: NotADirectoryError is public too, imported by name; it is not listed here
#: because a star import would then replace the built-in NotADirectoryError
#: in the importing module, and its ``except NotADirectoryError`` would no
#: longer catch the built-in that os, pathlib and open raise.
__all__ = [
    "Category",
    "CleanOutcome",
    "ContainsNonJunkError",
    "DataError",
    "FileKind",
    "ForkCheck",
    "IncompleteCleanError",
    "IncompleteRemovalError",
    "JunkCleanerError",
    "JunkCleanerIOError",
    "NameVerdict",
    "NonJunkReason",
    "NotAFileError",
    "PathNotFoundError",
    "Platform",
    "RemoveOutcome",
    "Rule",
    "RuleKind",
    "Verdict",
    "__version__",
    "check_clean",
    "check_removable",
    "classify",
    "classify_directory_name",
    "classify_name",
    "clean_dir",
    "directories",
    "directory_patterns",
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
