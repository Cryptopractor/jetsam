# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The exceptions of the package.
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

"""The exceptions of junk-cleaner.

Every exception derives from :class:`JunkCleanerError`.
"""

from __future__ import annotations


class JunkCleanerError(Exception):
    """Base exception for junk-cleaner."""


class DataError(JunkCleanerError):
    """The canonical data shipped with the package is invalid.

    This can only happen if the package was built from data that fails the
    schema; the message names the file and the entry.
    """
