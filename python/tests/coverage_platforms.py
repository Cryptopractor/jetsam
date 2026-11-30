# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# A plugin of coverage.py that measures the code of each platform on that
# platform: the markers "# pragma: <platform> only" and "# pragma: not
# <platform>" decide where a line is measured.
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

"""Measure the code of each platform on that platform, and nowhere else.

The package holds code that only one kind of platform can run: the ctypes
binding of the Windows backend, the descriptor backend of POSIX systems,
the ``F_GETPATH`` call and the access control lists of macOS. Coverage is
complete on every platform the pipeline tests (Linux, macOS and Windows),
each measuring the lines it can run; a line says where it runs with one of
two markers, which this plugin turns into exclusions on the other platforms:

``# pragma: <platform> only``
    The line (with the block it opens) runs on ``<platform>`` alone, and is
    left out of the report on every other platform. On ``<platform>`` itself
    it is measured, and a branch it opens may be one-sided: an
    ``if sys.platform == "win32":`` never skips its block on Windows.

``# pragma: not <platform>``
    The line (with its block) runs everywhere but on ``<platform>``, where
    it is left out of the report.

The platforms are named ``windows``, ``macos`` and ``linux`` (any other
platform by its ``sys.platform``). A configurer plugin is the form that
reaches every ``Coverage`` object pytest-cov makes: the one that measures
and the one that combines and reports (exclusions added to the running
object alone would never reach the report). pytest's ``pythonpath`` setting
puts this folder on the import path before coverage loads its plugins.
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Final

from coverage import CoveragePlugin

if TYPE_CHECKING:
    # Types for the checker alone: at run time the plugin needs only its
    # base class.
    from coverage.plugin_support import Plugins
    from coverage.types import TConfigurable, TPluginConfig

#: The names the markers use for the platforms of ``sys.platform``.
NAMES: Final = {"win32": "windows", "darwin": "macos", "linux": "linux"}

#: Every platform a marker may name; a marker naming any other is an error
#: of the source, which :func:`markers` cannot catch, so the tests check it.
PLATFORMS: Final = frozenset(NAMES.values())


def platform_name(platform: str = sys.platform) -> str:
    """The name the markers use for ``platform`` (a value of ``sys.platform``)."""
    return NAMES.get(platform, platform)


def markers(platform: str = sys.platform) -> tuple[list[str], list[str]]:
    """The exclusion and partial-branch patterns of ``platform``.

    Returns the regular expressions of the lines to leave out of the report
    on ``platform`` (those marked as running only elsewhere, or as not
    running here), and of the lines whose branches may be one-sided here
    (those marked as running only here).
    """
    here = platform_name(platform)
    # "\b" ends each name, so that a platform whose name begins another's
    # never matches it; the negative look-ahead keeps this platform's own
    # "only" lines in the report.
    exclude = [rf"# pragma: (?!{here} only\b)[a-z]+ only\b", rf"# pragma: not {here}\b"]
    partial = [rf"# pragma: {here} only\b"]
    return exclude, partial


class PlatformMarkers(CoveragePlugin):
    """The configurer: adds the patterns of this platform to coverage's own."""

    def configure(self, config: TConfigurable) -> None:
        """Append this platform's patterns to the exclusions and partial branches."""
        exclude, partial = markers()
        for option, patterns in (
            ("report:exclude_lines", exclude),
            ("report:partial_branches", partial),
        ):
            current = config.get_option(option)
            # Both options are lists of patterns; anything else means that
            # coverage has changed beneath the plugin, which must not pass
            # unnoticed (the report would silently measure too much).
            if not isinstance(current, list):
                raise TypeError(f"coverage option {option} is not a list: {current!r}")
            config.set_option(option, [*current, *patterns])


def coverage_init(reg: Plugins, options: TPluginConfig) -> None:
    """Register the plugin, as coverage.py asks of a plugin module."""
    del options  # The plugin takes no options.
    reg.add_configurer(PlatformMarkers())
