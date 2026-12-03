# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Fixtures of every test of the package: the machine's own list of the files
# that Windows renames or deletes at its next start, which every test sees
# empty unless it is marked to read it.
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

"""Fixtures of every test: the machine's list of reboot operations, pinned empty by default.

The public functions read Windows' list of the operations pending at the
next restart (``PendingFileRenameOperations`` and
``PendingFileRenameOperations2``) once per call, through
:func:`junk_cleaner._remove_empty._system_reboot_list`. What that list
holds is the machine's state, which its own services change while the
tests run: a list that names a folder above a test's tree holds the whole
tree, and one that cannot be read reckons every age from the newest of a
file's times and suspends the unsafe option. A test whose outcome
depended on it would pass or fail with the machine. Every test therefore
sees the list empty (both values absent, the normal case: ages reckoned
from the modification time, the unsafe option in force), and a test that
means another list injects it (``reboot=``, or ``_prepare`` with the
strings it means).

A test marked ``system_reboot_list`` reads the machine's own list instead:
the few that prove the reading against the live registry, and assert only
what holds on any machine (a list of strings or None, and what follows from
whichever it is), never what the list holds.
"""

from __future__ import annotations

import pytest

from junk_cleaner import _remove_empty

#: The marker of a test that reads the machine's own list of reboot operations
#: (registered, with its meaning, in ``pyproject.toml``; markers are strict).
SYSTEM_REBOOT_LIST = "system_reboot_list"


def empty_reboot_list() -> list[str] | None:
    """The machine's list of reboot operations as every unmarked test sees it: empty.

    Both values absent, as on most machines: nothing is listed, ages are
    reckoned from the modification time, and the unsafe option is in force.
    """
    return []


@pytest.fixture(autouse=True)
def pinned_reboot_list(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the machine's list of reboot operations empty, unless the test is marked to read it.

    Through the one function that reads it for the public calls
    (:func:`~junk_cleaner._remove_empty._system_reboot_list`, which
    :func:`~junk_cleaner._remove_empty._pending_here` and the default of
    every walk call by name), for the test alone: monkeypatch restores it
    afterwards. A test that patches it itself does so after this fixture,
    and its own list holds.
    """
    if request.node.get_closest_marker(SYSTEM_REBOOT_LIST) is None:
        monkeypatch.setattr(_remove_empty, "_system_reboot_list", empty_reboot_list)
