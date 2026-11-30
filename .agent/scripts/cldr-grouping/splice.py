# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# splice.py: puts the entries that emit.js renders into src/cli.rs, in place
# of its marker line (see generate.js for the whole workflow).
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

"""Replaces the marker line of src/cli.rs with the generated table entries.

Usage: python3 -I splice.py CLI_RS ENTRIES
"""

import sys

cli_path, entries_path = sys.argv[1], sys.argv[2]
marker = "        // @@TABLE@@\n"
with open(cli_path, encoding="utf-8") as handle:
    text = handle.read()
with open(entries_path, encoding="utf-8") as handle:
    entries = handle.read()
if text.count(marker) != 1:
    sys.exit(f"expected exactly one marker, found {text.count(marker)}")
if not entries.endswith("\n"):
    entries += "\n"
with open(cli_path, "w", encoding="utf-8") as handle:
    handle.write(text.replace(marker, entries))
print(f"spliced {entries.count(chr(10))} lines")
