#!/usr/bin/env python3
# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# Helper script: assembles the canonical data file data/extensions.toml from
# the research notes in .agent/notes/extension-research, applying the
# reviewed overrides recorded below, so that the data can be regenerated and
# audited rather than edited by hand.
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
#
# Behaviour summary
#
#   1. Reads research-A.toml, research-B.toml and research-C.toml (in that
#      order, which is the order of the canonical list in the brief), with
#      the comment lines "# evidence:" and "# confidence:" of each entry.
#   2. Checks that the entries are exactly the 150 extensions of the
#      canonical list, each once.
#   3. Applies OVERRIDES: decisions taken in review where the research
#      departed from the project's safety policy or where a note must point
#      to the rule that really matches the files.
#   4. Renders data/extensions.toml (schema version 2; version 1.1.0 of this
#      script moved from schema 1, which jetsam 0.1.0 read) and writes it atomically (a temporary
#      file in the same folder, then a rename). If the file already holds
#      exactly this content, nothing is changed; if it holds something else,
#      the old file is first moved to .trash/extensions.toml.<timestamp>.
#
# Exit status: 0 done (or nothing to do), 1 usage error, 2 failure.

"""Assemble data/extensions.toml from the reviewed extension research."""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path

VERSION = "1.1.0"

LICENCE = """\
Copyright (C) 2026 Xanagobe Development Operations
Licence GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law."""

USAGE = """\
Usage: assemble-extensions.py [--dry-run]

Assemble data/extensions.toml from .agent/notes/extension-research.

Options:
  --dry-run      Report what would change, and change nothing.
  -h, --help     Show this help, the version and the licence, and exit.
  -v, --version  Show the version and the licence, and exit."""

# The canonical list of BRIEF.md section 4.3, in its order.
CANONICAL = """
tmp temp bak log old sav chk gid fts wbk lic cnt diz new out query syd umb lhx
nav prv sdi sik spc bk bmk cam cb cln da1 da2 edb err fix fic fnd ftg ms part
crdownload cvr download mxdl thumbdata egt csi etl csd tt2 laccdb regtrans-ms
ewc2 thumbdata5 lck blf adadownload dtapart sfk h64 lock rra tec imgcache
steamstart bc mmsyscache partial chkn hex pnf waf tmt reapeaks rec idlk swo dap
pft little glh bu pkf installstate fsf dmp db-wal msj db-shm tv5 box exd
rsc_tmp onecache objectcache swn cfa temporaryitems nov id3tag indexarrays bdm
dca rld wfm cah aso dia heu tof meb bridgecachet thumbdata3 rsx snapdoc hrd
prmdc rdn phc clp fuse_hidden hax ytf bsd cache-3 tic indexpositions cdc
thumbdata4 init peb lai bmc adm dtf bdi buf inprogress bmb wov xp m_p mbc crc
csstore md0 wcc bridgecache mex ci qbt
""".split()

# Decisions taken in review. Each maps an extension to the fields replaced,
# with the reason recorded in the output as a "# review:" comment.
OVERRIDES: dict[str, dict[str, object]] = {
    "tmp": {
        "safe": True,
        "note": (
            "Generic temporary file written by many programs; delete it only when no program "
            "that may still use it is running (Word can recover a lost document from a "
            "leftover .tmp file)."
        ),
        "review": "safe = true by the project's policy, which names temporary files as safe; "
        "the research proposed false because of Word's recovery use, now stated in the note.",
    },
    "temp": {
        "safe": True,
        "note": (
            "Generic temporary file; delete it only when no program that may still use it is "
            "running (Acrobat keeps autosave recovery data in .temp files while it runs)."
        ),
        "review": "safe = true by the project's policy, which names temporary files as safe; "
        "the research proposed false because of Acrobat's autosave use, now stated in the note.",
    },
    "rsc_tmp": {
        "safe": False,
        "note": (
            "Temporary file of unidentified programs; with no known creator its safety cannot "
            "be established, and malware is reported to use the name."
        ),
        "review": "safe = false: the research marked it safe with low confidence and an unknown "
        "creator, which the policy treats as doubt.",
    },
    "fuse_hidden": {
        "safe": False,
        "note": (
            "FUSE stand-in (.fuse_hidden<hex>) for a file deleted while still open; deleting "
            "it can break the program that holds it. Real files match the pattern .fuse_hidden*."
        ),
        "review": "safe = false, consistent with the pattern .fuse_hidden* and with .nfs*: a "
        "live stand-in and a leftover cannot be told apart by name.",
    },
    "thumbdata": {
        "note": (
            "Android Gallery thumbnail cache, rebuilt automatically; real files are dotfiles "
            "such as .thumbdata3--1967290299, matched by the pattern .thumbdata*."
        ),
        "review": "note points to the pattern that matches the real files.",
    },
    "thumbdata3": {
        "note": (
            "Android media thumbnail cache in DCIM/.thumbnails, rebuilt automatically; real "
            "files are named .thumbdata3--<hash> and match the pattern .thumbdata*."
        ),
        "review": "note points to the pattern that matches the real files.",
    },
    "thumbdata4": {
        "note": (
            "Android media thumbnail cache in DCIM/.thumbnails, rebuilt automatically; real "
            "files are named .thumbdata4--<hash> and match the pattern .thumbdata*."
        ),
        "review": "note points to the pattern that matches the real files.",
    },
    "thumbdata5": {
        "note": (
            "Android gallery thumbnail database in DCIM/.thumbnails, rebuilt automatically; "
            "real files are named .thumbdata5--<hash> and match the pattern .thumbdata*."
        ),
        "review": "note points to the pattern that matches the real files.",
    },
    "imgcache": {
        "note": (
            "Android Gallery (BlobCache) image cache, regenerated automatically; real files are "
            "imgcache.0, imgcache.1 and imgcache.idx, matched by the pattern imgcache.*."
        ),
        "review": "note points to the pattern that matches the real files.",
    },
    "bridgecachet": {
        "note": (
            "Adobe Bridge exported thumbnail cache, regenerated when Bridge next browses the "
            "folder; the real file is named exactly .BridgeCacheT (see the file-name rules)."
        ),
        "review": "note points to the exact-name rule that matches the real file.",
    },
    "bridgecache": {
        "note": (
            "Adobe Bridge exported folder cache that can hold labels and ratings stored "
            "nowhere else; the real file is named exactly .BridgeCache (see the file-name rules)."
        ),
        "review": "note points to the exact-name rule that matches the real file.",
    },
}

HEADER = """\
# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# Canonical data: junk file extensions, shared by the Rust crate jetsam and
# the Python package junk-cleaner.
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
#
# SCHEMA (version 2)
#
#   [meta]     schema = 2, kind = "extensions"
#   [[entry]]  ext       the extension without its dot: 1 to 32 characters
#                        from a-z, 0-9, "-" and "_", starting with a letter
#                        or digit; matched case-insensitively (ASCII) with
#                        the text after the last dot of a file name
#              category  temp | backup | cache | lock | crash | os-metadata |
#                        download | build-artifact (the meaning that put the
#                        extension on the list)
#              safe      true or false; required, there is no default
#              note      one line; required when safe = false
#
# WHAT "safe" MEANS
#
#   safe = true only if deleting a file of this kind, at a time when the
#   program that created it is not running, can neither destroy data that
#   exists nowhere else nor stop any program from working, and no widely
#   used program gives the same extension to files that would fail that
#   test. Detection is by name alone, so the worst common meaning of an
#   extension decides. Unsafe extensions stay listed, with the reason in the
#   note, so that a classification can explain itself.
#
# PROVENANCE
#
#   The 150 extensions are the canonical list of the project brief, which
#   matches the "Temporary files" category of file-extensions.org. Every
#   extension was researched for its junk meaning and for every other common
#   meaning; the evidence and the confidence of each finding are recorded in
#   the comments below, and the full research, with the decisions taken in
#   review, is kept in .agent/notes/extension-research of the repository.
#   An extension whose real files carry a different name (a dotfile prefix
#   or an exact name) is also covered by a rule in data/filenames.toml, as
#   its note says.
#
# CONTRIBUTING
#
#   Add or change an entry, then run scripts/sync-data to copy the data into
#   the Python package and validate it with both implementations. The build
#   of the Rust crate fails on any schema error, naming the entry.

[meta]
schema = 2
kind = "extensions"
"""


def fail(message: str, status: int = 2) -> None:
    """Print an error and exit with the given status."""
    print(f"assemble-extensions.py: error: {message}", file=sys.stderr)
    sys.exit(status)


def read_research(path: Path) -> list[dict[str, object]]:
    """Read one research file, attaching the evidence and confidence comments."""
    text = path.read_text(encoding="utf-8")
    entries = tomllib.loads(text)["entry"]
    # Each [[entry]] block is followed by its comment lines, in order.
    blocks = text.split("[[entry]]")[1:]
    if len(blocks) != len(entries):
        fail(f"{path}: cannot align comments with entries")
    for entry, block in zip(entries, blocks, strict=True):
        for key in ("evidence", "confidence"):
            found = re.search(rf"^# {key}:\s*(.*)$", block, re.MULTILINE)
            entry[key] = found.group(1).strip() if found else ""
    return entries


def toml_string(value: str) -> str:
    """Quote an ASCII string as a TOML basic string (JSON escaping is compatible)."""
    return json.dumps(value, ensure_ascii=True)


def render(entries: list[dict[str, object]]) -> str:
    """Render the data file from the reviewed entries."""
    lines = [HEADER]
    for entry in entries:
        lines.append("[[entry]]")
        lines.append(f"ext = {toml_string(str(entry['ext']))}")
        lines.append(f"category = {toml_string(str(entry['category']))}")
        lines.append(f"safe = {'true' if entry['safe'] else 'false'}")
        lines.append(f"note = {toml_string(str(entry['note']))}")
        if entry.get("review"):
            lines.append(f"# review: {entry['review']}")
        lines.append(f"# confidence: {entry['confidence'] or 'unrecorded'}")
        if entry.get("evidence"):
            lines.append(f"# evidence: {entry['evidence']}")
        lines.append("")
    return "\n".join(lines)


def main(arguments: list[str]) -> int:
    """Assemble the data file; see the behaviour summary at the top."""
    dry_run = False
    for argument in arguments:
        if argument in ("-h", "--help"):
            print(f"{USAGE}\n\nassemble-extensions.py {VERSION}\n{LICENCE}")
            return 0
        if argument in ("-v", "--version"):
            print(f"assemble-extensions.py {VERSION}\n{LICENCE}")
            return 0
        if argument == "--dry-run":
            dry_run = True
        else:
            print(f"assemble-extensions.py: unknown argument {argument!r}\n\n{USAGE}",
                  file=sys.stderr)
            return 1

    # The project root is two levels above this script (.agent/scripts).
    root = Path(__file__).resolve().parent.parent.parent
    notes = root / ".agent" / "notes" / "extension-research"
    entries: list[dict[str, object]] = []
    for group in "ABC":
        entries.extend(read_research(notes / f"research-{group}.toml"))

    # The research must cover the canonical list exactly, in order.
    found = [str(entry["ext"]) for entry in entries]
    if found != CANONICAL:
        missing = sorted(set(CANONICAL) - set(found))
        extra = sorted(set(found) - set(CANONICAL))
        fail(f"research does not match the canonical list (missing {missing}, extra {extra})")

    # Apply the reviewed overrides; every override must name a real entry.
    unknown = sorted(set(OVERRIDES) - set(CANONICAL))
    if unknown:
        fail(f"overrides name unknown extensions: {unknown}")
    for entry in entries:
        entry.update(OVERRIDES.get(str(entry["ext"]), {}))

    output = render(entries)
    target = root / "data" / "extensions.toml"
    if target.exists() and target.read_text(encoding="utf-8") == output:
        print("data/extensions.toml is already up to date; nothing changed")
        return 0
    if dry_run:
        print("would write data/extensions.toml"
              + (" (keeping the old file in .trash)" if target.exists() else ""))
        return 0

    # Keep any differing previous version in the project's .trash folder.
    if target.exists():
        stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
        trash = root / ".trash"
        trash.mkdir(exist_ok=True)
        target.rename(trash / f"extensions.toml.{stamp}")
    # Write atomically: a temporary file in the same folder, then a rename.
    handle, temporary = tempfile.mkstemp(prefix=".extensions.", suffix=".toml",
                                         dir=target.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(output)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    safe = sum(1 for entry in entries if entry["safe"])
    print(f"wrote data/extensions.toml: {len(entries)} extensions, {safe} safe, "
          f"{len(entries) - safe} not safe")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
