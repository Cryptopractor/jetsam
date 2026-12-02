#!/usr/bin/env python3
# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# Helper script: assembles the canonical data file data/extensions.toml from
# the research notes and the review decisions kept in
# .agent/notes/extension-research, and refuses to replace the file while it
# holds anything, changed by hand, that the notes do not hold.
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
# -----------------------------------------------------------------------------
# Behaviour summary
#
#   Two ways lead to data/extensions.toml, and both must keep working without
#   either undoing the other:
#
#     - the README tells contributors to change the file by hand and then run
#       scripts/sync-data;
#     - this script assembles the whole file from the research notes, so that
#       every entry can be traced to its research and to the decisions taken
#       in review.
#
#   Version 1 of this script rebuilt the file from the research alone and
#   silently replaced whatever had been changed by hand (finding C32 of the
#   hostile review of 30th November 2026). Version 2 cannot lose such work:
#
#   0. Before anything is read, the options are checked, the script refuses
#      to run as root, and Python must be 3.11 or later (for tomllib).
#   1. Inputs, all in .agent/notes/extension-research:
#        header.toml      the head of the data file, verbatim: the licence,
#                         the schema, the policy and the [meta] table;
#        research-A.toml  the research of the 150 extensions of the brief,
#        research-B.toml  in the order of its canonical list (A, B and C
#        research-C.toml  together must be exactly that list);
#        research-D.toml  (and any later letter) extensions added since, each
#                         file with a "heading" printed above its entries;
#        decisions.toml   the decisions taken in review, applied in order:
#                         each replaces fields of one researched entry, and
#                         the last one for an extension gives its "# review:"
#                         line;
#        overridable.toml (since version 2.1.0, for data schema 5) whether
#                         the unsafe option may delete the files of each
#                         extension that is unsafe once the decisions are
#                         applied: exactly one [[rule]] for each such
#                         extension and none for a safe one, so that none is
#                         left undecided by default; its review, when it has
#                         one, is the entry's "# overridable:" line; it may
#                         also give an extension that is not overridable
#                         the ages after which its files are junk
#                         (junk-after-hours, overridable-after-hours);
#        assembled.sha512 the SHA-512 of every block of the data file as this
#                         script last wrote or confirmed it (maintained by the
#                         script; never edited by hand).
#      Every input is validated strictly; an unknown key, a duplicate
#      extension or a decision about an extension that was never researched
#      stops the run.
#   2. The data file is rendered from the inputs. It is made of blocks: the
#      header, one block per entry, and one per heading.
#   3. The current data file is compared with the rendering, block by block,
#      and with the record of the last assembly:
#        - a block equal in both needs nothing;
#        - a block that differs, but is still exactly as last assembled, was
#          changed in the research: the new rendering may replace it;
#        - any other difference (an entry added, changed, removed or moved by
#          hand, or a block that cannot be traced) was made in the data file
#          and is not in the notes: the run is refused, every such difference
#          is listed with a diff, and nothing is changed.
#      Without a record of the last assembly, every difference is refused.
#   4. Otherwise the new file is written atomically: a temporary file in the
#      same folder, written, flushed and synchronised, then renamed over the
#      old one, so the file is never missing. The old file is first linked
#      (or copied) into the .trash folder of the project as
#      extensions.toml.<YYYYMMDDTHHMMSS>; nothing in .trash is overwritten.
#      The record of the assembly is then replaced the same way.
#
#   To change an entry, change the data file by hand as the README says, and
#   carry the change into the notes: a new [[decision]] in decisions.toml, a
#   new entry in a research file, a [[rule]] in overridable.toml, or a change
#   to header.toml. Then
#   "assemble-extensions.py --check" must report that the data is exactly
#   what the notes produce.
#
#   With --check nothing is changed: the run fails with status 3 unless the
#   data file is exactly what the notes produce. With --dry-run nothing is
#   changed either: the run reports what it would do. With --output FILE the
#   rendering is written to FILE (which must not exist), for comparison with
#   diff or cmp, and nothing else is changed.
#
#   Information goes to standard output and warnings and errors to standard
#   error, each line stamped in ISO 8601 and naming the script; every line
#   also goes to a verbose log, .agent/logs/assemble-extensions.<YYYYMMDD
#   THHMMSS>.log (git ignores .agent/logs).
#
# Exit status:
#   0  done, or nothing to do; with --check, the data is current
#   1  usage error
#   2  failure: an input is invalid, or a file could not be read or written
#   3  the data file and the notes disagree: with --check, any difference;
#      otherwise, a change made by hand that the notes do not hold (the run
#      was refused). Nothing was changed.
# -----------------------------------------------------------------------------

"""Assemble data/extensions.toml from the reviewed extension research.

The research notes, the review decisions and the head of the data file are
kept in ``.agent/notes/extension-research``. This script renders the data
file from them and replaces it only when every difference can be traced to
a change of the notes; a change made to the data file by hand that the notes
do not hold stops the run. See the behaviour summary above.
"""

from __future__ import annotations

import datetime
import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, NoReturn

# The name under which the script reports, and its version.
SCRIPT = "assemble-extensions.py"
VERSION = "2.2.0"

# The text of --version: the version, the licence and the disclaimer.
LICENCE = """\
Copyright (C) 2026 Xanagobe Development Operations
Licence GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law."""

# The text of --help, followed there by the version and the licence.
USAGE = f"""\
Usage: {SCRIPT} [--check | --dry-run | --output FILE]

Assemble data/extensions.toml from the research notes and the review
decisions in .agent/notes/extension-research. A change made to the data file
by hand that the notes do not hold is never overwritten: the run is refused,
listing it, until the change is carried into the notes.

Options:
  --check        Change nothing; fail with status 3 unless the data file is
                 exactly what the notes produce.
  -n, --dry-run  Change nothing; report what would be done.
  --output FILE  Write the assembled file to FILE, which must not exist, and
                 change nothing else.
  -h, --help     Show this help, the version and the licence, and exit.
  -v, --version  Show the version and the licence, and exit.

Exit status: 0 done, 1 usage error, 2 failure, 3 the data file and the notes
disagree (nothing was changed)."""

# The canonical list of BRIEF.md section 4.3, in its order: research files A,
# B and C together must hold exactly these extensions, in this order. (It is
# kept as the brief prints it, rather than as a 150-item list literal.)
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
""".split()  # noqa: SIM905

# The research files of the brief's list; any later letter holds additions.
BRIEF_FILES = ("research-A.toml", "research-B.toml", "research-C.toml")

# The categories of the data schema (see header.toml).
CATEGORIES = frozenset(
    ("temp", "backup", "cache", "lock", "crash", "os-metadata", "download", "build-artifact")
)

# An extension as the data schema allows it: 1 to 32 characters from a-z,
# 0-9, "-" and "_", starting with a letter or a digit.
EXTENSION = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

# The keys of a researched entry (all required), and of a decision (ext and
# review required, the others optional: each replaces the researched field).
RESEARCH_KEYS = frozenset(("ext", "category", "safe", "note"))
DECISION_FIELDS = ("category", "safe", "note", "evidence", "confidence")
DECISION_KEYS = frozenset(("ext", "review", *DECISION_FIELDS))
# The keys of a [[rule]] of overridable.toml: ext and overridable required,
# review optional (but required when overridable is true), and the ages of
# data schema 5 optional (only when overridable is false).
AGE_KEYS = ("junk-after-hours", "overridable-after-hours")
OVERRIDABLE_KEYS = frozenset(("ext", "overridable", "review", *AGE_KEYS))

# A heading line is "# --- <text> " padded with "-" to this many columns.
HEADING_WIDTH = 80
# The longest heading text that still leaves "# --- ", a space and three
# dashes on the line.
HEADING_MAX = HEADING_WIDTH - len("# --- ") - 4

# A line that starts a block of the data file: an entry or a heading. Every
# other line belongs to the block above it (the first block is the header).
BLOCK_START = re.compile(r"\[\[entry\]\]|# --- ")

# A line of assembled.sha512: a SHA-512 in lower-case hexadecimal, two
# spaces and the name of the block.
RECORD_LINE = re.compile(r"([0-9a-f]{128})  (\S.*)")

# Exit statuses (see the behaviour summary).
EXIT_DONE = 0
EXIT_USAGE = 1
EXIT_FAILURE = 2
EXIT_DISAGREE = 3


class AssemblyError(Exception):
    """A failure that stops the run with status 2, with its message."""


# --- Messages and the log -----------------------------------------------------


def now_iso() -> str:
    """Return the local time in extended ISO 8601, to the second."""
    return datetime.datetime.now().isoformat(timespec="seconds")


class Log:
    """The messages of the run: the terminal and a verbose log file.

    Information goes to standard output, warnings and errors to standard
    error; every line is stamped in ISO 8601, names the script, and is also
    appended to the log file once it is open.
    """

    def __init__(self) -> None:
        """Start with no log file: messages go to the terminal only."""
        # The open log file, or None until open() succeeds.
        self.stream: IO[str] | None = None
        # The path of the log file, for the closing message.
        self.path: Path | None = None

    def open(self, root: Path, stamp: str) -> None:
        """Open .agent/logs/assemble-extensions.<stamp>.log for appending.

        Appending, never truncating, keeps the log of another run that began
        in the same second.
        """
        folder = root / ".agent" / "logs"
        folder.mkdir(parents=True, exist_ok=True)
        self.path = folder / f"assemble-extensions.{stamp}.log"
        self.stream = self.path.open("a", encoding="utf-8")

    def close(self) -> None:
        """Close the log file, if it is open."""
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def _emit(self, terminal: IO[str], message: str) -> None:
        """Write each line of message, stamped and named, to terminal and log."""
        stamp = now_iso()
        for line in message.splitlines() or [""]:
            text = f"{stamp} {SCRIPT}: {line}"
            print(text, file=terminal, flush=True)
            if self.stream is not None:
                self.stream.write(text + "\n")
                self.stream.flush()

    def info(self, message: str) -> None:
        """Report information or progress (standard output)."""
        self._emit(sys.stdout, message)

    def warn(self, message: str) -> None:
        """Report a warning (standard error)."""
        self._emit(sys.stderr, f"warning: {message}")

    def error(self, message: str) -> None:
        """Report an error (standard error)."""
        self._emit(sys.stderr, f"error: {message}")


def usage_error(message: str) -> NoReturn:
    """Report a mistake in the options and exit with status 1."""
    print(f"{SCRIPT}: {message}", file=sys.stderr)
    print(f"Try '{SCRIPT} --help' for more information.", file=sys.stderr)
    sys.exit(EXIT_USAGE)


# --- Reading files exactly -------------------------------------------------


def read_text(path: Path) -> str:
    r"""Read a UTF-8 file exactly, without translating line endings.

    Path.read_text would turn "\r\n" into "\n", which would hide a change
    from the byte-for-byte comparisons this script relies on.
    """
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise AssemblyError(f"{path}: not UTF-8 ({error})") from error
    except OSError as error:
        raise AssemblyError(f"cannot read {path}: {error.strerror or error}") from error


def parse_toml(path: Path, text: str) -> dict[str, object]:
    """Parse TOML text read from path, reporting a syntax error as an AssemblyError."""
    # tomllib is imported here, after main() has checked the Python version.
    import tomllib  # noqa: PLC0415

    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise AssemblyError(f"{path}: {error}") from error


def split_lines(text: str) -> list[str]:
    r"""Split text after each "\n" only, keeping the line endings.

    str.splitlines also splits at "\r", form feeds and Unicode separators,
    which would not give back the same text when joined.
    """
    return [line for line in re.split(r"(?<=\n)", text) if line]


# --- The inputs ----------------------------------------------------------------


@dataclass
class Entry:
    """One extension: its researched fields, as changed by the decisions."""

    ext: str
    category: str
    safe: bool
    note: str
    evidence: str
    confidence: str
    # The review line of the last decision about this entry, if any.
    review: str = ""
    # Whether the unsafe option may delete its files (overridable.toml):
    # None until a rule decides it, which every unsafe entry must have.
    overridable: bool | None = None
    # Why it is or is not overridable, if the rule says.
    overridable_review: str = ""
    # The ages in hours after which its files are junk without, and with,
    # the unsafe option (data schema 5), if the rule gives them.
    junk_after_hours: int | None = None
    overridable_after_hours: int | None = None
    # Where the entry was researched, for messages.
    source: str = ""


@dataclass
class Group:
    """The entries of one research file, with the heading printed above them."""

    name: str
    heading: str
    entries: list[Entry] = field(default_factory=list)


def single_line(value: object) -> bool:
    """Return whether value is a non-empty string of one line."""
    return (
        isinstance(value, str) and bool(value.strip()) and "\n" not in value and "\r" not in value
    )


def read_header(notes: Path) -> str:
    """Read header.toml: the head of the data file, verbatim.

    It must be TOML holding exactly the table [meta] with an integer schema
    and kind = "extensions", and end with a line break.
    """
    path = notes / "header.toml"
    text = read_text(path)
    data = parse_toml(path, text)
    meta = data.get("meta")
    if set(data) != {"meta"} or not isinstance(meta, dict):
        raise AssemblyError(f"{path}: must hold the table [meta] and nothing else")
    if set(meta) != {"schema", "kind"} or meta.get("kind") != "extensions":
        raise AssemblyError(f'{path}: [meta] must hold exactly schema and kind = "extensions"')
    if not isinstance(meta.get("schema"), int) or isinstance(meta.get("schema"), bool):
        raise AssemblyError(f"{path}: [meta] schema must be an integer")
    if not text.endswith("\n"):
        raise AssemblyError(f"{path}: must end with a line break")
    return text


def read_research(path: Path) -> Group:
    """Read one research file: its heading, and its entries with their comments.

    The comment lines "# evidence:" and "# confidence:" that follow each
    [[entry]] table belong to it; other comments (the meanings found) are
    kept in the notes only.
    """
    text = read_text(path)
    data = parse_toml(path, text)
    unknown = sorted(set(data) - {"entry", "heading"})
    if unknown:
        raise AssemblyError(f"{path}: unknown top-level keys {unknown}")
    heading = data.get("heading", "")
    if heading and (not single_line(heading) or len(str(heading)) > HEADING_MAX):
        raise AssemblyError(f"{path}: heading must be one line of at most {HEADING_MAX} characters")
    entries = data.get("entry")
    if not isinstance(entries, list) or not entries:
        raise AssemblyError(f"{path}: holds no [[entry]] tables")

    # Each [[entry]] line starts the block of text that holds its comments.
    blocks = re.split(r"^\[\[entry\]\][^\n]*\n", text, flags=re.MULTILINE)[1:]
    if len(blocks) != len(entries):
        raise AssemblyError(f"{path}: cannot align the comments with the entries")

    group = Group(name=path.name, heading=str(heading))
    for number, (raw, block) in enumerate(zip(entries, blocks, strict=True), start=1):
        where = f"{path.name}, entry {number}"
        if not isinstance(raw, dict) or set(raw) != RESEARCH_KEYS:
            raise AssemblyError(f"{where}: must hold exactly the keys {sorted(RESEARCH_KEYS)}")
        ext, category, safe, note = raw["ext"], raw["category"], raw["safe"], raw["note"]
        if not isinstance(ext, str) or not EXTENSION.fullmatch(ext):
            raise AssemblyError(f"{where}: invalid extension {ext!r}")
        if category not in CATEGORIES:
            raise AssemblyError(f"{where} ({ext}): unknown category {category!r}")
        if not isinstance(safe, bool):
            raise AssemblyError(f"{where} ({ext}): safe must be true or false")
        if not single_line(note):
            raise AssemblyError(f"{where} ({ext}): note must be one line")
        comments = {}
        for key in ("evidence", "confidence"):
            found = re.search(rf"^# {key}:[ \t]*(.*)$", block, re.MULTILINE)
            comments[key] = found.group(1).strip() if found else ""
        group.entries.append(
            Entry(
                ext=ext,
                category=str(category),
                safe=safe,
                note=str(note),
                evidence=comments["evidence"],
                confidence=comments["confidence"],
                source=path.name,
            )
        )
    return group


def read_groups(notes: Path) -> list[Group]:
    """Read every research file, in the order of their letters, and check them.

    Files A, B and C must hold exactly the canonical list of the brief, in
    order; any later file holds additions, none of them on that list; no
    extension may appear twice.
    """
    paths = sorted(notes.glob("research-*.toml"))
    for path in paths:
        if not re.fullmatch(r"research-[A-Z]\.toml", path.name):
            raise AssemblyError(f"{path}: research files are named research-<capital letter>.toml")
    names = [path.name for path in paths]
    if tuple(names[: len(BRIEF_FILES)]) != BRIEF_FILES:
        raise AssemblyError(
            f"{notes}: research-A.toml, research-B.toml and research-C.toml are required"
        )
    groups = [read_research(path) for path in paths]

    brief = [entry.ext for group in groups[: len(BRIEF_FILES)] for entry in group.entries]
    if brief != CANONICAL:
        missing = sorted(set(CANONICAL) - set(brief))
        extra = sorted(set(brief) - set(CANONICAL))
        raise AssemblyError(
            "research-A/B/C.toml do not hold the canonical list of the brief in order "
            f"(missing {missing}, extra {extra})"
        )
    seen: dict[str, str] = {}
    for group in groups:
        for entry in group.entries:
            if entry.ext in seen:
                raise AssemblyError(
                    f"{group.name}: {entry.ext} is researched in {seen[entry.ext]} already"
                )
            seen[entry.ext] = group.name
    headings = [group.heading for group in groups if group.heading]
    if len(headings) != len(set(headings)):
        raise AssemblyError("two research files have the same heading")
    for group in groups[len(BRIEF_FILES) :]:
        if not group.heading:
            raise AssemblyError(f"{group.name}: a file of additions needs a heading")
    return groups


def apply_decisions(notes: Path, groups: list[Group]) -> int:
    """Apply decisions.toml to the researched entries, in the order of the file.

    Each [[decision]] names an extension of the research (ext), says why
    (review), and replaces any of category, safe, note, evidence and
    confidence. Returns the number of decisions applied.
    """
    path = notes / "decisions.toml"
    data = parse_toml(path, read_text(path))
    unknown = sorted(set(data) - {"meta", "decision"})
    if unknown:
        raise AssemblyError(f"{path}: unknown top-level keys {unknown}")
    if data.get("meta") != {"kind": "extension-decisions", "schema": 1}:
        raise AssemblyError(f'{path}: [meta] must be kind = "extension-decisions", schema = 1')
    decisions = data.get("decision", [])
    if not isinstance(decisions, list):
        raise AssemblyError(f"{path}: decision must be an array of tables")

    entries = {entry.ext: entry for group in groups for entry in group.entries}
    for number, decision in enumerate(decisions, start=1):
        apply_decision(f"decisions.toml, decision {number}", decision, entries)
    return len(decisions)


def apply_decision(where: str, decision: object, entries: dict[str, Entry]) -> None:
    """Check one [[decision]] table and apply it to the entry it names."""
    if not isinstance(decision, dict):
        raise AssemblyError(f"{where}: must be a table")
    unknown_keys = sorted(set(decision) - DECISION_KEYS)
    if unknown_keys:
        raise AssemblyError(f"{where}: unknown keys {unknown_keys}")
    ext = decision.get("ext")
    if not isinstance(ext, str) or ext not in entries:
        raise AssemblyError(f"{where}: ext {ext!r} names no researched extension")
    if not single_line(decision.get("review")):
        raise AssemblyError(f"{where} ({ext}): review is required, on one line")
    entry = entries[ext]
    for key in DECISION_FIELDS:
        if key not in decision:
            continue
        value = decision[key]
        if key == "safe":
            # The only field that is not a line of text.
            if not isinstance(value, bool):
                raise AssemblyError(f"{where} ({ext}): safe must be true or false")
            entry.safe = value
            continue
        if not single_line(value):
            raise AssemblyError(f"{where} ({ext}): {key} must be one line")
        if key == "category" and value not in CATEGORIES:
            raise AssemblyError(f"{where} ({ext}): unknown category {value!r}")
        setattr(entry, key, str(value))
    entry.review = str(decision["review"])


def apply_overridable(notes: Path, groups: list[Group]) -> int:
    """Apply overridable.toml: whether each unsafe extension is overridable.

    Every extension that is unsafe once the decisions are applied must have
    exactly one [[rule]], and no safe one may have any: whether the unsafe
    option may delete a file is never left to a default (data schema 5).
    A rule that marks an extension overridable must say why. Returns the
    number of extensions marked overridable.
    """
    path = notes / "overridable.toml"
    data = parse_toml(path, read_text(path))
    unknown = sorted(set(data) - {"meta", "rule"})
    if unknown:
        raise AssemblyError(f"{path}: unknown top-level keys {unknown}")
    if data.get("meta") != {"kind": "extension-overridable", "schema": 1}:
        raise AssemblyError(f'{path}: [meta] must be kind = "extension-overridable", schema = 1')
    rules = data.get("rule", [])
    if not isinstance(rules, list):
        raise AssemblyError(f"{path}: rule must be an array of tables")

    entries = {entry.ext: entry for group in groups for entry in group.entries}
    decided: set[str] = set()
    for number, rule in enumerate(rules, start=1):
        where = f"overridable.toml, rule {number}"
        if not isinstance(rule, dict):
            raise AssemblyError(f"{where}: must be a table")
        unknown_keys = sorted(set(rule) - OVERRIDABLE_KEYS)
        if unknown_keys:
            raise AssemblyError(f"{where}: unknown keys {unknown_keys}")
        ext = rule.get("ext")
        if not isinstance(ext, str) or ext not in entries:
            raise AssemblyError(f"{where}: ext {ext!r} names no researched extension")
        if ext in decided:
            raise AssemblyError(f"{where} ({ext}): the extension has a rule already")
        decided.add(ext)
        entry = entries[ext]
        if entry.safe:
            raise AssemblyError(
                f"{where} ({ext}): the extension is safe, and only an unsafe one is overridable"
            )
        overridable = rule.get("overridable")
        if not isinstance(overridable, bool):
            raise AssemblyError(f"{where} ({ext}): overridable must be true or false")
        review = rule.get("review", "")
        if "review" in rule and not single_line(review):
            raise AssemblyError(f"{where} ({ext}): review must be one line")
        if overridable and not review:
            raise AssemblyError(f"{where} ({ext}): an overridable extension must say why (review)")
        ages = [rule.get(key) for key in AGE_KEYS]
        for key, hours in zip(AGE_KEYS, ages, strict=True):
            if hours is None:
                continue
            if overridable:
                raise AssemblyError(f"{where} ({ext}): {key} is for an extension not overridable")
            if not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0:
                raise AssemblyError(f"{where} ({ext}): {key} must be a positive whole number")
        if ages[0] is not None and ages[1] is not None and ages[1] >= ages[0]:
            raise AssemblyError(
                f"{where} ({ext}): overridable-after-hours must be smaller than junk-after-hours"
            )
        entry.junk_after_hours, entry.overridable_after_hours = ages
        entry.overridable = overridable
        entry.overridable_review = str(review)
    undecided = [
        entry.ext
        for group in groups
        for entry in group.entries
        if not entry.safe and entry.overridable is None
    ]
    if undecided:
        raise AssemblyError(
            f"{path}: these unsafe extensions have no [[rule]], and whether the unsafe "
            f"option may delete their files is never left to a default: {undecided}"
        )
    return sum(1 for entry in entries.values() if entry.overridable)


# --- Rendering -------------------------------------------------------------------


def toml_string(value: str) -> str:
    """Quote a string as a TOML basic string, escaping all but ASCII.

    JSON's escapes are a subset of TOML's for basic strings.
    """
    return json.dumps(value, ensure_ascii=True)


def heading_line(text: str) -> str:
    """Return the ruled comment line that heads a group of additions."""
    line = f"# --- {text} "
    return line + "-" * (HEADING_WIDTH - len(line))


def render_entry(entry: Entry) -> str:
    """Render one [[entry]] table with its review, confidence and evidence."""
    lines = [
        "[[entry]]",
        f"ext = {toml_string(entry.ext)}",
        f"category = {toml_string(entry.category)}",
        f"safe = {'true' if entry.safe else 'false'}",
    ]
    # Schema 5: every unsafe entry says whether it is overridable (decided
    # for each by apply_overridable), and no safe entry does.
    if not entry.safe:
        lines.append(f"overridable = {'true' if entry.overridable else 'false'}")
    # The ages of data schema 5, where the rule gives them.
    if entry.junk_after_hours is not None:
        lines.append(f"junk-after-hours = {entry.junk_after_hours}")
    if entry.overridable_after_hours is not None:
        lines.append(f"overridable-after-hours = {entry.overridable_after_hours}")
    lines.append(f"note = {toml_string(entry.note)}")
    if entry.review:
        lines.append(f"# review: {entry.review}")
    lines.append(f"# confidence: {entry.confidence or 'unrecorded'}")
    if entry.evidence:
        lines.append(f"# evidence: {entry.evidence}")
    if entry.overridable_review:
        lines.append(f"# overridable: {entry.overridable_review}")
    return "\n".join(lines) + "\n"


def render(header: str, groups: list[Group]) -> str:
    """Render the data file: the header, then each group under its heading.

    A blank line separates the header, each heading and each entry from what
    precedes it; the file ends with the line break of its last line.
    """
    parts = [header]
    for group in groups:
        if group.heading:
            parts.append("\n" + heading_line(group.heading) + "\n")
        parts.extend("\n" + render_entry(entry) for entry in group.entries)
    return "".join(parts)


# --- Blocks, and the record of the last assembly ---------------------------------


def block_name(lines: list[str], first_line: int, index: int) -> str:
    """Name a block of the data file by what it holds.

    The first block is the header; a heading is named by its text; an entry
    by its extension. A block that cannot be read is named by its line, so
    that it can never match a block of the rendering.
    """
    if index == 0:
        return "header"
    first = lines[0]
    if first.startswith("# --- "):
        return "heading " + first[len("# --- ") :].rstrip("\r\n").rstrip("- ")
    # tomllib is imported here, after main() has checked the Python version.
    import tomllib  # noqa: PLC0415

    try:
        entries = tomllib.loads("".join(lines)).get("entry")
    except tomllib.TOMLDecodeError:
        entries = None
    if isinstance(entries, list) and len(entries) == 1 and isinstance(entries[0], dict):
        ext = entries[0].get("ext")
        if isinstance(ext, str) and ext:
            return f"entry {ext}"
    return f"unreadable block at line {first_line}"


def split_blocks(text: str) -> list[tuple[str, str]]:
    """Partition a data file into named blocks, in order.

    A block starts at each line beginning "[[entry]]" or "# --- ", together
    with the blank lines just above it that separate it from the block
    before, and runs to the next one; everything before the first is the
    header. An entry added or removed by hand therefore changes no other
    block. The blocks joined in order give back the text exactly, so a
    change anywhere in the file is a change of some block.
    """
    chunks: list[list[str]] = [[]]
    starts = [1]
    for number, line in enumerate(split_lines(text), start=1):
        if BLOCK_START.match(line):
            # The blank lines above the new block belong to it.
            separator: list[str] = []
            while chunks[-1] and not chunks[-1][-1].strip():
                separator.insert(0, chunks[-1].pop())
            chunks.append(separator)
            starts.append(number)
        chunks[-1].append(line)
    named = []
    for index, (chunk, start) in enumerate(zip(chunks, starts, strict=True)):
        # The name is read from the block without its leading blank lines.
        body = [line for line in chunk if line.strip()] if index else chunk
        named.append((block_name(body or chunk, start, index), "".join(chunk)))
    return named


def digest(text: str) -> str:
    """Return the SHA-512 of text (UTF-8), in lower-case hexadecimal."""
    return hashlib.sha512(text.encode("utf-8")).hexdigest()


def render_record(blocks: list[tuple[str, str]]) -> str:
    """Render assembled.sha512 for the blocks of an assembled file."""
    lines = [
        "# assembled.sha512: the SHA-512 of each block of data/extensions.toml, in",
        "# order, as .agent/scripts/assemble-extensions.py last wrote or confirmed it.",
        "# The script tells changes of the research from changes made by hand with",
        "# it. Maintained by the script; do not edit by hand.",
    ]
    lines.extend(f"{digest(text)}  {name}" for name, text in blocks)
    return "\n".join(lines) + "\n"


def read_record(path: Path) -> list[tuple[str, str]] | None:
    """Read assembled.sha512 as (name, digest) pairs; None if there is none."""
    if not path.exists():
        return None
    record: list[tuple[str, str]] = []
    for number, line in enumerate(read_text(path).split("\n"), start=1):
        if not line or line.startswith("#"):
            continue
        found = RECORD_LINE.fullmatch(line)
        if not found:
            raise AssemblyError(f"{path}, line {number}: not '<SHA-512>  <block>'")
        record.append((found.group(2), found.group(1)))
    names = [name for name, _ in record]
    if len(names) != len(set(names)):
        raise AssemblyError(f"{path}: a block is recorded twice")
    return record


@dataclass
class Comparison:
    """How the data file differs from the rendering, block by block."""

    # Differences that came from the research: the data file still holds the
    # block as last assembled.
    from_research: list[str] = field(default_factory=list)
    # Differences made in the data file that the notes do not hold, each
    # with its explanation (and diff).
    by_hand: list[str] = field(default_factory=list)


def describe(name: str, current: str | None, rendered: str | None) -> str:
    """Explain one difference made by hand, with a diff of the block."""
    if rendered is None:
        head = f"{name}: in data/extensions.toml but not in the notes"
    elif current is None:
        head = f"{name}: in the notes but not in data/extensions.toml (removed by hand?)"
    else:
        head = f"{name}: changed in data/extensions.toml but not in the notes"
    diff = difflib.unified_diff(
        split_lines(current or ""),
        split_lines(rendered or ""),
        fromfile="data/extensions.toml",
        tofile="the notes",
        lineterm="",
    )
    return "\n".join([head, *(line.rstrip("\r\n") for line in diff)])


def compare(
    current: list[tuple[str, str]],
    rendered: list[tuple[str, str]],
    record: list[tuple[str, str]] | None,
) -> Comparison:
    """Compare the blocks of the data file with the rendering and the record.

    A difference is accepted as a change of the research only if the data
    file still holds the block exactly as last assembled (absent included);
    anything else was made by hand. Without a record, nothing is accepted.
    """
    result = Comparison()
    now = dict(current)
    new = dict(rendered)
    base = dict(record) if record is not None else None
    if len(now) != len(current):
        # Two blocks of one name (an extension listed twice, say) cannot be
        # matched with the rendering at all.
        listed = [name for name, _ in current]
        duplicates = sorted({name for name in listed if listed.count(name) > 1})
        result.by_hand.append(f"data/extensions.toml holds these blocks twice: {duplicates}")
        return result

    names = list(dict.fromkeys([*now, *new]))
    for name in names:
        current_text, rendered_text = now.get(name), new.get(name)
        if current_text == rendered_text:
            continue
        if base is not None:
            recorded = base.get(name)
            current_digest = digest(current_text) if current_text is not None else None
            if current_digest == recorded:
                result.from_research.append(name)
                continue
        result.by_hand.append(describe(name, current_text, rendered_text))

    # The order of the blocks: a block moved by hand is a change by hand too.
    # Only the blocks in every version are compared; the order of the data
    # file is accepted if it is that of the rendering or of the record.
    shared = [name for name in now if name in new and (base is None or name in base)]
    kept = set(shared)
    accepted = [[name for name in new if name in kept]]
    if base is not None:
        accepted.append([name for name in base if name in kept])
    if shared not in accepted:
        result.by_hand.append("the order of the blocks was changed in data/extensions.toml")
    return result


# --- Writing ------------------------------------------------------------------------


def keep_in_trash(path: Path, trash: Path, stamp: str) -> Path:
    """Keep the current version of path in trash as <name>.<stamp>.

    A hard link keeps it without copying and leaves path in place; where the
    file system has none, the file is copied. Neither overwrites anything in
    trash: an existing name stops the run.
    """
    trash.mkdir(exist_ok=True)
    kept = trash / f"{path.name}.{stamp}"
    try:
        os.link(path, kept)
    except FileExistsError as error:
        raise AssemblyError(f"{kept} exists already; nothing was changed") from error
    except OSError:
        try:
            with path.open("rb") as source, kept.open("xb") as copy:
                shutil.copyfileobj(source, copy)
                copy.flush()
                os.fsync(copy.fileno())
        except FileExistsError as error:
            raise AssemblyError(f"{kept} exists already; nothing was changed") from error
    return kept


def sync_folder(folder: Path) -> None:
    """Flush a folder's entries to disk, where the system allows it."""
    try:
        handle = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(handle)
    except OSError:
        pass
    finally:
        os.close(handle)


def replace_file(path: Path, content: str, trash: Path, stamp: str) -> Path | None:
    """Replace path with content atomically; return where the old one is kept.

    The content goes to a temporary file in the same folder, which is
    flushed, synchronised and given the old file's permissions (0644 for a
    new file) before it is renamed over path; the old file is first kept in
    trash. Path is never missing, and an interruption leaves either the old
    or the new file.
    """
    folder = path.parent
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    handle, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=folder)
    temporary = Path(temporary_name)
    kept = None
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content.encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(mode)
        if path.exists():
            kept = keep_in_trash(path, trash, stamp)
        temporary.replace(path)
    except BaseException:
        # The temporary file was made by this run, so it may be removed.
        temporary.unlink(missing_ok=True)
        raise
    sync_folder(folder)
    return kept


# --- The run ------------------------------------------------------------------------


@dataclass
class Options:
    """The options of the run."""

    mode: str = "write"
    output: Path | None = None


def parse_options(arguments: list[str]) -> Options:
    """Parse the command line; --help and --version exit here."""
    options = Options()
    remaining = list(arguments)

    def set_mode(mode: str) -> None:
        """Choose the mode, refusing two modes at once."""
        if options.mode != "write":
            usage_error(f"--{options.mode} and --{mode} cannot be combined")
        options.mode = mode

    while remaining:
        argument = remaining.pop(0)
        if argument in ("-h", "--help"):
            print(f"{USAGE}\n\n{SCRIPT} {VERSION} (jetsam)\n{LICENCE}")
            sys.exit(EXIT_DONE)
        elif argument in ("-v", "--version"):
            print(f"{SCRIPT} {VERSION} (jetsam)\n{LICENCE}")
            sys.exit(EXIT_DONE)
        elif argument == "--check":
            set_mode("check")
        elif argument in ("-n", "--dry-run"):
            set_mode("dry-run")
        elif argument == "--output" or argument.startswith("--output="):
            if argument == "--output":
                if not remaining:
                    usage_error("--output needs a file name")
                value = remaining.pop(0)
            else:
                value = argument[len("--output=") :]
            if not value:
                usage_error("--output needs a file name")
            set_mode("output")
            options.output = Path(value)
        elif argument.startswith("-"):
            usage_error(f"unknown option: {argument}")
        else:
            usage_error(f"unexpected argument: {argument}")
    return options


def summary(groups: list[Group]) -> str:
    """Count the entries of the rendering, the safe ones and the overridable ones."""
    entries = [entry for group in groups for entry in group.entries]
    safe = sum(1 for entry in entries if entry.safe)
    overridable = sum(1 for entry in entries if entry.overridable)
    return (
        f"{len(entries)} extensions, {safe} safe, {len(entries) - safe} not safe, "
        f"{overridable} of them overridable"
    )


@dataclass
class Run:
    """What a run works on: its options, its paths, its log and its time stamp."""

    options: Options
    root: Path
    log: Log
    stamp: str

    @property
    def notes(self) -> Path:
        """The folder of the research notes."""
        return self.root / ".agent" / "notes" / "extension-research"

    @property
    def target(self) -> Path:
        """The data file that is assembled."""
        return self.root / "data" / "extensions.toml"

    @property
    def record_path(self) -> Path:
        """The record of the last assembly."""
        return self.notes / "assembled.sha512"

    @property
    def trash(self) -> Path:
        """The .trash folder of the project, where replaced files are kept."""
        return self.root / ".trash"

    def replace(self, path: Path, content: str, what: str) -> None:
        """Replace path atomically, keeping the old file in .trash, and say so."""
        kept = replace_file(path, content, self.trash, self.stamp)
        if kept is not None:
            self.log.info(f"kept the old {what} as {kept.relative_to(self.root)}")


def assemble(run: Run) -> tuple[list[Group], str]:
    """Read and check the inputs, and render the data file from them."""
    header = read_header(run.notes)
    groups = read_groups(run.notes)
    applied = apply_decisions(run.notes, groups)
    overridable = apply_overridable(run.notes, groups)
    run.log.info(
        f"read {len(groups)} research files, {applied} decisions and the overridable "
        f"marking ({overridable} overridable): {summary(groups)}"
    )
    text = render(header, groups)
    run.log.info(f"assembled {len(split_blocks(text))} blocks, SHA-512 {digest(text)[:32]}…")
    return groups, text


def write_output(run: Run, path: Path, text: str) -> int:
    """Write the rendering to a new file (--output), changing nothing else."""
    try:
        with path.open("xb") as stream:
            stream.write(text.encode("utf-8"))
    except FileExistsError as error:
        message = f"{path} exists already; choose a new file"
        raise AssemblyError(message) from error
    except OSError as error:
        message = f"cannot write {path}: {error.strerror or error}"
        raise AssemblyError(message) from error
    run.log.info(f"wrote the assembled file to {path}; nothing else was changed")
    return EXIT_DONE


def confirm(run: Run, new_record: str) -> int:
    """The data file equals the rendering: bring the record up to date."""
    run.log.info("data/extensions.toml is exactly what the notes produce")
    if run.record_path.exists() and read_text(run.record_path) == new_record:
        run.log.info("the record of the assembly is current; nothing to do")
    elif run.options.mode in ("check", "dry-run"):
        run.log.info(
            "the record of the assembly is not current; a run without --check or "
            "--dry-run would record it"
        )
    else:
        run.replace(run.record_path, new_record, "record")
        run.log.info("recorded the assembly in .agent/notes/extension-research/assembled.sha512")
    return EXIT_DONE


def refuse(run: Run, differences: list[str]) -> int:
    """List the changes made by hand that the notes lack, and refuse."""
    for difference in differences:
        run.log.error(difference)
    count = len(differences)
    run.log.error(
        f"refused: data/extensions.toml holds {count} change{'' if count == 1 else 's'} "
        "made by hand that the notes do not hold (listed above); nothing was changed. "
        "Carry each into .agent/notes/extension-research (a [[decision]] in "
        "decisions.toml, an entry in a research file, a [[rule]] in overridable.toml, or "
        "header.toml) and run again."
    )
    return EXIT_DISAGREE


def reconcile(run: Run, groups: list[Group], rendered_text: str) -> int:
    """Compare the data file with the rendering and, if nothing is lost, write it."""
    rendered = split_blocks(rendered_text)
    record = read_record(run.record_path)
    new_record = render_record(rendered)
    current_text = read_text(run.target) if run.target.exists() else None
    if current_text == rendered_text:
        return confirm(run, new_record)

    comparison = Comparison()
    if current_text is None:
        run.log.info("data/extensions.toml does not exist")
    else:
        if record is None:
            run.log.warn(
                "there is no record of the last assembly (assembled.sha512): every "
                "difference counts as a change made by hand"
            )
        comparison = compare(split_blocks(current_text), rendered, record)
        for name in comparison.from_research:
            run.log.info(f"changed in the notes: {name}")
    if comparison.by_hand:
        return refuse(run, comparison.by_hand)

    if run.options.mode == "check":
        run.log.error(
            "data/extensions.toml is out of date with the notes (the changes are listed "
            f"above); run {SCRIPT} to write it"
        )
        return EXIT_DISAGREE
    if run.options.mode == "dry-run":
        run.log.info(
            "would write data/extensions.toml"
            + (" (keeping the old file in .trash)" if current_text is not None else "")
            + f" and record the assembly: {summary(groups)}; nothing was changed"
        )
        return EXIT_DONE

    # The data file first, then the record: an interruption in between leaves
    # a data file equal to the rendering, which the next run records.
    run.replace(run.target, rendered_text, "data/extensions.toml")
    run.replace(run.record_path, new_record, "record")
    run.log.info(f"wrote data/extensions.toml: {summary(groups)}")
    run.log.info("run scripts/sync-data to copy it into the Python package")
    return EXIT_DONE


def execute(run: Run) -> int:
    """Assemble, then write to --output or reconcile with the data file."""
    groups, rendered_text = assemble(run)
    if run.options.output is not None:
        return write_output(run, run.options.output, rendered_text)
    return reconcile(run, groups, rendered_text)


def main(arguments: list[str]) -> int:
    """Check the environment, open the log and run; see the behaviour summary."""
    options = parse_options(arguments)
    # The project targets Python 3.11, but this check is what an older
    # python3 (macOS still ships 3.9) reaches first, so it must stay.
    if sys.version_info < (3, 11):  # noqa: UP036
        print(f"{SCRIPT}: error: Python 3.11 or later is required (for tomllib)", file=sys.stderr)
        return EXIT_FAILURE
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print(f"{SCRIPT}: error: do not run {SCRIPT} as root", file=sys.stderr)
        return EXIT_FAILURE

    # The project root is two levels above this script (.agent/scripts).
    root = Path(__file__).resolve().parent.parent.parent
    if not (root / ".agent" / "notes" / "extension-research").is_dir():
        print(f"{SCRIPT}: error: {root} is not a jetsam repository", file=sys.stderr)
        return EXIT_FAILURE

    stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    log = Log()
    try:
        log.open(root, stamp)
    except OSError as error:
        print(f"{SCRIPT}: error: cannot open the log: {error}", file=sys.stderr)
        return EXIT_FAILURE
    failure = ""
    try:
        log.info(f"version {VERSION}: {options.mode} in {root}")
        status = execute(Run(options=options, root=root, log=log, stamp=stamp))
    except AssemblyError as error:
        failure = str(error)
    except OSError as error:
        failure = f"{error.filename or ''}: {error.strerror or error}"
    if failure:
        log.error(failure)
        status = EXIT_FAILURE
    log.info(f"done (status {status}); log: {log.path}")
    log.close()
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
