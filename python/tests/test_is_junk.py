# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of is_junk_file, classify and classify_name: the cases of the brief,
# mirrored from the Rust crate, and the edge cases of links, special files,
# permissions, names, companions, describers, the paths of Windows and the
# order in which rules decide.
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

"""Tests of junk_cleaner._is_junk and junk_cleaner._matching."""

from __future__ import annotations

import dataclasses
import errno
import math
import ntpath
import os
import random
import socket
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from junk_cleaner import (
    Category,
    FileKind,
    ForkCheck,
    JunkCleanerIOError,
    NameVerdict,
    NonJunkReason,
    NotAFileError,
    PathNotFoundError,
    Platform,
    Rule,
    RuleKind,
    Verdict,
    _is_junk,
    _matching,
    _pending,
    _remove_empty,
    classify,
    classify_directory_name,
    classify_name,
    find_filename,
    is_junk_file,
    is_junk_name,
)
from junk_cleaner._appledouble import BLANK_FORK, HEAD_LIMIT

POSIX = os.name == "posix"

#: Whether these tests run on macOS, where ``.DS_Store`` and ``._NAME`` keep
#: their protection; on every other platform they are plain junk, whatever
#: lies beside them (the owner's decision 7 of 2nd December 2026). The
#: package judges each platform's case on every platform through its
#: internal input; the public functions tested here judge for the one they
#: run on.
MAC = sys.platform == "darwin"


def mac(*, unsafe: bool = False) -> _is_junk._Judge:
    """The judgement on macOS, where ``.DS_Store`` and ``._NAME`` are protected, now."""
    return _is_junk._Judge(unsafe=unsafe, host=Platform.MACOS, now=time.time_ns())


def elsewhere(*, unsafe: bool = False) -> _is_junk._Judge:
    """The judgement on every other platform, where they are plain junk, now."""
    return _is_junk._Judge(unsafe=unsafe, host=None, now=time.time_ns())


def settled(*, unsafe: bool = False) -> _is_junk._Judge:
    """The judgement on every other platform, eleven minutes from now.

    Every file made just before has passed the quiet period of a ``._NAME``
    read for its content (ten minutes: the owner's decision on finding A2 of
    the hostile review of 0.4.0), so that the reading decides.
    """
    return _is_junk._Judge(unsafe=unsafe, host=None, now=time.time_ns() + 660 * 10**9)


def name_mac(name: str | bytes) -> NameVerdict:
    """The verdict on a file name alone, as on macOS, where companions and describers are kept."""
    return _is_junk._classify_bytes(os.fsencode(name), Platform.MACOS)


def junk_name_mac(name: str | bytes) -> bool:
    """Whether a file name alone is junk, as on macOS."""
    return name_mac(name).is_junk


def classify_mac(path: Any, *, unsafe: bool = False) -> NameVerdict:
    """The verdict on a file on disk, as on macOS (the scenarios of 0.3.x, on every platform)."""
    return _is_junk._classify(path, mac(unsafe=unsafe))


def junk_mac(path: Any, *, unsafe: bool = False) -> bool:
    """Whether a file on disk is junk, as on macOS; any failure answers False."""
    return _is_junk._is_junk(path, mac(unsafe=unsafe))


#: Whether this process runs as the superuser (never on Windows, which has no
#: user numbers). A test of sys.platform, which mypy follows: checking as
#: Windows, it does not look at os.geteuid, which Windows lacks.
SUPERUSER = sys.platform != "win32" and os.geteuid() == 0


# --- POSIX objects, in a form that mypy checks on every platform ------------------
#
# The tests that make these are skipped where they cannot run; the tests of
# sys.platform below are ones that mypy follows, so that checking as Windows
# it sees only the skip, and checking as POSIX only the call.


def make_fifo(path: Path) -> None:
    """Make a named pipe at ``path`` (POSIX only, as the tests that call it are)."""
    if sys.platform == "win32":
        pytest.skip("named pipes are POSIX")
    else:
        os.mkfifo(path)


def unix_socket() -> socket.socket:
    """A new Unix-domain socket (POSIX only, as the tests that call it are)."""
    if sys.platform == "win32":
        pytest.skip("Unix-domain sockets are POSIX")
    else:
        return socket.socket(socket.AF_UNIX)


def touch(directory: Path, name: str) -> Path:
    """Create an empty regular file and return its path."""
    path = directory / name
    path.write_bytes(b"")
    return path


def case_insensitive(directory: Path) -> bool:
    """Whether the volume holding ``directory`` finds a name in another case."""
    probe = touch(directory, "CaseProbe")
    try:
        return (directory / "caseprobe").exists()
    finally:
        probe.unlink()


# --- The brief ----------------------------------------------------------------


def test_temp_file_is_junk(tmp_path: Path) -> None:
    """Brief: a .temp file is junk (unlike .tmp, the only copy of a document after a crash)."""
    assert is_junk_file(touch(tmp_path, "report.temp"))
    assert not is_junk_file(touch(tmp_path, "report.tmp"))


def test_python_file_is_not_junk(tmp_path: Path) -> None:
    """Brief: a .py file is not junk."""
    path = touch(tmp_path, "script.py")
    assert not is_junk_file(path)
    assert classify(path).verdict is Verdict.UNLISTED


def test_thumbs_db_is_junk(tmp_path: Path) -> None:
    """Brief: Thumbs.db is junk."""
    assert is_junk_file(touch(tmp_path, "Thumbs.db"))


def test_pdf_is_not_junk(tmp_path: Path) -> None:
    """Brief: report.pdf is not junk."""
    assert not is_junk_file(touch(tmp_path, "report.pdf"))


def test_missing_path_is_not_junk(tmp_path: Path) -> None:
    """Brief: a missing path is not junk; classify says why."""
    path = tmp_path / "absent.temp"
    assert not is_junk_file(path)
    with pytest.raises(PathNotFoundError) as caught:
        classify(path)
    assert caught.value.filename == str(path)
    assert isinstance(caught.value, FileNotFoundError)
    with pytest.raises(PathNotFoundError):
        classify("")


def test_directory_is_not_junk(tmp_path: Path) -> None:
    """Brief: a directory is not junk, even one named like junk."""
    sub = tmp_path / "cache.temp"
    sub.mkdir()
    assert not is_junk_file(sub)
    with pytest.raises(NotAFileError) as caught:
        classify(sub)
    assert caught.value.kind is FileKind.DIRECTORY
    assert str(caught.value) == f"not a regular file: '{sub}' is a directory"


@pytest.mark.parametrize("name", ["upper.TEMP", "mixed.Temp", "lower.temp"])
def test_extension_case_is_ignored(tmp_path: Path, name: str) -> None:
    """Brief: extensions match regardless of case."""
    assert is_junk_file(touch(tmp_path, name))


# --- Edge cases -----------------------------------------------------------------


def test_filename_case_matters(tmp_path: Path) -> None:
    """File names match case-sensitively (separate folders for case-insensitive disks)."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert is_junk_file(touch(tmp_path / "a", "Thumbs.db"))
    assert not is_junk_file(touch(tmp_path / "b", "THUMBS.DB"))


def test_unsafe_rules_are_not_junk(tmp_path: Path) -> None:
    """A listed but unsafe extension is not junk, and classify names the rule."""
    path = touch(tmp_path, "Cargo.lock")
    assert not is_junk_file(path)
    verdict = classify(path)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "lock"


@pytest.mark.parametrize(
    ("name", "junk"),
    [(".temp", False), (".cache.temp", True), ("README", False), ("trailing.", False)],
)
def test_dotfiles_and_extensionless_files(tmp_path: Path, name: str, *, junk: bool) -> None:
    """Dotfiles are junk only by name, pattern or a second dot; no extension, no junk."""
    assert is_junk_file(touch(tmp_path, name)) is junk


def test_path_through_a_file_does_not_exist(tmp_path: Path) -> None:
    """A path running through a file does not exist."""
    file = touch(tmp_path, "plain.temp")
    with pytest.raises(PathNotFoundError):
        classify(file / "child.temp")


def test_paths_of_every_type_are_accepted(tmp_path: Path) -> None:
    """Paths may be str, bytes or path-like objects."""
    path = touch(tmp_path, "a.temp")
    assert is_junk_file(str(path))
    assert is_junk_file(os.fsencode(path))
    assert is_junk_file(path)


def test_nul_in_a_path_is_an_io_error(tmp_path: Path) -> None:
    """A path holding NUL cannot be asked about; it is an I/O error, not junk."""
    with pytest.raises(JunkCleanerIOError) as caught:
        classify(str(tmp_path / "a\0b.temp"))
    assert caught.value.errno == errno.EINVAL
    assert not is_junk_file(str(tmp_path / "a\0b.temp"))


@pytest.mark.skipif(not POSIX, reason="needs POSIX links, pipes and sockets")
def test_links_and_special_files_are_never_junk(tmp_path: Path) -> None:
    """Links (live or dangling), pipes and sockets are never junk."""
    target = touch(tmp_path, "target.temp")
    for name, destination in [("link.temp", target), ("dangling.temp", tmp_path / "nowhere")]:
        link = tmp_path / name
        link.symlink_to(destination)
        assert not is_junk_file(link)
        with pytest.raises(NotAFileError) as caught:
            classify(link)
        assert caught.value.kind is FileKind.SYMLINK
    fifo = tmp_path / "pipe.temp"
    make_fifo(fifo)
    with pytest.raises(NotAFileError) as caught:
        classify(fifo)
    assert caught.value.kind is FileKind.FIFO
    # Unix-domain socket paths are limited to about 100 bytes, so a short
    # relative name is bound from inside the directory.
    previous = Path.cwd()
    os.chdir(tmp_path)
    try:
        with unix_socket() as server:
            server.bind("sock.temp")
            with pytest.raises(NotAFileError) as caught:
                classify(tmp_path / "sock.temp")
    finally:
        os.chdir(previous)
    assert caught.value.kind is FileKind.SOCKET


@pytest.mark.skipif(not POSIX, reason="needs /dev")
def test_devices_are_never_junk() -> None:
    """Device files are recognised."""
    with pytest.raises(NotAFileError) as caught:
        classify("/dev/null")
    assert caught.value.kind is FileKind.CHAR_DEVICE
    blocks = [
        entry.path for entry in os.scandir("/dev") if stat.S_ISBLK(os.lstat(entry.path).st_mode)
    ]
    if blocks:
        with pytest.raises(NotAFileError) as caught:
            classify(blocks[0])
        assert caught.value.kind is FileKind.BLOCK_DEVICE


def test_system_errors_are_reported_on_every_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any error of the system but "not found" is an I/O error naming the file, and not junk.

    Staged, so that it runs on every platform (the test below meets a real
    refusal, which needs POSIX permissions and an ordinary user).
    """
    inside = touch(tmp_path, "inside.temp")

    def refuse(_path: object) -> os.stat_result:
        """Refuse to examine anything, as a system denying access does."""
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    monkeypatch.setattr(os, "lstat", refuse)
    with pytest.raises(JunkCleanerIOError) as caught:
        classify(inside)
    assert caught.value.errno == errno.EACCES
    assert caught.value.filename == str(inside)
    assert not is_junk_file(inside)


@pytest.mark.skipif(not POSIX or SUPERUSER, reason="needs an ordinary POSIX user")
def test_permission_errors_are_reported(tmp_path: Path) -> None:
    """A file that cannot be examined is an I/O error, and not junk."""
    locked = tmp_path / "locked"
    locked.mkdir()
    inside = touch(locked, "inside.temp")
    locked.chmod(0)
    try:
        with pytest.raises(JunkCleanerIOError) as caught:
            classify(inside)
        junk = is_junk_file(inside)
    finally:
        locked.chmod(0o755)
    assert caught.value.errno == errno.EACCES
    assert isinstance(caught.value, OSError)
    assert not junk
    assert is_junk_file(inside)


@pytest.mark.skipif(sys.platform != "linux", reason="macOS file systems reject such names")
def test_non_utf8_names_are_classified(tmp_path: Path) -> None:
    """A name that is not valid UTF-8 is still classified by its bytes."""
    junk = os.fsencode(tmp_path) + b"/\xff\xfe.temp"
    other = os.fsencode(tmp_path) + b"/\xff\xfe.py"
    for path in (junk, other):
        with open(path, "wb"):
            pass
    assert is_junk_file(junk)
    assert not is_junk_file(other)


# --- Matching (junk_cleaner._matching) ----------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (b"a.tmp", b"tmp"),
        (b"a.b.TMP", b"TMP"),
        (b"..tmp", b"tmp"),
        (b".a.swp", b"swp"),
        (b".tmp", None),
        (b"tmp", None),
        (b"a.", None),
        (b".", None),
        (b"", None),
        (b"\xff\xfe.tmp", b"tmp"),
    ],
)
def test_extensions_follow_the_last_dot(name: bytes, expected: bytes | None) -> None:
    """The extension is what follows the last dot, with the three exceptions."""
    assert _matching.extension(name) == expected


@pytest.mark.parametrize(
    ("glob", "name", "expected"),
    [
        ("~$*", "~$Report.docx", True),
        ("~$*", "~$", True),
        ("~$*", "x~$a", False),
        ("*.swp", ".a.swp", True),
        ("*.swp", ".swp", True),
        ("*.swp", "a.swpx", False),
        (".*.swp", ".a.swp", True),
        (".*.swp", ".swp", False),
        (".*.swp", "..swp", True),
        ("a*b*c", "abc", True),
        ("a*b*c", "aXbYc", True),
        ("a*b*c", "aXcYb", False),
        ("a*b*c", "ab", False),
        ("ab*ba", "aba", False),
        ("ab*ba", "abba", True),
        ("a**b", "ab", True),
        ("*x*", "x", True),
        ("*x*", "y", False),
        ("a*bb*c", "abbbc", True),
        ("a*bb*c", "abc", False),
        ("exact", "exact", True),
        ("exact", "exactly", False),
    ],
)
def test_globs_match_whole_names(glob: str, name: str, *, expected: bool) -> None:
    """Pattern matching, with the same cases as the Rust crate, exactly and ignoring case.

    Every match that holds exactly holds without regard to case, and so
    does every refusal that no letter could change.
    """
    assert _matching.glob_matches(glob.encode(), name.encode()) is expected
    assert _matching.glob_matches_ignoring_ascii_case(glob.encode(), name.encode()) is expected


@pytest.mark.parametrize(
    ("glob", "name", "exact", "folded"),
    [
        (".Trash-*", ".Trash-1001", True, True),
        (".Trash-*", ".trash-1234", False, True),
        (".Trash-*", ".TRASH-0", False, True),
        (".Trash-*", ".Trash-", True, True),
        (".Trash-*", ".Trashes", False, False),
        (".Trash-*", ".Trash", False, False),
        (".Trash-*", ".Tra\u017fh-1000", False, False),
        ("*.Bin", "$RECYCLE.BIN", False, True),
        ("*.Bin", "$RECYCLE.BIX", False, False),
        ("a*Mid*z", "AxmIdyZ", False, True),
        ("a*Mid*z", "AxmIyZ", False, False),
        ("Exact", "eXACT", False, True),
        ("Exact", "exacts", False, False),
        ("\u212a*", "k", False, False),
    ],
)
def test_globs_match_without_regard_to_ascii_case(
    glob: str, name: str, *, exact: bool, folded: bool
) -> None:
    """Patterns for folder names match in any ASCII case, and in nothing else (as in Rust).

    A byte outside ASCII matches only itself, so a look-alike of a letter
    (the Kelvin sign for K, the long s for s) never matches; the exact
    matcher keeps telling the cases apart.
    """
    assert _matching.glob_matches(glob.encode(), name.encode()) is exact
    assert _matching.glob_matches_ignoring_ascii_case(glob.encode(), name.encode()) is folded


# --- The order in which rules decide ----------------------------------------------


def test_the_most_specific_rule_decides() -> None:
    """An exact name outranks everything; an unsafe pattern or extension outranks safe ones."""
    rule = classify_name(".DS_Store").rule
    assert rule is not None
    assert rule.kind is RuleKind.FILENAME
    verdict = classify_name("~$x.temp")
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "~$*"
    assert classify_name("x.temp").is_junk
    assert classify_name("x.py") == NameVerdict(Verdict.UNLISTED, None)
    assert classify_name(b"") == NameVerdict(Verdict.UNLISTED, None)
    assert is_junk_name("x.TEMP")
    assert not is_junk_name("x.lock")
    assert not is_junk_name("x.tmp")


@pytest.mark.parametrize(
    ("name", "key"),
    [("._config.yml.swn", "swn"), ("._sync_ab12.db-wal", "._sync_*.db*"), ("._Cargo.lock", "lock")],
)
def test_unsafe_extensions_outrank_safe_patterns(name: str, key: str) -> None:
    """Vim swap files and SQLite logs whose names start with "._" are never junk."""
    verdict = classify_name(name)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == key


def test_first_safe_pattern_decides() -> None:
    """When only safe patterns match, the first in the data decides."""
    verdict = classify_name(".thumbdata3--1967290299")
    assert verdict.is_junk
    assert verdict.rule is not None
    assert verdict.rule.key == ".thumbdata*"


def test_ties_between_safe_patterns_go_to_the_first(monkeypatch: pytest.MonkeyPatch) -> None:
    """Of two matching safe patterns, the first in the data decides.

    No two safe patterns of the shipped data overlap, so the tie is staged.
    """
    first = Rule(RuleKind.PATTERN, "ab*", Category.CACHE, True, None)
    second = Rule(RuleKind.PATTERN, "*.x", Category.TEMP, True, None)
    staged = tuple((rule.key.encode(), rule) for rule in (first, second))
    monkeypatch.setattr(_is_junk, "_PATTERNS", staged)
    assert classify_name("ab.x").rule is first
    # A safe pattern outranks a safe extension.
    assert classify_name("ab.temp").rule is first


def test_companion_names() -> None:
    """The companion pattern yields to unsafe rules, and needs a real name after its prefix."""
    verdict = name_mac("._photo.jpg")
    assert verdict.verdict is Verdict.COMPANION
    assert verdict.rule is not None
    assert verdict.rule.key == "._*"
    assert not verdict.is_junk
    assert name_mac("._notes.swp").verdict is Verdict.UNSAFE
    for name in ["._", "._.", "._.."]:
        assert name_mac(name).verdict is Verdict.UNLISTED, name
    assert _is_junk._companion_target(verdict.rule, b"._a.b") == b"a.b"
    assert _is_junk._companion_target(verdict.rule, b"x._a") is None


def test_describer_names() -> None:
    """Describers are conditional by name, as files and as directories."""
    for verdict in [
        name_mac(".DS_Store"),
        classify_directory_name(".AppleDouble"),
        classify_directory_name(b"@eaDir"),
    ]:
        assert verdict.verdict is Verdict.DESCRIBER
        assert not verdict.is_junk
        assert verdict.rule is not None
        assert verdict.rule.describer
    assert not junk_name_mac(".DS_Store")


def test_directory_names_are_classified() -> None:
    """Directory names follow the directory rules only."""
    assert classify_directory_name(".fseventsd").verdict is Verdict.UNSAFE
    assert classify_directory_name(".Trashes").verdict is Verdict.UNSAFE
    assert classify_directory_name(".DS_Store").verdict is Verdict.UNLISTED
    assert classify_name("@eaDir").verdict is Verdict.UNLISTED


@pytest.mark.parametrize(
    ("name", "kind", "key"),
    [
        (".Trashes", RuleKind.DIRECTORY, ".Trashes"),
        (".trashes", RuleKind.DIRECTORY, ".Trashes"),
        (".TRASHES", RuleKind.DIRECTORY, ".Trashes"),
        (".TRASH", RuleKind.DIRECTORY, ".Trash"),
        (".trash", RuleKind.DIRECTORY, ".Trash"),
        ("$recycle.bin", RuleKind.DIRECTORY, "$Recycle.Bin"),
        ("$RECYCLE.BIN", RuleKind.DIRECTORY, "$RECYCLE.BIN"),
        (".TRASH-1000", RuleKind.DIRECTORY, ".Trash-1000"),
        (".Trash-1000", RuleKind.DIRECTORY, ".Trash-1000"),
        (".Trash-1001", RuleKind.DIRECTORY_PATTERN, ".Trash-*"),
        (".trash-1234", RuleKind.DIRECTORY_PATTERN, ".Trash-*"),
        ("lost+FOUND", RuleKind.DIRECTORY, "lost+found"),
        (b".trash", RuleKind.DIRECTORY, ".Trash"),
        (b".Trash-\xff", RuleKind.DIRECTORY_PATTERN, ".Trash-*"),
    ],
)
def test_unsafe_folder_names_in_any_ascii_case(name: str | bytes, kind: RuleKind, key: str) -> None:
    """An unsafe folder rule matches a folder name in any ASCII case, as in the Rust crate.

    The exact rule first, and of two that fold alike the first in the data;
    an unsafe directory pattern in any ASCII case after them (the owner's
    decisions of 2nd December 2026). The rule is what a removal refuses its
    target or a folder above it by.
    """
    verdict = classify_directory_name(name)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert (verdict.rule.kind, verdict.rule.key, verdict.rule.safe) == (kind, key, False)
    assert _is_junk._unsafe_directory_rule(os.fsencode(name)) is verdict.rule


@pytest.mark.parametrize(
    "name", [".appledouble", "@EADIR", "@eadir", "__PYCACHE__", ".Tra\u017fhes", ".Trashes-1"]
)
def test_safe_folder_names_match_exactly(name: str) -> None:
    """Junk and describer folder rules match their exact names alone; only ASCII letters fold."""
    assert classify_directory_name(name).verdict is Verdict.UNLISTED
    assert _is_junk._unsafe_directory_rule(os.fsencode(name)) is None


def test_folder_rules_never_judge_files() -> None:
    """A file is never judged by a folder rule, in any case, and a safe folder is not unsafe."""
    assert classify_name(".trash").verdict is Verdict.UNLISTED
    assert classify_name(".Trash-1001").verdict is Verdict.UNLISTED
    assert _is_junk._unsafe_directory_rule(b"@eaDir") is None


def test_a_safe_directory_pattern_decides_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A safe directory pattern, which the schema refuses, would make junk of nothing.

    Staged by putting one before the real patterns: the folder it matches
    stays unlisted rather than becoming junk, and the unsafe pattern after it
    still decides for the names it matches.
    """
    safe = Rule(RuleKind.DIRECTORY_PATTERN, "Photo*", Category.CACHE, True, None)
    monkeypatch.setattr(
        _is_junk, "_DIRECTORY_PATTERNS", ((b"Photo*", safe), *_is_junk._DIRECTORY_PATTERNS)
    )
    assert classify_directory_name("Photos").verdict is Verdict.UNLISTED
    unsafe = classify_directory_name(".trash-1234")
    assert unsafe.rule is not None
    assert unsafe.rule.key == ".Trash-*"


@pytest.mark.parametrize(
    "judge",
    [mac(), mac(unsafe=True), elsewhere(), elsewhere(unsafe=True)],
    ids=["mac", "mac-unsafe", "elsewhere", "elsewhere-unsafe"],
)
def test_disposable_neighbours(judge: _is_junk._Judge) -> None:
    """What a companion or a describer may count as beside it, on macOS and elsewhere."""
    disposable = _is_junk._disposable_by_name
    assert disposable(b"a.temp", FileKind.REGULAR_FILE, None, judge)
    assert disposable(b".DS_Store", FileKind.REGULAR_FILE, None, judge)
    assert disposable(b"@eaDir", FileKind.DIRECTORY, None, judge)
    assert disposable(b".AppleDouble", FileKind.DIRECTORY, None, judge)
    assert not disposable(b"a.temp", FileKind.DIRECTORY, None, judge)
    assert not disposable(b".Trashes", FileKind.DIRECTORY, None, judge)
    assert not disposable(b"main.rs", FileKind.REGULAR_FILE, None, judge)
    assert not disposable(b"a.tmp", FileKind.REGULAR_FILE, None, judge)
    assert not disposable(b"a.temp", FileKind.SYMLINK, None, judge)
    assert not disposable(b"a.bak", FileKind.DIRECTORY, None, judge)
    # A .tmp counts once old enough, never as a folder.
    old = hours(721)
    assert disposable(b"a.tmp", FileKind.REGULAR_FILE, old, judge)
    assert not disposable(b"a.tmp", FileKind.DIRECTORY, old, judge)
    # A companion never counts by its name: off macOS too it is read before
    # it goes (decision 14).
    assert not disposable(b"._x", FileKind.REGULAR_FILE, None, judge)
    # An overridable file counts with the unsafe option alone.
    assert disposable(b"a.bak", FileKind.REGULAR_FILE, None, judge) is judge.unsafe


def test_verdicts_report_their_rule() -> None:
    """Verdicts report their rule and whether they are junk."""
    junk = classify_name("a.temp")
    assert junk.is_junk
    assert junk.rule is not None
    assert junk.rule.key == "temp"
    not_junk = classify_name("Cargo.lock")
    assert not not_junk.is_junk
    assert not_junk.rule is not None
    assert not_junk.rule.key == "lock"
    assert not NameVerdict(Verdict.UNLISTED, None).is_junk


# --- Kinds ------------------------------------------------------------------------


def fake_status(mode: int, attributes: int = 0, tag: int | None = None) -> os.stat_result:
    """A stat result with the given mode (and Windows attributes and reparse tag, when given)."""
    status = os.stat_result((mode, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    if not attributes:
        return status

    class WindowsStatus:
        """A stand-in for a Windows stat result with file attributes and a reparse tag."""

        st_mode = mode
        st_file_attributes = attributes
        st_reparse_tag = tag

    return WindowsStatus()  # type: ignore[return-value]


#: Reparse tags of the Windows SDK (the stat module defines them on Windows
#: only): a symbolic link and a junction (name surrogates), and a
#: cloud-files placeholder (not one).
IO_REPARSE_TAG_SYMLINK = 0xA000_000C
IO_REPARSE_TAG_MOUNT_POINT = 0xA000_0003
IO_REPARSE_TAG_CLOUD_6 = 0x9000_601A


@pytest.mark.parametrize(
    ("mode", "attributes", "tag", "kind"),
    [
        (stat.S_IFREG, 0, None, FileKind.REGULAR_FILE),
        (stat.S_IFDIR, 0, None, FileKind.DIRECTORY),
        (stat.S_IFLNK, 0, None, FileKind.SYMLINK),
        (stat.S_IFIFO, 0, None, FileKind.FIFO),
        (stat.S_IFSOCK, 0, None, FileKind.SOCKET),
        (stat.S_IFCHR, 0, None, FileKind.CHAR_DEVICE),
        (stat.S_IFBLK, 0, None, FileKind.BLOCK_DEVICE),
        (0o160000, 0, None, FileKind.OTHER),  # S_IFWHT, a whiteout.
        # A junction: CPython reports a directory with the reparse attribute;
        # the Rust standard library, and so both packages, a symbolic link.
        (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT, "link"),
        (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD_6, "reparse"),
        (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT, None, "reparse"),
        (stat.S_IFLNK, stat.FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK, "link"),
    ],
)
def test_kinds_are_read_from_modes(mode: int, attributes: int, tag: int | None, kind: str) -> None:
    """Every kind, including those no test can create on this system."""
    expected = {"link": FileKind.SYMLINK, "reparse": FileKind.REPARSE_POINT}.get(kind, kind)
    assert _is_junk._kind_of(fake_status(mode, attributes, tag)) is expected


def test_kinds_have_names() -> None:
    """Kinds print as the Rust crate prints them."""
    assert [str(kind) for kind in FileKind] == [
        "regular file",
        "directory",
        "symbolic link",
        "named pipe",
        "socket",
        "character device",
        "block device",
        "reparse point",
        "special file",
    ]


# --- Companions on disk -----------------------------------------------------------------


def test_companions_resolve_against_their_files(tmp_path: Path) -> None:
    """A companion is junk once its file is gone, and kept while it is there."""
    companion = touch(tmp_path, "._photo.jpg")
    assert name_mac("._photo.jpg").verdict is Verdict.COMPANION
    assert not junk_name_mac("._photo.jpg")
    assert junk_mac(companion)
    touch(tmp_path, "photo.jpg")
    assert classify_mac(companion).verdict is Verdict.COMPANION
    assert not junk_mac(companion)


def test_unreadable_neighbours_keep_companions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When the file beside a companion cannot be examined, the companion is kept.

    A real file system cannot refuse the neighbour while allowing the
    companion (they share a folder), so the refusal is staged.
    """
    companion = touch(tmp_path, "._photo.jpg")
    neighbour = os.fsencode(tmp_path / "photo.jpg")
    real_lstat = os.lstat

    def lstat(path: Any) -> os.stat_result:
        """Refuse the neighbour, as an unreadable one would; pass everything else on."""
        if os.fsencode(path) == neighbour:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_lstat(path)

    monkeypatch.setattr(os, "lstat", lstat)
    assert classify_mac(companion).verdict is Verdict.COMPANION


@pytest.mark.parametrize(
    ("stored", "expected"),
    [("@EaDir", Verdict.COMPANION), ("@eaDir", Verdict.JUNK)],
    ids=["another-spelling", "the-same-spelling"],
)
def test_companions_are_judged_by_the_stored_name_on_every_volume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stored: str, expected: Verdict
) -> None:
    """A companion is judged by the name its folder stores for what it accompanies.

    A look that finds the folder ``@eaDir`` under the companion's own
    spelling while the folder of both stores it as ``@EaDir`` (as a volume
    that ignores case does) keeps the companion, though the name looked for
    is a describer folder's, which would let it go; stored under that very
    spelling, it lets the companion go. Staged with a look that finds the
    folder on every volume, so that this does not depend on how the volume
    of the test treats case. As the Rust crate's
    ``companions_are_judged_by_the_stored_name_on_every_volume``.
    """
    folder = tmp_path / stored
    folder.mkdir()
    companion = touch(tmp_path, "._@eaDir")
    real_lstat = os.lstat

    def lstat(path: Any) -> os.stat_result:
        """Find the folder under the companion's spelling; pass everything else on."""
        if os.path.basename(os.fsencode(path)) == b"@eaDir":
            return real_lstat(folder)
        return real_lstat(path)

    monkeypatch.setattr(os, "lstat", lstat)
    assert classify_mac(companion).verdict is expected


@pytest.mark.skipif(not POSIX, reason="needs POSIX links and pipes")
def test_companions_of_special_files_are_kept(tmp_path: Path) -> None:
    """Only a missing file, a junk file or a junk or describer folder releases a companion."""
    touch(tmp_path, "target.txt")
    (tmp_path / "link").symlink_to(tmp_path / "target.txt")
    make_fifo(tmp_path / "pipe")
    (tmp_path / "@eaDir").mkdir()
    (tmp_path / "Photos").mkdir()
    for name, junk in [("link", False), ("pipe", False), ("@eaDir", True), ("Photos", False)]:
        assert junk_mac(touch(tmp_path, f"._{name}")) is junk, name


def test_companions_are_judged_by_the_stored_name(tmp_path: Path) -> None:
    """The file a companion accompanies is judged by the name the volume stores.

    On a case-insensitive volume "._desktop.ini" finds "Desktop.ini", which
    the rules (case-sensitive) do not call junk, so the companion is kept;
    likewise "._@eaDir" beside a folder "@EaDir". On a case-sensitive volume
    nothing is found, and the orphaned companions are junk.
    """
    touch(tmp_path, "Desktop.ini")
    (tmp_path / "@EaDir").mkdir()
    expected = Verdict.COMPANION if case_insensitive(tmp_path) else Verdict.JUNK
    assert classify_mac(touch(tmp_path, "._desktop.ini")).verdict is expected
    assert classify_mac(touch(tmp_path, "._@eaDir")).verdict is expected
    # Under its own stored name, the junk file releases its companion.
    touch(tmp_path, "Thumbs.db")
    assert classify_mac(touch(tmp_path, "._Thumbs.db")).verdict is Verdict.JUNK


def test_companions_are_kept_when_their_folder_cannot_be_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the stored name cannot be read back, the companion is kept (the safe outcome)."""
    touch(tmp_path, "a.temp")
    companion = touch(tmp_path, "._a.temp")
    assert classify_mac(companion).verdict is Verdict.JUNK

    def listdir(_path: Any) -> list[bytes]:
        """Refuse every listing, as a folder without read permission would."""
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "listdir", listdir)
    assert classify_mac(companion).verdict is Verdict.COMPANION


def test_companions_of_companions_and_describers(tmp_path: Path) -> None:
    """A companion of a junk companion or of a junk describer is junk; of a kept one, kept."""
    touch(tmp_path, ".DS_Store")
    companion = touch(tmp_path, "._.DS_Store")
    assert classify_mac(companion).verdict is Verdict.JUNK
    touch(tmp_path, "notes.txt")
    assert classify_mac(companion).verdict is Verdict.COMPANION


# --- Describers on disk -----------------------------------------------------------------


def test_describers_are_settled_by_their_folder(tmp_path: Path) -> None:
    """A describer is junk alone or beside junk, and kept beside anything it may describe."""
    store = touch(tmp_path, ".DS_Store")
    assert junk_mac(store), "alone, it describes nothing"
    touch(tmp_path, "a.temp")
    touch(tmp_path, "._gone.jpg")
    (tmp_path / "@eaDir").mkdir()
    assert junk_mac(store), "beside junk only, it describes nothing worth keeping"
    photo = touch(tmp_path, "photo.jpg")
    assert classify_mac(store).verdict is Verdict.DESCRIBER, "it may hold the photo's comment"
    photo.unlink()
    (tmp_path / "sub").mkdir()
    assert not junk_mac(store), "a subdirectory is described too"


@pytest.mark.parametrize(
    ("entries", "verdict"),
    [
        # A companion of the describer itself, of a junk file, of something gone.
        (["._.DS_Store", "._a.temp", "a.temp", "._gone.txt"], Verdict.JUNK),
        # A companion of a file that is not junk.
        (["._a.txt", "a.txt"], Verdict.DESCRIBER),
        # A companion of a junk file stored as a folder, which is not junk.
        (["._a.temp", "a.temp/"], Verdict.DESCRIBER),
        # A companion stored as a folder is not a companion, and is not junk.
        (["._gone/"], Verdict.DESCRIBER),
        # Another describer, and a describer folder.
        ([".AppleDouble/", "@eaDir/"], Verdict.JUNK),
    ],
)
def test_describer_neighbours(tmp_path: Path, entries: list[str], verdict: Verdict) -> None:
    """Each kind of neighbour counts as the Rust crate counts it."""
    for entry in entries:
        if entry.endswith("/"):
            (tmp_path / entry.rstrip("/")).mkdir()
        else:
            touch(tmp_path, entry)
    assert classify_mac(touch(tmp_path, ".DS_Store")).verdict is verdict


def test_describers_are_kept_when_their_folder_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder that cannot be listed, or an entry that cannot be examined, keeps a describer.

    An entry that vanishes between the listing and its examination no
    longer counts.
    """
    store = touch(tmp_path, ".DS_Store")
    real_listdir, real_lstat = os.listdir, os.lstat

    def listdir(path: Any) -> list[Any]:
        """List the folder, with one name that no longer exists."""
        return [*real_listdir(path), b"vanished.py"]

    monkeypatch.setattr(os, "listdir", listdir)
    assert classify_mac(store).verdict is Verdict.JUNK
    refused = os.fsencode(tmp_path / "vanished.py")

    def lstat(path: Any) -> os.stat_result:
        """Refuse the examination of one entry, as an unreadable one would."""
        if os.fsencode(path) == refused:
            raise PermissionError(errno.EACCES, "Permission denied")
        return real_lstat(path)

    monkeypatch.setattr(os, "lstat", lstat)
    assert classify_mac(store).verdict is Verdict.DESCRIBER


# --- Windows --------------------------------------------------------------------------


def test_files_are_judged_by_their_stored_name_on_windows(tmp_path: Path) -> None:
    """On Windows the name judged is read back from the final path of the file.

    Win32 strips trailing dots and spaces and resolves 8.3 short names, so
    the name given may not be the name stored. The final path is asked of
    os.path.realpath, which this test can call on any platform; a file that
    cannot be resolved is judged by no name at all, and kept.
    """
    path = os.fsencode(touch(tmp_path, "a.temp"))
    assert _is_junk._judged_name(path, "win32") == b"a.temp"
    assert _is_junk._judged_name(path + b"-gone", "win32") is None
    assert _is_junk._judged_name(b"a\0b", "win32") is None
    assert _is_junk._judged_name(path, "darwin") == b"a.temp"


def test_files_without_a_judged_name_are_not_junk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file whose stored name cannot be read is unlisted, never junk."""
    path = touch(tmp_path, "a.temp")
    monkeypatch.setattr(_is_junk, "_judged_name", lambda _path: None)
    assert classify(path) == NameVerdict(Verdict.UNLISTED, None)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        # Already verbatim, empty, or short and absolute: as they are.
        ("", ""),
        ("\\\\?\\C:\\" + "a" * 300, "\\\\?\\C:\\" + "a" * 300),
        ("\\??\\C:\\x", "\\??\\C:\\x"),
        ("C:", "C:"),
        ("C:\\x", "C:\\x"),
        ("C:/x", "C:/x"),
        ("\\\\server\\share", "\\\\server\\share"),
        ("//server/share", "//server/share"),
        # Long: made absolute and verbatim, in each of its forms.
        ("C:\\" + "a" * 300, "\\\\?\\C:\\" + "a" * 300),
        ("\\\\.\\X\\" + "a" * 300, "\\\\?\\X\\" + "a" * 300),
        ("\\\\server\\share\\" + "a" * 300, "\\\\?\\UNC\\server\\share\\" + "a" * 300),
        ("//?/C:/" + "a" * 300, "\\\\?\\C:\\" + "a" * 300),
        # 247 code units with the NUL: the last that may stay as they are;
        # one more, and the prefix is needed.
        ("C:\\" + "a" * 243, "C:\\" + "a" * 243),
        ("C:\\" + "a" * 244, "\\\\?\\C:\\" + "a" * 244),
    ],
)
def test_long_windows_paths_become_verbatim(path: str, expected: str) -> None:
    """Paths get the form without a length limit, as the Rust standard library gives them."""
    assert _is_junk._win32_long_path(path) == expected


def test_relative_and_unusable_windows_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """A relative path is made absolute first; a path that cannot be is left alone.

    Each platform's semantics: on Windows, ntpath makes the path absolute
    against the working directory of a drive (C:\\...), which then gets the
    verbatim prefix, as the Rust standard library's get_long_path gives it
    with prefer_verbatim; elsewhere ntpath makes it absolute against a POSIX
    working directory (\\Users\\...), a form that is left as it is.
    """
    relative = "x\\y"
    absolute = ntpath.abspath(relative)
    expected = "\\\\?\\" + absolute if sys.platform == "win32" else absolute
    assert _is_junk._win32_long_path(relative) == expected

    def refuse(_path: str) -> str:
        """Fail as GetFullPathNameW fails on an impossible path."""
        raise ValueError("embedded null character")

    monkeypatch.setattr(ntpath, "abspath", refuse)
    assert _is_junk._win32_long_path("a\0b") == "a\0b"


def test_paths_are_handed_to_the_system_unchanged_except_on_windows() -> None:
    """Only Windows paths are rewritten, whether given as str or as bytes."""
    long_path = "C:\\" + "a" * 300
    assert _is_junk._os_path(long_path, "darwin") == long_path
    assert _is_junk._os_path(long_path, "win32") == "\\\\?\\" + long_path
    assert _is_junk._os_path(long_path.encode(), "win32") == b"\\\\?\\" + long_path.encode()
    assert _is_junk._os_path(b"/tmp/x", "linux") == b"/tmp/x"


# --- The unsafe option ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "key"), [("report.bak", "bak"), ("notes.txt~", "*.*~"), ("ARCHIVE.BAK", "bak")]
)
def test_the_unsafe_option_makes_overridable_names_junk(name: str, key: str) -> None:
    """A name that only overridable unsafe rules match is junk with the option alone."""
    verdict = _is_junk._classify_bytes_with(name.encode(), mac(unsafe=True))
    assert verdict.verdict is Verdict.JUNK
    assert verdict.rule is not None
    assert verdict.rule.key == key
    assert not verdict.rule.safe
    assert verdict.rule.overridable
    assert not is_junk_name(name)
    assert is_junk_name(name, unsafe=True)
    # The classification itself is unchanged, and its rule says it is overridable.
    unchanged = classify_name(name)
    assert unchanged.verdict is Verdict.UNSAFE
    assert unchanged.rule is not None
    assert unchanged.rule.overridable


@pytest.mark.parametrize(
    ("name", "key"),
    [
        (".#notes.bak", ".#*"),
        ("~$report.bak", "~$*"),
        (".#notes.txt~", ".#*"),
        ("report.tmp", "tmp"),
        (".VolumeIcon.icns", ".VolumeIcon.icns"),
        # *.swp is not overridable (SOLIDWORKS macros), and refuses the Vim
        # swap of a named file, which the overridable .*.swp matches too.
        (".notes.swp", "*.swp"),
        ("._x.swp", "*.swp"),
    ],
)
def test_the_unsafe_option_fails_closed(name: str, key: str) -> None:
    """A name that any rule that is not overridable matches stays refused, named by that rule."""
    verdict = _is_junk._classify_bytes_with(name.encode(), mac(unsafe=True))
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == key
    assert not verdict.rule.overridable
    assert not is_junk_name(name, unsafe=True)


@pytest.mark.parametrize("name", ["x.temp", "._photo.jpg", ".DS_Store", "main.rs", ""])
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "elsewhere"])
def test_the_unsafe_option_changes_nothing_else(name: str, host: Platform | None) -> None:
    """Junk, companions, describers and unlisted names are as the classification has them."""
    judge = _is_junk._Judge(unsafe=True, host=host, now=time.time_ns())
    assert _is_junk._classify_bytes_with(name.encode(), judge) == _is_junk._classify_bytes(
        name.encode(), host
    )


def built(
    key: str, *, safe: bool, overridable: bool, ages: tuple[int | None, int | None] = (None, None)
) -> Rule:
    """A pattern rule built by hand, of the category backup, with the ages that let it go."""
    return Rule(
        RuleKind.PATTERN,
        key,
        Category.BACKUP,
        safe,
        None,
        overridable=overridable,
        junk_after_hours=ages[0],
        overridable_after_hours=ages[1],
    )


def overridable(rule: Rule) -> bool:
    """Whether a rule is overridable: the condition of the unsafe option alone."""
    return rule.overridable


def test_refusing_rules_are_found_among_the_matches() -> None:
    """The first unsafe rule that does not let go refuses; an exact name decides alone."""
    opened = built("open", safe=False, overridable=True)
    shut = built("shut", safe=False, overridable=False)
    later = built("later", safe=False, overridable=False)
    safe = built("safe", safe=True, overridable=False)
    refusing = _is_junk._refusing_among
    assert refusing(None, [opened, safe], opened, overridable) is None
    assert refusing(None, [opened, shut, later], opened, overridable) is shut
    assert refusing(None, [opened], shut, overridable) is shut
    assert refusing(None, [], None, overridable) is None
    assert refusing(opened, [shut], shut, overridable) is None
    assert refusing(shut, [opened], None, overridable) is shut
    assert refusing(safe, [shut], shut, overridable) is None


def test_the_unsafe_option_judges_files_and_their_neighbours(tmp_path: Path) -> None:
    """An overridable file is junk with the option, and counts as junk beside a describer."""
    backup = tmp_path / "report.bak"
    backup.touch()
    assert not junk_mac(backup)
    assert junk_mac(backup, unsafe=True)
    verdict = classify_mac(backup)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.overridable
    store = tmp_path / ".DS_Store"
    store.touch()
    assert not junk_mac(store)
    assert junk_mac(store, unsafe=True)
    # A companion of the backup is junk once the backup is (its own name ends
    # in .bak too, so the option decides it by its name already).
    companion = tmp_path / "._report.bak"
    companion.touch()
    assert junk_mac(companion, unsafe=True)
    # Fail closed: an Emacs lock beside them is not overridable, and keeps the
    # describer with the option too.
    lock = tmp_path / ".#report.bak"
    lock.touch()
    assert not junk_mac(lock, unsafe=True)
    assert not junk_mac(store, unsafe=True)


# --- The platform rule (decision 7) --------------------------------------------------


def test_the_running_platform_is_read_in_one_place() -> None:
    """_host names macOS for darwin alone; the public judge is made for it."""
    assert _is_junk._host("darwin") is Platform.MACOS
    for platform in ("linux", "win32", "freebsd14", "cygwin"):
        assert _is_junk._host(platform) is None
    assert _is_junk._host() is (Platform.MACOS if MAC else None)
    before = time.time_ns()
    here = _is_junk._Judge.here()
    assert (here.unsafe, here.host) == (False, _is_junk._host())
    assert before <= here.now <= time.time_ns()
    assert _is_junk._Judge.here(unsafe=True).unsafe


def test_protection_applies_where_the_rule_says() -> None:
    """A rule naming no platform is protected everywhere; one naming macOS, there alone."""
    describer = find_filename(".DS_Store")
    assert describer is not None
    everywhere = dataclasses.replace(describer, protected_on=None)
    assert _is_junk._protected_here(everywhere, None)
    assert _is_junk._protected_here(everywhere, Platform.MACOS)
    assert _is_junk._protected_here(describer, Platform.MACOS)
    assert not _is_junk._protected_here(describer, None)


def test_the_macos_metadata_is_protected_on_macos_alone() -> None:
    """A .DS_Store: a describer on macOS, plain junk elsewhere; a ._NAME a companion everywhere.

    Off macOS the ._NAME is read before it goes (decision 14), which its
    name alone cannot settle: by name it is a companion on every platform,
    read off macOS alone.
    """
    protected = _is_junk._classify_bytes(b".DS_Store", Platform.MACOS)
    assert protected.verdict is Verdict.DESCRIBER
    elsewhere_verdict = _is_junk._classify_bytes(b".DS_Store", None)
    assert elsewhere_verdict.verdict is Verdict.JUNK
    assert elsewhere_verdict.rule is protected.rule
    assert protected.rule is not None
    assert protected.rule.protected_on is Platform.MACOS
    # The public classification is that of the platform it runs on.
    assert classify_name(".DS_Store") == (protected if MAC else elsewhere_verdict)
    assert is_junk_name(".DS_Store") is not MAC
    for host in (Platform.MACOS, None):
        companion = _is_junk._classify_bytes(b"._photo.jpg", host)
        assert companion.verdict is Verdict.COMPANION
        assert companion.rule is not None
        assert companion.rule.fork_check is ForkCheck.APPLEDOUBLE
        assert companion.rule.protected_on is Platform.MACOS
        assert _is_junk._fork_checked(companion.rule, host) is (host is None)
    assert classify_name("._photo.jpg").verdict is Verdict.COMPANION
    assert not is_junk_name("._photo.jpg")


@pytest.mark.parametrize("name", [b".AppleDouble", b"@eaDir"])
@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "elsewhere"])
def test_folder_describers_are_protected_everywhere(name: bytes, host: Platform | None) -> None:
    """Netatalk and Synology DSM read .AppleDouble and @eaDir on Linux: protected on every host."""
    verdict = _is_junk._classify_directory_bytes(name, host)
    assert verdict.verdict is Verdict.DESCRIBER
    assert verdict.rule is not None
    assert verdict.rule.protected_on is None


@pytest.mark.parametrize("host", [Platform.MACOS, None], ids=["mac", "elsewhere"])
def test_unsafe_names_are_unsafe_on_every_platform(host: Platform | None) -> None:
    """A companion's guard and every unsafe rule refuse alike on every platform."""
    verdict = _is_junk._classify_bytes(b"._notes.swn", host)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "swn"
    assert _is_junk._unsafe_directory_rule(b".trashes") is not None


def test_files_on_disk_are_judged_for_the_platform_given(tmp_path: Path) -> None:
    """Beside a file that stays, macOS keeps .DS_Store and ._NAME; elsewhere a .DS_Store is junk.

    Off macOS the ._NAME is read (decision 14): an empty file is no
    AppleDouble file read with certainty, so it is kept everywhere.
    """
    touch(tmp_path, "notes.txt")
    store = touch(tmp_path, ".DS_Store")
    companion = touch(tmp_path, "._notes.txt")
    assert _is_junk._classify(store, mac()).verdict is Verdict.DESCRIBER
    assert _is_junk._classify(companion, mac()).verdict is Verdict.COMPANION
    assert _is_junk._classify(store, elsewhere()).verdict is Verdict.JUNK
    assert _is_junk._classify(companion, elsewhere()).verdict is Verdict.COMPANION
    assert not _is_junk._is_junk(store, mac())
    assert _is_junk._is_junk(store, elsewhere())
    # The public functions judge for the platform they run on.
    assert is_junk_file(store) is not MAC
    assert not is_junk_file(companion)
    assert classify(store).is_junk is not MAC
    # A companion of a .DS_Store that is kept on macOS is kept there too, and
    # elsewhere is junk with it.
    of_store = touch(tmp_path, "._.DS_Store")
    assert _is_junk._classify(of_store, mac()).verdict is Verdict.COMPANION
    assert _is_junk._classify(of_store, elsewhere()).verdict is Verdict.JUNK
    # A failure to look answers False whatever the platform.
    assert not _is_junk._is_junk(tmp_path / "missing", elsewhere())


# --- Reading a companion off macOS (decision 14) --------------------------------------


def appledouble_file(fork: bytes | None) -> bytes:
    """An AppleDouble file of one entry: Finder information alone, or a resource fork of ``fork``.

    As the Rust crate's test helper ``appledouble_file``: version 2, the
    filler of macOS, one entry at offset 38.
    """
    entry, content = (9, bytes(32)) if fork is None else (2, fork)
    return (
        (0x0005_1607).to_bytes(4, "big")
        + (0x0002_0000).to_bytes(4, "big")
        + b"Mac OS X        "
        + (1).to_bytes(2, "big")
        + entry.to_bytes(4, "big")
        + (38).to_bytes(4, "big")
        + len(content).to_bytes(4, "big")
        + content
    )


def test_companions_are_read_off_macos(tmp_path: Path) -> None:
    """Off macOS a ._NAME beside a file that stays is junk only if it holds no resource fork.

    The owner's decision 14: none, an empty one, or the placeholder that
    macOS writes, read with certainty; a real fork, a placeholder changed by
    one byte, or anything that is not AppleDouble keeps it. On macOS it is
    never read; by name alone it is a companion everywhere; orphaned, it is
    junk everywhere, without being read. As the Rust crate's
    ``companions_are_read_off_macos``.
    """
    placeholder = appledouble_file(BLANK_FORK)
    nearly = placeholder[:-1] + bytes([placeholder[-1] ^ 1])
    touch(tmp_path, "photo.jpg")
    companion = tmp_path / "._photo.jpg"
    for content, junk in [
        (appledouble_file(None), True),
        (appledouble_file(b""), True),
        (placeholder, True),
        (nearly, False),
        (appledouble_file(b"a real resource fork"), False),
        (b"not AppleDouble", False),
    ]:
        companion.write_bytes(content)
        # Within its quiet period it stays, whatever it holds.
        assert _is_junk._classify(companion, elsewhere()).verdict is Verdict.COMPANION
        off = _is_junk._classify(companion, settled())
        assert off.is_junk is junk, content
        assert off.rule is not None
        assert off.rule.key == "._*"
        assert off.verdict is (Verdict.JUNK if junk else Verdict.COMPANION)
        assert _is_junk._is_junk(companion, settled()) is junk
        assert _is_junk._classify(companion, mac()).verdict is Verdict.COMPANION
        # The public functions judge for the platform they run on, now: a
        # companion just written is within its quiet period.
        assert is_junk_file(companion) is False
    # Orphaned: junk everywhere, never read.
    companion.write_bytes(b"anything")
    (tmp_path / "photo.jpg").unlink()
    for judge in (mac(), elsewhere()):
        assert _is_junk._classify(companion, judge).verdict is Verdict.JUNK


@pytest.mark.skipif(not POSIX or SUPERUSER, reason="needs an ordinary POSIX user")
def test_unreadable_companions_are_kept(tmp_path: Path) -> None:
    """A companion that cannot be read is kept off macOS (the superuser reads every file)."""
    touch(tmp_path, "photo.jpg")
    companion = tmp_path / "._photo.jpg"
    companion.write_bytes(appledouble_file(None))
    companion.chmod(0)
    try:
        assert _is_junk._classify(companion, settled()).verdict is Verdict.COMPANION
    finally:
        companion.chmod(0o644)
    assert _is_junk._classify(companion, settled()).verdict is Verdict.JUNK


def test_forks_are_read_with_certainty() -> None:
    """The reading of a fork: the head, then the placeholder's bytes, every one compared.

    A size that changes in between is not certain; a failure of either read
    is raised, for the caller to keep the companion. As the Rust crate's
    ``forks_are_read_with_certainty``.
    """
    placeholder = appledouble_file(BLANK_FORK)
    calls: list[tuple[int, int]] = []

    def reader(
        *, shrink: bool = False, fail_at: int = 0
    ) -> Callable[[int, int], tuple[bytes, int]]:
        """Read ``placeholder``; report a smaller size after the head, or fail the nth read."""

        def read(offset: int, length: int) -> tuple[bytes, int]:
            """Read part of the placeholder file."""
            calls.append((offset, length))
            if len(calls) == fail_at:
                raise PermissionError(errno.EACCES, "Permission denied")
            size = len(placeholder) - (1 if shrink and offset else 0)
            return placeholder[offset : offset + length], size

        return read

    assert _is_junk._fork_is_empty(reader())
    # The head of HEAD_LIMIT bytes, then the 286 bytes of the fork at 38.
    assert calls == [(0, HEAD_LIMIT), (38, len(BLANK_FORK))]
    calls.clear()
    assert not _is_junk._fork_is_empty(reader(shrink=True))
    for nth in (1, 2):
        calls.clear()
        with pytest.raises(PermissionError):
            _is_junk._fork_is_empty(reader(fail_at=nth))
    # A file read in one look: no fork, or a fork kept, needs no second.
    calls.clear()
    assert _is_junk._fork_is_empty(lambda offset, length: (appledouble_file(None), 70))
    assert not _is_junk._fork_is_empty(lambda offset, length: (b"x", 1))


def test_companions_are_read_by_path_as_regular_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reader of a path reads part of a regular file, and refuses anything else.

    A folder or a device is refused (on POSIX a folder opens, and is no
    regular file; Windows refuses to open it at all); so is a file whose
    path names another object once it is open (a link followed, where the
    system cannot be told not to, or a file put in its place); a path that
    cannot be opened answers that the fork is not known to be empty.
    """
    path = tmp_path / "f"
    path.write_bytes(b"0123456789")
    raw = os.fsencode(path)

    def read(path: bytes, offset: int, length: int) -> tuple[bytes, int]:
        """The bytes and the size that the reader gives."""
        excerpt = _is_junk._read_file(path, offset, length)
        return excerpt.data, excerpt.size

    assert read(raw, 2, 4) == (b"2345", 10)
    assert read(raw, 8, 100) == (b"89", 10)
    assert read(raw, 50, 4) == (b"", 10)
    assert read(raw, 0, 0) == (b"", 10)
    status = os.lstat(raw)
    excerpt = _is_junk._read_file(raw, 0, 1)
    if POSIX:
        assert (excerpt.device, excerpt.inode) == (status.st_dev, status.st_ino)
    with pytest.raises(OSError):  # noqa: PT011 - a folder: not opened, or no regular file
        _is_junk._read_file(os.fsencode(tmp_path), 0, 4)
    if POSIX:
        with pytest.raises(OSError, match=_is_junk.NOT_REGULAR):
            _is_junk._read_file(os.fsencode(os.devnull), 0, 4)
    # A bare name lies in the current directory.
    monkeypatch.chdir(tmp_path)
    assert read(b"f", 0, 3) == (b"012", 10)
    missing = _is_junk._Examined(0, None, None)
    judge = _is_junk._Judge(unsafe=False, host=None, now=time.time_ns())
    assert not _is_junk._content_releases(os.fsencode(tmp_path / "missing"), missing, judge)


@pytest.mark.skipif(not POSIX, reason="needs POSIX links and pipes")
def test_links_and_pipes_are_never_read_as_companions(tmp_path: Path) -> None:
    """A link is not followed, and followed it names another object; a pipe never waits."""
    (tmp_path / "f").write_bytes(appledouble_file(None))
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "f")
    with pytest.raises(OSError):  # noqa: PT011 - ELOOP, or the like, by platform
        _is_junk._read_file(os.fsencode(link), 0, 4)
    pipe = tmp_path / "pipe"
    make_fifo(pipe)
    with pytest.raises(OSError, match=_is_junk.NOT_REGULAR):
        _is_junk._read_file(os.fsencode(pipe), 0, 4)


def test_reads_stop_where_files_end(tmp_path: Path) -> None:
    """A span is read in as many reads as it takes, and stops at the end of the file."""
    path = tmp_path / "f"
    path.write_bytes(b"abcdef")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        assert _is_junk._read_span(descriptor, 1, 3) == b"bcd"
        assert _is_junk._read_span(descriptor, 4, 10) == b"ef"
        assert _is_junk._read_span(descriptor, 9, 10) == b""
        assert _is_junk._read_span(descriptor, 0, 0) == b""
    finally:
        os.close(descriptor)


# --- Files judged by their age (decision 9) ------------------------------------------


def hours(count: int) -> int:
    """A number of hours, in nanoseconds."""
    return count * 3_600 * 1_000_000_000


def test_birth_times_are_read_where_a_status_has_one() -> None:
    """st_birthtime_ns first, then st_birthtime (a float, rounded up), then none at all."""
    exact = SimpleNamespace(st_birthtime_ns=7, st_birthtime=99.0)
    assert _is_junk._birth_ns(exact) == 7
    # A float is rounded up past its own error to the next whole microsecond.
    assert _is_junk._birth_ns(SimpleNamespace(st_birthtime=1.5)) == 1_500_001_000
    assert _is_junk._birth_ns(SimpleNamespace(st_birthtime=2)) == 2_000_001_000
    assert _is_junk._birth_ns(SimpleNamespace()) is None
    assert _is_junk._birth_ns(SimpleNamespace(st_birthtime_ns=None, st_birthtime=None)) is None


def test_birth_times_read_as_floats_never_seem_older() -> None:
    """A birth time read as a float is never earlier than the exact one (the second review).

    The float that Python computes from a time's seconds and nanoseconds
    (``seconds + nanoseconds * 1e-9``, as CPython's ``fill_time`` does) is
    turned back into nanoseconds no earlier than the exact time, and at most
    two units in the float's last place and a microsecond later (1.5
    microseconds in 2026), for every nanosecond of a range of times around
    2026 and at random over the years that a file system records; so the
    package judges a file at most younger than the Rust crate, which reads
    the exact time, never older.
    """
    generator = random.Random(0x2026_1203)  # noqa: S311 - not for secrets
    seconds = [1_796_256_660, *(generator.randrange(0, 2**33) for _ in range(100))]
    for second in seconds:
        nanoseconds = [*range(1_000), *(generator.randrange(10**9) for _ in range(300))]
        for nanosecond in nanoseconds:
            exact = second * 1_000_000_000 + nanosecond
            read_as = second + nanosecond * 1e-9
            read = _is_junk._birth_ns(SimpleNamespace(st_birthtime=read_as))
            assert read is not None
            bound = 2 * math.ceil(math.ulp(read_as) * 1_000_000_000) + 1_000
            assert exact <= read <= exact + bound, (second, nanosecond, read - exact)
            assert read % 1_000 == 0
    assert 2 * math.ulp(1_796_256_660.0) * 1_000_000_000 + 1_000 < 1_500


def test_the_newest_time_decides() -> None:
    """The newest of the times known decides; none known is none; the access time never counts."""
    assert _is_junk._newest([10, None, 20]) == 20
    assert _is_junk._newest([None, None]) is None
    status = SimpleNamespace(
        st_mtime_ns=10, st_ctime_ns=30, st_atime_ns=99, st_birthtime_ns=20, st_birthtime=0.0
    )
    assert _is_junk._newest_of_status(status, windows=False) == 30  # type: ignore[arg-type]
    status = SimpleNamespace(st_mtime_ns=40, st_ctime_ns=30, st_atime_ns=99)
    assert _is_junk._newest_of_status(status, windows=False) == 40  # type: ignore[arg-type]


def test_the_newest_time_on_windows_is_the_same_from_every_status() -> None:
    """On Windows the modification and creation times decide, whichever call read the status.

    ``os.fstat`` gives the change time in ``st_ctime`` from Python 3.12,
    ``os.stat`` and ``os.lstat`` the creation time: a companion read
    through a descriptor seemed changed since it was examined by its name
    whenever the change time was the newest, and was kept, at random (the
    continuous integration of 900306f). The creation time is the birth time
    where the status has one, ``st_ctime`` before Python 3.12 (where every
    status holds the creation time in it); the default is the platform's.
    As the Rust crate's ``age::of_metadata``, whose standard library gives
    no change time there.
    """
    by_name = SimpleNamespace(st_mtime_ns=10, st_ctime_ns=20, st_atime_ns=99, st_birthtime_ns=20)
    read = SimpleNamespace(st_mtime_ns=10, st_ctime_ns=30, st_atime_ns=99, st_birthtime_ns=20)
    for status in (by_name, read):
        assert _is_junk._newest_of_status(status, windows=True) == 20  # type: ignore[arg-type]
    written_later = SimpleNamespace(st_mtime_ns=40, st_ctime_ns=50, st_birthtime_ns=20)
    assert _is_junk._newest_of_status(written_later, windows=True) == 40  # type: ignore[arg-type]
    # Python 3.11: no birth time, and the creation time in st_ctime.
    eleven = SimpleNamespace(st_mtime_ns=10, st_ctime_ns=20, st_atime_ns=99)
    assert _is_junk._newest_of_status(eleven, windows=True) == 20  # type: ignore[arg-type]
    assert _is_junk._newest_of_status(read) == (  # type: ignore[arg-type]
        20 if sys.platform == "win32" else 30
    )


def test_ages_fail_closed() -> None:
    """The age is the time since the newest; a future time, or none, makes a file young.

    A file is old only past a threshold, never at it; a rule without one
    lets no file go by age. As the Rust crate's ``ages_fail_closed``.
    """
    now = hours(10)
    assert _is_junk._age(hours(1), now) == hours(9)
    assert _is_junk._age(now, now) == 0
    assert _is_junk._age(now + 1, now) is None
    assert _is_junk._age(None, now) is None
    nine = hours(9)
    assert _is_junk._older_than(nine, 8)
    assert not _is_junk._older_than(nine, 9), "at the threshold, not past it"
    assert not _is_junk._older_than(nine, 10)
    assert not _is_junk._older_than(nine, None)
    assert not _is_junk._older_than(None, 1)
    judge = mac()
    assert judge.age_of(None) is None
    assert judge.age_of(judge.now - 5) == 5


def test_files_on_disk_have_times(tmp_path: Path) -> None:
    """A file just made has a newest time, and is young."""
    file = tmp_path / "x.tmp"
    file.touch()
    newest = _is_junk._newest_of_status(os.lstat(file))
    assert newest is not None
    judge = mac()
    assert not _is_junk._older_than(judge.age_of(newest), 1)


def test_rules_let_files_go_by_their_age() -> None:
    """A rule lets a file go by its own condition: overridable with the option, or old enough.

    As the Rust crate's test of the same name: with the unsafe option, if
    the rule is overridable or the file is older than its
    overridable-after-hours; without it, if older than its junk-after-hours;
    a file of unknown age is never old enough; the fail-closed rule holds
    across rules, each by its own condition.
    """
    plain = mac()
    allowing = mac(unsafe=True)
    aged = built("aged", safe=False, overridable=False, ages=(720, 48))
    opened = built("open", safe=False, overridable=True)
    shut = built("shut", safe=False, overridable=False)
    for age, without, with_option in [
        (None, False, False),
        (hours(1), False, False),
        (hours(48), False, False),
        (hours(49), False, True),
        (hours(720), False, True),
        (hours(721), True, True),
    ]:
        assert _is_junk._lets_go(aged, plain, age) is without, age
        assert _is_junk._lets_go(aged, allowing, age) is with_option, age
    assert not _is_junk._lets_go(opened, plain, hours(10_000))
    assert _is_junk._lets_go(opened, allowing, None)
    assert not _is_junk._lets_go(shut, allowing, hours(10_000))
    old = hours(721)

    def lets(judge: _is_junk._Judge) -> Callable[[Rule], bool]:
        """Whether a rule lets the old file go, as ``judge`` judges."""
        return lambda rule: _is_junk._lets_go(rule, judge, old)

    refusing = _is_junk._refusing_among
    assert refusing(None, [opened], aged, lets(plain)) is opened
    assert refusing(None, [opened], aged, lets(allowing)) is None
    assert refusing(None, [shut], aged, lets(allowing)) is shut


def test_tmp_files_are_judged_by_their_age() -> None:
    """A .tmp is unsafe by name alone, and junk once old enough: 720 hours, 48 with the option.

    An Office owner file of the same extension never is; whether a verdict
    rested on the age is told apart. As the Rust crate's test of the same
    name.
    """
    plain = mac()
    allowing = mac(unsafe=True)
    name = b"setup.TMP"
    verdict = _is_junk._classify_bytes_with(name, allowing)
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "tmp"
    for age, without, with_option in [
        (None, False, False),
        (hours(47), False, False),
        (hours(49), False, True),
        (hours(721), True, True),
    ]:
        assert _is_junk._classify_aged(name, plain, age).is_junk is without, age
        assert _is_junk._classify_aged(name, allowing, age).is_junk is with_option, age
        assert _is_junk._junk_by_age(name, plain, age) is without, age
    old = _is_junk._classify_aged(name, plain, hours(721))
    assert old.verdict is Verdict.JUNK
    assert old.rule is not None
    assert old.rule.key == "tmp"
    assert not old.rule.safe
    # The Office owner file ~$*, not overridable and of no age, refuses an
    # old ~$x.tmp, with the option too.
    owner = _is_junk._classify_aged(b"~$x.tmp", allowing, hours(10_000))
    assert owner.verdict is Verdict.UNSAFE
    assert owner.rule is not None
    assert owner.rule.key == "~$*"
    # A name that is junk without an age does not rest on it.
    assert not _is_junk._junk_by_age(b"a.temp", plain, hours(721))
    assert not _is_junk._junk_by_age(b"a.bak", allowing, hours(721))


def test_files_on_disk_are_judged_with_their_age(tmp_path: Path) -> None:
    """A .tmp on disk is judged by its own age: young now, old to a judge some days later.

    A file's change time cannot be set back, so the judge's clock is set
    forward instead; the public functions, which read the clock now, find
    a file just made young.
    """
    tmp = tmp_path / "setup.tmp"
    tmp.touch()
    assert not is_junk_file(tmp)
    assert not is_junk_file(tmp, unsafe=True)
    later = dataclasses.replace(mac(), now=mac().now + hours(721))
    assert _is_junk._classify(tmp, later).is_junk
    soon = dataclasses.replace(mac(unsafe=True), now=mac().now + hours(49))
    assert _is_junk._is_junk(tmp, soon)
    assert not _is_junk._is_junk(tmp, dataclasses.replace(soon, unsafe=False))
    # Old, beside a describer: it counts as junk there, as in the Rust crate.
    store = tmp_path / ".DS_Store"
    store.touch()
    assert not _is_junk._is_junk(store, mac())
    assert _is_junk._is_junk(store, later)


def test_describers_are_released_by_their_whole_folder() -> None:
    """A describer goes once nothing it may describe is left; in a cleaning, no folder may stay.

    As the Rust crate's ``describer_released``: other describers, junk
    files, companions of nothing that stays and junk folders let it go;
    anything else keeps it; with folders_stay, any other folder keeps it.
    """
    judge = mac()
    neighbour = _is_junk._Neighbour

    def released(entries: list[_is_junk._Neighbour], *, folders_stay: bool = False) -> bool:
        """Whether the .DS_Store among ``entries`` may go."""
        return _is_junk._describer_released(b".DS_Store", entries, judge, folders_stay=folders_stay)

    store = neighbour(b".DS_Store", FileKind.REGULAR_FILE, None)
    junk = neighbour(b"a.temp", FileKind.REGULAR_FILE, None)
    kept = neighbour(b"notes.txt", FileKind.REGULAR_FILE, None)
    orphan = neighbour(b"._gone.jpg", FileKind.REGULAR_FILE, None)
    own = neighbour(b"._.DS_Store", FileKind.REGULAR_FILE, None)
    companion = neighbour(b"._notes.txt", FileKind.REGULAR_FILE, None)
    junk_folder = neighbour(b"__pycache__", FileKind.DIRECTORY, None)
    folder = neighbour(b"Photos", FileKind.DIRECTORY, None)
    old_tmp = neighbour(b"x.tmp", FileKind.REGULAR_FILE, judge.now, judge.now - hours(721))
    young_tmp = neighbour(b"y.tmp", FileKind.REGULAR_FILE, judge.now, judge.now)
    assert released([store])
    assert released([store, junk, orphan, own, junk_folder, old_tmp])
    assert not released([store, kept])
    assert not released([store, kept, companion])
    assert not released([store, companion, kept])
    assert not released([store, folder])
    assert not released([store, young_tmp])
    assert not released([store, junk_folder], folders_stay=True)
    assert released([store, junk, old_tmp], folders_stay=True)
    # A companion whose name names no file (the bare prefix) keeps it.
    bare = neighbour(b"._", FileKind.REGULAR_FILE, None)
    assert not released([store, bare])
    # Old by its modification time, new by its change time: old (decision
    # 15), unless the reboot list cannot be read, when the newest time
    # decides, and it is young.
    judge = dataclasses.replace(mac(), age_by="newest")
    assert not released([store, old_tmp])


# --- Decision 15: the age by the modification time, and Windows' reboot list -------------


def test_ages_are_reckoned_from_the_last_modification() -> None:
    """A file's age is that of its last modification; the newest of its times where the list fails.

    Where the list of reboot operations of Windows cannot be read, the
    newest of the times decides (it fails closed), and a judge is never
    moved back; a modification in the future is young, and none known
    too. As the Rust crate's ``ages_are_reckoned_from_the_last_modification``.
    """
    judge = mac()
    old = judge.now - hours(1_000)
    assert judge.age_from(old, judge.now) == hours(1_000)
    fallen_back = judge.reckoning("newest")
    assert fallen_back.age_from(old, judge.now) == 0
    assert fallen_back.reckoning("modified").age_by == "newest"
    assert judge.reckoning("modified") is judge
    assert judge.age_from(judge.now + hours(1), None) is None
    assert judge.age_from(None, old) is None
    assert judge.age_of(None) is None


def test_copies_keep_their_age(tmp_path: Path) -> None:
    """A file last modified long ago is old, though it was created and changed just now.

    A copy keeps its modification time: judged on disk, its age is that of
    its modification alone, unless the list of reboot operations cannot be
    read. As the Rust crate's ``copies_keep_their_age``.
    """
    copy = tmp_path / "report.tmp"
    copy.write_bytes(b"")
    long_ago = time.time() - 721 * 3_600
    os.utime(copy, (long_ago, long_ago))
    status = os.lstat(copy)
    assert _is_junk._modified_of_status(status) == status.st_mtime_ns
    judge = _is_junk._Judge.here()
    assert _is_junk._classify(copy, judge).is_junk
    assert not _is_junk._classify(copy, judge.reckoning("newest")).is_junk


def test_files_on_the_reboot_list_are_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file on the list of reboot operations is found by its identity, or by its final path.

    Not where the list is empty, nor where neither matches; a file whose
    identity and final path cannot be had is taken to be listed. The reading of a
    companion by path refuses a path without a name, and looks for a bare
    name in the current folder. As the Rust crate's
    ``files_on_the_reboot_list_are_found``.
    """
    file = tmp_path / "nsa1.tmp"
    file.write_bytes(b"")
    identity = _remove_empty._identity_at(file)
    by_identity = _pending._Pending.of(["x"], lambda _path: identity)
    assert _is_junk._held_for_restart(by_identity, file)
    by_path = _pending._Pending.of([os.path.realpath(file)], lambda _path: None)
    assert _is_junk._held_for_restart(by_path, file)
    elsewhere_listed = _pending._Pending.of(["x"], lambda _path: None)
    assert not _is_junk._held_for_restart(elsewhere_listed, file)
    assert not _is_junk._held_for_restart(_pending._NO_PENDING, file)
    # A file of which neither the identity nor the final path can be had
    # cannot be told from a listed one: taken to be listed (it fails closed).
    assert _remove_empty._identity_at(tmp_path / "missing") == _pending.UNKNOWN
    assert _is_junk._held_for_restart(by_identity, tmp_path / "missing")
    # The reading of a companion by path.
    with pytest.raises(OSError):  # noqa: PT011 - no name to read
        _is_junk._read_file(b"/", 0, 4)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(OSError):  # noqa: PT011 - not there
        _is_junk._read_file(b"no-such-file.jetsam", 0, 4)
    # The public functions: no list off Windows, so a junk file is junk.
    assert is_junk_file(file.with_name("a.temp")) is False
    (tmp_path / "a.temp").write_bytes(b"")
    assert is_junk_file(tmp_path / "a.temp")
    assert classify(tmp_path / "a.temp").is_junk


def test_only_regular_files_are_read_as_companions(tmp_path: Path) -> None:
    """The one test of every reading of a companion refuses what is no regular file.

    In the words of the Rust crate's, on every platform: a folder's status
    is refused, a regular file's is not.
    """
    with pytest.raises(OSError, match=_is_junk.NOT_REGULAR):
        _is_junk._regular(os.stat(tmp_path), "folder")
    file = tmp_path / "f"
    file.write_bytes(b"")
    _is_junk._regular(os.stat(file), "f")


# --- Decision 15, as amended: the verdict of a file that the list names ------------------


def nt_listed(path: str | os.PathLike[str]) -> str:
    r"""``path`` as Windows' list of reboot operations names it: an NT path on Windows.

    ``\??\`` before the path (a verbatim ``\\?\`` taken off first); elsewhere,
    where no system has the list and only the tests give one, the path as
    written. As the Rust crate's ``listing`` helpers write it.
    """
    text = os.fspath(path)
    if POSIX:
        return text
    return "\\??\\" + (text[4:] if text.startswith("\\\\?\\") else text)


def listing_of(folder: Path, names: list[str]) -> _pending._Pending:
    """The list of reboot operations that names the files ``names`` of ``folder``.

    As the system would name them (by their paths), each examined and
    resolved as for the system's own list
    (:func:`~junk_cleaner._pending._prepare`). As the Rust crate's
    ``listing_of``.
    """
    paths = [nt_listed(folder.joinpath(*name.split("/"))) for name in names]
    listed, _age_by = _pending._prepare(_remove_empty._default_backend(), paths)
    return listed


def test_listed_files_are_pending_a_restart(tmp_path: Path) -> None:
    """A file on the list of reboot operations is pending a restart, whatever its name or age.

    The owner's decision 15, as amended: an old ``.tmp``, a name that no
    rule matches, an unsafe name even with the unsafe option, on every
    platform judged. The companion of a listed junk file stays a companion,
    and a describer beside one stays; not listed, the same files are judged
    by their names. A folder is no regular file, list or not. As the Rust
    crate's ``listed_files_are_pending_a_restart``.
    """
    (tmp_path / "d").mkdir()
    names = ["report.tmp", "notes.txt", "report.bak", "a.temp", "._a.temp"]
    for name in [*names, "d/.DS_Store", "d/b.temp"]:
        (tmp_path / name).write_bytes(b"")
    # Judged long after the files were made, so that the .tmp is old.
    plain = dataclasses.replace(mac(), now=time.time_ns() + hours(2_000))
    allowing = dataclasses.replace(plain, unsafe=True)
    none = _pending._NO_PENDING

    def judged(name: str, judge: _is_junk._Judge, pending: _pending._Pending) -> NameVerdict:
        """The verdict on the file ``name`` of the folder, as ``judge`` judges, with ``pending``."""
        return _is_junk._classify(tmp_path.joinpath(*name.split("/")), judge, pending)

    # Not listed: the names decide.
    assert judged("report.tmp", plain, none).is_junk
    assert judged("notes.txt", plain, none).verdict is Verdict.UNLISTED
    assert judged("report.bak", plain, none).verdict is Verdict.UNSAFE
    assert judged("report.bak", allowing, none).is_junk
    assert judged("._a.temp", plain, none).is_junk
    assert judged("d/.DS_Store", plain, none).is_junk
    # Listed: pending a restart, whatever the name, the age or the options give.
    listed = listing_of(tmp_path, ["report.tmp", "notes.txt", "report.bak", "a.temp"])
    for name in ["report.tmp", "notes.txt", "report.bak", "a.temp"]:
        for judge in (plain, allowing, elsewhere()):
            verdict = judged(name, judge, listed)
            assert verdict == NameVerdict(Verdict.PENDING_REBOOT, None), name
            assert not verdict.is_junk
    # The companion of a listed junk file stays: its file does.
    assert judged("._a.temp", plain, listed).verdict is Verdict.COMPANION
    # A describer beside a listed junk file stays: it describes it.
    beside = listing_of(tmp_path / "d", ["b.temp"])
    assert judged("d/.DS_Store", plain, beside).verdict is Verdict.DESCRIBER
    assert judged("d/b.temp", plain, beside).verdict is Verdict.PENDING_REBOOT
    # A folder is not judged by the list: it is no regular file.
    with pytest.raises(NotAFileError):
        _is_junk._classify(tmp_path / "d", plain, beside)


def test_verdicts_refuse_removals_for_their_reasons() -> None:
    """A listed file is never junk and has no rule; each verdict refuses for its own reason.

    Or does not: a junk file, a companion and a describer let a removal
    pass (whatever they describe must pass the removal's check itself).
    The one mapping knows every verdict that refuses. As the Rust crate's
    ``verdicts_refuse_removals_for_their_reasons``.
    """
    listed = NameVerdict(Verdict.PENDING_REBOOT, None)
    assert not listed.is_junk
    assert listed.rule is None
    assert _is_junk._refusal(listed) is NonJunkReason.PENDING_REBOOT
    assert _is_junk._refusal(classify_name("main.rs")) is NonJunkReason.UNLISTED
    refused = classify_name("Cargo.lock")
    assert refused.verdict is Verdict.UNSAFE
    assert _is_junk._refusal(refused) is NonJunkReason.UNSAFE
    for verdict in (classify_name("a.temp"), classify_name("._a.temp"), name_mac(".DS_Store")):
        assert verdict.rule is not None
        assert _is_junk._refusal(verdict) is None, verdict
    passing = {Verdict.JUNK, Verdict.COMPANION, Verdict.DESCRIBER}
    assert set(_is_junk._REFUSALS) == set(Verdict) - passing


def test_the_public_judgements_consult_the_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``classify`` and ``is_junk_file`` read the list, and a file it names is pending a restart.

    The system's list injected (only Windows has one, and only an
    administrator may write it): a listed junk file is pending a restart,
    with or without the unsafe option, and its neighbour that is not listed
    is junk. Where neither the identity nor the final path of a file can be
    had, a list that names anything takes it to be named (it fails closed).
    """
    listed_file = tmp_path / "a.temp"
    other = tmp_path / "b.temp"
    for file in (listed_file, other):
        file.write_bytes(b"")
    listed = listing_of(tmp_path, ["a.temp"])
    monkeypatch.setattr(_remove_empty, "_pending_here", lambda: (listed, "modified"))
    assert classify(listed_file) == NameVerdict(Verdict.PENDING_REBOOT, None)
    assert not is_junk_file(listed_file)
    assert not is_junk_file(listed_file, unsafe=True)
    assert classify(other).is_junk
    assert is_junk_file(other)
    # A list that names something else: a file known by its identity, or
    # by its final path, is not named.
    elsewhere_listed = listing_of(tmp_path, ["elsewhere.tmp"])
    monkeypatch.setattr(_remove_empty, "_pending_here", lambda: (elsewhere_listed, "modified"))
    assert is_junk_file(other)
    monkeypatch.setattr(_remove_empty, "_identity_at", lambda _path: _pending.UNKNOWN)
    assert is_junk_file(other)

    def unresolvable(path: Any, *, strict: bool = False) -> str:
        """No final path can be had."""
        del path, strict
        raise OSError(errno.EIO, "unresolvable")

    # Neither can be had: taken to be named.
    monkeypatch.setattr(os.path, "realpath", unresolvable)
    assert classify(other).verdict is Verdict.PENDING_REBOOT
    assert not is_junk_file(other)


#: An hour, and a day, in nanoseconds.
HOUR_NS = 3_600 * 1_000_000_000
DAY_NS = 24 * HOUR_NS


def test_filetimes_that_name_no_time_are_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Windows a time at or before 1st January 1601 is unknown: a FILETIME of 0, or of 2**63.

    Elsewhere every time is a time. Finding F6 of the review of 0.4.0; as the
    Rust crate's ``filetimes_that_name_no_time_are_unknown``.
    """
    epoch = -11_644_473_600 * 1_000_000_000
    monkeypatch.setattr(_is_junk, "_FILETIMES", True)
    assert _is_junk._known(None) is None
    assert _is_junk._known(epoch) is None
    assert _is_junk._known(epoch - 1) is None
    assert _is_junk._known(epoch + 1) == epoch + 1
    assert _is_junk._known(0) == 0

    class Status:
        """A status whose every time is the epoch of a FILETIME."""

        st_mtime_ns = epoch
        st_ctime_ns = epoch
        st_birthtime_ns = epoch

    status = cast("os.stat_result", Status())
    assert _is_junk._modified_of_status(status) is None
    assert _is_junk._newest_of_status(status) is None
    monkeypatch.setattr(_is_junk, "_FILETIMES", False)
    assert _is_junk._known(epoch) == epoch
    assert _is_junk._modified_of_status(status) == epoch


def test_the_classification_takes_its_times_where_the_removal_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With an engine (Windows), a file's times are the engine's; without one, its status's.

    The engine gives the change time of ``FileBasicInfo``, which no
    ``os.stat`` gives, so that the classification and a removal reckon one
    age (finding F5 of the review of 0.4.0); where the engine cannot read
    them, both are unknown, and the file is young. As the Rust crate's
    ``the_classification_takes_its_times_where_the_removal_does``.
    """
    file = touch(tmp_path, "report.tmp")
    status = os.lstat(file)
    raw = os.fsencode(file)
    assert _is_junk._times_of(raw, status, None) == (
        _is_junk._modified_of_status(status),
        _is_junk._newest_of_status(status),
    )
    assert _is_junk._times_of(raw, status, lambda path: (1, 2)) == (1, 2)

    def failing(path: str) -> tuple[int | None, int | None]:
        """An engine that cannot read the path."""
        raise PermissionError(13, "denied", path)

    assert _is_junk._times_of(raw, status, failing) == (None, None)
    # The classification asks the engine for the file, and for its neighbours.
    now = time.time_ns()
    long_ago = now - 40 * DAY_NS
    asked: list[str] = []

    def old(path: str) -> tuple[int | None, int | None]:
        """Every file was last written long ago, and changed long ago."""
        asked.append(os.path.basename(path))
        return long_ago, long_ago

    monkeypatch.setattr(_is_junk, "_time_engine", lambda: old)
    assert classify_mac(file).verdict is Verdict.JUNK
    touch(tmp_path, ".DS_Store")
    assert classify_mac(tmp_path / ".DS_Store").verdict is Verdict.JUNK
    assert sorted(set(asked)) == [".DS_Store", "report.tmp"]
    monkeypatch.setattr(_is_junk, "_time_engine", lambda: failing)
    assert classify_mac(file).verdict is Verdict.UNSAFE
    assert classify_mac(tmp_path / ".DS_Store").verdict is Verdict.DESCRIBER


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Windows system itself")
def test_the_classification_reads_the_change_time_of_windows(tmp_path: Path) -> None:
    """On Windows the classification's times are the engine's, the change time included.

    A ``.tmp`` whose last write time is set long ago, through the system,
    has a fresh change time: old by its modification, young by the newest
    of its times, as the removal reckons it.
    """
    file = touch(tmp_path, "report.tmp")
    long_ago = time.time() - 40 * 24 * 3_600
    os.utime(file, (long_ago, long_ago))
    engine = _is_junk._time_engine()
    assert engine is not None
    modified, newest = engine(str(file))
    assert modified is not None
    assert newest is not None
    assert newest - modified > 39 * DAY_NS
    judge = mac()
    assert _is_junk._classify(file, judge).verdict is Verdict.JUNK
    assert _is_junk._classify(file, judge.reckoning("newest")).verdict is Verdict.UNSAFE


def test_the_unsafe_option_is_suspended_while_the_list_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """While the list of reboot operations cannot be read, only safe junk goes.

    The overridable rules (``*.bak``) and the unsafe option's age of a
    ``.tmp`` (2 days) are suspended; the safe junk and the ``.tmp`` older
    than 30 days still go. The public judgements read the list once, and
    say False (finding R1 of the review of 0.4.0). As the Rust crate's
    ``the_unsafe_option_is_suspended_while_the_list_cannot_be_read``.
    """
    allowing = mac(unsafe=True)
    suspended = allowing.reckoning("newest")
    assert allowing.allows_unsafe
    assert not allowing.unsafe_suspended
    assert not suspended.allows_unsafe
    assert suspended.unsafe_suspended
    assert not mac().reckoning("newest").unsafe_suspended
    lifted = suspended.lifted()
    assert lifted.allows_unsafe
    assert lifted.age_by == "newest-lifted"
    assert allowing.lifted() is allowing
    assert lifted.age_from(1, 2) == suspended.age_from(1, 2)
    backup = touch(tmp_path, "report.bak")
    assert _is_junk._classify(backup, allowing).verdict is Verdict.JUNK
    assert _is_junk._classify(backup, suspended).verdict is Verdict.UNSAFE
    assert _is_junk._classify(touch(tmp_path, "a.temp"), suspended).verdict is Verdict.JUNK
    tmp = touch(tmp_path, "report.tmp")
    three_days = dataclasses.replace(allowing, now=time.time_ns() + 3 * DAY_NS)
    assert _is_junk._classify(tmp, three_days).verdict is Verdict.JUNK
    assert _is_junk._classify(tmp, three_days.reckoning("newest")).verdict is Verdict.UNSAFE
    forty_days = dataclasses.replace(suspended, now=time.time_ns() + 40 * DAY_NS)
    assert _is_junk._classify(tmp, forty_days).verdict is Verdict.JUNK
    # The public judgements, the list unreadable.
    monkeypatch.setattr(_remove_empty, "_system_reboot_list", lambda: None)
    assert not is_junk_file(backup, unsafe=True)
    assert is_junk_file(tmp_path / "a.temp", unsafe=True)
    monkeypatch.setattr(_remove_empty, "_system_reboot_list", list)
    assert is_junk_file(backup, unsafe=True)


def test_refusals_say_that_the_unsafe_option_is_suspended() -> None:
    """An unsafe file that the suspended option would have let go is refused for that reason.

    Every other refusal is as :func:`_refusal` gives it: an unsafe file that
    the option would not let go either (an Emacs lock), and every file when
    the option is not suspended, or not given. As the Rust crate's
    ``refusals_say_that_the_unsafe_option_is_suspended``.
    """
    suspended = mac(unsafe=True).reckoning("newest")
    refusal = _is_junk._refusal_for
    for name, judge, reason in (
        (b"report.bak", suspended, NonJunkReason.UNSAFE_SUSPENDED),
        (b"report.bak", mac(unsafe=True), None),
        (b"report.bak", mac().reckoning("newest"), NonJunkReason.UNSAFE),
        (b".#report.bak", suspended, NonJunkReason.UNSAFE),
        (b"Cargo.lock", suspended, NonJunkReason.UNSAFE),
        (b"main.rs", suspended, NonJunkReason.UNLISTED),
        (b"a.temp", suspended, None),
    ):
        verdict = _is_junk._classify_aged(name, judge, None)
        assert refusal(verdict, name, judge, None) is reason, name
    tmp = b"report.tmp"
    three_days = 3 * DAY_NS
    verdict = _is_junk._classify_aged(tmp, suspended, three_days)
    assert refusal(verdict, tmp, suspended, three_days) is NonJunkReason.UNSAFE_SUSPENDED
    assert refusal(verdict, tmp, suspended, HOUR_NS) is NonJunkReason.UNSAFE
