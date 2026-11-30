# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of is_junk_file, classify and classify_name: the cases of the brief,
# mirrored from the Rust crate, and the edge cases of links, special files,
# permissions, names and the order in which rules decide.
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

"""Tests of junk_cleaner._is_junk."""

from __future__ import annotations

import errno
import os
import socket
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    Category,
    FileKind,
    JunkCleanerIOError,
    NameVerdict,
    NotAFileError,
    PathNotFoundError,
    Rule,
    RuleKind,
    Verdict,
    _is_junk,
    classify,
    classify_directory_name,
    classify_name,
    is_junk_file,
    is_junk_name,
)

POSIX = os.name == "posix"


def touch(directory: Path, name: str) -> Path:
    """Create an empty regular file and return its path."""
    path = directory / name
    path.write_bytes(b"")
    return path


# --- The brief ----------------------------------------------------------------


def test_tmp_file_is_junk(tmp_path: Path) -> None:
    """Brief: a .tmp file is junk."""
    assert is_junk_file(touch(tmp_path, "report.tmp"))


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
    path = tmp_path / "absent.tmp"
    assert not is_junk_file(path)
    with pytest.raises(PathNotFoundError) as caught:
        classify(path)
    assert caught.value.filename == str(path)
    assert isinstance(caught.value, FileNotFoundError)
    with pytest.raises(PathNotFoundError):
        classify("")


def test_directory_is_not_junk(tmp_path: Path) -> None:
    """Brief: a directory is not junk, even one named like junk."""
    sub = tmp_path / "cache.tmp"
    sub.mkdir()
    assert not is_junk_file(sub)
    with pytest.raises(NotAFileError) as caught:
        classify(sub)
    assert caught.value.kind is FileKind.DIRECTORY
    assert str(caught.value) == f"not a regular file: '{sub}' is a directory"


@pytest.mark.parametrize("name", ["upper.TMP", "mixed.Tmp", "lower.tmp"])
def test_extension_case_is_ignored(tmp_path: Path, name: str) -> None:
    """Brief: extensions match regardless of case."""
    assert is_junk_file(touch(tmp_path, name))


# --- Edge cases -----------------------------------------------------------------


def test_filename_case_matters(tmp_path: Path) -> None:
    """File names match case-sensitively (separate folders for case-insensitive disks)."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert is_junk_file(touch(tmp_path / "a", ".DS_Store"))
    assert not is_junk_file(touch(tmp_path / "b", ".ds_store"))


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
    [(".tmp", False), (".cache.tmp", True), ("README", False), ("trailing.", False)],
)
def test_dotfiles_and_extensionless_files(tmp_path: Path, name: str, *, junk: bool) -> None:
    """Dotfiles are junk only by name, pattern or a second dot; no extension, no junk."""
    assert is_junk_file(touch(tmp_path, name)) is junk


def test_path_through_a_file_does_not_exist(tmp_path: Path) -> None:
    """A path running through a file does not exist."""
    file = touch(tmp_path, "plain.tmp")
    with pytest.raises(PathNotFoundError):
        classify(file / "child.tmp")


def test_paths_of_every_type_are_accepted(tmp_path: Path) -> None:
    """Paths may be str, bytes or path-like objects."""
    path = touch(tmp_path, "a.tmp")
    assert is_junk_file(str(path))
    assert is_junk_file(os.fsencode(path))
    assert is_junk_file(path)


def test_nul_in_a_path_is_an_io_error(tmp_path: Path) -> None:
    """A path holding NUL cannot be asked about; it is an I/O error, not junk."""
    with pytest.raises(JunkCleanerIOError) as caught:
        classify(str(tmp_path / "a\0b.tmp"))
    assert caught.value.errno == errno.EINVAL
    assert not is_junk_file(str(tmp_path / "a\0b.tmp"))


@pytest.mark.skipif(not POSIX, reason="needs POSIX links, pipes and sockets")
def test_links_and_special_files_are_never_junk(tmp_path: Path) -> None:
    """Links (live or dangling), pipes and sockets are never junk."""
    target = touch(tmp_path, "target.tmp")
    for name, destination in [("link.tmp", target), ("dangling.tmp", tmp_path / "nowhere")]:
        link = tmp_path / name
        link.symlink_to(destination)
        assert not is_junk_file(link)
        with pytest.raises(NotAFileError) as caught:
            classify(link)
        assert caught.value.kind is FileKind.SYMLINK
    fifo = tmp_path / "pipe.tmp"
    os.mkfifo(fifo)
    with pytest.raises(NotAFileError) as caught:
        classify(fifo)
    assert caught.value.kind is FileKind.FIFO
    # Unix-domain socket paths are limited to about 100 bytes, so a short
    # relative name is bound from inside the directory.
    previous = Path.cwd()
    os.chdir(tmp_path)
    try:
        with socket.socket(socket.AF_UNIX) as server:
            server.bind("sock.tmp")
            with pytest.raises(NotAFileError) as caught:
                classify(tmp_path / "sock.tmp")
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


@pytest.mark.skipif(not POSIX or os.geteuid() == 0, reason="needs an ordinary POSIX user")
def test_permission_errors_are_reported(tmp_path: Path) -> None:
    """A file that cannot be examined is an I/O error, and not junk."""
    locked = tmp_path / "locked"
    locked.mkdir()
    inside = touch(locked, "inside.tmp")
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
    junk = os.fsencode(tmp_path) + b"/\xff\xfe.tmp"
    other = os.fsencode(tmp_path) + b"/\xff\xfe.py"
    for path in (junk, other):
        with open(path, "wb"):
            pass
    assert is_junk_file(junk)
    assert not is_junk_file(other)


# --- Unit tests of the pieces -----------------------------------------------------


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
    assert _is_junk._extension(name) == expected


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
    """Pattern matching, with the same cases as the Rust crate."""
    assert _is_junk._glob_matches(glob.encode(), name.encode()) is expected


def test_the_most_specific_rule_decides() -> None:
    """Exact names outrank patterns; unsafe patterns outrank safe ones; extensions last."""
    rule = classify_name(".DS_Store").rule
    assert rule is not None
    assert rule.kind is RuleKind.FILENAME
    verdict = classify_name("~$x.tmp")
    assert verdict.verdict is Verdict.UNSAFE
    assert verdict.rule is not None
    assert verdict.rule.key == "~$*"
    assert classify_name("x.tmp").is_junk
    assert classify_name("x.py") == NameVerdict(Verdict.UNLISTED, None)
    assert classify_name(b"") == NameVerdict(Verdict.UNLISTED, None)
    assert is_junk_name("x.TMP")
    assert not is_junk_name("x.lock")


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


def fake_status(mode: int, attributes: int = 0) -> os.stat_result:
    """A stat result with the given mode (and Windows attributes, when given)."""
    status = os.stat_result((mode, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    if not attributes:
        return status

    class WindowsStatus:
        """A stand-in for a Windows stat result with file attributes."""

        st_mode = mode
        st_file_attributes = attributes

    return WindowsStatus()  # type: ignore[return-value]


@pytest.mark.parametrize(
    ("mode", "attributes", "kind"),
    [
        (stat.S_IFREG, 0, FileKind.REGULAR_FILE),
        (stat.S_IFDIR, 0, FileKind.DIRECTORY),
        (stat.S_IFLNK, 0, FileKind.SYMLINK),
        (stat.S_IFIFO, 0, FileKind.FIFO),
        (stat.S_IFSOCK, 0, FileKind.SOCKET),
        (stat.S_IFCHR, 0, FileKind.CHAR_DEVICE),
        (stat.S_IFBLK, 0, FileKind.BLOCK_DEVICE),
        (0o160000, 0, FileKind.OTHER),  # S_IFWHT, a whiteout.
        (stat.S_IFDIR, stat.FILE_ATTRIBUTE_REPARSE_POINT, FileKind.REPARSE_POINT),
        (stat.S_IFLNK, stat.FILE_ATTRIBUTE_REPARSE_POINT, FileKind.SYMLINK),
    ],
)
def test_kinds_are_read_from_modes(mode: int, attributes: int, kind: FileKind) -> None:
    """Every kind, including those no test can create on this system."""
    assert _is_junk._kind_of(fake_status(mode, attributes)) is kind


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


# --- Companions and directory names ------------------------------------------


def test_companions_resolve_against_their_files(tmp_path: Path) -> None:
    """A companion is junk once its file is gone, and kept while it is there."""
    companion = touch(tmp_path, "._photo.jpg")
    assert classify_name("._photo.jpg").verdict is Verdict.COMPANION
    assert not is_junk_name("._photo.jpg")
    assert is_junk_file(companion)
    touch(tmp_path, "photo.jpg")
    assert classify(companion).verdict is Verdict.COMPANION
    assert not is_junk_file(companion)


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
    assert classify(companion).verdict is Verdict.COMPANION


@pytest.mark.skipif(not POSIX, reason="needs POSIX links and pipes")
def test_companions_of_special_files_are_kept(tmp_path: Path) -> None:
    """Only a missing file, a junk file or a junk folder releases a companion."""
    touch(tmp_path, "target.txt")
    (tmp_path / "link").symlink_to(tmp_path / "target.txt")
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "@eaDir").mkdir()
    (tmp_path / "Photos").mkdir()
    for name, junk in [("link", False), ("pipe", False), ("@eaDir", True), ("Photos", False)]:
        assert is_junk_file(touch(tmp_path, f"._{name}")) is junk, name


def test_directory_names_are_classified() -> None:
    """Directory names follow the directory rules only."""
    assert classify_directory_name("@eaDir").is_junk
    assert classify_directory_name(b".AppleDouble").is_junk
    assert classify_directory_name(".Trashes").verdict is Verdict.UNSAFE
    assert classify_directory_name(".DS_Store").verdict is Verdict.UNLISTED
    assert classify_name("@eaDir").verdict is Verdict.UNLISTED
