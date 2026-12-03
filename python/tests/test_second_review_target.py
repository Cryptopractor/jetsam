# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Tests of the fixes of the second review of 0.4.0 that concern the target
# and the package's own words (those of the companions are in
# test_second_review.py): what a signal handler raises propagates, the
# data volume's paths as the C library gives them (F7), a link to a file
# given with a trailing separator (F11), the look-ups of names that cannot be
# encoded (P1), paths deeper than macOS can report, one wording for a path
# that cannot be encoded, and the folders of the system refused before the
# target is listed.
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

"""Tests of the second review's fixes of the target and of the package's words, as the crate's."""

from __future__ import annotations

import errno
import functools
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from junk_cleaner import (
    FileKind,
    JunkCleanerIOError,
    NotADirectoryError,
    PathNotFoundError,
    Platform,
    check_clean,
    check_removable,
    classify,
    clean_dir,
    find_directory,
    find_extension,
    find_filename,
    is_junk_file,
    remove_empty_dir,
)
from junk_cleaner._clean_dir import _SYSTEM_VOLUME_CLEANED, _clean, _clean_root, _SystemRoot
from junk_cleaner._is_junk import UNENCODABLE, _Judge
from junk_cleaner._pending import _NO_PENDING
from junk_cleaner._remove_empty import (
    _TOO_LONG,
    _UNLOCATED,
    _as_realpath_names,
    _canonical,
    _encodable,
    _io_error,
    _path_error,
    _unlocated,
)
from junk_cleaner._system_folders import Protected, examine, folder_words
from junk_cleaner.exceptions import _foreign
from test_remove_empty import BACKENDS, tree

# --- What a signal handler raises -----------------------------------------------------


def test_foreign_errors_are_told_from_failures(tmp_path: Path) -> None:
    """What a signal handler raises is told from what the system and the standard library raise.

    A ``TimeoutError`` without an error number, with words or without, and
    an ``OSError()`` without arguments propagate; an error that carries
    words alone (as Windows' ``realpath`` raises for a NUL in a path), an
    error number, or a ``ValueError`` never does (the second review of
    0.4.0: Windows' error for a NUL was taken for an interrupt).
    """
    assert _foreign(TimeoutError())
    assert _foreign(TimeoutError("timed out"))
    assert _foreign(OSError())
    assert not _foreign(OSError(errno.EIO, "input/output error"))
    assert not _foreign(OSError(errno.ETIMEDOUT, "Operation timed out"))
    assert not _foreign(OSError(None, "it was moved", "x"))
    assert not _foreign(OSError("Couldn't open device!"))
    assert not _foreign(OSError("_getfinalpathname: embedded null character in path"))
    assert not _foreign(PathNotFoundError("x"))
    assert not _foreign(ValueError("embedded null character"))
    # What this platform's standard library raises for a NUL in a path:
    # strict realpath (an OSError with words on Windows, a ValueError
    # elsewhere) and os.stat (a ValueError).
    nul = os.path.join(str(tmp_path), "n\0l")
    for examine_it in (functools.partial(os.path.realpath, strict=True), os.stat):
        with pytest.raises((OSError, ValueError)) as raised:
            examine_it(nul)
        assert not _foreign(raised.value)
    with pytest.raises(TimeoutError):
        _io_error("x", TimeoutError())
    assert _io_error("x", OSError(errno.EIO, "failed")).errno == errno.EIO


#: The functions of the os module through which a walk reaches the file system
#: on POSIX (Windows' engine calls its own), each made to raise in turn.
_SYSTEM_CALLS = ("stat", "lstat", "open", "scandir", "listdir", "unlink", "rmdir", "readlink")


def _interrupted(tmp_path: Path, *, junk_only: bool) -> Path:
    """A small tree to run under interruption: junk only, or with a file that stays."""
    names = ["d/", "d/x.temp", "d/sub/", "d/sub/y.temp"]
    return tree(tmp_path, names if junk_only else [*names, "d/keep.txt", "d/._keep.txt"])


@pytest.mark.parametrize(
    ("label", "run", "junk_only"),
    [
        ("check_clean", lambda root: check_clean(root, recursive=True), False),
        ("clean_dir", lambda root: clean_dir(root, recursive=True), False),
        ("check_removable", lambda root: check_removable(root, True), True),
        ("remove_empty_dir", lambda root: remove_empty_dir(root, True), True),
        ("is_junk_file", lambda root: is_junk_file(root / "d" / "._keep.txt"), False),
        ("classify", lambda root: classify(root / "d" / "._keep.txt"), False),
    ],
)
def test_what_a_signal_handler_raises_propagates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    label: str,
    run: Callable[[Path], object],
    junk_only: bool,
) -> None:
    """An OSError that a signal handler raises, wherever it arrives, propagates as it is.

    Never recorded as a failure, answered False or reported in the package's
    words (the second review of 0.4.0: ``TimeoutError`` from a handler was
    taken for a failure of the file system). Staged by making each call of
    each function of the os module raise ``TimeoutError()`` in turn, as a
    handler would at that very instant.
    """
    for name in _SYSTEM_CALLS:
        original = getattr(os, name)
        position = 0
        while True:
            position += 1
            root = _interrupted(tmp_path / f"{label}-{name}-{position}", junk_only=junk_only)
            calls = [0]

            def raising(
                *args: Any,
                _original: Any = original,
                _at: int = position,
                _calls: list[int] = calls,
                **kwargs: Any,
            ) -> Any:
                """The function of the os module, but for the call at ``_at``, which raises."""
                _calls[0] += 1
                if _calls[0] == _at:
                    raise TimeoutError
                return _original(*args, **kwargs)

            monkeypatch.setattr(os, name, raising)
            try:
                run(root)
            except TimeoutError:
                pass
            else:
                # Reached only where the call never came: every call has had its turn.
                assert calls[0] < position, (label, name, position)
                break
            finally:
                monkeypatch.setattr(os, name, original)


# --- The data volume's paths as the C library gives them (F7) -----------------------


def test_the_data_volume_keeps_its_own_paths() -> None:
    """A path read back by ``F_GETPATH`` is given as ``realpath`` gives it, on the data volume.

    ``F_GETPATH`` shows a folder of the data volume by the path through which
    the firmlinks show it, and ``realpath``, and so the Rust crate, by the
    data volume's own; pure, so tested on every platform.
    """
    data = "/System/Volumes/Data"
    assert _as_realpath_names("/", data) == data
    assert _as_realpath_names("/Users/x", data + "/Users/x") == data + "/Users/x"
    assert _as_realpath_names("/Users/x", "/system/volumes/data/Users/x") == data + "/Users/x"
    assert _as_realpath_names(data + "/Users", data + "/Users") == data + "/Users"
    assert _as_realpath_names("/Users/x", "/Users/x") == "/Users/x"
    assert _as_realpath_names("/x", "/System/Volumes/Database/x") == "/x"


@pytest.mark.skipif(sys.platform != "darwin", reason="the data volume of macOS")
def test_the_data_volume_through_a_parent_is_worded_as_the_rust_crate_words_it() -> None:
    """``/System/Volumes/Data/Users/..`` is refused as the data volume, checked only.

    As the Rust programs refuse it (the second review of 0.4.0: it was
    refused here as the root of the system).
    """
    with pytest.raises(JunkCleanerIOError) as refused:
        check_clean("/System/Volumes/Data/Users/..")
    assert refused.value.strerror == _SYSTEM_VOLUME_CLEANED


@pytest.mark.skipif(sys.platform != "darwin", reason="F_GETPATH is macOS's")
def test_paths_read_back_stand_where_they_cannot_be_resolved(  # pragma: macos only
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where ``realpath`` cannot resolve a folder that ``F_GETPATH`` read back, the latter stands.

    As where no current folder is left to resolve a relative path from; what
    a signal handler raises there propagates.
    """
    folder = os.path.realpath(tmp_path)

    def unresolvable(path: str, *, strict: bool = False) -> str:
        """Fail to resolve ``path``, as the system may."""
        assert strict
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)

    monkeypatch.setattr(os.path, "realpath", unresolvable)
    assert _canonical(folder, "darwin") == folder

    def interrupted(path: str, *, strict: bool = False) -> str:
        """A signal handler raises as the path is resolved."""
        raise TimeoutError

    monkeypatch.setattr(os.path, "realpath", interrupted)
    with pytest.raises(TimeoutError):
        _canonical(folder, "darwin")


# --- A link to a file given with a trailing separator (F11) --------------------------


def _enotdir() -> OSError:
    """The built-in :class:`NotADirectoryError` (ENOTDIR), as a failed ``stat`` raises it."""
    return OSError(errno.ENOTDIR, "Not a directory")


def test_paths_that_lead_to_files_are_not_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path refused as ENOTDIR whose last name leads to a file is not a directory.

    Of the kind of what it leads to, as the Rust crate's ``path_error``
    reports it; anything else is not found, as before. Staged with the error
    as the system gives it, on every platform.
    """
    (tmp_path / "f").write_bytes(b"")
    (tmp_path / "d").mkdir()
    found = _path_error("link/", _enotdir(), (str(tmp_path), "f"))
    assert isinstance(found, NotADirectoryError)
    assert (found.filename, found.kind) == ("link/", FileKind.REGULAR_FILE)
    # Some releases of macOS answer ENOENT for the path with the separator.
    missing = FileNotFoundError(errno.ENOENT, "No such file or directory")
    assert isinstance(_path_error("x/", missing, (str(tmp_path), "f")), NotADirectoryError)
    assert isinstance(_path_error("x/", missing, (str(tmp_path), "d")), PathNotFoundError)
    denied = PermissionError(errno.EACCES, "Permission denied")
    assert isinstance(_path_error("x/", denied, (str(tmp_path), "f")), JunkCleanerIOError)
    for target in ((str(tmp_path), "d"), (str(tmp_path), "missing"), (str(tmp_path), "n\0l"), None):
        assert isinstance(_path_error("x/", _enotdir(), target), PathNotFoundError)

    def interrupted(*_args: object, **_kwargs: object) -> os.stat_result:
        """A signal handler raises as the file it leads to is examined."""
        raise TimeoutError

    monkeypatch.setattr(os, "stat", interrupted)
    with pytest.raises(TimeoutError):
        _path_error("x/", _enotdir(), (str(tmp_path), "f"))


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need a privilege on Windows")
def test_links_to_files_given_with_a_trailing_separator_are_not_directories(  # pragma: not windows
    tmp_path: Path,
) -> None:
    """``link/`` and ``link/.`` to a file: not a directory, never "path does not exist".

    A cleaning names the file it leads to, as the system resolves it; a
    removal the link itself, which it refuses (as the Rust programs do).
    """
    (tmp_path / "f").write_bytes(b"")
    (tmp_path / "link").symlink_to("f")
    for given in ("link/", "link/."):
        path = str(tmp_path / "link") + given[4:]
        with pytest.raises(NotADirectoryError) as cleaned:
            check_clean(path)
        assert cleaned.value.kind is FileKind.REGULAR_FILE
        with pytest.raises(NotADirectoryError) as removed:
            check_removable(path)
        assert removed.value.kind is FileKind.SYMLINK


# --- Names that cannot be encoded, and paths ----------------------------------------


def test_names_that_cannot_be_encoded_are_looked_up_as_windows_stores_them() -> None:
    """The look-ups of the data never raise for a lone surrogate: they find no rule.

    As :func:`~junk_cleaner.classify_name` judges such a name (the second
    review of 0.4.0: they raised :class:`UnicodeEncodeError`).
    """
    for name in ("\ud800", "temp\ud800", "\udcff\ud800"):
        assert find_extension(name) is None
        assert find_filename(name) is None
        assert find_directory(name) is None
    assert find_extension("TEMP") is not None


@pytest.mark.skipif(sys.platform == "win32", reason="Windows encodes every str")
def test_paths_that_cannot_be_encoded_are_refused_in_one_wording(  # pragma: not windows
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path holding a lone surrogate is refused naming the path given, in one wording.

    By the four functions of the tree as by :func:`~junk_cleaner.classify`
    (the second review of 0.4.0: a codec's words, naming a part of it).
    """
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d").mkdir()
    for given in ("\ud800", "d/\ud800", "\ud800/x", "d/\ud800/"):
        for function in (
            functools.partial(check_clean, recursive=True),
            functools.partial(clean_dir, recursive=True),
            functools.partial(check_removable, recursive=True),
            functools.partial(remove_empty_dir, recursive=True),
            classify,
        ):
            with pytest.raises(JunkCleanerIOError) as refused:
                function(given)
            assert (refused.value.errno, refused.value.strerror, refused.value.filename) == (
                errno.EINVAL,
                UNENCODABLE,
                given,
            )
    with pytest.raises(JunkCleanerIOError):
        _encodable("\ud800")
    _encodable("plain")


def test_parents_too_deep_for_macos_are_said_so() -> None:
    """A parent that cannot be located, on macOS too deep to report, is said so.

    With ``errno`` ``ENAMETOOLONG`` and the words of the package, as the
    Rust crate says it (the second review of 0.4.0); any other failure, and
    any failure elsewhere, in the words of a parent that cannot be located.
    Pure, so tested on every platform.
    """
    deep = OSError(errno.ENAMETOOLONG, _TOO_LONG)
    said = _unlocated("t", deep, "darwin")
    assert (said.errno, said.strerror, said.filename) == (errno.ENAMETOOLONG, _TOO_LONG, "t")
    for error, platform in ((deep, "linux"), (OSError(errno.EACCES, "denied"), "darwin")):
        refused = _unlocated("t", error, platform)
        assert (refused.errno, refused.strerror) == (None, _UNLOCATED)
    assert _unlocated("t", ValueError("embedded null character"), "darwin").strerror == _UNLOCATED
    with pytest.raises(TimeoutError):
        _unlocated("t", TimeoutError(), "darwin")


# --- The folders of the system refused before the target is listed ------------------


class _Unlisting:
    """A backend that may not list: the refusal of the target must come first."""

    def __init__(self, inner: Any) -> None:
        """Wrap the backend ``inner``."""
        self.inner = inner

    def __getattr__(self, name: str) -> Any:
        """Every operation of ``inner`` but listing."""
        return getattr(self.inner, name)

    def list(self, directory: Any) -> list[str]:
        """No listing: the target was listed before it was refused."""
        raise AssertionError(f"listed before it was refused: {directory!r}")


@pytest.mark.parametrize("backend", BACKENDS, ids=lambda backend: type(backend).__name__)
def test_folders_of_the_system_are_refused_before_they_are_listed(
    backend: Any, tmp_path: Path
) -> None:
    """A cleaning refuses a folder of the system, below a parent or as a root, before listing it.

    As the Rust crate refuses it (the second review of 0.4.0: it was listed
    first). A backend that reads no identity cannot tell a root from the
    system's, and refuses it as that, before listing it all the same.
    """
    root = tree(tmp_path, ["sys/", "sys/a.temp"])
    sys_folder = root / "sys"
    protected = Protected.seen([str(sys_folder)], [], examine)
    unlisting: Any = _Unlisting(backend)
    with pytest.raises(JunkCleanerIOError) as below:
        _clean(
            unlisting,
            sys_folder,
            recursive=True,
            unsafe=False,
            remove=False,
            host=Platform.MACOS,
            reboot=[],
            systems=[],
            volumes=[],
            protected=protected,
        )
    assert below.value.strerror == folder_words(str(sys_folder))
    with pytest.raises(JunkCleanerIOError):
        _clean_root(
            unlisting,
            str(sys_folder),
            str(sys_folder),
            judge=_Judge(unsafe=False, host=Platform.MACOS, now=time.time_ns()),
            recursive=True,
            remove=False,
            systems=[_SystemRoot("/", 2**64 - 1, 1)],
            pending=_NO_PENDING,
            protected=protected,
        )
