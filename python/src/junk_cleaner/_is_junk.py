# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# Classification of file and directory names, and of files on disk:
# is_junk_file and the functions that explain its verdict.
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

"""Classification of names, and of files on disk.

How a file name is decided (exactly as in the Rust crate ``jetsam``): the
name is compared, as the bytes the operating system stores
(``os.fsencode``), with the rules of the canonical data:

1. an exact **file-name** rule decides alone: it is the most specific rule
   there is, and the data may not pair a safe exact name with an unsafe
   rule that also matches it (the data is refused at import);
2. otherwise, any **unsafe** rule that matches decides, whether it is a
   pattern or the extension: a name is junk only if nothing that matches
   it says otherwise (of several unsafe patterns, the first in the data;
   an unsafe pattern before an unsafe extension);
3. otherwise the first matching safe **pattern** in the data decides;
4. otherwise a safe **extension** rule decides. The extension is the text
   after the last dot, compared case-insensitively for ASCII letters only;
   a name has no extension when it has no dot, when its only dot is its
   first character (``.profile``), or when it ends with a dot.

A safe rule makes the name junk, an unsafe rule makes it listed but not
junk, and no rule leaves it unlisted. Two kinds of safe rule make junk
conditional, which the name alone cannot settle:

- a *companion* pattern (the AppleDouble ``._NAME`` of macOS) makes the name
  a companion: junk only when the file it accompanies is gone or is junk
  itself;
- a *describer* (the ``.DS_Store`` of the Finder) makes the name a
  describer: junk only when every other entry of its folder is gone or
  junk, because it holds metadata, such as Finder comments, about those
  entries.

The unsafe option (``unsafe=True`` of :func:`is_junk_name`,
:func:`is_junk_file`, :func:`~junk_cleaner.remove_empty_dir` and
:func:`~junk_cleaner.check_removable`): a file name whose verdict is unsafe
counts as junk **only if every unsafe rule that matches it is overridable**
(:attr:`~junk_cleaner.Rule.overridable`): the judgement fails closed, so a
name that an overridable extension and an unsafe pattern that is not
overridable both match stays refused, and is then reported with that
pattern, the rule that refuses it. An exact file name still decides alone.
Without the option nothing changes; folders are never affected; companions
and describers are judged as before, the option deciding only which of the
names beside them count as junk. The classifications
(:func:`classify_name`, :func:`classify`, :func:`classify_directory_name`)
take no option and report the verdict of the rules alone.

The platform rule: a companion or a describer rule may name the one
platform on which its protection applies (:attr:`~junk_cleaner.Rule.protected_on`):
``.DS_Store`` and ``._*``, which macOS alone writes and reads, are protected
when the package runs on macOS, and on every other platform a name they
match is plain junk, whatever lies beside it (the owner's decision 7 of 2nd
December 2026). ``.AppleDouble`` and ``@eaDir`` are protected everywhere:
Netatalk and Synology DSM read them on Linux. The judgement takes the
platform as an input of its own (a :class:`_Judge`); only the public
functions supply the platform the package runs on (:func:`_host`), so that
the judgement of every platform is tested on every platform.

Reading a companion off macOS: a companion rule that names a platform may
also say how its companion is read elsewhere
(:attr:`~junk_cleaner.Rule.fork_check`): off macOS a ``._NAME`` beside a
file that stays, which the platform rule alone would make plain junk, is
kept unless reading it as an AppleDouble file shows, with certainty, that it
holds no resource fork with content (the owner's decision 14 of 2nd
December 2026: Samba's ``vfs_fruit`` keeps the resource forks of a Linux
server's files in ``._NAME`` files; see :mod:`junk_cleaner._appledouble`).
The name alone cannot be read, so to the judgement of a name such a file is
a companion on every platform; an orphaned one is junk everywhere without
being read. A ``._NAME`` judged by its content goes only once its **quiet
period** has passed: the newest of its modification, change and creation
times must be more than ten minutes old (:data:`QUIET_PERIOD_NS`; a time in
the future is young), so that a fork that Samba, or a Mac through Samba, is
still writing (Samba creates or truncates the file with an empty header and
writes the fork afterwards through a descriptor it holds) is never caught
between the header and the data (the owner's decision of 2nd December 2026
on finding A2 of the hostile review of 0.4.0). Not on macOS, where the
content is never read, and not for an orphaned ``._NAME``.

A companion's name and its own rules: a name that the companion pattern
``._*`` matches is a companion first. Whatever its own name's unsafe rules
allow (a ``._report.tmp`` old enough by the rule of ``.tmp``, a
``._Makefile~`` that an overridable rule matches, with the unsafe option),
it goes only if the companion is released as well, its file gone or junk,
or, off macOS, its content read with certainty and its quiet period passed:
both must agree, and it fails closed (finding C1 of the hostile review of
0.4.0; :func:`_classify_aged`). Its own rules are judged first: a name that
they refuse is unsafe, whatever lies beside it. And the companion of a file
on the list of reboot operations of Windows stays, whatever it holds, on
every platform: it is never read (finding L1).

Names that no file system of POSIX can hold: a ``str`` holding a lone
surrogate that the encoding of the file system cannot encode (one outside
``U+DC80`` to ``U+DCFF``, which ``os.fsencode`` turns back into bytes) names
no file on POSIX. The judgements of a name (:func:`classify_name`,
:func:`classify_directory_name`, :func:`is_junk_name`) judge it as the bytes
that Windows would store for it (UTF-8 with the surrogate passed through,
the encoding that Rust calls WTF-8), so that it gets one verdict on every
platform, and never raise; the functions that look at a file on disk
(:func:`classify`, :func:`is_junk_file`) find no such file, and say so
(finding P1 of the hostile review of 0.4.0).

Files judged by their age: an unsafe rule that is not overridable may name
the age after which a file it matches is junk
(:attr:`~junk_cleaner.Rule.junk_after_hours`), and the age after which it
is junk with the unsafe option
(:attr:`~junk_cleaner.Rule.overridable_after_hours`): the extension ``tmp``
alone, 720 hours (30 days) and 48 (2 days), by the owner's decision 9 of
2nd December 2026. A file's age is the time since its **last
modification** (the owner's decision 15 of 2nd December 2026): copying
tools keep the modification time, so a copied old ``.tmp`` is old, and a
file still being written is young, however long ago it was created. Its
creation and change times are not used, nor its access time, which reading
a file (a backup, an indexer, a virus scanner) changes. A time in the future
makes a file young, and so does a file of which no time is known: the
judgement fails closed. On Windows a file on the system's list of
operations pending at the next restart (``PendingFileRenameOperations``,
see :mod:`junk_cleaner._pending`) is never junk, whatever its name or age:
judged on disk, its verdict is :attr:`Verdict.PENDING_REBOOT` (the owner's
decision 15, as amended), which a name alone, knowing nothing of the list,
never has; one of which it cannot be told whether the list names it
(neither its identity nor its final path can be had) is taken to be named
(it fails closed). Where that
list cannot be read, every age of that call is reckoned from the **newest**
of the modification time, the status-change time (POSIX ``ctime``; on
Windows the change time that the engine reads, as a removal reads it) and
the creation (birth) time where the system records it, as before decision
15, and the unsafe option is suspended, so that what it alone would let go
stays (it fails closed). A name that several unsafe rules match is junk only if every
one of them lets it go, each by its own condition (overridable with the
option, or old enough). Only the functions that look at a file on disk know
an age; to the judgement of a name alone such a file is unsafe. The current
time is an input of the judgement, as the platform is (a :class:`_Judge`);
only the public functions read the clock. As the Rust crate's ``age``
module.

A directory name is decided by the folder rules alone, in this order,
wherever a folder is judged (the target of a removal, every folder above
it, every folder met inside the tree, and :func:`classify_directory_name`):

1. an exact **directory-name** rule decides alone, safe or not;
2. otherwise an **unsafe** directory-name rule whose name equals the folder's
   without regard to ASCII case decides (``.trashes`` is the unsafe
   ``.Trashes``); of two that are equal so (``$Recycle.Bin`` and
   ``$RECYCLE.BIN``), the first in the data;
3. otherwise an unsafe **directory pattern** that matches the name without
   regard to ASCII case decides (``.Trash-1001`` matches ``.Trash-*``), the
   first in the data;
4. otherwise the folder is unlisted.

So when the case of a name leaves any doubt, a removal always refuses and
never removes: a case-insensitive volume opens ``.Trashes`` when asked for
``.trashes``. Safe folder rules (junk and describers) match their exact
name alone, so ``.appledouble`` is not the ``.AppleDouble`` folder, and the
data may not hold a safe folder rule that an unsafe one matches in another
case (the data is refused at import). Only ASCII letters fold: a look-alike
outside ASCII (a long s in ``.Trashes``) is unlisted by name, though a
removal still refuses it as its target by its identity. A directory can be
a describer too (``.AppleDouble``, ``@eaDir``).

On disk, only a **regular file** is ever junk; symbolic links are never
followed. :func:`classify` settles a companion by looking beside it for the
file it accompanies, and a describer by listing its folder, each with the
list of reboot operations: a companion of a listed file is kept, as is a
describer beside one.
"""

from __future__ import annotations

import enum
import errno
import math
import ntpath
import os
import stat
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from fractions import Fraction
from typing import TYPE_CHECKING, AnyStr, Final, TypeAlias

from ._appledouble import BLANK_FORK, HEAD_LIMIT, ForkKind, examine, is_blank
from ._data import (
    Platform,
    Rule,
    _find_directory_bytes,
    _find_extension_bytes,
    _find_filename_bytes,
    _find_unsafe_directory_folded,
    _name_bytes,
    directory_patterns,
    patterns,
)
from ._matching import extension, glob_matches, glob_matches_ignoring_ascii_case
from ._pending import _NO_PENDING, AgeBy, _Pending
from .exceptions import (
    JunkCleanerIOError,
    NonJunkReason,
    NotAFileError,
    PathNotFoundError,
    _reraise_foreign,
)

if TYPE_CHECKING:  # pragma: no cover - read by the type checkers alone
    from ._backend import Excerpt

#: A path as the os module accepts it.
PathArg: TypeAlias = str | bytes | os.PathLike[str] | os.PathLike[bytes]


class Verdict(enum.StrEnum):
    """The verdict on a name, or on a file on disk, in the vocabulary of the conformance tests.

    :attr:`PENDING_REBOOT` was added in 0.4.0: a test of the verdicts needs a
    case for those that a later release may add.
    """

    JUNK = "junk"
    """The name matches a rule marked safe."""
    UNSAFE = "unsafe"
    """The name matches a rule marked not safe."""
    COMPANION = "companion"
    """A companion: junk only if the file it accompanies is gone or is junk.

    From :func:`classify_name` this means "it depends"; from
    :func:`classify`, which has looked, it means the file it accompanies is
    still there and is not junk.
    """
    DESCRIBER = "describer"
    """A describer: junk only if every other entry of its folder is gone or junk.

    A describer, such as the ``.DS_Store`` of the Finder, holds metadata
    about the other entries of its folder. From :func:`classify_name` or
    :func:`classify_directory_name` this means "it depends"; from
    :func:`classify`, which has looked, it means something it describes is
    still there.
    """
    UNLISTED = "unlisted"
    """The name matches no rule."""
    PENDING_REBOOT = "pending-reboot"
    """The file is named in the system's list of files to rename or delete at the next restart.

    Windows' ``PendingFileRenameOperations``, where installers stage the
    files that they could not replace while they were in use: it is kept
    whatever its name or its age, and is never junk (the owner's decision 15
    of 2nd December 2026, as amended). Only the judgement of a file on disk
    gives it (:func:`classify`, :func:`is_junk_file`, a removal and a
    cleaning), never a name alone, which cannot know the list; only on
    Windows, the one system that has it. Where it cannot be told whether a
    file is listed (neither its identity nor its final path can be had), it
    is taken to be. As the Rust crate's ``NameVerdict::PendingReboot``.
    """


@dataclass(frozen=True, slots=True)
class NameVerdict:
    """The verdict on a name, or on a file on disk, with the rule that decided it."""

    verdict: Verdict
    """Junk, unsafe, companion, describer, unlisted, or pending a restart (a file on disk alone)."""
    rule: Rule | None
    """The deciding rule; None when the name is unlisted, and for a file pending a restart.

    No rule decides that a file is pending a restart: the list of the system does.
    """

    @property
    def is_junk(self) -> bool:
        """Whether the verdict is junk (a companion or a describer is not, by name alone)."""
        return self.verdict is Verdict.JUNK


#: The verdict on a name that matches no rule.
_UNLISTED: Final = NameVerdict(Verdict.UNLISTED, None)
#: The verdict on a file that the list of reboot operations names (or of which it
#: cannot be told whether it does).
_PENDING_REBOOT: Final = NameVerdict(Verdict.PENDING_REBOOT, None)

#: The reason for which a file of each verdict that refuses a removal refuses it.
_REFUSALS: Final = {
    Verdict.UNSAFE: NonJunkReason.UNSAFE,
    Verdict.UNLISTED: NonJunkReason.UNLISTED,
    Verdict.PENDING_REBOOT: NonJunkReason.PENDING_REBOOT,
}


def _refusal(verdict: NameVerdict) -> NonJunkReason | None:
    """Why a file of ``verdict`` refuses a removal, if it does.

    A junk file, a companion and a describer do not (whatever they describe
    is in the tree, and must pass the removal's check itself); an unsafe
    one does, with the verdict's rule, which the error names; an unlisted
    one does, and one pending a restart. The one mapping of verdicts to
    reasons, as the Rust crate's ``NameVerdict::refusal``.
    """
    return _REFUSALS.get(verdict.verdict)


def _refusal_for(
    verdict: NameVerdict, name: bytes, judge: _Judge, age: int | None
) -> NonJunkReason | None:
    """Why the file ``name`` of age ``age``, of ``verdict`` as ``judge`` judges, refuses a removal.

    As :func:`_refusal`, but for an unsafe file that the caller's unsafe
    option would have let go, were it not suspended (Windows' list of
    pending reboot operations could not be read: see
    :attr:`_Judge.allows_unsafe`), which is refused for that reason
    (:attr:`~junk_cleaner.exceptions.NonJunkReason.UNSAFE_SUSPENDED`), so
    that the refusal says why the option did not apply. As the Rust crate's
    ``refusal_for``.
    """
    if (
        verdict.verdict is Verdict.UNSAFE
        and judge.unsafe_suspended
        and _classify_aged(name, judge.lifted(), age).is_junk
    ):
        return NonJunkReason.UNSAFE_SUSPENDED
    return _refusal(verdict)


class FileKind(enum.StrEnum):
    """What kind of file system object a path names, read without following links."""

    REGULAR_FILE = "regular file"
    """A regular file."""
    DIRECTORY = "directory"
    """A directory."""
    SYMLINK = "symbolic link"
    """A symbolic link, or on Windows any name-surrogate reparse point (a junction too)."""
    FIFO = "named pipe"
    """A named pipe (FIFO)."""
    SOCKET = "socket"
    """A Unix-domain socket."""
    CHAR_DEVICE = "character device"
    """A character device."""
    BLOCK_DEVICE = "block device"
    """A block device."""
    REPARSE_POINT = "reparse point"
    """A Windows reparse point that is not a name surrogate, such as a cloud placeholder."""
    OTHER = "special file"
    """Anything else, such as a whiteout on a union mount."""


#: The tests of a mode, after symbolic links and reparse points, in order.
_KIND_TESTS: Final = (
    (stat.S_ISDIR, FileKind.DIRECTORY),
    (stat.S_ISREG, FileKind.REGULAR_FILE),
    (stat.S_ISFIFO, FileKind.FIFO),
    (stat.S_ISSOCK, FileKind.SOCKET),
    (stat.S_ISCHR, FileKind.CHAR_DEVICE),
    (stat.S_ISBLK, FileKind.BLOCK_DEVICE),
)

#: The bit of a Windows reparse tag that marks a name surrogate: a reparse
#: point that stands for another name, as a symbolic link or a junction
#: (``IsReparseTagNameSurrogate`` of the Windows SDK).
_NAME_SURROGATE: Final = 0x2000_0000


def _kind_of(status: os.stat_result) -> FileKind:
    """The kind of the object that ``status`` (from ``os.lstat``) describes.

    The order is that of the Rust crate's ``FileKind::of``. On Windows, the
    Rust standard library calls every name-surrogate reparse point (a
    symbolic link, and also a junction) a symbolic link, while CPython sets
    ``S_IFLNK`` for true symbolic links only and reports a junction as a
    directory with the reparse-point attribute; the reparse tag is read
    here so that both name a junction alike.
    """
    # A link is a link before anything else: its target is never looked at.
    if stat.S_ISLNK(status.st_mode):
        return FileKind.SYMLINK
    # st_file_attributes and st_reparse_tag exist only on Windows (and may
    # be None in a stat result built by hand, hence "or 0").
    if (getattr(status, "st_file_attributes", 0) or 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        if (getattr(status, "st_reparse_tag", 0) or 0) & _NAME_SURROGATE:
            return FileKind.SYMLINK
        return FileKind.REPARSE_POINT
    for test, kind in _KIND_TESTS:
        if test(status.st_mode):
            return kind
    return FileKind.OTHER


# --- Paths on Windows -----------------------------------------------------------

#: The length, in UTF-16 code units with the terminating NUL, below which
#: Windows accepts a path without the verbatim prefix (``MAX_PATH`` is 260,
#: but some functions, such as CreateDirectoryW, allow only 248).
_LEGACY_MAX_PATH: Final = 248
#: The verbatim prefix, under which Windows takes a path as it is, up to
#: about 32,767 characters, and its form in the NT object namespace.
_VERBATIM: Final = "\\\\?\\"
_NT_PREFIX: Final = "\\??\\"


def _win32_long_path(path: str) -> str:
    r"""Give a Windows path the form in which no length limit applies.

    This is ``get_long_path`` of the Rust standard library (with its
    ``prefer_verbatim``), through which every file-system call of the Rust
    crate passes on Windows. Without it, a path of 260 characters or more
    fails with ``ERROR_PATH_NOT_FOUND`` or ``ERROR_FILENAME_EXCED_RANGE``
    unless long paths are enabled in the registry, and CPython reports both
    as :class:`FileNotFoundError`: an entry that exists would be taken for
    one that has vanished.

    A path that is already verbatim, or a short drive-absolute (``C:\x``)
    or UNC (``\\server\share``) path, is left as it is. Any other path is
    made absolute (``GetFullPathNameW``, through :func:`ntpath.abspath`) and
    given the verbatim prefix (see :func:`_verbatim`).
    """
    if _short_enough(path):
        return path
    try:
        absolute = ntpath.abspath(path)
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        # Nothing can be made of it here; the call that uses it will fail
        # and say why.
        return path
    return _verbatim(absolute)


def _short_enough(path: str) -> bool:
    """Whether Windows takes ``path`` as it is: empty, verbatim, or short and absolute."""
    if not path or path.startswith((_VERBATIM, _NT_PREFIX)):
        return True
    # Lone surrogates can occur in Windows names; each counts as one unit,
    # and the terminating NUL as one more.
    units = len(path.encode("utf-16-le", "surrogatepass")) // 2 + 1
    separators = ("\\", "/")
    # "X:" alone, or "X:" followed by a separator, where X is no separator.
    drive_absolute = (
        path[1:2] == ":" and path[:1] not in separators and path[2:3] in ("", *separators)
    )
    # Two separators: a UNC path or a device path.
    two_separators = path[:1] in separators and path[1:2] in separators
    return units < _LEGACY_MAX_PATH and (drive_absolute or two_separators)


def _verbatim(absolute: str) -> str:
    r"""Give an absolute Windows path the verbatim prefix that suits its form.

    ``C:\x`` becomes ``\\?\C:\x``, ``\\.\x`` becomes ``\\?\x`` and
    ``\\server\share`` becomes ``\\?\UNC\server\share``; a path that is
    verbatim already, or of any other form, is left as it is.
    """
    if absolute[1:3] == ":\\":
        return _VERBATIM + absolute
    if absolute.startswith("\\\\.\\"):
        return _VERBATIM + absolute[4:]
    if absolute.startswith((_VERBATIM, _NT_PREFIX)) or not absolute.startswith("\\\\"):
        return absolute
    return _VERBATIM + "UNC\\" + absolute[2:]


def _os_path(path: AnyStr, platform: str = sys.platform) -> AnyStr:
    """The form of ``path`` to hand to the operating system.

    On Windows, the form without a length limit (:func:`_win32_long_path`);
    elsewhere the path as it is.
    """
    if platform != "win32":
        return path
    if isinstance(path, bytes):
        # Windows file-system paths given as bytes are UTF-8 (PEP 529).
        return os.fsencode(_win32_long_path(os.fsdecode(path)))
    return _win32_long_path(path)


# --- Names --------------------------------------------------------------------------

#: The words of the error of a path that the file system's encoding cannot
#: encode (a lone surrogate on POSIX): no file can have such a path there.
UNENCODABLE: Final = "the path cannot be encoded as the file system stores names"


def _companion_target(rule: Rule, name: bytes) -> bytes | None:
    """The name of the file that a companion called ``name`` accompanies.

    The companion pattern has the form ``PREFIX*``; the target is what
    follows the prefix, unless that is empty, ``.`` or ``..`` (which name no
    file).
    """
    prefix = rule.key.encode("utf-8")[:-1]
    # A name without the prefix accompanies nothing; the empty target says so.
    target = name[len(prefix) :] if name.startswith(prefix) else b""
    return None if target in (b"", b".", b"..") else target


# --- The age of a file --------------------------------------------------------------

#: The nanoseconds of an hour, by which the hours of the data are turned
#: into the nanoseconds in which times are kept.
_NANOSECONDS_PER_HOUR: Final = 3_600 * 1_000_000_000


def _birth_ns(status: object) -> int | None:
    """The birth (creation) time of a status, in nanoseconds since the Unix epoch, where it has one.

    ``st_birthtime_ns`` where Python gives it (Windows, from Python 3.12),
    else ``st_birthtime`` (a float of seconds, which every version of Python
    gives on macOS and the BSDs, where none gives ``st_birthtime_ns``),
    converted so that the file can only seem younger than it is (see
    :func:`_later_microsecond`), else None (Linux, whose ``stat`` keeps no
    birth time; there the change time, which is never older, decides).
    """
    exact = getattr(status, "st_birthtime_ns", None)
    if isinstance(exact, int):
        return exact
    seconds = getattr(status, "st_birthtime", None)
    if isinstance(seconds, (int, float)):
        return _later_microsecond(seconds)
    return None


#: The nanoseconds of a microsecond, the unit to which a birth time read as a
#: float is rounded up (see :func:`_later_microsecond`).
_NANOSECONDS_PER_MICROSECOND: Final = 1_000


def _later_microsecond(seconds: float) -> int:
    """A birth time read as a float of ``seconds``, in nanoseconds, never earlier than the true one.

    The float that Python computes from the system's seconds and
    nanoseconds holds the time to within a unit in its last place (some 238
    nanoseconds for a time of 2026), so its nanoseconds, rounded to the
    nearest, could lie on either side of the exact time that the Rust crate
    reads, and the two languages could judge a file at the boundary of its
    quiet period differently (the second hostile review of 0.4.0 found them
    up to some 200 nanoseconds apart, either way). So the float's own error
    is added, exactly, and the sum is rounded up to the next whole
    microsecond: the time given is never earlier than the true one, and at
    most two units in the float's last place and a microsecond later (some
    1.5 microseconds for a time of 2026), so that the package can judge a file
    only younger than the crate does, never older (it fails closed). The
    newest of a file's times decides its quiet period and, while Windows'
    list of reboot operations cannot be read, its age; the modification time
    (an exact ``st_mtime_ns``) decides every other age.
    """
    upper = Fraction(seconds) + Fraction(math.ulp(seconds))
    return math.ceil(upper * 1_000_000) * _NANOSECONDS_PER_MICROSECOND


def _newest(times: Iterable[int | None]) -> int | None:
    """The newest of ``times`` (nanoseconds since the Unix epoch), those known; None if none is."""
    known = [stamp for stamp in times if stamp is not None]
    return max(known) if known else None


#: Whether the times of a status are ``FILETIME`` values (Windows).
_FILETIMES = sys.platform == "win32"

#: 1st January 1601, the epoch of a ``FILETIME``, in nanoseconds since the Unix
#: epoch: a ``FILETIME`` of 0, or of 2**63 or more (which CPython reads as a
#: negative number), names this time or one before it.
_FILETIME_EPOCH_NS: Final = -11_644_473_600 * 1_000_000_000


def _known(time: int | None) -> int | None:
    """``time`` (nanoseconds since the Unix epoch), or None where it names no time.

    On Windows (:data:`_FILETIMES`) a time at or before 1st January 1601 is
    a ``FILETIME`` of 0, which a file system that keeps no such time
    reports, or one of 2**63 or more, which no time can be: unknown, and so
    young (finding F6 of the review of 0.4.0), as the Windows engines read
    them in both languages. Elsewhere every time is a time. As the Rust
    crate's ``age::known``.
    """
    if time is None or (_FILETIMES and time <= _FILETIME_EPOCH_NS):
        return None
    return time


def _newest_of_status(status: os.stat_result, *, windows: bool = _FILETIMES) -> int | None:
    """The time from which the age of the object of ``status`` is reckoned.

    The newest of its modification time, its status-change time and its
    birth time where the status has one (see :func:`_birth_ns`), in
    nanoseconds since the Unix epoch, those known (see :func:`_known`);
    never its access time. As the Rust crate's ``age::of_metadata``.

    On Windows (``windows``, by default where the times are ``FILETIME``
    values) the newest of its modification and creation times alone, as the
    Rust crate's standard library gives them there: ``st_ctime`` is no
    status-change time that every status carries. ``os.stat`` and
    ``os.lstat`` give the creation time in it, but ``os.fstat`` gives the
    change time of ``FileBasicInfo`` from Python 3.12, so that a file read
    through a descriptor would seem to have changed since it was examined
    by its name whenever that time is the newest (an attribute or a time
    set after the last write), and a companion read so was kept, at random
    (the continuous integration of 900306f, Python 3.12 on Windows). The
    creation time is ``st_birthtime_ns`` where Python gives it (from 3.12),
    and ``st_ctime_ns`` before (3.11, where every status holds the creation
    time in it). The judgements of a file on disk take the Windows engine's
    times there, the change time included (see :func:`_times_of`).
    """
    if windows:
        birth = _birth_ns(status)
        created = status.st_ctime_ns if birth is None else birth
        return _newest([_known(status.st_mtime_ns), _known(created)])
    return _newest(
        [_known(status.st_mtime_ns), _known(status.st_ctime_ns), _known(_birth_ns(status))]
    )


def _modified_of_status(status: os.stat_result) -> int | None:
    """The time from which the age of the object of ``status`` is reckoned: its modification time.

    In nanoseconds since the Unix epoch (the owner's decision 15 of 2nd
    December 2026; see the module docs), None where it names no time (see
    :func:`_known`). As the Rust crate's.
    """
    return _known(status.st_mtime_ns)


#: Reads the status of a path through the Windows engine (``FileBasicInfo``, its
#: change time included): what the classification takes a file's times from there.
_Engine: TypeAlias = Callable[[str], "tuple[int | None, int | None]"]


def _times_of(
    path: bytes, status: os.stat_result, engine: _Engine | None
) -> tuple[int | None, int | None]:
    """The modification and the newest times of the file at ``path``, whose status is ``status``.

    From ``engine`` where one is given (Windows: the engine's own status of
    the path, the change time of ``FileBasicInfo`` included, which no
    ``os.stat`` gives, so that the classification and a removal reckon one
    age: finding F5 of the review of 0.4.0), both unknown (young) where it
    cannot be had; from ``status`` otherwise. As the Rust crate's
    ``age::of_file``.
    """
    if engine is None:
        return _modified_of_status(status), _newest_of_status(status)
    try:
        return engine(os.fsdecode(path))
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return None, None


if sys.platform == "win32":  # pragma: windows only

    def _time_engine() -> _Engine | None:
        """The Windows engine's reading of a path's times (see :func:`_times_of`)."""
        from ._remove_empty import _default_backend  # noqa: PLC0415 - imports this module

        backend = _default_backend()

        def times(path: str) -> tuple[int | None, int | None]:
            """The modification and newest times of the file at ``path``, as the engine reads."""
            meta = backend.stat_path(path)
            return meta.modified, meta.newest

        return times

else:  # pragma: not windows

    def _time_engine() -> _Engine | None:
        """No engine: the status of a path gives its times."""
        return None


def _age(newest: int | None, now: int) -> int | None:
    """The age, in nanoseconds, at ``now`` of a file whose newest time is ``newest``.

    None if no time is known, or if the newest lies in the future (the file
    is then taken to be young: the judgement fails closed). As the Rust
    crate's ``age::age``.
    """
    if newest is None or newest > now:
        return None
    return now - newest


def _older_than(age: int | None, hours: int | None) -> bool:
    """Whether a file of age ``age`` (nanoseconds) is older than ``hours`` hours.

    ``hours`` is a threshold of a rule; None, a rule that gives none, which
    no file is old enough for. A file of unknown age is never old. Strictly
    older: at the threshold itself, it is not. As the Rust crate's
    ``age::older_than``.
    """
    return age is not None and hours is not None and age > hours * _NANOSECONDS_PER_HOUR


def _host(platform: str = sys.platform) -> Platform | None:
    """The platform the package runs on, as the data names platforms.

    ``Platform.MACOS`` on macOS (``sys.platform`` is ``"darwin"``), and None
    everywhere else, for a platform that no rule can name. The only place
    where the running platform is read: every judgement takes the platform
    as an input of its own (see :class:`_Judge`), so that the judgement of
    each platform is tested on every platform. As the Rust crate's
    ``Platform::current``.
    """
    return Platform.MACOS if platform == "darwin" else None


def _protected_here(rule: Rule, host: Platform | None) -> bool:
    """Whether the protection of ``rule`` (as a companion or a describer) applies on ``host``.

    Everywhere for a rule that names no platform, and on the platform it
    names alone for one that does (``protected-on``; the owner's decision 7
    of 2nd December 2026). ``host`` is the platform the judgement is made
    for, None for a platform that no rule can name. As the Rust crate's
    ``protected_here``.
    """
    return rule.protected_on is None or rule.protected_on is host


def _fork_checked(rule: Rule, host: Platform | None) -> bool:
    """Whether a companion of ``rule`` is read before it is kept, judged for ``host``.

    Where the rule's protection does not apply and the rule says how
    (``fork-check``; the owner's decision 14 of 2nd December 2026), a
    companion beside a file that stays is kept only if it holds a resource
    fork with content (see :func:`_fork_is_empty`). As the Rust crate's
    ``fork_checked``.
    """
    return rule.companion and rule.fork_check is not None and not _protected_here(rule, host)


def _fork_is_empty(read: Callable[[int, int], tuple[bytes, int]]) -> bool:
    """Whether a companion ``._NAME``, whose content ``read`` gives, holds no resource fork.

    Read with certainty (the owner's decision 14): ``read(offset, length)``
    returns up to ``length`` bytes from ``offset``, and the file's size. The
    head of the file is read first, and, where its resource fork is exactly
    as long as the placeholder that macOS writes, those bytes too, every one
    compared (see :mod:`junk_cleaner._appledouble`). False for anything that
    is not certain; an :class:`OSError` of the reading is raised, and the
    caller keeps the companion. As the Rust crate's ``fork_is_empty``.
    """
    head, size = read(0, HEAD_LIMIT)
    fork = examine(head, size)
    if fork.kind is ForkKind.EMPTY:
        return True
    if fork.kind is ForkKind.KEPT:
        return False
    data, now = read(fork.offset, len(BLANK_FORK))
    # The same file, of the same size, holding the placeholder.
    return now == size and is_blank(data)


#: The refusal of an object read as a companion that is not a regular file (the
#: same words as the Rust crate's).
NOT_REGULAR: Final = "it is not a regular file"


def _regular(status: os.stat_result, name: str | bytes) -> None:
    """Refuse an open object whose status ``status`` is not that of a regular file.

    The one test of every reading of a companion through a descriptor, in
    the words of the Rust crate's.
    """
    if not stat.S_ISREG(status.st_mode):
        raise OSError(None, NOT_REGULAR, os.fsdecode(name))


def _read_span(descriptor: int, offset: int, length: int) -> bytes:
    """Read up to ``length`` bytes of the open file ``descriptor`` from ``offset``.

    Fewer only where the file ends first, and none past its end: each read
    is repeated until the bytes asked for are read or a read returns
    nothing, as the Rust crate's positioned reads are.
    """
    os.lseek(descriptor, offset, os.SEEK_SET)
    chunks: list[bytes] = []
    wanted = length
    while wanted > 0:
        chunk = os.read(descriptor, wanted)
        if not chunk:
            break
        chunks.append(chunk)
        wanted -= len(chunk)
    return b"".join(chunks)


def _read_file(path: bytes, offset: int, length: int) -> Excerpt:
    """Read up to ``length`` bytes of the regular file at ``path`` from ``offset``.

    With what the reading's own descriptor or handle says of the file (its
    size, identity and newest time), to which the caller binds the reading.
    The reading of a companion by :func:`classify`, which works through
    paths: through the backend of the platform, its folder opened by path
    and the file read relative to it, never following a link (on POSIX
    never waiting on a pipe put in its place; on Windows through the engine,
    whose reading another program's opportunistic lock holds only within
    the limits of a deletion's wait). As the Rust crate's ``read_file``,
    which reads through ``remove_empty::read_beside``. Raises
    :class:`OSError` on any failure.
    """
    # Imported here: the removal imports this module.
    from ._remove_empty import _read_beside  # noqa: PLC0415

    return _read_beside(path, offset, length)


#: How long a ``._NAME`` judged by its content must have been left alone
#: before it goes, in nanoseconds: the newest of its modification, change and
#: creation times must be more than this old (the owner's decision of 2nd
#: December 2026 on finding A2 of the hostile review of 0.4.0: ten minutes).
#: Samba creates or truncates a ``._NAME`` with an empty header and writes the
#: fork afterwards, through a descriptor it holds, so a fresh one may be caught
#: between the two; every write makes the file young again. As the Rust
#: crate's ``QUIET_PERIOD``.
QUIET_PERIOD_NS: Final = 600 * 1_000_000_000


def _quiet(judge: _Judge, newest: int | None) -> bool:
    """Whether a file whose newest time is ``newest`` has passed its quiet period.

    Strictly older than :data:`QUIET_PERIOD_NS` at the time of ``judge``; a
    time in the future, or none known, is young (it fails closed). As the
    Rust crate's ``quiet``.
    """
    age = judge.age_of(newest)
    return age is not None and age > QUIET_PERIOD_NS


@dataclass(frozen=True, slots=True)
class _Examined:
    """What the judgement of a file on disk read of it from its status.

    The newest of its modification, change and creation times, and its
    identity (device and inode, as ``os.lstat`` gives them), to which a
    reading of its content is bound (see :func:`_content_releases`). As
    the Rust crate's ``Examined``.
    """

    newest: int | None
    """The newest of its times (nanoseconds since the Unix epoch), where known."""
    device: int | None
    """Its device, where known: nothing is compared where it is not."""
    inode: int | None
    """Its identity on that device, where known."""


def _examined(status: os.stat_result, newest: int | None, engine: _Engine | None) -> _Examined:
    """What the judgement binds a reading of the file of ``status`` to (see :class:`_Examined`).

    ``newest``, its newest time as its age was reckoned (see
    :func:`_times_of`), and its identity where the status gives one that a
    reading's can be compared with: ``os.lstat``'s device and inode on POSIX.
    On Windows (an ``engine``) none: the readings are bound to each other
    alone, as the Rust crate's are, whose standard library gives no stable
    identity there. ``os.lstat`` of Python 3.11 gives the 32-bit volume
    serial number and the 64-bit file index, where the engine's readings
    give ``FileIdInfo``'s 64-bit serial number and 128-bit identifier, so
    that every companion read there seemed replaced and stayed; from 3.12
    the two agree. As the Rust crate's ``Examined::of``.
    """
    if engine is not None:
        return _Examined(newest, None, None)
    return _Examined(newest, status.st_dev, status.st_ino)


def _differs(first: int | None, second: int | None) -> bool:
    """Whether two values are both known and differ (an unknown one differs from nothing)."""
    return first is not None and second is not None and first != second


def _content_releases(
    path: bytes,
    own: _Examined,
    judge: _Judge,
    read: Callable[[bytes, int, int], Excerpt] = _read_file,
) -> bool:
    """Whether the companion at ``path``, examined as ``own``, is released by its content.

    Off macOS (the owner's decision 14): its quiet period passed
    (:func:`_quiet`), and read with certainty as holding no resource fork
    with content (:func:`_fork_is_empty`), every reading through ``read``
    bound to the very file examined: the first to ``own`` (its identity,
    where known) and itself quiet, the second to the first (its identity
    and its newest time), so that a file changed or replaced between the
    examination and the readings, or between the two readings, is kept (the
    minor finding of the hostile review of 0.4.0 that :func:`classify` read
    a ``._NAME`` twice by its path, bound to nothing). Any failure keeps it.
    As the Rust crate's ``content_releases``.
    """
    if not _quiet(judge, own.newest):
        return False
    first: list[Excerpt] = []

    def bound(offset: int, length: int) -> tuple[bytes, int]:
        """Read, holding the reading to the file examined and to the first reading."""
        excerpt = read(path, offset, length)
        held = first[0] if first else None
        device, inode = (own.device, own.inode) if held is None else (held.device, held.inode)
        unchanged = _quiet(judge, excerpt.newest) if held is None else excerpt.newest == held.newest
        if _differs(excerpt.device, device) or _differs(excerpt.inode, inode) or not unchanged:
            raise OSError(None, "it was moved or replaced while it was being read", path)
        first.append(excerpt)
        return excerpt.data, excerpt.size

    try:
        return _fork_is_empty(bound)
    except OSError as caught:
        _reraise_foreign(caught)
        return False


@dataclass(slots=True)
class _Stored:
    """The names that a folder stores, listed once for a judgement.

    Kept for every companion that the judgement settles there (finding Q1 of
    the hostile review of 0.4.0: each companion listed its whole folder
    again, and examined every entry of it). As the Rust crate's ``Stored``.
    """

    names: set[bytes] | None = field(default=None)
    """The names, once listed."""

    def holds(self, folder: bytes, name: bytes) -> bool:
        """Whether ``folder`` stores an entry named exactly ``name``.

        Listed the first time it is asked, the names alone, without
        examining any entry; a folder that cannot be listed stores nothing
        that can be relied on (False, and it is asked again the next time).
        A case-insensitive volume finds ``photo.JPG`` when asked for
        ``photo.jpg``; the rules compare names exactly, so a verdict must
        rest on the name the volume stores, never on the spelling that
        found it.
        """
        if self.names is None:
            try:
                self.names = set(os.listdir(_os_path(folder)))
            except OSError as caught:
                _reraise_foreign(caught)
                return False
        return name in self.names


def _released(name: bytes, rule: Rule, host: Platform | None) -> NameVerdict:
    """The verdict of the companion ``name``, of the companion rule ``rule``, once it is released.

    Its file gone or junk, or, off macOS, its content read: junk, by the
    unsafe rule that let its own name go where one matched it (a ``.tmp``
    old enough, an overridable rule with the unsafe option: see
    :func:`_classify_aged`), as the verdict of such a name has always named
    it, or else by the companion rule. As the Rust crate's ``released``.
    """
    verdict = _classify_bytes(name, host)
    return NameVerdict(Verdict.JUNK, verdict.rule if verdict.verdict is Verdict.UNSAFE else rule)


def _companion_rule(name: bytes) -> Rule | None:
    """The companion rule that makes the name ``name`` a companion, if one does.

    The first safe companion pattern of the data that matches it and names
    another file after its prefix (see :func:`_companion_target`). As the
    Rust crate's ``companion_rule``.
    """
    return next(
        (
            rule
            for glob, rule in _PATTERNS
            if rule.companion
            and rule.safe
            and glob_matches(glob, name)
            and _companion_target(rule, name) is not None
        ),
        None,
    )


@dataclass(frozen=True, slots=True)
class _Judge:
    """How names are judged: the caller's unsafe option, and the platform judged for.

    The platform is an input of its own, so that the judgement of every
    platform (macOS, where ``.DS_Store`` and ``._NAME`` are protected, and
    every other, where a ``.DS_Store`` is plain junk and a ``._NAME`` is read
    before it is kept) is tested on every platform;
    only the public functions make a judge for the platform the package
    runs on (:meth:`here`). As the Rust crate's ``Judge``.
    """

    unsafe: bool
    """Whether a file whose name only overridable unsafe rules match is junk."""
    host: Platform | None
    """The platform the judgement is made for, as the data names platforms.

    None for a platform that no rule can name.
    """
    now: int
    """The current time, in nanoseconds since the Unix epoch, from which ages are reckoned."""
    age_by: AgeBy = "modified"
    """Which time a file's age is reckoned from: its modification time, or, where
    Windows' list of pending reboot operations cannot be read, the newest of its times,
    the unsafe option's overridable rules being suspended then too (see
    :mod:`junk_cleaner._pending` and :attr:`allows_unsafe`)."""

    @classmethod
    def here(cls, *, unsafe: bool = False) -> _Judge:
        """The judgement of the public functions: the caller's option, here and now.

        On the running platform, at the time of the clock now: read once, so
        that one removal judges every file against one time. The only place
        where the clock is read.
        """
        return cls(unsafe=unsafe, host=_host(), now=time.time_ns())

    def reckoning(self, age_by: AgeBy) -> _Judge:
        """The same judgement, its ages reckoned by ``age_by`` where that is the newest time.

        An unreadable list of reboot operations makes ages fall back to the
        newest of a file's times; the fallback only ever makes files
        younger, so a judge is never moved back. As the Rust crate's
        ``Judge::reckoning``.
        """
        return replace(self, age_by="newest") if age_by == "newest" else self

    @property
    def allows_unsafe(self) -> bool:
        """Whether the unsafe option lets the overridable rules decide.

        The caller's option, unless Windows' list of pending reboot
        operations could not be read: the option is then suspended, and only
        safe junk goes (finding R1 of the review of 0.4.0: it fails closed).
        As the Rust crate's ``Judge::allows_unsafe``.
        """
        return self.unsafe and self.age_by != "newest"

    @property
    def unsafe_suspended(self) -> bool:
        """Whether the caller gave the unsafe option, and it is suspended.

        See :attr:`allows_unsafe`.

        As the Rust crate's ``Judge::unsafe_suspended``.
        """
        return self.unsafe and self.age_by == "newest"

    def lifted(self) -> _Judge:
        """The same judgement, the suspension of the unsafe option lifted, its ages as they are.

        Asked only to tell why a file was refused (see :func:`_refusal_for`):
        never to judge a file that goes. As the Rust crate's
        ``Judge::lifted``.
        """
        return replace(self, age_by="newest-lifted") if self.age_by == "newest" else self

    def age_of(self, time: int | None) -> int | None:
        """The age, now, of a file whose age is reckoned from ``time`` (see :func:`_age`)."""
        return _age(time, self.now)

    def age_from(self, modified: int | None, newest: int | None) -> int | None:
        """The age, now, of a file of the modification time ``modified`` and newest time ``newest``.

        Reckoned from ``modified``, or from ``newest`` where the judge says
        so (see :attr:`age_by`).
        """
        return _age(modified if self.age_by == "modified" else newest, self.now)


def _of_rule(rule: Rule, host: Platform | None) -> NameVerdict:
    """The verdict that a rule gives on its own, judged for ``host``.

    ``host`` is the platform the judgement is made for: a companion or a
    describer whose protection applies on another platform alone is plain
    junk (see :func:`_protected_here`), unless it is a companion that is read
    there (``fork-check``, the owner's decision 14), which stays a companion
    by name: only its content, which a name does not have, can make it junk.
    """
    if not rule.safe:
        return NameVerdict(Verdict.UNSAFE, rule)
    if not _protected_here(rule, host) and rule.fork_check is None:
        return NameVerdict(Verdict.JUNK, rule)
    if rule.companion:
        return NameVerdict(Verdict.COMPANION, rule)
    if rule.describer:
        return NameVerdict(Verdict.DESCRIBER, rule)
    return NameVerdict(Verdict.JUNK, rule)


#: The patterns with their keys encoded, in the order of the data file.
_PATTERNS: Final = tuple((rule.key.encode("utf-8"), rule) for rule in patterns())
#: The directory patterns with their keys encoded, in the order of the data file.
_DIRECTORY_PATTERNS: Final = tuple(
    (rule.key.encode("utf-8"), rule) for rule in directory_patterns()
)


def _classify_bytes(name: bytes, host: Platform | None) -> NameVerdict:
    """Classify a file name given as the bytes the operating system stores, for ``host``.

    ``host`` is the platform the judgement is made for (see
    :func:`_protected_here`).
    """
    # 1. An exact file name is the most specific rule there is, and the data
    #    guarantees that no unsafe rule contradicts a safe one.
    rule = _find_filename_bytes(name)
    if rule is not None:
        return _of_rule(rule, host)
    # 2. Patterns: any unsafe match decides at once (fail closed); the first
    #    safe match is kept until the extension has had its say.
    first_safe: Rule | None = None
    for glob, pattern in _PATTERNS:
        if not glob_matches(glob, name):
            continue
        # A companion pattern matches only a name that names another file
        # after its prefix: "._" alone accompanies nothing.
        if pattern.companion and _companion_target(pattern, name) is None:
            continue
        if not pattern.safe:
            return NameVerdict(Verdict.UNSAFE, pattern)
        # Keep the first safe match (a Rule is always truthy).
        first_safe = first_safe or pattern
    # 3. An unsafe extension outranks any safe pattern: a broad pattern such
    #    as "._*" must not make junk of "._notes.md.swn", a Vim swap file
    #    holding unsaved work, which the extension "swn" protects.
    ext = extension(name)
    ext_rule = None if ext is None else _find_extension_bytes(ext)
    if ext_rule is not None and not ext_rule.safe:
        return NameVerdict(Verdict.UNSAFE, ext_rule)
    # 4. A safe pattern, then a safe extension.
    decided = first_safe or ext_rule
    return _UNLISTED if decided is None else _of_rule(decided, host)


def _lets_go(rule: Rule, judge: _Judge, age: int | None) -> bool:
    """Whether the unsafe ``rule`` lets a file that it matches go, for a file of age ``age``.

    ``age`` is in nanoseconds, None where it is unknown or for a name alone.
    With the unsafe option, if the rule is overridable or the file is older
    than the rule's ``overridable-after-hours``; without it too, if the file
    is older than its ``junk-after-hours`` (see the module docstring). As
    the Rust crate's ``lets_go``.
    """
    allowing = judge.allows_unsafe
    return (
        (allowing and rule.overridable)
        or _older_than(age, rule.junk_after_hours)
        or (allowing and _older_than(age, rule.overridable_after_hours))
    )


def _refusing_among(
    exact: Rule | None,
    patterns: Iterable[Rule],
    extension_rule: Rule | None,
    lets_go: Callable[[Rule], bool],
) -> Rule | None:
    """Of the rules that match a file name, the unsafe one that refuses it.

    ``exact`` is its exact file-name rule, ``patterns`` the patterns that
    match it in the order of the data, ``extension_rule`` the rule of its
    extension; a rule refuses the file unless ``lets_go`` lets it go. An
    exact file name decides alone: its own rule refuses the name if it is
    unsafe and does not let it go, and nothing else is looked at. Otherwise
    every unsafe pattern and the unsafe extension must let the file go, each
    by its own condition, for it to count as junk (fail closed); the first
    that does not, the patterns before the extension as the classification
    takes them, is the one that refuses. None when no rule refuses. A pure
    function of the rules given, so that every case is tested, those that
    the shipped data cannot stage included; as the Rust crate's
    ``refusing_among``.
    """
    if exact is not None:
        return exact if not exact.safe and not lets_go(exact) else None
    candidates = [*patterns, *([] if extension_rule is None else [extension_rule])]
    return next((rule for rule in candidates if not rule.safe and not lets_go(rule)), None)


def _refusing_rule(name: bytes, judge: _Judge, age: int | None) -> Rule | None:
    """The unsafe rule that refuses the file name ``name``, of age ``age``, if one does.

    :func:`_refusing_among` over the rules of the data that match the name,
    each judged by :func:`_lets_go` as ``judge`` judges. Asked only of a
    name whose verdict is unsafe: at least one unsafe rule matches it, so
    None means that every one lets the file go.
    """
    ext = extension(name)
    return _refusing_among(
        _find_filename_bytes(name),
        (pattern for glob, pattern in _PATTERNS if glob_matches(glob, name)),
        None if ext is None else _find_extension_bytes(ext),
        lambda rule: _lets_go(rule, judge, age),
    )


def _classify_aged(name: bytes, judge: _Judge, age: int | None) -> NameVerdict:
    """Classify a regular file by its name (the stored bytes) and its age, as ``judge`` judges.

    ``age`` is in nanoseconds, None where it is unknown or for a name alone.
    :func:`_classify_bytes` for the judge's platform, and a name whose
    verdict is unsafe made junk (with the rule that decided it) when every
    unsafe rule that matches it lets the file go (overridable with the
    unsafe option, or old enough: see :func:`_lets_go`), or else reported
    with the rule that refuses it (see :func:`_refusing_among`). Nothing
    lets a file go without the option or an age, so the verdict is then the
    classification's, rule for rule. As the Rust crate's ``classify_aged``.

    A name that its own rules let go, and that a companion pattern (``._*``)
    also matches, is a companion of that rule, not junk: it goes only if the
    companion is released as well (its file gone or junk; off macOS, its
    content read with certainty and its quiet period passed), whatever its
    own rules allow (finding C1 of the hostile review of 0.4.0: an old
    ``._report.tmp``, or a ``._Makefile~`` with the unsafe option, went
    beside a file that stayed, and with it that file's tags, Finder
    information or resource fork).
    """
    verdict = _classify_bytes(name, judge.host)
    if verdict.verdict is not Verdict.UNSAFE:
        return verdict
    refusing = _refusing_rule(name, judge, age)
    if refusing is not None:
        return NameVerdict(Verdict.UNSAFE, refusing)
    companion = _companion_rule(name)
    if companion is not None:
        return NameVerdict(Verdict.COMPANION, companion)
    return NameVerdict(Verdict.JUNK, verdict.rule)


def _classify_bytes_with(name: bytes, judge: _Judge) -> NameVerdict:
    """Classify a file name alone, given as bytes, as ``judge`` judges.

    :func:`_classify_aged` without an age, which a name alone cannot have,
    so that a file judged by its age (``.tmp``) is unsafe here. As the Rust
    crate's ``classify_bytes_with``.
    """
    return _classify_aged(name, judge, None)


def _junk_by_age(name: bytes, judge: _Judge, age: int | None) -> bool:
    """Whether the release of the regular file ``name``, of age ``age``, rests on its age.

    An unsafe name that its own rules let go, as ``judge`` judges, with its
    age and not without (a companion among them, which goes only if it is
    released as well: see :func:`_classify_aged`). The removal then deletes
    it only if it has not changed since it was examined (see
    ``unlink_aged`` of the backends). As the Rust crate's ``junk_by_age``.
    """
    return (
        _classify_bytes(name, judge.host).verdict is Verdict.UNSAFE
        and _refusing_rule(name, judge, age) is None
        and _refusing_rule(name, judge, None) is not None
    )


def _classify_directory_bytes(name: bytes, host: Platform | None) -> NameVerdict:
    """Classify a directory name given as the bytes the operating system stores, for ``host``.

    The one judgement of folder names, which every place where a folder is
    judged uses (see the module docstring for the order), as the Rust
    crate's ``classify_directory_bytes``.
    """
    # 1. An exact rule decides alone, safe or not: it is the most specific
    #    rule there is, and the data may not hold a safe one that an unsafe
    #    rule also matches in another case, so it never hides one.
    rule = _find_directory_bytes(name)
    if rule is not None:
        return _of_rule(rule, host)
    # 2. An unsafe name in another ASCII case: a case-insensitive volume
    #    opens the unsafe folder itself under this spelling, so it must be
    #    refused as that folder (fail closed). The first in the data of two
    #    that fold alike.
    rule = _find_unsafe_directory_folded(name)
    if rule is not None:
        return NameVerdict(Verdict.UNSAFE, rule)
    # 3. An unsafe directory pattern, in any ASCII case, the first in the
    #    data. The schema admits no safe one; were one ever loaded, it would
    #    decide nothing here, rather than make junk of a folder.
    for glob, pattern in _DIRECTORY_PATTERNS:
        if not pattern.safe and glob_matches_ignoring_ascii_case(glob, name):
            return NameVerdict(Verdict.UNSAFE, pattern)
    return _UNLISTED


def _unsafe_directory_rule(name: bytes) -> Rule | None:
    """The unsafe folder rule that the folder name ``name`` is judged by, if it is judged unsafe.

    The rule of :func:`_classify_directory_bytes` when its verdict is
    unsafe, and None otherwise. The removal asks this of its target and of
    every folder above it, which are refused under any ASCII spelling of an
    unsafe name exactly as a folder met inside the tree is, because all
    three ask the one judgement (the Rust crate's ``unsafe_directory_rule``).
    """
    # Whether a folder is unsafe does not depend on the platform (only the
    # protection of a safe rule does), so it is asked for none.
    verdict = _classify_directory_bytes(name, None)
    return verdict.rule if verdict.verdict is Verdict.UNSAFE else None


def _disposable_by_name(name: bytes, kind: FileKind, age: int | None, judge: _Judge) -> bool:
    """Whether an entry may be left to a removal as far as its neighbours are concerned.

    Judged by its stored name, its kind and its age ``age`` (nanoseconds,
    None where it is unknown), as ``judge`` judges: a regular file whose
    name is junk (an overridable one with the unsafe option; an old
    ``.tmp``; a ``.DS_Store`` off macOS) or a describer, or a directory whose
    name is a junk directory or a describer (folders are never overridable,
    and never judged by age). Used to settle companions and describers,
    which depend on what lies beside them. As the Rust crate's
    ``disposable_by_name``.
    """
    if kind is FileKind.REGULAR_FILE:
        verdict = _classify_aged(name, judge, age).verdict
    elif kind is FileKind.DIRECTORY:
        verdict = _classify_directory_bytes(name, judge.host).verdict
    else:
        return False
    return verdict in (Verdict.JUNK, Verdict.DESCRIBER)


def classify_name(name: str | bytes) -> NameVerdict:
    """Classify a file name (the last component of a path) by the rules alone.

    The name is judged for the platform the package runs on: off macOS a
    ``.DS_Store`` is plain junk (see the platform rule in the documentation
    of this module, and :attr:`~junk_cleaner.Rule.protected_on`), and a
    ``._NAME`` is a companion everywhere: off macOS only its content, which
    a name does not have, can make it junk beside a file that stays
    (:attr:`~junk_cleaner.Rule.fork_check`).

    A name alone cannot know the list of the files that Windows renames or
    deletes at its next restart: only the judgement of a file on disk
    (:func:`classify`) can, so the verdict here is never
    :attr:`Verdict.PENDING_REBOOT`, and a name that is junk here is not junk
    on disk where the list names the file.

    >>> classify_name("report.TEMP").is_junk
    True
    >>> classify_name("report.tmp").verdict
    <Verdict.UNSAFE: 'unsafe'>
    >>> classify_name("Cargo.lock").verdict
    <Verdict.UNSAFE: 'unsafe'>
    >>> classify_name("main.rs").verdict
    <Verdict.UNLISTED: 'unlisted'>

    A ``.DS_Store`` is protected on macOS alone, where only the Finder reads
    it; a ``._NAME`` is a companion by its name everywhere:

    >>> on_macos = sys.platform == "darwin"
    >>> classify_name("._photo.jpg").verdict
    <Verdict.COMPANION: 'companion'>
    >>> (classify_name(".DS_Store").verdict is Verdict.DESCRIBER) == on_macos
    True
    >>> classify_name(".DS_Store").is_junk != on_macos
    True
    """
    return _classify_bytes(_name_bytes(name), _host())


def classify_directory_name(name: str | bytes) -> NameVerdict:
    """Classify a directory name by the folder rules alone.

    Exactly as :func:`remove_empty_dir` judges its target, the folders
    above it and every folder it meets: an exact directory-name rule
    decides alone; otherwise an unsafe directory-name rule whose name equals
    this one without regard to ASCII case (the first in the data of two
    that are equal so: ``$recycle.bin`` is ``$Recycle.Bin``); otherwise the
    first unsafe directory pattern that matches the name without regard to
    ASCII case (``.Trash-*``); otherwise the name is unlisted.

    A junk directory, or a describer directory whose folder holds nothing
    else that must stay, met inside a tree, is removed whole by
    :func:`remove_empty_dir`, whatever it holds (named as its target, it is
    judged entry by entry); an unsafe one stops it, but inside a junk
    directory, where everything is junk. Safe rules match their exact name
    alone; only ASCII letters fold, so a look-alike outside ASCII is
    unlisted.

    >>> classify_directory_name("@eaDir").verdict
    <Verdict.DESCRIBER: 'describer'>
    >>> classify_directory_name("@eadir").verdict
    <Verdict.UNLISTED: 'unlisted'>
    >>> classify_directory_name(".Trashes").verdict
    <Verdict.UNSAFE: 'unsafe'>
    >>> classify_directory_name(".trash").rule.key
    '.Trash'
    >>> classify_directory_name(".Trash-1001").rule.key
    '.Trash-*'
    """
    return _classify_directory_bytes(_name_bytes(name), _host())


def is_junk_name(name: str | bytes, *, unsafe: bool = False) -> bool:
    """Whether a file with this name would be junk, by the rules alone.

    A companion or a describer is not junk by name alone. With ``unsafe``, a
    name that only overridable unsafe rules match is junk too (see
    :attr:`~junk_cleaner.Rule.overridable`); a name that any unsafe rule
    that is not overridable also matches is not, and an exact file name
    decides alone.

    A name alone cannot know the list of the files that Windows renames or
    deletes at its next restart: only the judgement of a file on disk
    (:func:`is_junk_file`) can, and a file that the list names is never junk,
    whatever its name.

    >>> is_junk_name("report.TEMP")
    True
    >>> is_junk_name("report.bak"), is_junk_name("report.bak", unsafe=True)
    (False, True)
    >>> is_junk_name(".#report.bak", unsafe=True)  # An Emacs lock: never overridable.
    False
    """
    return _classify_bytes_with(_name_bytes(name), _Judge.here(unsafe=unsafe)).is_junk


# --- Files on disk ------------------------------------------------------------------


def _shown(path: PathArg) -> str:
    """The path as text, for messages."""
    return os.fsdecode(os.fspath(path))


def _folder_of(path: bytes) -> bytes:
    """The folder that holds ``path``: its parent, or the current directory for a bare name."""
    return os.path.dirname(path) or b"."


@dataclass(frozen=True, slots=True)
class _Neighbour:
    """An entry of a folder, as the judgement of a companion or a describer beside it sees it.

    As the Rust crate's ``Neighbour``.
    """

    name: bytes
    """The name the folder stores for it."""
    kind: FileKind
    """Its kind, read without following links."""
    newest: int | None
    """The newest of its modification, change and creation times (nanoseconds), where known."""
    modified: int | None = None
    """Its modification time (nanoseconds), where known: what its age is reckoned from."""
    kept: bool = False
    """Whether it stays whatever its name: a file on the list of reboot operations of Windows.

    The cleaning looks for it (see :mod:`junk_cleaner._pending`); a
    describer is then kept beside it, as the Rust crate's ``Neighbour``.
    """


def _listing(folder: bytes, pending: _Pending = _NO_PENDING) -> list[_Neighbour] | None:
    """The entries of ``folder`` with their kinds and times, read without following links.

    The names are the stored names (bytes). None if the folder, or any
    entry still in it, cannot be read: callers then keep whatever they were
    settling, which is the safe outcome. Each regular file on the list of
    reboot operations ``pending`` is marked kept (see :attr:`_Neighbour.kept`):
    a describer stays beside it. As the Rust crate's ``listing_held`` and
    ``collect_listing``.
    """
    try:
        names = os.listdir(_os_path(folder))
    except OSError as caught:
        _reraise_foreign(caught)
        return None
    entries: list[_Neighbour] = []
    engine = _time_engine()
    for name in names:
        try:
            status = os.lstat(_os_path(os.path.join(folder, name)))
        except FileNotFoundError:
            continue  # Gone since the folder was read: it no longer counts.
        except OSError as caught:
            _reraise_foreign(caught)
            return None
        kind = _kind_of(status)
        kept = kind is FileKind.REGULAR_FILE and _held_for_restart(
            pending, os.path.join(folder, name)
        )
        modified, newest = _times_of(os.path.join(folder, name), status, engine)
        entries.append(_Neighbour(name, kind, newest, modified, kept=kept))
    return entries


def _describer_released(
    own: bytes, entries: list[_Neighbour], judge: _Judge, *, folders_stay: bool
) -> bool:
    """Whether the describer named ``own`` may go, judged whole against ``entries``.

    ``entries`` is every entry of its folder (itself among them); the rule
    is that of 0.3.1, and the owner's decision 6 of 2nd December 2026: a
    describer goes only once nothing it may describe is left beside it.
    Every other entry must be another describer, a junk regular file (an
    overridable one with the unsafe option, an old enough one where an age
    decides), a companion (as :func:`_classify_aged` judges it, with its own
    rules and its age) that accompanies this describer, nothing, or
    something itself disposable, or, unless ``folders_stay``, a junk or
    describer folder; a file on the list of reboot operations of Windows,
    companion or not, keeps it. With ``folders_stay`` (a cleaning, which removes no
    folder), any other folder keeps the describer, whatever its name: it
    stays, and may be described. A link, a special file or anything else
    that is not junk keeps it. As the Rust crate's ``describer_released``.
    """
    neighbours = {entry.name: entry for entry in entries}

    def disposable(entry: _Neighbour) -> bool:
        """Whether one neighbour may go, as far as the describer is concerned."""
        if entry.kept or (folders_stay and entry.kind is FileKind.DIRECTORY):
            return False
        age = judge.age_from(entry.modified, entry.newest)
        return _disposable_by_name(entry.name, entry.kind, age, judge)

    for entry in entries:
        if entry.name == own:
            continue
        verdict = (
            _classify_aged(entry.name, judge, judge.age_from(entry.modified, entry.newest))
            if entry.kind is FileKind.REGULAR_FILE and not entry.kept
            else _UNLISTED
        )
        if verdict.verdict is Verdict.COMPANION:
            # A companion counts if what it accompanies is this describer, is
            # gone, or is itself disposable.
            rule = verdict.rule
            target = None if rule is None else _companion_target(rule, entry.name)
            accompanied = None if target is None else neighbours.get(target)
            released = target is not None and (
                target == own or accompanied is None or disposable(accompanied)
            )
        else:
            released = disposable(entry)
        if not released:
            return False
    return True


def _resolve_companion(  # noqa: PLR0913, PLR0917 - the companion, its judge, what lies beside
    path: bytes,
    rule: Rule,
    judge: _Judge,
    pending: _Pending,
    own: _Examined,
    stored: _Stored,
) -> NameVerdict:
    """Settle a companion by looking beside it for the file it accompanies, as ``judge`` judges.

    The companion, examined as ``own``, is junk if that file is gone, or is
    a junk regular file (its own companion or describer settled in turn,
    with the names of the folder ``stored``, listed once; an overridable
    one with the unsafe option), a junk directory or a describer directory,
    stored under exactly the name the companion implies. A file or a folder
    on the list of reboot operations ``pending`` keeps it, whatever it
    holds: it is never read (finding L1). Anything else that is there keeps
    the companion, which would otherwise lose that thing's metadata, unless
    the judgement reads the companion (off macOS, the owner's decision 14)
    and finds, once its quiet period has passed, with certainty, no resource
    fork with content in it (see :func:`_content_releases`). As the Rust
    crate's ``resolve_companion_with``.

    While the list cannot be read (see :mod:`junk_cleaner._pending`), it
    names nothing that can be recognised, and a companion is judged as any
    other: off macOS it is read, and goes if its quiet period has passed and
    it holds no resource fork with content. The rules of that state are kept
    so: the quiet period is always reckoned from the newest of the
    companion's times, as every age then is, and the reading is no rule of
    the unsafe option, which is what that state suspends.
    """
    kept = NameVerdict(Verdict.COMPANION, rule)
    head, name = os.path.split(path)
    # A Companion verdict always has a target; the empty fallback names the
    # folder itself, which is never junk, so the companion would be kept
    # (the safe outcome).
    target = _companion_target(rule, name) or b""
    accompanied = os.path.join(head, target)
    goes = _released(name, rule, judge.host)
    try:
        status = os.lstat(_os_path(accompanied))
    except (FileNotFoundError, NotADirectoryError):
        return goes  # Gone: it describes nothing any more.
    except OSError as caught:
        _reraise_foreign(caught)
        return kept  # Present but unreadable: nothing can be known; keep it.
    kind = _kind_of(status)
    # A file on the list of reboot operations stays, and so does its
    # companion, whatever it holds: it is never read (finding L1). So does a
    # folder on the list, which takes its contents with it at the restart
    # (the second hostile review of 0.4.0 found the companion of a listed
    # folder read and deleted off macOS while the files inside it were kept
    # as pending).
    if _held_for_restart(pending, accompanied):
        return kept
    if kind is FileKind.REGULAR_FILE:
        # Judged as a file on disk, its own age and the list included.
        disposable = _is_junk(accompanied, judge, pending, stored)
    else:
        # The metadata of a junk or describer folder is no more worth keeping
        # than the folder; anything else (a link, a pipe) keeps it.
        disposable = _disposable_by_name(target, kind, None, judge)
    # The file found must be stored under exactly the name the companion
    # implies: on a case-insensitive volume "._desktop.ini" finds
    # "Desktop.ini", which the rules do not call junk.
    if disposable and stored.holds(_folder_of(path), target):
        return goes
    # Off macOS a ._NAME beside a file that stays goes only if it holds no
    # resource fork with content (decision 14), once its quiet period has
    # passed; anything not certain, a failure to read included, keeps it.
    if _fork_checked(rule, judge.host) and _content_releases(path, own, judge):
        return goes
    return kept


def _resolve_describer(path: bytes, rule: Rule, judge: _Judge, pending: _Pending) -> NameVerdict:
    """Settle a describer by listing its folder, as ``judge`` judges.

    The describer is junk if every other entry is another describer, a junk
    regular file (an overridable one with the unsafe option; none that the
    list of reboot operations ``pending`` names, which stays), a junk
    directory, or a companion that accompanies this describer, nothing, or
    something itself disposable. Anything else keeps the describer, whose
    metadata (Finder comments, resource forks, extended attributes) may
    exist nowhere else.
    """
    kept = NameVerdict(Verdict.DESCRIBER, rule)
    entries = _listing(_folder_of(path), pending)
    if entries is None:
        return kept
    # Junk and describer folders count as disposable here, as a removal,
    # which takes them with the folder, counts them.
    if _describer_released(os.path.basename(path), entries, judge, folders_stay=False):
        return NameVerdict(Verdict.JUNK, rule)
    return kept


def _judged_name(path: bytes, platform: str = sys.platform) -> bytes | None:
    """The name by which the file at ``path`` is to be judged: the name stored for it.

    On Windows the path given may reach a file under another name: Win32
    strips trailing dots and spaces from the last component, and resolves
    8.3 short names (``INDEX~1.TMP`` for ``index.tmpl``). The stored name is
    read back from the final path of the file (``GetFinalPathNameByHandleW``,
    through :func:`os.path.realpath`), as the Rust crate reads it through
    ``fs::canonicalize``; if it cannot be, None keeps the file (the safe
    outcome). Elsewhere the name given is the name stored, as far as the
    rules are concerned.
    """
    if platform == "win32":
        try:
            canonical = os.path.realpath(_os_path(path), strict=True)
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            return None
        return os.path.basename(canonical)
    return os.path.basename(path)


def classify(path: PathArg) -> NameVerdict:
    """Classify the file at ``path``, without following symbolic links.

    A companion is settled by looking beside it for the file it
    accompanies, and a describer by listing its folder. The classification
    takes no option: it reports the verdict of the rules alone, and the rule
    that decided it, which says whether it is overridable;
    :func:`is_junk_file` applies the unsafe option. It judges for the
    platform the package runs on: off macOS a ``.DS_Store`` is junk whatever
    lies beside it, and a ``._NAME`` beside a file that stays is junk only if
    nothing has touched it for more than ten minutes (the newest of its
    times) and reading it shows, with certainty, that it holds no resource
    fork with content (an orphaned one is junk everywhere, without being
    read).

    The list of the files that Windows renames or deletes at its next
    restart (``PendingFileRenameOperations``) is read once, and consulted
    for every verdict (the owner's decision 15 of 2nd December 2026, as
    amended): a file that it names is :attr:`Verdict.PENDING_REBOOT`,
    whatever its name or age, and so is one of which it cannot be told
    whether the list names it (it fails closed); a companion of such a file,
    and a describer beside one, are kept. Where the list cannot be read,
    ages are reckoned from the newest of the modification, change and
    creation times.

    Raises:
        PathNotFoundError: Nothing exists at ``path``.
        NotAFileError: ``path`` names something other than a regular file.
        JunkCleanerIOError: The file system cannot be asked, for example for
            lack of permission; or, with ``errno`` ``EINVAL``, ``path`` is a
            ``str`` that the file system cannot encode (a lone surrogate on
            POSIX), which names no file there.
    """
    return _classify_here(path)


def _classify_here(path: PathArg, *, unsafe: bool = False) -> NameVerdict:
    """Classify the file at ``path`` as :func:`classify` does, with the unsafe option ``unsafe``.

    With the list of reboot operations of this system, read once (see
    :mod:`junk_cleaner._pending`): a file on it is
    :attr:`Verdict.PENDING_REBOOT`, and a list that cannot be read makes
    ages be reckoned from the newest of a file's times, and suspends the
    unsafe option's overridable rules. What
    :func:`classify` and :func:`is_junk_file` answer; as the Rust crate's
    ``classify_here``.

    Raises:
        As :func:`classify`.
    """
    # Imported here: the removal imports this module.
    from ._remove_empty import _pending_here  # noqa: PLC0415

    pending, age_by = _pending_here()
    return _classify(path, _Judge.here(unsafe=unsafe).reckoning(age_by), pending)


def _classify(path: PathArg, judge: _Judge, pending: _Pending = _NO_PENDING) -> NameVerdict:
    """Classify the file at ``path`` as :func:`classify` does, as ``judge`` judges.

    A name that the unsafe option makes junk is junk (see
    :func:`_classify_bytes_with`), a ``.DS_Store`` off macOS is junk, a
    ``._NAME`` off macOS is read before it is kept, and companions and
    describers are settled by the same judge,
    so that an overridable file beside a describer counts as junk there too.
    A regular file on the list of reboot operations ``pending`` (none by
    default) is :attr:`Verdict.PENDING_REBOOT`, whatever verdict its name
    and age would give, and so is one of which it cannot be told (see
    :meth:`~junk_cleaner._pending._Pending.holds`); a companion of such a
    file, and a describer beside one, are kept. As the Rust crate's
    ``classify_listed`` (``classify_with`` without a list).

    Raises:
        As :func:`classify`.
    """
    return _classify_in(path, judge, pending, _Stored())


def _classify_in(path: PathArg, judge: _Judge, pending: _Pending, stored: _Stored) -> NameVerdict:
    """Classify the file at ``path`` as :func:`_classify` does, with the names of its folder.

    ``stored`` holds them, listed once for every companion that the
    judgement settles there (a companion of a companion included: finding
    Q1). A ``str`` path that the encoding of the file system cannot encode
    (a lone surrogate on POSIX) names no file there: it raises
    :class:`~junk_cleaner.exceptions.JunkCleanerIOError` (``EINVAL``), never
    :class:`UnicodeEncodeError` (finding P1). As the Rust crate's
    ``classify_in``.

    Raises:
        As :func:`classify`.
    """
    try:
        raw = os.fsencode(os.fspath(path))
    # Never on Windows, whose os.fsencode encodes every str (UTF-8 with
    # "surrogatepass", PEP 529); such a path is looked up there, and is judged
    # by its name like any other.
    except UnicodeEncodeError as error:  # pragma: not windows
        raise JunkCleanerIOError(errno.EINVAL, UNENCODABLE, _shown(path)) from error
    try:
        # os.lstat looks at the link itself, never at its target.
        status = os.lstat(_os_path(raw))
    except (FileNotFoundError, NotADirectoryError):
        raise PathNotFoundError(_shown(path)) from None
    except OSError as error:
        # What a signal handler raised is no failure of the file system, and
        # propagates as it is (the second review of 0.4.0).
        _reraise_foreign(error)
        raise JunkCleanerIOError(error.errno, error.strerror, _shown(path)) from error
    except ValueError as error:  # A path holding a NUL character.
        raise JunkCleanerIOError(errno.EINVAL, str(error), _shown(path)) from error
    kind = _kind_of(status)
    if kind is not FileKind.REGULAR_FILE:
        raise NotAFileError(_shown(path), kind)
    # The list first: a file that it names is kept whatever its name gives.
    if _held_for_restart(pending, raw):
        return _PENDING_REBOOT
    name = _judged_name(raw)
    if name is None:
        return _UNLISTED
    # Settling looks beside the file under the name it is judged by; the
    # file itself is judged with its age, from the status just read.
    judged = os.path.join(os.path.dirname(raw), name)
    engine = _time_engine()
    modified, newest = _times_of(raw, status, engine)
    age = judge.age_from(modified, newest)
    verdict = _classify_aged(name, judge, age)
    if verdict.verdict is Verdict.COMPANION and verdict.rule is not None:
        own = _examined(status, newest, engine)
        return _resolve_companion(judged, verdict.rule, judge, pending, own, stored)
    if verdict.verdict is Verdict.DESCRIBER and verdict.rule is not None:
        return _resolve_describer(judged, verdict.rule, judge, pending)
    return verdict


def _is_junk(
    path: PathArg, judge: _Judge, pending: _Pending = _NO_PENDING, stored: _Stored | None = None
) -> bool:
    """Whether the file at ``path`` is junk as ``judge`` judges, with the list ``pending``.

    With the names of its folder ``stored`` where the caller has them
    (listed once: see :class:`_Stored`). Any failure answers False.
    """
    try:
        return _classify_in(path, judge, pending, _Stored() if stored is None else stored).is_junk
    except (PathNotFoundError, NotAFileError, JunkCleanerIOError):
        return False


def _held_for_restart(pending: _Pending, path: PathArg) -> bool:
    """Whether the file at ``path`` is on the list of reboot operations ``pending``.

    By its identity (through the backend of the platform), or by its final
    path (its canonical path, as the Rust crate's ``fs::canonicalize`` gives
    it); taken to be where neither can be had (it fails closed). Never
    where the list is empty, and nothing is then read. As the Rust crate's
    ``held_for_restart`` of ``is_junk``.
    """
    if not pending:
        return False
    # Imported here: the removal imports this module.
    from ._remove_empty import _identity_at  # noqa: PLC0415

    def final_path() -> str | None:
        """The canonical path of the file, if it can be had."""
        try:
            return os.path.realpath(_os_path(os.fsdecode(os.fspath(path))), strict=True)
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            return None

    return pending.holds(_identity_at(path), final_path)


def is_junk_file(path: PathArg, *, unsafe: bool = False) -> bool:
    """Return True if the file at ``path`` is a junk file that can be safely deleted.

    A file is junk if it is a regular file (not a symbolic link, directory or
    special file) and its name is junk by the rules of the canonical data; a
    companion file is junk if the file it accompanies is gone or is junk
    itself, and a describer (``.DS_Store``) if every other entry of its
    folder is gone or junk. A path that does not exist, cannot be examined,
    or names anything but a regular file is not junk; :func:`classify` tells
    these cases apart.

    With ``unsafe``, a file whose name only overridable unsafe rules match
    is junk too (see :func:`is_junk_name`), and counts as junk beside a
    companion or a describer. The file is judged for the platform the
    package runs on: off macOS a ``.DS_Store`` is junk whatever lies beside
    it, and a ``._NAME`` beside a file that stays is junk only if it has been
    left alone for more than ten minutes (the newest of its times) and
    reading it shows, with certainty, that it holds no resource fork with
    content (the owner's decision 14 of 2nd December 2026: Samba keeps the
    resource forks of a Linux server's files in such files). A name that the
    companion pattern ``._*`` matches is a companion whatever its own unsafe
    rules allow (an old ``._report.tmp``; a ``._Makefile~`` with
    ``unsafe``): it is junk only if those rules let it go and the companion
    is released as well. A ``str`` path that the file system cannot encode
    (a lone surrogate on POSIX) is no file there, and is not junk.

    The file's age is the time since its last modification. On Windows a
    file that the system's list of operations pending at the next restart
    names (``PendingFileRenameOperations``) is never junk, whatever its name
    or age, and neither is its companion; where that list cannot be read,
    ages are reckoned from the newest of the modification, change and
    creation times, and ``unsafe`` lets no overridable rule decide (only
    safe junk is junk then: it fails closed; the owner's decision 15 of 2nd
    December 2026, as amended, and the review of 0.4.0). :func:`classify`
    gives such a file the verdict :attr:`Verdict.PENDING_REBOOT`: this is
    whether that verdict is junk.

    The name is judged as given; on a case-insensitive volume, give it as
    the volume stores it (from a directory listing, for example).
    """
    try:
        return _classify_here(path, unsafe=unsafe).is_junk
    except (PathNotFoundError, NotAFileError, JunkCleanerIOError):
        return False
