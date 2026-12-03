# ***************************************************************************
# junk-cleaner — detect junk and temporary files by name, and remove directory
# trees that contain nothing else
#
# The folders of the operating system and of installed software, which a
# removal and a cleaning refuse as their target, or as a folder their target
# lies inside, and never enter (decision S2 of the review of 0.4.0): the
# counterpart of src/remove_empty/system_folders.rs.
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

r"""The folders of the operating system and of installed software.

The owner's decision S2 of 2nd December 2026, recorded in the review of
0.4.0, and the answers to the second review of 3rd December: refusing only
the root of the system left ``clean_dir`` of ``C:\Windows``, ``C:\Program
Files`` and ``/usr`` accepted, where the default rules would delete the
``desktop.ini`` files that give system folders their appearance, old
``.tmp`` files and the contents of programs' ``__pycache__`` folders.

A removal and a cleaning refuse a target that is, or lies inside, one of
these folders, and a walk never enters a folder with the identity of one of
them:

- **Windows:** the folder of Windows, as the system reports it
  (``GetSystemWindowsDirectoryW``) and as the variables ``SystemRoot`` and
  ``windir`` give it; ``Program Files``, ``Program Files (x86)``, ``Program
  Files (Arm)`` and ``ProgramData``, as the variables ``ProgramFiles``,
  ``ProgramFiles(x86)``, ``ProgramFiles(Arm)``, ``ProgramW6432``,
  ``ProgramData`` and ``ALLUSERSPROFILE`` give them; and the five by their
  standard names on the system's drive: the union of all of them
  (:func:`windows_folders`).
- **macOS:** :data:`MACOS`, except the users' temporary folders inside
  ``/private`` (:data:`MACOS_EXCEPTED`), and so ``/tmp``, ``/var/tmp`` and
  ``$TMPDIR``, which lead there.
- **Linux:** :data:`LINUX`, those that exist, except the folders inside them
  where people's files and volumes are (:data:`LINUX_EXCEPTED`).
- Elsewhere none.

Home folders, other drives and mounted volumes stay cleanable.

A target is compared with them by identity (device and identity on it),
which links, firmlinks, bind mounts and ``subst`` drives do not change, and
by canonical path: the target itself, by the identity of the directory that
was examined, and then every folder above it, from the path at which its
parent was found to lie (the path read back from the parent opened), each
examined by its path (its identity as well as its path compared). The first
of them that is an excepted folder lets the target be, and the first that is
one of the folders refuses it, naming that folder (:func:`folder_words`). A
folder above the target that cannot be examined refuses it
(:data:`UNEXAMINED`): it fails closed (one that is not there is compared by
its path alone). Both are :class:`~junk_cleaner.exceptions.JunkCleanerIOError`
(``EINVAL``). Where the path above a target is not where it lies:

- **The data volume of macOS** (``/System/Volumes/Data``) holds the folders
  that the system's firmlinks show at the root: a target below it, through a
  firmlinked folder (one with the same identity at the root), is judged by
  the path it mirrors, so that both paths have one answer (:func:`mirrored`).
- **A bind mount of Linux** shows a folder of one file system at another
  path: where the mount that holds the target shows a folder other than its
  file system's root, the path that the folder has on a mount of the whole
  file system (``/proc/self/mountinfo``) is judged as well
  (:meth:`Protected.aliases`); where no such mount shows it, a target on the
  device of one of the folders is refused (:func:`unplaced_words`): it fails
  closed.
- **A share of this computer** (``\\localhost\C$\Windows``, or a share of any
  of its folders) shows them at a path that names no folder of the system: a
  target reached through a share whose server is this computer, or through an
  administrative share of any server (one that Windows itself makes: a
  drive's, such as ``C$``, or ``ADMIN$``, ``PRINT$`` or ``IPC$``), is refused,
  and is to be cleaned by its local path, on the computer that holds it
  (:func:`shared`). A hidden share that people make on another server
  (``\\nas\home$``) is a share like any other (the owner's decision of 3rd
  December 2026).
- **A mounted share** shows the same folders on macOS and Linux, at a path
  that names no share at all (``/Volumes/C$``, ``/mnt/x``): a target that
  lies on a share that a target may not be reached through, mounted, is
  refused as well, naming the share and the mount, never the user or the
  password that the mount may record (:func:`mounted_words`). The mount is
  told by the file system of the target, and of every folder above it that
  lies on another one: on Linux by the mount of ``/proc/self/mountinfo``
  with its device, whose kind is the kernel's SMB client (``cifs``,
  ``smb3``) and whose source names the share (:func:`source_share`); on
  macOS by the file system that ``statfs`` reports (``smbfs``, and the
  share from which it is mounted). A FUSE client that shows the shares it
  has mounted as folders of one file system is read from the folder's path:
  GNOME's gvfs (``/run/user/<uid>/gvfs``, a share as
  ``smb-share:server=…,share=…``: :func:`gvfs_share`) and KDE's kio-fuse (a
  share as ``smb/<server>/<share>``: :func:`kio_share`). A walk never enters
  a folder on another file system, and passes by, or stops at, a folder of
  such a share that one of these clients shows (:meth:`Protected.entered`).
  It fails closed: where the system cannot describe the file system that
  holds the target (``statfs`` fails: :data:`UNDESCRIBED`; but a folder that
  is not there, which has none, is judged by its path alone), or describes a
  share whose name cannot be read (:data:`UNTOLD`), the target is refused.
  On Linux, where the table cannot be read, or holds no mount for the
  device, the kind of the file system is asked of ``statfs`` (``f_type``,
  its magic number: :func:`kind_of_magic`): an SMB share is refused, its
  name untold, and a folder of a FUSE file system is read from its path
  alone (a folder named as gvfs names a share's, or ``smb/<server>/<share>``
  below a folder named as kio-fuse names its own).
- **An installation of Windows elsewhere** (a Windows drive mounted on macOS
  or Linux through any share, ``/Volumes/[C] Windows 11``, WSL's ``/mnt/c``,
  a partition of a computer that starts two systems, a disk from another
  computer, or another drive on Windows itself) holds the same folders under
  a path that names none of them (the owner's decision of 3rd December
  2026). Its root is told by its contents: a folder that holds a folder
  named ``Windows`` that holds a folder named ``System32``, their names
  compared in ASCII case alone (:func:`installation_root`). That root is
  refused as a target, as the root of the system is
  (:func:`installation_words`), and so are its standard folders
  (:data:`WINDOWS_STANDARD`) and everything inside them, as the folders of
  the system are; its users' folders (``Users``) stay cleanable, as on
  Windows itself. The target and every folder above it are looked at (one
  listing of each, and of a ``Windows`` found in it), and a walk passes by,
  or stops at, a folder that is one, told from its entries, already listed,
  and only where one is named ``Windows`` from a listing of that one too.
- What no comparison of paths or of the identities above the target can see
  is not seen: a directory hard link of HFS+ (which only Time Machine makes,
  on volumes that macOS no longer formats) shows a folder below another
  parent, and only the identity of the folder itself is compared.

The folders are examined through the platform's own means (:func:`examine`:
``os.stat`` on POSIX, the Windows engine's handles on Windows), never
through the backend of the walk, so that what a test stages through its
backend does not change them; the identity of the target, and of each folder
met in the walk, is the backend's. As the Rust crate's
``remove_empty::system_folders``.
"""

from __future__ import annotations

import enum
import errno
import os
import socket
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import PurePath
from typing import Final, Literal, TypeAlias

from .exceptions import JunkCleanerIOError, _reraise_foreign

#: The folders of macOS that a target may be neither, nor lie inside: the
#: system, its libraries, its programs and the installed ones (``/opt``, where
#: MacPorts lives in ``/opt/local``, as ``Program Files`` on Windows),
#: ``/private``, which holds ``/etc`` and ``/var`` (but see
#: :data:`MACOS_EXCEPTED`), and ``/pkg``, a folder of Apple's firmlinked at the
#: root.
MACOS: Final = (
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/private",
    "/Applications",
    "/opt",
    "/pkg",
)

#: The users' temporary folders inside ``/private``, which stay cleanable, with
#: all that lies inside them (and so ``/tmp``, ``/var/tmp`` and ``$TMPDIR``,
#: which lead there).
MACOS_EXCEPTED: Final = ("/private/tmp", "/private/var/tmp", "/private/var/folders")

#: The folders of Linux that a target may be neither, nor lie inside: the
#: system, its libraries, its configuration, its boot files, installed
#: software, its variable data and its virtual file systems (those that exist
#: on the system), but see :data:`LINUX_EXCEPTED`.
LINUX: Final = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc",
    "/boot",
    "/opt",
    "/var",
    "/proc",
    "/sys",
    "/dev",
    "/run",
)

#: The folders inside those of Linux where people's files and volumes are, which
#: stay cleanable with all that lies inside them: removable volumes
#: (``/run/media/$USER``), the users' runtime folders (``/run/user``, where
#: GNOME's gvfs shows remote folders), the home folders of the image-based
#: systems (``/var/home``, ``/var/mnt``), and the temporary folder kept across
#: restarts (``/var/tmp``).
LINUX_EXCEPTED: Final = (
    "/run/media",
    "/run/user",
    "/var/home",
    "/var/mnt",
    "/var/tmp",  # noqa: S108 - a folder compared with, never written to
)

#: The variables of the environment of Windows that name a folder of the
#: system or of installed software, in the order in which they are read.
WINDOWS_VARIABLES: Final = (
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramFiles(Arm)",
    "ProgramW6432",
    "ProgramData",
    "ALLUSERSPROFILE",
)

#: The standard names of those folders on the system's drive.
WINDOWS_STANDARD: Final = (
    "Windows",
    "Program Files",
    "Program Files (x86)",
    "Program Files (Arm)",
    "ProgramData",
)

#: The names by which a computer calls itself in the path of a share, in lower
#: case: a share whose server is one of these, or the computer's own name, is a
#: share of this computer (see :func:`shared`).
LOCAL_SERVERS: Final = ("localhost", "127.0.0.1", "::1", "[::1]", "0--1.ipv6-literal.net", ".")

#: The administrative shares that Windows itself makes on every computer, besides
#: one for each drive (``C$``), in upper case: ``ADMIN$`` shows the folder of
#: Windows, ``PRINT$`` the printers' drivers below it, and ``IPC$`` the channel of
#: its remote calls. A share of another server with one of these names, or a
#: drive's, is refused (see :func:`_administrative`); any other whose name ends in
#: ``$`` is only hidden, and is a share like any other. As the Rust crate's.
ADMINISTRATIVE_SHARES: Final = ("ADMIN$", "PRINT$", "IPC$")


def _administrative(share: str) -> bool:
    """Whether ``share``, the name of a share, is an administrative share that Windows makes.

    A drive's (one ASCII letter and ``$``: ``C$``), or one of
    :data:`ADMINISTRATIVE_SHARES`, in any ASCII case. As the Rust crate's
    ``administrative``.
    """
    name = share.encode("utf-8", "surrogatepass")
    drive = len(name) == 2 and name[:1].isalpha() and name[1:] == b"$"  # noqa: PLR2004
    return drive or any(name.upper() == known.encode() for known in ADMINISTRATIVE_SHARES)


#: The kinds of file system as which a kernel mounts a share of an SMB server:
#: ``cifs`` and ``smb3`` (Linux's client, under either of its names) and
#: ``smbfs`` (macOS's, and Linux's before 2.6.37).
SMB_KINDS: Final = ("cifs", "smb3", "smbfs")

#: The kind of file system of GNOME's gvfs, whose folder (``/run/user/<uid>/gvfs``)
#: shows each share that it has mounted as a folder of its own (see
#: :func:`gvfs_share`).
GVFS: Final = "fuse.gvfsd-fuse"

#: The kind of file system of KDE's kio-fuse, whose folder shows a share of an SMB
#: server as ``smb/<server>/<share>`` (see :func:`kio_share`).
KIO_FUSE: Final = "fuse.kio-fuse"

#: The kind of file system that ``statfs`` reports on Linux for a FUSE file system,
#: of whatever client: without the table, a share that gvfs or kio-fuse shows is
#: read from the path alone (see :func:`kind_of_magic`).
FUSE: Final = "fuse"

#: The magic numbers by which Linux's ``statfs`` names (in ``f_type``) the kinds of
#: file system that may show an SMB share, and the kinds they stand for:
#: ``CIFS_SUPER_MAGIC`` and ``SMB2_SUPER_MAGIC`` (the kernel's client, ``cifs`` and
#: ``smb3``), ``SMB_SUPER_MAGIC`` (the ``smbfs`` of Linux before 2.6.37) and
#: ``FUSE_SUPER_MAGIC`` (any FUSE client), as ``<linux/magic.h>`` defines them.
#: ksmbd is a server, and mounts nothing. As the Rust crate's.
MAGIC_KINDS: Final = {0xFF53_4D42: "cifs", 0xFE53_4D42: "smb3", 0x517B: "smbfs", 0x6573_5546: FUSE}

#: The refusal of a target whose file system, or that of a folder above it that
#: lies on another one, the system cannot describe (``statfs`` fails, as it may on
#: a share whose server has gone): it fails closed. The same words as the Rust
#: crate's.
UNDESCRIBED: Final = (
    "the file system that holds it cannot be examined, so it cannot be shown to lie outside "
    "a share of this computer, or an administrative share, mounted"
)

#: The refusal of a target that lies on a mounted share of an SMB server whose
#: name cannot be read (a source that names no share, or, on Linux without the
#: table, the kind of file system alone): it fails closed. The same words as the
#: Rust crate's.
UNTOLD: Final = (
    "it lies on a mounted share of an SMB server that cannot be named, so it cannot be shown "
    "to be other than a share of this computer, or an administrative share"
)


def kind_of_magic(magic: int) -> str:
    """The kind of file system that Linux's ``statfs`` names by the magic number ``magic``.

    Among those that may show an SMB share (see :data:`MAGIC_KINDS`); the
    empty kind for any other. Pure, so that it is tested on every platform.
    As the Rust crate's.
    """
    return MAGIC_KINDS.get(magic, "")


#: The root of the data volume of macOS, whose firmlinked folders the root of
#: the system shows (see :func:`mirrored`).
DATA_VOLUME: Final = "/System/Volumes/Data"

#: The refusal of a target above which a folder cannot be examined: it cannot
#: be shown to lie outside the folders of the system (it fails closed). The
#: same words as the Rust crate's.
UNEXAMINED: Final = (
    "a folder above it cannot be examined, so it cannot be shown to lie outside "
    "the folders of the operating system and of installed software"
)

#: The identity of a folder: its device and its identity on that device, each
#: where known.
Identity: TypeAlias = "tuple[int | None, int | None]"

#: Examines the folder at a path, following links: its identity, or an
#: :class:`OSError`.
Examine: TypeAlias = Callable[[str], "tuple[int | None, int | None]"]

#: The line and paragraph separators and the bidirectional controls, which the
#: programs escape in a path as they escape a control character.
_REORDERING: Final = frozenset(
    {0x2028, 0x2029, 0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
)

#: The letters after a backslash that begin an escape.
_ESCAPE_LETTERS: Final = ("\\", "n", "r", "t", "x", "u")


def _is_escaped(code: int) -> bool:
    """Whether the character of ``code`` is escaped wherever it stands (as the Rust crate's)."""
    return code <= 0x1F or code == 0x7F or 0x80 <= code <= 0x9F or code in _REORDERING  # noqa: PLR2004


def _units(text: str, platform: str = sys.platform) -> list[tuple[str, int]]:
    """The units of a path as the system holds it: characters, bytes that are no text, surrogates.

    On Windows its code points, a lone surrogate a unit of its own; elsewhere
    the bytes of the file system's encoding, read as UTF-8, a byte that is
    no part of any character a unit of its own. As the Rust crate's
    ``units_of_wide`` and ``units_of_bytes``.
    """
    if platform == "win32":
        return [
            ("surrogate" if 0xD800 <= ord(char) <= 0xDFFF else "text", ord(char))  # noqa: PLR2004
            for char in text
        ]
    try:
        data = os.fsencode(text)
    except UnicodeEncodeError:  # pragma: not windows - Windows encodes every str (PEP 529)
        data = text.encode("utf-8", "surrogatepass")
    return [
        ("byte", ord(char) - 0xDC00) if 0xDC80 <= ord(char) <= 0xDCFF else ("text", ord(char))  # noqa: PLR2004
        for char in data.decode("utf-8", "surrogateescape")
    ]


def _leader(unit: tuple[str, int]) -> str:
    """The first character that ``unit`` is printed as: a backslash for every escaped unit."""
    kind, code = unit
    return chr(code) if kind == "text" and not _is_escaped(code) else "\\"


def _escaped_character(code: int) -> str:
    """The character of ``code``, not a backslash, as it is printed: escaped where it is."""
    names = {9: "\\t", 10: "\\n", 13: "\\r"}
    if code in names:
        return names[code]
    if code <= 0x1F or code == 0x7F:  # noqa: PLR2004
        return f"\\x{code:02x}"
    if _is_escaped(code):
        return f"\\u{{{code:x}}}"
    return chr(code)


def escaped(path: str, platform: str = sys.platform) -> str:
    r"""The path ``path`` as the programs print it, which the Rust crate's ``escape_path`` writes.

    Every control character, line separator and bidirectional control, and
    whatever is not valid text, escaped (``\n``, ``\x1b``, ``\u{2028}``,
    ``\xff``; on Windows an unpaired surrogate as ``\u{d800}``), and a
    backslash doubled where it would begin an escape: so that no name can
    break or forge a line, reorder what a terminal shows, or drive it.
    """
    units = _units(path, platform)
    pieces: list[str] = []
    for index, (kind, code) in enumerate(units):
        if kind == "text" and code == 0x5C:  # noqa: PLR2004
            following = units[index + 1] if index + 1 < len(units) else None
            ambiguous = following is not None and _leader(following) in _ESCAPE_LETTERS
            pieces.append("\\\\" if ambiguous else "\\")
        elif kind == "text":
            pieces.append(_escaped_character(code))
        elif kind == "byte":
            pieces.append(f"\\x{code:02x}")
        else:
            pieces.append(f"\\u{{{code:x}}}")
    return "".join(pieces)


def folder_words(folder: str) -> str:
    """The words of the refusal of a target that is, or lies inside, the folder ``folder``.

    Also of a folder with its identity met in a walk: the folder named as
    the programs print a path (:func:`escaped`). The same words as the Rust
    crate's.
    """
    return (
        f"it is a folder of the operating system or of installed software ({escaped(folder)}), "
        "or lies inside one; clean or remove a folder of your own instead"
    )


def unplaced_words(folder: str) -> str:
    """The words of the refusal of a target that a bind mount shows on the device of ``folder``.

    Where no mount of its whole file system tells where it lies (see
    :meth:`Protected.aliases`): it cannot be shown to lie outside the
    folders of the system (it fails closed). The same words as the Rust
    crate's.
    """
    return (
        "it lies, through a mount that shows a folder of its file system, on the file "
        f"system of a folder of the operating system or of installed software ({escaped(folder)}), "
        "and where cannot be told, so it cannot be shown to lie outside it"
    )


def shared_words(share: str) -> str:
    r"""The words of the refusal of a target reached through ``share`` (``\\server\share``).

    A share of this computer, or an administrative share (see
    :func:`shared`). The same words as the Rust crate's.
    """
    return (
        "it is reached through a share of this computer, or an administrative share "
        f"({escaped(share)}); clean or remove it by its local path, on the computer that holds "
        "it, instead"
    )


def installation_words(root: str) -> str:
    """The words of the refusal of a target that is the root of an installation of Windows.

    ``root`` (see :func:`installed`), or of a folder that is one met in a
    walk: the root named as the programs print a path. The same words as
    the Rust crate's.
    """
    return (
        f"it is the root of an installation of Windows ({escaped(root)}), which holds its "
        "system; clean or remove a folder of your own inside it instead"
    )


def standard(name: str) -> bool:
    """Whether ``name`` is one of :data:`WINDOWS_STANDARD`, in any ASCII case."""
    folded = os.fsencode(name).lower()
    return any(folded == folder.lower().encode() for folder in WINDOWS_STANDARD)


def installed(place: str) -> str | None:
    """The words of the refusal of a target at ``place`` in an installation of Windows.

    That is the root of one, or lies inside one of its standard folders (see
    the module docs): the target and every folder above it, each looked at
    by :func:`installation_root`; a folder of its users (``Users``) is not
    refused, but an installation above that root still is looked for. None
    where it is neither. As the Rust crate's.
    """
    below: str | None = None
    folder = place
    while folder:
        if installation_root(folder):
            if below is None:
                return installation_words(folder)
            if standard(below):
                return folder_words(os.path.join(folder, below))
        above = os.path.dirname(folder)
        if above == folder:
            break
        below, folder = os.path.basename(folder), above
    return None


def installation_root(folder: str) -> bool:
    """Whether the folder at ``folder`` is the root of an installation of Windows.

    It holds a folder named ``Windows`` that holds a folder named
    ``System32``, in any ASCII case (see :func:`_named_folders`). A
    ``Windows`` whose ``System32`` cannot be looked at counts (it fails
    closed: the root's other folders may be reached); a ``Windows`` that
    cannot be looked at does not, since only a folder that cannot be
    searched, below which nothing can be reached, hides it. As the Rust
    crate's.
    """
    return any(
        _named_folders(windows, "System32", closed=True)
        for windows in _named_folders(folder, "Windows", closed=False)
    )


def _named_folders(path: str, name: str, *, closed: bool) -> list[str]:
    """The folders in the folder at ``path`` named ``name`` in any ASCII case.

    From one listing of it; where it cannot be listed (a folder that may be
    searched but not read), from the usual spellings of ``name`` (as
    written, in upper case, in lower case), each looked at. An entry that
    cannot be looked at for another reason than its absence counts as a
    folder where ``closed`` (it fails closed), and does not otherwise. As
    the Rust crate's ``named_folders``.
    """
    wanted = name.lower().encode()
    try:
        candidates = [
            os.path.join(path, entry)
            for entry in os.listdir(path)
            if os.fsencode(entry).lower() == wanted
        ]
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        candidates = [os.path.join(path, each) for each in (name, name.upper(), name.lower())]
    found: list[str] = []
    for candidate in candidates:
        try:
            if stat.S_ISDIR(os.stat(candidate).st_mode):
                found.append(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            if closed:
                found.append(candidate)
    return found


def mounted_words(share: str, mount: str) -> str:
    """The words of the refusal of a target on the share ``share``, mounted at ``mount``.

    ``share`` is ``//server/share``, without the user or the password that a
    mount may record; a share of this computer, or an administrative share
    (see :meth:`Protected.refuse`). Both named as the programs print a path.
    The same words as the Rust crate's.
    """
    return (
        "it lies on a share of this computer, or an administrative share "
        f"({escaped(share)}), mounted at {escaped(mount)}; clean or remove it by its local "
        "path, on the computer that holds it, instead"
    )


def _drive_of(path: str) -> str | None:
    r"""The drive (``C:``, its letter as given) of a path of Windows, plainly or verbatim written.

    ``\\?\C:\`` and ``\??\C:\`` included; None for any other.
    """
    for prefix in ("\\\\?\\", "\\??\\"):
        if path.startswith(prefix):
            path = path[len(prefix) :]
            break
    letter = path[:1]
    if path[1:2] == ":" and letter.isascii() and letter.isalpha():
        return path[:2]
    return None


def windows_folders(windows_directory: Callable[[], str], environ: Mapping[str, str]) -> list[str]:
    """The folders of Windows, from the folder of Windows the system reports and the environment.

    That folder (``windows_directory``: ``GetSystemWindowsDirectoryW``,
    where it can be had); the folder that each of :data:`WINDOWS_VARIABLES`
    names in ``environ``; and :data:`WINDOWS_STANDARD` on the system's
    drive: the drive of the folder of Windows, else of ``SystemRoot``, else
    of ``windir``, else ``SystemDrive``, else ``C:``, so that the standard
    folders are refused wherever nothing says where the system lies (it
    fails closed). Each once, by its key; an empty value names nothing.
    Pure, so that it is tested on every platform. As the Rust crate's.
    """
    try:
        folder = windows_directory()
    except OSError as caught:
        _reraise_foreign(caught)
        folder = ""
    candidates = (
        folder,
        environ.get("SystemRoot", ""),
        environ.get("windir", ""),
        environ.get("SystemDrive", ""),
    )
    drive = next((found for found in map(_drive_of, candidates) if found is not None), "C:")
    given = [folder, *(environ.get(name, "") for name in WINDOWS_VARIABLES)]
    standard = [f"{drive}\\{name}" for name in WINDOWS_STANDARD]
    folders: list[str] = []
    for value in [*(value for value in given if value), *standard]:
        key = key_of(value, windows=True)
        if all(key_of(found, windows=True) != key for found in folders):
            folders.append(value)
    return folders


def shared(path: str, computer: str | None) -> str | None:
    r"""The share (``\\server\share``, as written) through which ``path`` reaches its folder.

    If it is a share of this computer, whose server is one of
    :data:`LOCAL_SERVERS` or ``computer`` (the computer's own name), in any
    ASCII case, or an administrative share that Windows makes (a drive's,
    ``C$``, or one of :data:`ADMINISTRATIVE_SHARES`: see
    :func:`_administrative`), on any server; None for any other path, a hidden
    share of another server (``\\nas\home$``) included. A share is read
    written plainly (``\\server\share``, either separator) or verbatim
    (``\\?\UNC\server\share``). Pure, so that it is tested on every platform;
    only Windows reads paths so. As the Rust crate's.
    """
    if path[:8].lower() == "\\\\?\\unc\\":
        rest = path[8:]
    elif path[:2] in ("\\\\", "//", "\\/", "/\\") and not path.startswith("?", 2):
        rest = path[2:]
    else:
        return None
    parts = [part for part in rest.replace("/", "\\").split("\\") if part]
    if len(parts) < 2:  # noqa: PLR2004
        return None
    server, share = parts[0], parts[1]
    return f"\\\\{server}\\{share}" if _refused_share(server, share, computer) else None


def _refused_share(server: str, share: str, computer: str | None) -> bool:
    """Whether the share ``share`` of the server ``server`` may not be reached (see :func:`shared`).

    A share of this computer, whose server is one of :data:`LOCAL_SERVERS` or
    the computer's own name (``computer``), or an administrative share of
    any server (see :func:`_administrative`). As the Rust crate's.
    """
    return _local_server(server, computer) or _administrative(share)


def _local_server(server: str, computer: str | None) -> bool:
    """Whether ``server``, the server of a share, is this computer.

    One of :data:`LOCAL_SERVERS`, or a name whose short name (its first
    label: ``desk-1`` of ``desk-1.local``) is that of ``computer``, the
    computer's own name, in any ASCII case (the name of a Mac on its
    network, ``desk-1._smb._tcp.local``, included). As the Rust crate's.
    """

    def short(name: str) -> bytes:
        """The first label of ``name``, its ASCII letters in lower case."""
        return name.encode("utf-8", "surrogatepass").split(b".")[0].lower()

    lower = server.encode("utf-8", "surrogatepass").lower()
    if any(lower == name.encode() for name in LOCAL_SERVERS):
        return True
    return bool(computer) and short(server) == short(computer or "")


def _percent_decoded(text: str) -> str:
    """``text`` with its percent escapes (``%24`` for ``$``) read back.

    A ``%`` that two hexadecimal digits do not follow is kept as it is. As
    the Rust crate's.
    """
    data = text.encode("utf-8", "surrogateescape")
    out = bytearray()
    index = 0
    while index < len(data):
        digits = data[index + 1 : index + 3]
        if (
            data[index] == 0x25  # noqa: PLR2004 - the percent sign
            and len(digits) == 2  # noqa: PLR2004
            and all(chr(digit) in "0123456789abcdefABCDEF" for digit in digits)
        ):
            out.append(int(digits, 16))
            index += 3
        else:
            out.append(data[index])
            index += 1
    return bytes(out).decode("utf-8", "surrogateescape")


def fuse_share(path: str) -> tuple[str, str, str] | None:
    """The server and the share that a folder of a FUSE file system shows, read from its path.

    Where no table says which client mounts it, and the folder of the
    share: a folder named as gvfs names a share's
    (``smb-share:server=…,share=…``, see :func:`gvfs_share`), or
    ``smb/<server>/<share>`` (see :func:`kio_share`) below a folder named as
    kio-fuse names its own (``kio-fuse-…``). None for any other path. Pure,
    so that it is tested on every platform. As the Rust crate's.
    """
    parts = PurePath(path).parts
    for index, part in enumerate(parts):
        named = gvfs_share(part)
        if named is not None:
            return (*named, str(PurePath(*parts[: index + 1])))
        named = (
            kio_share(str(PurePath(*parts[index + 1 :]))) if part.startswith("kio-fuse-") else None
        )
        if named is not None:
            return (*named, str(PurePath(*parts[: index + 4])))
    return None


def _server_of(authority: str) -> str:
    """The server of the authority of an SMB address, ``[domain;][user[:password]@]server[:port]``.

    What follows its last ``@``, without a port (``:445``), but an IPv6
    address, bracketed (``[fe80::1]``, whose port follows the bracket) or
    bare (``fe80::1``, with more than one ``:``), is kept whole. As the Rust
    crate's.
    """
    host = authority.rpartition("@")[2]
    if host.startswith("["):
        end = host.find("]")
        return host if end < 0 else host[: end + 1]
    return host.partition(":")[0] if host.count(":") == 1 else host


def source_share(source: str) -> tuple[str, str] | None:
    """The server and the share of the source of an SMB mount, ``source``.

    ``//server/share[/folder…]`` as Linux's client writes it (either
    separator), or ``//[domain;][user[:password]@]server/share`` as macOS's
    writes it, with its percent escapes (``%24`` for ``$``) read back; the
    user, the password and a port are left out. None for a source that names
    no share. Pure, so that it is tested on every platform. As the Rust
    crate's.
    """
    if len(source) < 2 or source[0] not in "/\\" or source[1] not in "/\\":  # noqa: PLR2004
        return None
    parts = [part for part in source[2:].replace("\\", "/").split("/") if part]
    if len(parts) < 2:  # noqa: PLR2004
        return None
    return _percent_decoded(_server_of(parts[0])), _percent_decoded(parts[1])


def gvfs_share(name: str) -> tuple[str, str] | None:
    """The server and the share that the name of a folder of gvfs, ``name``, shows.

    ``smb-share:server=NAME,share=NAME[,user=…][,domain=…]``, its keys and
    values percent-escaped as gvfs writes them (``share=c%24``); None for the
    name of any other folder. Pure, so that it is tested on every platform.
    As the Rust crate's.
    """
    if not name.startswith("smb-share:"):
        return None
    found: dict[str, str] = {}
    for item in name[len("smb-share:") :].split(","):
        key, equals, value = item.partition("=")
        if equals:
            found[_percent_decoded(key)] = _percent_decoded(value)
    server, share = found.get("server"), found.get("share")
    return None if server is None or share is None else (server, share)


def kio_share(below: str) -> tuple[str, str] | None:
    """The server and the share that a path below the folder of kio-fuse, ``below``, shows.

    ``smb/[user@]server[:port]/share/…``, percent-escaped; None for any
    other. Pure, so that it is tested on every platform. As the Rust crate's.
    """
    parts = PurePath(below).parts
    if len(parts) < 3 or parts[0] != "smb":  # noqa: PLR2004
        return None
    return _percent_decoded(_server_of(parts[1])), _percent_decoded(parts[2])


#: ASCII letters in upper case, made lower case: the case that Windows folds in
#: a key (see :func:`key_of`), as the Rust crate folds it.
_ASCII_LOWER: Final = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def key_of(path: str, *, windows: bool) -> str:
    r"""The key by which ``path`` is compared with the folders.

    On Windows (``windows``) without its verbatim prefix (``\\?\``,
    ``\??\``, and ``\\?\UNC\`` for ``\\``), with ``\`` for ``/``, ASCII
    letters in lower case and no separator at its end; elsewhere the path,
    with no ``/`` at its end but for the root. Both forms are built on every
    platform, so that the decision is tested everywhere. As the Rust crate's.
    """
    if not windows:
        key = path
        while len(key) > 1 and key.endswith("/"):
            key = key[:-1]
        return key
    key = path.replace("/", "\\").translate(_ASCII_LOWER)
    if key.startswith("\\\\?\\unc\\"):
        key = "\\\\" + key[len("\\\\?\\unc\\") :]
    else:
        for prefix in ("\\\\?\\", "\\??\\"):
            if key.startswith(prefix):
                key = key[len(prefix) :]
                break
    return key.rstrip("\\")


#: Whether the keys of this platform are those of Windows.
_WINDOWS: Final = sys.platform == "win32"


def _holds(ancestor: str, path: str) -> bool:
    """Whether ``ancestor`` is ``path`` or a folder above it, name by name."""
    return PurePath(path).is_relative_to(PurePath(ancestor))


@dataclass(frozen=True, slots=True)
class Mirror:
    """The data volume of macOS and the folder at which the system shows its firmlinked folders."""

    volume: str
    """The root of the data volume (``/System/Volumes/Data``)."""
    shown: str
    """Where the system shows its firmlinked folders (``/``)."""


def mirrored(target: str, mirror: Mirror, examine: Examine) -> str | None:
    """The path that ``target`` mirrors, where it lies on the data volume below a firmlinked folder.

    The first folder below the data volume's root (``mirror.volume``) that
    the system shows at its own name in ``mirror.shown``, with the same
    identity, both known (``examine`` examines them):
    ``/System/Volumes/Data/Users/x`` is then ``/Users/x``, the same folder
    under the path by which the system shows it. None for any other path, the
    data volume's root included (a root of the system). Pure but for
    ``examine``, so that it is tested on every platform. As the Rust crate's.
    """
    target_path, volume = PurePath(target), PurePath(mirror.volume)
    if not target_path.is_relative_to(volume) or target_path == volume:
        return None
    rest = target_path.relative_to(volume)
    first = rest.parts[0]
    try:
        on_volume = examine(str(volume / first))
        shown = examine(str(PurePath(mirror.shown) / first))
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return None
    known = None not in on_volume and None not in shown
    return str(PurePath(mirror.shown) / rest) if known and on_volume == shown else None


@dataclass(frozen=True, slots=True)
class Mount:
    """A mount, as ``/proc/self/mountinfo`` gives it on Linux (or ``statfs`` on macOS).

    What the comparison of a target with the folders of the system, and with
    the shares, needs of it. As the Rust crate's ``Mount``.
    """

    device: int
    """The device of its file system (``major:minor``, as ``st_dev`` encodes them)."""
    root: str
    """The folder of its file system that it shows (``/`` for the whole file system)."""
    point: str
    """Where it shows it."""
    kind: str = ""
    """The kind of its file system (``ext4``, ``cifs``, ``fuse.gvfsd-fuse``)."""
    source: str = ""
    """Where it is mounted from (``//server/share``): never shown, since it may hold a password."""


def _device_number(major: int, minor: int) -> int:
    """The device number of ``major`` and ``minor`` as Linux encodes ``st_dev`` (``makedev``)."""
    return (
        ((major & 0xFFFF_F000) << 32)
        | ((major & 0x0FFF) << 8)
        | ((minor & 0xFFFF_FF00) << 12)
        | (minor & 0xFF)
    )


def _unescaped(field: str) -> str:
    r"""A field of ``/proc/self/mountinfo`` with its octal escapes (``\NNN``) read back."""
    data = field.encode("utf-8", "surrogateescape")
    out = bytearray()
    index = 0
    while index < len(data):
        digits = data[index + 1 : index + 4]
        if (
            data[index] == 0x5C  # noqa: PLR2004
            and len(digits) == 3  # noqa: PLR2004
            and all(0x30 <= digit <= 0x37 for digit in digits)  # noqa: PLR2004
            and int(digits, 8) <= 0xFF  # noqa: PLR2004
        ):
            out.append(int(digits, 8))
            index += 4
        else:
            out.append(data[index])
            index += 1
    # The bytes of a name that is not UTF-8 kept, as os.fsdecode keeps them on Linux.
    return bytes(out).decode("utf-8", "surrogateescape")


def mounts_of(text: str) -> list[Mount]:
    r"""The mounts of ``/proc/self/mountinfo``, whose text is ``text``, in its order.

    Each line's device (field 3, ``major:minor``), root (field 4) and mount
    point (field 5), and, after the separator `` - ``, the kind of its file
    system and its source, their octal escapes (``\040`` for a space) read
    back; a line that cannot be read is left out. Pure, so that it is tested
    on every platform. As the Rust crate's.
    """
    mounts: list[Mount] = []
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) < 5:  # noqa: PLR2004
            continue
        major, _, minor = fields[2].partition(":")
        if not (major.isdigit() and minor.isdigit()):
            continue
        device = _device_number(int(major), int(minor))
        described = line.partition(" - ")[2].split(" ")
        kind = _unescaped(described[0])
        source = _unescaped(described[1]) if len(described) > 1 else ""
        mounts.append(Mount(device, _unescaped(fields[3]), _unescaped(fields[4]), kind, source))
    return mounts


class Statfs(enum.Enum):
    """How the file system of a folder is asked for, where the mount table does not say it."""

    NOT = enum.auto()
    """It is not: nothing says it."""
    SYSTEM = enum.auto()
    """Of the system, through ``statfs``, which names the share (macOS: :func:`filesystem_of`)."""
    KERNEL = enum.auto()
    """Of the kernel, through ``statfs``, which names the kind alone (Linux: :func:`kind_of`)."""


@dataclass(frozen=True, slots=True)
class Shares:
    """Whether a target reached through a share of this computer is refused, and its name.

    A share of this computer, or an administrative share (see
    :func:`shared`); and the name by which the computer calls itself besides
    :data:`LOCAL_SERVERS`.
    """

    refused: bool = False
    """Whether such a target is refused by its path: on Windows, whose paths name shares."""
    computer: str | None = None
    """The computer's own name (``COMPUTERNAME`` on Windows, the host name elsewhere)."""
    statfs: Statfs | tuple[Mount, ...] = Statfs.NOT
    """How the file system of a folder is asked for where the mount table does not say it.

    :class:`Statfs`, or mounts, which answer it: the one whose point is the
    longest that holds the folder, and where none does, as a system that
    cannot answer (the answers that a test gives, as the system's would be).
    As the Rust crate's ``Statfs``.
    """


@dataclass(frozen=True, slots=True)
class Guarded:
    """A folder of the system, or an excepted one, as a target is compared with it."""

    shown: str
    """The folder as listed, which a refusal names."""
    key: str
    """The key of its canonical path (of its path as listed, where it cannot be made canonical)."""
    device: int | None
    """Its device, unknown where it cannot be examined."""
    inode: int | None
    """Its identity on that device, unknown where it cannot be examined."""

    def is_(self, key: str, identity: Identity) -> bool:
        """Whether the folder of ``key`` and ``identity`` is this one: the same identity, or key."""
        device, inode = identity
        return (
            device is not None
            and inode is not None
            and (device, inode) == (self.device, self.inode)
        ) or self.key == key


def _canonical(path: str) -> str:
    """The canonical path of ``path``, links resolved, or the path itself where it has none."""
    try:
        return os.path.realpath(path, strict=True)
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return path


def _guard(paths: Sequence[str], examine: Examine) -> tuple[Guarded, ...]:
    """The folders ``paths``, each that exists, examined through ``examine`` and made canonical.

    One that is not there is left out; one that cannot be examined is kept
    with its key alone.
    """
    guarded: list[Guarded] = []
    for path in paths:
        try:
            device, inode = examine(path)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as caught:
            _reraise_foreign(caught)
            device, inode = None, None
        guarded.append(Guarded(path, key_of(_canonical(path), windows=_WINDOWS), device, inode))
    return tuple(guarded)


@dataclass(frozen=True, slots=True)
class Protected:
    """The folders of the system and the excepted folders inside them.

    As a removal and a cleaning compare targets and folders with them, with
    what shows a folder at another path on this platform. As the Rust
    crate's ``Protected``; empty by default, which refuses nothing.
    """

    folders: tuple[Guarded, ...] = ()
    """The folders of the operating system and of installed software."""
    excepted: tuple[Guarded, ...] = ()
    """The folders inside them that stay cleanable."""
    mirror: Mirror | None = None
    """On macOS the data volume, whose firmlinked folders the root shows (see :func:`mirrored`)."""
    mounts: tuple[Mount, ...] = ()
    """On Linux the mounts of this process, as ``/proc/self/mountinfo`` orders them."""
    shares: Shares = field(default_factory=Shares)
    """On Windows, whether a target reached through a share of this computer is refused."""
    installations: bool = False
    """Whether the installations of Windows are looked for (see :func:`installed`)."""

    @classmethod
    def seen(cls, folders: Sequence[str], excepted: Sequence[str], examine: Examine) -> Protected:
        """The folders ``folders`` and the excepted folders ``excepted``, as they are found now."""
        return cls(_guard(folders, examine), _guard(excepted, examine))

    @classmethod
    def here(cls) -> Protected:
        """The folders of this platform (see the module docs), as they are found on it now."""
        folders, excepted = _listed()
        return replace(
            cls.seen(folders, excepted, examine),
            mirror=_data_volume(),
            mounts=tuple(_mounts_here()),
            shares=_shares_here(),
            installations=True,
        )

    def holding(self, device: int | None, inode: int | None) -> Guarded | None:
        """The folder of the system with this identity, both known, if any.

        What a walk never enters. As the Rust crate's ``holding``.
        """
        if device is None or inode is None:
            return None
        return next(
            (folder for folder in self.folders if (device, inode) == (folder.device, folder.inode)),
            None,
        )

    def aliases(self, target: str) -> list[str] | Guarded:
        """The other paths at which a bind mount shows the folder at ``target``.

        Where the mount that holds it (the one whose mount point is the
        longest that holds it, the last of the table among equals) shows a
        folder other than its file system's root: the path that its folder
        has on another mount of the same file system that shows a folder
        above it (the nearest). The folder of the system on whose device the
        target lies, where no such mount shows it and the device is one of
        the folders'; no paths otherwise. As the Rust crate's.
        """
        holding = [mount for mount in self.mounts if _holds(mount.point, target)]
        if not holding:
            return []
        longest = max(len(PurePath(mount.point).parts) for mount in holding)
        mount = [held for held in holding if len(PurePath(held.point).parts) == longest][-1]
        if PurePath(mount.root) == PurePath("/"):
            return []
        below = PurePath(target).relative_to(PurePath(mount.point))
        wholes = [
            other
            for other in self.mounts
            if other is not mount
            and other.device == mount.device
            and _holds(other.root, mount.root)
        ]
        if wholes:
            deepest = max(len(PurePath(other.root).parts) for other in wholes)
            # The last of the deepest, as the table orders them (as the Rust crate's).
            whole = [other for other in wholes if len(PurePath(other.root).parts) == deepest][-1]
            within = PurePath(mount.root).relative_to(PurePath(whole.root))
            return [str(PurePath(whole.point) / within / below)]
        for folder in self.folders:
            if folder.device == mount.device:
                return folder
        return []

    def refuse(self, shown: str, place: str, identity: Identity, examine: Examine) -> None:
        """Refuse the target ``shown``, found at ``place``, if it must not be cleaned or removed.

        ``place`` is its parent's path joined with its name, or, for a root,
        the root; ``identity`` is its identity. Refused: a target reached
        through a share of this computer or an administrative share (by the
        path given or by ``place``: see :func:`shared`), and one that is, or
        lies inside, one of the folders (see the module docs): at ``place``,
        or, on the data volume of macOS, at the path it mirrors instead (see
        :func:`mirrored`), and at every path at which a bind mount of Linux
        shows it (see :meth:`aliases`). Every folder above it is examined
        through ``examine``, one that cannot be examined refusing it (one that
        is not there is compared by its path alone: no folder of the system
        is missing). Nothing is examined when there are no folders. As the
        Rust crate's.

        Raises:
            JunkCleanerIOError: ``EINVAL``, with :func:`shared_words` of the
                share, the :func:`folder_words` of the folder found,
                :data:`UNEXAMINED`, or the :func:`unplaced_words` of the
                folder on whose device a mount shows it.
        """
        if self.shares.refused:
            for given in (shown, place):
                share = shared(given, self.shares.computer)
                if share is not None:
                    raise JunkCleanerIOError(errno.EINVAL, shared_words(share), shown)
        mounted = self._mounted(place, identity, examine)
        if mounted is not None:
            raise JunkCleanerIOError(errno.EINVAL, mounted, shown)
        if self.folders:
            first = mirrored(place, self.mirror, examine) if self.mirror is not None else None
            places = [first or place]
            aliases = self.aliases(place)
            if isinstance(aliases, Guarded):
                raise JunkCleanerIOError(errno.EINVAL, unplaced_words(aliases.shown), shown)
            # Each is a path to the same folder, of the same identity.
            for each in [*places, *aliases]:
                words = self._refuse_place(each, identity, examine)
                if words is not None:
                    raise JunkCleanerIOError(errno.EINVAL, words, shown)
        # An installation of Windows, wherever it lies (see the module docs).
        installation = installed(place) if self.installations else None
        if installation is not None:
            raise JunkCleanerIOError(errno.EINVAL, installation, shown)

    def _mounted(self, place: str, identity: Identity, examine: Examine) -> str | None:
        """The words of the refusal of the target at ``place`` if it lies on a share, mounted.

        One that a target may not be reached through (see the module docs):
        the target, of ``identity``, and every folder above it that lies on
        another file system than the one below it, each examined through
        ``examine`` (one that cannot be examined is left to
        :meth:`_refuse_place`). Nothing is examined where no mount can be told
        (no table, and no system to ask). As the Rust crate's ``mounted``.
        """
        if not self.mounts and self.shares.statfs is Statfs.NOT:
            return None
        words = self._share_of(place, identity[0], ask=True)
        if words is not None:
            return words
        below = identity[0]
        folder = os.path.dirname(place)
        while folder and folder != place:
            try:
                found = examine(folder)
            except (OSError, ValueError) as caught:
                _reraise_foreign(caught)
                found = (below, None)
            if found[0] != below:
                words = self._share_of(folder, found[0], ask=True)
                if words is not None:
                    return words
                below = found[0]
            above = os.path.dirname(folder)
            if above == folder:
                break
            place, folder = folder, above
        return None

    def entered(self, path: str, identity: Identity) -> str | None:
        """The words with which a walk stops at, or passes by, the folder at ``path``.

        Of the identity ``identity``: one that lies on a share that a target
        may not be reached through, as the mount table or a FUSE client shows
        it. The system is never asked: a walk never enters another file
        system, and the target's was. As the Rust crate's.
        """
        return self._share_of(path, identity[0], ask=False)

    def _tabled(self, path: str, device: int | None) -> Mount | None:
        """The mount of the table that holds the folder at ``path``, on ``device``.

        The longest whose point holds ``path``, of ``device`` where it is
        known, of any device where it is not (as the folders of the system
        are then compared by their paths); where the device is known and no
        mount of it holds the path, any mount of it (a bind mount of it
        elsewhere). As the Rust crate's choice in ``share_of``.
        """
        found = [mount for mount in self.mounts if device is None or mount.device == device]
        holding = [each for each in found if _holds(each.point, path)]
        mount = max(holding, key=lambda each: len(PurePath(each.point).parts), default=None)
        if mount is None and device is not None:
            mount = next(iter(found), None)
        return mount

    def _share_of(  # noqa: PLR0911 - an answer for each way a mount tells, or fails to
        self, path: str, device: int | None, *, ask: bool
    ) -> str | None:
        """The words of the refusal of the folder at ``path``, on ``device``, on a share, mounted.

        One that a target may not be reached through (see
        :func:`_refused_share`): by a mount of the table with its device (the
        one that holds ``path``, where there are several); where the device is
        not known (a backend that reads none, as the path backend on Windows),
        by the mount whose point is the longest that holds ``path``, as the
        folders of the system are then compared by their paths; or, where ``ask``
        and the system is asked (macOS), by the file system that the system
        reports for it. A share is told by the source of a mount of the
        kernel's SMB client (:func:`source_share`), or by the path below the
        folder of a FUSE client that shows shares (:func:`gvfs_share`,
        :func:`kio_share`). As the Rust crate's ``share_of``.
        """
        mount = self._tabled(path, device)
        if mount is None and ask:
            try:
                mount = _answer(path, statfs=self.shares.statfs)
            except OSError as caught:
                _reraise_foreign(caught)
                # A folder that is not there has no file system to describe,
                # and is judged by its path alone, as the folders of the
                # system judge it (a server that has gone answers otherwise).
                if isinstance(caught, FileNotFoundError):
                    return None
                # It fails closed: the share may be one whose server has gone.
                return UNDESCRIBED
        if mount is None:
            return None
        below = (
            str(PurePath(path).relative_to(PurePath(mount.point)))
            if _holds(mount.point, path)
            else None
        )
        named: tuple[str, str] | None
        if mount.kind in SMB_KINDS:
            named, at = source_share(mount.source), mount.point
            if named is None:
                # A share whose name cannot be read fails closed.
                return UNTOLD
        elif mount.kind == FUSE:
            read = fuse_share(path)
            if read is None:
                return None
            named, at = (read[0], read[1]), read[2]
        elif mount.kind == GVFS and below is not None and below != ".":
            first = PurePath(below).parts[0]
            named, at = gvfs_share(first), os.path.join(mount.point, first)
        elif mount.kind == KIO_FUSE and below is not None:
            named = kio_share(below)
            at = os.path.join(mount.point, *PurePath(below).parts[:3])
        else:
            return None
        if named is None or not _refused_share(*named, self.shares.computer):
            return None
        return mounted_words(f"//{named[0]}/{named[1]}", at)

    def _refuse_place(self, place: str, identity: Identity, examine: Examine) -> str | None:
        """The words of the refusal of the target at ``place``, if it is or lies inside a folder.

        The target itself, of ``identity``, and then every folder above it,
        examined through ``examine`` (see :meth:`refuse`); None if it may be
        cleaned.
        """
        chain: list[tuple[str, Identity]] = [(place, identity)]
        folder = os.path.dirname(place)
        while folder and folder != place:
            try:
                found = examine(folder)
            except FileNotFoundError:
                # No identity: compared by its path alone (no folder of the
                # system is missing).
                found = (None, None)
            except (OSError, ValueError) as caught:
                _reraise_foreign(caught)
                return UNEXAMINED
            chain.append((folder, found))
            above = os.path.dirname(folder)
            if above == folder:
                break
            folder = above
        for path, seen in chain:
            key = key_of(path, windows=_WINDOWS)
            if any(excepted.is_(key, seen) for excepted in self.excepted):
                return None
            for guarded in self.folders:
                if guarded.is_(key, seen):
                    return folder_words(guarded.shown)
        return None


if sys.platform == "win32":  # pragma: windows only

    def examine(path: str) -> tuple[int | None, int | None]:
        """The identity of the folder at ``path``, following links, as the Windows engine reads it.

        The volume serial number and file identifier of ``FileIdInfo``,
        which ``os.stat`` of Python 3.11 does not give.
        """
        from ._remove_empty import _default_backend  # noqa: PLC0415 - imports this module

        meta = _default_backend().stat_path(path)
        return meta.device, meta.inode

    def _windows_directory() -> str:
        """``GetSystemWindowsDirectoryW``: the folder of Windows, the system's own."""
        from ._windows import native  # noqa: PLC0415 - Windows alone

        return native().windows_directory()

else:  # pragma: not windows

    def examine(path: str) -> tuple[int | None, int | None]:
        """The identity of the folder at ``path``, following links: ``os.stat``'s.

        Its device and inode, as the descriptor backend reads them.
        """
        status = os.stat(path)
        return status.st_dev, status.st_ino

    def _windows_directory() -> str:
        """No folder of Windows off Windows."""
        raise OSError(errno.ENOSYS, "there is no folder of Windows here")


def _listed(
    platform: str = sys.platform,
    windows_directory: Callable[[], str] = _windows_directory,
    environ: Mapping[str, str] = os.environ,
) -> tuple[list[str], list[str]]:
    """The folders of ``platform``, and the excepted folders inside them.

    On macOS :data:`MACOS` and :data:`MACOS_EXCEPTED`; on Linux :data:`LINUX`
    and :data:`LINUX_EXCEPTED`; on Windows :func:`windows_folders`, from
    ``windows_directory`` and ``environ``; elsewhere none.
    """
    if platform == "darwin":
        return list(MACOS), list(MACOS_EXCEPTED)
    if platform.startswith("linux"):
        return list(LINUX), list(LINUX_EXCEPTED)
    if platform == "win32":
        return windows_folders(windows_directory, environ), []
    return [], []


def _data_volume(platform: str = sys.platform) -> Mirror | None:
    """The data volume of ``platform`` and where its firmlinked folders are shown: macOS's alone."""
    return Mirror(DATA_VOLUME, "/") if platform == "darwin" else None


def _mounts_here(path: str = "/proc/self/mountinfo") -> list[Mount]:
    """The mounts of this process, from ``path`` (none where it cannot be read: off Linux)."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as table:
            return mounts_of(table.read())
    except (OSError, ValueError) as caught:
        _reraise_foreign(caught)
        return []


def _answer(path: str, *, statfs: Statfs | tuple[Mount, ...]) -> Mount | None:
    """The file system of the folder at ``path``, as ``statfs`` asks (see :class:`Shares`).

    None where it is not asked.

    Raises:
        OSError: The system cannot describe it.
    """
    if statfs is Statfs.NOT:
        return None
    if statfs is Statfs.SYSTEM:
        return filesystem_of(path)
    if statfs is Statfs.KERNEL:
        return kind_of(path)
    holding = [mount for mount in statfs if _holds(mount.point, path)]
    if not holding:
        raise OSError(errno.ETIMEDOUT, "no answer is given for it", path)
    return max(holding, key=lambda mount: len(PurePath(mount.point).parts))


def _shares_here(
    platform: str = sys.platform,
    environ: Mapping[str, str] = os.environ,
    host: Callable[[], str] = socket.gethostname,
) -> Shares:
    """Whether shares of this computer are refused by their path on ``platform``, and its name.

    On Windows, by their path, with the computer's name (``COMPUTERNAME``);
    elsewhere not by their path, with the host name (``host``), and on
    macOS the system asked for the file system of a folder. As the Rust
    crate's ``shares_here``.
    """
    if platform == "win32":
        return Shares(refused=True, computer=environ.get("COMPUTERNAME"))
    name = host()
    statfs = Statfs.NOT
    if platform == "darwin":
        statfs = Statfs.SYSTEM
    elif platform.startswith("linux"):
        statfs = Statfs.KERNEL
    return Shares(computer=name or None, statfs=statfs)


if sys.platform == "darwin":  # pragma: macos only
    import ctypes

    class _StatFs(ctypes.Structure):
        """``struct statfs`` of macOS, in the layout of 64-bit inodes (``statfs$INODE64``)."""

        _fields_ = (
            ("f_bsize", ctypes.c_uint32),
            ("f_iosize", ctypes.c_int32),
            ("f_blocks", ctypes.c_uint64),
            ("f_bfree", ctypes.c_uint64),
            ("f_bavail", ctypes.c_uint64),
            ("f_files", ctypes.c_uint64),
            ("f_ffree", ctypes.c_uint64),
            ("f_fsid", ctypes.c_int32 * 2),
            ("f_owner", ctypes.c_uint32),
            ("f_type", ctypes.c_uint32),
            ("f_flags", ctypes.c_uint32),
            ("f_fssubtype", ctypes.c_uint32),
            ("f_fstypename", ctypes.c_char * 16),
            ("f_mntonname", ctypes.c_char * 1024),
            ("f_mntfromname", ctypes.c_char * 1024),
            ("f_flags_ext", ctypes.c_uint32),
            ("f_reserved", ctypes.c_uint32 * 7),
        )

    def _statfs_function() -> Callable[..., int]:
        """``statfs`` of the C library: its 64-bit-inode name where there is one (Intel)."""
        library = ctypes.CDLL(None, use_errno=True)
        try:
            function = library["statfs$INODE64"]
        except AttributeError:
            function = library["statfs"]
        function.argtypes = (ctypes.c_char_p, ctypes.POINTER(_StatFs))
        function.restype = ctypes.c_int
        return function

    def filesystem_of(path: str) -> Mount:
        """The file system of the folder at ``path``, as macOS's ``statfs`` reports it.

        Its kind (``f_fstypename``), where it is mounted (``f_mntonname``) and
        from where (``f_mntfromname``, which for a share may name a user and a
        password, and is never shown). As the Rust crate's.

        Raises:
            OSError: The error of ``statfs``.
        """
        found = _StatFs()
        if _statfs_function()(os.fsencode(path), ctypes.byref(found)) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), path)
        return Mount(
            0,
            "/",
            os.fsdecode(found.f_mntonname),
            found.f_fstypename.decode("utf-8", "replace"),
            found.f_mntfromname.decode("utf-8", "surrogateescape"),
        )

else:  # pragma: not macos

    def filesystem_of(path: str) -> Mount:
        """The file system of the folder at ``path``: not asked of the system but on macOS.

        Raises:
            OSError: Always (``ENOTSUP``): Linux keeps its table of mounts, which
                is read instead.
        """
        raise OSError(errno.ENOTSUP, "the system is not asked for a folder's file system", path)


def _magic_in(status: bytes, machine: str, width: int, byteorder: Literal["little", "big"]) -> int:
    """The magic number in ``status``, the bytes of Linux's ``struct statfs``: its ``f_type``.

    Its first word: a ``long`` (``width`` bytes, in ``byteorder``) on every
    architecture of Linux but s390x (``machine``), whose ``f_type`` is an
    ``unsigned int`` of 4 bytes, big-endian, followed by ``f_bsize``, so that
    a ``long`` read there would give the size of a block; its low 32 bits,
    whatever its width and sign. Pure, so that every layout is tested on
    every platform. The Rust crate reads it through rustix, which declares
    the structure of each architecture.
    """
    size = 4 if machine == "s390x" else width
    return int.from_bytes(status[:size], byteorder) & 0xFFFF_FFFF


if sys.platform.startswith("linux"):  # pragma: linux only
    import ctypes
    import platform

    def magic_of(path: str) -> int:
        """The magic number by which Linux's ``statfs`` names the kind of the folder's file system.

        ``f_type``, the first word of ``struct statfs``, in the layout of this
        architecture (see :func:`_magic_in`); its low 32 bits, whatever its
        width and sign. As the Rust crate's.

        Raises:
            OSError: The error of ``statfs``.
        """
        library = ctypes.CDLL(None, use_errno=True)
        function = library["statfs"]
        function.argtypes = (ctypes.c_char_p, ctypes.c_void_p)
        function.restype = ctypes.c_int
        # Larger than any struct statfs of the C libraries of Linux.
        found = ctypes.create_string_buffer(512)
        if function(os.fsencode(path), found) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), path)
        return _magic_in(found.raw, platform.machine(), ctypes.sizeof(ctypes.c_long), sys.byteorder)

    def kind_of(path: str) -> Mount:
        """The kind of the file system of the folder at ``path``, as Linux's ``statfs`` names it.

        By its magic number (see :func:`kind_of_magic`), where the table of
        mounts is silent: the kind alone, its source untold. As the Rust
        crate's.

        Raises:
            OSError: The error of ``statfs``.
        """
        return Mount(0, "/", "", kind_of_magic(magic_of(path)))

else:  # pragma: not linux

    def kind_of(path: str) -> Mount:
        """The kind of the file system of the folder at ``path``: asked of Linux's kernel alone.

        Raises:
            OSError: Always (``ENOTSUP``).
        """
        raise OSError(errno.ENOTSUP, "the kernel is not asked for a folder's file system", path)


__all__ = [
    "DATA_VOLUME",
    "FUSE",
    "GVFS",
    "KIO_FUSE",
    "LINUX",
    "LINUX_EXCEPTED",
    "LOCAL_SERVERS",
    "MACOS",
    "MACOS_EXCEPTED",
    "MAGIC_KINDS",
    "SMB_KINDS",
    "UNDESCRIBED",
    "UNEXAMINED",
    "UNTOLD",
    "WINDOWS_STANDARD",
    "WINDOWS_VARIABLES",
    "Guarded",
    "Mirror",
    "Mount",
    "Protected",
    "Shares",
    "Statfs",
    "escaped",
    "examine",
    "filesystem_of",
    "folder_words",
    "fuse_share",
    "gvfs_share",
    "installation_root",
    "installation_words",
    "installed",
    "key_of",
    "kind_of",
    "kind_of_magic",
    "kio_share",
    "mirrored",
    "mounted_words",
    "mounts_of",
    "shared",
    "shared_words",
    "source_share",
    "standard",
    "unplaced_words",
    "windows_folders",
]
