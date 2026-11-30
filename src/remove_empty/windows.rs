/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The Windows backend of the removal, in safe Rust on cap-std: every
 * operation opens its entry relative to an open directory handle and never
 * follows a junction, a symbolic link or any other reparse point, so a tree
 * that changes during a removal cannot redirect it outside itself.
 *
 * Authors: Chris Morrison
 *
 * Copyright (C) 2026 Xanagobe Development Operations
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see https://www.gnu.org/licenses/.
 * ************************************************************************* */

//! The Windows backend: directory handles and relative opens, through
//! cap-std.
//!
//! # The threat
//!
//! A removal walks a tree twice (see [`super::walk`]): it checks every
//! entry, then removes every entry, checking it again. Between any two of
//! its operations, anyone who may write to the tree can change it. Inside a
//! junk folder such as `@eaDir`, every regular file is junk whatever its
//! name, so if such a folder could be swapped for a junction (which on
//! Windows needs no privilege at all) after it was opened, and later
//! operations went *through* the junction, they would delete files of any
//! name in any folder that the user running the removal may write to. That
//! is what the path-based backend (`portable.rs`) does, because every one of
//! its operations resolves a path afresh (finding C2 of the hostile review
//! of 30th November 2026, the class of CVE-2022-21658).
//!
//! # How it is met
//!
//! This backend never resolves a path inside the tree. The parent of the
//! target is opened once by path (following links, as a path through a
//! linked folder still names that folder); from then on, every entry is
//! opened by its single name **relative to the handle of the directory that
//! holds it**. The standard library cannot do that on Windows; cap-std does
//! (`Dir::open_with` and `Dir::symlink_metadata` call `NtCreateFile` with the
//! directory's handle as the `RootDirectory` of the object attributes). A
//! handle stays bound to the directory object it was opened on, wherever
//! that directory is moved or renamed afterwards, so:
//!
//! - an entry swapped for a junction or a link *before* it is opened is
//!   opened itself, never followed (`FILE_FLAG_OPEN_REPARSE_POINT`), and is
//!   then refused: it is reported as a symbolic link or a reparse point, no
//!   directory handle is ever kept on it, and nothing is deleted through it;
//! - a directory swapped for a junction *after* it was opened makes no
//!   difference to anything inside it: its handle still names the original
//!   directory, and every later operation within it happens there, never at
//!   the junction's target.
//!
//! This is the technique of the standard library's `remove_dir_all` on
//! Windows since CVE-2022-21658, and of the Unix backend (`fd.rs`), which
//! uses `openat` with `O_NOFOLLOW`.
//!
//! # Deleting the object that was checked
//!
//! Safe Rust has one way to delete through a handle on Windows: an open with
//! `FILE_FLAG_DELETE_ON_CLOSE`, after which the object goes when its last
//! handle is closed. Such an open cannot be taken back, so whatever it opens
//! is deleted; a check made after it could only report a wrong object, never
//! spare it. So the deletion is done in two opens:
//!
//! 1. the entry is opened by name, relative to its directory, *without*
//!    the right to delete it, and what was opened is checked: a plain file
//!    for `unlink_at`, a plain directory for `rmdir_at` (a junction, a link,
//!    a placeholder or any other reparse point is refused, and goes nowhere,
//!    not even as a link: a link is never junk);
//! 2. that very handle is then opened again under the empty name `.`, with
//!    `FILE_FLAG_DELETE_ON_CLOSE`. An open relative to a handle under an
//!    empty name resolves no name at all: it opens the object the handle
//!    holds (cap-std passes the empty name straight to `NtCreateFile`). So
//!    the object deleted is exactly the one that was checked, even if the
//!    name was meanwhile given to something else.
//!
//! A directory that is not empty is never deleted: the file system refuses
//! the delete-on-close open (`DirectoryNotEmpty`), or, if something arrives
//! between that open and its close, silently keeps the directory at the
//! close. `rmdir_at` therefore looks at the name again afterwards: if the
//! same directory is still there, it reports `DirectoryNotEmpty`, on which
//! the walk lists the directory again.
//!
//! # The flags, and why each is there
//!
//! | Operation         | Access requested                              | Flags                                         |
//! |-------------------|-----------------------------------------------|-----------------------------------------------|
//! | `open_dir_at`     | `FILE_LIST_DIRECTORY`, `FILE_READ_ATTRIBUTES` | `BACKUP_SEMANTICS`, `OPEN_REPARSE_POINT`      |
//! | `stat_at`         | none beyond the attributes                    | `BACKUP_SEMANTICS`, `OPEN_REPARSE_POINT` (cap-std's `symlink_metadata`) |
//! | `unlink_at`, 1    | `FILE_READ_ATTRIBUTES`                        | `OPEN_REPARSE_POINT`                          |
//! | `unlink_at`, 2    | `FILE_READ_ATTRIBUTES` (`DELETE` is added)    | `OPEN_REPARSE_POINT`, `DELETE_ON_CLOSE`       |
//! | `rmdir_at`, 1     | `FILE_READ_ATTRIBUTES`                        | `BACKUP_SEMANTICS`, `OPEN_REPARSE_POINT`      |
//! | `rmdir_at`, 2     | `FILE_READ_ATTRIBUTES` (`DELETE` is added)    | `BACKUP_SEMANTICS`, `OPEN_REPARSE_POINT`, `DELETE_ON_CLOSE` |
//! | `check_deletable` | `DELETE`, `FILE_READ_ATTRIBUTES`              | `BACKUP_SEMANTICS`, `OPEN_REPARSE_POINT`      |
//!
//! - `FILE_FLAG_OPEN_REPARSE_POINT`: a reparse point (junction, symbolic
//!   link, volume mount point, cloud placeholder, deduplicated file) is
//!   opened itself, never followed or recalled.
//! - `FILE_FLAG_BACKUP_SEMANTICS`: what lets a directory be opened at all.
//!   Without it, cap-std asks for `FILE_NON_DIRECTORY_FILE`, so the open
//!   of `unlink_at` fails on a directory (a directory link included) before
//!   anything can happen to it. cap-std passes no `FILE_DIRECTORY_FILE`, so
//!   a file opens under `BACKUP_SEMANTICS` too: that is why `rmdir_at`
//!   checks what it opened before it asks for the deletion.
//! - `FILE_FLAG_DELETE_ON_CLOSE`: the deletion (cap-std adds `DELETE` to the
//!   access). The file system refuses it at once for a read-only file or
//!   folder (`PermissionDenied`), which the check predicts through
//!   [`Meta::immutable`]; nothing ever asks it to ignore the attribute.
//! - Sharing of reading, writing **and deletion**, on every open, the
//!   directory handles included. A removal never stops another program from
//!   reading, writing, renaming or deleting anything. More to the point, the
//!   walk holds each directory's handle open while it removes that
//!   directory, and a delete-on-close open must be shared by every handle
//!   already open on its object. cap-std's own `open_dir` and
//!   `open_ambient_dir` withhold `FILE_SHARE_DELETE` (so that the paths its
//!   other operations build from a handle stay valid), so this backend opens
//!   directories itself, with `open_with`, and wraps the handles with
//!   `Dir::from_std_file`. In return it uses none of cap-std's path-based
//!   operations (`remove_file`, `remove_dir`, `rename` and the like) at all;
//!   the one place where cap-std reaches through a path, the listing, is
//!   covered below.
//! - `check_deletable` asks for exactly the access that the deletion asks
//!   for, and closes the handle at once, without the delete-on-close flag:
//!   if the system denies `DELETE` now (by the entry's access control list,
//!   and `FILE_DELETE_CHILD` on its directory, which it weighs together), it
//!   will deny the deletion.
//!
//! # What remains
//!
//! - **The listing goes by path.** cap-std lists a directory by asking the
//!   system for the current path of its handle and reading that path. If
//!   the directory is moved in the instant between the two, the listing may
//!   name the entries of whatever is found at the old path. That cannot
//!   redirect anything: every name listed is then opened relative to the
//!   directory's own handle, where it is either the original entry or
//!   nothing. At worst an entry is missed, and the directory, still holding
//!   it, is then refused its removal. The path cap-std builds for a folder on
//!   a network share (`\\?\UNC\...`) loses its prefix, so listing such a
//!   folder probably fails; the removal is then refused, never misdirected.
//! - **Names of devices.** cap-std refuses to open any name whose stem is a
//!   device name of DOS (`CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9`, `LPT0`
//!   to `LPT9`, as in `aux.temp`), reporting it as not found, although it
//!   examines and lists such names. Such an entry is reported as one that
//!   cannot be deleted (see [`refine`]), so a tree holding one is refused in
//!   the check, before anything is removed.
//! - **Classic deletion.** A delete-on-close deletion takes effect when the
//!   last handle to the object is closed: if another program (an antivirus
//!   scanner, an indexer) holds a junk file open, the file lingers, marked
//!   for deletion, until it lets go; meanwhile cap-std reports it as access
//!   denied, and its directory cannot be removed, so the removal stops with
//!   `Incomplete`. For the same reason, an entry that someone else is
//!   deleting is taken for one that cannot be accessed: the removal is
//!   refused, never misled.
//! - **The last instant.** Between the moment the removal last looks at an
//!   entry by name and the moment it opens it for the check of step 1,
//!   someone may put another plain file (or empty directory) under the same
//!   name, in the same directory; that one is then checked and deleted. It
//!   lies in the tree, under a name the removal judged junk, which anyone
//!   able to put it there could have deleted as well. This is the instant
//!   that remains on Unix, and no program can close it on a live file
//!   system.
//! - **Network shares.** Over SMB, the redirector sends the server a path
//!   built from the directory handle's own path and the name; the server,
//!   not this process, resolves it.
//!
//! # No unsafe code
//!
//! jetsam forbids unsafe code throughout. Everything here is safe Rust over
//! cap-std, cap-fs-ext and the standard library; the few Windows constants
//! that the open flags need are written out below, with the values of the
//! Windows SDK.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::Path;

use cap_fs_ext::MetadataExt as _;
use cap_std::fs::{Dir, File, Metadata, MetadataExt as _, OpenOptions, OpenOptionsExt as _};

use super::backend::{Backend, Meta};
use crate::is_junk::{FileKind, windows_kind};

/// The backend that works through open directory handles on Windows.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WindowsBackend;

/// `FILE_LIST_DIRECTORY` of `winnt.h`: the right to list a directory.
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
/// `FILE_READ_ATTRIBUTES` of `winnt.h`: the right to read an object's
/// attributes (cap-std adds it, with `SYNCHRONIZE`, to every open anyway).
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
/// `DELETE` of `winnt.h`: the right to delete an object.
const DELETE: u32 = 0x0001_0000;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` of `winnt.h`:
/// the sharing of every open (see the module docs).
const SHARE_ALL: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
/// `FILE_FLAG_OPEN_REPARSE_POINT` of `WinBase.h`: open a reparse point
/// itself, never what it leads to.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// `FILE_FLAG_BACKUP_SEMANTICS` of `WinBase.h`: allow a directory to be
/// opened (without it, cap-std requires a non-directory).
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_FLAG_DELETE_ON_CLOSE` of `WinBase.h`: delete the object when its
/// last handle is closed.
const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
/// `FILE_ATTRIBUTE_READONLY` of `winnt.h`.
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_DIRECTORY` of `winnt.h`.
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// The access with which a directory is held open: listing its entries and
/// reading its attributes and identity.
const DIRECTORY_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;

/// The options of an open relative to a directory: `access`, the sharing
/// of every open, and the flags `flags`; nothing is ever created, truncated
/// or followed beyond what `flags` says.
fn options(access: u32, flags: u32) -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .access_mode(access)
        .share_mode(SHARE_ALL)
        .custom_flags(flags);
    options
}

/// `name`, checked to be a single path component that an open relative to
/// a directory resolves inside that directory and nowhere else.
///
/// Refused, as invalid input: the empty name, `.` and `..`, and any name
/// holding a separator (`\` or `/`), a colon (which would name an alternate
/// data stream) or a NUL character. Names that a directory's own listing
/// returns never hold any of these; names that are not valid UTF-16 are
/// kept exactly.
fn single_name(name: &OsStr) -> io::Result<&OsStr> {
    /// The UTF-16 code of `.`.
    const DOT: u16 = b'.' as u16;
    /// The UTF-16 codes that may not appear in a single component.
    const FORBIDDEN: [u16; 4] = [0, b'\\' as u16, b'/' as u16, b':' as u16];
    let wide: Vec<u16> = name.encode_wide().collect();
    if wide.is_empty()
        || matches!(wide.as_slice(), [DOT] | [DOT, DOT])
        || wide.iter().any(|unit| FORBIDDEN.contains(unit))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a single name: it is empty, \".\" or \"..\", or it holds a separator, a colon or a NUL character",
        ));
    }
    Ok(name)
}

/// The kind of the object that `metadata` describes, decided by the same
/// function as [`FileKind::of`] (cap-std's file type is the standard
/// library's, except that it can tell a character device or a pipe apart
/// through an open handle).
fn kind_of(metadata: &Metadata) -> FileKind {
    windows_kind(
        metadata.file_type().is_symlink(),
        metadata.file_attributes(),
        metadata.is_dir(),
        metadata.is_file(),
    )
}

/// The [`Meta`] of an object examined as an entry of its directory, whose
/// own removal is then judged by it.
///
/// The device is the volume serial number and the inode the 64-bit file
/// index, both from `GetFileInformationByHandle` through cap-fs-ext (whose
/// `dev` and `ino` panic only on metadata not read from an open handle;
/// every metadata here is). A read-only file or folder cannot be deleted
/// (the file system refuses the delete-on-close open), so the attribute
/// makes it immutable and the check predicts the refusal. Windows has no
/// owners in the Unix sense, no sticky bit and no mount identity apart from
/// the volume (a volume mounted on a folder is a reparse point, which is
/// never entered).
fn entry_meta(metadata: &Metadata) -> Meta {
    let kind = kind_of(metadata);
    Meta {
        kind,
        device: Some(metadata.dev()),
        inode: Some(metadata.ino()),
        mount: None,
        owner: None,
        sticky: false,
        immutable: matches!(kind, FileKind::RegularFile | FileKind::Directory)
            && metadata.file_attributes() & FILE_ATTRIBUTE_READONLY != 0,
    }
}

/// The [`Meta`] of an open directory, whose entries are then judged by it
/// (the walk asks whether a directory lets its entries be removed with the
/// [`Meta`] of [`Backend::stat_dir`], and whether the directory itself may
/// be removed with that of [`Backend::stat_at`]).
///
/// Here the read-only attribute is not immutability: Windows does not
/// honour it on a folder for the folder's contents, and Explorer sets it on
/// every customised folder (Documents, Pictures, a folder with a
/// `desktop.ini`) as a mere marker. A folder so marked lets its entries be
/// removed; only its own removal is refused, which [`entry_meta`] reports.
fn directory_meta(metadata: &Metadata) -> Meta {
    Meta {
        immutable: false,
        ..entry_meta(metadata)
    }
}

/// The error for an object that is not what an operation expects: a
/// junction, a symbolic link or another reparse point where a plain file or
/// directory was examined (put there since).
fn unexpected(what: &str) -> io::Error {
    io::Error::other(format!(
        "it is not a plain {what}: it is a junction, a link or another reparse point, which is never entered or removed"
    ))
}

/// Makes the error of an open of `name` in `dir` say what the walk needs to
/// know, where cap-std's error alone would mislead it.
///
/// - "Not found" while the name is in fact there: cap-std refuses to open a
///   name whose stem is a device name of DOS (`aux.temp`), and the walk
///   would take the entry for one that has vanished. It is reported as an
///   entry that cannot be deleted (`PermissionDenied`), which the check
///   predicts before anything is removed.
/// - "Access denied" from an open that excludes directories (`unlink_at`)
///   while the name is a directory: `STATUS_FILE_IS_A_DIRECTORY` reaches
///   the caller as `ERROR_ACCESS_DENIED`; it is reported as
///   `IsADirectory`, as the Unix `unlinkat` reports `EISDIR`.
fn refine(dir: &Dir, name: &OsStr, flags: u32, error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::NotFound if dir.symlink_metadata(name).is_ok() => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "it cannot be opened by its name, which begins with a device name of DOS (CON, PRN, AUX, NUL, COM or LPT and a digit)",
        ),
        io::ErrorKind::PermissionDenied
            if flags & FILE_FLAG_BACKUP_SEMANTICS == 0
                && dir.symlink_metadata(name).is_ok_and(|metadata| {
                    metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
                }) =>
        {
            io::Error::new(io::ErrorKind::IsADirectory, "it is a directory")
        }
        _ => error,
    }
}

/// Opens the entry `name` relative to the open directory `dir`, never
/// following it if it is a reparse point, with `access` and `flags` (see
/// the module docs).
fn open_entry(dir: &Dir, name: &OsStr, access: u32, flags: u32) -> io::Result<File> {
    let name = single_name(name)?;
    dir.open_with(name, &options(access, flags))
        .map_err(|error| refine(dir, name, flags, error))
}

/// Deletes the object that `opened` holds, and no other: the handle is
/// opened again under the empty name `.` with `FILE_FLAG_DELETE_ON_CLOSE`
/// (which resolves no name, and so reaches the very object `opened` holds),
/// and both handles are closed, at which the object goes, once no other
/// handle to it remains (see the module docs). `directory` says whether it
/// is a directory, which the open must then allow.
fn delete_opened(opened: File, directory: bool) -> io::Result<()> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | FILE_FLAG_DELETE_ON_CLOSE
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    // cap-std opens a name relative to a `Dir`; wrapped as one, the handle
    // of the object is the base of the empty name.
    let holder = Dir::from_std_file(opened.into_std());
    let deleting = holder.open_with(".", &options(FILE_READ_ATTRIBUTES, flags))?;
    // The deletion is asked for when the delete-on-close handle closes, and
    // takes effect when the holder (and any other handle) closes as well.
    drop(deleting);
    drop(holder);
    Ok(())
}

impl Backend for WindowsBackend {
    type Dir = Dir;

    fn open_dir(&self, path: &Path) -> io::Result<Dir> {
        // Used only for the parent of the target, where following links is
        // expected (a path through a linked folder is still that folder), so
        // this one open goes by path, through the standard library, which
        // handles long paths; BACKUP_SEMANTICS is what lets it open a
        // directory, and the sharing is that of every handle of this
        // backend.
        let file = fs::OpenOptions::new()
            .access_mode(DIRECTORY_ACCESS)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        if file.metadata()?.is_dir() {
            Ok(Dir::from_std_file(file))
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "it is not a directory",
            ))
        }
    }

    fn open_dir_at(&self, dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        // Relative to the directory's handle and never followed. Only a
        // plain directory is ever entered; a file, a junction, a directory
        // link or any other reparse point is closed again at once.
        let opened = open_entry(
            dir,
            name,
            DIRECTORY_ACCESS,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )?;
        if kind_of(&opened.metadata()?) == FileKind::Directory {
            Ok(Dir::from_std_file(opened.into_std()))
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "it is not a plain directory (a file, a junction, a link or another reparse point), and is never entered",
            ))
        }
    }

    fn stat_at(&self, dir: &Dir, name: &OsStr) -> io::Result<Meta> {
        // The entry itself, opened relative to the directory for its
        // attributes alone: a junction or a link reports itself, never its
        // target.
        Ok(entry_meta(&dir.symlink_metadata(single_name(name)?)?))
    }

    fn stat_dir(&self, dir: &Dir) -> io::Result<Meta> {
        // The very directory the handle holds, wherever it has been moved.
        Ok(directory_meta(&dir.dir_metadata()?))
    }

    fn list(&self, dir: &Dir) -> io::Result<Vec<OsString>> {
        // Names only (see "The listing goes by path" in the module docs);
        // the standard library's listing never yields "." or "..".
        dir.entries()?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }

    fn unlink_at(&self, dir: &Dir, name: &OsStr) -> io::Result<()> {
        // Opened by name without the right to delete, and without
        // BACKUP_SEMANTICS, so that a directory fails the open itself; then
        // checked to be a plain file (a link or other reparse point put in its
        // place is refused, and stays); then deleted through that very
        // handle.
        let opened = open_entry(
            dir,
            name,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_OPEN_REPARSE_POINT,
        )?;
        if kind_of(&opened.metadata()?) != FileKind::RegularFile {
            return Err(unexpected("file"));
        }
        delete_opened(opened, false)
    }

    fn rmdir_at(&self, dir: &Dir, name: &OsStr) -> io::Result<()> {
        // As unlink_at, for a plain directory: a file opens too under
        // BACKUP_SEMANTICS, and is refused here before anything is asked of
        // it.
        let opened = open_entry(
            dir,
            name,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )?;
        let metadata = opened.metadata()?;
        match kind_of(&metadata) {
            FileKind::Directory => {}
            FileKind::RegularFile => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "it is not a directory",
                ));
            }
            _ => return Err(unexpected("directory")),
        }
        let identity = (metadata.dev(), metadata.ino());
        // A directory that is not empty fails here (DirectoryNotEmpty), or,
        // if an entry arrives before the close, is kept at the close without
        // a word: hence the look below.
        delete_opened(opened, true)?;
        after_removal(
            dir.symlink_metadata(name).map(|now| (now.dev(), now.ino())),
            identity,
        )
    }

    fn check_writable(&self, _dir: &Dir) -> io::Result<()> {
        // Windows decides each deletion by the entry's own access control
        // list and its directory's FILE_DELETE_CHILD together, which
        // check_deletable asks about every entry; there is nothing about the
        // directory alone that would predict more.
        Ok(())
    }

    fn check_deletable(&self, dir: &Dir, name: &OsStr) -> io::Result<()> {
        // The deletion's own access, asked for and released at once (without
        // the delete-on-close flag): a denial now is a denial then. Anything
        // else (the entry has gone, another program has it open without
        // sharing deletion) is not a refusal that can be predicted, and
        // surfaces, if it lasts, when the removal is attempted.
        match open_entry(
            dir,
            name,
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        ) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Err(error),
            _ => Ok(()),
        }
    }

    fn effective_uid(&self) -> Option<u32> {
        // Windows has security identifiers, not user numbers, and no sticky
        // directories for them to matter to.
        None
    }
}

/// Judges the look taken at a directory's name after its deletion was asked
/// for (see `rmdir_at`): `look` is the identity of what holds the name now,
/// or why nothing could be read, and `identity` that of the directory
/// deleted. In a function of its own so that every outcome is tested,
/// including those no test can stage on a live file system.
fn after_removal(look: io::Result<(u64, u64)>, identity: (u64, u64)) -> io::Result<()> {
    match look {
        // Gone.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        // Marked for deletion, waiting for the last handle to it (the
        // walk's own) to close: cap-std reports STATUS_DELETE_PENDING as
        // access denied. If it were denied for another reason and still
        // there, its parent would refuse its own removal.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(error),
        // The same directory, still there and not marked: it was not empty
        // at the close.
        Ok(now) if now == identity => Err(io::Error::new(
            io::ErrorKind::DirectoryNotEmpty,
            "it was not empty when it was to be deleted",
        )),
        // Something else has taken the name; the directory that was checked
        // went.
        Ok(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the pieces of the Windows backend that the scenarios of
    //! `super::super::tests` cannot reach: the checking of names, and the
    //! deletion of the object that was opened rather than of whatever holds
    //! its name.

    use super::*;

    /// Only a single name can be opened relative to a directory.
    #[test]
    fn names_must_be_single_components() {
        for refused in ["", ".", "..", "a\\b", "a/b", "a:b", "a:$DATA", "a\0b"] {
            let error = single_name(OsStr::new(refused)).expect_err(refused);
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
        }
        for accepted in ["a.temp", "...", ".DS_Store", "@eaDir", "x.", "y "] {
            assert!(single_name(OsStr::new(accepted)).is_ok(), "{accepted:?}");
        }
    }

    /// After a directory's deletion, what holds its name decides: nothing,
    /// or the directory pending deletion, is success; the same directory
    /// still there was not empty; another in its place means the one
    /// checked went; any other failure is reported as it is.
    #[test]
    fn removals_are_judged_by_what_holds_the_name() {
        let identity = (7, 42);
        let gone = io::Error::from(io::ErrorKind::NotFound);
        assert!(after_removal(Err(gone), identity).is_ok());
        let pending = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(after_removal(Err(pending), identity).is_ok());
        let failed = io::Error::from(io::ErrorKind::InvalidData);
        let error = after_removal(Err(failed), identity).expect_err("reported");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let kept = after_removal(Ok(identity), identity).expect_err("not empty");
        assert_eq!(kept.kind(), io::ErrorKind::DirectoryNotEmpty);
        assert!(after_removal(Ok((7, 43)), identity).is_ok());
    }

    /// The deletion reaches the object that was opened, not the name: a
    /// file renamed after it was opened is the one deleted, and the file
    /// that took its old name stays; the same for a directory.
    #[test]
    fn deletion_reaches_the_opened_object() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        fs::write(root.join("a.temp"), b"opened").expect("create a file");
        fs::create_dir(root.join("d")).expect("create a directory");
        let dir = WindowsBackend.open_dir(root).expect("open the directory");
        let file = open_entry(
            &dir,
            OsStr::new("a.temp"),
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .expect("open the file");
        let folder = open_entry(
            &dir,
            OsStr::new("d"),
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .expect("open the directory");
        // Another program moves both away and puts others under their names.
        fs::rename(root.join("a.temp"), root.join("moved.temp")).expect("move the file");
        fs::write(root.join("a.temp"), b"newcomer").expect("a newcomer");
        fs::rename(root.join("d"), root.join("moved")).expect("move the directory");
        fs::create_dir(root.join("d")).expect("a new directory");
        delete_opened(file, false).expect("delete the file");
        delete_opened(folder, true).expect("delete the directory");
        assert!(!root.join("moved.temp").exists(), "the opened file went");
        assert!(!root.join("moved").exists(), "the opened directory went");
        assert_eq!(fs::read(root.join("a.temp")).expect("stays"), b"newcomer");
        assert!(root.join("d").is_dir(), "the new directory stays");
    }

    /// An entry that someone else is deleting (marked for deletion, a handle
    /// to it still open) is reported as an error, never as junk that has
    /// gone, and goes once the last handle is closed.
    #[test]
    fn entries_pending_deletion_are_errors() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        fs::write(guard.path().join("p.temp"), b"").expect("create a file");
        let dir = WindowsBackend
            .open_dir(guard.path())
            .expect("open the directory");
        let name = OsStr::new("p.temp");
        let kept = open_entry(
            &dir,
            name,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_OPEN_REPARSE_POINT,
        )
        .expect("keep a handle");
        let marking = open_entry(
            &dir,
            name,
            FILE_READ_ATTRIBUTES,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_DELETE_ON_CLOSE,
        )
        .expect("open for deletion");
        drop(marking);
        let stat = WindowsBackend
            .stat_at(&dir, name)
            .expect_err("pending deletion");
        assert_eq!(stat.kind(), io::ErrorKind::PermissionDenied, "{stat}");
        drop(kept);
        let gone = WindowsBackend.stat_at(&dir, name).expect_err("deleted");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
    }
}
