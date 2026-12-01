/* ***************************************************************************
 * jetsam — detect junk and temporary files by name, and remove directory
 * trees that contain nothing else
 *
 * The Windows backend of the removal: every operation opens its entry
 * relative to an open directory handle and never follows a junction, a
 * symbolic link or any other reparse point, lists a directory through its
 * handle, and deletes an entry through the one handle that examined it, so
 * a tree that changes during a removal cannot redirect it outside itself.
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

//! The Windows backend: directory handles, relative opens, listings through
//! handles, and deletion through the handle that examined the object.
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
//! holds it** (`NtOpenFile` with that handle as the `RootDirectory` of the
//! object attributes, the name passed exactly as UTF-16), never following a
//! reparse point (`FILE_OPEN_REPARSE_POINT`). A handle stays bound to the
//! object it was opened on, wherever that object is moved or renamed
//! afterwards, so:
//!
//! - an entry swapped for a junction or a link *before* it is opened is
//!   opened itself, never followed, and is then refused: it is reported as a
//!   symbolic link or a reparse point, no directory handle is ever kept on
//!   it, and nothing is deleted through it;
//! - a directory swapped for a junction *after* it was opened makes no
//!   difference to anything inside it: its handle still names the original
//!   directory, and every later operation within it (listing, examining,
//!   opening, deleting) happens there, never at the junction's target.
//!
//! # Pinned folders
//!
//! Every folder the walk holds (the parent of the target, opened by path,
//! the target and every folder it enters) is opened sharing reading and
//! writing but **not deletion**. Renaming, moving or deleting a folder needs
//! an open that asks for `DELETE`, which that sharing refuses, so while the
//! walk holds a folder no other program can take it out of its place (the
//! open fails with a sharing violation); SMB servers enforce sharing too,
//! so this holds on a network share. So no folder the walk works in can
//! leave the tree in mid-removal, and the walk looks at no chain of folders
//! before its deletions (finding RA2 of the review of the Windows engines;
//! see `walk.rs` and [`Backend::pins_folders`]). A folder's own handle is
//! given up just before the folder's removal, which opens it afresh with
//! `DELETE` (it would otherwise meet that very sharing); the removal then
//! holds the name to the identity of the folder walked, so a folder moved
//! in that instant, and another put in its place, is never deleted.
//!
//! **A side effect, intended:** during a removal, other programs cannot
//! rename, move or delete the folders being worked in, nor the parent of
//! the target; they get a sharing violation until the walk lets each go. A
//! folder that another program already holds with the right to delete it
//! cannot be pinned (the walk's open meets that program's access), and is
//! refused as held open by another program, the same refusal that the check
//! predicts for an entry held without shared deletion.
//!
//! The listing, too, goes through the handle (`GetFileInformationByHandleEx`
//! with `FileIdBothDirectoryRestartInfo`, then `FileIdBothDirectoryInfo`,
//! falling back to the `FileFullDirectory` classes), never through a path.
//! cap-std, which this backend used before, listed a directory by the path
//! the system gave back for its handle, without the verbatim prefix: Win32
//! then stripped a trailing dot (a folder `album.` was listed as its sibling
//! `album`), and on a network share the path became relative to the current
//! directory (findings RA1 and RA3 of the review of the Windows engines).
//!
//! Names are exact: `album.`, `b.temp ` and `aux.temp` are the entries so
//! named, never what Win32 would make of them; an open relative to a handle
//! knows no DOS devices, so `CON` and `aux.temp` inside a tree are ordinary
//! entries, judged by their names like any other. The target given by the
//! user, on the other hand, is read as Win32 reads it (see `walk.rs`).
//!
//! # Deleting the object that was checked
//!
//! A deletion is one handle, from first to last (finding RA4):
//!
//! 1. the entry is opened by name, relative to its directory, with `DELETE`
//!    and `FILE_READ_ATTRIBUTES` access, sharing reading and writing but
//!    **not deletion**: while the handle is held, nobody can rename the
//!    object out of its place, nor delete it, nor open it to do either
//!    (verified on Windows 11: a rename attempted meanwhile fails with
//!    `ERROR_SHARING_VIOLATION`); and the open succeeds only if no other
//!    handle with `DELETE` access is open on it;
//! 2. through that handle, the object is checked: a plain file for
//!    `unlink_at`, a plain directory for `rmdir_at` (a junction, a link, a
//!    placeholder or any other reparse point is refused, and goes nowhere,
//!    not even as a link: a link is never junk), with the identity the walk
//!    examined (anything else was moved or replaced in between, and is
//!    refused); a directory must carry no named data stream;
//! 3. through that same handle, the deletion is asked for:
//!    `FileDispositionInformationEx` with `FILE_DISPOSITION_DELETE |
//!    FILE_DISPOSITION_POSIX_SEMANTICS`, falling back to the classic
//!    `FileDispositionInformation` only where the file system does not know
//!    the class or the flag (never after a refusal), and never with
//!    `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`: a read-only file or
//!    folder refuses its deletion, as the check predicts;
//! 4. for a directory, the handle is asked whether the deletion is now
//!    pending (`FileStandardInfo`): success is proven, never assumed. A
//!    directory that is not empty is refused at step 3 with
//!    `ERROR_DIR_NOT_EMPTY`, which the walk takes for `DirectoryNotEmpty`
//!    and on which it lists the directory again (verified on Windows 11
//!    NTFS: the disposition is refused, and the mark is not set). Once the
//!    handle is closed, the name is looked at once more: the very directory
//!    still there, unmarked, was kept, and is reported as not empty; access
//!    denied proves nothing and is reported as it is (an SMB server that
//!    kept a folder answered so, and was taken for success; finding RA3).
//!
//! **POSIX semantics, and why.** With the classic disposition an object is
//! deleted only when the last handle to it closes: a junk file that another
//! program (an antivirus scanner, the indexer) holds open, sharing its
//! deletion, would linger, marked, its name still taken, and its folder
//! could not be removed. With POSIX semantics the name leaves the folder the
//! moment the deleting handle closes, whatever other handles remain (NTFS
//! keeps the object, nameless, until they close); a directory goes while the
//! walk's own handle to it is still open.
//!
//! # The flags, and why each is there
//!
//! Every relative open passes `FILE_OPEN_REPARSE_POINT` and matches the name
//! as `CreateFileW` does (`OBJ_CASE_INSENSITIVE`; a folder made
//! case-sensitive matches exactly whatever is asked).
//!
//! | Operation         | Access                                        | Sharing     | Options |
//! |-------------------|-----------------------------------------------|-------------|---------|
//! | `open_dir`        | `FILE_LIST_DIRECTORY`, `FILE_READ_ATTRIBUTES` | read, write | by path (`CreateFileW`, which adds `SYNCHRONIZE` and synchronous I/O), `FILE_FLAG_BACKUP_SEMANTICS`, following links |
//! | `open_dir_at`     | `FILE_LIST_DIRECTORY`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE` | read, write | `FILE_DIRECTORY_FILE`, `FILE_SYNCHRONOUS_IO_NONALERT` |
//! | `stat_at`         | `FILE_READ_ATTRIBUTES`                        | all         | none |
//! | `stat_path`       | `FILE_READ_ATTRIBUTES`                        | all         | by path, following links |
//! | `unlink_at`       | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write | `FILE_NON_DIRECTORY_FILE`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `rmdir_at`        | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write | `FILE_DIRECTORY_FILE`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `check_deletable` | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write | `FILE_COMPLETE_IF_OPLOCKED` |
//!
//! - `SYNCHRONIZE` with `FILE_SYNCHRONOUS_IO_NONALERT` only where a handle
//!   is listed, which needs synchronous I/O: Windows grants `SYNCHRONIZE`
//!   only by the entry's own access control list, whereas the folder's
//!   `FILE_LIST_DIRECTORY` grants `FILE_READ_ATTRIBUTES` and its
//!   `FILE_DELETE_CHILD` grants `DELETE`; asked for everywhere, it would
//!   refuse junk that Windows lets the user delete (finding PC3). The
//!   queries and the disposition need no synchronous handle: the system
//!   waits for them itself.
//! - `FILE_DIRECTORY_FILE` and `FILE_NON_DIRECTORY_FILE`: an object of the
//!   wrong kind fails the open itself (`NotADirectory`; `IsADirectory`, as
//!   the POSIX `unlinkat` reports `EISDIR`), so no file is ever opened with
//!   `FILE_LIST_DIRECTORY` (for a file, the right to read its data, which
//!   would draw an antivirus scan) and no directory is ever unlinked.
//! - Sharing of everything on every open that only examines: a look never
//!   stops another program from reading, writing, renaming or deleting
//!   anything. Sharing of reading and writing only on the handle that
//!   deletes (see above), on the check's open, which stands for it, and on
//!   every folder the walk holds, which pins it (see "Pinned folders"); the
//!   walk gives up a folder's handle before the folder's own deletion.
//! - `FILE_COMPLETE_IF_OPLOCKED` on every open that asks for `DELETE`, and
//!   a short retry of such an open while another program holds the entry
//!   (see "Opportunistic locks" below).
//! - No `FILE_OPEN_FOR_BACKUP_INTENT` on relative opens: with the backup or
//!   restore privilege enabled it would grant what the access control lists
//!   deny, and `check_deletable` must ask exactly what the deletion asks.
//! - `check_deletable` asks for exactly the access and sharing of the
//!   deletion, and closes the handle at once: a denial of access now (by
//!   the entry's list and its folder's `FILE_DELETE_CHILD`, which Windows
//!   weighs together) is a denial then, and so is a sharing or lock
//!   violation (another program holds the entry open without sharing its
//!   deletion; a console holds its current folder so): both are predicted
//!   refusals, so that nothing is removed (findings RA7 and RS2).
//!
//! # Errors
//!
//! `NtOpenFile` and `NtSetInformationFile` report an `NTSTATUS`, which is
//! kept: `STATUS_DELETE_PENDING` and `STATUS_FILE_DELETED` (an entry that
//! someone else is deleting, or has deleted) are `NotFound`, an entry that
//! has gone, never counted as removed by this removal;
//! `STATUS_FILE_IS_A_DIRECTORY` is `IsADirectory`; every other status keeps
//! its Windows error code (see `windows_info::Failure::into_error`).
//!
//! # Network shares
//!
//! Over SMB the redirector does not bind a relative open to its directory's
//! handle: it sends the server the handle's path and the name, and the
//! server resolves them afresh, through any junction put on the way since
//! (finding C2, staged through `\\localhost\C$`, succeeds against an engine
//! that trusts the open). So on a network share (a volume whose device is
//! remote) every name that a listing gave is held to the file identifier
//! that the directory's own listing (through its handle, which the server
//! does bind to the directory) reported for it; an open that reaches any
//! other object is refused ([`MOVED`](super::backend::MOVED)), before
//! anything is asked of it. A share whose listings give no identifiers (the
//! Parallels share `\\Mac\Home` refuses the `FileIdBothDirectory` classes)
//! is refused altogether. Names that no listing gave (the target in its
//! parent, a companion's file) are held to the walk's own comparisons of
//! identities. On such a share the identity of every object reports the
//! volume serial number 0, so a volume mounted inside it cannot be told
//! apart by its device either; it is a reparse point, never entered.
//!
//! # What remains
//!
//! - **The last instant.** Between the moment the removal last looks at an
//!   entry by name and the moment it opens it to delete it, someone may put
//!   another plain file (or empty directory) under the same name; its
//!   identity is not the one examined, so it is refused, and stays. What
//!   the deletion handle holds cannot be moved or renamed while it is held,
//!   so the object deleted is the object examined, in its place in the
//!   tree, under the name the removal judged junk.
//! - **Opportunistic locks.** Every open with `DELETE` access breaks a batch
//!   or handle oplock that another program holds on the entry; without
//!   `FILE_COMPLETE_IF_OPLOCKED` it would wait until that program
//!   acknowledges the break or closes its handle, and a local break has no
//!   timeout, so a writer of the tree could hold a check or a removal for as
//!   long as it wished (finding RS3). Both engines therefore pass the flag
//!   on every open that asks for `DELETE` (the check's and the deletion's):
//!   the open completes at once (`STATUS_OPLOCK_BREAK_IN_PROGRESS`, a
//!   success) and the disposition through it goes through while the break
//!   proceeds, so a holder that shares deletion sees its file removed
//!   promptly. Against a holder that does not share deletion, the open then
//!   fails at once with a sharing violation, even where that holder would
//!   close its handle a fraction of a millisecond after the break (the
//!   search indexer steps aside exactly so), where the plain open would have
//!   waited for it. So an open that asks for `DELETE` and meets a sharing or
//!   lock violation is tried again, up to five times, 20 milliseconds apart
//!   (`windows_info::retrying`): a holder that steps aside on the break is
//!   waited for, and one that keeps its handle is refused within about 100
//!   milliseconds, as held open by another program (in the check, a
//!   predicted refusal, nothing removed). The opens that only examine or
//!   list break no oplock that they could wait for (measured: they never
//!   wait), and folders take only read oplocks on NTFS, which never make an
//!   open wait.
//!
//! # Unsafe code
//!
//! Every call into the system is made in `system.rs`, the one module of
//! jetsam that may use unsafe code, and every decision on what the system
//! returns is taken in `windows_info.rs`, which is compiled and tested on
//! every platform. What is left here is safe glue between the two.

mod system;

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::thread;

use super::backend::{Backend, Identity, Meta};
use super::windows_info::{self as info, Examined, Failure};
use crate::is_junk::FileKind;

/// The backend that works through open directory handles on Windows.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WindowsBackend;

/// An open directory of a removal.
#[derive(Debug)]
pub(crate) struct Directory {
    /// The handle, which closes when the directory is dropped.
    handle: OwnedHandle,
    /// Whether it lies on a network share, where an open by name is not
    /// bound to this handle (see "Network shares" in the module docs).
    remote: bool,
    /// The file identifiers of its latest listing, by name: kept on a
    /// network share only, and empty elsewhere.
    listed: RefCell<HashMap<Vec<u16>, u64>>,
}

impl Directory {
    /// The directory open as `handle`, on a share or not (`remote`).
    fn new(handle: OwnedHandle, remote: bool) -> Self {
        Self {
            handle,
            remote,
            listed: RefCell::default(),
        }
    }

    /// Its handle, borrowed.
    fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    /// The identifier its latest listing gave the name `name`, if any.
    fn listed_id(&self, name: &[u16]) -> Option<u64> {
        self.listed.borrow().get(name).copied()
    }
}

/// The UTF-16 units of `name`, exactly (unpaired surrogates kept).
fn units(name: &OsStr) -> Vec<u16> {
    name.encode_wide().collect()
}

/// Opens `name` relative to the directory `dir`, never following it if it
/// is a reparse point, with `access`, the open options `options` and the
/// sharing `share` (see the module docs), without holding it to its
/// directory's listing.
///
/// An open that asks for `DELETE` (the check's, and the deletion's own)
/// adds `FILE_COMPLETE_IF_OPLOCKED`, and is tried again for about 100
/// milliseconds while another program holds the entry without sharing its
/// deletion (see "Opportunistic locks" in the module docs, and
/// `windows_info::retrying`, which decides; the pause is the thread's own
/// sleep).
fn open_named(
    dir: &Directory,
    name: &[u16],
    access: u32,
    options: u32,
    share: u32,
) -> io::Result<OwnedHandle> {
    let name = info::single_name(name)?;
    let options = info::open_options(access, options) | info::FILE_OPEN_REPARSE_POINT;
    info::retrying(
        access,
        || system::open_relative(dir.handle(), name, access, share, options),
        thread::sleep,
    )
    .map_err(Failure::into_error)
}

/// As [`open_named`], and on a network share the object opened must have
/// the identifier that the directory's latest listing gave the name (see
/// "Network shares" in the module docs); the handle of any other object is
/// closed again at once.
fn open_entry(
    dir: &Directory,
    name: &OsStr,
    access: u32,
    options: u32,
    share: u32,
) -> io::Result<OwnedHandle> {
    let name = units(name);
    let opened = open_named(dir, &name, access, options, share)?;
    info::listed_matches(dir.listed_id(&name), || file_index(opened.as_handle()))?;
    Ok(opened)
}

/// The 64-bit file index of the object that `handle` holds (the number a
/// listing's identifier is), widened.
fn file_index(handle: BorrowedHandle<'_>) -> io::Result<u128> {
    let raw = system::query_classic(handle).map_err(Failure::into_error)?;
    Ok(info::by_handle(&raw)?.1)
}

/// The kind and the attributes of the object that `handle` holds.
fn kind_of(handle: BorrowedHandle<'_>) -> io::Result<(FileKind, u32)> {
    let raw = system::query(
        handle,
        info::FILE_ATTRIBUTE_TAG_INFO,
        info::ATTRIBUTE_TAG_SIZE,
    )
    .map_err(Failure::into_error)?;
    let (attributes, tag) = info::attribute_tag(&raw)?;
    Ok((
        info::entry_kind(attributes, tag, system::file_type(handle)),
        attributes,
    ))
}

/// Everything the backend reads of the object that `handle` holds.
fn examine(handle: BorrowedHandle<'_>) -> io::Result<Examined> {
    let (kind, attributes) = kind_of(handle)?;
    let id_info = system::query(handle, info::FILE_ID_INFO, info::ID_INFO_SIZE);
    let (device, inode) = identity_of(handle, id_info)?;
    Ok(Examined {
        kind,
        attributes,
        device,
        inode,
    })
}

/// The volume serial number and the file identifier of the object that
/// `handle` holds, from `id_info`, the answer `FileIdInfo` gave, or, where
/// the file system does not know that class (FAT, some network redirectors,
/// the Parallels share), from `GetFileInformationByHandle`. The answer is a
/// parameter so that the tests can stand for such a file system on NTFS,
/// where the pipeline measures every line of this module.
fn identity_of(
    handle: BorrowedHandle<'_>,
    id_info: Result<Vec<u8>, Failure>,
) -> io::Result<(u64, u128)> {
    info::identity(id_info, || system::query_classic(handle))
}

/// Opens `path` with `access` and the sharing `share`, following links, by
/// `CreateFileW` (through the standard library, which handles long paths),
/// with `FILE_FLAG_BACKUP_SEMANTICS`, which lets a directory be opened at
/// all.
fn by_path(path: &Path, access: u32, share: u32) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(info::FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Whether the object that `handle` holds carries named data streams.
fn streams(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    info::named_streams(system::query(
        handle,
        info::FILE_STREAM_INFO,
        info::LISTING_SIZE,
    ))
}

/// Asks for the deletion of the object that `handle` holds (see the module
/// docs and `windows_info::dispose`).
fn dispose(handle: BorrowedHandle<'_>) -> io::Result<()> {
    info::dispose(|class, value| system::set_information(handle, class, value))
}

/// Opens the entry `name` of `dir` for its deletion, as an object of the
/// kind that the open option `options` requires (see the module docs).
fn open_for_deletion(dir: &Directory, name: &OsStr, options: u32) -> io::Result<OwnedHandle> {
    open_entry(dir, name, info::DELETING_ACCESS, options, info::SHARE_KEEP)
}

/// The identity of what holds the name `name` in `dir` now, looked at after
/// a deletion (an entry still pending deletion is `NotFound`).
fn identity_at(dir: &Directory, name: &OsStr) -> io::Result<Identity> {
    let opened = open_named(
        dir,
        &units(name),
        info::EXAMINING_ACCESS,
        0,
        info::SHARE_ALL,
    )?;
    Ok(examine(opened.as_handle())?.identity())
}

impl Backend for WindowsBackend {
    type Dir = Directory;

    fn pins_folders(&self) -> bool {
        // Every folder this backend holds is opened sharing no deletion (see
        // "Pinned folders" in the module docs): nobody can rename, move or
        // delete it while it is held, so the walk looks at no chain.
        true
    }

    fn open_dir(&self, path: &Path) -> io::Result<Directory> {
        // Used only for the parent of the target, where following links is
        // expected (a path through a linked folder is still that folder),
        // and by the tests. Pinned, as every folder the walk holds.
        let file = info::pinned(by_path(
            path,
            info::FILE_LIST_DIRECTORY | info::FILE_READ_ATTRIBUTES,
            info::SHARE_KEEP,
        ))?;
        if !file.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "it is not a directory",
            ));
        }
        let handle = OwnedHandle::from(file);
        // Whether the whole tree lies on a network share: everything below
        // is opened relative to this handle, on the same volume (a volume
        // mounted inside is a reparse point, never entered).
        let device = system::query_volume(
            handle.as_handle(),
            info::FILE_FS_DEVICE_INFORMATION,
            info::DEVICE_INFO_SIZE,
        )
        .map_err(Failure::into_error)?;
        let remote = info::remote(&device)?;
        Ok(Directory::new(handle, remote))
    }

    fn open_dir_at(&self, dir: &Directory, name: &OsStr) -> io::Result<Directory> {
        // Relative to the directory's handle and never followed. Only a
        // plain directory is ever entered: a file fails the open itself,
        // and a junction, a directory link or any other reparse point is
        // closed again at once. Pinned: shared for reading and writing, not
        // for deletion, so that nobody can move it while it is walked.
        let handle = info::pinned(open_entry(
            dir,
            name,
            info::LISTING_ACCESS,
            info::FILE_DIRECTORY_FILE | info::FILE_SYNCHRONOUS_IO_NONALERT,
            info::SHARE_KEEP,
        ))?;
        if kind_of(handle.as_handle())?.0 != FileKind::Directory {
            return Err(info::not_entered());
        }
        Ok(Directory::new(handle, dir.remote))
    }

    fn stat_at(&self, dir: &Directory, name: &OsStr) -> io::Result<Meta> {
        // The entry itself, opened for its attributes alone: a junction or
        // a link reports itself, never its target.
        let opened = open_entry(dir, name, info::EXAMINING_ACCESS, 0, info::SHARE_ALL)?;
        Ok(info::entry_meta(&examine(opened.as_handle())?))
    }

    fn stat_dir(&self, dir: &Directory) -> io::Result<Meta> {
        // The very directory the handle holds, wherever it has been moved.
        Ok(info::directory_meta(&examine(dir.handle())?))
    }

    fn stat_path(&self, path: &Path) -> io::Result<Meta> {
        // A look, not a hold: attributes alone, sharing everything.
        let file = by_path(path, info::FILE_READ_ATTRIBUTES, info::SHARE_ALL)?;
        Ok(info::directory_meta(&examine(file.as_handle())?))
    }

    fn dir_path(&self, dir: &Directory) -> Option<PathBuf> {
        // GetFinalPathNameByHandleW resolves every link and every 8.3 short
        // name on the way, whatever its length; only the verbatim prefix is
        // removed, so that the path's components are those of the folders.
        let path = info::final_path(|capacity| system::final_path(dir.handle(), capacity))?;
        Some(PathBuf::from(OsString::from_wide(&info::without_verbatim(
            &path,
        ))))
    }

    fn list(&self, dir: &Directory) -> io::Result<Vec<OsString>> {
        let (entries, identified) =
            info::listing(|class| system::query(dir.handle(), class, info::LISTING_SIZE))?;
        info::require_identified(dir.remote, identified)?;
        *dir.listed.borrow_mut() = info::identifiers(dir.remote, &entries);
        Ok(entries
            .into_iter()
            .map(|entry| OsString::from_wide(&entry.name))
            .collect())
    }

    fn named_streams(&self, dir: &Directory) -> io::Result<bool> {
        streams(dir.handle())
    }

    fn unlink_at(&self, dir: &Directory, name: &OsStr, expected: Identity) -> io::Result<()> {
        // One handle, from the check to the deletion (see the module docs).
        let opened = open_for_deletion(dir, name, info::FILE_NON_DIRECTORY_FILE)?;
        let handle = opened.as_handle();
        info::verified(&examine(handle)?, FileKind::RegularFile, expected)?;
        dispose(handle)
    }

    fn rmdir_at(&self, dir: &Directory, name: &OsStr, expected: Identity) -> io::Result<()> {
        // As unlink_at, for a plain directory without named data streams;
        // then the mark is proven, and the name looked at once the handle
        // has closed.
        let opened = open_for_deletion(dir, name, info::FILE_DIRECTORY_FILE)?;
        let handle = opened.as_handle();
        let examined = examine(handle)?;
        info::verified(&examined, FileKind::Directory, expected)?;
        info::refuse_streams(streams(handle)?)?;
        dispose(handle)?;
        info::proven_pending(system::query(
            handle,
            info::FILE_STANDARD_INFO,
            info::STANDARD_INFO_SIZE,
        ))?;
        drop(opened);
        info::after_removal(identity_at(dir, name), examined.identity())
    }

    fn check_writable(&self, _dir: &Directory) -> io::Result<()> {
        // Windows decides each deletion by the entry's own access control
        // list and its directory's FILE_DELETE_CHILD together, which
        // check_deletable asks about every entry; there is nothing about the
        // directory alone that would predict more.
        Ok(())
    }

    fn check_deletable(&self, dir: &Directory, name: &OsStr) -> io::Result<()> {
        // The deletion's own access and sharing, asked for and released at
        // once: a denial or a sharing violation now is one then.
        info::deletion_check(
            open_entry(dir, name, info::DELETING_ACCESS, 0, info::SHARE_KEEP).map(drop),
        )
    }

    fn effective_uid(&self) -> Option<u32> {
        // Windows has security identifiers, not user numbers, and no sticky
        // directories for them to matter to.
        None
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the pieces of the Windows backend that the scenarios of
    //! `super::super::tests` cannot reach through the walk.

    use super::*;

    /// The classic identity of an object agrees with the low 64 bits of
    /// `FileIdInfo` on NTFS, and the file index is the same number; a
    /// path's status is the open directory's.
    #[test]
    fn identities_agree() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let dir = WindowsBackend.open_dir(guard.path()).expect("open");
        let (device, inode) =
            info::by_handle(&system::query_classic(dir.handle()).expect("the classic identity"))
                .expect("read");
        let examined = examine(dir.handle()).expect("examined");
        assert_eq!(device, examined.device & 0xFFFF_FFFF);
        assert_eq!(inode, examined.inode & u128::from(u64::MAX));
        assert_eq!(file_index(dir.handle()).expect("the index"), inode);
        let by_path = WindowsBackend.stat_path(guard.path()).expect("by path");
        let opened = WindowsBackend.stat_dir(&dir).expect("opened");
        assert_eq!(by_path.identity(), opened.identity());
        assert!(!dir.remote);
    }

    /// A file system without `FileIdInfo` (FAT, the Parallels share) is
    /// identified through `GetFileInformationByHandle`: the same object, by
    /// the 32-bit serial and the 64-bit index that are the low halves of
    /// what `FileIdInfo` gives on NTFS. Any other failure is reported, never
    /// answered by the fallback.
    #[test]
    fn identities_fall_back_to_the_classic_call() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let dir = WindowsBackend.open_dir(guard.path()).expect("open");
        let unsupported = Err(Failure::win32(info::ERROR_INVALID_PARAMETER));
        let (device, inode) = identity_of(dir.handle(), unsupported).expect("the classic identity");
        let examined = examine(dir.handle()).expect("examined");
        assert_eq!(device, examined.device & 0xFFFF_FFFF);
        assert_eq!(inode, examined.inode & u128::from(u64::MAX));
        // ERROR_ACCESS_DENIED: a refusal, not a file system lacking the class.
        let refused = identity_of(dir.handle(), Err(Failure::win32(5)));
        assert!(refused.is_err(), "{refused:?}");
    }

    /// A name is looked at again after a deletion through a fresh open: the
    /// identity of whatever holds it now (another object that took the
    /// name, here an entry that is there), or `NotFound`.
    #[test]
    fn names_are_looked_at_again_after_a_deletion() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        fs::create_dir(guard.path().join("d")).expect("create a directory");
        let dir = WindowsBackend.open_dir(guard.path()).expect("open");
        let now = identity_at(&dir, OsStr::new("d")).expect("there");
        let status = WindowsBackend
            .stat_at(&dir, OsStr::new("d"))
            .expect("its status");
        assert_eq!(now, status.identity());
        let gone = identity_at(&dir, OsStr::new("missing")).expect_err("absent");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
    }

    /// Finding RA4, the inverse of what the engine did before: while the
    /// handle that deletes an object is held, nobody can move the object out
    /// of its place or delete it (a sharing violation), so the object
    /// deleted through that handle is deleted where it was examined, and
    /// nothing is deleted anywhere else.
    #[test]
    fn the_deleting_handle_holds_its_object() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        fs::write(root.join("a.temp"), b"examined").expect("create a file");
        fs::create_dir(root.join("d")).expect("create a directory");
        let dir = WindowsBackend.open_dir(root).expect("open the directory");
        for (name, options) in [
            ("a.temp", info::FILE_NON_DIRECTORY_FILE),
            ("d", info::FILE_DIRECTORY_FILE),
        ] {
            let held = open_for_deletion(&dir, OsStr::new(name), options).expect("opened");
            let moved = fs::rename(root.join(name), root.join("away")).expect_err("not movable");
            assert_eq!(moved.raw_os_error(), Some(32), "{name}: {moved}");
            let deleted =
                fs::remove_file(root.join(name)).or_else(|_| fs::remove_dir(root.join(name)));
            assert!(deleted.is_err(), "{name}: deleted by another program");
            dispose(held.as_handle()).expect("disposed");
            drop(held);
            assert!(!root.join(name).exists(), "{name}: deleted in its place");
            assert!(
                !root.join("away").exists(),
                "{name}: nothing went elsewhere"
            );
        }
    }
}
