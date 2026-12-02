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
//! target is found once by path (following links, as a path through a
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
//! Every folder the walk holds (the parent of the target, the target and
//! every folder it enters) is opened sharing reading and writing but **not
//! deletion**. Renaming, moving or deleting a folder needs an open that
//! asks for `DELETE`, which that sharing refuses, so while the walk holds a
//! folder no other program can take it out of its place (the open fails
//! with a sharing violation). Windows enforces that sharing against every
//! program of the computer, and a Windows server against every client of a
//! share (verified through `\\localhost\C$`); a server that enforces it
//! among its own clients only (Samba, against the programs of the server
//! itself or its NFS clients) pins nothing against those, which the README
//! states. So no folder the walk works in can leave the tree in
//! mid-removal, and the walk looks at no chain of folders before its
//! deletions (finding RA2 of the review of the Windows engines; see
//! `walk.rs` and [`Backend::pins_folders`]). A folder's own handle is given
//! up just before the folder's removal, which opens it afresh with `DELETE`
//! (it would otherwise meet that very sharing); the removal then holds the
//! name to the identity of the folder walked, so a folder moved in that
//! instant, and another put in its place, is never deleted.
//!
//! The parent of the target is found by its path with `CreateFileW`,
//! through the standard library (which takes care of long paths and of
//! every form a path may have), for its attributes alone and sharing
//! everything, a look that conflicts with no other program's handle; then
//! it is opened again through that look's handle (the empty name relative
//! to it, as `ReOpenFile` opens it) with `NtOpenFile`, pinned as every
//! folder the walk holds, and completing at once on another program's
//! opportunistic lock, which `CreateFileW` cannot ask for (finding PW2 of
//! the final review; see "Opportunistic locks" below).
//!
//! **A side effect, intended:** during a removal, other programs cannot
//! rename, move or delete the folders being worked in, nor the parent of
//! the target; they get a sharing violation until the walk lets each go. A
//! folder that another program already holds with the right to delete it
//! (whether or not that program shares its deletion), or without sharing
//! its reading, cannot be pinned (the walk's open meets that program's
//! handle), and is refused as held open by another program, the refusal
//! that the check predicts for an entry so held (findings RW-7 and PW6 of
//! the final review: the reason given before said "without sharing its
//! deletion", which was wrong for a holder that shares it).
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
//!    FILE_DISPOSITION_POSIX_SEMANTICS`, or the classic
//!    `FileDispositionInformation` on a volume known not to have POSIX
//!    semantics (a network share, FAT, exFAT) and where the file system
//!    turns out not to know the class or the flag (never after a refusal),
//!    and never with `FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE`: a
//!    read-only file or folder refuses its deletion, as the check predicts
//!    (by its attributes). A file that a running program has loaded as an
//!    image (an executable, or a library that it runs) refuses it too, with
//!    the same `STATUS_CANNOT_DELETE`; the attributes, read through the
//!    deleting handle, tell the two apart, and the image is reported as
//!    such (`backend::LOADED`, `ExecutableFileBusy`; see
//!    `windows_info::cannot_delete`). The check cannot predict it (see "The
//!    check"), so the removal stops there, part-way, having removed only
//!    junk. The call is made on a thread of its own, and cancelled if
//!    another program's opportunistic lock holds it for longer than the
//!    limits of the volume allow (about a tenth of a second locally, five
//!    seconds on a network share; see "Opportunistic locks");
//! 4. for a directory, the handle is asked whether the deletion is now
//!    pending (`FileStandardInfo`): success is proven, never assumed. A
//!    directory that is not empty is refused at step 3 with
//!    `ERROR_DIR_NOT_EMPTY`, which the walk takes for `DirectoryNotEmpty`
//!    and on which it lists the directory again (verified on Windows 11
//!    NTFS: the disposition is refused, and the mark is not set). Once the
//!    handle is closed, the name is looked at once more (and a file's too,
//!    where the disposition was classic): the very entry still there,
//!    unmarked, was kept, and is reported as such; still there and marked,
//!    another program holds it and it goes when that program closes it, so
//!    it is not counted (finding RW-2 of the final review: only a deletion
//!    that has taken effect is counted); access denied proves nothing and
//!    is reported as it is (an SMB server that kept a folder answered so,
//!    and was taken for success; finding RA3).
//!
//! **POSIX semantics, and why.** With the classic disposition an object is
//! deleted only when the last handle to it closes: a junk file that another
//! program (an antivirus scanner, the indexer) holds open, sharing its
//! deletion, would linger, marked, its name still taken, and its folder
//! could not be removed. With POSIX semantics the name leaves the folder the
//! moment the deleting handle closes, whatever other handles remain (NTFS
//! keeps the object, nameless, until they close); a directory goes while the
//! walk's own handle to it is still open. Where the volume has no POSIX
//! semantics (a network share, whose redirector refuses them, FAT, exFAT),
//! the check foresees the lingering instead (see `check_deletable` below).
//!
//! # The check, and what it foresees
//!
//! `check_deletable` asks what the deletion will ask, and **changes nothing
//! at all**: it opens, reads and closes, and never asks the system to
//! delete, to mark or to write anything (the owner's decision of 1st
//! December 2026; a test keeps a journal of every system call that the
//! check makes, and finds nothing but opens and queries: see
//! `system::journal`). So a dry run, which is the check alone, changes
//! nothing, whatever happens to it: killed, ended by Ctrl+C, or cut off
//! from a network share in mid-check.
//!
//! 1. It opens the entry with the deletion's own access, sharing and
//!    options, retried as the deletion's open is, and closes it again at
//!    once: a failure that foretells a refusal (a denial of access, by the
//!    entry's list and its folder's `FILE_DELETE_CHILD`, which Windows
//!    weighs together; a write-protected medium; a read-only share; a
//!    sharing or lock violation: another program's handle, which a console
//!    holds on its current folder) is a predicted refusal, decided on the
//!    Windows code itself, from the one list that the Python package shares
//!    (`windows_info::foreseen`; findings RA7, RS2 and TP4); an entry that
//!    another program is deleting, and still holds, is refused as such.
//! 2. On a volume where a deletion takes effect only once every handle has
//!    closed, it opens a file once more, sharing nothing: another program
//!    that holds the file with access to its data, or the right to delete
//!    it, would make it linger, marked, and its folder could not go; that
//!    is refused too (finding RW-2). A program that holds the file for its
//!    attributes alone takes no part in sharing, and cannot be seen so.
//!
//! A read-only entry is foreseen by its attributes (see
//! `windows_info::entry_meta`), before any of this.
//!
//! **What no open can tell, and the check therefore does not foresee:** a
//! file that a running program has loaded as an image (finding RW-3 of the
//! final review: an installer that runs what it extracted into a folder of
//! temporary files), and another program's opportunistic lock that the
//! deletion would have to break and that the program does not let go of
//! (findings RW-1 and PW1). Only a disposition meets either; the check used
//! to make one, marking each entry for deletion and clearing the mark at
//! once, until the focused review of 1st December 2026 showed what that
//! cost: over a network share a session lost between the mark and its
//! clearing made the server delete the marked file, and the check then
//! waited for ever on a dead handle (R1); a mark abandoned to its thread
//! was left in effect when the program ended at once, as the command-line
//! program does after an error (R2); and Ctrl+C, which ends a Rust program
//! at once, deleted the entry being checked (R3). A dry run deleted junk.
//! So the owner decided that the check makes no disposition at all, and
//! both are met by the removal instead: the disposition is refused with
//! `STATUS_CANNOT_DELETE` (reported as `backend::LOADED`), or waits until
//! it is cancelled (`backend::WAITED`), and the removal stops part-way,
//! having removed only junk. The README states it among the known
//! limitations.
//!
//! # The flags, and why each is there
//!
//! Every relative open passes `FILE_OPEN_REPARSE_POINT` and matches the name
//! as `CreateFileW` does (`OBJ_CASE_INSENSITIVE`; a folder made
//! case-sensitive matches exactly whatever is asked).
//!
//! | Operation         | Access                                        | Sharing     | Options |
//! |-------------------|-----------------------------------------------|-------------|---------|
//! | `open_dir`        | `FILE_READ_ATTRIBUTES`, then `FILE_LIST_DIRECTORY`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE` | all, then read, write | by path (`CreateFileW`, `FILE_FLAG_BACKUP_SEMANTICS`, following links), then the same object again (`NtOpenFile`): `FILE_DIRECTORY_FILE`, `FILE_SYNCHRONOUS_IO_NONALERT`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `open_dir_at`     | `FILE_LIST_DIRECTORY`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE` | read, write | `FILE_DIRECTORY_FILE`, `FILE_SYNCHRONOUS_IO_NONALERT`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `stat_at`         | `FILE_READ_ATTRIBUTES`                        | all         | none |
//! | `stat_path`       | `FILE_READ_ATTRIBUTES`                        | all         | by path, following links |
//! | `unlink_at`       | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write | `FILE_NON_DIRECTORY_FILE`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `rmdir_at`        | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write | `FILE_DIRECTORY_FILE`, `FILE_COMPLETE_IF_OPLOCKED` |
//! | `check_deletable` | `DELETE`, `FILE_READ_ATTRIBUTES`              | read, write; then none, for a file on a classic volume | `FILE_COMPLETE_IF_OPLOCKED`; then `FILE_NON_DIRECTORY_FILE` too |
//! | `read_at`         | `FILE_READ_DATA`, `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE` | all | `FILE_NON_DIRECTORY_FILE`, `FILE_SYNCHRONOUS_IO_NONALERT`, `FILE_COMPLETE_IF_OPLOCKED`; the reading itself on the reader's thread, cancelled within the limits of a deletion |
//!
//! - `SYNCHRONIZE` with `FILE_SYNCHRONOUS_IO_NONALERT` only where a handle
//!   is listed, which needs synchronous I/O: Windows grants `SYNCHRONIZE`
//!   only by the entry's own access control list, whereas the folder's
//!   `FILE_LIST_DIRECTORY` grants `FILE_READ_ATTRIBUTES` and its
//!   `FILE_DELETE_CHILD` grants `DELETE`; asked for everywhere, it would
//!   refuse junk that Windows lets the user delete (finding PC3). The
//!   queries and the disposition need no synchronous handle: the system
//!   waits for them itself. That the deleting handle is not synchronous
//!   matters too: a call on it waits on no lock of the handle's own.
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
//! - `FILE_COMPLETE_IF_OPLOCKED` on every open that shares no deletion, and
//!   a short retry of such an open while another program holds the entry
//!   (see "Opportunistic locks" below).
//! - No `FILE_OPEN_FOR_BACKUP_INTENT` on relative opens: with the backup or
//!   restore privilege enabled it would grant what the access control lists
//!   deny, and `check_deletable` must ask exactly what the deletion asks.
//!
//! # Errors
//!
//! `NtOpenFile` and `NtSetInformationFile` report an `NTSTATUS`, which is
//! kept: `STATUS_FILE_DELETED` (an entry that someone else has deleted) is
//! `NotFound`, an entry that has gone, never counted as removed by this
//! removal; `STATUS_DELETE_PENDING` (an entry that someone else is
//! deleting, and still holds) is `NotFound` too, but says so, and the check
//! refuses it, since its folder cannot go while it stays (finding TP2);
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
//! anything is asked of it. A share whose listings identify nothing (the
//! Parallels share `\\Mac\Home` refuses the `FileIdBothDirectory` classes,
//! and a file system without 64-bit identifiers reports 0 for each, finding
//! TP3) is refused altogether. The identifiers compared are the 64-bit ones
//! of the listing class: on a share served from `ReFS`, whose 64-bit
//! identifiers need not be unique, two objects could share one (finding
//! PW9 of the final review, which no `ReFS` share at hand could settle; the
//! README states it). Names that no listing gave (the target in its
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
//! - **Loaded images, and locks that are not let go of.** The check cannot
//!   foresee a junk file that a running program has loaded as an image, nor
//!   another program's opportunistic lock that the deletion would have to
//!   break, since only a disposition meets either and the check makes none
//!   (see "The check"). The removal meets them, and stops part-way, having
//!   removed only junk, with the refusal `backend::LOADED` or
//!   `backend::WAITED`.
//! - **Opportunistic locks.** An open that conflicts with another program's
//!   handle breaks that program's batch or handle oplock (a read-handle
//!   oplock is the modern one, which any reader of a file, or lister of a
//!   folder, may take, and which the SMB server takes for its clients'
//!   leases); without `FILE_COMPLETE_IF_OPLOCKED` it would wait until that
//!   program acknowledges the break or closes its handle, and a local break
//!   has no timeout, so any program that may read one junk file of the tree
//!   could hold a check or a removal for as long as it wished (finding RS3,
//!   and PW2 of the final review for the opens that hold folders). Every
//!   open that shares no deletion (the check's, the deletion's, and every
//!   open that holds a folder) therefore passes the flag: it completes at
//!   once (`STATUS_OPLOCK_BREAK_IN_PROGRESS`, a success), or fails at once
//!   with the sharing violation that the break was for, even where that
//!   holder would close its handle a fraction of a millisecond after the
//!   break (the search indexer steps aside exactly so), where the plain
//!   open would have waited for it. So such an open that meets a sharing or
//!   lock violation is tried again, up to five times, 20 milliseconds apart
//!   (`windows_info::retrying`): a holder that steps aside on the break is
//!   waited for, and one that keeps its handle is refused within about 100
//!   milliseconds, as held open by another program.
//!
//!   The disposition itself also breaks a read-handle or write-caching
//!   oplock and waits for its acknowledgement, and `NtSetInformationFile`
//!   has no flag to complete at once (findings RW-1 and PW1 of the final
//!   review: a reader of one junk file, or a lister of one junk folder,
//!   stalled a removal part-way, for as long as it pleased). So every
//!   disposition is made on a thread of its own (`windows_info::Waiter`,
//!   one for the process), which the walk's thread waits for, then cancels
//!   (`CancelSynchronousIo`) again and again until the call returns, within
//!   the limits of the volume (`windows_info::limits`): on a local volume,
//!   a tenth of a second, then a cancellation every hundredth; on a network
//!   share, where every call is a round trip to a server that load can
//!   slow, five seconds, then a cancellation every tenth (finding R2 of the
//!   focused review of 1st December 2026: under the local limits, a slow
//!   server was taken for another program's lock, or for a wait that could
//!   not be cancelled). The call's own answer decides: done, it is done;
//!   cancelled, the system is asked whether the entry is marked for
//!   deletion (`FileStandardInfo`), and it is either done (the cancellation
//!   came too late) or refused as held open by another program that did
//!   not let go (`backend::WAITED`), never counted, never taken for
//!   deleted. A wait that a second of cancelling does not end (ten seconds
//!   on a network share; none has been seen on a local volume) is
//!   abandoned to its thread, which keeps a
//!   handle on the entry until the system answers, and the entry is
//!   reported as unanswered (`backend::UNANSWERED`): it may yet be deleted,
//!   and the removal stops there. The time spent inside a cancellation is
//!   not counted towards that bound: over a network share the cancellation
//!   returns only once the server has answered the call, which a program on
//!   the server that holds the file can delay for as long as it holds it,
//!   and the removal then waits as long (a limit of the system that the
//!   README states). The check makes no disposition, and meets no such
//!   lock. The opens that only examine (attributes alone, sharing
//!   everything) conflict with no handle and break no oplock that they
//!   could wait for (measured: they never wait), and the queries and
//!   listings break none.
//!
//! # Unsafe code
//!
//! Every call into the system is made in `system.rs`, the one module of
//! jetsam that may use unsafe code, and every decision on what the system
//! returns is taken in `windows_info.rs`, which is compiled and tested on
//! every platform. What is left here is safe glue between the two.

pub(super) mod system;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::SystemTime;

use super::backend::{Backend, Excerpt, Identity, Meta};
use super::windows_info::{
    self as info, Deleting, Examined, Failure, Limits, Semantics, Waited, Waiter,
};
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
    /// Whether a deletion on its volume takes effect only once every handle
    /// to the object has closed (see `windows_info::classic`): a network
    /// share, FAT, exFAT. The whole tree lies on the volume of the parent of
    /// the target (a volume mounted inside is a reparse point, never
    /// entered), so it is read once, there, and handed down.
    classic: bool,
    /// The file identifiers of its latest listing, by name: kept on a
    /// network share only, and empty elsewhere.
    listed: RefCell<HashMap<Vec<u16>, u64>>,
    /// How many calls of the walk were abandoned on its volume, shared by
    /// every directory of one walk (the parent of the target, opened by its
    /// path, and every directory opened below it): see
    /// `windows_info::budgeted` (review finding F16).
    abandoned: Rc<Cell<u32>>,
}

impl Directory {
    /// The directory open as `handle`, on a share or not (`remote`), on a
    /// volume with POSIX deletion or not (`classic`), in the walk whose
    /// abandoned calls `abandoned` counts.
    fn new(handle: OwnedHandle, remote: bool, classic: bool, abandoned: Rc<Cell<u32>>) -> Self {
        Self {
            handle,
            remote,
            classic,
            listed: RefCell::default(),
            abandoned,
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
/// An open that shares no deletion (the check's, the deletion's own, and
/// every open that holds a folder) adds `FILE_COMPLETE_IF_OPLOCKED`, and is
/// tried again for about 100 milliseconds while another program holds the
/// entry (see "Opportunistic locks" in the module docs, and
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
    let options = info::open_options(share, options) | info::FILE_OPEN_REPARSE_POINT;
    info::retrying(
        options,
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
    // The times, from which a file's age is reckoned (data schema 5): the
    // creation, last write and change times of FileBasicInfo, which every
    // file system and redirector answers; never the last access time.
    let basic = system::query(handle, info::FILE_BASIC_INFO, info::BASIC_INFO_SIZE)
        .map_err(Failure::into_error)?;
    Ok(Examined {
        kind,
        attributes,
        device,
        inode,
        newest: info::basic_newest(&basic)?,
        modified: info::basic_modified(&basic)?,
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

/// The thread that makes the dispositions of deletions, which may wait on
/// another program's opportunistic lock (see `windows_info::Waiter`):
/// started at the first, kept for the life of the process, replaced only
/// after it had to abandon a call. The check never uses it: it makes no
/// call that could change anything, and so none that could wait on another
/// program (see "The check" in the module docs).
static WAITER: Mutex<Option<Waiter<Result<(), Failure>>>> = Mutex::new(None);

/// The thread that makes the readings of a companion's content (see
/// `read_at`), which may wait on another program's opportunistic lock as a
/// disposition may: started at the first, kept for the life of the
/// process, replaced only after it had to abandon a reading. A reading
/// changes nothing, so the check uses it too.
static READER: Mutex<Option<Waiter<Reading>>> = Mutex::new(None);

/// What a reading answers: the bytes read, and the size of the file.
type Reading = io::Result<(Vec<u8>, u64)>;

/// Reads up to `len` bytes of `file` from `offset`, and its size: the
/// reading of [`WindowsBackend::read_at`], made on the reader's thread.
fn read_part(file: &fs::File, offset: u64, len: usize) -> Reading {
    let size = file.metadata()?.len();
    let mut bytes = vec![0; len];
    let mut filled = 0;
    while filled < len {
        let at = offset.saturating_add(filled as u64);
        let count = std::os::windows::fs::FileExt::seek_read(file, &mut bytes[filled..], at)?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    bytes.truncate(filled);
    Ok((bytes, size))
}

/// The list of reboot operations in the registry: its two values,
/// `PendingFileRenameOperations` and `PendingFileRenameOperations2`, each
/// read at the size the system reports, merged in the session manager's
/// order; `None` if both are absent (see `crate::pending`,
/// `windows_info::pending_value` and `windows_info::merged`).
pub(crate) fn pending_value() -> io::Result<Option<Vec<u16>>> {
    info::merged(
        info::pending_value(|capacity| system::pending_renames(false, capacity)),
        info::pending_value(|capacity| system::pending_renames(true, capacity)),
    )
}

/// The map of this system's devices to its drives and volume names, by
/// which an entry of the list of reboot operations in the form
/// `\Device\…` is resolved (see `crate::pending` and
/// `windows_info::device_map`).
pub(crate) fn dos_devices() -> io::Result<crate::pending::Devices> {
    info::device_map(system::query_dos_device)
}

/// The roots of the system, as Windows reports them (see the cleaning's
/// `system_roots`): the root of the folder of Windows
/// (`GetSystemWindowsDirectoryW`), and the drive that the variable
/// `SystemDrive` names, each that can be had, never a letter written here.
pub(crate) fn system_roots() -> Vec<PathBuf> {
    roots_of(windows_folder(), std::env::var_os("SystemDrive"))
}

/// The folder of Windows, as the system reports it
/// (`GetSystemWindowsDirectoryW`), where it can be had: the drive of the
/// system's root (see [`system_roots`]), and the first of the folders of the
/// system that a target may be neither, nor lie inside (see
/// `system_folders`).
pub(crate) fn windows_folder() -> Option<OsString> {
    info::final_path(system::windows_directory).map(|folder| OsString::from_wide(&folder))
}

/// The roots of the system from the folder of Windows `windows` and the
/// value of `SystemDrive` `drive`, each where it could be had: the root of
/// that folder, where its path has one, and that drive's root. Apart from
/// [`system_roots`] so that the tests give what the system may fail to.
fn roots_of(windows: Option<OsString>, drive: Option<OsString>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(folder) = windows {
        let folder = PathBuf::from(folder);
        let root: PathBuf = folder
            .components()
            .take_while(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
            .collect();
        if !root.as_os_str().is_empty() {
            roots.push(root);
        }
    }
    // An empty SystemDrive names no drive (review finding F8).
    if let Some(mut drive) = drive.filter(|drive| !drive.is_empty()) {
        drive.push("\\");
        roots.push(PathBuf::from(drive));
    }
    roots
}

/// Cancels the call that the waiter's thread `thread` is waiting in
/// (`CancelSynchronousIo`; see `windows_info::Waiter`).
fn cancel(thread: &thread::JoinHandle<()>) {
    system::cancel_synchronous_io(thread.as_handle());
}

/// The object of a deletion, held by the handle that examined it, as the
/// decisions of `windows_info` see it (see [`Deleting`]), with the limits
/// of the waits of its dispositions, which depend on its volume (see
/// `windows_info::limits`: seconds on a network share, a tenth of a second
/// elsewhere).
///
/// The handle is shared with the waiter's thread for each call: should a
/// call be abandoned (see `windows_info::Waited`), the thread keeps its
/// share of the handle until the system answers, and the handle closes only
/// then, so that no call is ever left with a handle that has been closed
/// (or whose number has been given to another object).
struct Held {
    /// The handle, shared with the call under way, if any.
    handle: Arc<OwnedHandle>,
    /// The limits of each disposition's wait.
    limits: Limits,
    /// The count of the walk's abandoned calls (see [`Directory`]).
    abandoned: Rc<Cell<u32>>,
}

impl Held {
    /// The object that `handle` holds, in the directory `dir` (on a network
    /// share or not, in the walk whose abandoned calls it counts).
    fn new(handle: OwnedHandle, dir: &Directory) -> Self {
        Self {
            handle: Arc::new(handle),
            limits: info::limits(dir.remote),
            abandoned: Rc::clone(&dir.abandoned),
        }
    }

    /// Its handle, borrowed.
    fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }
}

impl Deleting for Held {
    fn set(&self, class: i32, value: u32) -> io::Result<Waited<Result<(), Failure>>> {
        // Noted on the walk's thread, which hands the call over: the tests'
        // journal of what the walk asks of the system sees every
        // disposition so, wherever it is made (see `system::journal`).
        #[cfg(test)]
        system::journal::note(system::journal::Call::Set);
        let handle = Arc::clone(&self.handle);
        info::budgeted(&self.abandoned, || {
            info::with_waiter(
                &WAITER,
                Box::new(move || system::set_information(handle.as_handle(), class, value)),
                self.limits,
                cancel,
            )
        })
    }

    fn pending(&self) -> io::Result<bool> {
        info::delete_pending(
            &system::query(
                self.handle(),
                info::FILE_STANDARD_INFO,
                info::STANDARD_INFO_SIZE,
            )
            .map_err(Failure::into_error)?,
        )
    }

    fn attributes(&self) -> io::Result<u32> {
        Ok(kind_of(self.handle())?.1)
    }
}

/// Opens the entry `name` of `dir` for its deletion, as an object of the
/// kind that the open option `options` requires (see the module docs).
fn open_for_deletion(dir: &Directory, name: &OsStr, options: u32) -> io::Result<OwnedHandle> {
    open_entry(dir, name, info::DELETING_ACCESS, options, info::SHARE_KEEP)
}

/// The identity of what holds the name `name` in `dir` now, looked at after
/// a deletion (an entry still marked for deletion is `NotFound`, carrying
/// the refusal of an entry being deleted; see `backend::being_deleted`).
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
        // and by the tests. First a look, by path: attributes alone, sharing
        // everything, which conflicts with no handle and waits on no oplock.
        let look = by_path(path, info::FILE_READ_ATTRIBUTES, info::SHARE_ALL)?;
        // Then the very folder found, opened again through the look's handle
        // as every folder the walk holds is opened: pinned, to be listed,
        // completing at once on an oplock, tried again briefly while
        // another program holds it. A file found by the path fails here
        // (FILE_DIRECTORY_FILE: NotADirectory).
        let options = info::open_options(
            info::SHARE_KEEP,
            info::FILE_DIRECTORY_FILE | info::FILE_SYNCHRONOUS_IO_NONALERT,
        );
        let handle = info::pinned(
            info::retrying(
                options,
                || {
                    system::reopen(
                        look.as_handle(),
                        info::LISTING_ACCESS,
                        info::SHARE_KEEP,
                        options,
                    )
                },
                thread::sleep,
            )
            .map_err(Failure::into_error),
        )?;
        drop(look);
        // Whether the whole tree lies on a network share, and whether its
        // volume has POSIX deletion: everything below is opened relative to
        // this handle, on the same volume (a volume mounted inside is a
        // reparse point, never entered).
        let device = system::query_volume(
            handle.as_handle(),
            info::FILE_FS_DEVICE_INFORMATION,
            info::DEVICE_INFO_SIZE,
        )
        .map_err(Failure::into_error)?;
        let remote = info::remote(&device)?;
        let classic = info::classic(
            remote,
            system::query_volume(
                handle.as_handle(),
                info::FILE_FS_ATTRIBUTE_INFORMATION,
                info::VOLUME_ATTRIBUTES_SIZE,
            ),
        );
        // A walk begins here: its count of abandoned calls with it.
        Ok(Directory::new(handle, remote, classic, Rc::default()))
    }

    fn open_dir_at(&self, dir: &Directory, name: &OsStr) -> io::Result<Directory> {
        // Relative to the directory's handle and never followed. Only a
        // plain directory is ever entered: a file fails the open itself,
        // and a junction, a directory link or any other reparse point is
        // closed again at once. Pinned: shared for reading and writing, not
        // for deletion, so that nobody can move it while it is walked, and
        // completing at once on an oplock (see open_named).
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
        Ok(Directory::new(
            handle,
            dir.remote,
            dir.classic,
            Rc::clone(&dir.abandoned),
        ))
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
        // One handle, from the check to the deletion (see the module docs);
        // where the disposition was classic, the name is looked at once the
        // handle has closed, and a file that another program still holds is
        // not counted (it goes when that program closes it).
        let held = Held::new(
            open_for_deletion(dir, name, info::FILE_NON_DIRECTORY_FILE)?,
            dir,
        );
        let examined = examine(held.handle())?;
        info::verified(&examined, FileKind::RegularFile, expected)?;
        let semantics = info::dispose(&held, dir.classic)?;
        drop(held);
        if semantics == Semantics::Classic {
            info::after_removal(identity_at(dir, name), examined.identity(), false)?;
        }
        Ok(())
    }

    fn read_at(
        &self,
        dir: &Directory,
        name: &OsStr,
        offset: u64,
        len: usize,
    ) -> io::Result<Excerpt> {
        // Relative to the folder's handle, never following a reparse point
        // (open_entry), a plain file alone, synchronous, sharing everything:
        // a look, not a hold. An open for the data can break another
        // program's oplock, so it completes at once on one, and is tried
        // again briefly while that program holds the file, as every such
        // open of the engine (reading_options, retrying); the reading itself
        // is made on the reader's thread, and cancelled within the limits of
        // a deletion (the owner's decision of 1st December 2026). A reading
        // that cannot be made within them has failed: the file is kept.
        let handle = open_entry(
            dir,
            name,
            info::READING_ACCESS,
            info::reading_options(
                info::FILE_NON_DIRECTORY_FILE | info::FILE_SYNCHRONOUS_IO_NONALERT,
            ),
            info::SHARE_ALL,
        )?;
        let examined = examine(handle.as_handle())?;
        info::verified(&examined, FileKind::RegularFile, Identity::UNKNOWN_HERE)?;
        // The file is shared with the reading under way: should the reading
        // be abandoned, its thread keeps its share until the system answers,
        // and the handle closes only then.
        let file = Arc::new(fs::File::from(handle));
        let reading = Arc::clone(&file);
        let (bytes, size) = info::read_settled(info::budgeted(&dir.abandoned, || {
            info::with_waiter(
                &READER,
                Box::new(move || read_part(&reading, offset, len)),
                info::limits(dir.remote),
                cancel,
            )
        })?)?;
        Ok(Excerpt {
            bytes,
            size,
            identity: examined.identity(),
            newest: examined.newest,
        })
    }

    fn unlink_aged(
        &self,
        dir: &Directory,
        name: &OsStr,
        expected: Identity,
        newest: Option<SystemTime>,
    ) -> io::Result<()> {
        // As unlink_at, and, through the very handle that deletes it, the
        // file's times are read again: one written to, or otherwise changed,
        // since the walk judged it by its age is young again, and stays
        // (data schema 5; the owner's decision 9 of 2nd December 2026). The
        // handle shares reading alone: a file that any other program holds
        // open to write is refused as in use, and stays, since a file system
        // that updates the last write time only when the writer closes can
        // show it old and unchanged meanwhile (review finding T1).
        let held = Held::new(
            info::pinned(open_entry(
                dir,
                name,
                info::DELETING_ACCESS,
                info::FILE_NON_DIRECTORY_FILE,
                info::SHARE_READ,
            ))?,
            dir,
        );
        let examined = examine(held.handle())?;
        info::verified(&examined, FileKind::RegularFile, expected)?;
        info::unchanged(&examined, newest)?;
        let semantics = info::dispose(&held, dir.classic)?;
        drop(held);
        if semantics == Semantics::Classic {
            info::after_removal(identity_at(dir, name), examined.identity(), false)?;
        }
        Ok(())
    }

    fn rmdir_at(&self, dir: &Directory, name: &OsStr, expected: Identity) -> io::Result<()> {
        // As unlink_at, for a plain directory without named data streams;
        // then the mark is proven, and the name looked at once the handle
        // has closed, whatever the semantics.
        let held = Held::new(
            open_for_deletion(dir, name, info::FILE_DIRECTORY_FILE)?,
            dir,
        );
        let examined = examine(held.handle())?;
        info::verified(&examined, FileKind::Directory, expected)?;
        info::refuse_streams(streams(held.handle())?)?;
        info::dispose(&held, dir.classic)?;
        info::proven_pending(system::query(
            held.handle(),
            info::FILE_STANDARD_INFO,
            info::STANDARD_INFO_SIZE,
        ))?;
        drop(held);
        info::after_removal(identity_at(dir, name), examined.identity(), true)
    }

    fn check_writable(&self, _dir: &Directory) -> io::Result<()> {
        // Windows decides each deletion by the entry's own access control
        // list and its directory's FILE_DELETE_CHILD together, which
        // check_deletable asks about every entry; there is nothing about the
        // directory alone that would predict more.
        Ok(())
    }

    fn check_deletable(&self, dir: &Directory, name: &OsStr) -> io::Result<()> {
        check_deletion(dir, name, info::SHARE_KEEP)
    }

    fn check_deletable_bound(&self, dir: &Directory, name: &OsStr) -> io::Result<()> {
        // The sharing of a deletion judged by age or contents, reading
        // alone: a file held open to be written is foreseen refused, as the
        // deletion will refuse it (review finding T1).
        check_deletion(dir, name, info::SHARE_READ)
    }

    fn effective_uid(&self) -> Option<u32> {
        // Windows has security identifiers, not user numbers, and no sticky
        // directories for them to matter to.
        None
    }
}

/// The check of the deletion of the entry `name` of `dir`, which the
/// deletion will open sharing `share` (see `Backend::check_deletable`).
fn check_deletion(dir: &Directory, name: &OsStr, share: u32) -> io::Result<()> {
    {
        // The deletion's own access and sharing (see "The check" in the
        // module docs): a refusal of the open now is one then. The handle
        // is closed again at once: nothing is asked through it, and nothing
        // is ever set (the check opens, reads and closes, and changes
        // nothing at all; the owner's decision of 1st December 2026).
        match open_entry(dir, name, info::DELETING_ACCESS, 0, share) {
            Ok(opened) => drop(opened),
            Err(failed) => return info::deletion_check(failed),
        }
        // On a volume without POSIX deletion, a file that another program
        // holds would linger: an open that shares nothing tells (the
        // check's own handle is closed by now, so it meets none of its
        // own).
        if dir.classic {
            info::lingering(
                open_entry(
                    dir,
                    name,
                    info::DELETING_ACCESS,
                    info::FILE_NON_DIRECTORY_FILE,
                    info::SHARE_NONE,
                )
                .map(drop),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    //! Tests of the pieces of the Windows backend that the scenarios of
    //! `super::super::tests` cannot reach through the walk, and of the
    //! branches that NTFS reaches only where a test stands for another
    //! volume (a classic one, where a deletion waits for every handle).

    use super::*;
    use crate::remove_empty::backend::{IN_USE, LINGERING, refusal};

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
        // NTFS knows POSIX deletion.
        assert!(!dir.classic);
    }

    /// The parent is found by its path and held as every folder the walk
    /// holds: pinned (nobody may rename it meanwhile), whatever form its
    /// path has; a file found by the path is no directory.
    #[test]
    fn parents_are_found_by_path_and_held_pinned() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let folder = guard.path().join("held");
        fs::create_dir(&folder).expect("create a folder");
        fs::write(guard.path().join("file.temp"), b"").expect("create a file");
        let verbatim = fs::canonicalize(&folder).expect("a verbatim path");
        for path in [folder.clone(), verbatim] {
            let dir = WindowsBackend.open_dir(&path).expect("open");
            let moved =
                fs::rename(&folder, guard.path().join("away")).expect_err("pinned while held");
            assert_eq!(moved.raw_os_error(), Some(32), "{moved}");
            drop(dir);
        }
        let file = WindowsBackend
            .open_dir(&guard.path().join("file.temp"))
            .expect_err("a file");
        assert_eq!(file.kind(), io::ErrorKind::NotADirectory, "{file}");
        let missing = WindowsBackend
            .open_dir(&guard.path().join("missing"))
            .expect_err("nothing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound, "{missing}");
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
            let held = Held::new(
                open_for_deletion(&dir, OsStr::new(name), options).expect("opened"),
                &dir,
            );
            let moved = fs::rename(root.join(name), root.join("away")).expect_err("not movable");
            assert_eq!(moved.raw_os_error(), Some(32), "{name}: {moved}");
            let deleted =
                fs::remove_file(root.join(name)).or_else(|_| fs::remove_dir(root.join(name)));
            assert!(deleted.is_err(), "{name}: deleted by another program");
            assert_eq!(
                info::dispose(&held, false).expect("disposed"),
                Semantics::Posix
            );
            drop(held);
            assert!(!root.join(name).exists(), "{name}: deleted in its place");
            assert!(
                !root.join("away").exists(),
                "{name}: nothing went elsewhere"
            );
        }
    }

    /// Opens `path` as another program would, with `access` and sharing
    /// everything (a folder too).
    fn holder(path: &Path, access: u32) -> fs::File {
        by_path(path, access, info::SHARE_ALL).expect("held by another program")
    }

    /// The check of an entry opens, reads and closes, and changes nothing
    /// (the owner's decision of 1st December 2026, which removed the mark
    /// for deletion that the check used to make and clear): every call it
    /// makes of the system is an open or a query (the journal of the
    /// system calls of this thread, `system::journal`, holds no
    /// disposition, and nothing was handed to the waiter's thread), on a
    /// volume with POSIX deletion and on a classic one (staged on NTFS by
    /// taking the directory for one, which adds the check's last open),
    /// for a file, an empty folder, a folder with entries and a file that
    /// is refused (here, one that another program holds without sharing
    /// its deletion, whose open fails); every entry stays, and none is left
    /// marked (another program may open it for deletion at once). The
    /// removal of a file, on the other hand, shows its disposition in the
    /// journal, which proves that the journal would see one.
    #[test]
    fn the_check_changes_nothing() {
        use system::journal::{self, Call};
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        fs::write(root.join("a.temp"), b"").expect("create a file");
        fs::create_dir(root.join("empty")).expect("create a folder");
        fs::create_dir(root.join("full")).expect("create a folder");
        fs::write(root.join("full").join("b.temp"), b"").expect("create a file");
        fs::write(root.join("held.temp"), b"").expect("create a file");
        // A reader that shares no deletion (an open for attributes alone
        // would take no part in sharing).
        let held = by_path(&root.join("held.temp"), 0x8000_0000, info::SHARE_KEEP)
            .expect("held by another program");
        let mut dir = WindowsBackend.open_dir(root).expect("open");
        for classic in [false, true] {
            dir.classic = classic;
            for name in ["a.temp", "empty", "full", "held.temp"] {
                let (checked, calls) =
                    journal::kept(|| WindowsBackend.check_deletable(&dir, OsStr::new(name)));
                assert_eq!(checked.is_err(), name == "held.temp", "{name}: {checked:?}");
                assert!(!calls.is_empty(), "{name}: the journal kept nothing");
                assert!(
                    calls
                        .iter()
                        .all(|call| *call == Call::Open || *call == Call::Query),
                    "{name} {classic}: {calls:?}"
                );
                assert!(root.join(name).exists(), "{name} stays");
                if name != "held.temp" {
                    // Not left marked: another program may open it for
                    // deletion.
                    drop(holder(&root.join(name), info::DELETE));
                }
            }
        }
        drop(held);
        dir.classic = false;
        let unknown = Identity {
            device: None,
            inode: None,
        };
        let ((), calls) = journal::kept(|| {
            WindowsBackend
                .unlink_at(&dir, OsStr::new("a.temp"), unknown)
                .expect("deleted");
        });
        assert!(calls.contains(&Call::Set), "{calls:?}");
        assert!(!root.join("a.temp").exists());
    }

    /// On a volume where a deletion takes effect only once every handle has
    /// closed (a network share, FAT, exFAT; staged here on NTFS by taking
    /// the directory for one, which makes the backend ask the classic
    /// disposition), the check refuses a file that another program holds
    /// with access to its data, which would linger (finding RW-2 of the
    /// final review), and lets one held for its attributes alone, which it
    /// cannot see, and a folder, through; the removal of such a file then
    /// is not counted (it goes when its holder closes it), while a file
    /// that nobody holds is deleted and looked at gone.
    #[test]
    fn classic_volumes_foresee_files_that_would_linger() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        for name in ["a.temp", "b.temp", "c.temp"] {
            fs::write(root.join(name), b"junk").expect("create a file");
        }
        fs::create_dir(root.join("sub")).expect("create a folder");
        let mut dir = WindowsBackend.open_dir(root).expect("open");
        dir.classic = true;
        let unknown = Identity {
            device: None,
            inode: None,
        };
        // A reader of the file's data: it would linger.
        let reader = holder(&root.join("a.temp"), 0x8000_0000);
        let refused = WindowsBackend
            .check_deletable(&dir, OsStr::new("a.temp"))
            .expect_err("it would linger");
        assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(refused.to_string(), LINGERING);
        drop(reader);
        WindowsBackend
            .check_deletable(&dir, OsStr::new("a.temp"))
            .expect("nobody holds it now");
        // A folder is not looked at so; a holder for attributes alone is
        // not seen.
        let watcher = holder(&root.join("sub"), info::FILE_LIST_DIRECTORY);
        WindowsBackend
            .check_deletable(&dir, OsStr::new("sub"))
            .expect("a folder");
        drop(watcher);
        let looker = holder(&root.join("b.temp"), info::FILE_READ_ATTRIBUTES);
        WindowsBackend
            .check_deletable(&dir, OsStr::new("b.temp"))
            .expect("not seen");
        // Its classic deletion is asked for, and it stays, marked, until
        // the looker closes it: not counted (NotFound, the refusal of an
        // entry being deleted).
        let lingers = WindowsBackend
            .unlink_at(&dir, OsStr::new("b.temp"), unknown)
            .expect_err("it lingers");
        assert_eq!(lingers.kind(), io::ErrorKind::NotFound);
        assert!(refusal(&lingers).is_some(), "{lingers}");
        assert!(
            WindowsBackend
                .list(&dir)
                .expect("listed")
                .contains(&OsString::from("b.temp"))
        );
        drop(looker);
        assert!(!root.join("b.temp").exists(), "gone with its last handle");
        // Nobody holds the third: deleted, and looked at gone.
        WindowsBackend
            .unlink_at(&dir, OsStr::new("c.temp"), unknown)
            .expect("deleted");
        assert!(!root.join("c.temp").exists());
    }

    /// On a classic volume (staged on NTFS, as above), the deletion of a
    /// file judged by its age (`unlink_aged`) looks at its name again once
    /// its handle has closed, as `unlink_at` does: a file that nobody holds
    /// is deleted and looked at gone; one that another program holds for
    /// its attributes stays, marked, until that program closes it, and is
    /// not counted.
    #[test]
    fn classic_volumes_look_again_after_aged_deletions() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        for name in ["a.tmp", "b.tmp"] {
            fs::write(root.join(name), b"junk").expect("create a file");
        }
        let mut dir = WindowsBackend.open_dir(root).expect("open");
        dir.classic = true;
        let a = WindowsBackend
            .stat_at(&dir, OsStr::new("a.tmp"))
            .expect("its status");
        WindowsBackend
            .unlink_aged(&dir, OsStr::new("a.tmp"), a.identity(), a.newest)
            .expect("deleted");
        assert!(!root.join("a.tmp").exists(), "looked at gone");
        let b = WindowsBackend
            .stat_at(&dir, OsStr::new("b.tmp"))
            .expect("its status");
        let looker = holder(&root.join("b.tmp"), info::FILE_READ_ATTRIBUTES);
        let lingers = WindowsBackend
            .unlink_aged(&dir, OsStr::new("b.tmp"), b.identity(), b.newest)
            .expect_err("it lingers");
        assert_eq!(lingers.kind(), io::ErrorKind::NotFound);
        assert!(refusal(&lingers).is_some(), "{lingers}");
        drop(looker);
        assert!(!root.join("b.tmp").exists(), "gone with its last handle");
    }

    /// The roots of the system, as this system reports them: the drive that
    /// `SystemDrive` names, and the root of the folder of Windows, each a
    /// root that exists; and from what the system may fail to give: nothing
    /// from nothing, nothing from a folder whose path has no root, and each
    /// root from a path that has one.
    #[test]
    fn the_roots_of_the_system_are_those_the_system_reports() {
        let roots = system_roots();
        let drive = std::env::var_os("SystemDrive").expect("Windows sets SystemDrive");
        let mut root_of_drive = drive.clone();
        root_of_drive.push("\\");
        assert_eq!(roots.len(), 2, "{roots:?}");
        assert_eq!(roots[1], PathBuf::from(root_of_drive));
        assert!(
            roots
                .iter()
                .all(|root| root.is_dir() && root.parent().is_none()),
            "{roots:?}"
        );
        assert_eq!(roots_of(None, None), Vec::<PathBuf>::new());
        assert_eq!(
            roots_of(Some(OsString::from("Windows")), None),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            roots_of(
                Some(OsString::from(r"\\?\D:\Windows")),
                Some(OsString::from("E:"))
            ),
            [PathBuf::from(r"\\?\D:\"), PathBuf::from(r"E:\")]
        );
        assert_eq!(roots_of(None, Some(drive)), roots[1..]);
        assert_eq!(
            roots_of(None, Some(OsString::new())),
            Vec::<PathBuf>::new(),
            "an empty SystemDrive names no drive"
        );
    }

    /// A deletion judged by age or contents opens the file sharing reading
    /// alone (review finding T1): a file that another program holds open to
    /// write it, sharing everything else, is refused as in use by that
    /// deletion and by its check, and stays, while the plain check, which
    /// shares writing, lets it through; once the writer has closed it, the
    /// file goes.
    #[test]
    fn bound_deletions_refuse_files_held_for_writing() {
        /// `GENERIC_WRITE`: the access of a program that writes the file.
        const GENERIC_WRITE: u32 = 0x4000_0000;
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        fs::write(root.join("a.tmp"), b"being written").expect("create a file");
        let dir = WindowsBackend.open_dir(root).expect("open");
        let name = OsStr::new("a.tmp");
        let writer = holder(&root.join("a.tmp"), GENERIC_WRITE);
        let foreseen = WindowsBackend
            .check_deletable_bound(&dir, name)
            .expect_err("in use");
        assert_eq!(foreseen.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(foreseen.to_string(), IN_USE);
        WindowsBackend
            .check_deletable(&dir, name)
            .expect("the plain check shares writing");
        let status = WindowsBackend.stat_at(&dir, name).expect("its status");
        let kept = WindowsBackend
            .unlink_aged(&dir, name, status.identity(), status.newest)
            .expect_err("in use");
        assert_eq!(kept.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(kept.to_string(), IN_USE);
        assert!(root.join("a.tmp").exists(), "kept while it is written");
        drop(writer);
        let status = WindowsBackend.stat_at(&dir, name).expect("its status");
        WindowsBackend
            .check_deletable_bound(&dir, name)
            .expect("nobody writes it now");
        WindowsBackend
            .unlink_aged(&dir, name, status.identity(), status.newest)
            .expect("deleted");
        assert!(!root.join("a.tmp").exists());
    }

    /// The waiter's thread makes every disposition, so that a stall on
    /// another program's oplock can be cancelled: a deletion that nothing
    /// holds goes through it at once, and the thread is kept for the next.
    #[test]
    fn dispositions_go_through_the_waiter() {
        let guard = tempfile::tempdir().expect("a temporary directory");
        let root = guard.path();
        fs::write(root.join("a.temp"), b"").expect("create a file");
        fs::write(root.join("b.temp"), b"").expect("create a file");
        let dir = WindowsBackend.open_dir(root).expect("open");
        let unknown = Identity {
            device: None,
            inode: None,
        };
        WindowsBackend
            .unlink_at(&dir, OsStr::new("a.temp"), unknown)
            .expect("deleted");
        assert!(WAITER.lock().expect("the waiter").is_some(), "kept");
        WindowsBackend
            .unlink_at(&dir, OsStr::new("b.temp"), unknown)
            .expect("deleted");
        assert!(!root.join("a.temp").exists() && !root.join("b.temp").exists());
    }
}
